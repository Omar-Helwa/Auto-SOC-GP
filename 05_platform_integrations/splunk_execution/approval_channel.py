"""File-based approval channel, so an operator can approve searches from the GUI.

The authorizer still performs every check (read-only scope, index, bound
``apv-`` id) before it asks; this module only carries the question and the
answer. For each search it writes ``<approval_id>.request.json`` into the
channel directory and waits for ``<approval_id>.response`` holding the exact
text ``APPROVE <approval_id>``. Anything else, a missing reply before the
timeout, or a reply that does not match is a refusal.

The directory is created by the launcher (the GUI server) and must exist;
files are written atomically and both files are removed once a decision is
made, so a reply can never be reused for a later search.
"""

from __future__ import annotations

import json
import os
import re
import time
from pathlib import Path

from .client import ApprovedSearchRequest

_APPROVAL_ID = re.compile(r"^apv-[0-9a-f]{64}$")


class FileApprovalChannel:
    def __init__(self, directory: str | Path, *, timeout_seconds: float = 600.0,
                 poll_seconds: float = 0.5) -> None:
        self._dir = Path(directory)
        if not self._dir.is_dir():
            raise ValueError(f"approval channel directory does not exist: {self._dir}")
        if timeout_seconds <= 0:
            raise ValueError("timeout_seconds must be positive")
        self._timeout = timeout_seconds
        self._poll = poll_seconds

    def __call__(self, request: ApprovedSearchRequest, prompt: str, allowed_index: str) -> str:
        approval_id = request.approval_id
        if not _APPROVAL_ID.fullmatch(approval_id):
            return ""  # only bound ids can travel over the channel
        request_file = self._dir / f"{approval_id}.request.json"
        response_file = self._dir / f"{approval_id}.response"
        response_file.unlink(missing_ok=True)  # never accept a reply written before asking
        payload = {
            "approval_id": approval_id,
            "task_id": request.task_id,
            "task_version": request.task_version,
            "operation_id": request.operation_id,
            "proposal_id": request.proposal_id,
            "dataset": dict(request.dataset) if request.dataset is not None else None,
            "index": allowed_index,
            "earliest_time": request.earliest_time,
            "latest_time": request.latest_time,
            "spl": request.spl,
            "confirmation": f"APPROVE {approval_id}",
            "prompt": prompt,
            "requested_at": time.time(),
            "timeout_seconds": self._timeout,
        }
        tmp = request_file.with_suffix(".tmp")
        tmp.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")
        os.replace(tmp, request_file)
        print(f"Splunk search {request.operation_id}: waiting for approval in the GUI "
              f"({approval_id[:16]}...)", flush=True)
        deadline = time.monotonic() + self._timeout
        try:
            while time.monotonic() < deadline:
                if response_file.exists():
                    try:
                        reply = response_file.read_text(encoding="utf-8")[:200]
                    except OSError:
                        reply = ""
                    return reply
                time.sleep(self._poll)
            print(f"Splunk search {request.operation_id}: no approval within "
                  f"{self._timeout:g} s; refused", flush=True)
            return ""
        finally:
            request_file.unlink(missing_ok=True)
            response_file.unlink(missing_ok=True)
