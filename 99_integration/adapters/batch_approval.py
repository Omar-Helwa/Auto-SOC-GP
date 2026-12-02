"""Batch approval grants: one operator approval for a planned set of rounds.

Interactive mode (the default) asks the operator to type ``APPROVE apv-...``
for every Splunk search. That cannot be driven from a GUI or a long batch, so
this module adds a second mode: the operator approves a *plan* once, and each
search is then approved only if it falls inside that plan.

A grant binds:

* the Splunk index and time range;
* the full frozen dataset reference (dataset id/version, evaluation set id,
  evaluation-set checksum);
* the exact task ids of the planned rounds and the detection each one runs;
* the search purposes (``telemetry``, ``baseline``, ``candidate``), each usable
  at most once per task (a retry needs a new grant, as in interactive mode);
* an expiry time.

Every search approved under a grant still goes through
``ManualCLIApprovalAuthorizer(require_binding=True)``: the read-only,
index-scoped SPL check and the ``apv-`` binding check are unchanged. Only the
human typing step is replaced, and each approval is appended to a usage log
next to the grant so it can be reviewed afterwards (approval id, operation,
SPL hash and the SPL text).

What the operator gives up: the candidate SPL written from Blue's edits is not
shown before it runs. It is still compiled from structured edits by the
Platform's rule compiler and must pass the same read-only scope check.

The grant file is a local JSON file. Its ``grant_sha256`` detects edits to the
file; it is not a secret or a signature, so whoever can write the file can
also write the code. Keep grants short-lived.
"""
from __future__ import annotations

import hashlib
import json
import os
import sys
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterable, Mapping

_PLATFORM_ROOT = Path(__file__).resolve().parents[2] / "05_platform_integrations"
if str(_PLATFORM_ROOT) not in sys.path:
    sys.path.append(str(_PLATFORM_ROOT))

from splunk_execution import ManualCLIApprovalAuthorizer  # noqa: E402

GRANT_VERSION = "batch-approval-grant@1"
PURPOSES = ("telemetry", "baseline", "candidate")
MAX_GRANT_HOURS = 24
_DATASET_KEYS = ("dataset_id", "dataset_version", "evaluation_set_id", "evaluation_set_checksum")


class GrantError(ValueError):
    """The grant file is missing, altered, expired, or does not cover the request."""


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _canonical(grant: Mapping[str, Any]) -> bytes:
    body = {k: v for k, v in grant.items() if k != "grant_sha256"}
    return json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def create_grant(
    *,
    index: str,
    dataset: Mapping[str, str],
    tasks: Iterable[Mapping[str, str]],
    earliest_time: str = "0",
    latest_time: str = "now",
    hours: float = 8.0,
    approved_by: str | None = None,
    note: str = "",
) -> dict:
    """Build a grant dict. ``tasks`` items need ``task_id`` and ``detection_id``.

    Call this only after the operator has confirmed the plan (CLI prompt or GUI
    dialog). The caller is responsible for that confirmation.
    """
    if not 0 < hours <= MAX_GRANT_HOURS:
        raise GrantError(f"hours must be in (0, {MAX_GRANT_HOURS}]")
    missing = [k for k in _DATASET_KEYS if not dataset.get(k)]
    if missing:
        raise GrantError(f"dataset is missing {', '.join(missing)}")
    task_list = []
    seen = set()
    for t in tasks:
        tid, did = str(t["task_id"]), str(t["detection_id"])
        if tid in seen:
            raise GrantError(f"duplicate task id {tid}")
        seen.add(tid)
        task_list.append({"task_id": tid, "detection_id": did})
    if not task_list:
        raise GrantError("a grant needs at least one planned task")
    issued = _now()
    grant = {
        "grant_version": GRANT_VERSION,
        "grant_id": f"grant-{uuid.uuid4().hex}",
        "issued_at": issued.isoformat(),
        "expires_at": (issued + timedelta(hours=hours)).isoformat(),
        "approved_by": approved_by or os.environ.get("USERNAME") or os.environ.get("USER") or "operator",
        "note": note,
        "index": index,
        "earliest_time": earliest_time,
        "latest_time": latest_time,
        "dataset": {k: str(dataset[k]) for k in _DATASET_KEYS},
        "purposes": list(PURPOSES),
        "tasks": task_list,
    }
    grant["grant_sha256"] = hashlib.sha256(_canonical(grant)).hexdigest()
    return grant


def write_grant(path: str | Path, grant: Mapping[str, Any]) -> Path:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(grant, indent=2), encoding="utf-8")
    return path


def load_grant(path: str | Path) -> dict:
    """Read a grant and refuse it if it was altered, is the wrong version, or expired."""
    try:
        grant = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise GrantError(f"cannot read approval grant {path}: {exc}") from exc
    if grant.get("grant_version") != GRANT_VERSION:
        raise GrantError(f"unsupported grant version {grant.get('grant_version')!r}")
    if grant.get("grant_sha256") != hashlib.sha256(_canonical(grant)).hexdigest():
        raise GrantError("the approval grant was modified after it was issued")
    if _now() >= datetime.fromisoformat(grant["expires_at"]):
        raise GrantError(f"the approval grant expired at {grant['expires_at']}")
    return grant


def grant_task(grant: Mapping[str, Any], task_id: str) -> dict | None:
    return next((t for t in grant["tasks"] if t["task_id"] == task_id), None)


def usage_log_path(grant_path: str | Path) -> Path:
    grant_path = Path(grant_path)
    return grant_path.with_name(grant_path.stem + ".usage.jsonl")


class GrantApprovalAuthorizer:
    """Approve a Splunk search only if it falls inside a loaded grant.

    Same interface as ``ManualCLIApprovalAuthorizer`` (``is_approved`` and
    ``last_refusal``), so it slots into ``DeadlineGuardedAuthorizer``.
    """

    def __init__(self, grant_path: str | Path, allowed_index: str) -> None:
        self._grant_path = Path(grant_path)
        self._grant = load_grant(self._grant_path)
        if self._grant["index"].casefold() != allowed_index.casefold():
            raise GrantError(
                f"the grant covers index {self._grant['index']!r}, "
                f"but the Platform searches {allowed_index!r}"
            )
        self._allowed_index = allowed_index
        self._usage_log = usage_log_path(self._grant_path)
        self.last_refusal: str | None = None

    @property
    def allowed_index(self) -> str:
        return self._allowed_index

    @property
    def requires_binding(self) -> bool:
        return True

    @property
    def grant(self) -> dict:
        return dict(self._grant)

    def _used_operations(self) -> set[str]:
        if not self._usage_log.exists():
            return set()
        used = set()
        for line in self._usage_log.read_text(encoding="utf-8").splitlines():
            try:
                used.add(json.loads(line)["operation_id"])
            except (ValueError, KeyError):
                continue
        return used

    def _refuse(self, reason: str) -> bool:
        self.last_refusal = f"batch approval grant: {reason}"
        return False

    def is_approved(self, request) -> bool:
        self.last_refusal = None
        g = self._grant
        if _now() >= datetime.fromisoformat(g["expires_at"]):
            return self._refuse(f"expired at {g['expires_at']}")
        if grant_task(g, request.task_id) is None:
            return self._refuse(f"task {request.task_id} is not in the approved plan")
        purpose = request.operation_id.removeprefix(f"{request.task_id}:")
        if request.operation_id != f"{request.task_id}:{purpose}" or purpose not in g["purposes"]:
            return self._refuse(f"operation {request.operation_id} is not an approved purpose")
        if request.operation_id in self._used_operations():
            return self._refuse(f"operation {request.operation_id} was already approved once")
        if (request.earliest_time, request.latest_time) != (g["earliest_time"], g["latest_time"]):
            return self._refuse("the time range differs from the approved plan")
        dataset = dict(request.dataset or {})
        if any(str(dataset.get(k)) != g["dataset"][k] for k in _DATASET_KEYS):
            return self._refuse("the dataset reference differs from the approved plan")

        # Same scope and binding checks as interactive mode; only typing is automated.
        inner = ManualCLIApprovalAuthorizer(
            self._allowed_index,
            require_binding=True,
            confirm=lambda _prompt: f"APPROVE {request.approval_id}",
        )
        if not inner.is_approved(request):
            return self._refuse(inner.last_refusal or "refused by the scope/binding check")

        record = {
            "grant_id": g["grant_id"],
            "approved_at": _now().isoformat(),
            "task_id": request.task_id,
            "operation_id": request.operation_id,
            "approval_id": request.approval_id,
            "spl_sha256": hashlib.sha256(request.spl.strip().encode("utf-8")).hexdigest(),
            "spl": request.spl,
        }
        with self._usage_log.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(record) + "\n")
        return True
