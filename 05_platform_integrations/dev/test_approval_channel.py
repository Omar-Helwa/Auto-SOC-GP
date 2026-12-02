"""File approval channel: approve, reject, timeout, stale reply, unbound id."""
from __future__ import annotations

import json
import tempfile
import threading
import time
import unittest
from pathlib import Path

from splunk_execution import ManualCLIApprovalAuthorizer
from splunk_execution.approval import bound_approval_id
from splunk_execution.approval_channel import FileApprovalChannel
from splunk_execution.client import ApprovedSearchRequest

INDEX = "lab_eval"


def request(spl: str = "search index=lab_eval EventCode=4104") -> ApprovedSearchRequest:
    pending = ApprovedSearchRequest(
        task_id="task-1", task_version="rr-1", operation_id="task-1:baseline",
        approval_id="pending", spl=spl, earliest_time="0", latest_time="now",
        proposal_id="p-1", dataset={"dataset_id": "d", "dataset_version": "1", "evaluation_set_id": "s", "evaluation_set_checksum": "a" * 64},
    )
    from dataclasses import replace
    return replace(pending, approval_id=bound_approval_id(pending, INDEX))


def answer_when_asked(directory: Path, text: str | None, delay: float = 0.05) -> threading.Thread:
    def run() -> None:
        for _ in range(200):
            asked = list(directory.glob("*.request.json"))
            if asked:
                data = json.loads(asked[0].read_text(encoding="utf-8"))
                if text is not None:
                    reply = text.replace("{id}", data["approval_id"])
                    (directory / f"{data['approval_id']}.response").write_text(reply, encoding="utf-8")
                return
            time.sleep(delay)
    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    return thread


class FileApprovalChannelTests(unittest.TestCase):
    def authorizer(self, directory: Path, timeout: float = 5.0) -> ManualCLIApprovalAuthorizer:
        channel = FileApprovalChannel(directory, timeout_seconds=timeout, poll_seconds=0.02)
        return ManualCLIApprovalAuthorizer(INDEX, require_binding=True, request_confirm=channel)

    def test_exact_approval_runs_and_files_are_removed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            answer_when_asked(d, "APPROVE {id}")
            self.assertTrue(self.authorizer(d).is_approved(request()))
            self.assertEqual(list(d.iterdir()), [])

    def test_other_text_is_a_refusal(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            answer_when_asked(d, "REJECT {id}")
            self.assertFalse(self.authorizer(d).is_approved(request()))

    def test_timeout_is_a_refusal(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            self.assertFalse(self.authorizer(Path(tmp), timeout=0.2).is_approved(request()))

    def test_reply_written_before_asking_is_ignored(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            r = request()
            (d / f"{r.approval_id}.response").write_text(f"APPROVE {r.approval_id}", encoding="utf-8")
            self.assertFalse(self.authorizer(d, timeout=0.2).is_approved(r))

    def test_altered_request_is_refused_before_asking(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            from dataclasses import replace
            altered = replace(request(), spl="search index=lab_eval EventCode=1")
            self.assertFalse(self.authorizer(d, timeout=0.2).is_approved(altered))
            self.assertEqual(list(d.iterdir()), [])  # never asked

    def test_out_of_scope_search_is_refused_before_asking(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            self.assertFalse(self.authorizer(d, timeout=0.2).is_approved(request("search index=other")))
            self.assertEqual(list(d.iterdir()), [])

    def test_missing_directory_is_refused(self) -> None:
        with self.assertRaises(ValueError):
            FileApprovalChannel(Path(tempfile.gettempdir()) / "no-such-autosoc-dir")


if __name__ == "__main__":
    unittest.main()
