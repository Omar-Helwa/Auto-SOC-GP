"""Batch approval grant: approves only searches inside the approved plan."""
from __future__ import annotations

import importlib.util
import json
import sys
from dataclasses import replace
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.append(str(REPO_ROOT / "05_platform_integrations"))

from splunk_execution import ApprovedSearchRequest  # noqa: E402
from splunk_execution.approval import bound_approval_id  # noqa: E402


def _load(name, path):
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


ba = _load("batch_approval", REPO_ROOT / "99_integration/adapters/batch_approval.py")

INDEX = "autosoc_lab"
DATASET = {"dataset_id": "ds", "dataset_version": "1", "evaluation_set_id": "evalset-x",
           "evaluation_set_checksum": "a" * 64}
TASK = "assembled-task1"


def _request(purpose="telemetry", task=TASK, spl=None, dataset=None, latest="now"):
    pending = ApprovedSearchRequest(
        task_id=task, task_version="rr-1", operation_id=f"{task}:{purpose}", approval_id="pending",
        spl=spl or f"search index={INDEX} autosoc_eval_set::evalset-x", earliest_time="0",
        latest_time=latest, proposal_id="p1", dataset=dataset or DATASET,
    )
    return replace(pending, approval_id=bound_approval_id(pending, INDEX))


@pytest.fixture
def grant_path(tmp_path):
    grant = ba.create_grant(index=INDEX, dataset=DATASET,
                            tasks=[{"task_id": TASK, "detection_id": "det-1"}], hours=1)
    return ba.write_grant(tmp_path / "grant.json", grant)


def test_approves_planned_search_once_and_logs_it(grant_path):
    auth = ba.GrantApprovalAuthorizer(grant_path, INDEX)
    assert auth.is_approved(_request("telemetry"))
    assert not auth.is_approved(_request("telemetry"))
    assert "already approved" in auth.last_refusal
    log = ba.usage_log_path(grant_path).read_text(encoding="utf-8").splitlines()
    assert len(log) == 1 and json.loads(log[0])["operation_id"] == f"{TASK}:telemetry"


@pytest.mark.parametrize("request_kwargs, reason", [
    ({"task": "assembled-other"}, "not in the approved plan"),
    ({"purpose": "delete"}, "not an approved purpose"),
    ({"latest": "-1h"}, "time range"),
    ({"dataset": {**DATASET, "evaluation_set_checksum": "b" * 64}}, "dataset reference"),
    ({"spl": "search index=other_index foo"}, "read-only search scoped"),
    ({"spl": f"search index={INDEX} | delete"}, "read-only search scoped"),
])
def test_refuses_requests_outside_the_plan(grant_path, request_kwargs, reason):
    auth = ba.GrantApprovalAuthorizer(grant_path, INDEX)
    assert not auth.is_approved(_request(**request_kwargs))
    assert reason in auth.last_refusal


def test_refuses_tampered_binding(grant_path):
    auth = ba.GrantApprovalAuthorizer(grant_path, INDEX)
    req = replace(_request(), spl=f"search index={INDEX} something_else")
    assert not auth.is_approved(req)
    assert "binding" in auth.last_refusal


def test_refuses_modified_or_expired_grant(tmp_path, grant_path):
    data = json.loads(grant_path.read_text(encoding="utf-8"))
    data["tasks"].append({"task_id": "assembled-extra", "detection_id": "d"})
    edited = tmp_path / "edited.json"
    edited.write_text(json.dumps(data), encoding="utf-8")
    with pytest.raises(ba.GrantError, match="modified"):
        ba.GrantApprovalAuthorizer(edited, INDEX)

    data = json.loads(grant_path.read_text(encoding="utf-8"))
    data["expires_at"] = "2000-01-01T00:00:00+00:00"
    data["grant_sha256"] = ba.hashlib.sha256(ba._canonical(data)).hexdigest()
    expired = tmp_path / "expired.json"
    expired.write_text(json.dumps(data), encoding="utf-8")
    with pytest.raises(ba.GrantError, match="expired"):
        ba.load_grant(expired)


def test_refuses_grant_for_another_index(grant_path):
    with pytest.raises(ba.GrantError, match="index"):
        ba.GrantApprovalAuthorizer(grant_path, "another_index")


def test_grant_limits():
    with pytest.raises(ba.GrantError):
        ba.create_grant(index=INDEX, dataset=DATASET, tasks=[{"task_id": TASK, "detection_id": "d"}], hours=48)
    with pytest.raises(ba.GrantError):
        ba.create_grant(index=INDEX, dataset={**DATASET, "evaluation_set_checksum": ""},
                        tasks=[{"task_id": TASK, "detection_id": "d"}])
    with pytest.raises(ba.GrantError):
        ba.create_grant(index=INDEX, dataset=DATASET, tasks=[])
