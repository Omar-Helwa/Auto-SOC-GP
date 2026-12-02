"""Blue service boundary: case selection, value limits, and proposer audit."""
from __future__ import annotations

import sys
from pathlib import Path

ADAPTERS = Path(__file__).resolve().parents[1] / "adapters"
REPO_ROOT = Path(__file__).resolve().parents[2]
for path in (str(REPO_ROOT), str(ADAPTERS)):
    if path not in sys.path:
        sys.path.insert(0, path)

import blue_service  # noqa: E402
from shared_services.controller.services import (  # noqa: E402
    CallableService,
    ComponentOutput,
    ServiceResult,
    WorkflowComponentAdapter,
)


def test_proposer_audit_names_the_deterministic_fallback():
    trace = {
        "proposer_used": "deterministic",
        "attempts": [
            {"proposer": "llm", "source": "llm", "attempt": 1, "status": "error",
             "reasons": ["proposer_error: model unavailable: Groq model request failed (HTTP 413)"]},
            {"proposer": "deterministic", "source": "deterministic", "attempt": 1,
             "status": "accepted", "reasons": []},
        ],
    }
    model_id, detail = blue_service._proposer_audit(trace)
    assert model_id == "deterministic"
    assert detail.startswith("Blue proposal by the deterministic fallback after llm attempt 1 error")
    assert "HTTP 413" in detail


def test_proposer_audit_names_the_model_when_it_succeeds():
    trace = {
        "proposer_used": "llm",
        "attempts": [{"proposer": "llm", "source": "llm:openai/gpt-oss-120b", "attempt": 1,
                      "status": "accepted", "reasons": []}],
    }
    assert blue_service._proposer_audit(trace) == (
        "llm:openai/gpt-oss-120b", "Blue proposal by llm:openai/gpt-oss-120b"
    )
    assert blue_service._proposer_audit(None) == (None, "")


def test_adapter_passes_annotations_without_changing_the_payload():
    payload = {"proposal_id": "p-1", "edits": []}
    annotated = WorkflowComponentAdapter(
        CallableService(lambda _: ServiceResult("blue_proposal", payload,
                                                model_id="deterministic", audit_detail="why")),
        "blue_proposal",
    ).run({})
    assert isinstance(annotated, ComponentOutput)
    assert dict(annotated) == payload
    assert (annotated.model_id, annotated.audit_detail) == ("deterministic", "why")
    plain = WorkflowComponentAdapter(
        CallableService(lambda _: ServiceResult("blue_proposal", payload)), "blue_proposal"
    ).run({})
    assert plain is payload


def test_workflow_records_annotations_in_the_step_output():
    sys.path.insert(0, str(REPO_ROOT / "01_orchestrator"))
    from workflow.runner import _as_step_output

    value = ComponentOutput({"proposal_id": "p-1"})
    value.model_id, value.audit_detail = "deterministic", "fallback after HTTP 413"
    output = _as_step_output(value, "blue_proposal")
    assert output.model_id == "deterministic"
    assert output.detail == "fallback after HTTP 413"
    assert type(output.messages["blue_proposal"]) is dict
