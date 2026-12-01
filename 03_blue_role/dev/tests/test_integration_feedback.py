"""The 99_integration Blue adapter: feedback source, deadline, hosted policy, audit provenance.

No network and no database: the model gateway and the repository are fakes. When ``pymongo``
is not installed, a minimal stand-in is registered for the import of ``shared_services`` only
(the adapter never talks to MongoDB here).
"""

from __future__ import annotations

import json
import sys
import types
from pathlib import Path

import pytest

from autosoc_blue.adapters.gateways.mock import MockModelGateway
from autosoc_blue.core.feedback import edit_fingerprint

from test_integration_adapter import load_adapter

REPO_ROOT = Path(__file__).resolve().parents[3]
CONTRACTS = REPO_ROOT / "00_shared_contracts"


@pytest.fixture(autouse=True)
def _pymongo_if_missing(monkeypatch):
    try:
        import pymongo  # noqa: F401
        return
    except ImportError:
        pass
    pkg = types.ModuleType("pymongo")
    pkg.ASCENDING, pkg.MongoClient = 1, object
    errors = types.ModuleType("pymongo.errors")
    errors.ConnectionFailure = errors.PyMongoError = type("PyMongoError", (Exception,), {})
    pkg.errors = errors
    monkeypatch.setitem(sys.modules, "pymongo", pkg)
    monkeypatch.setitem(sys.modules, "pymongo.errors", errors)


@pytest.fixture
def adapter():
    return load_adapter("blue_service")


class Context:
    """The parts of the orchestrator's WorkflowExecutionContext that Blue uses."""

    def __init__(self, cancelled=False, remaining=30.0):
        self.cancelled, self.remaining_seconds = cancelled, remaining

    def raise_if_cancelled(self):
        if self.cancelled or self.remaining_seconds <= 0:
            raise RuntimeError("deadline")


class CountingGateway(MockModelGateway):
    pass


def _feedback_bundle(task_id, proposal, detection_id, example="valid_judge_result_reject.json"):
    judge = json.loads((CONTRACTS / "judge_result" / "examples" / example).read_text("utf-8"))
    judge["task_id"] = task_id
    if "evaluation_summary" in judge:
        judge["evaluation_summary"]["detection_id"] = detection_id
    record = json.loads((CONTRACTS / "feedback_record" / "examples" / "valid_feedback_record.json").read_text("utf-8"))
    record.update(task_id=task_id, round_id=task_id, judge_result=judge, decision=judge["decision"])
    return record, proposal


class FakeRepo:
    def __init__(self, records=(), proposals=()):
        self.rows = {"feedback_record": list(records), "blue_proposal": list(proposals)}

    def find(self, contract, query=None):
        return list(self.rows.get(contract, []))

    def find_by_task(self, contract, task_id):
        return [r for r in self.rows.get(contract, []) if r.get("task_id") == task_id]


def _first_proposal(fixture_input):
    from autosoc_blue import BlueEngine
    return BlueEngine().propose_with_trace(fixture_input("single_fp")).proposal


# --------------------------------------------------------------------------- #
def test_repository_feedback_source_filters_by_detection_and_task(adapter, fixture_input):
    first = _first_proposal(fixture_input)
    detection = first["detection_under_test"]["detection_id"]
    rec_a, prop_a = _feedback_bundle("task-a", dict(first, task_id="task-a"), detection)
    rec_b, prop_b = _feedback_bundle("task-b", dict(first, task_id="task-b"), "some-other-detection")
    rec_c, prop_c = _feedback_bundle("task-current", dict(first, task_id="task-current"), detection)
    repo = FakeRepo([rec_a, rec_b, rec_c], [prop_a, prop_b, prop_c])
    rounds = adapter.RepositoryFeedbackSource(repo).previous_rounds(detection, exclude_task_id="task-current")
    assert [r["feedback_record"]["task_id"] for r in rounds] == ["task-a"]
    assert rounds[0]["blue_proposal"]["task_id"] == "task-a"


def test_inconclusive_rounds_are_matched_through_their_blue_proposal(adapter, fixture_input):
    first = _first_proposal(fixture_input)
    detection = first["detection_under_test"]["detection_id"]
    rec, prop = _feedback_bundle("task-inc", dict(first, task_id="task-inc"), detection,
                                 example="valid_judge_result_inconclusive.json")
    rounds = adapter.RepositoryFeedbackSource(FakeRepo([rec], [prop])).previous_rounds(detection)
    assert len(rounds) == 1 and rounds[0]["feedback_record"]["decision"]["status"] == "INCONCLUSIVE"


def test_a_round_without_a_stored_proposal_is_still_returned(adapter):
    rec, _ = _feedback_bundle("task-x", {}, "det-1")
    rounds = adapter.RepositoryFeedbackSource(FakeRepo([rec], [])).previous_rounds("det-1")
    assert rounds[0]["blue_proposal"] is None


def test_deadline_gateway_blocks_calls_after_the_deadline(adapter):
    from autosoc_blue.ports import ModelTimeout

    inner = MockModelGateway()
    gateway = adapter.DeadlineGateway(inner)
    gateway.bind(Context(remaining=0))
    with pytest.raises(ModelTimeout):
        gateway.generate("s", "t")
    gateway.bind(Context(cancelled=True))
    with pytest.raises(ModelTimeout):
        gateway.generate("s", "t")
    assert inner.calls == []


def test_hosted_provider_needs_the_telemetry_confirmation(adapter):
    for provider in ("xai", "groq", "grok"):
        with pytest.raises(adapter.HostedTelemetryNotConfirmed):
            adapter.build_blue_service(provider=provider)
        with pytest.raises(adapter.HostedTelemetryNotConfirmed):
            adapter.build_blue_workflow_service(provider=provider, hosted_telemetry_confirmed=False)


def test_confirmed_hosted_provider_uses_the_platform_gateway_with_three_attempts(adapter, monkeypatch):
    built = []
    monkeypatch.setattr(adapter, "build_platform_gateway", lambda provider: built.append(provider) or MockModelGateway())
    service = adapter.build_blue_workflow_service(provider="groq", hosted_telemetry_confirmed=True)
    assert built == ["groq"]
    proposer = service._role.engine.proposer
    assert proposer.name == "llm" and proposer.max_attempts == adapter.HOSTED_MODEL_ATTEMPTS == 3
    assert service._role.engine.fallback.name == "deterministic"


def test_injected_gateway_does_not_need_the_confirmation_and_asks_once(adapter):
    service = adapter.build_blue_workflow_service(gateway=MockModelGateway())
    assert service._role.engine.proposer.max_attempts == 1


def test_service_output_carries_provenance_for_the_audit(adapter, fixture_input):
    data = fixture_input("single_fp")
    data["prompt_version"] = "blue-system@0.2.0"
    service = adapter.build_blue_workflow_service(gateway=MockModelGateway())
    out = service.run(data, execution_context=Context())
    assert set(out.messages) == {"blue_proposal"} and out.model_id == "mock"
    provenance = out.raw_output["provenance"]
    assert provenance["prompt_version"] == "blue-system@0.2.0"
    assert provenance["attempts"][0]["status"] == "accepted" and provenance["feedback_rounds"] == []
    assert out.raw_output["blue_proposal"] == out.messages["blue_proposal"]
    assert out.messages["blue_proposal"]["prompt_version"] == "blue-system@0.2.0"


def test_deterministic_service_has_no_model_id(adapter, fixture_input):
    out = adapter.build_blue_workflow_service(provider="none").run(fixture_input("single_fp"))
    assert out.model_id is None and out.raw_output["provenance"]["proposer_used"] == "deterministic"


def test_service_stops_before_work_when_the_step_is_already_cancelled(adapter, fixture_input):
    gateway = MockModelGateway()
    service = adapter.build_blue_workflow_service(gateway=gateway)
    with pytest.raises(RuntimeError, match="deadline"):
        service.run(fixture_input("single_fp"), execution_context=Context(cancelled=True))
    assert gateway.calls == []


def test_no_model_call_after_the_deadline_blue_still_answers(adapter, fixture_input):
    gateway = MockModelGateway()
    service = adapter.build_blue_workflow_service(gateway=gateway)

    class ExpiresDuringStep(Context):
        """Passes the first check (step start) and reports an expired deadline afterwards."""
        def __init__(self):
            super().__init__()
            self.reads = 0

        @property
        def remaining_seconds(self):
            self.reads += 1
            return 30.0 if self.reads == 1 else 0.0

        @remaining_seconds.setter
        def remaining_seconds(self, value):
            pass

    out = service.run(fixture_input("single_fp"), execution_context=ExpiresDuringStep())
    assert gateway.calls == [] and out.raw_output["provenance"]["proposer_used"] == "deterministic"


def test_error_response_becomes_a_service_adapter_error(adapter, fixture_input):
    from shared_services.controller.services import ServiceAdapterError

    service = adapter.build_blue_workflow_service(provider="none")
    with pytest.raises(ServiceAdapterError) as caught:
        service.run(fixture_input("inseparable"))
    assert caught.value.category == "missing_information"


def test_feedback_of_earlier_rounds_reaches_the_proposal_and_the_audit(adapter, fixture_input):
    data = fixture_input("single_fp")
    first = _first_proposal(fixture_input)
    detection = data["detection"]["detection_id"]
    rec, prop = _feedback_bundle("task-prev", dict(first, task_id="task-prev"), detection)
    source = adapter.RepositoryFeedbackSource(FakeRepo([rec], [prop]))
    service = adapter.build_blue_workflow_service(provider="none", feedback_source=source)
    out = service.run(data, execution_context=Context())
    assert out.raw_output["provenance"]["feedback_rounds"] == ["task-prev"]
    assert "task-prev" in out.detail
    new_edit = out.messages["blue_proposal"]["edits"][0]
    assert edit_fingerprint(new_edit) != edit_fingerprint(first["edits"][0])


def test_blue_service_service_interface_is_unchanged(adapter, fixture_input):
    result = adapter.build_blue_service(provider="none").handle(fixture_input("single_fp"))
    assert result.contract == "blue_proposal"


def test_the_adapter_pins_a_registered_blue_prompt_and_the_runner_uses_it(adapter):
    from autosoc_blue.prompts import registry

    assert adapter.BLUE_PROMPT_VERSION in registry.known_versions()
    runner = (REPO_ROOT / "99_integration" / "assembled_runs" / "run_with_real_red_and_blue.py").read_text("utf-8")
    assert 'round_request["versions"]["blue_prompt"] = _load_adapter("blue_service").BLUE_PROMPT_VERSION' in runner
