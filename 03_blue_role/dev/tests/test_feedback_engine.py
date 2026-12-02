"""Feedback in the engine: forbidden repeats, the prompt, the deterministic detour, the optional source."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from autosoc_blue import BlueEngine
from autosoc_blue.adapters.gateways.mock import MockModelGateway
from autosoc_blue.adapters.llm import LLMProposer
from autosoc_blue.core.context import build_context
from autosoc_blue.core.draft import Draft
from autosoc_blue.core.feedback import build_feedback_context, edit_fingerprint, parse_round_feedback
from autosoc_blue.core.preflight import run_preflight
from autosoc_blue.adapters.validators import LocalSigmaValidator
from autosoc_blue.ports import FeedbackSource
from autosoc_blue.schemas import validation
from autosoc_blue.schemas.models import BlueInput, RuleEdit
from helpers import check_effect

CONTRACTS = Path(__file__).resolve().parents[3] / "00_shared_contracts"


def _bundle(task_id, proposal, example="valid_judge_result_reject.json", recorded_at="2026-12-01T10:00:00Z"):
    judge = json.loads((CONTRACTS / "judge_result" / "examples" / example).read_text("utf-8"))
    judge["task_id"] = task_id
    record = json.loads((CONTRACTS / "feedback_record" / "examples" / "valid_feedback_record.json").read_text("utf-8"))
    record.update(task_id=task_id, round_id=task_id, recorded_at=recorded_at, judge_result=judge,
                  decision=judge["decision"])
    return {"feedback_record": record, "blue_proposal": proposal}


def _first_proposal(fixture_input, name="single_fp"):
    return BlueEngine().propose_with_trace(fixture_input(name)).proposal


class _Source:
    def __init__(self, bundles):
        self.bundles, self.calls = bundles, []

    def previous_rounds(self, detection_id, *, exclude_task_id=None):
        self.calls.append((detection_id, exclude_task_id))
        return self.bundles


def test_source_is_a_feedback_source():
    assert isinstance(_Source([]), FeedbackSource)


def test_deterministic_does_not_repeat_an_edit_that_lost_an_attack(fixture_input):
    data = fixture_input("single_fp")
    first = _first_proposal(fixture_input)
    bundle = _bundle("task-prev", first)
    result = BlueEngine().propose_with_trace(data, feedback=[bundle])
    new = result.proposal["edits"]
    assert edit_fingerprint(new[0]) != edit_fingerprint(first["edits"][0])
    assert check_effect(data, result.proposal) == ([], [])  # still safe and still separating
    assert validation.validate_blue_proposal(result.proposal).ok
    assert result.feedback_tasks == ["task-prev"]
    assert result.trace()["feedback_rounds"] == ["task-prev"]
    assert any("feedback" in n for n in result.notes)


def test_without_feedback_the_same_edit_is_proposed_again(fixture_input):
    first = _first_proposal(fixture_input)
    again = _first_proposal(fixture_input)
    assert edit_fingerprint(first["edits"][0]) == edit_fingerprint(again["edits"][0])


def test_inconclusive_round_does_not_forbid_its_edit(fixture_input):
    first = _first_proposal(fixture_input)
    bundle = _bundle("task-inc", first, example="valid_judge_result_inconclusive.json")
    result = BlueEngine().propose_with_trace(fixture_input("single_fp"), feedback=[bundle])
    assert edit_fingerprint(result.proposal["edits"][0]) == edit_fingerprint(first["edits"][0])
    assert result.feedback_tasks == ["task-inc"]


def test_preflight_rejects_a_repeated_edit_with_a_clear_reason(fixture_input):
    data = fixture_input("single_fp")
    first = _first_proposal(fixture_input)
    feedback = build_feedback_context([parse_round_feedback(_bundle("task-prev", first)["feedback_record"], first)])
    ctx = build_context(BlueInput.from_dict(data), feedback=feedback)
    draft = Draft([RuleEdit.from_dict(first["edits"][0])], ["ev-2026-11-10-fp-inventory-01"])
    report = run_preflight(ctx, draft, LocalSigmaValidator())
    assert not report.ok and "repeats_failed_edit" in report.codes()
    assert "task-prev" in " ".join(report.reasons()) and "lost 1 attack" in " ".join(report.reasons())


def test_model_that_repeats_the_edit_is_rejected_then_the_fallback_avoids_it(fixture_input):
    data = fixture_input("single_fp")
    data["prompt_version"] = "blue-system@0.2.0"
    first = _first_proposal(fixture_input)
    gw = MockModelGateway()  # the mock answers with the best edit, ignoring the feedback text
    engine = BlueEngine(LLMProposer(gw))
    result = engine.propose_with_trace(data, feedback=[_bundle("task-prev", first)])
    assert [a.status for a in result.attempts] == ["rejected", "rejected", "accepted"]
    assert "repeats_failed_edit" in " ".join(result.attempts[0].reasons)
    assert result.proposer_used == "deterministic"
    assert edit_fingerprint(result.proposal["edits"][0]) != edit_fingerprint(first["edits"][0])
    # the model saw the verdict summary in its prompt, and the retry carries the rejection reason
    assert "<judge_feedback>" in gw.calls[0]["task"] and "task-prev" in gw.calls[0]["task"]
    assert "repeats_failed_edit" in gw.calls[1]["task"]


def test_feedback_context_object_is_accepted_directly(fixture_input):
    first = _first_proposal(fixture_input)
    feedback = build_feedback_context([parse_round_feedback(_bundle("task-prev", first)["feedback_record"], first)])
    result = BlueEngine().propose_with_trace(fixture_input("single_fp"), feedback=feedback)
    assert result.feedback_tasks == ["task-prev"]


def test_engine_asks_its_source_with_the_detection_and_current_task(fixture_input):
    data = fixture_input("single_fp")
    source = _Source([_bundle("task-prev", _first_proposal(fixture_input))])
    result = BlueEngine(feedback_source=source).propose_with_trace(data)
    assert source.calls == [(data["detection"]["detection_id"], data["task_id"])]
    assert result.feedback_tasks == ["task-prev"]


def test_explicit_feedback_wins_over_the_source(fixture_input):
    source = _Source([_bundle("from-source", _first_proposal(fixture_input))])
    result = BlueEngine(feedback_source=source).propose_with_trace(fixture_input("single_fp"), feedback=[])
    assert source.calls == [] and result.feedback_tasks == []


def test_a_broken_source_never_breaks_the_round(fixture_input):
    class Broken:
        def previous_rounds(self, detection_id, *, exclude_task_id=None):
            raise RuntimeError("db down")

    result = BlueEngine(feedback_source=Broken()).propose_with_trace(fixture_input("single_fp"))
    assert validation.validate_blue_proposal(result.proposal).ok
    assert any("feedback source failed" in n for n in result.notes)


def test_malformed_feedback_is_skipped_with_a_note(fixture_input):
    result = BlueEngine().propose_with_trace(fixture_input("single_fp"), feedback=[{"feedback_record": {}}, 5])
    assert result.feedback_tasks == [] and sum("ignored" in n for n in result.notes) == 2


def test_no_safe_alternative_gives_no_proposal_instead_of_a_repeat(fixture_input):
    from autosoc_blue import NoProposalError

    data = fixture_input("single_fp")
    # ban every safe exclusion the deterministic proposer can build, by feeding back each one it finds
    bundles, seen = [], set()
    for n in range(12):
        fb = [_bundle(f"task-{k}", p, recorded_at=f"2026-12-01T10:00:{k:02d}Z") for k, p in enumerate(bundles)]
        try:
            proposal = BlueEngine().propose_with_trace(data, feedback=fb).proposal
        except NoProposalError:
            return
        key = edit_fingerprint(proposal["edits"][0])
        assert key not in seen, "an edit was proposed twice"
        seen.add(key)
        bundles.append(proposal)
    pytest.fail("the proposer never ran out of alternatives")


def test_blue_role_passes_feedback_through_and_keeps_the_trace(fixture_input):
    from autosoc_blue import BlueRole

    first = _first_proposal(fixture_input)
    role = BlueRole(BlueEngine())
    out = role.run(fixture_input("single_fp"), feedback=[_bundle("task-prev", first)])
    assert validation.validate_blue_proposal(out).ok
    assert edit_fingerprint(out["edits"][0]) != edit_fingerprint(first["edits"][0])
    assert role.last_trace["feedback_rounds"] == ["task-prev"]
    role.run({})  # invalid input: an error_response, and no stale trace
    assert role.last_trace is None
