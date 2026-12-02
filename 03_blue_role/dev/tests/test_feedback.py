"""Pure feedback functions: parse a judge verdict, find edits that must not be repeated."""

from __future__ import annotations

import copy
import json
from pathlib import Path

import pytest

from autosoc_blue.core.feedback import (
    FeedbackContext,
    build_feedback_context,
    describe_edit,
    edit_fingerprint,
    feedback_context_from_bundles,
    parse_round_feedback,
)
from autosoc_blue.schemas import validation

CONTRACTS = Path(__file__).resolve().parents[3] / "00_shared_contracts"


def _load(rel):
    return json.loads((CONTRACTS / rel).read_text(encoding="utf-8"))


def _record(judge_example, task_id, recorded_at="2026-12-01T10:00:00Z"):
    judge = _load(f"judge_result/examples/{judge_example}")
    judge["task_id"] = task_id
    record = _load("feedback_record/examples/valid_feedback_record.json")
    record.update(task_id=task_id, round_id=task_id, recorded_at=recorded_at,
                  judge_result=judge, decision=judge["decision"])
    return record


def _edit(*conds, op="add_exclusion", target=None):
    edit = {"operation": op, "conditions": [{"field": f, "modifier": m, "values": list(v)} for f, m, v in conds],
            "reason": "r"}
    if target:
        edit["target_selection"] = target
    return edit


def _proposal(edits, proposal_id="p-1"):
    return {"proposal_id": proposal_id, "edits": edits}


USER_EDIT = _edit(("User", "equals", ["CORP\\svc_inventory"]))


def test_fingerprint_ignores_order_case_and_reason():
    a = _edit(("User", "equals", ["A\\x", "B\\y"]), ("ParentImage", "endswith", ["\\svchost.exe"]))
    b = _edit(("ParentImage", "endswith", ["\\SVCHOST.EXE"]), ("User", "equals", ["b\\y", "a\\x"]))
    b["reason"] = "different words"
    assert edit_fingerprint(a) == edit_fingerprint(b)
    assert edit_fingerprint(a) != edit_fingerprint(_edit(("User", "equals", ["A\\x"])))
    assert edit_fingerprint(_edit(("User", "equals", ["abc"]), op="narrow_selection", target="s1")) != \
        edit_fingerprint(_edit(("User", "equals", ["abc"])))


def test_fingerprint_of_a_rule_edit_object_matches_its_dict():
    from autosoc_blue.schemas.models import RuleEdit
    edit = RuleEdit.from_dict(USER_EDIT)
    assert edit_fingerprint(edit) == edit_fingerprint(USER_EDIT)


def test_reject_that_lost_an_attack_blocks_its_edit():
    rec = _record("valid_judge_result_reject.json", "task-002")
    r = parse_round_feedback(rec, _proposal([USER_EDIT]))
    assert r.status == "REJECT" and r.lost_attacks == 1
    assert "lost 1 attack detection" in r.blocked_reason
    ctx = build_feedback_context([r])
    assert "task-002" in ctx.blocked_reason(USER_EDIT)
    assert ctx.blocked_reason(_edit(("User", "equals", ["someone else"]))) is None


def test_pass_that_left_false_positives_without_progress_is_blocked():
    rec = _record("valid_judge_result_pass.json", "task-001")
    r = parse_round_feedback(rec, _proposal([USER_EDIT]))
    assert r.status == "PASS" and r.false_positives_after and r.false_positives_reduced == 0
    assert "left" in r.blocked_reason and "false positive" in r.blocked_reason


def test_pass_with_progress_is_not_blocked():
    rec = _record("valid_judge_result_pass.json", "task-001")
    rec["judge_result"]["comparison"]["false_positives_reduced"] = 2
    r = parse_round_feedback(rec, _proposal([USER_EDIT]))
    assert r.blocked_reason is None
    assert build_feedback_context([r]).blocked_reason(USER_EDIT) is None


def test_clean_pass_and_inconclusive_are_never_blocked():
    rec = _record("valid_judge_result_pass.json", "task-001")
    rec["judge_result"]["candidate_metrics"]["false_positives"] = 0
    assert parse_round_feedback(rec, _proposal([USER_EDIT])).blocked_reason is None
    inc = parse_round_feedback(_record("valid_judge_result_inconclusive.json", "task-004"), _proposal([USER_EDIT]))
    assert inc.status == "INCONCLUSIVE" and inc.blocked_reason is None and inc.decision == "inconclusive"
    assert inc.reasons  # the reasons and failures still reach the prompt


def test_reject_without_measured_cause_still_blocks_with_the_failed_gate():
    rec = _record("valid_judge_result_reject.json", "task-002")
    rec["judge_result"]["comparison"]["lost_attack_matches"] = []
    rec["judge_result"]["candidate_metrics"]["false_positives"] = 0
    r = parse_round_feedback(rec, _proposal([USER_EDIT]))
    assert "attack_retention" in r.blocked_reason


def test_a_bare_judge_result_is_accepted():
    judge = _load("judge_result/examples/valid_judge_result_reject.json")
    r = parse_round_feedback(judge, _proposal([USER_EDIT]))
    assert r.task_id == judge["task_id"] and r.status == "REJECT"


def test_missing_proposal_means_no_edits_and_nothing_blocked():
    r = parse_round_feedback(_record("valid_judge_result_reject.json", "task-002"))
    assert r.edits == () and build_feedback_context([r]).blocked == {}


@pytest.mark.parametrize("bad", [{}, {"task_id": "t", "decision": {"status": "MAYBE"}}, "text", None])
def test_unusable_feedback_raises_value_error(bad):
    with pytest.raises(ValueError):
        parse_round_feedback(bad)


def test_context_keeps_the_newest_rounds_and_dedupes_by_task():
    rounds = [parse_round_feedback(_record("valid_judge_result_reject.json", f"task-{n}",
                                           recorded_at=f"2026-12-0{n}T10:00:00Z"), _proposal([USER_EDIT]))
              for n in range(1, 6)]
    ctx = build_feedback_context(rounds + [rounds[0]], max_rounds=3)
    assert ctx.task_ids == ["task-3", "task-4", "task-5"]
    assert build_feedback_context(rounds, max_rounds=0).rounds == ()


def test_prompt_block_summarises_the_verdicts():
    rec = _record("valid_judge_result_reject.json", "task-002")
    ctx = build_feedback_context([parse_round_feedback(rec, _proposal([USER_EDIT]))])
    block = ctx.prompt_block()
    assert "task-002 [REJECT]" in block and "svc_inventory" in block
    assert "lost 1 attack detection" in block and "FORBIDDEN" in block
    assert "The candidate lost more attack detections than allowed." in block


def test_prompt_block_is_empty_without_feedback_and_has_no_ban_text_for_a_good_round():
    assert FeedbackContext().prompt_block() == ""
    rec = _record("valid_judge_result_pass.json", "task-001")
    rec["judge_result"]["candidate_metrics"]["false_positives"] = 0
    block = build_feedback_context([parse_round_feedback(rec, _proposal([USER_EDIT]))]).prompt_block()
    assert "[PASS]" in block and "FORBIDDEN" not in block


def test_prior_blue_edit_entries_fit_the_blue_input_contract(fixture_input):
    rec = _record("valid_judge_result_reject.json", "task-002")
    ctx = build_feedback_context([
        parse_round_feedback(rec, _proposal([USER_EDIT], "p-9")),
        parse_round_feedback(_record("valid_judge_result_inconclusive.json", "task-004",
                                     recorded_at="2026-12-02T10:00:00Z")),
    ])
    entries = ctx.prior_blue_edits()
    assert entries[0]["decision"] == "rejected" and entries[0]["proposal_id"] == "p-9"
    assert entries[1]["decision"] == "inconclusive" and entries[1]["proposal_id"] == "task-004"
    data = fixture_input("single_fp")
    data["prior_blue_edits"] = entries
    assert validation.validate_blue_input(data).ok


def test_bundles_skip_malformed_items_with_a_note():
    good = {"feedback_record": _record("valid_judge_result_reject.json", "task-002"),
            "blue_proposal": _proposal([USER_EDIT])}
    ctx = feedback_context_from_bundles([good, {"feedback_record": {"oops": 1}}, "junk"])
    assert ctx.task_ids == ["task-002"] and len(ctx.notes) == 2


def test_builders_do_not_mutate_their_inputs():
    rec = _record("valid_judge_result_reject.json", "task-002")
    proposal = _proposal([USER_EDIT])
    before = copy.deepcopy((rec, proposal))
    build_feedback_context([parse_round_feedback(rec, proposal)]).prompt_block()
    assert (rec, proposal) == before


def test_describe_edit_is_short_and_readable():
    text = describe_edit(_edit(("User", "equals", ["a"]), op="narrow_selection", target="sel"))
    assert text == "narrow_selection on sel: User equals ['a']"


def test_forbidden_edits_cover_every_round_even_those_cut_from_the_prompt():
    old_edit = _edit(("User", "equals", ["old_user_name"]))
    rounds = [parse_round_feedback(_record("valid_judge_result_reject.json", f"task-{n}",
                                           recorded_at=f"2026-12-0{n}T10:00:00Z"),
                                   _proposal([old_edit if n == 1 else USER_EDIT]))
              for n in range(1, 5)]
    ctx = build_feedback_context(rounds, max_rounds=2)
    assert ctx.task_ids == ["task-3", "task-4"]
    assert "task-1" in ctx.blocked_reason(old_edit)
