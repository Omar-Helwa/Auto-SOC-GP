"""Offline tests for the analysis metrics (no MongoDB)."""
from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import analysis_metrics as M  # noqa: E402


def _judge(fp_before=5, fp_after=0, tp=16, decision="PASS"):
    return {
        "baseline_metrics": {"true_positives": tp, "false_positives": fp_before, "true_negatives": 398 - fp_before,
                             "false_negatives": 146 - tp, "precision": 0.76, "recall": 0.11, "f1_score": 0.19},
        "candidate_metrics": {"true_positives": tp, "false_positives": fp_after, "true_negatives": 398 - fp_after,
                              "false_negatives": 146 - tp, "precision": 1.0, "recall": 0.11, "f1_score": 0.2},
        "comparison": {"false_positives_reduced": fp_before - fp_after, "attack_detections_lost": 0,
                       "attack_retention": 1.0, "f1_change": 0.01},
        "mandatory_gates": [{"gate_id": "attack_retention", "status": "passed"}],
        "decision": {"status": decision},
    }


STATES = ["created", "red_proposed", "telemetry_collected", "evidence_verified", "blue_proposed",
          "candidate_executed", "judged", "completed"]


def _round(states, tid="t1"):
    return {"round_id": tid, "state": "failed" if states[-1] == "failed" else "completed",
            "created_at": "2026-12-01T00:00:00+00:00", "closed_at": "2026-12-01T00:01:00+00:00",
            "config": {"detection": {"detection_id": "d1"}, "dataset": {"evaluation_set_id": "e"}},
            "transitions": [{"sequence": i, "to_state": s, "at": f"2026-12-01T00:00:{i * 5:02d}+00:00",
                             "detail": "boom" if s == "failed" else ""} for i, s in enumerate(states)]}


AUDIT_LLM = [{"event_type": "round_opened", "versions": {"model_id": "m", "red_prompt": "r1", "blue_prompt": "b1"}},
             {"event_type": "component_call_completed", "detail": "Blue proposal by llm:m"}]


def test_completed_round_metrics():
    row = M.build_round_row(_round(STATES), audits=AUDIT_LLM, judge=_judge(),
                            red={"scenario": {"family": "admin_automation",
                                              "workflow_steps": [{"action": "script_execution"}]}},
                            blue={"edits": [{"operation": "add_exclusion", "conditions": [
                                {"field": "Path", "modifier": "equals", "values": ["a", "b"]}]}]},
                            candidate={"validation": {"status": "passed"}})
    assert row["decision"] == "PASS" and row["success"] is True
    assert abs(row["fpr_before"] - 5 / 398) < 1e-12 and row["fpr_after"] == 0
    assert row["fp_reduction_pct"] == 1.0
    assert row["proposer"] == "llm:m" and row["model_id"] == "m"
    assert row["exact_path_values"] == 2 and row["candidate_triggers"] is True
    assert row["latency_red_s"] == 5.0 and row["latency_total_s"] == 60.0
    assert row["failed_step"] is None


def test_noop_pass_is_not_success_and_failed_step():
    row = M.build_round_row(_round(STATES), audits=AUDIT_LLM, judge=_judge(fp_before=3, fp_after=3))
    assert row["decision"] == "PASS" and row["success"] is False
    row = M.build_round_row(_round(["created", "red_proposed", "failed"]), audits=AUDIT_LLM,
                            error={"category": "dependency", "message": "model gateway unavailable: Groq (HTTP 403)"})
    assert row["failed_step"] == "telemetry"
    row = M.build_round_row(_round(["created", "failed"]), audits=AUDIT_LLM,
                            error={"category": "validation", "message": "could not parse model output"})
    assert row["failed_step"] == "red" and row["failure_cause"] == "model"


def test_aggregate_and_entropy():
    rows = [M.build_round_row(_round(STATES, f"t{i}"), audits=AUDIT_LLM, judge=_judge(fp_after=i % 2),
                              red={"scenario": {"family": f, "workflow_steps": []}})
            for i, f in enumerate(["admin_automation", "it_maintenance", "admin_automation", "developer_activity"])]
    (agg,) = M.aggregate(rows, ["model_id"])
    assert agg["n_judged"] == 4 and agg["success_rate"] == 1.0
    assert agg["success_rate_ci_low"] < 1.0 and agg["success_rate_ci_high"] == 1.0
    assert agg["red_family_entropy_bits"] == 1.5
    assert M.shannon_entropy({"a": 4}) == 0.0
    assert abs(M.mcc(10, 0, 10, 0) - 1.0) < 1e-12


def test_paper_comparison_has_every_reference():
    (agg,) = M.aggregate([M.build_round_row(_round(STATES), audits=AUDIT_LLM, judge=_judge())], ["model_id"])
    rows = M.paper_comparison(agg)
    assert len(rows) == len(M.PAPER_REFERENCES)
    assert all(m in M.METRIC_BY_ID or m in ("tp_after", "fp_after")
               for ref in M.PAPER_REFERENCES for m in ref["autosoc_metric"])
