"""Pure metric functions and metric/paper catalogues for AutoSOC round analysis.

No I/O and no MongoDB access: everything here takes plain dicts and returns
plain dicts/lists, so a GUI can import it directly. ``analyze_rounds.py``
loads the data and calls these functions.

Metric names follow Section 4.2 of the AutoSOC report; ``PAPER_REFERENCES``
maps the metrics reported in Table 1 to the closest AutoSOC measurement.
"""
from __future__ import annotations

import math
import re
import statistics
from collections import Counter, defaultdict
from datetime import datetime, timezone
from typing import Any, Iterable, Mapping

SCHEMA_VERSION = "autosoc-analysis@2"

# Last state reached before "failed" -> the step that failed.
NEXT_STEP = {
    "created": "red",
    "red_proposed": "telemetry",
    "telemetry_collected": "evidence_verification",
    "evidence_verified": "blue",
    "blue_proposed": "candidate_execution",
    "candidate_executed": "judge",
    "judged": "feedback",
}
# Transition target state -> step that produced it (for latency).
STEP_OF_STATE = {
    "red_proposed": "red",
    "telemetry_collected": "telemetry",
    "evidence_verified": "evidence",
    "blue_proposed": "blue",
    "candidate_executed": "candidate",
    "judged": "judge",
    "completed": "feedback",
}
LATENCY_STEPS = ["red", "telemetry", "evidence", "blue", "candidate", "judge", "feedback"]
# Fields that are lab-capture artefacts (one host, one user) if used in an exclusion.
ARTEFACT_FIELDS = {"computer", "computername", "dest", "host", "userid", "user_id", "user"}
EXACT_PATH_FIELDS = {"path", "image", "scriptpath", "sourceimage", "parentimage"}
# Failures caused by the operator or infrastructure, not by the model's output.
NON_MODEL_FAILURE_REASONS = {"approval_rejected"}
NON_MODEL_FAILURE_CATEGORIES = {"dependency"}
# Wording of the deterministic proposer's justification; used only for older
# rounds whose audit records predate the "Blue proposal by ..." detail.
DETERMINISTIC_MARKER = "Built from the observed fields of the reviewed events"
EXCLUDED_PROPOSERS = {"deterministic", "mock"}


# --------------------------------------------------------------------------- catalogue
# One entry per column a GUI may show. "level": round | aggregate.
# "direction": +1 higher is better, -1 lower is better, 0 descriptive.
METRIC_DEFINITIONS: list[dict[str, Any]] = [
    {"id": "decision", "label": "Judge decision", "level": "round", "unit": "", "direction": 0,
     "definition": "PASS / REJECT / INCONCLUSIVE from the deterministic Judge."},
    {"id": "success", "label": "Successful tuning", "level": "round", "unit": "bool", "direction": 1,
     "definition": "PASS and false_positives_reduced > 0. The Judge has no 'FP must go down' gate, "
                   "so a no-op edit can PASS."},
    {"id": "failed_step", "label": "Failed step", "level": "round", "unit": "", "direction": 0,
     "definition": "Pipeline step that failed: red, telemetry, evidence_verification, blue, "
                   "candidate_execution, judge, feedback."},
    {"id": "failure_cause", "label": "Failure cause", "level": "round", "unit": "", "direction": 0,
     "definition": "model (bad/unsafe/unparseable output), provider (API error), operator "
                   "(approval refused), platform (Splunk/evidence) or internal."},
    {"id": "fpr_before", "label": "FPR before", "level": "round", "unit": "ratio", "direction": -1,
     "definition": "FP/(FP+TN) of the baseline rule on the frozen evaluation set (report §4.2.1)."},
    {"id": "fpr_after", "label": "FPR after", "level": "round", "unit": "ratio", "direction": -1,
     "definition": "FP/(FP+TN) of the candidate rule."},
    {"id": "fpr_delta", "label": "ΔFPR", "level": "round", "unit": "ratio", "direction": -1,
     "definition": "fpr_after - fpr_before."},
    {"id": "fp_reduced", "label": "FPs removed", "level": "round", "unit": "count", "direction": 1,
     "definition": "Judge comparison.false_positives_reduced."},
    {"id": "fp_reduction_pct", "label": "FP reduction", "level": "round", "unit": "ratio", "direction": 1,
     "definition": "fp_reduced / FP_before (RuleForge-style 'FP reduction')."},
    {"id": "attack_retention", "label": "Attack retention", "level": "round", "unit": "ratio", "direction": 1,
     "definition": "Share of baseline attack matches the candidate still matches (Judge gate)."},
    {"id": "recall_after", "label": "Recall (TPR) after", "level": "round", "unit": "ratio", "direction": 1,
     "definition": "TP/(TP+FN) of the candidate over all attack events in the set."},
    {"id": "precision_after", "label": "Precision after", "level": "round", "unit": "ratio", "direction": 1,
     "definition": "TP/(TP+FP) of the candidate."},
    {"id": "f1_after", "label": "F1 after", "level": "round", "unit": "ratio", "direction": 1,
     "definition": "Harmonic mean of precision and recall of the candidate."},
    {"id": "delta_f1", "label": "ΔF1", "level": "round", "unit": "ratio", "direction": 1,
     "definition": "F1 after - F1 before."},
    {"id": "mcc_after", "label": "MCC after", "level": "round", "unit": "ratio", "direction": 1,
     "definition": "Matthews correlation coefficient of the candidate (AMIDES)."},
    {"id": "delta_mcc", "label": "ΔMCC", "level": "round", "unit": "ratio", "direction": 1,
     "definition": "MCC after - MCC before."},
    {"id": "candidate_triggers", "label": "Candidate triggers", "level": "round", "unit": "bool",
     "direction": 1, "definition": "Candidate matches at least one attack event (TP_after > 0)."},
    {"id": "candidate_no_match", "label": "No-match candidate", "level": "round", "unit": "bool",
     "direction": -1, "definition": "Candidate matches no event at all (RuleForge 'no-match rules')."},
    {"id": "latency_red_s", "label": "Red latency", "level": "round", "unit": "s", "direction": -1,
     "definition": "Model time for the Red step (includes Red's own retries)."},
    {"id": "latency_blue_s", "label": "Blue latency", "level": "round", "unit": "s", "direction": -1,
     "definition": "Model time for the Blue step (includes LLM retries and fallback)."},
    {"id": "latency_total_s", "label": "Time to decision", "level": "round", "unit": "s", "direction": -1,
     "definition": "Round open to close. Includes operator typing in interactive approval mode; "
                   "only comparable across rounds with approval_mode=grant."},
    {"id": "red_tokens", "label": "Red tokens", "level": "round", "unit": "tokens", "direction": -1,
     "definition": "Not recorded yet (gateway returns usage in response.meta; Red drops it)."},
    {"id": "blue_tokens", "label": "Blue tokens", "level": "round", "unit": "tokens", "direction": -1,
     "definition": "Not recorded yet (gateway returns usage in response.meta; Blue drops it)."},
    # aggregates
    {"id": "completion_rate", "label": "Completion rate", "level": "aggregate", "unit": "ratio",
     "direction": 1, "definition": "Judged rounds / all rounds."},
    {"id": "pass_rate", "label": "PASS rate", "level": "aggregate", "unit": "ratio", "direction": 1,
     "definition": "PASS / judged rounds."},
    {"id": "success_rate", "label": "Success (mitigation) rate", "level": "aggregate", "unit": "ratio",
     "direction": 1, "definition": "Successful tuning / judged rounds (≈ mitigation / defense rate)."},
    {"id": "valid_proposal_rate", "label": "Valid-proposal (syntax pass) rate", "level": "aggregate",
     "unit": "ratio", "direction": 1,
     "definition": "Blue proposals whose candidate passed schema, scope, compile and permission "
                   "checks / Blue proposals that reached validation. Operator/provider failures "
                   "are left out of the denominator."},
    {"id": "trigger_rate", "label": "Trigger rate", "level": "aggregate", "unit": "ratio", "direction": 1,
     "definition": "Judged candidates that still match ≥1 attack event (RuleAutoPilot trigger rate)."},
    {"id": "no_match_rate", "label": "No-match rate", "level": "aggregate", "unit": "ratio", "direction": -1,
     "definition": "Judged candidates matching no event."},
    {"id": "red_valid_rate", "label": "Red valid-scenario rate", "level": "aggregate", "unit": "ratio",
     "direction": 1, "definition": "Rounds whose Red step produced a validated benign scenario / "
                                    "rounds where Red ran."},
    {"id": "fallback_rate", "label": "Blue fallback rate", "level": "aggregate", "unit": "ratio",
     "direction": -1, "definition": "Rounds where Blue fell back to the deterministic proposer."},
    {"id": "artefact_edit_rate", "label": "Artefact-field edit rate", "level": "aggregate", "unit": "ratio",
     "direction": -1, "definition": "Proposals excluding on host/user fields (lab artefacts)."},
    {"id": "exact_path_rate", "label": "Exact-path edit rate", "level": "aggregate", "unit": "ratio",
     "direction": -1, "definition": "Proposals with 'equals' on a path field (overfitting signal)."},
    {"id": "edit_consistency", "label": "Edit consistency", "level": "aggregate", "unit": "ratio",
     "direction": 0, "definition": "Share of proposals in the group whose edit signature equals the "
                                   "most common one (stability across repeated runs)."},
    {"id": "red_family_entropy_bits", "label": "Red family entropy H", "level": "aggregate", "unit": "bits",
     "direction": 1, "definition": "Shannon entropy of Red scenario.family (report §4.2.2; the report "
                                   "defines H over ATT&CK tactics, AutoSOC's Red proposes benign families)."},
    {"id": "red_action_entropy_bits", "label": "Red action entropy H", "level": "aggregate", "unit": "bits",
     "direction": 1, "definition": "Shannon entropy of Red workflow_steps[].action."},
]
METRIC_BY_ID = {m["id"]: m for m in METRIC_DEFINITIONS}

# Table 1 of the report -> closest AutoSOC metric. "reported" is copied from Table 1.
PAPER_REFERENCES: list[dict[str, Any]] = [
    {"paper": "RuleAutoPilot [13]", "paper_metric": "Benign FPR", "reported": "0.128% → 0.006%",
     "autosoc_metric": ["fpr_before", "fpr_after"], "comparability": "same kind",
     "note": "Same model (gpt-oss-120b). Theirs is Suricata on network flows; ours is Splunk SPL on 4104 events."},
    {"paper": "RuleAutoPilot [13]", "paper_metric": "Syntax pass", "reported": "85.3%",
     "autosoc_metric": ["valid_proposal_rate"], "comparability": "same kind",
     "note": "Ours also checks scope and edit permissions, so it is stricter than syntax alone."},
    {"paper": "RuleAutoPilot [13]", "paper_metric": "Trigger rate", "reported": "81.1%",
     "autosoc_metric": ["trigger_rate"], "comparability": "analogous",
     "note": "Ours tunes an existing rule, so triggering is mostly inherited from the baseline."},
    {"paper": "RuleAutoPilot [13]", "paper_metric": "F1", "reported": "0.54 (gpt-oss-120b)",
     "autosoc_metric": ["f1_after", "delta_f1"], "comparability": "different target",
     "note": "Their F1 is flow alignment against ET Open rules, not detection F1 on labelled events."},
    {"paper": "RuleAutoPilot [13]", "paper_metric": "Token billed cost", "reported": "40–52× cheaper",
     "autosoc_metric": ["red_tokens", "blue_tokens"], "comparability": "not recorded",
     "note": "Needs Red/Blue to keep response.meta usage."},
    {"paper": "RuleForge", "paper_metric": "FP reduction", "reported": "67%",
     "autosoc_metric": ["fp_reduction_pct"], "comparability": "same kind", "note": ""},
    {"paper": "RuleForge", "paper_metric": "No-match rules", "reported": "71% reduction",
     "autosoc_metric": ["no_match_rate"], "comparability": "analogous", "note": ""},
    {"paper": "GenTI [22]", "paper_metric": "FPR", "reported": "8.5% → 2.3%",
     "autosoc_metric": ["fpr_before", "fpr_after"], "comparability": "same kind",
     "note": "GenTI generates rules with a fine-tuned model; ours edits existing rules."},
    {"paper": "Verification-Guided Synthesis [17]", "paper_metric": "Observed FPR / compilation pass",
     "reported": "0.0% FPR; 81.5% detection",
     "autosoc_metric": ["fpr_after", "valid_proposal_rate", "recall_after"], "comparability": "same kind",
     "note": "Also deterministic verification, like the AutoSOC Judge."},
    {"paper": "EvoSIEM [18]", "paper_metric": "Syntax validity", "reported": "85%",
     "autosoc_metric": ["valid_proposal_rate"], "comparability": "same kind", "note": ""},
    {"paper": "RuleXploit [24]", "paper_metric": "Syntax pass / execution effectiveness",
     "reported": "100% / 76.67%", "autosoc_metric": ["valid_proposal_rate", "success_rate"],
     "comparability": "analogous", "note": ""},
    {"paper": "AMIDES [12]", "paper_metric": "Precision / Recall / F1 / MCC / FPR",
     "reported": "70% evasions detected, 0 FP",
     "autosoc_metric": ["precision_after", "recall_after", "f1_after", "mcc_after", "fpr_after"],
     "comparability": "same kind", "note": "74.4M benign events vs our 398."},
    {"paper": "RulePilot [16]", "paper_metric": "P/R/F1", "reported": "varies by tactic",
     "autosoc_metric": ["precision_after", "recall_after", "f1_after"], "comparability": "same kind",
     "note": ""},
    {"paper": "RuleGenie [10]", "paper_metric": "Precision / Recall", "reported": "65% P, >90% R (GPT-4o)",
     "autosoc_metric": ["precision_after", "recall_after"], "comparability": "different target",
     "note": "Theirs measures redundancy detection between rules."},
    {"paper": "GenAI Cyber Offense-Defense [11]", "paper_metric": "Red entropy H", "reported": "1.0 → 2.7",
     "autosoc_metric": ["red_family_entropy_bits", "red_action_entropy_bits"], "comparability": "analogous",
     "note": "Theirs is over ATT&CK tactics of attacks; ours over benign scenario families (max log2 3 ≈ 1.58) "
             "and actions (max log2 4 = 2)."},
    {"paper": "GenAI Cyber Offense-Defense [11]", "paper_metric": "Detection latency", "reported": "5.4 s → 1.2 s",
     "autosoc_metric": ["latency_red_s", "latency_blue_s", "latency_total_s"], "comparability": "analogous",
     "note": "Ours is proposal latency, not alert latency."},
    {"paper": "GenAI Cyber Offense-Defense [11]", "paper_metric": "Mitigation rate", "reported": "ASR 72% → 5%",
     "autosoc_metric": ["success_rate"], "comparability": "analogous", "note": ""},
    {"paper": "ACEA [4]", "paper_metric": "Defense rate; variance across runs", "reported": "wide variance",
     "autosoc_metric": ["success_rate", "edit_consistency"], "comparability": "analogous",
     "note": "Motivates N repeats per rule with mean ± sd and Wilson intervals."},
    {"paper": "Evaluating LLM Rules [21]", "paper_metric": "TP, FP, token cost, brittleness",
     "reported": "near-zero FP", "autosoc_metric": ["tp_after", "fp_after"], "comparability": "partial",
     "note": "Brittleness (mutation testing) and cost are not measured."},
    {"paper": "MCP Red Teaming [23]", "paper_metric": "Time to objective / tool-call pass rate",
     "reported": "qualitative", "autosoc_metric": ["latency_total_s", "red_valid_rate"],
     "comparability": "analogous", "note": ""},
]


# --------------------------------------------------------------------------- small helpers
def ts(value) -> datetime | None:
    if not value:
        return None
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    return datetime.fromisoformat(str(value).replace("Z", "+00:00"))


def ratio(num, den):
    return None if not den else num / den


def mean_sd(values: Iterable) -> tuple[float | None, float | None, int]:
    vals = [float(v) for v in values if v is not None and not (isinstance(v, float) and math.isnan(v))]
    if not vals:
        return None, None, 0
    return statistics.fmean(vals), (statistics.stdev(vals) if len(vals) > 1 else 0.0), len(vals)


def wilson(successes: int, n: int, z: float = 1.96) -> tuple[float | None, float | None]:
    """95% Wilson score interval for a proportion."""
    if not n:
        return None, None
    p = successes / n
    den = 1 + z * z / n
    centre = (p + z * z / (2 * n)) / den
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / den
    return max(0.0, centre - half), min(1.0, centre + half)


def shannon_entropy(counts: Mapping[str, int]) -> float:
    total = sum(counts.values())
    if not total:
        return 0.0
    h = -sum((c / total) * math.log2(c / total) for c in counts.values() if c)
    return max(0.0, h) + 0.0  # avoid "-0.0"


def mcc(tp, fp, tn, fn) -> float | None:
    if None in (tp, fp, tn, fn):
        return None
    den = math.sqrt((tp + fp) * (tp + fn) * (tn + fp) * (tn + fn))
    return None if not den else (tp * tn - fp * fn) / den


# --------------------------------------------------------------------------- per round
def _proposer(audits, blue, model_id) -> tuple[str | None, str | None]:
    if model_id and str(model_id).startswith("mock"):
        return "mock", None
    for a in audits:
        detail = a.get("detail") or ""
        m = re.match(r"Blue proposal by (the deterministic fallback|\S+)(.*)", detail, re.S)
        if m:
            if m.group(1).startswith("the deterministic"):
                return "deterministic", m.group(2).strip()[:300]
            return m.group(1), None
        if detail.startswith("Blue produced no accepted proposal"):
            return "none", detail[:300]
    if blue:
        if DETERMINISTIC_MARKER in (blue.get("justification") or ""):
            return "deterministic", "inferred from justification text (no proposer audit detail)"
        return "unknown", None
    return None, None


def _edit_summary(blue) -> dict:
    if not blue:
        return {}
    fields, modifiers, signature, exact_paths, artefact = [], [], [], 0, False
    for edit in blue.get("edits", []):
        for cond in edit.get("conditions", []):
            field, mod = str(cond.get("field", "")), str(cond.get("modifier", ""))
            values = sorted(str(v) for v in cond.get("values", []))
            fields.append(field)
            modifiers.append(mod)
            signature.append(f"{edit.get('operation')}:{field}:{mod}:{'|'.join(values)}")
            if field.lower() in ARTEFACT_FIELDS:
                artefact = True
            if mod == "equals" and field.lower() in EXACT_PATH_FIELDS:
                exact_paths += len(values)
    return {
        "edit_count": len(blue.get("edits", [])),
        "edit_fields": ";".join(sorted(set(fields))),
        "edit_modifiers": ";".join(sorted(set(modifiers))),
        "edit_signature": " && ".join(sorted(signature)),
        "exact_path_values": exact_paths,
        "artefact_field_used": artefact,
    }


def _failure_cause(row, error) -> str | None:
    if row["state"] != "failed":
        return None
    category = (error or {}).get("category")
    reason = ((error or {}).get("details") or {}).get("reason")
    message = ((error or {}).get("message") or row.get("failure_detail") or "").lower()
    if reason in NON_MODEL_FAILURE_REASONS or "not approved" in message:
        return "operator"
    if category in NON_MODEL_FAILURE_CATEGORIES or "model gateway" in message or "http 4" in message \
            or "http 5" in message:
        return "provider" if "model" in message or "groq" in message or "xai" in message else "platform"
    if "blue_input" in message or "blue context" in message or "contract validation" in message:
        return "platform"  # evidence/context the Platform built, not the model's output
    if row["failed_step"] in ("red", "blue") and (
            "parse" in message or "out of scope" in message or "unsafe" in message
            or "validation" in (category or "")):
        return "model"
    if row["failed_step"] in ("telemetry", "evidence_verification", "candidate_execution"):
        return "platform"
    return category or "internal"


ROUND_COLUMNS = [
    "task_id", "created_at", "state", "decision", "success", "failed_step", "failure_cause",
    "failure_detail", "evaluation_set", "detection_id", "detection_name", "rule_version",
    "model_id", "red_prompt", "blue_prompt", "proposer", "blue_fallback_reason", "approval_mode",
    "red_family", "red_actions", "candidate_valid", "edit_count", "edit_fields", "edit_modifiers",
    "edit_signature", "exact_path_values", "artefact_field_used", "failed_gates",
    "attack_events_matched_baseline", "low_attack_support",
    "tp_before", "fp_before", "tn_before", "fn_before",
    "tp_after", "fp_after", "tn_after", "fn_after",
    "fpr_before", "fpr_after", "fpr_delta", "fp_reduced", "fp_reduction_pct",
    "attack_detections_lost", "attack_retention",
    "precision_before", "precision_after", "recall_before", "recall_after",
    "f1_before", "f1_after", "delta_f1", "mcc_before", "mcc_after", "delta_mcc",
    "candidate_triggers", "candidate_no_match", "red_tokens", "blue_tokens",
] + [f"latency_{s}_s" for s in LATENCY_STEPS] + ["latency_total_s"]


def build_round_row(rnd, *, request=None, audits=(), red=None, blue=None, candidate=None,
                    judge=None, error=None, names=None, approval_mode=None) -> dict:
    """One flat, JSON-serialisable row per round (keys = ROUND_COLUMNS)."""
    names = names or {}
    row: dict[str, Any] = {c: None for c in ROUND_COLUMNS}
    cfg = rnd.get("config") or request or {}
    det = cfg.get("detection", {})
    transitions = sorted(rnd.get("transitions", []), key=lambda t: t.get("sequence", 0))
    states = [t.get("to_state") for t in transitions]
    audits = list(audits)
    opened = next((a for a in audits if a.get("event_type") == "round_opened"), None)
    versions = (opened or (audits[0] if audits else {})).get("versions", {}) or {}
    scenario = (red or {}).get("scenario") or {}

    row.update(
        task_id=rnd.get("round_id") or str(rnd.get("_id")),
        created_at=rnd.get("created_at"),
        state=rnd.get("state"),
        evaluation_set=cfg.get("dataset", {}).get("evaluation_set_id") or versions.get("evaluation_set_id"),
        detection_id=det.get("detection_id"),
        detection_name=names.get(det.get("detection_id"), ""),
        rule_version=det.get("rule_version"),
        model_id=versions.get("model_id"),
        red_prompt=versions.get("red_prompt") or (red or {}).get("prompt_version"),
        blue_prompt=versions.get("blue_prompt") or (blue or {}).get("prompt_version"),
        red_family=scenario.get("family"),
        red_actions=";".join(s.get("action", "") for s in scenario.get("workflow_steps", []) or []) or None,
        approval_mode=approval_mode,
    )

    if rnd.get("state") == "failed":
        before_fail = [s for s in states if s != "failed"]
        row["failed_step"] = NEXT_STEP.get(before_fail[-1] if before_fail else "created", "unknown")
        fail = next((t for t in reversed(transitions) if t.get("to_state") == "failed"), {})
        row["failure_detail"] = (fail.get("detail") or (error or {}).get("message") or "")[:300]

    row["proposer"], row["blue_fallback_reason"] = _proposer(audits, blue, row["model_id"])
    row.update(_edit_summary(blue))
    if candidate:
        row["candidate_valid"] = (candidate.get("validation") or {}).get("status") == "passed"

    prev = ts(transitions[0].get("at")) if transitions else None
    for t in transitions[1:]:
        at, step = ts(t.get("at")), STEP_OF_STATE.get(t.get("to_state"))
        if step and prev and at:
            row[f"latency_{step}_s"] = round((at - prev).total_seconds(), 3)
        prev = at or prev
    start, end = ts(rnd.get("created_at")), ts(rnd.get("closed_at") or rnd.get("updated_at"))
    if start and end:
        row["latency_total_s"] = round((end - start).total_seconds(), 3)

    if judge:
        b, c = judge.get("baseline_metrics", {}), judge.get("candidate_metrics", {})
        comp = judge.get("comparison", {})
        decision = (judge.get("decision") or {}).get("status")
        fpr_b = ratio(b.get("false_positives", 0), b.get("false_positives", 0) + b.get("true_negatives", 0))
        fpr_a = ratio(c.get("false_positives", 0), c.get("false_positives", 0) + c.get("true_negatives", 0))
        fp_red = comp.get("false_positives_reduced")
        mcc_b = mcc(b.get("true_positives"), b.get("false_positives"), b.get("true_negatives"), b.get("false_negatives"))
        mcc_a = mcc(c.get("true_positives"), c.get("false_positives"), c.get("true_negatives"), c.get("false_negatives"))
        row.update(
            decision=decision,
            success=bool(decision == "PASS" and (fp_red or 0) > 0),
            failed_gates=";".join(g.get("gate_id", "") for g in judge.get("mandatory_gates", [])
                                  if g.get("status") != "passed") or None,
            attack_events_matched_baseline=b.get("true_positives"),
            low_attack_support=(b.get("true_positives") or 0) <= 1,
            tp_before=b.get("true_positives"), fp_before=b.get("false_positives"),
            tn_before=b.get("true_negatives"), fn_before=b.get("false_negatives"),
            tp_after=c.get("true_positives"), fp_after=c.get("false_positives"),
            tn_after=c.get("true_negatives"), fn_after=c.get("false_negatives"),
            fpr_before=fpr_b, fpr_after=fpr_a,
            fpr_delta=None if fpr_b is None or fpr_a is None else fpr_a - fpr_b,
            fp_reduced=fp_red,
            fp_reduction_pct=ratio(fp_red or 0, b.get("false_positives")),
            attack_detections_lost=comp.get("attack_detections_lost"),
            attack_retention=comp.get("attack_retention"),
            precision_before=b.get("precision"), precision_after=c.get("precision"),
            recall_before=b.get("recall"), recall_after=c.get("recall"),
            f1_before=b.get("f1_score"), f1_after=c.get("f1_score"),
            delta_f1=comp.get("f1_change", (c.get("f1_score") or 0) - (b.get("f1_score") or 0)),
            mcc_before=mcc_b, mcc_after=mcc_a,
            delta_mcc=None if mcc_a is None or mcc_b is None else mcc_a - mcc_b,
            candidate_triggers=(c.get("true_positives") or 0) > 0,
            candidate_no_match=((c.get("true_positives") or 0) + (c.get("false_positives") or 0)) == 0,
        )
        if row["state"] == "failed" and row["failed_step"] is None:
            row["failed_step"] = "feedback"
    row["failure_cause"] = _failure_cause(row, error)
    return row


# --------------------------------------------------------------------------- aggregates
AGG_MEAN_METRICS = ["fpr_before", "fpr_after", "fpr_delta", "fp_reduced", "fp_reduction_pct",
                    "attack_retention", "precision_after", "recall_after", "f1_after", "delta_f1",
                    "mcc_after", "delta_mcc", "latency_red_s", "latency_blue_s", "latency_total_s"]


def _rate(rec, name, hits, n):
    rec[name] = ratio(hits, n)
    rec[f"{name}_ci_low"], rec[f"{name}_ci_high"] = wilson(hits, n)
    rec[f"{name}_n"] = n


def aggregate(rows: list[dict], keys: list[str]) -> list[dict]:
    """Group rows by ``keys``; rates come with 95% Wilson intervals, metrics with mean/sd/n."""
    groups: dict[tuple, list[dict]] = defaultdict(list)
    for r in rows:
        groups[tuple(r.get(k) for k in keys)].append(r)
    out = []
    for key, rs in sorted(groups.items(), key=lambda kv: tuple(str(x) for x in kv[0])):
        judged = [r for r in rs if r.get("decision")]
        red_ran = [r for r in rs if r.get("failure_cause") not in ("provider", "operator")
                   or r.get("failed_step") != "red"]
        proposals = [r for r in rs if r.get("proposer") not in (None, "none")
                     and r.get("failure_cause") not in ("operator", "provider")]
        sigs = Counter(r["edit_signature"] for r in proposals if r.get("edit_signature"))
        rec: dict[str, Any] = dict(zip(keys, key))
        rec["n_rounds"], rec["n_judged"] = len(rs), len(judged)
        _rate(rec, "completion_rate", len(judged), len(rs))
        _rate(rec, "pass_rate", sum(r["decision"] == "PASS" for r in judged), len(judged))
        _rate(rec, "success_rate", sum(bool(r.get("success")) for r in judged), len(judged))
        _rate(rec, "valid_proposal_rate", sum(bool(r.get("candidate_valid")) for r in proposals), len(proposals))
        _rate(rec, "trigger_rate", sum(bool(r.get("candidate_triggers")) for r in judged), len(judged))
        _rate(rec, "no_match_rate", sum(bool(r.get("candidate_no_match")) for r in judged), len(judged))
        _rate(rec, "red_valid_rate", sum(bool(r.get("red_family")) for r in red_ran), len(red_ran))
        _rate(rec, "artefact_edit_rate", sum(bool(r.get("artefact_field_used")) for r in proposals), len(proposals))
        _rate(rec, "exact_path_rate", sum((r.get("exact_path_values") or 0) > 0 for r in proposals), len(proposals))
        rec["edit_consistency"] = ratio(sigs.most_common(1)[0][1], sum(sigs.values())) if sigs else None
        rec["red_family_entropy_bits"] = round(shannon_entropy(Counter(
            r["red_family"] for r in rs if r.get("red_family"))), 4)
        rec["red_action_entropy_bits"] = round(shannon_entropy(Counter(
            a for r in rs for a in (r.get("red_actions") or "").split(";") if a)), 4)
        for m in AGG_MEAN_METRICS:
            rec[f"{m}_mean"], rec[f"{m}_sd"], rec[f"{m}_n"] = mean_sd(r.get(m) for r in judged)
        out.append(rec)
    return out


def fallback_rates(rows: list[dict], keys: list[str]) -> dict[tuple, dict]:
    """Blue fallback rate over *all* rounds (aggregates exclude fallback rounds by design)."""
    groups: dict[tuple, list] = defaultdict(list)
    for r in rows:
        if r.get("proposer") not in (None, "none", "mock"):
            groups[tuple(r.get(k) for k in keys)].append(r)
    out = {}
    for k, rs in groups.items():
        rec: dict[str, Any] = {}
        _rate(rec, "fallback_rate", sum(r["proposer"] == "deterministic" for r in rs), len(rs))
        out[k] = rec
    return out


def red_entropy(rows: list[dict], keys: list[str], n_families: int = 3, n_actions: int = 4) -> list[dict]:
    fam: dict[tuple, Counter] = defaultdict(Counter)
    act: dict[tuple, Counter] = defaultdict(Counter)
    for r in rows:
        if r.get("red_family"):
            k = tuple(r.get(x) for x in keys)
            fam[k][r["red_family"]] += 1
            for a in (r.get("red_actions") or "").split(";"):
                if a:
                    act[k][a] += 1
    out = []
    for k in sorted(fam, key=lambda x: tuple(map(str, x))):
        hf, ha = shannon_entropy(fam[k]), shannon_entropy(act[k])
        rec = dict(zip(keys, k))
        rec.update(
            n=sum(fam[k].values()), distinct_families=len(fam[k]),
            family_entropy_bits=round(hf, 4),
            family_entropy_normalised=round(hf / math.log2(n_families), 4) if n_families > 1 else None,
            families=";".join(f"{f}:{c}" for f, c in fam[k].most_common()),
            action_entropy_bits=round(ha, 4),
            action_entropy_normalised=round(ha / math.log2(n_actions), 4) if n_actions > 1 else None,
            actions=";".join(f"{f}:{c}" for f, c in act[k].most_common()),
        )
        out.append(rec)
    return out


def failure_breakdown(rows: list[dict]) -> list[dict]:
    c = Counter((r.get("model_id"), r.get("failed_step") or "none", r.get("failure_cause") or "",
                 r.get("proposer") or "") for r in rows)
    return [{"model_id": m, "failed_step": s, "failure_cause": fc, "proposer": p, "n": n}
            for (m, s, fc, p), n in sorted(c.items(), key=lambda kv: tuple(map(str, kv[0])))]


def flagged_rounds(rows: list[dict]) -> list[dict]:
    out = []
    for r in rows:
        reasons = []
        if r.get("artefact_field_used"):
            reasons.append("artefact field (host/user) in exclusion")
        if (r.get("exact_path_values") or 0) > 0:
            reasons.append(f"{r['exact_path_values']} exact path value(s)")
        if r.get("low_attack_support"):
            reasons.append("≤1 attack event matched by baseline")
        if r.get("decision") == "PASS" and not r.get("success"):
            reasons.append("PASS without FP reduction (no-op edit)")
        if r.get("proposer") == "deterministic":
            reasons.append("deterministic fallback")
        if reasons:
            out.append({"task_id": r["task_id"], "detection_name": r.get("detection_name"),
                        "model_id": r.get("model_id"), "proposer": r.get("proposer"),
                        "decision": r.get("decision"), "fp_reduced": r.get("fp_reduced"),
                        "reasons": "; ".join(reasons)})
    return out


def paper_comparison(model_summary: Mapping[str, Any] | None) -> list[dict]:
    """Table 1 rows next to the AutoSOC value(s) from one pooled model summary."""
    out = []
    for ref in PAPER_REFERENCES:
        values = []
        for m in ref["autosoc_metric"]:
            if model_summary is None:
                values.append(f"{m}: –")
                continue
            if f"{m}_mean" in model_summary:
                mean, sd = model_summary.get(f"{m}_mean"), model_summary.get(f"{m}_sd")
                values.append(f"{m}: {mean:.4g} ± {sd:.2g}" if mean is not None else f"{m}: –")
            elif m in model_summary and model_summary[m] is not None:
                v = model_summary[m]
                lo, hi = model_summary.get(f"{m}_ci_low"), model_summary.get(f"{m}_ci_high")
                ci = f" [{lo:.2f}, {hi:.2f}]" if lo is not None else ""
                values.append(f"{m}: {v:.4g}{ci}" if isinstance(v, float) else f"{m}: {v}")
            else:
                values.append(f"{m}: not recorded" if m.endswith("_tokens") else f"{m}: –")
        out.append({**{k: ref[k] for k in ("paper", "paper_metric", "reported", "comparability", "note")},
                    "autosoc_metric": ";".join(ref["autosoc_metric"]), "autosoc_value": "; ".join(values)})
    return out
