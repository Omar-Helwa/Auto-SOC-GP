"""Feedback from earlier rounds: what the judge said about Blue's previous edits.

Everything here is a PURE function of its inputs (no I/O, no clock, no model),
so it can be unit-tested exactly.

Input: for each earlier round, the orchestrator's ``feedback_record`` (it embeds
the canonical ``judge_result``) and, when available, the ``blue_proposal`` of
that round (to know which edits were tried). Output: a ``FeedbackContext`` that

* summarises the verdicts in a few plain lines for the prompt, and
* knows which edits must not be proposed again: an edit whose round was rejected
  because it lost attack detections, let new benign matches in, or left false
  positives behind.

The judge stays the authority. This only stops Blue from spending another
Splunk run on an edit the judge has already measured as bad.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Iterable, Mapping, Sequence

DEFAULT_MAX_ROUNDS = 5
SUMMARY_MAX = 500
_STATUS_TO_DECISION = {"PASS": "accepted", "REJECT": "rejected", "INCONCLUSIVE": "inconclusive"}


# --------------------------------------------------------------------------- #
# Edit identity
# --------------------------------------------------------------------------- #
def _edit_dict(edit: Any) -> Mapping[str, Any]:
    return edit.to_dict() if hasattr(edit, "to_dict") else edit


def edit_fingerprint(edit: Any) -> tuple:
    """Identity of an edit: operation, target and the SET of conditions.

    Order of conditions and values does not matter, and values compare
    case-insensitively (Sigma matching is case-insensitive). Accepts a
    ``RuleEdit`` or a contract-shaped dict.
    """
    data = _edit_dict(edit)
    operation = str(data.get("operation", "")).strip().lower()
    target = (str(data.get("target_selection") or "").strip() or None) if operation == "narrow_selection" else None
    conditions = frozenset(
        (
            str(c.get("field", "")).strip(),
            str(c.get("modifier", "")).strip().lower(),
            frozenset(str(v).strip().lower() for v in c.get("values", [])),
        )
        for c in data.get("conditions", [])
    )
    return (operation, target, conditions)


def describe_edit(edit: Any) -> str:
    data = _edit_dict(edit)
    parts = [
        f"{c.get('field')} {c.get('modifier')} {list(c.get('values', []))}" for c in data.get("conditions", [])
    ]
    target = f" on {data['target_selection']}" if data.get("target_selection") else ""
    text = f"{data.get('operation')}{target}: " + " AND ".join(parts)
    return text if len(text) <= SUMMARY_MAX else text[: SUMMARY_MAX - 3] + "..."


# --------------------------------------------------------------------------- #
# One earlier round
# --------------------------------------------------------------------------- #
@dataclass(frozen=True)
class RoundFeedback:
    task_id: str
    status: str  # PASS | REJECT | INCONCLUSIVE
    reasons: tuple[str, ...] = ()
    failed_gates: tuple[str, ...] = ()
    proposal_id: str | None = None
    edits: tuple[Mapping[str, Any], ...] = ()
    lost_attacks: int = 0
    new_benign: int = 0
    false_positives_before: int | None = None
    false_positives_after: int | None = None
    false_positives_reduced: int | None = None
    attack_retention: float | None = None
    rule_version: str | None = None
    recorded_at: str = ""

    @property
    def blocked_reason(self) -> str | None:
        """Why this round's edits must not be repeated, or None if they may be."""
        if self.status == "INCONCLUSIVE":
            return None  # the evidence was unusable; the edit itself was not measured
        problems: list[str] = []
        if self.lost_attacks:
            problems.append(f"lost {self.lost_attacks} attack detection(s)")
        if self.new_benign:
            problems.append(f"introduced {self.new_benign} new benign match(es)")
        if self.false_positives_after and (self.status == "REJECT" or not self.false_positives_reduced
                                          or self.false_positives_reduced <= 0):
            # A PASS that removed some false positives is partial progress, not a repeat risk.
            problems.append(f"left {self.false_positives_after} false positive(s) matching")
        if not problems and self.status == "REJECT":
            gates = ", ".join(self.failed_gates) or "a mandatory gate"
            problems.append(f"was rejected by the judge ({gates})")
        return "; ".join(problems) or None

    @property
    def decision(self) -> str:
        return _STATUS_TO_DECISION[self.status]


def _as_int(value: Any) -> int | None:
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def parse_round_feedback(
    feedback: Mapping[str, Any], blue_proposal: Mapping[str, Any] | None = None
) -> RoundFeedback:
    """Read a ``feedback_record`` (or a bare ``judge_result``) of one earlier round.

    Raises ValueError when the document has no usable decision. Optional parts
    (comparison, metrics, the proposal) may be missing: INCONCLUSIVE results
    have no metrics, and an unavailable proposal just means no edits are known.
    """
    if not isinstance(feedback, Mapping):
        raise ValueError("feedback must be an object")
    judge = feedback.get("judge_result") if isinstance(feedback.get("judge_result"), Mapping) else feedback
    decision = feedback.get("decision") if isinstance(feedback.get("decision"), Mapping) else judge.get("decision")
    if not isinstance(decision, Mapping) or decision.get("status") not in _STATUS_TO_DECISION:
        raise ValueError("feedback has no judge decision with a PASS / REJECT / INCONCLUSIVE status")
    task_id = feedback.get("task_id") or judge.get("task_id")
    if not isinstance(task_id, str) or not task_id:
        raise ValueError("feedback has no task_id")

    reasons = [str(r) for r in decision.get("reasons", [])]
    reasons += [f"{f.get('code')}: {f.get('message')}" for f in decision.get("failures", []) if isinstance(f, Mapping)]
    comparison = judge.get("comparison") if isinstance(judge.get("comparison"), Mapping) else {}
    baseline = judge.get("baseline_metrics") if isinstance(judge.get("baseline_metrics"), Mapping) else {}
    candidate = judge.get("candidate_metrics") if isinstance(judge.get("candidate_metrics"), Mapping) else {}
    summary = judge.get("evaluation_summary") if isinstance(judge.get("evaluation_summary"), Mapping) else {}
    retention = comparison.get("attack_retention")
    proposal = blue_proposal if isinstance(blue_proposal, Mapping) else {}
    return RoundFeedback(
        task_id=task_id,
        status=decision["status"],
        reasons=tuple(reasons),
        failed_gates=tuple(str(g) for g in decision.get("failed_gates", [])),
        proposal_id=proposal.get("proposal_id"),
        edits=tuple(e for e in proposal.get("edits", []) if isinstance(e, Mapping)),
        lost_attacks=len(comparison.get("lost_attack_matches", []) or []),
        new_benign=len(comparison.get("new_benign_matches", []) or []),
        false_positives_before=_as_int(baseline.get("false_positives")),
        false_positives_after=_as_int(candidate.get("false_positives")),
        false_positives_reduced=_as_int(comparison.get("false_positives_reduced")),
        attack_retention=float(retention) if isinstance(retention, (int, float)) else None,
        rule_version=summary.get("baseline_rule_version"),
        recorded_at=str(feedback.get("recorded_at") or ""),
    )


# --------------------------------------------------------------------------- #
# All earlier rounds, as Blue's working context
# --------------------------------------------------------------------------- #
@dataclass(frozen=True)
class FeedbackContext:
    rounds: tuple[RoundFeedback, ...] = ()
    blocked: Mapping[tuple, tuple[str, str]] = field(default_factory=dict)  # fingerprint -> (task_id, reason)
    notes: tuple[str, ...] = ()  # documents that could not be used

    @property
    def task_ids(self) -> list[str]:
        return [r.task_id for r in self.rounds]

    def blocked_reason(self, edit: Any) -> str | None:
        """A sentence explaining why ``edit`` was already tried and failed, or None."""
        hit = self.blocked.get(edit_fingerprint(edit))
        if hit is None:
            return None
        task_id, reason = hit
        return f"this exact edit was already tried in round {task_id} and {reason}"

    def verdict_lines(self) -> list[str]:
        lines = []
        for r in self.rounds:
            edits = "; ".join(describe_edit(e) for e in r.edits) or "edits not available"
            detail = []
            if r.status != "PASS" and r.reasons:
                detail.append("judge: " + " | ".join(r.reasons[:3]))
            if r.blocked_reason:
                detail.append("it " + r.blocked_reason)
            if r.attack_retention is not None:
                detail.append(f"attack retention {r.attack_retention:.2f}")
            lines.append(f"- round {r.task_id} [{r.status}] {edits}" + (f" ({'; '.join(detail)})" if detail else ""))
        return lines

    def prompt_block(self) -> str:
        """Text for the prompt; empty when there is no earlier feedback."""
        if not self.rounds:
            return ""
        out = ["Judge feedback from earlier rounds on this detection (measured results, newest last):"]
        out += self.verdict_lines()
        if self.blocked:
            out.append(
                "Edits listed above as lost attacks, new benign matches or left false positives are FORBIDDEN: "
                "do not propose them again, and do not propose a tiny variation of them. Choose different "
                "fields or values."
            )
        return "\n".join(out)

    def prior_blue_edits(self) -> list[dict]:
        """The same rounds in the ``prior_blue_edits`` shape of blue_input."""
        return [prior_blue_edit_entry(r) for r in self.rounds]


def build_feedback_context(
    rounds: Iterable[RoundFeedback], *, max_rounds: int = DEFAULT_MAX_ROUNDS, notes: Sequence[str] = ()
) -> FeedbackContext:
    """Keep the newest ``max_rounds`` distinct rounds for the prompt.

    The index of edits to avoid covers EVERY round given (cheap, and a failed edit stays
    failed); only the prompt text is limited to the newest rounds."""
    unique: dict[str, RoundFeedback] = {}
    for r in rounds:
        unique[r.task_id] = r
    ordered = sorted(unique.values(), key=lambda r: (r.recorded_at, r.task_id))
    kept = tuple(ordered[-max_rounds:]) if max_rounds > 0 else ()
    blocked: dict[tuple, tuple[str, str]] = {}
    for r in ordered:  # the edit index covers every round, not just the ones shown in the prompt
        reason = r.blocked_reason
        if reason is None:
            continue
        for edit in r.edits:
            blocked[edit_fingerprint(edit)] = (r.task_id, reason)
    return FeedbackContext(rounds=kept, blocked=blocked, notes=tuple(notes))


def feedback_context_from_bundles(
    bundles: Iterable[Mapping[str, Any]], *, max_rounds: int = DEFAULT_MAX_ROUNDS
) -> FeedbackContext:
    """Build the context from ``{"feedback_record": ..., "blue_proposal": ...}`` items.

    A malformed bundle is skipped and named in ``notes``; it never breaks a round.
    """
    rounds, notes = [], []
    for n, bundle in enumerate(bundles):
        try:
            rounds.append(parse_round_feedback(bundle.get("feedback_record") or bundle.get("judge_result") or {},
                                               bundle.get("blue_proposal")))
        except (ValueError, AttributeError, TypeError) as exc:
            notes.append(f"earlier feedback #{n} ignored: {exc}")
    return build_feedback_context(rounds, max_rounds=max_rounds, notes=notes)


def prior_blue_edit_entry(round_feedback: RoundFeedback) -> dict:
    """One ``prior_blue_edits`` item (blue_input) for an earlier round."""
    r = round_feedback
    entry: dict = {
        "proposal_id": r.proposal_id or r.task_id,
        "decision": r.decision,
        "summary": ("; ".join(describe_edit(e) for e in r.edits) or f"edits of round {r.task_id}")[:SUMMARY_MAX],
    }
    if r.status != "PASS":
        reason = " | ".join(r.reasons) or (r.blocked_reason or "")
        if reason:
            entry["failure_reason"] = reason[:SUMMARY_MAX]
    return entry
