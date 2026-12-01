"""BlueEngine: blue_input -> blue_proposal.

validate input -> build context -> proposer -> normalise -> pre-flight
-> (retry once with the failure reasons) -> deterministic fallback
-> validate output -> return.

The engine never runs an attack, never judges and never changes judge criteria:
it only returns a bounded edit proposal, checked locally.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from typing import Sequence

from ..ports import EvidenceSource, FeedbackSource, Proposer, ProposerError, RuleValidator
from ..schemas import validation
from ..schemas.errors import BlueContractError
from ..schemas.models import BlueInput, BlueProposal
from ..schemas.serializer import proposal_to_contract
from .context import BlueContext, build_context
from .draft import Draft
from ..spl import SplError
from .errors import InputError, NoProposalError
from .feedback import FeedbackContext, feedback_context_from_bundles
from .normalise import normalise
from .preflight import PreflightReport, run_preflight


@dataclass
class Attempt:
    proposer: str
    number: int
    status: str  # accepted | rejected | error
    reasons: list[str] = field(default_factory=list)
    edits: list[dict] = field(default_factory=list)
    source: str = ""  # e.g. "llm:claude-sonnet-5-5" or "deterministic"
    prompt_version: str | None = None  # prompt version a model proposer used

    def to_dict(self) -> dict:
        out = {"proposer": self.proposer, "source": self.source or self.proposer, "attempt": self.number,
               "status": self.status, "reasons": self.reasons, "edits": self.edits}
        if self.prompt_version:
            out["prompt_version"] = self.prompt_version
        return out


@dataclass
class BlueResult:
    proposal: dict
    attempts: list[Attempt]
    proposer_used: str
    notes: list[str] = field(default_factory=list)
    candidate: object | None = None  # CandidateRule of the accepted proposal (Sigma dict + text)
    prompt_version: str | None = None  # prompt version of the accepted proposal (None: deterministic)
    feedback_tasks: list[str] = field(default_factory=list)  # earlier rounds whose verdicts Blue used

    def edited_rule(self, fmt: str) -> dict:
        """The base rule with the accepted edits applied, as {"format", "text"}."""
        if self.candidate is None:
            raise InputError("no candidate rule is available to render")
        if fmt == "sigma":
            return {"format": "sigma", "text": self.candidate.rule_text}
        if fmt == "spl":
            from ..spl import sigma_rule_to_spl

            try:
                return {"format": "spl", "text": sigma_rule_to_spl(self.candidate.rule)}
            except SplError as exc:
                raise InputError(f"the edited rule cannot be rendered as SPL: {exc.message}",
                                 details={"unsupported": exc.construct}) from exc
        raise InputError(f"unknown render format {fmt!r} (use 'sigma' or 'spl')")

    def with_edited_rule(self, fmt: str) -> dict:
        """{"blue_proposal": <contract object, unchanged>, "edited_rule": {...}}."""
        return {"blue_proposal": self.proposal, "edited_rule": self.edited_rule(fmt)}

    def proposal_with_edited_rule(self, fmt: str) -> dict:
        """The contract object with the optional ``edited_rule`` field filled in (blue_proposal 0.1.0)."""
        embedded = dict(self.proposal, edited_rule=self.edited_rule(fmt))
        result = validation.validate_blue_proposal(embedded)
        if not result.ok:
            raise BlueContractError(f"blue_proposal with edited_rule is invalid: {result.summary()}")
        return embedded

    def trace(self) -> dict:
        out = {"proposer_used": self.proposer_used, "notes": self.notes,
               "attempts": [a.to_dict() for a in self.attempts]}
        if self.prompt_version:
            out["prompt_version"] = self.prompt_version
        if self.feedback_tasks:
            out["feedback_rounds"] = list(self.feedback_tasks)
        return out


class BlueEngine:
    def __init__(
        self,
        proposer: Proposer | None = None,
        *,
        fallback: Proposer | None = None,
        validator: RuleValidator | None = None,
        evidence: EvidenceSource | None = None,
        feedback_source: FeedbackSource | None = None,
        max_attempts: int = 2,
        allow_partial: bool = False,
    ) -> None:
        from ..adapters.deterministic import DeterministicProposer
        from ..adapters.validators import LocalSigmaValidator

        self.proposer = proposer or DeterministicProposer()
        # No point falling back to the same deterministic logic twice.
        self.fallback = fallback if fallback is not None else (
            DeterministicProposer() if self.proposer.name != "deterministic" else None
        )
        self.validator = validator or LocalSigmaValidator()
        self.evidence = evidence
        self.feedback_source = feedback_source
        self.max_attempts = max(1, max_attempts)
        self.allow_partial = allow_partial

    # ------------------------------------------------------------------ #
    def propose(self, blue_input: dict, render: str | None = None) -> dict:
        """Return a contract-valid blue_proposal, or raise a BlueError.

        With ``render="spl"`` (or ``"sigma"``) return
        ``{"blue_proposal": <unchanged contract object>, "edited_rule": {"format", "text"}}``.
        """
        result = self.propose_with_trace(blue_input)
        return result.with_edited_rule(render) if render else result.proposal

    def propose_with_trace(self, blue_input: dict, feedback=None) -> BlueResult:
        """``feedback``: earlier rounds to learn from, either a ``FeedbackContext`` or a list of
        ``{"feedback_record", "blue_proposal"}`` items. When omitted, the engine asks its
        ``feedback_source`` (if any). Feedback is optional and can never break a round."""
        inp = self._parse_input(blue_input)
        judged = self._feedback_context(inp, feedback)
        try:
            ctx = build_context(inp, self.evidence, judged)
        except SplError as exc:
            raise InputError(
                f"detection.rule_text (SPL) cannot be used: {exc.message}",
                details={"unsupported_spl": exc.construct, "hint": "Blue reads a plain Splunk search only"},
            ) from exc
        except Exception as exc:  # unparsable rule text
            raise InputError(f"detection.rule_text cannot be used: {exc}") from exc

        ctx.notes.extend(judged.notes)
        if judged.rounds:
            ctx.notes.append(
                f"feedback: used the verdicts of {len(judged.rounds)} earlier round(s) {judged.task_ids}; "
                f"{len(judged.blocked)} edit(s) must not be repeated"
            )
        attempts: list[Attempt] = []
        plan: list[tuple[Proposer, int]] = []
        tries = self.max_attempts if self.proposer.uses_feedback else 1
        plan += [(self.proposer, n) for n in range(1, tries + 1)]
        if self.fallback is not None:
            plan.append((self.fallback, 1))

        feedback: list[str] = []
        for proposer, number in plan:
            fb = feedback if (number > 1 and proposer.uses_feedback) else []
            outcome = self._attempt(proposer, number, ctx, fb, attempts)
            if outcome is not None:
                proposal, candidate = outcome
                return BlueResult(proposal, attempts, attempts[-1].source or proposer.name,
                                  list(ctx.notes), candidate, attempts[-1].prompt_version, judged.task_ids)
            if attempts[-1].reasons and proposer is self.proposer:
                feedback = attempts[-1].reasons

        last = attempts[-1].reasons if attempts else []
        raise NoProposalError(
            "no edit passed the pre-flight checks; the evidence may not separate the false "
            "positives from the attacks within the allowed edits",
            details={"attempts": [a.to_dict() for a in attempts], "last_reasons": last},
        )

    # ------------------------------------------------------------------ #
    def _feedback_context(self, inp: BlueInput, feedback) -> FeedbackContext:
        if isinstance(feedback, FeedbackContext):
            return feedback
        notes: list[str] = []
        bundles = feedback
        if bundles is None and self.feedback_source is not None:
            try:
                bundles = list(self.feedback_source.previous_rounds(
                    inp.detection.detection_id, exclude_task_id=inp.task_id))
            except Exception as exc:  # an optional source must never break a round
                bundles = []
                notes.append(f"feedback source failed: {type(exc).__name__}: {exc}")
        ctx = feedback_context_from_bundles(bundles or [])
        if notes:
            ctx = FeedbackContext(ctx.rounds, ctx.blocked, ctx.notes + tuple(notes))
        return ctx

    def _parse_input(self, blue_input) -> BlueInput:
        if not isinstance(blue_input, dict):
            raise InputError("blue_input must be a JSON object")
        result = validation.validate_blue_input(blue_input)
        if not result.ok:
            raise InputError(
                f"blue_input is invalid: {result.summary()}",
                category=validation.input_error_category(result),
                details={"errors": [{"path": e.path, "message": e.message} for e in result.errors]},
            )
        return BlueInput.from_dict(blue_input)

    def _attempt(self, proposer: Proposer, number: int, ctx: BlueContext,
                 feedback: Sequence[str], attempts: list[Attempt]):
        try:
            draft = proposer.propose(ctx, feedback)
        except ProposerError as exc:
            attempts.append(Attempt(proposer.name, number, "error", [f"proposer_error: {exc}"]))
            return None
        except Exception as exc:  # a broken proposer must not take the round down
            attempts.append(Attempt(proposer.name, number, "error", [f"proposer_crash: {type(exc).__name__}: {exc}"]))
            return None

        draft = normalise(draft, ctx)
        report = run_preflight(ctx, draft, self.validator, allow_partial=self.allow_partial)
        edits = [e.to_dict() for e in draft.edits]
        if not report.ok:
            attempts.append(Attempt(proposer.name, number, "rejected", report.reasons(), edits, draft.source,
                                    draft.prompt_version))
            return None
        try:
            proposal = self._assemble(ctx.input, draft, report)
        except BlueContractError as exc:
            attempts.append(Attempt(proposer.name, number, "rejected", [f"schema: {exc}"], edits, draft.source,
                                    draft.prompt_version))
            return None
        attempts.append(Attempt(proposer.name, number, "accepted", [i.message for i in report.issues], edits,
                                draft.source, draft.prompt_version))
        return proposal, report.candidate

    def _assemble(self, inp: BlueInput, draft: Draft, report: PreflightReport) -> dict:
        addressed = list(draft.addressed_false_positives)
        if report.preview_verified:
            addressed = [e for e in addressed if e in report.removed_false_positives]
        fps = {fp.evidence_id: fp for fp in inp.false_positives}
        rationale = draft.rationale
        left = [e for e in fps if e not in addressed]
        if left:
            note = f"Partial: not addressed {left}."
            rationale = f"{rationale} {note}".strip() if rationale else note
        removed = len(addressed)
        effect = draft.expected_effect or (
            f"Should stop {removed} reviewed false positive(s); the {len(inp.must_detect)} "
            "must-detect case(s) should still match (local check only, the judge measures)."
        )
        justification = draft.justification or (
            f"The edits remove {removed} false positive(s) and a local check shows every "
            "must-detect case still matches."
        )
        proposal = BlueProposal(
            proposal_id=str(uuid.uuid4()),
            task_id=inp.task_id,
            # The version a model really used is recorded (as Red records red-system@x.y.z);
            # without a prompt (deterministic) the input's label is echoed.
            prompt_version=draft.prompt_version or inp.prompt_version,
            detection_id=inp.detection.detection_id,
            rule_version=inp.detection.rule_version,
            edits=draft.edits,
            addressed_false_positives=addressed,
            justification=justification,
            expected_effect=effect,
            evidence_references=[fps[e].evidence_reference for e in addressed],
            rationale=rationale,
        )
        return proposal_to_contract(proposal)
