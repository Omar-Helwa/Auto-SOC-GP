"""LLM proposer: asks a ModelGateway for a JSON edit proposal.

The model only suggests structured edits. They are normalised and pre-flight
checked by the engine like any other draft; on a rejection the engine calls
this proposer once more with the failure reasons.
"""

from __future__ import annotations

import json
import re
from typing import Sequence

from ..core.context import BlueContext
from ..core.draft import Draft
from ..core.normalise import normalise
from ..ports import ModelGateway, ModelTimeout, ModelUnavailable, ProposerError
from ..prompts import registry
from ..schemas import validation
from ..schemas.models import BlueProposal, FieldCondition, RuleEdit

_FENCE = re.compile(r"^```[a-zA-Z]*\s*|\s*```$")


def extract_json_object(text: str) -> dict:
    """Pull the first JSON object out of a model answer (tolerates code fences / chatter)."""
    if not isinstance(text, str) or not text.strip():
        raise ProposerError("the model returned an empty answer")
    cleaned = _FENCE.sub("", text.strip())
    try:
        value = json.loads(cleaned)
    except json.JSONDecodeError:
        start = cleaned.find("{")
        if start < 0:
            raise ProposerError("the model answer contains no JSON object") from None
        try:
            value, _ = json.JSONDecoder().raw_decode(cleaned[start:])
        except json.JSONDecodeError as exc:
            raise ProposerError(f"the model answer is not valid JSON: {exc.msg}") from exc
    if not isinstance(value, dict):
        raise ProposerError("the model answer is not a JSON object")
    return value


def parse_draft(text: str) -> Draft:
    data = extract_json_object(text)
    raw_edits = data.get("edits")
    if not isinstance(raw_edits, list) or not raw_edits:
        raise ProposerError("the model answer has no 'edits' list")
    edits: list[RuleEdit] = []
    for n, raw in enumerate(raw_edits):
        try:
            conditions = [
                FieldCondition(str(c["field"]), str(c["modifier"]), [str(v) for v in c["values"]])
                for c in raw["conditions"]
            ]
            edits.append(RuleEdit(
                str(raw["operation"]), conditions, str(raw.get("reason") or ""),
                raw.get("target_selection") or None,
            ))
        except (KeyError, TypeError) as exc:
            raise ProposerError(f"edit {n} is malformed: {type(exc).__name__} {exc}") from exc
    addressed = data.get("addressed_false_positives") or []
    if not isinstance(addressed, list):
        raise ProposerError("'addressed_false_positives' must be a list")
    return Draft(
        edits=edits,
        addressed_false_positives=[str(a) for a in addressed],
        justification=str(data.get("justification") or ""),
        expected_effect=(str(data["expected_effect"]) if data.get("expected_effect") else None),
        rationale=(str(data["rationale"]) if data.get("rationale") else None),
        source="llm",
    )


def draft_contract_problems(draft: Draft, ctx: BlueContext) -> list[str]:
    """Problems that would make this draft an invalid ``blue_proposal`` (empty list = valid).

    The draft is normalised first (as the engine does), assembled into a proposal with a
    placeholder id, and validated against the blue_proposal schema, so a malformed model
    answer is caught here, while the model can still be asked again.
    """
    cleaned = normalise(draft, ctx)
    known = {fp.evidence_id: fp for fp in ctx.false_positives}
    proposal = BlueProposal(
        proposal_id="contract-check",
        task_id=ctx.input.task_id,
        prompt_version=cleaned.prompt_version or ctx.input.prompt_version,
        detection_id=ctx.input.detection.detection_id,
        rule_version=ctx.input.detection.rule_version,
        edits=cleaned.edits,
        addressed_false_positives=cleaned.addressed_false_positives,
        justification=cleaned.justification or "check",
        expected_effect=cleaned.expected_effect,
        evidence_references=[known[e].evidence_reference for e in cleaned.addressed_false_positives if e in known],
        rationale=cleaned.rationale,
    )
    result = validation.validate_blue_proposal(proposal.to_dict())
    return [] if result.ok else [f"{e.path}: {e.message}" for e in result.errors]


class LLMProposer:
    """Asks a ModelGateway for edits.

    ``max_attempts`` (default 1) is how many times the model is asked when its OUTPUT is
    unusable: not JSON, no edits, or not a valid blue_proposal. Each new ask repeats the
    pre-flight reasons plus what was wrong with the previous answer. A gateway timeout or
    outage is never retried here (the caller owns that), same rule as the Red role.
    Pre-flight rejections (policy, local matcher) are retried by the engine, not here.
    """

    name = "llm"
    uses_feedback = True

    def __init__(self, gateway: ModelGateway, *, model_params: dict | None = None, max_attempts: int = 1):
        if max_attempts < 1:
            raise ValueError("max_attempts must be at least 1")
        self.gateway = gateway
        self.model_params = model_params or {}
        self.max_attempts = max_attempts

    def propose(self, ctx: BlueContext, feedback: Sequence[str] = ()) -> Draft:
        reasons = list(feedback)
        last_problem = ""
        for number in range(1, self.max_attempts + 1):
            prompt = registry.render(ctx.input.prompt_version, ctx, reasons)
            try:
                response = self.gateway.generate(prompt["system"], prompt["task"], self.model_params)
            except ModelTimeout as exc:
                raise ProposerError(f"model timed out: {exc}") from exc
            except ModelUnavailable as exc:
                raise ProposerError(f"model unavailable: {exc}") from exc
            try:
                draft = parse_draft(response.text)
                draft.source = f"llm:{response.model_id}"
                draft.prompt_version = prompt["version"]
                problems = draft_contract_problems(draft, ctx)
                if problems:
                    raise ProposerError("the answer is not a valid blue_proposal: " + "; ".join(problems[:5]))
            except ProposerError as exc:
                last_problem = str(exc)
                reasons = [*feedback, f"invalid_output: {last_problem}"]
                continue
            return draft
        suffix = f" (after {self.max_attempts} attempts)" if self.max_attempts > 1 else ""
        raise ProposerError(last_problem + suffix)
