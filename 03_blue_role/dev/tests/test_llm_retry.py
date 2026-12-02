"""LLMProposer.max_attempts: ask again when the model output is unusable (no network)."""

from __future__ import annotations

import json

import pytest

from autosoc_blue import BlueEngine
from autosoc_blue.adapters.gateways.mock import MockModelGateway
from autosoc_blue.adapters.llm import LLMProposer, draft_contract_problems, parse_draft
from autosoc_blue.core.context import build_context
from autosoc_blue.ports import ModelResponse, ModelTimeout, ModelUnavailable, ProposerError
from autosoc_blue.schemas.models import BlueInput
from helpers import check_effect


class ScriptedGateway:
    """Returns the scripted answers in order (the last one repeats); raises exceptions it is given."""

    def __init__(self, *answers):
        self.answers, self.calls = list(answers), []

    def generate(self, system, task, params=None):
        self.calls.append({"system": system, "task": task, "params": params})
        answer = self.answers[min(len(self.calls), len(self.answers)) - 1]
        if isinstance(answer, Exception):
            raise answer
        return ModelResponse(answer, "scripted-model")


def good_text(fixture_input, name="single_fp"):
    ctx = build_context(BlueInput.from_dict(fixture_input(name)))
    from autosoc_blue.prompts import registry
    prompt = registry.render(ctx.input.prompt_version, ctx)
    return MockModelGateway().generate(prompt["system"], prompt["task"]).text


def ctx_of(fixture_input, name="single_fp"):
    return build_context(BlueInput.from_dict(fixture_input(name)))


def test_default_is_a_single_ask(fixture_input):
    gw = ScriptedGateway("not json")
    with pytest.raises(ProposerError):
        LLMProposer(gw).propose(ctx_of(fixture_input))
    assert len(gw.calls) == 1


def test_max_attempts_must_be_positive():
    with pytest.raises(ValueError):
        LLMProposer(ScriptedGateway("x"), max_attempts=0)


def test_unparsable_answer_is_asked_again_with_the_reason(fixture_input):
    gw = ScriptedGateway("Sure! I will exclude the scheduler.", good_text(fixture_input))
    draft = LLMProposer(gw, max_attempts=3).propose(ctx_of(fixture_input))
    assert len(gw.calls) == 2 and draft.source == "llm:scripted-model"
    assert "invalid_output" not in gw.calls[0]["task"]
    assert "invalid_output" in gw.calls[1]["task"] and "no JSON object" in gw.calls[1]["task"]


def test_answer_that_breaks_the_blue_proposal_contract_is_asked_again(fixture_input):
    edit = json.loads(good_text(fixture_input))["edits"][0]
    # six distinct edits exceed the contract limit of 5, whatever the policy says
    edits = []
    for n in range(6):
        e = json.loads(json.dumps(edit))
        e["conditions"][0]["values"] = [f"CORP-user-{n}"]
        edits.append(e)
    gw = ScriptedGateway(json.dumps({"edits": edits, "addressed_false_positives": ["ev-2026-11-10-fp-inventory-01"],
                                     "justification": "j"}), good_text(fixture_input))
    LLMProposer(gw, max_attempts=2).propose(ctx_of(fixture_input))
    assert len(gw.calls) == 2
    assert "not a valid blue_proposal" in gw.calls[1]["task"] and "edits" in gw.calls[1]["task"]


def test_contract_check_accepts_a_good_draft_and_names_the_problems_of_a_bad_one(fixture_input):
    ctx = ctx_of(fixture_input)
    assert draft_contract_problems(parse_draft(good_text(fixture_input)), ctx) == []
    bad = parse_draft(good_text(fixture_input))
    bad.edits[0].conditions[0].modifier = "regex"  # not in the contract enum
    assert any("modifier" in p for p in draft_contract_problems(bad, ctx))


def test_gives_up_after_max_attempts_and_says_so(fixture_input):
    gw = ScriptedGateway("nope")
    with pytest.raises(ProposerError, match="after 3 attempts"):
        LLMProposer(gw, max_attempts=3).propose(ctx_of(fixture_input))
    assert len(gw.calls) == 3


@pytest.mark.parametrize("error", [ModelTimeout("slow"), ModelUnavailable("down")])
def test_gateway_timeouts_and_outages_are_not_retried(fixture_input, error):
    gw = ScriptedGateway(error, good_text(fixture_input))
    with pytest.raises(ProposerError):
        LLMProposer(gw, max_attempts=3).propose(ctx_of(fixture_input))
    assert len(gw.calls) == 1


def test_preflight_reasons_from_the_engine_are_kept_on_every_ask(fixture_input):
    gw = ScriptedGateway("nope", good_text(fixture_input))
    LLMProposer(gw, max_attempts=2).propose(ctx_of(fixture_input), ["evadable_exclusion: edit 0 ..."])
    assert "evadable_exclusion" in gw.calls[0]["task"] and "evadable_exclusion" in gw.calls[1]["task"]


def test_engine_end_to_end_recovers_inside_one_attempt(fixture_input):
    data = fixture_input("single_fp")
    gw = ScriptedGateway("garbage", good_text(fixture_input))
    result = BlueEngine(LLMProposer(gw, max_attempts=2)).propose_with_trace(data)
    assert [a.status for a in result.attempts] == ["accepted"]
    assert result.proposer_used.startswith("llm") and len(gw.calls) == 2
    assert check_effect(data, result.proposal) == ([], [])


def test_engine_falls_back_to_deterministic_when_the_model_never_answers_validly(fixture_input):
    gw = ScriptedGateway("garbage")
    result = BlueEngine(LLMProposer(gw, max_attempts=2)).propose_with_trace(fixture_input("single_fp"))
    assert result.proposer_used == "deterministic"
    assert [a.status for a in result.attempts] == ["error", "error", "accepted"]
    assert len(gw.calls) == 4  # 2 engine attempts x 2 model asks
