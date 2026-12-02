"""Versioned Blue prompts: loaded by version, version recorded in the output."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from autosoc_blue import BlueEngine
from autosoc_blue.adapters.gateways.mock import MockModelGateway
from autosoc_blue.adapters.llm import LLMProposer
from autosoc_blue.core.context import build_context
from autosoc_blue.core.feedback import build_feedback_context, parse_round_feedback
from autosoc_blue.prompts import registry
from autosoc_blue.schemas.models import BlueInput

PROMPTS = Path(registry.__file__).resolve().parent
CONTRACTS = Path(__file__).resolve().parents[3] / "00_shared_contracts"


def _ctx(fixture_input, name="single_fp", feedback=None):
    return build_context(BlueInput.from_dict(fixture_input(name)), feedback=feedback)


def _reject_feedback():
    judge = json.loads((CONTRACTS / "judge_result" / "examples" / "valid_judge_result_reject.json").read_text("utf-8"))
    edit = {"operation": "add_exclusion", "reason": "r",
            "conditions": [{"field": "User", "modifier": "equals", "values": ["CORP\\svc_inventory"]}]}
    return build_feedback_context([parse_round_feedback(judge, {"proposal_id": "p-1", "edits": [edit]})])


def test_both_versions_are_registered_and_have_files():
    assert registry.known_versions() == ["blue-system@0.1.0", "blue-system@0.2.0"]
    assert registry.DEFAULT_PROMPT_VERSION == "blue-system@0.2.0"
    for name in ("blue_system.v0_1_0.md", "blue_task.v0_1_0.md", "blue_system.v0_2_0.md", "blue_task.v0_2_0.md"):
        assert (PROMPTS / name).is_file()


def test_render_returns_the_version_it_used(fixture_input):
    ctx = _ctx(fixture_input)
    assert registry.render("blue-system@0.1.0", ctx)["version"] == "blue-system@0.1.0"
    assert registry.render("blue-system@0.2.0", ctx)["version"] == "blue-system@0.2.0"
    assert registry.render("blue-system@9.9.9", ctx)["version"] == "blue-system@0.2.0"  # unknown -> latest


def test_v0_1_0_is_unchanged_and_ignores_feedback(fixture_input):
    rendered = registry.render("blue-system@0.1.0", _ctx(fixture_input, feedback=_reject_feedback()))
    assert "judge_feedback" not in rendered["task"] and "judge_feedback" not in rendered["system"]


def test_v0_2_0_without_feedback_has_no_feedback_block(fixture_input):
    task = registry.render("blue-system@0.2.0", _ctx(fixture_input))["task"]
    assert "<judge_feedback>" not in task and "{{" not in task


def test_v0_2_0_puts_the_verdicts_in_a_data_block(fixture_input):
    rendered = registry.render("blue-system@0.2.0", _ctx(fixture_input, feedback=_reject_feedback()))
    task = rendered["task"]
    assert "<judge_feedback>" in task and "</judge_feedback>" in task
    assert "[REJECT]" in task and "lost 1 attack detection" in task and "svc_inventory" in task
    assert "{{" not in task
    assert "<judge_feedback>" in rendered["system"]  # the system prompt tells the model what the block is


def test_proposal_records_the_prompt_version_the_model_used(fixture_input):
    data = fixture_input("single_fp")
    data["prompt_version"] = "blue-system@0.2.0"
    result = BlueEngine(LLMProposer(MockModelGateway())).propose_with_trace(data)
    assert result.proposal["prompt_version"] == "blue-system@0.2.0"
    assert result.prompt_version == "blue-system@0.2.0"
    assert result.trace()["prompt_version"] == "blue-system@0.2.0"
    assert result.trace()["attempts"][0]["prompt_version"] == "blue-system@0.2.0"


def test_an_unknown_requested_version_is_recorded_as_the_version_really_used(fixture_input):
    data = fixture_input("single_fp")
    data["prompt_version"] = "blue-system@9.9.9"
    result = BlueEngine(LLMProposer(MockModelGateway())).propose_with_trace(data)
    assert result.proposal["prompt_version"] == "blue-system@0.2.0"


def test_deterministic_path_echoes_the_input_label(fixture_input):
    data = fixture_input("single_fp")
    data["prompt_version"] = "blue-system@0.2.0"
    result = BlueEngine().propose_with_trace(data)
    assert result.proposal["prompt_version"] == "blue-system@0.2.0" and result.prompt_version is None
    assert "prompt_version" not in result.trace()


def test_fallback_after_a_bad_model_keeps_the_input_label(fixture_input):
    data = fixture_input("single_fp")
    data["prompt_version"] = "blue-system@0.1.0"
    result = BlueEngine(LLMProposer(MockModelGateway("always_bad"))).propose_with_trace(data)
    assert result.proposer_used == "deterministic"
    assert result.proposal["prompt_version"] == "blue-system@0.1.0"
