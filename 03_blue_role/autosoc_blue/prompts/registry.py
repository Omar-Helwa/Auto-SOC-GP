"""Load and render the versioned Blue prompts.

Templates use ``{{name}}`` placeholders. The version string is the one the
orchestrator puts in ``blue_input.prompt_version``. An unknown version falls
back to the latest template (the label is still echoed in the proposal).
"""

from __future__ import annotations

import json
from pathlib import Path

from ..core.context import BlueContext

PROMPTS_DIR = Path(__file__).resolve().parent
# Registered versions, same ids as round_request.versions.blue_prompt. Existing
# versions are never edited in place: a change means a new version and new files.
#   0.1.0  first Blue prompt.
#   0.2.0  adds the judge feedback block of earlier rounds (see core/feedback.py).
_FILES = {
    "blue-system@0.1.0": ("blue_system.v0_1_0.md", "blue_task.v0_1_0.md"),
    "blue-system@0.2.0": ("blue_system.v0_2_0.md", "blue_task.v0_2_0.md"),
}
DEFAULT_PROMPT_VERSION = "blue-system@0.2.0"
LATEST = DEFAULT_PROMPT_VERSION  # an unknown version falls back to this one
MAX_FIELD_CHARS = 1200  # long values are shortened ONLY inside the prompt

INPUT_OPEN, INPUT_CLOSE = "<blue_input>", "</blue_input>"


def _fill(template: str, values: dict[str, str]) -> str:
    for key, value in values.items():
        template = template.replace("{{" + key + "}}", value)
    return template


def _short(value: str) -> str:
    return value if len(value) <= MAX_FIELD_CHARS else value[:MAX_FIELD_CHARS] + "...[truncated]"


def _case(case) -> dict:
    return {
        "evidence_id": case.evidence_id,
        "observed_fields": {k: _short(v) for k, v in case.observed_fields.items()},
        **({"label_note": case.label_note} if case.label_note else {}),
    }


def known_versions() -> list[str]:
    return sorted(_FILES)


def resolve_version(version: str | None) -> str:
    """The registered version that will actually be used for ``version``."""
    return version if version in _FILES else LATEST


def _judge_feedback_block(ctx: BlueContext) -> str:
    feedback = getattr(ctx, "feedback", None)
    text = feedback.prompt_block() if feedback is not None else ""
    return f"\n<judge_feedback>\n{text}\n</judge_feedback>\n" if text else ""


def render(version: str, ctx: BlueContext, feedback: list[str] | None = None) -> dict:
    """{"system", "task", "version"}; ``version`` is the one really used (recorded in the proposal)."""
    resolved = resolve_version(version)
    sys_file, task_file = _FILES[resolved]
    system = (PROMPTS_DIR / sys_file).read_text(encoding="utf-8")
    template = (PROMPTS_DIR / task_file).read_text(encoding="utf-8")

    inp, c = ctx.input, ctx.constraints
    prior = "\n".join(
        f"- [{p.decision}] {p.summary}" + (f" (reason: {p.failure_reason})" if p.failure_reason else "")
        for p in inp.prior_blue_edits
    ) or "- none"
    feedback_block = ""
    if feedback:
        feedback_block = (
            "\nYour previous answer was REJECTED by the automatic pre-flight check. Fix these problems "
            "and answer again:\n" + "\n".join(f"- {f}" for f in feedback) + "\n"
        )
    data = {
        "task_id": inp.task_id,
        "detection": {
            "detection_id": inp.detection.detection_id,
            "rule_version": inp.detection.rule_version,
            "rule_format": inp.detection.rule_format,
            "logic_summary": inp.detection.logic_summary,
            "attack_techniques": inp.detection.attack_techniques,
        },
        "edit_constraints": {
            "allowed_operations": c.allowed_operations,
            "allowed_fields": c.allowed_fields,
            "attacker_controllable_fields": c.attacker_controllable_fields,
            "max_edits": c.max_edits,
        },
        "false_positives": [_case(x) for x in inp.false_positives],
        "must_detect": [_case(x) for x in inp.must_detect],
    }
    is_spl = inp.detection.rule_format == "spl"
    if is_spl:
        from ..spl import describe_conditions

        normalised = (
            "\nNormalised field conditions (what the selections below contain; your edits use the same "
            "structured form, field / modifier / values, never SPL text):\n"
            + describe_conditions(ctx.rule) + "\n\n"
        )
    else:
        normalised = ""
    task = _fill(template, {
        "rule_label": "Splunk search (SPL)" if is_spl else "Sigma rule",
        "rule_lang": "spl" if is_spl else "yaml",
        "normalised_block": normalised,
        "detection_id": inp.detection.detection_id,
        "rule_version": inp.detection.rule_version,
        "logic_summary": inp.detection.logic_summary,
        "rule_text": inp.detection.rule_text.rstrip(),
        "selections": ", ".join(ctx.selection_names),
        "allowed_operations": ", ".join(c.allowed_operations),
        "allowed_fields": ", ".join(c.allowed_fields),
        "attacker_fields": ", ".join(c.attacker_controllable_fields) or "(none listed)",
        "max_edits": str(c.max_edits),
        "prior_edits": prior,
        "feedback_block": feedback_block,
        "judge_feedback_block": _judge_feedback_block(ctx),
        "input_json": json.dumps(data, indent=2, ensure_ascii=False),
    })
    return {"system": system, "task": task, "version": resolved}
