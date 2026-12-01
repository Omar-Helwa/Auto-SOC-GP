"""Adapt the real Blue component to the Orchestrator workflow service interface.

``build_blue_service`` plugs the real Blue component (03_blue_role, package
``autosoc_blue``) into the shared Orchestrator workflow.

``build_blue_workflow_service`` is the same Blue as an Orchestrator ``BlueService``: it returns a
``WorkflowStepOutput`` with Blue's provenance (model id, prompt version, feedback rounds used) for the
audit record, and stops at the step deadline. ``RepositoryFeedbackSource`` feeds it the judge's
verdicts on earlier rounds. A hosted provider needs ``hosted_telemetry_confirmed=True``.

``blue_input_from_context`` is retained as a development/evidence adapter. The
Orchestrator owns the workflow order and invokes Blue only after its platform
service has verified evidence.

Packaging: ``autosoc_blue`` is a normal installable package (``pip install -e
03_blue_role``). If it is not installed, this adapter appends ``03_blue_role`` to the END
of ``sys.path`` (never the front: 02_red_role also has top-level ``schemas/``).
"""

from __future__ import annotations

import copy
import hashlib
import importlib
import json
import os
import sys
import threading
from pathlib import Path

from shared_services.controller.services import CallableService, ServiceResult

REPO_ROOT = Path(__file__).resolve().parents[2]
BLUE_ROOT = REPO_ROOT / "03_blue_role"
ADAPTER_ROOT = Path(__file__).resolve().parent
DEFAULT_EVIDENCE_FIXTURE = BLUE_ROOT / "dev" / "fixtures" / "inputs" / "single_fp.json"
BLUE_PROMPT_VERSION = "blue-system@0.2.0"
PLATFORM_EVIDENCE_ROLES = {
    "platform_execute",
    "platform_labels",
    "platform_baseline",
}

if str(ADAPTER_ROOT) not in sys.path:
    sys.path.append(str(ADAPTER_ROOT))

from model_gateway_service import build_platform_gateway, for_blue


def _ensure_blue_importable() -> None:
    try:
        import autosoc_blue  # noqa: F401
    except ImportError:
        sp = str(BLUE_ROOT)
        if sp not in sys.path:
            sys.path.append(sp)


HOSTED_PROVIDERS = ("xai", "grok", "groq")
# With a hosted provider the model may return unusable output more often; ask again up to this
# many times (same number as the Red service). Offline providers ask once.
HOSTED_MODEL_ATTEMPTS = 3
FEEDBACK_SCAN_LIMIT = 200


class HostedTelemetryNotConfirmed(ValueError):
    """A hosted provider was selected without the operator's telemetry confirmation."""


class DeadlineGateway:
    """Wrap a Blue ModelGateway so no model call starts after the step deadline.

    ``bind(execution_context)`` is called per run by ``BlueWorkflowService``; the context is
    thread-local, so one service can serve several rounds. Before every model call (the first
    ask and every retry) it checks the Orchestrator's cancellation/deadline signal, and an
    expired step surfaces as ``ModelTimeout`` (Blue then answers from its deterministic
    fallback without further I/O, and the Orchestrator discards a late result).
    """

    def __init__(self, gateway) -> None:
        self._gateway = gateway
        self._local = threading.local()

    def bind(self, execution_context) -> None:
        self._local.context = execution_context

    def generate(self, system: str, task: str, params: dict | None = None):
        from autosoc_blue.ports import ModelTimeout

        context = getattr(self._local, "context", None)
        if context is not None and (context.cancelled or context.remaining_seconds <= 0):
            raise ModelTimeout("the Orchestrator step deadline passed before the model call")
        return self._gateway.generate(system, task, params)


class RepositoryFeedbackSource:
    """Blue's read-only view of earlier rounds, over the shared MongoRepository.

    Anything with ``find(contract, query)`` and ``find_by_task(contract, task_id)`` works. For each
    stored ``feedback_record`` of the same detection (not the current task) it returns the record
    and that round's ``blue_proposal``. The detection is read from the judge result when it has
    one (PASS / REJECT) and from the stored Blue proposal otherwise (INCONCLUSIVE has no summary).
    """

    def __init__(self, repo, *, scan_limit: int = FEEDBACK_SCAN_LIMIT) -> None:
        self.repo = repo
        self.scan_limit = scan_limit

    def previous_rounds(self, detection_id: str, *, exclude_task_id: str | None = None) -> list[dict]:
        records = [r for r in self.repo.find("feedback_record", {}) if r.get("task_id") != exclude_task_id]
        records.sort(key=lambda r: str(r.get("recorded_at", "")), reverse=True)
        bundles = []
        for record in records[: self.scan_limit]:
            proposals = self.repo.find_by_task("blue_proposal", record["task_id"])
            proposal = proposals[-1] if proposals else None
            summary = (record.get("judge_result") or {}).get("evaluation_summary") or {}
            seen = summary.get("detection_id") or ((proposal or {}).get("detection_under_test") or {}).get("detection_id")
            if seen == detection_id:
                bundles.append({"feedback_record": record, "blue_proposal": proposal})
        return bundles


def _selected_provider(provider: str | None) -> str:
    return (provider or os.environ.get("AUTOSOC_MODEL_PROVIDER") or "").strip().lower()


def _build_role(
    engine=None, *, provider: str | None = None, gateway=None, feedback_source=None,
    max_attempts: int | None = None, hosted_telemetry_confirmed: bool | None = None,
):
    """(BlueRole, deadline-aware gateway or None) for the real Blue component."""
    _ensure_blue_importable()
    from autosoc_blue import BlueRole, build_engine

    selected_provider = _selected_provider(provider)
    deadline_gateway = None
    if engine is None and (gateway is not None or selected_provider in HOSTED_PROVIDERS):
        from autosoc_blue.adapters.llm import LLMProposer
        from autosoc_blue.core.engine import BlueEngine

        hosted = gateway is None  # a gateway injected by the caller is not a hosted provider
        if hosted and hosted_telemetry_confirmed is not True:
            # Blue would send the projected fields of Splunk-measured events to the provider.
            # The runner decides what is allowed (public set + opt-in, or lab opt-in); the
            # adapter refuses to build a hosted Blue unless that decision was made.
            raise HostedTelemetryNotConfirmed(
                f"provider {selected_provider!r} would receive Splunk-measured telemetry fields; "
                "pass hosted_telemetry_confirmed=True only after the telemetry policy allowed it"
            )
        deadline_gateway = DeadlineGateway(for_blue(gateway or build_platform_gateway(selected_provider)))
        attempts = max_attempts if max_attempts is not None else (HOSTED_MODEL_ATTEMPTS if hosted else 1)
        engine = BlueEngine(LLMProposer(deadline_gateway, max_attempts=attempts), feedback_source=feedback_source)
    elif engine is None:
        engine = build_engine(provider, feedback_source=feedback_source, model_attempts=max_attempts)
    return BlueRole(engine), deadline_gateway


def build_blue_service(
    engine=None, *, provider: str | None = None, gateway=None, feedback_source=None,
    max_attempts: int | None = None, hosted_telemetry_confirmed: bool | None = None,
) -> CallableService:
    """Return a Service backed by the real BlueRole.

    ``engine`` is any BlueEngine. If omitted, one is built from the environment
    (``AUTOSOC_MODEL_PROVIDER`` for Platform-hosted models; otherwise Blue's
    standalone provider selection, which defaults to deterministic).

    ``feedback_source`` (optional) gives Blue the judge's verdicts on earlier rounds of the same
    detection. ``max_attempts`` is how often the model is asked again when its output is unusable
    (hosted default 3, as for Red). A hosted provider needs ``hosted_telemetry_confirmed=True``.
    """
    blue, _ = _build_role(
        engine, provider=provider, gateway=gateway, feedback_source=feedback_source,
        max_attempts=max_attempts, hosted_telemetry_confirmed=hosted_telemetry_confirmed,
    )

    def handle(payload: dict) -> ServiceResult:
        result = blue.run(payload)
        contract = "blue_proposal" if "edits" in result else "error_response"
        model_id, detail = _proposer_audit(blue.last_trace)
        return ServiceResult(
            contract=contract, payload=result, model_id=model_id, audit_detail=detail
        )

    return CallableService(handle)


def _proposer_audit(trace: dict | None) -> tuple[str | None, str]:
    """Which proposer produced Blue's answer, and why earlier attempts failed.

    ``model_id`` is "llm:<model>" for a model proposal and "deterministic" for
    the rule-based fallback, so model comparisons can exclude fallback rounds.
    """
    if not trace:
        return None, ""
    attempts = trace.get("attempts") or []
    accepted = next((a for a in attempts if a.get("status") == "accepted"), None)
    model_id = (accepted or {}).get("source") or trace.get("proposer_used")
    failed = [
        f"{a.get('source') or a.get('proposer')} attempt {a.get('attempt')} {a.get('status')}: "
        + "; ".join(str(r) for r in (a.get("reasons") or []))[:300]
        for a in attempts
        if a.get("status") != "accepted"
    ]
    if model_id == "deterministic" and failed:
        detail = "Blue proposal by the deterministic fallback after " + " | ".join(failed)
    elif accepted:
        detail = f"Blue proposal by {model_id}" + (
            f" after {len(failed)} rejected or failed attempt(s)" if failed else ""
        )
    else:
        detail = "Blue produced no accepted proposal: " + " | ".join(failed)
    return model_id, detail[:2000]


class BlueWorkflowService:
    """Blue as an Orchestrator ``BlueService``: ``run(blue_input, *, execution_context)``.

    Unlike ``CallableService`` it returns a ``WorkflowStepOutput``, so the audit record of the
    step carries Blue's provenance: the model id, the prompt version really used, the earlier
    rounds whose feedback was used, and every attempt with its status (``raw_output``). It also
    honours the step deadline: no work starts after it, and no model call is made after it.
    """

    def __init__(self, role, deadline_gateway: DeadlineGateway | None = None) -> None:
        self._role = role
        self._deadline_gateway = deadline_gateway

    def run(self, blue_input, *, execution_context=None):
        from shared_services.controller.services import ServiceAdapterError

        if execution_context is not None:
            execution_context.raise_if_cancelled()
        if self._deadline_gateway is not None:
            self._deadline_gateway.bind(execution_context)
        result = self._role.run(dict(blue_input))
        if "edits" not in result:  # an error_response: same mapping as WorkflowComponentAdapter
            category = result.get("category")
            if category not in {"validation", "missing_information", "dependency", "timeout", "internal"}:
                category = "internal"
            raise ServiceAdapterError(
                str(result.get("message") or "Blue returned error_response"),
                category=category, retryable=result.get("retryable") is True, details=result,
            )
        trace = self._role.last_trace or {}
        used = str(trace.get("proposer_used") or "")
        provenance = {
            "proposer_used": used,
            "prompt_version": trace.get("prompt_version") or result.get("prompt_version"),
            "feedback_rounds": trace.get("feedback_rounds", []),
            "notes": trace.get("notes", []),
            "attempts": [
                {k: a.get(k) for k in ("proposer", "source", "attempt", "status", "prompt_version", "reasons")
                 if a.get(k) is not None}
                for a in trace.get("attempts", [])
            ],
        }
        orchestrator_root = str(REPO_ROOT / "01_orchestrator")
        if orchestrator_root not in sys.path:
            sys.path.append(orchestrator_root)  # same namespaced import as platform_service
        _workflow_models = importlib.import_module("workflow.models")
        return _workflow_models.WorkflowStepOutput(
            messages={"blue_proposal": result},
            raw_output={"blue_proposal": result, "provenance": provenance},
            model_id=used.split(":", 1)[1] if used.startswith("llm:") else None,
            detail=f"blue proposal from {used or 'blue'}"
                   + (f"; learned from rounds {provenance['feedback_rounds']}" if provenance["feedback_rounds"] else ""),
        )


def build_blue_workflow_service(
    engine=None, *, provider: str | None = None, gateway=None, feedback_source=None,
    max_attempts: int | None = None, hosted_telemetry_confirmed: bool | None = None,
) -> BlueWorkflowService:
    """Same arguments as ``build_blue_service``; returns the audit- and deadline-aware service."""
    role, deadline_gateway = _build_role(
        engine, provider=provider, gateway=gateway, feedback_source=feedback_source,
        max_attempts=max_attempts, hosted_telemetry_confirmed=hosted_telemetry_confirmed,
    )
    return BlueWorkflowService(role, deadline_gateway)


def blue_input_from_context(ctx: dict, evidence_fixture: Path | str = DEFAULT_EVIDENCE_FIXTURE) -> dict:
    """Build a blue_input from Platform outputs, or the dev fixture when unconnected."""
    rr = ctx.get("round_request", {})
    base = json.loads(Path(evidence_fixture).read_text(encoding="utf-8"))
    blue_input = copy.deepcopy(base)
    blue_input["task_id"] = ctx.get("task_id") or rr.get("task_id") or base["task_id"]
    blue_input["prompt_version"] = (
        rr.get("versions", {}).get("blue_prompt")
        or rr.get("blue_prompt_version")
        or BLUE_PROMPT_VERSION
    )
    detection = rr.get("detection", {})
    for key in ("detection_id", "rule_version", "logic_summary"):
        if detection.get(key):
            blue_input["detection"][key] = detection[key]
    if detection.get("rule_text"):
        blue_input["detection"]["rule_text"] = detection["rule_text"]
    if detection.get("rule_language") == "splunk_spl":
        blue_input["detection"]["rule_format"] = "spl"
    elif detection.get("rule_language") == "sigma":
        blue_input["detection"]["rule_format"] = "sigma"

    results = ctx.get("results", {})
    present_roles = PLATFORM_EVIDENCE_ROLES.intersection(results)
    if present_roles and present_roles != PLATFORM_EVIDENCE_ROLES:
        missing = sorted(PLATFORM_EVIDENCE_ROLES - present_roles)
        raise ValueError(f"Platform evidence is incomplete; missing results: {missing}")
    if present_roles:
        _apply_platform_evidence(blue_input, rr, results)
    return blue_input


def _apply_platform_evidence(blue_input: dict, round_request: dict, results: dict) -> None:
    false_positives, must_detect = platform_evidence_cases(
        round_request,
        results["platform_execute"].payload,
        results["platform_labels"].payload,
        results["platform_baseline"].payload,
        task_id=blue_input["task_id"],
        detection_id=blue_input["detection"]["detection_id"],
    )
    blue_input["false_positives"] = false_positives
    blue_input["must_detect"] = must_detect


_EVENT_METADATA_FIELDS = ("host", "source", "sourcetype")
# blue_input observed_fields values are limited to 4000 characters. Longer values
# (whole scripts in PowerShell ScriptBlockText) are cut to the first 4000
# characters; the case's label_note records which fields were cut and their
# full length. No marker text is added to the value itself, so Blue cannot
# write an exclusion on text that is not in the event. The Judge still measures
# the full events in Splunk.
_MAX_OBSERVED_VALUE = 4000


def platform_evidence_cases(
    round_request: dict,
    telemetry: dict,
    labels: dict,
    baseline: dict,
    *,
    task_id: str,
    detection_id: str,
    observed_fields: list[str] | tuple[str, ...] | None = None,
) -> tuple[list[dict], list[dict]]:
    """Join verified telemetry, reviewed labels, and baseline matches into Blue cases.

    False positives are reviewed benign events the baseline matched; must-detect
    cases are the reviewed attack events the baseline matched. An exclusion can
    only remove matches, so attack events the baseline already misses cannot be
    lost and would only enlarge Blue's prompt. The Judge still measures every
    labelled event. Event identity is ``event_id`` in all three artifacts.

    ``observed_fields`` limits what each case copies from the event: only the
    named fields are taken from ``fields`` (or from the event's host/source/
    sourcetype metadata), so Blue receives what it may reason about and no
    other telemetry. Without it, every event field is copied.
    """
    from shared_services.datastore.validation import validate

    for contract, payload in (
        ("telemetry_evidence", telemetry),
        ("reviewed_label_set", labels),
        ("match_set", baseline),
    ):
        validation_result = validate(payload, contract)
        if validation_result is None or not validation_result.ok:
            detail = "no schema published" if validation_result is None else validation_result.summary()
            raise ValueError(f"Platform {contract} is invalid: {detail}")

    original_evidence = {
        key: value for key, value in telemetry.items() if key != "content_sha256"
    }
    expected_hash = hashlib.sha256(
        json.dumps(
            original_evidence,
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
            allow_nan=False,
        ).encode("utf-8")
    ).hexdigest()
    if telemetry["content_sha256"] != expected_hash:
        raise ValueError("Platform telemetry failed content-hash verification")

    dataset = round_request.get("dataset")
    if telemetry.get("task_id") != task_id or telemetry.get("detection_id") != detection_id:
        raise ValueError("Platform telemetry does not match the round task and detection")
    if labels.get("dataset") != dataset or baseline.get("dataset") != dataset:
        raise ValueError("Platform labels and baseline matches must use the frozen round dataset")
    if baseline.get("task_id") != task_id or baseline.get("detection_id") != detection_id:
        raise ValueError("Platform baseline matches do not match the round task and detection")
    if baseline.get("role") != "baseline":
        raise ValueError("Blue requires the baseline match set, not candidate matches")
    if labels.get("coverage", {}).get("complete") is not True:
        raise ValueError("Blue requires a complete reviewed label set")
    if labels["coverage"]["total_events"] != len(labels["labels"]):
        raise ValueError("Platform label coverage count does not match the reviewed labels")

    event_by_id = {}
    for event in telemetry.get("events", []):
        event_id = event.get("event_id")
        if not isinstance(event_id, str) or event_id in event_by_id:
            raise ValueError("Platform telemetry contains a missing or duplicate event_id")
        fields = event.get("fields")
        if observed_fields is None:
            if not isinstance(fields, dict) or not fields:
                raise ValueError(f"Platform telemetry event {event_id!r} has no fields")
            if any(not isinstance(value, str) for value in fields.values()):
                raise ValueError(f"Platform telemetry event {event_id!r} has non-string fields")
            event_by_id[event_id] = fields
        else:
            if not isinstance(fields, dict):
                raise ValueError(f"Platform telemetry event {event_id!r} has no fields")
            event_by_id[event_id] = event

    truncated: dict[str, list[str]] = {}

    def cut(event_id: str, values: dict) -> dict:
        out = {}
        for name, value in values.items():
            if isinstance(value, str) and len(value) > _MAX_OBSERVED_VALUE:
                truncated.setdefault(event_id, []).append(f"{name} ({len(value)} chars)")
                value = value[:_MAX_OBSERVED_VALUE]
            out[name] = value
        return out

    def observed(event_id: str) -> dict:
        if observed_fields is None:
            return cut(event_id, event_by_id[event_id])
        event = event_by_id[event_id]
        projected = {}
        for name in observed_fields:
            if name in event["fields"]:
                value = event["fields"][name]
            elif name in _EVENT_METADATA_FIELDS and name in event:
                value = event[name]
            else:
                continue
            if not isinstance(value, str):
                raise ValueError(
                    f"Platform telemetry event {event_id!r} field {name!r} is not a single string value"
                )
            projected[name] = value
        if not projected:
            raise ValueError(
                f"Platform telemetry event {event_id!r} has none of the fields Blue may observe"
            )
        return cut(event_id, projected)

    baseline_match_ids = {
        match["event_id"] for match in baseline.get("matches", [])
    }
    false_positives = []
    must_detect = []
    for label in labels.get("labels", []):
        event_id = label["event_id"]
        if label.get("review", {}).get("status") != "reviewed":
            raise ValueError(f"Platform label for event {event_id!r} is not reviewed")
        is_false_positive = label["label"] == "benign" and event_id in baseline_match_ids
        is_must_detect = label["label"] == "attack" and event_id in baseline_match_ids
        if not is_false_positive and not is_must_detect:
            continue
        if event_id not in event_by_id:
            raise ValueError(
                f"Platform telemetry is missing labelled event {event_id!r}"
            )
        case = {
            "evidence_reference": {
                "evidence_id": telemetry["evidence_id"],
                "evidence_type": "telemetry",
                "provenance_ref": (
                    f"evidence_store:{telemetry['evidence_id']}#{event_id};"
                    f"reviewed_label_set:{labels['label_set_id']}#{event_id}"
                ),
            },
            "observed_fields": observed(event_id),
        }
        notes = []
        scenario_id = label.get("scenario_id")
        if scenario_id:
            notes.append(f"Reviewed scenario: {scenario_id}")
        if event_id in truncated:
            notes.append(
                f"Only the first {_MAX_OBSERVED_VALUE} characters are shown of: "
                + ", ".join(truncated[event_id])
            )
        if notes:
            case["label_note"] = ". ".join(notes)[:500]
        (false_positives if is_false_positive else must_detect).append(case)
    if not false_positives or not must_detect:
        raise ValueError(
            "Platform evidence must include a baseline-matched benign event "
            "and at least one baseline-matched reviewed attack event"
        )
    return false_positives, must_detect
