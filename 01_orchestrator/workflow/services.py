"""Protocols describing services the workflow invokes.

Implementations are supplied by the application composition root. Keeping
them injectable avoids coupling round management to role or database clients.
"""

from __future__ import annotations

from typing import Any, Mapping, Protocol

from .models import BlueInputContext, WorkflowExecutionContext, WorkflowStepOutput


class RedService(Protocol):
    """Injected services must enforce the supplied deadline for outbound I/O.

    Check ``raise_if_cancelled()`` before side effects and between blocking
    operations. Use ``idempotency_key`` when remote completion can be ambiguous.
    """

    def run(
        self, red_input: Mapping[str, Any], *, execution_context: WorkflowExecutionContext
    ) -> Mapping[str, Any] | WorkflowStepOutput: ...


class BlueService(Protocol):
    def run(
        self, blue_input: Mapping[str, Any], *, execution_context: WorkflowExecutionContext
    ) -> Mapping[str, Any] | WorkflowStepOutput: ...


class PlatformService(Protocol):
    def collect_telemetry(
        self,
        round_request: Mapping[str, Any],
        red_proposal: Mapping[str, Any],
        *,
        execution_context: WorkflowExecutionContext,
    ) -> WorkflowStepOutput: ...

    def verify_evidence(
        self,
        round_request: Mapping[str, Any],
        red_proposal: Mapping[str, Any],
        telemetry_ref: str,
        *,
        execution_context: WorkflowExecutionContext,
    ) -> WorkflowStepOutput: ...

    def build_blue_context(
        self,
        round_request: Mapping[str, Any],
        artifacts: Mapping[str, Mapping[str, Any]],
        *,
        execution_context: WorkflowExecutionContext,
    ) -> BlueInputContext: ...

    def execute_candidate(
        self,
        round_request: Mapping[str, Any],
        blue_proposal: Mapping[str, Any],
        baseline_match_set: Mapping[str, Any] | None,
        *,
        execution_context: WorkflowExecutionContext,
    ) -> WorkflowStepOutput: ...


class JudgeService(Protocol):
    def run(
        self, judge_input: Mapping[str, Any], *, execution_context: WorkflowExecutionContext
    ) -> Mapping[str, Any] | WorkflowStepOutput: ...


class WorkflowServices(Protocol):
    """Services required to execute one complete round."""

    red: RedService
    platform: PlatformService
    blue: BlueService
    judge: JudgeService

