"""Build a ready-to-use BlueEngine from configuration."""

from __future__ import annotations

import os

from .adapters.deterministic import DeterministicProposer
from .adapters.gateways.factory import build_gateway
from .adapters.llm import LLMProposer
from .core.engine import BlueEngine


def build_engine(provider: str | None = None, *, gateway=None, allow_partial: bool | None = None,
                 evidence=None, feedback_source=None, model_attempts: int | None = None) -> BlueEngine:
    """Engine from env/arguments.

    - no provider (default): deterministic proposer only, no AI.
    - mock / anthropic / openai: LLM proposer, with the deterministic proposer as fallback.
    ``gateway`` overrides the provider (inject any ModelGateway).
    ``feedback_source``: optional FeedbackSource with the judge's verdicts on earlier rounds.
    ``model_attempts`` (env ``BLUE_MODEL_MAX_ATTEMPTS``, default 1): how many times the model is
    asked when its output is unusable.
    """
    if allow_partial is None:
        allow_partial = os.environ.get("BLUE_ALLOW_PARTIAL", "").lower() in ("1", "true", "yes")
    if model_attempts is None:
        model_attempts = int(os.environ.get("BLUE_MODEL_MAX_ATTEMPTS", "1") or "1")
    gateway = gateway if gateway is not None else build_gateway(provider)
    proposer = LLMProposer(gateway, max_attempts=model_attempts) if gateway is not None else DeterministicProposer()
    return BlueEngine(proposer, evidence=evidence, feedback_source=feedback_source, allow_partial=allow_partial)
