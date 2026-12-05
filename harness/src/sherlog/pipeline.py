"""Stage 1 entry points. Signatures are the contract; bodies land in M3-M5."""

from __future__ import annotations

from collections.abc import Sequence
from pathlib import Path

from sherlog.llm.client import Model
from sherlog.models import DirectiveBrief, Identification, PeekReport, Relevance, RunManifest


def brief_directive(directive: str, model: Model | None = None) -> DirectiveBrief:
    """Directive -> structured brief (AI, once per run). Empty directive needs no model."""
    if not directive.strip():
        return DirectiveBrief(directive=directive, empty_directive=True)
    raise NotImplementedError("directive brief arrives in milestone M5")


def identify(
    report: PeekReport, model: Model | None = None, model_name: str | None = None
) -> Identification:
    """Stage 1a: what the file is. Never sees the directive. Prompt v0, no detectors yet."""
    from sherlog.config import load_config
    from sherlog.identify.agent import identify_report
    from sherlog.llm.claude_code import ClaudeCodeModel

    cfg = load_config()
    if model is None:
        m = cfg.model
        model = ClaudeCodeModel(None, m.max_budget_usd_per_call, m.timeout_s, m.effort)
    return identify_report(report, model, model_name or cfg.model.identify_model)


def relevance(
    brief: DirectiveBrief, items: Sequence[tuple[PeekReport, Identification]], model: Model
) -> list[Relevance]:
    """Stage 1b: relevance of each identified source to the directive."""
    raise NotImplementedError("relevance arrives in milestone M5")


def run_pipeline(
    paths: Sequence[str | Path], directive: str = "", model: Model | None = None
) -> RunManifest:
    raise NotImplementedError("run_pipeline arrives in milestone M5")
