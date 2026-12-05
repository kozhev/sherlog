"""Sherlog harness: stage 0 (peek) and stage 1 (identify).

Public API (kept small; the backend imports it later):
``peek``, ``peek_paths``, ``brief_directive``, ``identify``, ``relevance``, ``run_pipeline``.
"""

import sherlog.identify  # noqa: F401 - load the subpackage first, so the function below wins
from sherlog.models import (
    DirectiveBrief,
    Identification,
    PeekReport,
    Relevance,
    RunManifest,
)
from sherlog.peek import peek, peek_paths
from sherlog.pipeline import brief_directive, identify, relevance, run_pipeline

__all__ = [
    "DirectiveBrief",
    "Identification",
    "PeekReport",
    "Relevance",
    "RunManifest",
    "brief_directive",
    "identify",
    "peek",
    "peek_paths",
    "relevance",
    "run_pipeline",
]
