from pathlib import Path

import pytest

from sherlog.config import Config

HARNESS = Path(__file__).resolve().parents[1]
SAMPLES = HARNESS.parent / "samples"


@pytest.fixture
def samples() -> Path:
    if not (SAMPLES / "edge-cases").is_dir():
        pytest.skip("samples/ not present (git-ignored)")
    return SAMPLES


@pytest.fixture
def cfg() -> Config:
    return Config()


@pytest.fixture(autouse=True)
def _offline(monkeypatch):
    """Tests never trace or call out: no LangSmith key, tracing state reset."""
    from sherlog.llm import tracing

    for name in ("LANGSMITH_API_KEY", "LANGCHAIN_API_KEY", "LANGSMITH_TRACING"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(tracing, "_status", None)
