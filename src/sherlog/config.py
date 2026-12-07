"""One config: ``sherlog.toml`` (optional) overrides the defaults below.

Budgets for streaming passes are bytes and lines, never seconds, so results do not
depend on machine speed. The only time limit is the peek watchdog, a safety net that
turns a result into ``status: error``.
"""

from __future__ import annotations

import tomllib
from pathlib import Path

from pydantic import BaseModel, ConfigDict

MB = 1024 * 1024


class _Section(BaseModel):
    model_config = ConfigDict(extra="forbid")


class PeekConfig(_Section):
    head_bytes: int = 64 * 1024
    tail_bytes: int = 64 * 1024
    scan_budget_bytes: int = 512 * MB  # line stats + profile
    json_scan_budget_bytes: int = 8 * MB  # structural JSON walk (record counting)
    head_lines: int = 15
    tail_lines: int = 10
    middle_windows: int = 3
    middle_window_lines: int = 5
    sample_line_chars: int = 512
    sample_total_chars: int = 16 * 1024
    line_keep_chars: int = 4096  # longest line prefix kept in memory while streaming
    profile_top_shapes: int = 30
    profile_max_clusters: int = 1024  # Drain3 max_clusters (LRU), as in its example config
    profile_max_lines: int = 200_000  # lines fed to Drain3; the rest are only counted
    use_magika: bool = True  # second vote, recorded only (never decides the type)
    strings_min_len: int = 6
    strings_max: int = 60
    huge_bytes: int = 1024 * MB
    watchdog_seconds: float = 300.0  # safety net only


class ContainerConfig(_Section):
    max_depth: int = 3
    max_members: int = 200
    max_total_bytes: int = 200 * MB  # decompressed, per container
    max_ratio: float = 100.0  # decompressed : compressed
    buffer_member_bytes: int = 8 * MB  # smaller members are held in memory, larger re-streamed


class ModelConfig(_Section):
    """Model backends. Model names live here, never in logic."""

    backend: str = "claude-code"  # claude-code (CLI login) | api (M4)
    identify_model: str = "sonnet"  # CLI alias or full model id
    max_budget_usd_per_call: float = 0.5
    timeout_s: float = 300.0
    effort: str | None = None  # CLI --effort; None = the model's default
    agent_model: str = "sonnet"
    agent_max_steps: int = 16
    agent_budget_usd: float = 3.0  # list-price estimate across the agent's steps


class ToolsConfig(_Section):
    """External analysis tools (stage 2). Images are pinned by digest; paths are relative
    to the repository root. scripts/fetch_tools.sh downloads the binary and rule sets."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    zeek_image: str = (
        "zeek/zeek@sha256:3e411089767bdcb3c5e6c07c1326d8bbad95a7a5515c7fc345ca48373ca66366"
    )
    suricata_image: str = (
        "jasonish/suricata@sha256:d5a3a1785299ab40918d465e54fedf8e3afeeedba76bb64b0cc74dbc20bda2c3"
    )
    suricata_rules_dir: str = ".tools/suricata/lib"  # ET Open, from suricata-update
    hayabusa_path: str = ".tools/hayabusa/hayabusa-4.4.0-lin-x64-musl"
    timeout_s: float = 900.0


class TracingConfig(_Section):
    """LangSmith tracing of model calls. Also needs LANGSMITH_API_KEY in the environment."""

    enabled: bool = False
    endpoint: str = "https://api.smith.langchain.com"
    agent_id: str | None = None  # LangSmith agent id (DNS label); env LANGSMITH_AGENT_ID wins
    agent_environment: str = "local"  # local | development | staging | production
    hide_inputs: bool = False  # drop request payloads from traces entirely
    hide_outputs: bool = False


class Config(_Section):
    strict: bool = False  # re-raise per-file errors (full traceback) instead of status: error
    peek: PeekConfig = PeekConfig()
    containers: ContainerConfig = ContainerConfig()
    model: ModelConfig = ModelConfig()
    tools: ToolsConfig = ToolsConfig()
    tracing: TracingConfig = TracingConfig()
    taxonomy_path: str | None = None


def load_dotenv(path: str | Path) -> list[str]:
    """Load ``KEY=VALUE`` lines into the environment; existing variables win.

    Returns the names it set (never the values). Empty values are skipped, so an unfilled
    ``LANGSMITH_API_KEY=`` keeps tracing off.
    """
    import os

    p = Path(path)
    if not p.is_file():
        return []
    loaded = []
    for raw in p.read_text().splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.removeprefix("export ").partition("=")
        key, value = key.strip(), value.strip().strip("\"'")
        if key and value and key not in os.environ:
            os.environ[key] = value
            loaded.append(key)
    return loaded


REPO_ROOT = Path(__file__).resolve().parents[2]  # local.env, samples/, runs/, .tools/ live here
DEFAULT_CONFIG = REPO_ROOT / "sherlog.toml"


def load_config(path: str | Path | None = None) -> Config:
    """Load ``path`` or the repository's ``sherlog.toml``. A missing explicit path is an error."""
    p = Path(path) if path else DEFAULT_CONFIG
    if not p.is_file():
        if path:
            raise FileNotFoundError(f"config not found: {p}")
        return Config()
    with p.open("rb") as fh:
        return Config.model_validate(tomllib.load(fh))
