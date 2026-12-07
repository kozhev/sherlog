"""Model backend that calls Claude through the Claude Code CLI (``claude -p``).

Uses the CLI's own login (no API key in this project). Every call is isolated, because
prompts carry untrusted file content:

- ``--tools ""``: no built-in tools, so text in a sample cannot make it run anything
  (with ``--json-schema`` the only tool is the CLI's structured-output tool)
- ``--strict-mcp-config`` with no MCP config, ``--setting-sources ""``: no MCP servers,
  no user/project settings, hooks or plugins
- ``--system-prompt``: ours replaces Claude Code's default system prompt
- an empty temporary working directory, ``--no-session-persistence``
- ``--max-budget-usd`` per call
The prompt goes in on stdin, never on the command line.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
import time
from pathlib import Path

from sherlog.llm.client import ModelError, ModelRequest, ModelResponse, Usage


def find_claude(explicit: str | None = None) -> str:
    """``explicit``, else ``$SHERLOG_CLAUDE_PATH`` (machine-specific: local.env), else
    ``claude`` on PATH. A configured path that does not exist is an error, not skipped."""
    path = explicit or os.environ.get("SHERLOG_CLAUDE_PATH") or shutil.which("claude")
    if not path:
        raise ModelError(
            "Claude Code CLI not found: put `claude` on PATH or set SHERLOG_CLAUDE_PATH "
            "in local.env"
        )
    if not Path(path).is_file():
        raise ModelError(f"Claude Code CLI path does not exist: {path}")
    return path


class ClaudeCodeModel:
    """``Model`` backend. ``request.model`` is a CLI model name or alias (e.g. "sonnet")."""

    def __init__(
        self,
        binary: str | None = None,
        max_budget_usd: float = 0.5,
        timeout_s: float = 300.0,
        effort: str | None = None,
    ):
        self.binary = find_claude(binary)
        self.max_budget_usd = max_budget_usd
        self.timeout_s = timeout_s
        self.effort = effort

    def command(self, request: ModelRequest) -> list[str]:
        cmd = [
            self.binary,
            "-p",
            "--model",
            request.model,
            "--output-format",
            "json",
            "--tools",
            "",
            "--strict-mcp-config",
            "--setting-sources",
            "",
            "--system-prompt",
            request.system,
            "--no-session-persistence",
            "--max-budget-usd",
            str(self.max_budget_usd),
        ]
        if request.output_schema is not None:
            cmd += ["--json-schema", json.dumps(request.output_schema)]
        if self.effort:
            cmd += ["--effort", self.effort]
        return cmd

    def complete(self, request: ModelRequest) -> ModelResponse:
        start = time.monotonic()
        with tempfile.TemporaryDirectory(prefix="sherlog-cc-") as cwd:
            env = {k: v for k, v in os.environ.items() if not k.startswith("LANGSMITH_")}
            try:
                proc = subprocess.run(
                    self.command(request),
                    input=request.prompt,
                    capture_output=True,
                    text=True,
                    cwd=cwd,
                    env=env,
                    timeout=self.timeout_s,
                    check=False,
                )
            except subprocess.TimeoutExpired as exc:
                raise ModelError(f"claude -p timed out after {self.timeout_s}s") from exc
        elapsed = time.monotonic() - start
        try:
            out = json.loads(proc.stdout)
        except ValueError as exc:
            tail = (proc.stderr or proc.stdout)[-500:]
            raise ModelError(f"claude -p exit {proc.returncode}, not JSON: {tail}") from exc
        if out.get("is_error") or out.get("subtype") != "success":
            raise ModelError(
                f"claude -p failed: subtype={out.get('subtype')} "
                f"api_error={out.get('api_error_status')} result={str(out.get('result'))[:300]}"
            )
        if out.get("stop_reason") == "refusal":
            raise ModelError("model refused (stop_reason=refusal)")

        if request.output_schema is not None:
            if out.get("structured_output") is None:
                raise ModelError(
                    f"asked for structured output, got none: result={str(out.get('result'))[:300]}"
                )
            text = json.dumps(out["structured_output"], ensure_ascii=False)
        else:
            text = str(out["result"])
        # The CLI may use a small helper model too; report the one that wrote the answer.
        usage_by_model = out.get("modelUsage")
        if not usage_by_model:
            raise ModelError("claude -p returned no modelUsage: cannot tell which model answered")
        main = max(usage_by_model.items(), key=lambda kv: kv[1]["outputTokens"])
        stats = main[1]
        input_tokens = sum(
            stats.get(k, 0)
            for k in ("inputTokens", "cacheReadInputTokens", "cacheCreationInputTokens")
        )
        return ModelResponse(
            text=text,
            model=main[0],
            usage=Usage(
                input_tokens=input_tokens or None,
                output_tokens=stats.get("outputTokens"),
                cost_usd=out.get("total_cost_usd"),
            ),
            backend="claude-code",
            elapsed_s=round(elapsed, 2),
        )
