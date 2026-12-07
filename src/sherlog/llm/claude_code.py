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

import contextlib
import json
import os
import queue
import shutil
import subprocess
import tempfile
import threading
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
        return _response(out, request, elapsed)

    def chat(self, base: ModelRequest, budget_usd: float) -> ClaudeCodeChat:
        return ClaudeCodeChat(self, base, budget_usd)


class ClaudeCodeChat:
    """One conversation in one ``claude -p`` process (stream-json in and out), with the
    same isolation as ``complete``. Each ``send`` is a user turn; the earlier turns are
    served from the prompt cache, so a step pays for its new text only. The CLI reports
    usage summed over the session: each turn's share is the difference."""

    def __init__(self, cc: ClaudeCodeModel, base: ModelRequest, budget_usd: float):
        self.cc, self.base = cc, base
        self.cwd = tempfile.TemporaryDirectory(prefix="sherlog-cc-")
        # a stderr pipe nobody reads could block the CLI; closed in close()
        self.stderr = tempfile.TemporaryFile(mode="w+")  # noqa: SIM115
        cmd = cc.command(base)
        cmd[cmd.index("--output-format") + 1] = "stream-json"
        # the cap covers the whole session: the caller's budget plus one forced last answer
        cmd[cmd.index("--max-budget-usd") + 1] = str(budget_usd + cc.max_budget_usd)
        cmd += ["--input-format", "stream-json", "--verbose"]
        env = {k: v for k, v in os.environ.items() if not k.startswith("LANGSMITH_")}
        self.proc = subprocess.Popen(
            cmd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=self.stderr,
            text=True,
            cwd=self.cwd.name,
            env=env,
        )
        self.lines: queue.Queue[str | None] = queue.Queue()
        self.reader = threading.Thread(target=self._read, daemon=True)
        self.reader.start()
        self.spent: dict = {}  # session totals so far: cost and main-model token counts

    def _read(self) -> None:
        for line in self.proc.stdout:
            self.lines.put(line)
        self.lines.put(None)  # process ended

    def send(self, text: str) -> tuple[ModelRequest, ModelResponse]:
        request = self.base.model_copy(update={"prompt": text})
        start = time.monotonic()
        msg = {"type": "user", "message": {"role": "user", "content": text}}
        self.proc.stdin.write(json.dumps(msg) + "\n")
        self.proc.stdin.flush()
        while True:
            left = self.cc.timeout_s - (time.monotonic() - start)
            try:
                line = self.lines.get(timeout=max(left, 0.01))
            except queue.Empty as exc:
                raise ModelError(f"claude -p session: no reply after {self.cc.timeout_s}s") from exc
            if line is None:
                self.stderr.seek(0)
                err = self.stderr.read()[-500:]
                raise ModelError(f"claude -p session ended (exit {self.proc.wait()}): {err}")
            out = json.loads(line)
            if out.get("type") == "result":
                break
        response = _response(out, request, time.monotonic() - start, self.spent)
        return request, response

    def close(self) -> None:
        """End the session (EOF on stdin) and release its pipes and folder."""
        with contextlib.suppress(BrokenPipeError):  # the process may be gone already
            self.proc.stdin.close()
        try:
            self.proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            self.proc.wait()
        self.reader.join(timeout=5)  # stdout is at EOF once the process is gone
        self.proc.stdout.close()
        self.stderr.close()
        self.cwd.cleanup()


def _response(out: dict, request: ModelRequest, elapsed: float, spent: dict | None = None):
    """The CLI's result message -> ModelResponse. ``spent``: session totals before this
    turn (updated here); usage is then this turn's share."""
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
    name, stats = max(usage_by_model.items(), key=lambda kv: kv[1]["outputTokens"])
    totals = {
        "cost": out.get("total_cost_usd") or 0.0,
        "input": sum(
            stats.get(k, 0)
            for k in ("inputTokens", "cacheReadInputTokens", "cacheCreationInputTokens")
        ),
        "output": stats.get("outputTokens", 0),
        "cache_read": stats.get("cacheReadInputTokens", 0),
    }
    turn = {k: v - (spent or {}).get(k, 0) for k, v in totals.items()}
    if spent is not None:
        spent.update(totals)
    return ModelResponse(
        text=text,
        model=name,
        usage=Usage(
            input_tokens=turn["input"] or None,
            output_tokens=turn["output"],
            cache_read_tokens=turn["cache_read"],
            cost_usd=round(turn["cost"], 6),
        ),
        backend="claude-code",
        elapsed_s=round(elapsed, 2),
    )
