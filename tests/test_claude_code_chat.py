"""ClaudeCodeChat against a fake ``claude`` that speaks stream-json (no real CLI)."""

import json
import sys

import pytest

from sherlog.llm.claude_code import ClaudeCodeModel
from sherlog.llm.client import ModelError, ModelRequest

# Echoes each user turn back as structured output. Usage is summed over the session,
# as the real CLI reports it. Turn text "die" ends the process.
FAKE = r"""
import json, sys
cost = tokens = cached = 0
for n, line in enumerate(sys.stdin, 1):
    text = json.loads(line)["message"]["content"]
    if text.startswith("die"):
        print("boom", file=sys.stderr)
        sys.exit(3)
    cost += 0.01 * n
    tokens += 100 * n
    cached += 90 * (n - 1)
    print(json.dumps({"type": "system", "subtype": "init"}), flush=True)
    print(json.dumps({
        "type": "result", "subtype": "success", "is_error": False,
        "structured_output": {"echo": text}, "total_cost_usd": cost,
        "modelUsage": {"m": {"inputTokens": tokens, "outputTokens": 5 * n,
                             "cacheReadInputTokens": cached, "cacheCreationInputTokens": 0}},
    }), flush=True)
"""


@pytest.fixture
def cli(tmp_path):
    path = tmp_path / "claude"
    path.write_text(f"#!{sys.executable}\n{FAKE}")
    path.chmod(0o755)
    return ClaudeCodeModel(binary=str(path), timeout_s=20)


BASE = ModelRequest(model="m", system="s", prompt="", purpose="agent_step", output_schema={})


def test_turns_share_one_process_and_usage_is_per_turn(cli):
    chat = cli.chat(BASE, budget_usd=1.0)
    try:
        _, a1 = chat.send("first")
        r2, a2 = chat.send("second")
    finally:
        chat.close()
    assert r2.prompt == "second" and json.loads(a2.text) == {"echo": "second"}
    assert (a1.usage.cost_usd, a2.usage.cost_usd) == (0.01, 0.02)
    assert (a1.usage.input_tokens, a2.usage.input_tokens) == (100, 290)  # 200 new + 90 cached
    assert a2.usage.cache_read_tokens == 90


def test_a_session_that_dies_is_an_error(cli):
    chat = cli.chat(BASE, budget_usd=1.0)
    try:
        with pytest.raises(ModelError, match=r"session ended .*boom"):
            chat.send("die now")
    finally:
        chat.close()
