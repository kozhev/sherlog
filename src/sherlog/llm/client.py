"""Model interface. Tests and CI use FakeModel / ReplayModel and never call an API.

A ``ModelRequest`` is everything sent (logged verbatim in the run trace); a
``ModelResponse`` is the raw text back plus usage. Callers validate the text themselves.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Protocol, runtime_checkable

from pydantic import BaseModel, Field


class ModelRequest(BaseModel):
    model: str
    system: str
    prompt: str
    purpose: str  # "identify", "directive", "relevance", ...
    key: str | None = None  # stable lookup key for fakes (e.g. sha256)
    max_tokens: int = 2048
    output_schema: dict | None = None  # JSON Schema the answer must follow (structured output)

    def digest(self) -> str:
        blob = json.dumps(
            {
                "model": self.model,
                "system": self.system,
                "prompt": self.prompt,
                "output_schema": self.output_schema,
            },
            sort_keys=True,
        )
        return hashlib.sha256(blob.encode()).hexdigest()


class Usage(BaseModel):
    input_tokens: int | None = None  # includes cache reads/writes when the backend reports them
    output_tokens: int | None = None
    cache_read_tokens: int | None = None  # part of input_tokens served from the prompt cache
    cost_usd: float | None = None


class ModelResponse(BaseModel):
    text: str
    model: str
    usage: Usage = Field(default_factory=Usage)
    replayed: bool = False
    backend: str | None = None  # "claude-code", "api", "fake", ...
    elapsed_s: float | None = None


class ModelError(RuntimeError):
    """A backend failed to answer (CLI error, refusal, budget, timeout)."""


@runtime_checkable
class Model(Protocol):
    def complete(self, request: ModelRequest) -> ModelResponse: ...


class Chat(Protocol):
    """One conversation: each ``send`` adds a user turn and returns the model's reply,
    with the request as sent for this turn (system + this turn's text) for the record."""

    base: ModelRequest  # model, system, purpose and schema of every turn

    def send(self, text: str) -> tuple[ModelRequest, ModelResponse]: ...

    def close(self) -> None: ...


class OneShotChat:
    """A conversation over a one-shot ``Model`` (fakes, replays): every send puts all
    earlier turns into one prompt. ``ClaudeCodeModel.chat`` keeps a live session instead."""

    def __init__(self, model: Model, base: ModelRequest):
        self.model, self.base, self.turns = model, base, []

    def send(self, text: str) -> tuple[ModelRequest, ModelResponse]:
        self.turns.append(text)
        request = self.base.model_copy(update={"prompt": "\n\n".join(self.turns)})
        response = self.model.complete(request)
        # a reply can echo untrusted text: it must not close a wrapper in the next prompt
        self.turns.append(f"(your reply)\n{response.text.replace('</', '<\\/')}")
        return request, response

    def close(self) -> None:
        pass


def open_chat(model: Model, base: ModelRequest, budget_usd: float) -> Chat:
    """``base``: model, system, purpose, schema for every turn (its prompt is ignored)."""
    chat = getattr(model, "chat", None)
    return chat(base, budget_usd) if chat else OneShotChat(model, base)


class FakeModel:
    """Canned outputs keyed by ``request.key`` (usually sha256), then by purpose."""

    def __init__(
        self, by_key: dict[str, str] | None = None, by_purpose: dict[str, str] | None = None
    ):
        self.by_key = dict(by_key or {})
        self.by_purpose = dict(by_purpose or {})
        self.calls: list[ModelRequest] = []

    def complete(self, request: ModelRequest) -> ModelResponse:
        self.calls.append(request)
        if request.key is not None and request.key in self.by_key:
            text = self.by_key[request.key]
        elif request.purpose in self.by_purpose:
            text = self.by_purpose[request.purpose]
        else:
            raise KeyError(
                f"FakeModel has no answer for key={request.key!r} purpose={request.purpose!r}"
            )
        return ModelResponse(text=text, model=f"fake:{request.model}")


class ReplayModel:
    """Replays responses recorded in a run directory (``**/calls.jsonl``), by request digest."""

    def __init__(self, run_dir: str | Path):
        self.responses: dict[str, ModelResponse] = {}
        for path in sorted(Path(run_dir).rglob("calls.jsonl")):
            for line in path.read_text().splitlines():
                if not line.strip():
                    continue
                rec = json.loads(line)
                resp = ModelResponse.model_validate(rec["response"])
                self.responses[rec["request_digest"]] = resp

    def complete(self, request: ModelRequest) -> ModelResponse:
        digest = request.digest()
        if digest not in self.responses:
            raise KeyError(f"no recorded response for request {digest[:12]} ({request.purpose})")
        return self.responses[digest].model_copy(update={"replayed": True})


class RealModel:
    """Anthropic API client. Arrives in M4 (API key from an env var, model names from config)."""

    def __init__(self, *_, **__):
        raise NotImplementedError("RealModel arrives in milestone M4")

    def complete(self, request: ModelRequest) -> ModelResponse:  # pragma: no cover
        raise NotImplementedError
