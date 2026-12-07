"""Optional LangSmith tracing of model calls (guidance: langchain-agent-tracing skill).

What is traced: every ``Model.complete`` call, as one run named ``sherlog.<purpose>``
(identify, directive, relevance...), with the exact request sent and the raw response.
The real model client (M4) should use the SDK's provider wrapper so its LLM span nests
under this run; never add a second wrapper around the same call.

Opt-in, never silently off:
- ``[tracing] enabled = true`` in ``sherlog.toml`` needs ``LANGSMITH_API_KEY`` in the
  environment (local.env); if it is missing, the run stops with TracingError instead of
  running untraced. ``enabled = false`` sends nothing.
- Tests never trace (``Config()`` defaults to disabled; conftest also clears the key).
- Traces leave the machine, like model calls do: with ``--redact`` the traced request is
  the redacted one, because it is the request the model saw. ``hide_inputs`` /
  ``hide_outputs`` drop payloads entirely.

Destination: agent addressing (``LANGSMITH_AGENT_ID`` + ``LANGSMITH_AGENT_ENVIRONMENT``).
Explicit environment variables win over ``sherlog.toml``. Legacy project variables are
removed from this process so the two addressing styles never mix.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field

from langsmith import traceable
from langsmith.address import agent_address
from langsmith.run_trees import get_cached_client

from sherlog.config import TracingConfig
from sherlog.llm.client import Chat, Model, ModelRequest, ModelResponse, open_chat

_LEGACY_DESTINATIONS = ("LANGSMITH_PROJECT", "LANGCHAIN_PROJECT", "LANGCHAIN_SESSION")


class TracingError(RuntimeError):
    """Tracing is enabled but cannot work: fix the config instead of running untraced."""


@dataclass
class TracingStatus:
    active: bool
    reason: str
    destination: dict[str, str] = field(default_factory=dict)


_status: TracingStatus | None = None


def configure(cfg: TracingConfig) -> TracingStatus:
    """Decide once per process whether to trace, and set the SDK's environment."""
    global _status
    if not cfg.enabled:
        _status = TracingStatus(False, "tracing disabled in config")
        return _status
    if not os.environ.get("LANGSMITH_API_KEY"):
        raise TracingError(
            "[tracing] enabled = true but LANGSMITH_API_KEY is not set: put it in local.env, "
            "or set enabled = false in sherlog.toml"
        )
    os.environ.setdefault("LANGSMITH_ENDPOINT", cfg.endpoint)
    if cfg.agent_id:
        os.environ.setdefault("LANGSMITH_AGENT_ID", cfg.agent_id)
    os.environ.setdefault("LANGSMITH_AGENT_ENVIRONMENT", cfg.agent_environment)
    agent = os.environ.get("LANGSMITH_AGENT_ID")
    env = os.environ["LANGSMITH_AGENT_ENVIRONMENT"]
    if not agent:
        raise TracingError("[tracing] enabled = true but no agent_id / LANGSMITH_AGENT_ID")
    agent_address(agent, env)  # the SDK's own validation; raises on a bad id or environment
    for name in _LEGACY_DESTINATIONS:  # do not combine with agent addressing
        os.environ.pop(name, None)
    if cfg.hide_inputs:
        os.environ["LANGSMITH_HIDE_INPUTS"] = "true"
    if cfg.hide_outputs:
        os.environ["LANGSMITH_HIDE_OUTPUTS"] = "true"
    os.environ["LANGSMITH_TRACING"] = "true"
    _status = TracingStatus(
        True,
        "tracing to LangSmith",
        {"endpoint": os.environ["LANGSMITH_ENDPOINT"], "agent_id": agent, "environment": env},
    )
    return _status


class TracedModel:
    """Wraps any ``Model``: each call becomes one LangSmith run, same result as unwrapped."""

    def __init__(self, inner: Model, run_id: str | None = None, version: str | None = None):
        self.inner = inner
        self.run_id = run_id
        self.version = version

    def complete(self, request: ModelRequest) -> ModelResponse:
        return self.traced(request, self.inner.complete)

    def chat(self, base: ModelRequest, budget_usd: float) -> TracedChat:
        return TracedChat(self, open_chat(self.inner, base, budget_usd))

    def traced(self, request: ModelRequest, call) -> ModelResponse:
        """``call(request)`` as one LangSmith run, with the request as sent."""
        # Stable, non-personal metadata only. thread_id groups one case's calls.
        metadata = {
            "purpose": request.purpose,
            "model": request.model,
            "request_digest": request.digest(),
            "source_sha256": request.key,
            "sherlog_version": self.version,
        }
        if self.run_id:
            metadata["thread_id"] = self.run_id
            metadata["sherlog_run_id"] = self.run_id

        @traceable(
            name=f"sherlog.{request.purpose}",
            run_type="chain",
            metadata=metadata,
            tags=["sherlog", request.purpose],
            process_inputs=lambda inputs: inputs["request"].model_dump(mode="json"),
            process_outputs=lambda out: out.model_dump(mode="json"),
        )
        def run(request: ModelRequest) -> ModelResponse:
            return call(request)

        return run(request)


class TracedChat:
    """Each turn of a conversation becomes one run; its input is that turn's text."""

    def __init__(self, model: TracedModel, inner: Chat):
        self.model, self.inner = model, inner

    def send(self, text: str) -> tuple[ModelRequest, ModelResponse]:
        sent: list[ModelRequest] = []

        def call(_request: ModelRequest) -> ModelResponse:
            request, response = self.inner.send(text)
            sent.append(request)
            return response

        response = self.model.traced(self.inner.base.model_copy(update={"prompt": text}), call)
        return sent[0], response

    def close(self) -> None:
        self.inner.close()


def maybe_traced(model: Model, cfg: TracingConfig, run_id: str | None = None) -> Model:
    """The model itself, or a ``TracedModel`` when tracing is active."""
    status = _status or configure(cfg)
    if not status.active:
        return model
    from importlib.metadata import version

    return TracedModel(model, run_id, version("sherlog"))


def flush() -> None:
    """Send pending traces before the process exits (the SDK exports in the background)."""
    if _status is None or not _status.active:
        return
    get_cached_client().flush()
