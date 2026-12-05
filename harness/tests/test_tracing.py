"""LangSmith tracing: opt-in, fail-soft, offline in tests (the SDK client is never real)."""

import os

import pytest

from sherlog.config import Config, TracingConfig, load_config
from sherlog.llm import tracing
from sherlog.llm.client import FakeModel, ModelRequest

REQ = ModelRequest(model="small", system="s", prompt="p", purpose="identify", key="abc")


def test_project_config_sets_the_requested_destination():
    t = load_config("sherlog.toml").tracing
    assert t.enabled and t.endpoint == "https://api.smith.langchain.com"
    assert (t.agent_id, t.agent_environment) == ("lol", "local")
    assert Config().tracing.enabled is False  # library default: off


def test_disabled_means_untouched_model_and_no_key_stops():
    fake = FakeModel(by_key={"abc": "ok"})
    assert tracing.maybe_traced(fake, TracingConfig()) is fake
    tracing._status = None
    with pytest.raises(tracing.TracingError, match="LANGSMITH_API_KEY"):
        tracing.configure(TracingConfig(enabled=True, agent_id="lol"))


def test_invalid_agent_id_is_rejected(monkeypatch):
    monkeypatch.setenv("LANGSMITH_API_KEY", "test-not-a-real-key")
    monkeypatch.delenv("LANGSMITH_AGENT_ID", raising=False)
    from langsmith.utils import LangSmithUserError

    with pytest.raises(LangSmithUserError, match="agent id"):
        tracing.configure(TracingConfig(enabled=True, agent_id="Not Valid"))


def test_active_tracing_sets_env_and_wraps(monkeypatch):
    monkeypatch.setenv("LANGSMITH_API_KEY", "test-not-a-real-key")
    for name in ("LANGSMITH_ENDPOINT", "LANGSMITH_AGENT_ID", "LANGSMITH_AGENT_ENVIRONMENT"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("LANGSMITH_PROJECT", "legacy")
    cfg = TracingConfig(enabled=True, agent_id="lol")
    status = tracing.configure(cfg)
    assert status.active, status.reason
    assert os.environ["LANGSMITH_ENDPOINT"] == "https://api.smith.langchain.com"
    assert os.environ["LANGSMITH_AGENT_ID"] == "lol"
    assert os.environ["LANGSMITH_AGENT_ENVIRONMENT"] == "local"
    assert "LANGSMITH_PROJECT" not in os.environ
    for name in (
        "LANGSMITH_TRACING",
        "LANGSMITH_ENDPOINT",
        "LANGSMITH_AGENT_ID",
        "LANGSMITH_AGENT_ENVIRONMENT",
    ):
        monkeypatch.setenv(name, os.environ[name])  # restored after the test

    # Capture what traceable would send, without any network.
    seen = {}

    def fake_traceable(**kw):
        def deco(fn):
            def run(request):
                seen.update(kw, inputs=kw["process_inputs"]({"request": request}))
                out = fn(request)
                seen["outputs"] = kw["process_outputs"](out)
                return out

            return run

        return deco

    monkeypatch.setattr(tracing, "traceable", fake_traceable)
    model = tracing.maybe_traced(FakeModel(by_key={"abc": "ok"}), cfg, run_id="run-1")
    assert isinstance(model, tracing.TracedModel)
    assert model.complete(REQ).text == "ok"
    assert seen["name"] == "sherlog.identify"
    assert seen["metadata"]["thread_id"] == "run-1"
    assert seen["metadata"]["source_sha256"] == "abc"
    assert seen["inputs"]["prompt"] == "p" and seen["outputs"]["text"] == "ok"


@pytest.mark.parametrize("hide", ["hide_inputs", "hide_outputs"])
def test_hide_switches(monkeypatch, hide):
    monkeypatch.setenv("LANGSMITH_API_KEY", "test-not-a-real-key")
    env = "LANGSMITH_HIDE_INPUTS" if hide == "hide_inputs" else "LANGSMITH_HIDE_OUTPUTS"
    monkeypatch.delenv(env, raising=False)
    monkeypatch.setenv("LANGSMITH_AGENT_ID", "lol")
    status = tracing.configure(TracingConfig(enabled=True, **{hide: True}))
    assert status.active and os.environ[env] == "true"
    monkeypatch.setenv(env, "true")  # restored after the test
    monkeypatch.setenv("LANGSMITH_TRACING", "true")


def test_dotenv_loader_never_overrides_and_skips_empty(tmp_path, monkeypatch):
    from sherlog.config import load_dotenv

    env = tmp_path / ".env"
    env.write_text("# c\nLANGSMITH_API_KEY=\nSHERLOG_T1='a'\nexport SHERLOG_T2=b\nPATH=nope\n")
    monkeypatch.delenv("SHERLOG_T1", raising=False)
    monkeypatch.delenv("SHERLOG_T2", raising=False)
    loaded = load_dotenv(env)
    assert loaded == ["SHERLOG_T1", "SHERLOG_T2"]
    assert os.environ["SHERLOG_T1"] == "a" and os.environ["PATH"] != "nope"
    assert "LANGSMITH_API_KEY" not in os.environ
    monkeypatch.delenv("SHERLOG_T1")
    monkeypatch.delenv("SHERLOG_T2")


def test_trace_check_refuses_without_key(capsys, tmp_path, monkeypatch):
    from sherlog import cli

    monkeypatch.setattr(cli, "load_dotenv", lambda *a: [])  # ignore the developer's local.env
    with pytest.raises(tracing.TracingError, match="LANGSMITH_API_KEY"):
        cli.main(["trace-check", "--runs", str(tmp_path)])
