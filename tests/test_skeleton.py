"""M0: contracts, taxonomy, run dir, fake/replay models, CLI."""

import json

import pytest
from pydantic import ValidationError

import sherlog
from sherlog.cli import main
from sherlog.llm.client import FakeModel, Model, ModelRequest, ReplayModel
from sherlog.models import Identification, ParserRecommendation, PeekReport
from sherlog.runs import RunDir, safe_name
from sherlog.taxonomy import SignatureMap, load_signature_map, load_taxonomy


def test_public_api():
    for name in ("peek", "peek_paths", "brief_directive", "identify", "relevance", "run_pipeline"):
        assert callable(getattr(sherlog, name))
    assert sherlog.brief_directive("  ").empty_directive


def test_contracts_reject_unknown_fields_and_bad_values():
    with pytest.raises(ValidationError):
        PeekReport(
            source_id="a",
            filename="a",
            extension="",
            size_bytes=0,
            sha256="",
            md5="",
            physical_type="floppy",
        )
    ident = Identification(
        source_id="a",
        sha256="x",
        type_id="log.syslog.sshd",
        type_label="sshd",
        category="log",
        record_shape="line",
        parser_recommendation=ParserRecommendation(parser="syslog"),
        confidence=0.9,
        decided_by="model",
    )
    assert Identification.model_validate_json(ident.model_dump_json()) == ident
    with pytest.raises(ValidationError):
        Identification.model_validate({**ident.model_dump(), "confidence": 1.5})
    with pytest.raises(ValidationError):
        Identification.model_validate({**ident.model_dump(), "surprise": 1})


def test_taxonomy_v1():
    tax = load_taxonomy()
    ids = [t.id for t in tax.types]
    for required in (
        "log.syslog.sshd",
        "log.syslog.cisco_ios",
        "log.firewall.panos.traffic",
        "cloud.aws.cloudtrail",
        "eventlog.windows.evtx.security",
        "eventlog.windows.evtx.sysmon",
        "capture.pcap",
        "chat.whatsapp.android",
        "chat.whatsapp.ios",
        "chat.telegram.json",
        "email.eml",
        "email.mbox",
        "document.pdf",
        "document.docx",
        "spreadsheet.xlsx",
        "finance.bank_statement.csv",
        "browser.chrome.history",
        "location.gpx",
        "calendar.ics",
        "contacts.vcf",
        "image.photo",
        "executable.elf",
        "executable.pe",
        "source_code.python",
        "config.yaml",
        "generic.csv",
        "generic.json_lines",
        "generic.text",
    ):
        assert required in ids, required
    assert tax.is_valid_answer("new:chat.signal.backup")
    assert not tax.is_valid_answer("new:Bad Id")
    assert not tax.is_valid_answer("log.nope")
    assert {t.id for t in tax.branch("log.syslog.x")} >= {"log.syslog", "log.syslog.sshd"}
    assert all(t.default_parser for t in tax.types)
    non_security = {"chat", "email", "document", "finance", "location", "calendar", "contacts"}
    assert non_security <= set(tax.categories)


def test_signature_map_points_only_at_taxonomy_ids():
    tax = load_taxonomy()
    assert load_signature_map().check(tax) == []
    bad = SignatureMap(version=1, map={"lnav:syslog_log": ["log.nope"], "noprefix": []})
    assert len(bad.check(tax)) == 2
    assert not any(hasattr(t, "fingerprints") for t in tax.types)


def test_run_dir_and_replay(tmp_path):
    run = RunDir(tmp_path / "runs", run_id="r1")
    assert safe_name("a.zip!/logs/x y.log") == "a.zip__logs__x_y.log"
    fake = FakeModel(by_key={"sha-1": '{"ok": true}'})
    assert isinstance(fake, Model)
    req = ModelRequest(model="small", system="s", prompt="p", purpose="identify", key="sha-1")
    resp = fake.complete(req)
    assert resp.text == '{"ok": true}' and fake.calls == [req]
    where = run.source_dir("a.zip!/x.log")
    run.log_call(where, req, resp, 0.01)
    run.write_json("manifest.json", {"run_id": run.run_id})
    assert json.loads((run.path / "manifest.json").read_text())["run_id"] == "r1"
    replay = ReplayModel(run.path)
    again = replay.complete(req)
    assert again.text == resp.text and again.replayed
    with pytest.raises(KeyError):
        replay.complete(req.model_copy(update={"prompt": "other"}))
    with pytest.raises(KeyError):
        fake.complete(req.model_copy(update={"key": "unknown"}))


def test_cli_peek_and_stubs(tmp_path, capsys):
    p = tmp_path / "a.log"
    p.write_text("Nov 03 14:02:05 web01 sshd[1]: hello\n")
    assert main(["peek", str(p)]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["physical_type"] == "text" and out["line_count"] == 1
    assert main(["peek", "--table", str(p)]) == 0
    assert "a.log" in capsys.readouterr().out
    assert main(["peek", str(tmp_path / "missing.log")]) == 1
    capsys.readouterr()
    assert main(["identify", str(p), "--no-model", "--runs", str(tmp_path / "runs")]) == 0
    assert main(["run", str(tmp_path), "--directive", "x"]) == 2
