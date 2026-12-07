"""Peek on synthetic files built in tmp_path: runs without samples/."""

import bz2
import gzip
import io
import json
import lzma
import shutil
import tarfile
import zipfile
from compression import zstd
from pathlib import Path

import pytest

from sherlog.config import Config
from sherlog.peek import peek, peek_paths, peek_tree
from sherlog.source import Source

SYSLOG = "Nov 03 14:02:05 web01 sshd[2211]: Failed password for root from 203.0.113.45 port 22\n"


def write(tmp_path: Path, name: str, data: bytes) -> Path:
    p = tmp_path / name
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_bytes(data)
    return p


def test_same_bytes_same_report(tmp_path):
    lines = "".join(
        f"2026-11-03T14:{i // 60 % 60:02d}:{i % 60:02d}Z job={i} ok\n" for i in range(5000)
    )
    p = write(tmp_path, "app.log", lines.encode())
    a = peek(p).model_dump_json()
    b = peek(p).model_dump_json()
    assert a == b


def test_samples_head_tail_middle(tmp_path):
    lines = "".join(f"line {i:05d} value={i * 7}\n" for i in range(1, 10001))
    r = peek(write(tmp_path, "big.log", lines.encode()))
    assert r.line_count == 10000
    assert [x.line_no for x in r.samples.head][:2] == [1, 2]
    assert r.samples.tail[-1].line_no == 10000
    assert len(r.samples.middle) == 3
    starts = [w[0].line_no for w in r.samples.middle]
    assert starts == sorted(starts) and 1000 < starts[1] < 9000
    for w in r.samples.middle:  # offsets are exact byte offsets
        assert w[0].offset == lines.encode().index(w[0].text.encode())
    assert r.profile.distinct_shapes == 1 and r.profile.shapes[0].count == 10000


def test_scan_budget_cuts_short_but_hash_is_full(tmp_path):
    data = (SYSLOG * 20000).encode()
    p = write(tmp_path, "auth.log", data)
    cfg = Config()
    cfg.peek.scan_budget_bytes = 100_000
    r = peek(p, cfg)
    assert not r.scan_complete and r.bytes_scanned == 100_000
    assert r.profile.complete is False
    import hashlib

    assert r.sha256 == hashlib.sha256(data).hexdigest()
    assert r.samples.tail and r.samples.tail[-1].line_no is None  # read from the real end
    assert r.samples.tail[-1].offset == len(data) - len(SYSLOG)


def test_json_lines_vs_document(tmp_path):
    jl = "".join(json.dumps({"ts": i, "msg": "x"}) + "\n" for i in range(50))
    r = peek(write(tmp_path, "eve.json", jl.encode()))
    assert r.physical_type == "json_lines" and r.structure.fields["records"] == 50
    doc = json.dumps({"name": "chat", "messages": [{"id": i} for i in range(30)]}, indent=1)
    r = peek(write(tmp_path, "result.json", doc.encode()))
    assert r.physical_type == "json_document"
    assert r.structure.fields["records_path"] == "$.messages"
    assert r.structure.fields["records_count"] == 30
    r = peek(write(tmp_path, "broken.json", b'{"a": [1, 2, '))
    assert r.physical_type == "json_document" and r.flags.truncated
    r = peek(write(tmp_path, "notjson.log", b"[INFO] started\n[WARN] slow\n"))
    assert r.physical_type == "text"


@pytest.mark.parametrize(
    ("name", "data", "physical"),
    [
        ("x.xml", b'<?xml version="1.0"?><gpx></gpx>', "xml"),
        ("x.html", b"<!DOCTYPE html><html><body>hi</body></html>", "html"),
        ("run.sh", b"#!/bin/sh\necho hi\n", "script"),
        ("x.jpg", b"\xff\xd8\xff\xe0" + b"\x00" * 64, "image"),
        ("x.pdf", b"%PDF-1.7\n%...\n", "pdf"),
        ("x.7z", b"7z\xbc\xaf\x27\x1c" + b"\x00" * 32, "archive_7z"),
        ("x.rar", b"Rar!\x1a\x07\x01\x00" + b"\x00" * 32, "archive_rar"),
        ("x.pcapng", b"\x0a\x0d\x0d\x0a\x1c\x00\x00\x00\x4d\x3c\x2b\x1a" + b"\x00" * 16, "pcapng"),
    ],
)
def test_magic_sniffing(tmp_path, name, data, physical):
    r = peek(write(tmp_path, name, data))
    assert r.status == "ok" and r.physical_type == physical, r.error


def _png() -> bytes:
    import struct
    import zlib

    def chunk(kind: bytes, data: bytes) -> bytes:
        body = kind + data
        return struct.pack(">I", len(data)) + body + struct.pack(">I", zlib.crc32(body))

    ihdr = struct.pack(">IIBBBBB", 1, 1, 8, 0, 0, 0, 0)
    return (
        b"\x89PNG\r\n\x1a\n"
        + chunk(b"IHDR", ihdr)
        + chunk(b"IDAT", zlib.compress(b"\x00\x00"))
        + chunk(b"IEND", b"")
    )


def test_valid_files_are_sniffed_by_libmagic(tmp_path):
    import sqlite3

    png = write(tmp_path, "x.png", _png())
    db = tmp_path / "x.db"
    with sqlite3.connect(db) as con:
        con.execute("create table t (a)")
    con.close()
    for path, physical in ((png, "image"), (db, "sqlite")):
        r = peek(path)
        assert r.physical_type == physical and r.sniff.decided_by == "libmagic", r.sniff


def test_fake_headers_are_not_trusted(tmp_path):
    # A magic number followed by zeros is not a file. libmagic says "data"; nothing guesses.
    r = peek(write(tmp_path, "x.png", b"\x89PNG\r\n\x1a\n" + b"\x00" * 64))
    assert r.physical_type == "binary_unknown" and r.sniff.decided_by == "encoding_check"


def test_pe_and_elf_are_executables_never_run(tmp_path):
    pe = bytearray(b"MZ" + b"\x00" * 0x3A + (0x40).to_bytes(4, "little") + b"PE\x00\x00")
    r = peek(write(tmp_path, "evil.txt", bytes(pe) + b"\x00" * 200))
    assert r.physical_type == "executable_pe" and r.flags.executable and r.extension_mismatch
    true_bin = shutil.which("true")
    if true_bin:
        r = peek(true_bin)
        assert r.physical_type == "executable_elf" and r.samples.strings


def test_ooxml_detected_inside_zip(tmp_path):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("[Content_Types].xml", "<Types/>")
        z.writestr("word/document.xml", "<w:document/>")
    r = peek(write(tmp_path, "letter.docx", buf.getvalue()))
    assert r.physical_type == "office_ooxml" and not r.extension_mismatch
    assert r.container is None  # a document, not a container of evidence


def test_tar_variants(tmp_path):
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w") as t:
        info = tarfile.TarInfo("logs/auth.log")
        info.size = len(SYSLOG)
        t.addfile(info, io.BytesIO(SYSLOG.encode()))
    for name, data in (
        ("a.tar", raw.getvalue()),
        ("a.tar.bz2", bz2.compress(raw.getvalue())),
        ("a.tar.xz", lzma.compress(raw.getvalue())),
        ("a.tar.zst", zstd.compress(raw.getvalue())),
    ):
        reports = peek_tree(Source.from_path(write(tmp_path, name, data)))
        assert reports[0].physical_type == "archive_tar", name
        assert [r.source_id.split("!/")[-1] for r in reports[1:]] == ["logs/auth.log"], name
        assert reports[1].line_count == 1


def test_nested_gzip_depth_cap(tmp_path):
    data = SYSLOG.encode()
    name = "x.log"
    for _ in range(5):
        data = gzip.compress(data, mtime=0)
        name += ".gz"
    reports = peek_tree(Source.from_path(write(tmp_path, name, data)))
    assert max(r.depth for r in reports) == 3  # max depth
    deepest_container = next(r for r in reports if r.depth == 3)
    assert any("max depth" in s.reason for s in deepest_container.container.skipped)


def test_zip_member_cap_and_skips(tmp_path):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for i in range(10):
            z.writestr(f"m{i:02d}.log", SYSLOG)
        z.writestr("/abs/path.log", SYSLOG)
    cfg = Config()
    cfg.containers.max_members = 4
    reports = peek_tree(Source.from_path(write(tmp_path, "bundle.zip", buf.getvalue())), cfg)
    top = reports[0]
    assert len(reports) == 1 + 4
    assert top.container.member_count == 11
    assert sum("max 4 members" in s.reason for s in top.container.skipped) == 7
    assert "/abs/path.log" in top.container.suspicious_paths


def test_one_bad_file_never_fails_a_run(tmp_path, monkeypatch):
    good = write(tmp_path, "d/good.log", SYSLOG.encode())
    write(tmp_path, "d/bad.log", SYSLOG.encode())
    (tmp_path / "d/link.log").symlink_to(good)

    import importlib

    peek_mod = importlib.import_module("sherlog.peek.peek")  # the package re-exports peek()

    real = peek_mod._text_pass

    def boom(source, *a, **k):
        if source.name == "bad.log":
            raise RuntimeError("disk on fire")
        return real(source, *a, **k)

    monkeypatch.setattr(peek_mod, "_text_pass", boom)
    reports = peek_paths([tmp_path / "d"])
    by_name = {Path(r.source_id).name: r for r in reports}
    assert by_name["good.log"].status == "ok"
    assert by_name["bad.log"].status == "error" and "disk on fire" in by_name["bad.log"].error
    assert "[at " in by_name["bad.log"].error  # says where it broke
    assert by_name["link.log"].status == "error" and "symlink" in by_name["link.log"].error
    assert [Path(r.source_id).name for r in reports] == ["bad.log", "good.log", "link.log"]


def test_watchdog_turns_result_into_error(tmp_path):
    cfg = Config()
    cfg.peek.watchdog_seconds = -1.0
    r = peek(write(tmp_path, "a.log", SYSLOG.encode()), cfg)
    assert r.status == "error" and r.error.startswith("PeekTimeout")


def test_name_hints(tmp_path):
    p = write(tmp_path, "var/log/auth.log.2.gz", gzip.compress(SYSLOG.encode(), mtime=0))
    hints = peek(p).name_hints
    assert hints.rotation_index == 2 and {"auth", "log"} <= set(hints.tokens)
    p = write(tmp_path, "WhatsApp Chat with Dana 2026-11-03.txt", b"hi\n")
    hints = peek(p).name_hints
    assert {"whats", "app", "chat", "dana"} <= set(hints.tokens)
    assert hints.date_in_name == "2026-11-03"


def test_profile_line_budget(tmp_path):
    cfg = Config()
    cfg.peek.profile_max_lines = 10
    r = peek(write(tmp_path, "a.log", (SYSLOG * 50).encode()), cfg)
    assert r.line_count == 50 and r.profile.lines_profiled == 10 and not r.profile.complete
