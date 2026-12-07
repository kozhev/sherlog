"""Stage 0 orchestration: Source -> PeekReport (+ member Sources for containers).

Deterministic: no randomness, budgets in bytes and lines. The wall-clock watchdog is
only a safety net; when it fires the report becomes ``status: error``.
"""

from __future__ import annotations

import codecs
import hashlib
import json
import math
import os
import time
from collections import Counter
from collections.abc import Iterable, Iterator
from pathlib import Path

from sherlog.config import Config
from sherlog.errors import describe
from sherlog.models import (
    PeekFlags,
    PeekReport,
    SampleLine,
    Samples,
    SniffResult,
    StructureSummary,
)
from sherlog.peek import content_flags, sniff
from sherlog.peek.encoding import (
    EncodingGuess,
    byte_len_fn,
    clean_for_display,
    count_invalid,
    detect_encoding,
)
from sherlog.peek.names import name_hints
from sherlog.peek.profile import ProfileBuilder
from sherlog.peek.sampling import SampleCollector, fit_budget, hex_dump, printable_strings
from sherlog.peek.structure.archive import COMPRESSED, decompressed_head, inspect_container
from sherlog.peek.structure.evtx import RECORD_HEAD_BYTES, summarize_evtx, summarize_records
from sherlog.peek.structure.jsondoc import JsonScanner
from sherlog.peek.structure.pcap import summarize_netmon, summarize_pcap, summarize_pcapng
from sherlog.peek.structure.sqlite import summarize_sqlite
from sherlog.peek.text_stats import ANSI, LengthStats, LineSplitter, clean_line
from sherlog.peek.tools import libmagic_verdict, magika_verdict
from sherlog.source import Source, read_all

CHUNK = 1024 * 1024
SQLITE_MEMBER_CAP = 64 * 1024 * 1024  # container members are loaded in memory
TEXTUAL = {"text", "json?", "json_document", "json_lines", "xml", "html", "script"}
CONTAINERS = {"archive_zip", "archive_tar", "archive_7z", "archive_rar", *COMPRESSED}
JSON_LINE_CHECKS = 2000
INJECTION_LINE_CHECKS = 200_000
UNICODE_LINE_CHECKS = 20_000


class PeekTimeout(Exception):
    """The wall-clock safety net fired (budgets are bytes/lines; this should not happen)."""


def _entropy(data: bytes) -> float:
    if not data:
        return 0.0
    n = len(data)
    return round(abs(-sum(c / n * math.log2(c / n) for c in Counter(data).values())), 4)


def _read_head(source: Source, n: int) -> tuple[bytes, bool]:
    with source.open_bounded() as fh:
        parts, got = [], 0
        while got < n:
            b = fh.read(n - got)
            if not b:
                break
            parts.append(b)
            got += len(b)
        more = bool(fh.read(1))
    return b"".join(parts), more


# --------------------------------------------------------------------------- public


def peek_source(source: Source, config: Config | None = None) -> tuple[PeekReport, list[Source]]:
    """Peek one source. Returns the report and, for containers, the member sources."""
    cfg = config or Config()
    deadline = time.monotonic() + cfg.peek.watchdog_seconds
    try:
        return _peek(source, cfg, deadline)
    except Exception as exc:  # plan: one bad file never fails a run
        if cfg.strict:
            raise
        return _error_report(source, describe(exc)), []


def peek(path: str | Path | Source, config: Config | None = None) -> PeekReport:
    """PeekReport for one file (containers list members but members are not peeked)."""
    source = path if isinstance(path, Source) else Source.from_path(path)
    return peek_source(source, config)[0]


def peek_tree(source: Source, config: Config | None = None) -> list[PeekReport]:
    """The source's report followed by its members' reports (recursively, sorted)."""
    report, members = peek_source(source, config)
    out = [report]
    for member in sorted(members, key=lambda m: m.id):
        out.extend(peek_tree(member, config))
    return out


def iter_sources(paths: Iterable[str | Path]) -> Iterator[Source | tuple[str, str]]:
    """Real-file Sources in sorted order. Symlinks are not followed: ``(id, reason)``."""
    for raw in sorted(str(p) for p in paths):
        p = Path(raw)
        if p.is_symlink():
            yield (str(p), "symlink, not followed")
        elif p.is_dir():
            files = []
            for root, dirs, names in os.walk(p, followlinks=False):
                dirs.sort()
                files.extend(Path(root, n) for n in names)
            for f in sorted(files, key=str):
                if f.is_symlink():
                    yield (str(f), "symlink, not followed")
                elif f.is_file():
                    yield Source.from_path(f)
        elif p.is_file():
            yield Source.from_path(p)
        else:
            yield (str(p), "not found or not a regular file")


def peek_paths(paths: Iterable[str | Path], config: Config | None = None) -> list[PeekReport]:
    out: list[PeekReport] = []
    for item in iter_sources(paths):
        if isinstance(item, Source):
            out.extend(peek_tree(item, config))
        else:
            sid, reason = item
            out.append(_bare_error(sid, reason))
    return out


# --------------------------------------------------------------------------- core


def _bare_error(source_id: str, reason: str) -> PeekReport:
    name = Path(source_id).name
    return PeekReport(
        source_id=source_id,
        filename=name,
        extension=Path(name).suffix.lower(),
        size_bytes=0,
        sha256="",
        md5="",
        status="error",
        error=reason,
    )


def _error_report(source: Source, reason: str) -> PeekReport:
    """No hashes: the file could not be read through; the reason says where it broke."""
    return PeekReport(
        source_id=source.id,
        parent_id=source.parent,
        depth=source.depth,
        filename=source.name,
        extension=source.extension,
        size_bytes=source.size or 0,
        sha256="",
        md5="",
        status="error",
        error=reason,
        name_hints=name_hints(source.id, source.name),
    )


def _peek(source: Source, cfg: Config, deadline: float) -> tuple[PeekReport, list[Source]]:
    pc = cfg.peek
    head, more = _read_head(source, pc.head_bytes)
    ext = source.extension
    physical, enc, compression, sniffed = _sniff(source, head, more, cfg)

    report = PeekReport(
        source_id=source.id,
        parent_id=source.parent,
        depth=source.depth,
        filename=source.name,
        extension=ext,
        size_bytes=source.size or 0,
        size_complete=source.size_complete,
        sha256="",
        md5="",
        physical_type="text" if physical == "json?" else physical,
        sniff=sniffed,
        name_hints=name_hints(source.id, source.name),
        entropy=_entropy(head),
        flags=PeekFlags(notes=list(source.notes), truncated=source.truncated),
    )

    if enc is not None and physical in TEXTUAL:
        _text_pass(source, enc, report, cfg, physical == "json?", deadline)
    else:
        _binary_pass(source, report, head, cfg, deadline)

    _structure(source, report, head, cfg)

    members: list[Source] = []
    if physical in CONTAINERS:
        result = inspect_container(source, physical, cfg.containers, compression, cfg.strict)
        report.container = result.info
        members = result.members
        if result.password_protected:
            report.flags.password_protected = True
            report.flags.notes.append("password protected: ask the user for the password")
        if result.truncated:
            report.flags.truncated = True
            report.flags.notes.append("container data is truncated or corrupt")
        if result.info.ratio_exceeded:
            report.flags.notes.append("decompression ratio guard hit")
        if result.info.suspicious_paths:
            report.flags.notes.append(
                f"suspicious member paths: {', '.join(result.info.suspicious_paths[:5])}"
            )

    report.flags.executable = report.physical_type.startswith("executable_") or (
        report.physical_type == "script"
    )
    report.flags.huge = report.size_bytes >= pc.huge_bytes
    report.extension_mismatch = sniff.extension_mismatch(ext, report.physical_type)
    if report.physical_type == "office_ooxml":
        report.extension_mismatch = report.extension_mismatch and ext not in (".zip",)
    return report, members


# --------------------------------------------------------------------------- sniff

_TEXT_LIKE = {"text", "script", "xml", "html", "json?"}


def _sniff(
    source: Source, head: bytes, more: bool, cfg: Config
) -> tuple[str, EncodingGuess | None, str | None, SniffResult]:
    """Physical type, text encoding, inner compression of a tar, and how it was decided."""
    sr = SniffResult()
    if not head:
        sr.decided_by = "empty"
        return "empty", None, None, sr
    sr.libmagic = libmagic_verdict(head)
    if cfg.peek.use_magika:
        sr.magika = magika_verdict(head)
    # None: libmagic says "data" or names a format we have no physical type for.
    physical = sniff.from_libmagic(sr.libmagic.label, sr.libmagic.description)
    if physical is not None:
        sr.decided_by = "libmagic"

    compression = None
    if physical in COMPRESSED:
        inner = decompressed_head(source, COMPRESSED[physical], 512)
        if inner[257:262] == b"ustar":
            compression, physical = COMPRESSED[physical], "archive_tar"
    if physical == "archive_zip" and source.seekable:
        physical = sniff.refine_zip(source.opener)

    enc: EncodingGuess | None = None
    if physical is None or physical in _TEXT_LIKE:
        enc = detect_encoding(head, more)
        if physical is None:
            # libmagic said "data" (or an unmapped format): UTF-16 without BOM and
            # NUL-padded text land here. Our encoding check decides text vs binary.
            sr.decided_by = "encoding_check"
            if not enc.is_text:
                return "binary_unknown", None, None, sr
            physical = "text"
        elif not enc.is_text:
            raise ValueError(
                f"libmagic says {sr.libmagic.label} ({sr.libmagic.encoding}) but the encoding "
                "check finds no text encoding: add an edge case for this file"
            )
        if physical in ("text", "json?"):
            text_head = head[enc.bom_len : enc.bom_len + 2048].decode(enc.codec, "replace")
            if sniff.json_candidate(text_head):
                physical = "json?"  # the streaming scan decides document / lines / text
    return physical, enc, compression, sr


# --------------------------------------------------------------------------- passes


def _binary_pass(
    source: Source, report: PeekReport, head: bytes, cfg: Config, deadline: float
) -> None:
    h, m = hashlib.sha256(), hashlib.md5(usedforsecurity=False)
    size = 0
    with source.open_bounded() as fh:
        while b := fh.read(CHUNK):
            h.update(b)
            m.update(b)
            size += len(b)
            if time.monotonic() > deadline:
                raise PeekTimeout(f"over {cfg.peek.watchdog_seconds}s")
        hit = fh.hit_limit
        if fh.truncated:
            report.flags.truncated = True
            report.flags.notes.append("stream ended early: content is partial")
    report.sha256, report.md5 = h.hexdigest(), m.hexdigest()
    report.size_bytes = size
    report.size_complete = report.size_complete and not hit
    report.bytes_scanned = size
    if report.physical_type != "empty":
        report.samples = Samples(
            hex_head=hex_dump(head),
            strings=printable_strings(head, cfg.peek.strings_min_len, cfg.peek.strings_max),
        )


def _text_pass(
    source: Source,
    enc: EncodingGuess,
    report: PeekReport,
    cfg: Config,
    json_candidate: bool,
    deadline: float,
) -> None:
    pc = cfg.peek
    h, m = hashlib.sha256(), hashlib.md5(usedforsecurity=False)
    lengths = LengthStats()
    profile = ProfileBuilder(
        pc.profile_top_shapes, pc.profile_max_clusters, pc.sample_line_chars, pc.profile_max_lines
    )
    samples = SampleCollector(
        pc.head_lines,
        pc.tail_lines,
        pc.middle_windows,
        pc.middle_window_lines,
        pc.sample_line_chars,
    )
    scanner = JsonScanner(pc.json_scan_budget_bytes) if json_candidate else None
    state = {"jl_ok": 0, "jl_fail": 0, "jl_first_keys": None, "inj": 0, "uni": 0}
    injection: list[str] = []
    unicode_notes: list[str] = []

    def on_line(line) -> None:
        # Invalid bytes are surrogate escapes until here; everything reported is display text.
        clean = clean_for_display(clean_line(line.text))
        lengths.add(line.length)
        profile.add(line.number, clean)
        samples.add(line.number, line.offset, clean, line.truncated)
        if state["inj"] < INJECTION_LINE_CHECKS:
            state["inj"] += 1
            hit = content_flags.injection_hit(clean)
            if hit and len(injection) < 5:
                injection.append(f"line {line.number}: {hit!r}")
        if not clean.isascii() and state["uni"] < UNICODE_LINE_CHECKS:
            state["uni"] += 1
            for f in content_flags.unicode_findings(clean):
                if len(unicode_notes) < 5:
                    unicode_notes.append(f"line {line.number}: {f}")
        if json_candidate and clean.strip():
            checked = state["jl_ok"] + state["jl_fail"]
            if checked < JSON_LINE_CHECKS and not line.truncated:
                try:
                    obj = json.loads(clean)
                except ValueError:
                    state["jl_fail"] += 1
                else:
                    if isinstance(obj, dict | list):
                        state["jl_ok"] += 1
                        if state["jl_first_keys"] is None and isinstance(obj, dict):
                            state["jl_first_keys"] = list(obj)[:64]
                    else:
                        state["jl_fail"] += 1

    splitter = LineSplitter(pc.line_keep_chars, byte_len_fn(enc.codec), on_line)
    splitter.offset = enc.bom_len
    decoder = codecs.getincrementaldecoder(enc.codec)(errors=enc.errors)
    scanned = 0
    size = 0
    nul = invalid = 0
    ansi = False
    first = True
    complete = True
    hit = False

    def consume(text: str) -> None:
        nonlocal nul, invalid, ansi, first
        if first and text:
            first = False
            if text[0] == "\ufeff" and enc.bom_len:
                text = text[1:]
        if not text:
            return
        nul += text.count("\x00")
        invalid += count_invalid(text, enc.codec)
        if not ansi and "\x1b" in text and ANSI.search(text):
            ansi = True
        splitter.feed(text)
        if scanner is not None:
            scanner.feed(text)

    with source.open_bounded() as fh:
        while b := fh.read(CHUNK):
            h.update(b)
            m.update(b)
            size += len(b)
            if complete:
                room = pc.scan_budget_bytes - scanned
                part = b if len(b) <= room else b[:room]
                scanned += len(part)
                consume(decoder.decode(part))
                if len(part) < len(b):
                    complete = False
            if time.monotonic() > deadline:
                raise PeekTimeout(f"over {cfg.peek.watchdog_seconds}s")
        hit = fh.hit_limit
        if getattr(fh, "truncated", False):
            report.flags.truncated = True
            report.flags.notes.append("stream ended mid-member: content is partial")
    if complete:
        consume(decoder.decode(b"", final=True))
    splitter.finish()
    if scanner is not None:
        scanner.finish()

    report.sha256, report.md5 = h.hexdigest(), m.hexdigest()
    report.size_bytes = size
    report.size_complete = report.size_complete and not hit
    report.is_text = True
    report.encoding = enc.encoding  # type: ignore[assignment]
    report.encoding_confidence = enc.confidence
    report.invalid_byte_count = invalid
    report.line_count = splitter.lines
    report.line_ending = splitter.line_ending  # type: ignore[assignment]
    report.max_line_len = lengths.max
    report.median_line_len = lengths.median
    report.nul_byte_count = nul
    report.ansi_escapes = ansi
    report.scan_complete = complete
    report.bytes_scanned = scanned
    report.profile = profile.build(complete, scanned)

    tail = list(samples.tail)
    if not complete and source.seekable and source.size:
        tail = _tail_from_end(source, enc, pc.tail_bytes, pc.tail_lines, pc.sample_line_chars)
    head_nums = {x.line_no for x in samples.head}
    report.samples = fit_budget(
        Samples(
            head=samples.head,
            tail=[x for x in tail if x.line_no not in head_nums],
            middle=samples.middle(splitter.lines),
        ),
        pc.sample_total_chars,
    )
    if injection:
        report.flags.possible_prompt_injection = True
        report.flags.notes.append("text addressed to an AI: " + "; ".join(injection))
    if unicode_notes:
        report.flags.suspicious_unicode = True
        report.flags.notes.append("suspicious unicode: " + "; ".join(unicode_notes))
    if nul:
        report.flags.notes.append(f"{nul} NUL characters skipped in samples and shapes")

    if json_candidate:
        _decide_json(report, scanner, state, profile)


def _decide_json(
    report: PeekReport, scanner: JsonScanner | None, state: dict, profile: ProfileBuilder
) -> None:
    checked = state["jl_ok"] + state["jl_fail"]
    nonblank = profile.lines - profile.blank
    lines_ok = checked >= 2 and state["jl_ok"] / checked >= 0.95
    many_values = scanner is not None and scanner.valid and scanner.top_values >= 2
    if lines_ok or (many_values and checked == 0):
        report.physical_type = "json_lines"
        report.structure = StructureSummary(
            kind="json",
            complete=report.scan_complete,
            fields={
                "form": "lines",
                "records": nonblank,
                "records_complete": report.scan_complete,
                "lines_checked": checked,
                "lines_unparsed": state["jl_fail"],
                "first_record_keys": state["jl_first_keys"] or [],
            },
        )
        return
    if scanner is not None and scanner.valid and (scanner.top_values == 1 or scanner.stack):
        report.physical_type = "json_document"
        fields = scanner.summary()
        complete = not scanner.budget_hit and scanner.complete_document
        if not scanner.complete_document and not scanner.budget_hit:
            fields["note"] = "document ends before it closes (truncated?)"
            report.flags.truncated = True
        if (
            fields["records_count"]
            and not fields["records_count_complete"]
            and fields["chars_scanned"]
        ):
            fields["records_estimate"] = round(
                fields["records_count"] * report.size_bytes / fields["chars_scanned"]
            )
        report.structure = StructureSummary(kind="json", complete=complete, fields=fields)
        return
    report.physical_type = "text"


def _tail_from_end(
    source: Source, enc: EncodingGuess, nbytes: int, nlines: int, chars: int
) -> list[SampleLine]:
    size = source.size or 0
    start = max(size - nbytes, 0)
    if enc.codec.startswith("utf-16"):
        start -= start % 2
    with source.opener() as fh:
        fh.seek(start)
        data = fh.read(nbytes)
    text = data.decode(enc.codec, "replace")
    byte_len = byte_len_fn(enc.codec)
    lines = text.splitlines(keepends=True)
    offset = start
    out = []
    for i, raw in enumerate(lines):
        if i == 0 and start > 0:  # partial first line
            offset += byte_len(raw)
            continue
        body = raw.rstrip("\r\n")
        cleaned = clean_for_display(clean_line(body))
        out.append(
            SampleLine(
                line_no=None, offset=offset, text=cleaned[:chars], truncated=len(cleaned) > chars
            )
        )
        offset += byte_len(raw)
    return out[-nlines:]


# --------------------------------------------------------------------------- structure


def _structure(source: Source, report: PeekReport, head: bytes, cfg: Config) -> None:
    budget = cfg.peek.scan_budget_bytes
    kind = report.physical_type
    summary: StructureSummary | None = None
    try:
        if kind == "pcap":
            with source.open_bounded() as fh:
                summary = summarize_pcap(fh, budget)
        elif kind == "pcapng":
            with source.open_bounded() as fh:
                summary = summarize_pcapng(fh, budget)
        elif kind == "netmon":
            with source.open_bounded() as fh:
                summary = summarize_netmon(fh, report.size_bytes)
        elif kind == "sqlite":
            if source.path is not None:
                summary = summarize_sqlite(source.path, None)
            else:
                data, more = read_all(source, SQLITE_MEMBER_CAP)
                if more:
                    raise ValueError(f"sqlite member over {SQLITE_MEMBER_CAP} bytes: not loaded")
                summary = summarize_sqlite(None, data)
        elif kind == "evtx":
            with source.open_bounded() as fh:
                summary = summarize_evtx(fh, report.size_bytes, budget)
            with source.open_bounded(RECORD_HEAD_BYTES) as fh:
                summary.fields.update(summarize_records(fh.read()))
    except Exception as exc:  # plan: a failed summary is structure.error
        if cfg.strict:
            raise
        summary = StructureSummary(kind=kind, error=describe(exc), complete=False)
    if summary is None:
        return
    report.structure = summary
    if summary.fields.get("truncated"):
        report.flags.truncated = True
        report.flags.notes.append(f"{kind} ends mid-record: data after the cut is missing")
