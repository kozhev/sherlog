"""Stage 2 (first slice): turn peeked sources into one DuckDB index plus a catalog.

Routing is by physical type (identification adds labels to the catalog):
- pcap / pcapng -> Zeek logs (``zeek_<log>``) + Suricata eve.json (``suricata_eve``,
  view ``suricata_alerts``)
- evtx -> every record (``evtx_events``) + Hayabusa detections (``hayabusa_detections``)
- text (logs, chat exports, CSV...) -> ``log_lines(source_id, line_no, text)``
- JSON lines / JSON documents -> one ``json_<name>`` table per source (records unnested)
- SQLite -> ``sqlite_<name>_<table>`` copies
Every row carries ``source_id``. A source that cannot be indexed is listed in
``skipped`` with the reason; nothing is dropped silently. Container members are not
indexed yet: the tools need a file and the plan forbids extracting archives to disk.
"""

from __future__ import annotations

import io
import json
import re
import sqlite3
from collections.abc import Iterator
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

import duckdb
import evtx

from sherlog.config import Config
from sherlog.index import tools
from sherlog.models import Identification, PeekReport
from sherlog.parse import Settings, parse_source

ZEEK_RUN_METADATA = {"packet_filter", "loaded_scripts", "stats", "capture_loss"}
MAX_LINE_CHARS = 10_000
SCHEMAS = {
    "events": {
        "source_id": "VARCHAR",
        "record_no": "BIGINT",
        "line_no": "BIGINT",
        "line_end": "BIGINT",
        "ts": "TIMESTAMP",
        "tz": "VARCHAR",
        "ts_utc": "TIMESTAMPTZ",
        "ts_raw": "VARCHAR",
        "host": "VARCHAR",
        "program": "VARCHAR",
        "event_code": "VARCHAR",
        "src_ip": "VARCHAR",
        "src_port": "INTEGER",
        "dst_ip": "VARCHAR",
        "dst_port": "INTEGER",
        "transport": "VARCHAR",
        "user": "VARCHAR",
        "action": "VARCHAR",
        "message": "VARCHAR",
        "template": "VARCHAR",
        "parser": "VARCHAR",
        "fields": "JSON",
        "raw": "VARCHAR",
    },
    "messages": {
        "source_id": "VARCHAR",
        "record_no": "BIGINT",
        "line_no": "BIGINT",
        "line_end": "BIGINT",
        "ts": "TIMESTAMP",
        "ts_raw": "VARCHAR",
        "sender": "VARCHAR",
        "text": "VARCHAR",
        "is_system": "BOOLEAN",
        "has_media": "BOOLEAN",
    },
    "emails": {
        "source_id": "VARCHAR",
        "message_no": "BIGINT",
        "date_utc": "TIMESTAMPTZ",
        "date_raw": "VARCHAR",
        "from_addr": "VARCHAR",
        "to_addr": "VARCHAR",
        "cc_addr": "VARCHAR",
        "subject": "VARCHAR",
        "message_id": "VARCHAR",
        "in_reply_to": "VARCHAR",
        "body": "VARCHAR",
        "body_cut": "BOOLEAN",
        "attachments": "JSON",
        "html_only": "BOOLEAN",
    },
}
PRODUCED = {
    "events": "parsed log records: time (ts as written; ts_utc only when the timezone is "
    "known), host, src/dst, user, action, Drain3 template, fields JSON, raw",
    "messages": "parsed chat messages: ts, sender, text, system/media flags",
    "emails": "parsed emails: date_utc, from/to/cc, subject, body, attachments",
}
MAX_TEXT_LINES = 5_000_000
MAX_EVTX_RECORDS = 2_000_000


@dataclass
class TableInfo:
    name: str
    rows: int
    columns: list[str]
    sources: list[str]
    produced_by: str
    time_range: list[str] | None = None
    note: str | None = None


@dataclass
class IndexResult:
    db_path: Path
    tables: list[TableInfo] = field(default_factory=list)
    skipped: list[tuple[str, str]] = field(default_factory=list)
    needs: list[tuple[str, str]] = field(default_factory=list)  # (source, "year" | ...)
    parse_stats: dict[str, dict] = field(default_factory=dict)
    tool_versions: dict[str, str] = field(default_factory=dict)

    def catalog(self) -> dict:
        return {
            "tables": [t.__dict__ for t in self.tables],
            "not_indexed": [{"source_id": s, "reason": r} for s, r in self.skipped],
            "parsing": self.parse_stats,
            "missing_for_times": [{"source_id": s, "missing": n} for s, n in self.needs],
            "tools": self.tool_versions,
        }


def _slug(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", "_", text.lower()).strip("_")[:40] or "source"


def _q(name: str) -> str:
    return '"' + name.replace('"', '""') + '"'


def _lit(text: str) -> str:
    return "'" + text.replace("'", "''") + "'"


class _Builder:
    def __init__(self, out_dir: Path, cfg: Config, settings: Settings):
        self.cfg = cfg
        self.out = out_dir
        self.work = out_dir / "derived"
        self.work.mkdir(parents=True, exist_ok=True)
        self.db_path = out_dir / "index.duckdb"
        self.con = duckdb.connect(str(self.db_path))
        self.con.execute("SET TimeZone = 'UTC'")
        self.result = IndexResult(self.db_path)
        self.produced: dict[str, str] = {}
        # family -> list of (source_id, json-lines file)
        self.zeek: dict[str, list[tuple[str, Path]]] = {}
        self.eve: list[tuple[str, Path]] = []
        self.hayabusa: list[tuple[str, Path]] = []
        self.evtx_files: list[tuple[str, Path]] = []
        self.lines_files: list[tuple[str, Path]] = []
        self.parsed: dict[str, list[tuple[str, Path]]] = {}  # table -> parsed row files
        self.settings = settings
        self.used_names: set[str] = set()

    def unique(self, base: str) -> str:
        name, i = base, 2
        while name in self.used_names:
            name, i = f"{base}_{i}", i + 1
        self.used_names.add(name)
        return name

    # ------------------------------------------------------------------ per source
    def add(self, report: PeekReport, ident: Identification | None) -> None:
        sid = report.source_id
        if report.status != "ok":
            self.result.skipped.append((sid, f"peek failed: {report.error}"))
            return
        if report.depth > 0:
            self.result.skipped.append(
                (
                    sid,
                    (
                        "container member: tools need a file and the "
                        "plan forbids extracting archives to disk"
                    ),
                )
            )
            return
        if report.container:
            return  # the container itself has no records; its members are listed above
        path = Path(sid)
        kind = report.physical_type
        work = self.work / _slug(path.name)
        if kind in ("pcap", "pcapng"):
            tools.run_zeek(path, work / "zeek", self.cfg.tools)
            for log in sorted((work / "zeek").glob("*.log")):
                if log.stem in ZEEK_RUN_METADATA:
                    continue  # describes the Zeek run (with today's date), not the traffic
                if log.stat().st_size:
                    self.zeek.setdefault(log.stem, []).append((sid, log))
            tools.run_suricata(path, work / "suricata", self.cfg.tools)
            self.eve.append((sid, work / "suricata" / "eve.json"))
        elif kind == "evtx":
            out = work / "evtx_events.jsonl"
            _evtx_to_jsonl(path, sid, out)
            self.evtx_files.append((sid, out))
            hay = work / "hayabusa.jsonl"
            tools.run_hayabusa(path, hay, self.cfg.tools)
            self.hayabusa.append((sid, hay))
        elif kind == "json_lines":
            self._json(sid, path, "newline_delimited", None, ident)
        elif kind == "json_document":
            records = report.structure.fields.get("records_path") if report.structure else None
            self._json(sid, path, "auto", records, ident)
        elif kind == "sqlite":
            self._sqlite(sid, path)
        elif report.is_text:
            out = work / "lines.jsonl"
            _text_to_jsonl(path, sid, report.encoding, out)
            self.lines_files.append((sid, out))
            self._parse(sid, path, report, ident, work)
        else:
            self.result.skipped.append((sid, f"no indexer yet for physical type {kind}"))

    def _json(
        self, sid: str, path: Path, fmt: str, records: str | None, ident: Identification | None
    ) -> None:
        name = self.unique(f"json_{_slug(path.stem)}")
        src = f"read_json({_lit(str(path))}, format={_lit(fmt)}, maximum_object_size=67108864)"
        if records and records != "$":
            key = records.removeprefix("$.").split(".")[0]
            # one row per record, its fields as columns (nested values stay structs)
            src = f"(SELECT r.* FROM (SELECT unnest({_q(key)}) AS r FROM {src}))"
        self.con.execute(
            f"CREATE TABLE {_q(name)} AS SELECT {_lit(sid)} AS source_id, * FROM {src}"
        )
        label = ident.type_label if ident else "JSON"
        self.produced[name] = f"{label} (records {records or 'per line'})"

    def _parse(
        self, sid: str, path: Path, report: PeekReport, ident: Identification | None, work: Path
    ) -> None:
        """Text -> parsed rows: CSV via DuckDB's reader, everything else via sherlog.parse."""
        if ident and ident.record_shape in ("csv", "tsv_with_header"):
            name = self.unique(f"csv_{_slug(path.stem)}")
            self.con.execute(
                f"CREATE TABLE {_q(name)} AS SELECT {_lit(sid)} AS source_id, "
                f"row_number() OVER () AS record_no, * FROM read_csv({_lit(str(path))}, "
                f"auto_detect = true, strict_mode = false)"
            )
            self.produced[name] = f"{ident.type_label}: CSV rows (DuckDB reader)"
            return
        # Without an identification only the default (generic) parsing applies.
        parsed = parse_source(path, ident.type_id if ident else "", report.encoding, self.settings)
        out = work / f"{parsed.table}.jsonl"
        with out.open("w") as fh:
            for n, row in enumerate(parsed.rows, 1):
                key = "message_no" if parsed.table == "emails" else "record_no"
                fh.write(
                    json.dumps(
                        {"source_id": sid, key: n, **row}, default=_jsonable, ensure_ascii=False
                    )
                    + "\n"
                )
        self.parsed.setdefault(parsed.table, []).append((sid, out))
        self.result.parse_stats[sid] = {"table": parsed.table, **parsed.stats}
        self.result.needs += [(sid, need) for need in parsed.needs]

    def _sqlite(self, sid: str, path: Path) -> None:
        src = sqlite3.connect(f"file:{path}?mode=ro&immutable=1", uri=True)
        try:
            src.execute("PRAGMA trusted_schema = OFF")
            tables = [
                r[0]
                for r in src.execute(
                    "SELECT name FROM sqlite_schema WHERE type = 'table' "
                    "AND name NOT LIKE 'sqlite_%' ORDER BY name"
                )
            ]
            for t in tables:
                cols = src.execute(f"PRAGMA table_info({_q(t)})").fetchall()
                name = self.unique(f"sqlite_{_slug(path.stem)}_{_slug(t)}")
                coldefs = ", ".join(f"{_q(c[1])} {_duck_type(c[2])}" for c in cols)
                self.con.execute(f"CREATE TABLE {_q(name)} (source_id VARCHAR, {coldefs})")
                rows = src.execute(f"SELECT * FROM {_q(t)}").fetchall()
                if rows:
                    marks = ", ".join("?" for _ in range(len(cols) + 1))
                    self.con.executemany(
                        f"INSERT INTO {_q(name)} VALUES ({marks})", [(sid, *r) for r in rows]
                    )
                self.produced[name] = f"SQLite table {t!r} copied from {path.name}"
        finally:
            src.close()

    # ------------------------------------------------------------------ tables
    def finish(self) -> IndexResult:
        for log, files in sorted(self.zeek.items()):
            name = f"zeek_{log}"
            self._from_files(name, files, "newline_delimited")
            self._rename_dotted(name)
            cols = self._columns(name)
            if "ts" in cols:
                self.con.execute(f"ALTER TABLE {_q(name)} ADD COLUMN ts_utc TIMESTAMPTZ")
                self.con.execute(f"UPDATE {_q(name)} SET ts_utc = to_timestamp(ts)")
            self.produced[name] = f"Zeek {log}.log"
        if self.eve:
            # "stats" events describe the Suricata run (stamped with today's date)
            self._from_files(
                "suricata_eve", self.eve, "newline_delimited", where="event_type <> 'stats'"
            )
            if "alert" in self._columns("suricata_eve"):
                alert = (
                    "alert.signature AS signature, alert.category AS category, "
                    "alert.severity AS severity FROM suricata_eve WHERE event_type = 'alert'"
                )
            else:  # no alert fired: an empty view with the same columns, not an error
                alert = (
                    "NULL::VARCHAR AS signature, NULL::VARCHAR AS category, "
                    "NULL::BIGINT AS severity FROM suricata_eve WHERE false"
                )
            self.con.execute(
                "CREATE VIEW suricata_alerts AS SELECT source_id, timestamp, src_ip, src_port,"
                f" dest_ip, dest_port, proto, {alert}"
            )
            self.produced["suricata_eve"] = "Suricata eve.json (ET Open rules): all events"
            self.produced["suricata_alerts"] = "view over suricata_eve: alerts only"
        if self.evtx_files:
            self._from_files("evtx_events", self.evtx_files, "newline_delimited", add_source=False)
            self.produced["evtx_events"] = "every EVTX record (evtx library); event_data JSON"
        if self.hayabusa:
            nonempty = [(s, f) for s, f in self.hayabusa if f.stat().st_size]
            if nonempty:
                self._from_files("hayabusa_detections", nonempty, "newline_delimited")
            else:
                self.con.execute(
                    "CREATE TABLE hayabusa_detections (source_id VARCHAR, "
                    "Timestamp VARCHAR, RuleTitle VARCHAR, Level VARCHAR)"
                )
            self.produced["hayabusa_detections"] = "Hayabusa DFIR timeline (Sigma rules)"
        if self.lines_files:
            self._from_files("log_lines", self.lines_files, "newline_delimited", add_source=False)
        for table, files in sorted(self.parsed.items()):
            cols = ", ".join(f"{_lit(c)}: {_lit(t)}" for c, t in SCHEMAS[table].items())
            paths = "[" + ", ".join(_lit(str(f)) for _, f in files) + "]"
            self.con.execute(
                f"CREATE TABLE {_q(table)} AS SELECT * FROM read_json({paths}, "
                f"format = 'newline_delimited', columns = {{{cols}}})"
            )
            self.produced[table] = PRODUCED[table]
            self.produced["log_lines"] = "text sources, one row per line (line_no from 1)"
        self._catalog()
        self.con.close()
        self.result.tool_versions = (
            tools.versions(self.cfg.tools) if (self.zeek or self.eve or self.hayabusa) else {}
        )
        return self.result

    def _from_files(
        self,
        name: str,
        files: list[tuple[str, Path]],
        fmt: str,
        add_source: bool = True,
        where: str | None = None,
    ) -> None:
        paths = "[" + ", ".join(_lit(str(f)) for _, f in files) + "]"
        src = (
            f"read_json({paths}, format={_lit(fmt)}, union_by_name = true, "
            f"filename = '_sherlog_file', maximum_object_size = 67108864)"
        )
        if add_source:
            mapping = " ".join(f"WHEN {_lit(str(f))} THEN {_lit(s)}" for s, f in files)
            select = (
                f"SELECT CASE _sherlog_file {mapping} END AS source_id, * EXCLUDE (_sherlog_file)"
            )
        else:
            select = "SELECT * EXCLUDE (_sherlog_file)"  # rows already carry source_id
        cond = f" WHERE {where}" if where else ""
        self.con.execute(f"CREATE TABLE {_q(name)} AS {select} FROM {src}{cond}")

    def _columns(self, table: str) -> list[str]:
        return [r[0] for r in self.con.execute(f"DESCRIBE {_q(table)}").fetchall()]

    def _rename_dotted(self, table: str) -> None:
        for col in self._columns(table):
            if "." in col:
                self.con.execute(
                    f"ALTER TABLE {_q(table)} RENAME COLUMN {_q(col)} TO "
                    f"{_q(col.replace('.', '_'))}"
                )

    def _catalog(self) -> None:
        names = [
            r[0]
            for r in self.con.execute(
                "SELECT table_name FROM information_schema.tables ORDER BY table_name"
            ).fetchall()
        ]
        for name in names:
            desc = self.con.execute(f"DESCRIBE {_q(name)}").fetchall()
            cols = [f"{r[0]} {r[1]}" for r in desc]
            rows = self.con.execute(f"SELECT count(*) FROM {_q(name)}").fetchone()[0]
            sources = [
                r[0]
                for r in self.con.execute(
                    f"SELECT DISTINCT source_id FROM {_q(name)} ORDER BY 1"
                ).fetchall()
            ]
            colnames = [r[0] for r in desc]
            time_range = None
            for tcol in ("ts_utc", "timestamp", "Timestamp", "eventTime", "time"):
                if tcol in colnames and rows:
                    lo, hi = self.con.execute(
                        f"SELECT min({_q(tcol)})::VARCHAR, max({_q(tcol)})::VARCHAR FROM {_q(name)}"
                    ).fetchone()
                    time_range = [f"{tcol}: {lo}", f"{tcol}: {hi}"]
                    break
            self.result.tables.append(
                TableInfo(
                    name=name,
                    rows=rows,
                    columns=cols[:80],
                    sources=sources,
                    produced_by=self.produced.get(name, "?"),
                    time_range=time_range,
                    note=None if len(cols) <= 80 else f"{len(cols)} columns, first 80 listed",
                )
            )


def _duck_type(sqlite_type: str) -> str:
    t = sqlite_type.upper()
    if "INT" in t:
        return "BIGINT"
    if any(x in t for x in ("REAL", "FLOA", "DOUB")):
        return "DOUBLE"
    if "BLOB" in t:
        return "BLOB"
    return "VARCHAR"


def _text_to_jsonl(path: Path, sid: str, encoding: str, out: Path) -> None:
    codec = {"utf-8-bom": "utf-8-sig", "unknown": "utf-8"}.get(encoding, encoding)
    out.parent.mkdir(parents=True, exist_ok=True)
    with path.open(encoding=codec, errors="replace", newline="") as fh, out.open("w") as dst:
        for n, line in enumerate(_lines(fh), 1):
            if n > MAX_TEXT_LINES:
                raise ValueError(f"{sid}: over {MAX_TEXT_LINES} lines; raise the cap to index it")
            text = line.replace("\x00", "")[:MAX_LINE_CHARS]
            dst.write(json.dumps({"source_id": sid, "line_no": n, "text": text}) + "\n")


def _lines(fh: io.TextIOBase) -> Iterator[str]:
    """Split on \\n, \\r\\n and lone \\r (the same rule as peek's line count)."""
    for raw in fh:  # newline="" keeps endings; a lone \\r ends a line in this mode too
        yield raw.rstrip("\r\n")


def _evtx_to_jsonl(path: Path, sid: str, out: Path) -> None:
    out.parent.mkdir(parents=True, exist_ok=True)
    parser = evtx.PyEvtxParser(str(path), number_of_threads=1)
    with out.open("w") as dst:
        for n, rec in enumerate(parser.records_json(), 1):
            if n > MAX_EVTX_RECORDS:
                raise ValueError(f"{sid}: over {MAX_EVTX_RECORDS} records")
            event = json.loads(rec["data"])["Event"]
            system = event.get("System", {})
            eid = system.get("EventID")
            created = system.get("TimeCreated", {}).get("#attributes", {}).get("SystemTime")
            data = event.get("EventData") or event.get("UserData")
            dst.write(
                json.dumps(
                    {
                        "source_id": sid,
                        "record_id": rec["event_record_id"],
                        "ts_utc": _iso_utc(created),
                        "channel": system.get("Channel"),
                        "provider": system.get("Provider", {}).get("#attributes", {}).get("Name"),
                        "event_id": int(eid["#text"] if isinstance(eid, dict) else eid),
                        "computer": system.get("Computer"),
                        "event_data": json.dumps(data, ensure_ascii=False) if data else None,
                    }
                )
                + "\n"
            )


def _iso_utc(value: str | None) -> str | None:
    if not value:
        return None
    head, _, frac = value.rstrip("Z").partition(".")
    stamp = datetime.fromisoformat(head + (f".{frac[:6]}" if frac else ""))
    return stamp.isoformat() + "Z"


def build_index(
    reports: list[PeekReport],
    idents: dict[str, Identification],
    out_dir: Path,
    cfg: Config,
    settings: Settings | None = None,
) -> IndexResult:
    builder = _Builder(out_dir, cfg, settings or Settings())
    for report in sorted(reports, key=lambda r: r.source_id):
        builder.add(report, idents.get(report.source_id))
    return builder.finish()


def _jsonable(value):
    if isinstance(value, datetime):
        return value.isoformat()
    raise TypeError(f"not JSON serializable: {type(value).__name__}")
