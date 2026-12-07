"""Stage 2 parsing: one text source -> rows for a table, chosen by what identify said.

- chat exports (``chat.whatsapp.*`` text) -> ``messages``
- email (``email.eml`` / ``email.mbox``) -> ``emails``
- every other text source -> ``events``: one row per record, with the common columns
  (time, host, src/dst, user, action...), the parsed ``fields``, the Drain3 ``template``
  of the message, and the ``raw`` record. Known formats fill the common columns; an
  unknown format still gets time, IPs, key=value pairs and its template: the default.
- CSV with a header is left to DuckDB's CSV reader (see index/build.py)

``needs`` lists what the user must answer for times to be complete ("year",
"date_order"); nothing is guessed meanwhile.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path

from sherlog.parse.chat import parse_chat
from sherlog.parse.logs import Settings, parse_line
from sherlog.parse.mail import parse_eml, parse_mbox
from sherlog.peek.profile import _new_miner

__all__ = ["Parsed", "Settings", "parse_source"]


@dataclass
class Parsed:
    table: str  # events | messages | emails
    rows: list[dict]
    needs: list[str] = field(default_factory=list)
    stats: dict = field(default_factory=dict)


def _lines(path: Path, encoding: str) -> list[str]:
    codec = {"utf-8-bom": "utf-8-sig", "unknown": "utf-8"}.get(encoding, encoding)
    with path.open(encoding=codec, errors="replace", newline="") as fh:
        return [ln.rstrip("\r\n").replace("\x00", "") for ln in fh]


def parse_source(path: Path, type_id: str, encoding: str, s: Settings) -> Parsed:
    if type_id == "email.eml":
        return Parsed("emails", parse_eml(path))
    if type_id == "email.mbox":
        return Parsed("emails", parse_mbox(path))
    lines = _lines(path, encoding)
    if type_id.startswith("chat.whatsapp") and type_id != "chat.whatsapp.msgstore":
        rows = parse_chat(lines, s.date_order)
        needs = ["date_order"] if rows and any(r["ts"] is None for r in rows) else []
        return Parsed("messages", rows, needs, {"messages": len(rows)})
    return _events(lines, s)


def _events(lines: list[str], s: Settings) -> Parsed:
    parsed = [(n, line, parse_line(line, s)) for n, line in enumerate(lines, 1) if line.strip()]
    # In a file whose first record starts with a time, a line without one continues the
    # record before it (stack traces, wrapped messages). Indented lines always continue.
    timed_file = bool(parsed) and parsed[0][2]["ts_raw"] is not None
    rows: list[dict] = []
    for n, line, row in parsed:
        continues = line[:1] in (" ", "\t") or (timed_file and row["ts_raw"] is None)
        if rows and continues:
            rows[-1]["raw"] += "\n" + line
            rows[-1]["message"] += "\n" + line.strip()
            rows[-1]["line_end"] = n
            continue
        row.update(line_no=n, line_end=n, raw=line)
        rows.append(row)
    miner = _new_miner(1024)
    clusters = [
        miner.add_log_message(r["message"].split("\n", 1)[0][:512])["cluster_id"] for r in rows
    ]
    templates = {c.cluster_id: c.get_template() for c in miner.drain.clusters}
    for row, cid in zip(rows, clusters, strict=True):
        row["template"] = templates.get(cid)
    total = len(rows) or 1
    kinds = Counter(r["parser"] for r in rows)
    needs = ["year"] if any(r["ts_raw"] and r["ts"] is None for r in rows) else []
    stats = {
        "records": len(rows),
        "parsers": dict(kinds.most_common()),
        "with_time": round(sum(r["ts"] is not None for r in rows) / total, 3),
        "with_utc_time": round(sum(r["ts_utc"] is not None for r in rows) / total, 3),
        "with_src_ip": round(sum("src_ip" in r for r in rows) / total, 3),
    }
    return Parsed("events", rows, needs, stats)
