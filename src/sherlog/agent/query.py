"""The agent's only data tool: bounded, read-only SQL over the run's DuckDB index.

Guards (the data cap):
- the database is opened read-only; file/network access is disabled and the setting is
  locked, so a query cannot read anything outside the index or write anything
- only one SELECT / WITH / DESCRIBE / SUMMARIZE / SHOW statement per call
- at most ``max_rows`` rows and ``max_chars`` characters reach the model; long cells
  are cut and marked; "more rows exist" is always stated, never silently dropped
- a per-query time limit (interrupts the query)
"""

from __future__ import annotations

import re
import threading
from dataclasses import dataclass

import duckdb

ALLOWED_START = re.compile(r"^\s*(select|with|describe|summarize|show|from)\b", re.IGNORECASE)


@dataclass
class QueryResult:
    ok: bool
    text: str  # what the model sees
    rows: int = 0  # rows shown
    more: bool = False  # more rows existed than were shown


class QueryTool:
    def __init__(
        self,
        db_path: str,
        max_rows: int = 50,
        max_chars: int = 6000,
        cell_chars: int = 300,
        timeout_s: float = 20.0,
    ):
        self.max_rows = max_rows
        self.max_chars = max_chars
        self.cell_chars = cell_chars
        self.timeout_s = timeout_s
        self.con = duckdb.connect(db_path, read_only=True)
        self.con.execute("SET TimeZone = 'UTC'")
        self.con.execute("SET enable_external_access = false")
        self.con.execute("SET lock_configuration = true")

    def close(self) -> None:
        self.con.close()

    def run(
        self, sql: str, max_rows: int | None = None, max_chars: int | None = None
    ) -> QueryResult:
        limit = max_rows or self.max_rows
        char_cap = max_chars or self.max_chars
        query = sql.strip().rstrip(";").strip()
        if ";" in query:
            return QueryResult(False, "rejected: one statement per call (found ';')")
        if not ALLOWED_START.match(query):
            return QueryResult(
                False,
                "rejected: only SELECT / WITH / DESCRIBE / SUMMARIZE / SHOW queries are allowed",
            )
        timer = threading.Timer(self.timeout_s, self.con.interrupt)
        timer.start()
        try:
            cur = self.con.execute(query)
            cols = [d[0] for d in cur.description] if cur.description else []
            rows = cur.fetchmany(limit + 1)
        except duckdb.InterruptException:
            return QueryResult(
                False, f"error: query took longer than {self.timeout_s}s; aggregate or filter more"
            )
        except duckdb.Error as exc:
            return QueryResult(False, f"error: {type(exc).__name__}: {str(exc)[:600]}")
        finally:
            timer.cancel()
        more = len(rows) > limit
        rows = rows[:limit]
        lines = [" | ".join(cols)]
        cut_cells = 0
        for row in rows:
            cells = []
            for v in row:
                text = "NULL" if v is None else str(v)
                text = text.replace("\r", "\\r").replace("\n", "\\n")
                if len(text) > self.cell_chars:
                    text = text[: self.cell_chars] + f"...[cut, {len(text)} chars]"
                    cut_cells += 1
                cells.append(text)
            lines.append(" | ".join(cells))
        body = "\n".join(lines)
        shown_rows = len(rows)
        if len(body) > char_cap:
            body = body[:char_cap]
            body = body[: body.rfind("\n")] if "\n" in body else body
            shown_rows = body.count("\n")
            more = True
        notes = [f"{shown_rows} row(s) shown"]
        if more:
            notes.append(
                f"MORE ROWS EXIST (cap {limit} rows / {char_cap} chars): "
                "aggregate or filter to see them"
            )
        if cut_cells:
            notes.append(f"{cut_cells} long cell(s) cut")
        return QueryResult(True, body + "\n[" + "; ".join(notes) + "]", shown_rows, more)
