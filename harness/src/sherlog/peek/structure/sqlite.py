"""SQLite: tables, columns and row counts (what identifies msgstore.db, Chrome History...).

The database is untrusted input:
- a real file is opened ``mode=ro&immutable=1`` (never written, journals ignored)
- an in-memory member is loaded with ``deserialize`` (read-only, bounded size)
- ``trusted_schema=OFF``: functions referenced by the schema cannot run
- row counts only on tables, never on views (a view could run arbitrary SQL)
"""

from __future__ import annotations

import sqlite3
from pathlib import Path

from sherlog.models import StructureSummary

MAX_TABLES = 100
MAX_COLUMNS = 50


def _quote(name: str) -> str:
    return '"' + name.replace('"', '""') + '"'


def summarize_sqlite(path: Path | None, data: bytes | None) -> StructureSummary:
    """Exactly one of ``path`` (a real file) or ``data`` (an in-memory member) is given."""
    if (path is None) == (data is None):
        raise ValueError("summarize_sqlite needs exactly one of path or data")
    if path is not None:
        con = sqlite3.connect(f"file:{path}?mode=ro&immutable=1", uri=True)
    else:
        con = sqlite3.connect(":memory:")
        con.deserialize(data)
    try:
        con.execute("PRAGMA trusted_schema = OFF")
        con.execute("PRAGMA query_only = ON")
        objects = con.execute(
            "SELECT type, name FROM sqlite_schema WHERE type IN ('table', 'view') "
            "AND name NOT LIKE 'sqlite_%' ORDER BY name"
        ).fetchall()
        tables, views = [], []
        for kind, name in objects:
            if kind == "view":
                views.append(name)
                continue
            if len(tables) >= MAX_TABLES:
                continue
            cols = con.execute(f"PRAGMA table_info({_quote(name)})").fetchall()
            tables.append(
                {
                    "name": name,
                    "columns": [f"{c[1]} {c[2]}".strip() for c in cols[:MAX_COLUMNS]],
                    "column_count": len(cols),
                    **_count(con, name),
                }
            )
        page_size = con.execute("PRAGMA page_size").fetchone()[0]
        page_count = con.execute("PRAGMA page_count").fetchone()[0]
        user_version = con.execute("PRAGMA user_version").fetchone()[0]
    finally:
        con.close()
    table_count = sum(1 for k, _ in objects if k == "table")
    return StructureSummary(
        kind="sqlite",
        complete=table_count <= MAX_TABLES,
        fields={
            "table_count": table_count,
            "tables": tables,
            "views": views[:MAX_TABLES],
            "page_size": page_size,
            "page_count": page_count,
            "user_version": user_version,
        },
    )


def _count(con: sqlite3.Connection, table: str) -> dict:
    # SQLite answers COUNT(*) with one b-tree count (a single VM op): its cost is bounded
    # by the file's own pages, so no extra budget is needed (a step budget never fires).
    return {"row_count": con.execute(f"SELECT COUNT(*) FROM {_quote(table)}").fetchone()[0]}
