"""SQLite summary: read-only, bounded, works for real files and in-memory container members."""

import io
import sqlite3
import zipfile

from sherlog.peek import peek_tree
from sherlog.peek.structure import sqlite as sq
from sherlog.source import Source


def make_db(path):
    con = sqlite3.connect(path)
    con.execute("create table message (_id integer primary key, text_data text)")
    con.executemany("insert into message (text_data) values (?)", [("hi",), ("there",)])
    con.execute("create view v as select upper(text_data) from message")
    con.commit()
    con.close()


def test_real_file_is_not_modified(tmp_path):
    db = tmp_path / "msgstore.db"
    make_db(db)
    before = db.read_bytes()
    s = sq.summarize_sqlite(db, None)
    assert s.fields["tables"][0] == {
        "name": "message",
        "columns": ["_id INTEGER", "text_data TEXT"],
        "column_count": 2,
        "row_count": 2,
    }
    assert s.fields["views"] == ["v"]
    assert db.read_bytes() == before
    assert not (tmp_path / "msgstore.db-journal").exists()


def test_member_inside_zip_is_summarized_in_memory(tmp_path):
    db = tmp_path / "x.db"
    make_db(db)
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.write(db, "databases/msgstore.db")
    archive = tmp_path / "export.zip"
    archive.write_bytes(buf.getvalue())
    reports = peek_tree(Source.from_path(archive))
    member = next(r for r in reports if r.source_id.endswith("msgstore.db"))
    assert member.physical_type == "sqlite"
    assert member.structure.fields["tables"][0]["row_count"] == 2
