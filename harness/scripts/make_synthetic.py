"""Deterministic, clearly fake non-security test data for samples/synthetic/ (plan, M2).

Made-up people, 555 phone numbers, example.com addresses. Re-running gives the same bytes.
Run: uv run python scripts/make_synthetic.py   (from harness/)
So far: WhatsApp Android chat export, a WhatsApp-like msgstore.db and a Chrome-like
History database. The rest of the plan's list follows in M2.
"""

import sqlite3
from pathlib import Path

OUT = Path(__file__).resolve().parents[2] / "samples" / "synthetic"


def whatsapp_android() -> str:
    # Android export format: "DD/MM/YYYY, HH:MM - Name: text". Every day is <= 12, so
    # day-first vs month-first is ambiguous on purpose (the plan asks for that case).
    lines = [
        (
            "03/11/2026, 09:12 - Messages and calls are end-to-end encrypted. No one outside of"
            " this chat, not even WhatsApp, can read or listen to them."
        ),
        "03/11/2026, 09:14 - Dana Levi: Hi Avi, about the payment for the flat",
        "03/11/2026, 09:15 - Avi Cohen: Sure. We said 4,500 for October, right?",
        "03/11/2026, 09:17 - Dana Levi: Yes, but split in two:\n2,500 now\n2,000 on the 10th",
        "03/11/2026, 09:18 - Avi Cohen: <Media omitted>",
        "03/11/2026, 09:18 - Avi Cohen: That's the transfer receipt for the first part",
        (
            "03/11/2026, 09:21 - Dana Levi: \u05e7\u05d9\u05d1\u05dc\u05ea\u05d9,"
            " \u05ea\u05d5\u05d3\u05d4!"
        ),
        "05/11/2026, 18:40 - Avi Cohen: Can you call me? +1 555 0142",
        "05/11/2026, 18:41 - Dana Levi: In a meeting, write to dana.levi@example.com",
        "05/11/2026, 18:45 - Avi Cohen: OK. I'll send the rest on 10/11 as agreed",
        "10/11/2026, 08:02 - Avi Cohen: Sent the 2,000 \U0001f44d",
        "10/11/2026, 08:30 - Dana Levi: Got it, we're settled",
    ]
    return "\n".join(lines) + "\n"


def whatsapp_msgstore(path: Path) -> None:
    """WhatsApp-like msgstore.db: the real modern table names (jid, chat, message), a
    reduced column set. Timestamps are epoch milliseconds, as in the real database."""
    con = sqlite3.connect(path)
    con.executescript(
        """
        CREATE TABLE jid (_id INTEGER PRIMARY KEY, user TEXT, server TEXT, raw_string TEXT);
        CREATE TABLE chat (_id INTEGER PRIMARY KEY, jid_row_id INTEGER, subject TEXT);
        CREATE TABLE message (_id INTEGER PRIMARY KEY, chat_row_id INTEGER,
            from_me INTEGER, sender_jid_row_id INTEGER, timestamp INTEGER, text_data TEXT);
        """
    )
    con.executemany(
        "INSERT INTO jid VALUES (?, ?, ?, ?)",
        [
            (1, "15550142", "s.whatsapp.net", "15550142@s.whatsapp.net"),
            (2, "15550199", "s.whatsapp.net", "15550199@s.whatsapp.net"),
        ],
    )
    con.execute("INSERT INTO chat VALUES (1, 2, NULL)")
    base = 1_793_696_400_000  # 2026-11-03T09:00:00Z in ms
    msgs = [
        (0, "Erik, did the refund for the October booking go through?"),
        (1, "Not yet, the shop says 5-7 working days"),
        (0, "OK. If it is not there by Friday I'll open a dispute"),
        (1, "Fair. I'll forward you their email"),
    ]
    con.executemany(
        "INSERT INTO message (chat_row_id, from_me, sender_jid_row_id, timestamp, text_data)"
        " VALUES (1, ?, ?, ?, ?)",
        [(me, None if me else 2, base + i * 60_000, t) for i, (me, t) in enumerate(msgs)],
    )
    con.commit()
    con.close()


def chrome_history(path: Path) -> None:
    """Chrome-like History: urls, visits, keyword_search_terms, downloads, meta."""
    con = sqlite3.connect(path)
    con.executescript(
        """
        CREATE TABLE meta (key LONGVARCHAR NOT NULL UNIQUE PRIMARY KEY, value LONGVARCHAR);
        CREATE TABLE urls (id INTEGER PRIMARY KEY, url LONGVARCHAR, title LONGVARCHAR,
            visit_count INTEGER, typed_count INTEGER, last_visit_time INTEGER);
        CREATE TABLE visits (id INTEGER PRIMARY KEY, url INTEGER, visit_time INTEGER,
            from_visit INTEGER, transition INTEGER);
        CREATE TABLE keyword_search_terms (keyword_id INTEGER, url_id INTEGER,
            term LONGVARCHAR, normalized_term LONGVARCHAR);
        CREATE TABLE downloads (id INTEGER PRIMARY KEY, target_path LONGVARCHAR,
            start_time INTEGER, received_bytes INTEGER, total_bytes INTEGER);
        """
    )
    # Chrome time: microseconds since 1601-01-01 UTC
    t0 = 13_407_000_000_000_000
    con.execute("INSERT INTO meta VALUES ('version', '67')")
    con.executemany(
        "INSERT INTO urls VALUES (?, ?, ?, ?, ?, ?)",
        [
            (1, "https://www.example.com/flats", "Flats for rent", 3, 1, t0),
            (2, "https://bank.example.com/login", "Example Bank", 2, 2, t0 + 60_000_000),
            (
                3,
                "https://search.example.com/?q=refund+dispute",
                "refund dispute",
                1,
                0,
                t0 + 120_000_000,
            ),
        ],
    )
    con.executemany(
        "INSERT INTO visits (url, visit_time, from_visit, transition) VALUES (?, ?, 0, 1)",
        [(1, t0), (2, t0 + 60_000_000), (3, t0 + 120_000_000)],
    )
    con.execute(
        "INSERT INTO keyword_search_terms VALUES (2, 3, 'refund dispute', 'refund dispute')"
    )
    con.commit()
    con.close()


def main() -> None:
    files = {
        "chats/WhatsApp Chat with Dana Levi.txt": whatsapp_android(),
    }
    for rel, text in files.items():
        path = OUT / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
        print(f"wrote {path.relative_to(OUT.parent)} ({path.stat().st_size} bytes)")
    for rel, build in {
        "phone/databases/msgstore.db": whatsapp_msgstore,
        "browser/History": chrome_history,
    }.items():
        path = OUT / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.unlink(missing_ok=True)  # rebuilt from scratch: same content every run
        build(path)
        print(f"wrote {path.relative_to(OUT.parent)} ({path.stat().st_size} bytes)")


if __name__ == "__main__":
    main()
