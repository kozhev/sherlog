"""Email: ``.eml`` (one message) and ``mbox`` (many) -> one row per message.

Uses Python's own ``email`` and ``mailbox`` parsers. The Date header carries its own
offset, so ``date_utc`` is exact; a missing or unreadable Date stays empty.
"""

from __future__ import annotations

import mailbox
from email import policy
from email.message import EmailMessage
from email.parser import BytesParser
from email.utils import parsedate_to_datetime
from pathlib import Path

BODY_CHARS = 20_000


def _row(msg: EmailMessage, n: int) -> dict:
    try:
        date = parsedate_to_datetime(msg["Date"]) if msg["Date"] else None
    except TypeError, ValueError:
        date = None
    body = msg.get_body(preferencelist=("plain",))
    text = body.get_content() if body is not None else ""
    attachments = [p.get_filename() for p in msg.iter_attachments() if p.get_filename()]
    return {
        "message_no": n,
        "date_utc": date if date and date.tzinfo else None,  # aware: exact instant
        "date_raw": msg["Date"],
        "from_addr": msg["From"],
        "to_addr": msg["To"],
        "cc_addr": msg["Cc"],
        "subject": msg["Subject"],
        "message_id": msg["Message-ID"],
        "in_reply_to": msg["In-Reply-To"],
        "body": text[:BODY_CHARS],
        "body_cut": len(text) > BODY_CHARS,
        "attachments": attachments,
        "html_only": body is None and msg.get_body(preferencelist=("html",)) is not None,
    }


def parse_eml(path: Path) -> list[dict]:
    with path.open("rb") as fh:
        return [_row(BytesParser(policy=policy.default).parse(fh), 1)]


def parse_mbox(path: Path) -> list[dict]:
    box = mailbox.mbox(
        str(path), factory=lambda f: BytesParser(policy=policy.default).parse(f), create=False
    )
    try:
        return [_row(m, n) for n, m in enumerate(box, 1)]
    finally:
        box.close()
