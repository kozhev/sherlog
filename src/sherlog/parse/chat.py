"""WhatsApp text exports (Android and iOS) -> one row per message.

- Android: ``03/11/2026, 09:14 - Name: text``      iOS: ``[03/11/2026, 09:14:05] Name: text``
- a line that does not start a message continues the previous one (multi-line messages)
- a line with no ``Name:`` is a system message (encryption notice, "X added Y"...)
- day/month order: from the data when a day is over 12, else from the user's answer;
  unknown order leaves ``ts`` empty (``ts_raw`` keeps the text)
"""

from __future__ import annotations

import re
from datetime import datetime

from sherlog.parse import timestamps as T

ANDROID = re.compile(
    r"^(\d{1,2})/(\d{1,2})/(\d{2,4}), (\d{1,2}):(\d{2})(?::(\d{2}))?(?:\s?([AaPp][Mm]))? - (.*)$"
)
IOS = re.compile(
    r"^\[(\d{1,2})/(\d{1,2})/(\d{2,4}),? (\d{1,2}):(\d{2})(?::(\d{2}))?(?:\s?([AaPp][Mm]))?\] (.*)$"
)
MEDIA = re.compile(r"<Media omitted>|\b(image|video|audio|sticker|GIF|document) omitted\b")
MARKS = "\u200e\u200f\u202a\u202c"  # direction marks iOS puts around names and times


def _start(line: str):
    clean = line.strip(MARKS)
    return ANDROID.match(clean) or IOS.match(clean)


def order_from_data(lines: list[str]) -> str | None:
    """'day_first' / 'month_first' when some message date proves it, else None."""
    for line in lines:
        m = _start(line)
        if m:
            a, b = int(m.group(1)), int(m.group(2))
            if a > 12 >= b:
                return "day_first"
            if b > 12 >= a:
                return "month_first"
    return None


def parse_chat(lines: list[str], order: str | None) -> list[dict]:
    order = order_from_data(lines) or order
    rows: list[dict] = []
    for n, line in enumerate(lines, 1):
        m = _start(line)
        if not m:
            if rows:  # continuation of a multi-line message
                rows[-1]["text"] += "\n" + line
                rows[-1]["line_end"] = n
            continue
        a, b, y, h, mi, s, ampm, rest = m.groups()
        dm = T.day_month(a, b, order)
        hour = int(h) % 12 + (12 if ampm and ampm.lower() == "pm" else 0) if ampm else int(h)
        year = int(y) + 2000 if len(y) == 2 else int(y)
        ts = datetime(year, dm[1], dm[0], hour, int(mi), int(s or 0)) if dm else None
        rest = rest.strip(MARKS)
        sender, sep, text = rest.partition(": ")
        system = not sep
        stamp = line.strip(MARKS)[: m.start(8)].strip(MARKS + "[] -")
        rows.append(
            {
                "line_no": n,
                "line_end": n,
                "ts": ts,
                "ts_raw": stamp,
                "sender": None if system else sender.strip(MARKS),
                "text": rest if system else text,
                "is_system": system,
                "has_media": bool(MEDIA.search(rest)),
            }
        )
    return rows
