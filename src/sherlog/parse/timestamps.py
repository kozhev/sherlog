"""Timestamps: parse what is written, never guess what is missing.

A parsed time is ``Stamp(local, tz)``:
- ``local``: the wall-clock time as written (naive datetime), or None when the year or
  the day/month order is unknown
- ``tz``: the UTC offset when the record states it ("Z", "+01:00", "-0500", "CEST"),
  else None. Only then can the time be converted to UTC.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta, timezone

MONTHS = {
    m: i
    for i, m in enumerate(
        ("jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"), 1
    )
}
# Abbreviations with one meaning only. Ambiguous ones (IST, CST...) are not converted.
TZ_NAMES = {
    "UTC": 0,
    "GMT": 0,
    "Z": 0,
    "CET": 60,
    "CEST": 120,
    "EET": 120,
    "EEST": 180,
    "WET": 0,
    "WEST": 60,
    "PST": -480,
    "PDT": -420,
    "EST": -300,
    "EDT": -240,
}


@dataclass(frozen=True)
class Stamp:
    local: datetime | None
    tz: timezone | None
    raw: str

    @property
    def utc(self) -> datetime | None:
        if self.local is None or self.tz is None:
            return None
        return self.local.replace(tzinfo=self.tz).astimezone(UTC)


def parse_offset(text: str | None) -> timezone | None:
    if not text:
        return None
    t = text.strip()
    if t.upper() in TZ_NAMES:
        return timezone(timedelta(minutes=TZ_NAMES[t.upper()]))
    m = re.fullmatch(r"([+-])(\d{2}):?(\d{2})", t)
    if not m:
        return None
    minutes = int(m.group(2)) * 60 + int(m.group(3))
    return timezone(timedelta(minutes=minutes if m.group(1) == "+" else -minutes))


def _dt(y, mo, d, h, mi, s, frac="") -> datetime:
    micro = int((frac + "000000")[:6]) if frac else 0
    return datetime(int(y), int(mo), int(d), int(h), int(mi), int(s), micro)


ISO = re.compile(
    r"(\d{4})-(\d{2})-(\d{2})[T ](\d{2}):(\d{2}):(\d{2})(?:[.,](\d+))?\s?(Z|[+-]\d{2}:?\d{2})?"
)
SLASH_YMD = re.compile(r"(\d{4})/(\d{2})/(\d{2}) (\d{2}):(\d{2}):(\d{2})")
SYSLOG = re.compile(r"([A-Z][a-z]{2}) +(\d{1,2})(?: (\d{4}))? (\d{2}):(\d{2}):(\d{2})(?:\.(\d+))?")
CLF = re.compile(r"(\d{2})/([A-Z][a-z]{2})/(\d{4}):(\d{2}):(\d{2}):(\d{2}) ([+-]\d{4})")


def iso(text: str) -> Stamp | None:
    m = ISO.match(text)
    if not m:
        return None
    y, mo, d, h, mi, s, frac, tz = m.groups()
    return Stamp(_dt(y, mo, d, h, mi, s, frac or ""), parse_offset(tz), m.group(0))


def slash_ymd(text: str, tz: timezone | None = None) -> Stamp | None:
    m = SLASH_YMD.match(text)
    return Stamp(_dt(*m.groups()), tz, m.group(0)) if m else None


def syslog(text: str, year: int | None) -> Stamp | None:
    """``Mmm dd hh:mm:ss`` (no year: needs ``year``) or ``Mmm dd yyyy hh:mm:ss``."""
    m = SYSLOG.match(text)
    if not m or m.group(1).lower() not in MONTHS:
        return None
    mon, d, y, h, mi, s, frac = m.groups()
    y = y or year
    local = _dt(y, MONTHS[mon.lower()], d, h, mi, s, frac or "") if y else None
    return Stamp(local, None, m.group(0))


def clf(text: str) -> Stamp | None:
    m = CLF.search(text)
    if not m or m.group(2).lower() not in MONTHS:
        return None
    d, mon, y, h, mi, s, tz = m.groups()
    return Stamp(_dt(y, MONTHS[mon.lower()], d, h, mi, s), parse_offset(tz), m.group(0))


def date_time_fields(date: str | None, time: str | None, tz: str | None) -> Stamp | None:
    """Key=value logs: ``date=2020-04-23 time=01:16:08`` (+ ``tz=-0500`` when given)."""
    if not date or not time:
        return None
    m = re.fullmatch(r"(\d{4})-(\d{2})-(\d{2})", date)
    t = re.fullmatch(r"(\d{2}):(\d{2}):(\d{2})", time)
    if not m or not t:
        return None
    return Stamp(_dt(*m.groups(), *t.groups()), parse_offset(tz), f"{date} {time}")


def day_month(a: str, b: str, order: str | None) -> tuple[int, int] | None:
    """``03/11``: which is the day? Decided by the data when one part is over 12, else by
    the user's answer (``order``: "day_first" | "month_first"), else unknown (None)."""
    x, y = int(a), int(b)
    if x > 12 >= y:
        return x, y
    if y > 12 >= x:
        return y, x
    if order == "day_first":
        return x, y
    if order == "month_first":
        return y, x
    return None
