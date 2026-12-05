"""Deterministic head / tail / middle samples, and binary samples (hex, strings).

Middle windows come from a single streaming pass: candidate windows start at line numbers
that are multiples of ``step``; when there are too many, ``step`` doubles and every other
candidate is dropped. The result is evenly spaced (within a factor of 2) and depends only
on the bytes, never on randomness or timing.
"""

from __future__ import annotations

import re
from collections import deque

from sherlog.models import SampleLine, Samples

_STRINGS = re.compile(rb"[\x20-\x7e\t]{%d,}")


class SampleCollector:
    def __init__(self, head: int, tail: int, windows: int, window_lines: int, line_chars: int):
        self.head_n = head
        self.k = windows
        self.w = window_lines
        self.chars = line_chars
        self.head: list[SampleLine] = []
        self.tail: deque[SampleLine] = deque(maxlen=tail)
        self.step = window_lines
        self.windows: dict[int, list[SampleLine]] = {}
        self._current: int | None = None

    def make(self, number: int, offset: int, text: str, truncated: bool) -> SampleLine:
        cut = len(text) > self.chars
        return SampleLine(
            line_no=number, offset=offset, text=text[: self.chars], truncated=truncated or cut
        )

    def add(self, number: int, offset: int, text: str, truncated: bool) -> None:
        item = self.make(number, offset, text, truncated)
        if number <= self.head_n:
            self.head.append(item)
        self.tail.append(item)
        if (number - 1) % self.step == 0:
            self.windows[number] = []
            self._current = number
            if len(self.windows) > 4 * self.k:
                self.step *= 2
                self.windows = {s: v for s, v in self.windows.items() if (s - 1) % self.step == 0}
        cur = self._current
        if cur is not None and number < cur + self.w and cur in self.windows:
            self.windows[cur].append(item)

    def middle(self, total_lines: int) -> list[list[SampleLine]]:
        lo = self.head_n
        hi = total_lines - len(self.tail)
        cands = [
            v for s, v in sorted(self.windows.items()) if v and s > lo and s + len(v) - 1 <= hi
        ]
        if len(cands) <= self.k:
            return cands
        # k evenly spaced picks, by index, excluding the ends.
        return [cands[(i + 1) * len(cands) // (self.k + 1)] for i in range(self.k)]


def fit_budget(samples: Samples, total_chars: int) -> Samples:
    """Trim middle windows, then tail, then head lines until the text fits the budget."""

    def size() -> int:
        lines = samples.head + samples.tail + [x for w in samples.middle for x in w]
        return sum(len(x.text) for x in lines)

    while size() > total_chars and samples.middle:
        samples.middle.pop()
    while size() > total_chars and len(samples.tail) > 1:
        samples.tail.pop(0)
    while size() > total_chars and len(samples.head) > 1:
        samples.head.pop()
    return samples


def hex_dump(data: bytes, n: int = 256) -> str:
    chunk = data[:n]
    return " ".join(chunk[i : i + 16].hex(" ") for i in range(0, len(chunk), 16))


def printable_strings(data: bytes, min_len: int, limit: int, max_chars: int = 120) -> list[str]:
    pattern = re.compile(_STRINGS.pattern % min_len)
    out: list[str] = []
    for m in pattern.finditer(data):
        out.append(m.group().decode("ascii")[:max_chars])
        if len(out) >= limit:
            break
    return out
