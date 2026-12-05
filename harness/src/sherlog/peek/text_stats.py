"""Line splitting and text statistics over decoded text, streamed in chunks.

``\\n``, ``\\r\\n`` and a lone ``\\r`` all end a line and are counted separately. Lines are
never held whole: only a prefix (``keep_chars``) is kept, the full length is counted.
"""

from __future__ import annotations

import re
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass

_EOL = re.compile(r"\r\n|\r|\n")
ANSI = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\x1b[@-Z\\-_]")


@dataclass(slots=True)
class Line:
    number: int  # 1-based
    offset: int  # byte offset of the line start
    text: str  # prefix, at most keep_chars, NULs removed, otherwise raw
    length: int  # full length in characters, without the line ending
    truncated: bool


class LineSplitter:
    def __init__(self, keep_chars: int, byte_len: Callable[[str], int], on_line: Callable):
        self.keep = keep_chars
        self.byte_len = byte_len
        self.on_line = on_line
        self.ends = Counter()
        self.lines = 0
        self.offset = 0  # byte offset of the current line start
        self._parts: list[str] = []
        self._kept = 0
        self._length = 0
        self._bytes = 0
        self._nuls = 0
        self._cr_pending = False
        self._eol_bytes = {e: byte_len(e) for e in ("\n", "\r", "\r\n")}

    def _append(self, frag: str) -> None:
        if not frag:
            return
        self._length += len(frag)
        self._bytes += self.byte_len(frag)
        if "\x00" in frag:  # NUL padding never uses up the kept prefix
            before = len(frag)
            frag = frag.replace("\x00", "")
            self._nuls += before - len(frag)
        if self._kept < self.keep and frag:
            piece = frag[: self.keep - self._kept]
            self._parts.append(piece)
            self._kept += len(piece)

    def _emit(self, ending: str | None) -> None:
        self.lines += 1
        text = "".join(self._parts)
        truncated = self._length - self._nuls > len(text)
        line = Line(self.lines, self.offset, text, self._length, truncated)
        self._nuls = 0
        if ending:
            self.ends[ending] += 1
            self._bytes += self._eol_bytes[ending]
        self.offset += self._bytes
        self._parts, self._kept, self._length, self._bytes = [], 0, 0, 0
        self.on_line(line)

    def feed(self, s: str) -> None:
        if not s:
            return
        if self._cr_pending:
            self._cr_pending = False
            if s[0] == "\n":
                self._emit("\r\n")
                s = s[1:]
            else:
                self._emit("\r")
        pos = 0
        n = len(s)
        for m in _EOL.finditer(s):
            self._append(s[pos : m.start()])
            eol = m.group()
            pos = m.end()
            if eol == "\r" and pos == n:
                self._cr_pending = True  # maybe the first half of a CRLF split across chunks
                return
            self._emit(eol)
        self._append(s[pos:])

    def finish(self) -> None:
        if self._cr_pending:
            self._cr_pending = False
            self._emit("\r")
        if self._length or self._parts:
            self._emit(None)

    @property
    def line_ending(self) -> str:
        kinds = [k for k in ("\n", "\r\n", "\r") if self.ends[k]]
        if not kinds:
            return "none"
        if len(kinds) > 1:
            return "mixed"
        return {"\n": "lf", "\r\n": "crlf", "\r": "cr"}[kinds[0]]


class LengthStats:
    def __init__(self) -> None:
        self.hist: Counter[int] = Counter()
        self.max = 0

    def add(self, length: int) -> None:
        self.hist[length] += 1
        self.max = max(self.max, length)

    @property
    def median(self) -> int:
        total = sum(self.hist.values())
        if not total:
            return 0
        mid = (total + 1) // 2  # lower median, deterministic integer
        seen = 0
        for length in sorted(self.hist):
            seen += self.hist[length]
            if seen >= mid:
                return length
        return 0


def clean_line(text: str) -> str:
    """What samples and shapes see: no ANSI escapes, no NULs."""
    if "\x1b" in text:
        text = ANSI.sub("", text)
    if "\x00" in text:
        text = text.replace("\x00", "")
    return text
