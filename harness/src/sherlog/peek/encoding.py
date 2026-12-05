"""Encoding detection on a bounded head, before anything is called "text".

Order: BOMs, then UTF-16 without BOM (NUL bytes at even or odd positions), then strict
UTF-8 counting invalid sequences, then cp1252 / Latin-1 if the printable ratio is high.
NUL runs inside otherwise valid text (preallocated logs) are skipped, not "binary".
"""

from __future__ import annotations

import codecs
import re
from dataclasses import dataclass

_SURROGATE = re.compile("[\udc80-\udcff]")
_CP1252_UNDEFINED = frozenset(b"\x81\x8d\x8f\x90\x9d")
_ALLOWED_CONTROLS = frozenset("\t\n\r\x0c\x0b\x1b")


@dataclass(frozen=True)
class EncodingGuess:
    encoding: str  # models.Encoding
    confidence: float
    is_text: bool
    bom_len: int = 0
    invalid_in_head: int = 0

    @property
    def codec(self) -> str:
        return {
            "utf-8": "utf-8",
            "utf-8-bom": "utf-8",
            "utf-16-le": "utf-16-le",
            "utf-16-be": "utf-16-be",
            "cp1252": "cp1252",
            "latin-1": "latin-1",
        }.get(self.encoding, "latin-1")

    @property
    def errors(self) -> str:
        # surrogateescape keeps invalid UTF-8 bytes countable and byte offsets exact.
        return "surrogateescape" if self.codec == "utf-8" else "replace"


BINARY = EncodingGuess("unknown", 0.0, False)


def _printable_ratio(text: str) -> float:
    if not text:
        return 0.0
    bad = sum(1 for c in text if (c < " " and c not in _ALLOWED_CONTROLS) or "\x7f" <= c < "\xa0")
    return 1.0 - bad / len(text)


def _nul_runs_ok(data: bytes) -> bool:
    """NULs are tolerated in long runs (preallocation) and as rare strays (a NUL byte inside
    a logged URL); many scattered NULs mean binary structures."""
    total = data.count(0)
    if total == 0:
        return True
    in_runs = sum(len(m.group()) for m in re.finditer(rb"\x00{64,}", data))
    return total - in_runs <= 0.01 * len(data)


def detect_encoding(head: bytes, more_follows: bool) -> EncodingGuess:
    """Guess the encoding of ``head`` (the first bytes of the content)."""
    if not head:
        return BINARY
    if head.startswith(b"\xef\xbb\xbf"):
        return EncodingGuess("utf-8-bom", 1.0, True, 3)
    if head.startswith(b"\xff\xfe") and not head.startswith(b"\xff\xfe\x00\x00"):
        return EncodingGuess("utf-16-le", 1.0, True, 2)
    if head.startswith(b"\xfe\xff"):
        return EncodingGuess("utf-16-be", 1.0, True, 2)

    utf16 = _utf16_without_bom(head)
    if utf16:
        return utf16

    stripped = head.replace(b"\x00", b"")
    if not _nul_runs_ok(head) or (len(stripped) < 16 and len(stripped) < len(head)):
        return BINARY

    dec = codecs.getincrementaldecoder("utf-8")(errors="surrogateescape")
    text = dec.decode(stripped, final=not more_follows)
    invalid = len(_SURROGATE.findall(text))
    valid_multibyte = sum(1 for c in text if c >= "\x80" and not "\udc80" <= c <= "\udcff")
    ratio = invalid / max(len(stripped), 1)
    printable = _printable_ratio(_SURROGATE.sub("", text))
    if printable >= 0.95:
        if invalid == 0:
            return EncodingGuess("utf-8", 1.0 if valid_multibyte else 0.95, True)
        if valid_multibyte and ratio <= 0.10:
            return EncodingGuess("utf-8", 0.7, True, invalid_in_head=invalid)
        if ratio <= 0.01:
            return EncodingGuess("utf-8", 0.8, True, invalid_in_head=invalid)

    # Single-byte Western encodings.
    if any(b in _CP1252_UNDEFINED for b in stripped):
        candidate, text = "latin-1", stripped.decode("latin-1")
    else:
        candidate, text = "cp1252", stripped.decode("cp1252")
    if _printable_ratio(text) >= 0.97:
        return EncodingGuess(candidate, 0.6, True)
    return BINARY


def _utf16_without_bom(head: bytes) -> EncodingGuess | None:
    sample = head[:8192]
    n = len(sample) - len(sample) % 2
    if n < 8:
        return None
    even = sum(1 for i in range(0, n, 2) if sample[i] == 0)
    odd = sum(1 for i in range(1, n, 2) if sample[i] == 0)
    half = n / 2
    if odd / half > 0.3 and even / half < 0.05:
        enc, codec = "utf-16-le", "utf-16-le"
    elif even / half > 0.3 and odd / half < 0.05:
        enc, codec = "utf-16-be", "utf-16-be"
    else:
        return None
    text = sample[:n].decode(codec, errors="replace")
    if _printable_ratio(text.replace("\ufffd", "\x01")) < 0.95:
        return None
    return EncodingGuess(enc, 0.85, True)


def byte_len_fn(codec: str):
    """Exact encoded byte length of decoded text, for byte offsets."""
    if codec == "utf-8":

        def utf8_len(s: str) -> int:
            return len(s) if s.isascii() else len(s.encode("utf-8", "surrogateescape"))

        return utf8_len
    if codec.startswith("utf-16"):
        return lambda s: len(s.encode("utf-16-le", "surrogatepass"))
    return len


def count_invalid(text: str, codec: str) -> int:
    if text.isascii():
        return 0
    if codec == "utf-8":
        return len(_SURROGATE.findall(text))
    if codec in ("utf-16-le", "utf-16-be", "cp1252"):
        return text.count("\ufffd")
    return 0


def clean_for_display(text: str) -> str:
    """Surrogate-escaped invalid bytes become U+FFFD for anything shown or serialized."""
    return _SURROGATE.sub("\ufffd", text) if not text.isascii() else text
