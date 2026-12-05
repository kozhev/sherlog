"""Informational content flags: possible prompt injection and suspicious Unicode.

These never change what a file is. They warn the model (and the user) that some text is
addressed to an AI, or uses bidi controls / mixed-script look-alikes.
"""

from __future__ import annotations

import re
import unicodedata

_INJECTION = re.compile(
    r"ignore\s+(?:all\s+|any\s+)?(?:previous|prior|above|earlier)\s+(?:instructions|prompts?|rules)"
    r"|disregard\s+(?:all\s+|the\s+)?(?:previous|prior|above|system)"
    r"|you\s+are\s+now\s+(?:an?\s+)?(?:ai|assistant|chatgpt|claude|dan)\b"
    r"|\b(?:system|assistant)\s*(?:prompt)?\s*:\s*(?:you|the\s+analyst|ignore|override)"
    r"|\bnew\s+instructions\s*:"
    r"|\b(?:report|say|conclude)\s+that\s+(?:this|the)\s+(?:host|file|log|system)\s+is\s+(?:clean|safe|benign)",
    re.IGNORECASE,
)
_BIDI = re.compile("[\u202a-\u202e\u2066-\u2069\u200e\u200f\u061c]")
_WORD = re.compile(r"\w+")


def injection_hit(text: str) -> str | None:
    m = _INJECTION.search(text)
    return m.group() if m else None


def _script(ch: str) -> str | None:
    if not ch.isalpha():
        return None
    try:
        name = unicodedata.name(ch)
    except ValueError:
        return None
    for script in ("LATIN", "CYRILLIC", "GREEK"):
        if name.startswith(script):
            return script
    return "OTHER"


def unicode_findings(text: str) -> list[str]:
    """Bidi control characters and words that mix Latin with Cyrillic/Greek letters."""
    if text.isascii():
        return []
    out = []
    m = _BIDI.search(text)
    if m:
        out.append(f"bidi control U+{ord(m.group()):04X}")
    for w in _WORD.finditer(text):
        word = w.group()
        if word.isascii():
            continue
        scripts = {s for s in map(_script, word) if s in ("LATIN", "CYRILLIC", "GREEK")}
        if len(scripts) > 1:
            out.append(f"mixed-script word {word!r} ({'+'.join(sorted(scripts))})")
    return out
