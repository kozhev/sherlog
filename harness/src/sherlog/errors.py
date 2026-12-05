"""Errors that say where they happened.

``describe(exc)`` -> ``"ValueError: bad header [at peek/structure/evtx.py:88 in summarize_evtx]"``.
The location is the deepest frame inside ``sherlog``; when the error came from a library,
that library's frame is named too, so a report shows who broke, not only that it broke.
"""

from __future__ import annotations

import traceback
from pathlib import Path

_PKG = Path(__file__).resolve().parent


def _short(filename: str) -> str:
    p = Path(filename)
    try:
        return str(p.resolve().relative_to(_PKG))
    except ValueError:
        parts = p.parts
        if "site-packages" in parts:
            return "/".join(parts[parts.index("site-packages") + 1 :])
        return p.name


def where(exc: BaseException) -> str:
    frames = traceback.extract_tb(exc.__traceback__)
    if not frames:
        return "unknown location"
    ours = [f for f in frames if Path(f.filename).resolve().is_relative_to(_PKG)]
    loc = ours[-1] if ours else frames[-1]
    text = f"{_short(loc.filename)}:{loc.lineno} in {loc.name}"
    last = frames[-1]
    if ours and last is not loc:
        text += f" -> {_short(last.filename)}:{last.lineno} in {last.name}"
    return text


def describe(exc: BaseException) -> str:
    return f"{type(exc).__name__}: {exc} [at {where(exc)}]"
