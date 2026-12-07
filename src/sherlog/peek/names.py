"""Name hints: weak evidence from the file name and path. Never decides a type alone.

Only generic facts: lowercase tokens of the name and its two parent folders, a log
rotation suffix and a date. Product-specific names (``msgstore.db``, ``History``...) are
the job of the path signatures vendored from ALEAPP/iLEAPP (M3), not a list in code.
"""

from __future__ import annotations

import re

from sherlog.models import NameHints

_SPLIT = re.compile(r"[^A-Za-z0-9]+")
_CAMEL = re.compile(r"(?<=[a-z])(?=[A-Z])")
_ROTATION = re.compile(r"\.(\d{1,3})(?:\.(?:gz|bz2|xz|zst))?$", re.IGNORECASE)
_DATE = re.compile(r"(?<!\d)((?:19|20)\d{2})[-_.]?(0[1-9]|1[0-2])[-_.]?(0[1-9]|[12]\d|3[01])(?!\d)")


def name_hints(source_id: str, filename: str) -> NameHints:
    # Path parts: real path components, or virtual "a.zip!/x/y" members.
    parts = [p for p in re.split(r"[/\\]|!/", source_id) if p]
    context = parts[-3:-1]  # up to two parent directories
    tokens: list[str] = []
    for piece in [*context, filename]:
        for raw in _SPLIT.split(piece):
            for tok in _CAMEL.split(raw):
                t = tok.lower()
                if len(t) >= 2 and not t.isdigit() and t not in tokens:
                    tokens.append(t)
    rot = _ROTATION.search(filename)
    date = _DATE.search(filename)
    return NameHints(
        tokens=tokens[:24],
        rotation_index=int(rot.group(1)) if rot else None,
        date_in_name="-".join(date.groups()) if date else None,
    )
