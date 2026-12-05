"""Established format detectors: libmagic (decides) and Magika (recorded second vote).

Both are required dependencies: a missing library fails at import, not silently. Both
run on the bounded head buffer only (never on a path, never decompressing), so a result
depends only on the bytes and the tool version, which is recorded in the report.
"""

from __future__ import annotations

import importlib.metadata
from functools import cache

import magic  # python-magic; needs the system libmagic (apt: libmagic1)
from magika import Magika

from sherlog.models import ToolVerdict


@cache
def _libmagic() -> tuple[magic.Magic, magic.Magic, magic.Magic, str]:
    return (
        magic.Magic(),
        magic.Magic(mime=True),
        magic.Magic(mime_encoding=True),
        f"libmagic {magic.version()}",
    )


@cache
def _magika() -> tuple[Magika, str]:
    return Magika(), f"magika {importlib.metadata.version('magika')}"


def libmagic_verdict(head: bytes) -> ToolVerdict:
    desc, mime, enc, version = _libmagic()
    return ToolVerdict(
        tool="libmagic",
        version=version,
        label=mime.from_buffer(head),
        description=desc.from_buffer(head),
        encoding=enc.from_buffer(head),
    )


def magika_verdict(head: bytes) -> ToolVerdict:
    model, version = _magika()
    res = model.identify_bytes(head)
    return ToolVerdict(
        tool="magika",
        version=version,
        label=str(res.output.label),
        score=round(float(res.score), 3),
        description=str(res.dl.label),
    )
