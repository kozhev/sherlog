"""Sources: a real file, or a member inside a container, read through bounded streams.

Nothing is ever written to disk. Decompression is streaming, capped, and a truncated or
corrupt stream ends early with a flag instead of raising.
"""

from __future__ import annotations

import bz2
import io
import lzma
import zlib
from collections.abc import Callable
from compression import zstd
from dataclasses import dataclass, field
from pathlib import Path
from typing import BinaryIO, ClassVar

CHUNK = 1024 * 1024


class BoundedReader(io.RawIOBase):
    """Read at most ``limit`` bytes from ``raw``; remember whether more data existed."""

    def __init__(self, raw: BinaryIO, limit: int | None):
        self._raw = raw
        self._limit = limit
        self.consumed = 0
        self.hit_limit = False

    def readable(self) -> bool:
        return True

    def readinto(self, buf) -> int:  # type: ignore[override]
        want = len(buf)
        if self._limit is not None:
            remaining = self._limit - self.consumed
            if remaining <= 0:
                if not self.hit_limit and self._raw.read(1):
                    self.hit_limit = True
                return 0
            want = min(want, remaining)
        data = self._raw.read(want)
        n = len(data)
        buf[:n] = data
        self.consumed += n
        return n

    def close(self) -> None:
        try:
            self._raw.close()
        finally:
            super().close()

    @property
    def truncated(self) -> bool:
        return bool(getattr(self._raw, "truncated", False))


class DecompressStream(io.RawIOBase):
    """Streaming decompression of gzip / bz2 / xz / zstd with concatenated members.

    A stream that ends mid-member sets ``truncated``; corrupt data sets ``error``; neither
    raises. Zero padding after the last member is ignored; other trailing bytes set
    ``trailing_garbage``.
    """

    MAGIC: ClassVar[dict[str, bytes]] = {
        "gzip": b"\x1f\x8b",
        "bz2": b"BZh",
        "xz": b"\xfd7zXZ\x00",
        "zstd": b"\x28\xb5\x2f\xfd",
    }

    def __init__(self, raw: BinaryIO, kind: str):
        self._raw = raw
        self.kind = kind
        self._dec = self._new()
        self._pending = b""  # compressed bytes not yet fed (zlib unconsumed tail etc.)
        self._raw_eof = False
        self._done = False
        self.members = 0
        self.compressed_read = 0
        self.truncated = False
        self.trailing_garbage = False
        self.error: str | None = None

    def _new(self):
        match self.kind:
            case "gzip":
                return zlib.decompressobj(wbits=31)
            case "bz2":
                return bz2.BZ2Decompressor()
            case "xz":
                return lzma.LZMADecompressor()
            case "zstd":
                return zstd.ZstdDecompressor()
        raise ValueError(self.kind)

    def readable(self) -> bool:
        return True

    def _fill(self) -> None:
        if not self._pending and not self._raw_eof:
            data = self._raw.read(CHUNK)
            self.compressed_read += len(data)
            if data:
                self._pending = data
            else:
                self._raw_eof = True

    def _member_end(self, unused: bytes) -> None:
        self.members += 1
        rest = unused + self._pending
        self._pending = b""
        # Look ahead for another member.
        while len(rest) < 8 and not self._raw_eof:
            more = self._raw.read(CHUNK)
            self.compressed_read += len(more)
            if not more:
                self._raw_eof = True
            rest += more
        if rest.startswith(self.MAGIC[self.kind]):
            self._dec = self._new()
            self._pending = rest
            return
        if rest.strip(b"\x00") or (not self._raw_eof and self._raw.read(1).strip(b"\x00")):
            self.trailing_garbage = True
        self._done = True

    def readinto(self, buf) -> int:  # type: ignore[override]
        want = len(buf)
        while not self._done:
            self._fill()
            if not self._pending and self._raw_eof:
                # Input exhausted. Anything still open is a truncated member.
                if self.kind != "gzip" and not self._dec.needs_input:
                    out = self._dec.decompress(b"", max_length=want)
                    if out:
                        buf[: len(out)] = out
                        return len(out)
                self.truncated = True
                self._done = True
                break
            try:
                if self.kind == "gzip":
                    out = self._dec.decompress(self._pending, want)
                    self._pending = self._dec.unconsumed_tail
                    eof, unused = self._dec.eof, self._dec.unused_data
                else:
                    out = self._dec.decompress(self._pending, max_length=want)
                    self._pending = b""
                    eof = self._dec.eof
                    unused = self._dec.unused_data if eof else b""
            except (zlib.error, OSError, EOFError, lzma.LZMAError, zstd.ZstdError) as exc:
                self.error = f"{type(exc).__name__}: {exc}"
                self._done = True
                break
            if eof:
                self._member_end(unused)
            if out:
                buf[: len(out)] = out
                return len(out)
            if not eof and self.kind != "gzip" and not self._dec.needs_input:
                continue  # decompressor has buffered output; loop to drain it
        return 0

    def close(self) -> None:
        try:
            self._raw.close()
        finally:
            super().close()


@dataclass(eq=False)
class Source:
    """A readable thing: a real file or a container member (virtual id ``a.zip!/x``)."""

    id: str
    name: str
    opener: Callable[[], BinaryIO]
    parent: str | None = None
    depth: int = 0
    size: int | None = None  # exact byte size when known up front
    seekable: bool = False
    path: Path | None = None
    limit: int | None = None  # max readable bytes (decompression cap)
    limit_reason: str | None = None  # "size cap" / "ratio" when limit is set
    size_complete: bool = True  # False when a decompression cap cut the content
    truncated: bool = False  # the container stream ended mid-member
    notes: list[str] = field(default_factory=list)  # from container inspection

    @classmethod
    def from_path(cls, path: str | Path) -> Source:
        p = Path(path)
        return cls(
            id=str(p),
            name=p.name,
            opener=lambda: p.open("rb"),
            size=p.stat().st_size,
            seekable=True,
            path=p,
        )

    @classmethod
    def from_bytes(
        cls, id: str, data: bytes, *, parent: str | None = None, depth: int = 0
    ) -> Source:
        return cls(
            id=id,
            name=id.rsplit("/", 1)[-1].rsplit("!", 1)[-1],
            opener=lambda: io.BytesIO(data),
            parent=parent,
            depth=depth,
            size=len(data),
            seekable=True,
        )

    def open_bounded(self, max_bytes: int | None = None) -> BoundedReader:
        """A raw stream that never yields more than ``max_bytes`` (or the source limit)."""
        limits = [x for x in (max_bytes, self.limit) if x is not None]
        return BoundedReader(self.opener(), min(limits) if limits else None)

    @property
    def extension(self) -> str:
        name = self.name.lower()
        for double in (".tar.gz", ".tar.bz2", ".tar.xz", ".tar.zst"):
            if name.endswith(double):
                return double
        dot = name.rfind(".")
        return name[dot:] if dot > 0 else ""


def read_all(source: Source, max_bytes: int) -> tuple[bytes, bool]:
    """Read up to ``max_bytes``; return (data, more_data_existed)."""
    with source.open_bounded(max_bytes) as fh:
        data = fh.read()
        hit = fh.hit_limit or bool(fh.read(1))
    return data, hit
