"""Containers, safely: list members and turn them into in-memory member Sources.

Never extracts to disk, never follows links. Caps: depth, members per container, total
decompressed bytes per container, and a decompressed:compressed ratio guard. Anything
skipped is listed with the reason. A truncated or corrupt archive is a flag, not a crash.
"""

from __future__ import annotations

import contextlib
import io
import stat
import tarfile
import zipfile
from dataclasses import dataclass, field
from pathlib import PurePosixPath

from sherlog.config import ContainerConfig
from sherlog.errors import describe
from sherlog.models import ContainerInfo, ContainerMember, SkippedMember
from sherlog.source import BoundedReader, DecompressStream, Source

COMPRESSED = {
    "compressed_gzip": "gzip",
    "compressed_bz2": "bz2",
    "compressed_xz": "xz",
    "compressed_zstd": "zstd",
}
_STRIP_SUFFIX = {
    ".gz": "",
    ".tgz": ".tar",
    ".bz2": "",
    ".tbz2": ".tar",
    ".xz": "",
    ".txz": ".tar",
    ".zst": "",
}
MIN_RATIO_ALLOWANCE = 1024 * 1024  # tiny members are never ratio-capped below this
READ_AHEAD_PAD = 4 * 1024 * 1024  # tarfile reads ahead in blocks; re-streams stop this far past


@dataclass
class ContainerResult:
    info: ContainerInfo
    members: list[Source] = field(default_factory=list)
    password_protected: bool = False
    truncated: bool = False


def suspicious_reason(name: str) -> str | None:
    if name.startswith(("/", "\\")) or (len(name) > 1 and name[1] == ":"):
        return "absolute path"
    parts = PurePosixPath(name.replace("\\", "/")).parts
    if ".." in parts:
        return "path traversal (..)"
    return None


def _allowance(cfg: ContainerConfig, compressed: int | None, remaining: int) -> tuple[int, str]:
    """Max bytes to decompress for one stream and which cap set it."""
    if compressed is not None:
        by_ratio = max(int(cfg.max_ratio * compressed), MIN_RATIO_ALLOWANCE)
        if by_ratio < remaining:
            return by_ratio, "ratio"
    return remaining, "size cap"


def decompressed_head(source: Source, kind: str, n: int = 4096) -> bytes:
    with source.open_bounded() as raw:
        stream = DecompressStream(raw, kind)
        out = b""
        while len(out) < n:
            b = stream.read(n - len(out))
            if not b:
                break
            out += b
    return out


def inspect_container(
    source: Source,
    physical: str,
    cfg: ContainerConfig,
    compression: str | None = None,
    strict: bool = False,
) -> ContainerResult:
    try:
        if physical == "archive_zip":
            return _zip(source, cfg)
        if physical == "archive_tar":
            return _tar(source, cfg, compression)
        if physical in COMPRESSED:
            return _single(source, COMPRESSED[physical], cfg)
        kind = "7z" if physical == "archive_7z" else "rar"
        info = ContainerInfo(kind=kind, complete=False, error=f"{kind} listing is not supported")
        return ContainerResult(info)
    except Exception as exc:  # plan: a bad container is container.error
        if strict:
            raise
        kind = {"archive_zip": "zip", "archive_tar": "tar"}.get(physical) or COMPRESSED.get(
            physical, "zip"
        )
        info = ContainerInfo(kind=kind, complete=False, error=describe(exc))
        return ContainerResult(info, truncated=isinstance(exc, (EOFError, zipfile.BadZipFile)))


# --------------------------------------------------------------------------- single stream


def _member_name(source: Source) -> str:
    name = source.name
    low = name.lower()
    for suffix, repl in _STRIP_SUFFIX.items():
        if low.endswith(suffix) and len(name) > len(suffix):
            return name[: -len(suffix)] + repl
    return name + ".decompressed"


def _single(source: Source, kind: str, cfg: ContainerConfig) -> ContainerResult:
    info = ContainerInfo(kind=kind)
    name = _member_name(source)
    limit, why = _allowance(cfg, source.size, cfg.max_total_bytes)
    buffered: bytearray | None = bytearray()
    total = 0
    with source.open_bounded() as raw:
        stream = DecompressStream(raw, kind)
        bounded = BoundedReader(stream, limit)
        while True:
            b = bounded.read(1024 * 1024)
            if not b:
                break
            total += len(b)
            if buffered is not None:
                if len(buffered) + len(b) <= cfg.buffer_member_bytes:
                    buffered += b
                else:
                    buffered = None
        info.decompressed_bytes = total
        info.stream_members = stream.members + (
            1 if (stream.truncated or bounded.hit_limit) and total else 0
        )
        hit = bounded.hit_limit
        truncated = stream.truncated or stream.error is not None
        if stream.error:
            info.error = stream.error
        if stream.trailing_garbage:
            info.skipped.append(
                SkippedMember(name="(trailing bytes)", reason="not compressed data")
            )
    info.member_count = 1
    info.complete = not hit and not truncated
    if hit:
        info.ratio_exceeded = why == "ratio"
        info.size_cap_reached = why == "size cap"
    member_id = f"{source.id}!/{name}"
    info.members = [ContainerMember(name=name, size=total, compressed_size=source.size)]
    result = ContainerResult(info, truncated=truncated)
    if source.depth + 1 > cfg.max_depth:
        info.skipped.append(SkippedMember(name=name, reason=f"max depth {cfg.max_depth}"))
        return result
    notes = []
    if truncated:
        notes.append(f"{kind} stream is truncated: content is partial")
    if hit:
        notes.append(f"decompression stopped at {limit} bytes ({why})")
    if buffered is not None:
        member = Source.from_bytes(
            member_id, bytes(buffered), parent=source.id, depth=source.depth + 1
        )
    else:

        def opener(src=source, k=kind, lim=limit):
            return BoundedReader(DecompressStream(src.open_bounded(), k), lim)

        member = Source(
            id=member_id,
            name=name,
            opener=opener,
            parent=source.id,
            depth=source.depth + 1,
            limit=limit,
        )
    member.name = name
    member.notes = notes
    member.truncated = truncated
    member.size_complete = not hit
    info.members[0].source_id = member_id
    result.members.append(member)
    return result


# --------------------------------------------------------------------------- zip


class _OwnedStream(io.RawIOBase):
    """A member stream that also closes the archive objects it came from.

    A read error (cut or corrupt archive) ends the stream and sets ``truncated``.
    """

    def __init__(self, inner, *owners):
        self._inner, self._owners = inner, owners
        self.truncated = False

    def readable(self) -> bool:
        return True

    def readinto(self, buf) -> int:  # type: ignore[override]
        if self.truncated:
            return 0
        try:
            data = self._inner.read(len(buf))
        except tarfile.ReadError, zipfile.BadZipFile, EOFError, OSError, ValueError:
            self.truncated = True
            return 0
        buf[: len(data)] = data
        return len(data)

    def close(self) -> None:
        for obj in (self._inner, *self._owners):
            with contextlib.suppress(Exception):
                obj.close()
        super().close()


def _is_symlink(info: zipfile.ZipInfo) -> bool:
    return info.create_system == 3 and stat.S_ISLNK(info.external_attr >> 16)


def _zip(source: Source, cfg: ContainerConfig) -> ContainerResult:
    zip_source = source
    if not source.seekable:
        with source.open_bounded(cfg.max_total_bytes) as fh:
            data = fh.read()
            if fh.hit_limit:
                info = ContainerInfo(
                    kind="zip", complete=False, error="zip too large to buffer for listing"
                )
                return ContainerResult(info)
        zip_source = Source.from_bytes(source.id, data, parent=source.parent, depth=source.depth)

    info = ContainerInfo(kind="zip")
    result = ContainerResult(info)
    with zip_source.opener() as fh, zipfile.ZipFile(fh) as zf:
        infos = zf.infolist()
        info.member_count = len(infos)
        remaining = cfg.max_total_bytes
        made = 0
        for zi in infos:
            encrypted = bool(zi.flag_bits & 1)
            link = _is_symlink(zi)
            if len(info.members) < cfg.max_members:
                info.members.append(
                    ContainerMember(
                        name=zi.filename,
                        size=zi.file_size,
                        compressed_size=zi.compress_size,
                        encrypted=encrypted,
                        is_dir=zi.is_dir(),
                        symlink=link,
                    )
                )
            reason = suspicious_reason(zi.filename)
            if reason or link:
                info.suspicious_paths.append(zi.filename)
            if zi.is_dir():
                continue
            if encrypted:
                result.password_protected = True
                info.skipped.append(
                    SkippedMember(name=zi.filename, reason="encrypted (password protected)")
                )
                continue
            if link:
                info.skipped.append(SkippedMember(name=zi.filename, reason="symlink, not followed"))
                continue
            if source.depth + 1 > cfg.max_depth:
                info.skipped.append(
                    SkippedMember(name=zi.filename, reason=f"max depth {cfg.max_depth}")
                )
                continue
            if made >= cfg.max_members:
                info.skipped.append(
                    SkippedMember(name=zi.filename, reason=f"max {cfg.max_members} members")
                )
                continue
            if remaining <= 0:
                info.size_cap_reached = True
                info.skipped.append(
                    SkippedMember(name=zi.filename, reason="container byte budget used up")
                )
                continue
            limit, why = _allowance(cfg, zi.compress_size, remaining)
            member_id = f"{source.id}!/{zi.filename}"
            notes: list[str] = []
            if reason:
                notes.append(f"suspicious member path: {reason}")
            try:
                if zi.file_size <= cfg.buffer_member_bytes:
                    with zf.open(zi) as mf:
                        data = mf.read(min(limit, cfg.buffer_member_bytes) + 1)
                    hit = len(data) > limit
                    data = data[:limit]
                    member = Source.from_bytes(
                        member_id, data, parent=source.id, depth=source.depth + 1
                    )
                    used = len(data)
                else:
                    hit = zi.file_size > limit

                    def opener(zs=zip_source, z=zi, lim=limit):
                        f = zs.opener()
                        archive = zipfile.ZipFile(f)
                        return BoundedReader(_OwnedStream(archive.open(z), archive, f), lim)

                    member = Source(
                        id=member_id,
                        name=PurePosixPath(zi.filename).name,
                        opener=opener,
                        parent=source.id,
                        depth=source.depth + 1,
                        limit=limit,
                    )
                    used = min(zi.file_size, limit)
            except (
                zipfile.BadZipFile,
                NotImplementedError,
                RuntimeError,
                EOFError,
                OSError,
                ValueError,
            ) as exc:
                info.skipped.append(
                    SkippedMember(
                        name=zi.filename, reason=f"unreadable: {type(exc).__name__}: {exc}"
                    )
                )
                info.complete = False
                continue
            if hit:
                notes.append(f"decompression stopped at {limit} bytes ({why})")
                if why == "ratio":
                    info.ratio_exceeded = True
                else:
                    info.size_cap_reached = True
            member.name = PurePosixPath(zi.filename.replace("\\", "/")).name or zi.filename
            member.notes = notes
            member.size_complete = not hit
            remaining -= used
            made += 1
            for m in info.members:
                if m.name == zi.filename and m.source_id is None:
                    m.source_id = member_id
                    break
            result.members.append(member)
    info.nested_depth = source.depth
    return result


# --------------------------------------------------------------------------- tar


def _tar_open(
    source: Source, compression: str | None, cfg: ContainerConfig, cap: int | None = None
):
    raw = source.open_bounded()
    if compression:
        limit, why = _allowance(cfg, source.size, cfg.max_total_bytes)
        if cap is not None:  # re-stream of one member: stop just past its data
            limit = cap
        stream = BoundedReader(DecompressStream(raw, compression), limit)
    else:
        limit, why = cfg.max_total_bytes * 64, "size cap"  # plain tar: no decompression risk
        stream = BoundedReader(raw, None)
    buffered = io.BufferedReader(stream, 1024 * 1024)
    tf = tarfile.open(fileobj=buffered, mode="r|")  # noqa: SIM115 - the caller closes tf + stream
    return tf, stream, limit, why


def _tar(source: Source, cfg: ContainerConfig, compression: str | None) -> ContainerResult:
    info = ContainerInfo(kind="tar", compression=compression)
    result = ContainerResult(info)
    tf, stream, limit, why = _tar_open(source, compression, cfg)
    remaining = cfg.max_total_bytes
    made = 0
    index = -1
    try:
        while True:
            try:
                ti = tf.next()
            except (tarfile.ReadError, EOFError, OSError) as exc:
                info.complete = False
                if stream.hit_limit:  # our budget, not damage: listed as skipped, not an error
                    info.skipped.append(
                        SkippedMember(
                            name="(members after this point)",
                            reason=f"decompression cap reached ({limit} bytes, {why})",
                        )
                    )
                else:
                    info.error = describe(exc)
                    result.truncated = True
                break
            if ti is None:
                break
            index += 1
            info.member_count += 1
            link = ti.issym() or ti.islnk()
            if len(info.members) < cfg.max_members:
                info.members.append(
                    ContainerMember(
                        name=ti.name,
                        size=ti.size,
                        is_dir=ti.isdir(),
                        symlink=link,
                        link_target=ti.linkname or None,
                    )
                )
            reason = suspicious_reason(ti.name)
            if reason or ti.issym():
                info.suspicious_paths.append(ti.name)
            if ti.isdir():
                continue
            if link:
                kind = "symlink" if ti.issym() else "hardlink"
                info.skipped.append(
                    SkippedMember(name=ti.name, reason=f"{kind} to {ti.linkname!r}, not followed")
                )
                continue
            if not ti.isfile():
                info.skipped.append(SkippedMember(name=ti.name, reason="special file"))
                continue
            if source.depth + 1 > cfg.max_depth:
                info.skipped.append(
                    SkippedMember(name=ti.name, reason=f"max depth {cfg.max_depth}")
                )
                continue
            if made >= cfg.max_members:
                info.skipped.append(
                    SkippedMember(name=ti.name, reason=f"max {cfg.max_members} members")
                )
                continue
            if remaining <= 0:
                info.size_cap_reached = True
                info.skipped.append(
                    SkippedMember(name=ti.name, reason="container byte budget used up")
                )
                continue
            member_id = f"{source.id}!/{ti.name}"
            # Only data that lies inside the capped decompressed stream is reachable.
            reachable = max(limit - ti.offset_data, 0) if compression else ti.size
            take = min(ti.size, remaining, reachable)
            if take <= 0 and ti.size > 0:
                info.size_cap_reached = info.size_cap_reached or why == "size cap"
                info.ratio_exceeded = info.ratio_exceeded or why == "ratio"
                info.skipped.append(
                    SkippedMember(name=ti.name, reason=f"beyond the decompression cap ({why})")
                )
                continue
            notes: list[str] = []
            if reason:
                notes.append(f"suspicious member path: {reason}")
            if take <= cfg.buffer_member_bytes:
                fobj = tf.extractfile(ti)
                try:
                    data = fobj.read(take) if fobj else b""
                except (tarfile.ReadError, EOFError, OSError) as exc:
                    info.complete = False
                    info.error = f"{type(exc).__name__}: {exc}"
                    result.truncated = True
                    data = b""
                member = Source.from_bytes(
                    member_id, data, parent=source.id, depth=source.depth + 1
                )
                if len(data) < take:
                    notes.append("member data is truncated")
                    member.truncated = True
            else:

                def opener(
                    src=source,
                    comp=compression,
                    idx=index,
                    lim=take,
                    cap=ti.offset_data + take + READ_AHEAD_PAD,
                ):
                    t, s, _l, _w = _tar_open(src, comp, cfg, cap)
                    for i, m in enumerate(t):
                        if i == idx:
                            f = t.extractfile(m)
                            if f:
                                return BoundedReader(_OwnedStream(f, t, s), lim)
                            break
                    t.close()
                    s.close()
                    return io.BytesIO(b"")

                member = Source(
                    id=member_id,
                    name=PurePosixPath(ti.name).name,
                    opener=opener,
                    parent=source.id,
                    depth=source.depth + 1,
                    limit=take,
                )
            if take < ti.size:
                info.size_cap_reached = True
                notes.append(f"member capped at {take} of {ti.size} bytes (container byte budget)")
            member.name = PurePosixPath(ti.name).name or ti.name
            member.notes = notes
            member.size_complete = take >= ti.size
            remaining -= take
            made += 1
            for m in info.members:
                if m.name == ti.name and m.source_id is None:
                    m.source_id = member_id
                    break
            result.members.append(member)
    finally:
        if stream.hit_limit:
            info.complete = False
            info.ratio_exceeded = why == "ratio"
            info.size_cap_reached = info.size_cap_reached or why == "size cap"
        if getattr(stream, "truncated", False):
            result.truncated = True
            info.complete = False
        info.decompressed_bytes = stream.consumed if compression else None
        tf.close()
        stream.close()
    info.nested_depth = source.depth
    return result
