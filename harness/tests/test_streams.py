import bz2
import gzip
import io
import lzma
from compression import zstd

from sherlog.source import BoundedReader, DecompressStream, Source, read_all


def _drain(stream) -> bytes:
    out = b""
    while b := stream.read(7):  # odd size: exercises partial reads
        out += b
    return out


def test_gzip_concatenated_members():
    data = gzip.compress(b"one\n", mtime=0) + gzip.compress(b"two\n", mtime=0)
    s = DecompressStream(io.BytesIO(data), "gzip")
    assert _drain(s) == b"one\ntwo\n"
    assert s.members == 2 and not s.truncated and not s.trailing_garbage


def test_gzip_truncated_is_a_flag_not_an_exception():
    data = gzip.compress(b"x" * 100_000 + bytes(range(256)) * 400, mtime=0)
    s = DecompressStream(io.BytesIO(data[: len(data) // 2]), "gzip")
    out = _drain(s)
    assert out and s.truncated and s.error is None


def test_gzip_zero_padding_ignored_but_garbage_flagged():
    data = gzip.compress(b"a\n", mtime=0)
    padded = DecompressStream(io.BytesIO(data + b"\x00" * 512), "gzip")
    assert _drain(padded) == b"a\n" and not padded.trailing_garbage
    junk = DecompressStream(io.BytesIO(data + b"JUNKJUNKJUNK"), "gzip")
    assert _drain(junk) == b"a\n" and junk.trailing_garbage


def test_gzip_corrupt_sets_error():
    data = bytearray(gzip.compress(b"hello world\n" * 1000, mtime=0))
    data[20:40] = b"\xff" * 20
    s = DecompressStream(io.BytesIO(bytes(data)), "gzip")
    _drain(s)
    assert s.error or s.truncated


def test_other_codecs_multistream():
    for kind, comp in (("bz2", bz2.compress), ("xz", lzma.compress), ("zstd", zstd.compress)):
        data = comp(b"first\n") + comp(b"second\n")
        s = DecompressStream(io.BytesIO(data), kind)
        assert _drain(s) == b"first\nsecond\n", kind
        assert s.members == 2, kind


def test_bounded_reader_reports_hit_limit():
    r = BoundedReader(io.BytesIO(b"abcdef"), 4)
    assert r.read() == b"abcd" and r.hit_limit
    r2 = BoundedReader(io.BytesIO(b"abcd"), 4)
    assert r2.read() == b"abcd" and not r2.hit_limit


def test_bomb_is_capped():
    bomb = gzip.compress(b"\x00" * 20_000_000, mtime=0)
    reader = BoundedReader(DecompressStream(io.BytesIO(bomb), "gzip"), 1_000_000)
    assert len(reader.read()) == 1_000_000 and reader.hit_limit


def test_source_from_bytes_and_extension():
    s = Source.from_bytes("a.tar.gz!/x/y.log", b"hi")
    assert s.name == "y.log" and s.extension == ".log"
    assert read_all(s, 1) == (b"h", True)
    assert Source.from_bytes("b.tar.gz", b"").extension == ".tar.gz"
