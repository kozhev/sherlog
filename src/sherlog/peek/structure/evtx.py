"""EVTX: file header, chunk walk and record-header walk (no XML decoding yet).

Counts records up to the end of the data (so a file cut in half still reports the
records before the cut), first/last record time, and ``truncated`` when the header
promises more chunks than the file holds. Channels, providers and event IDs (which need
the BinXML decoder) come with the ``evtx`` package in M2.
"""

from __future__ import annotations

import io
import json
import struct
from collections import Counter
from datetime import UTC, datetime, timedelta
from itertools import islice
from typing import BinaryIO

import evtx

from sherlog.models import StructureSummary

FILE_HEADER = 4096
CHUNK = 65536
RECORD_MAGIC = b"\x2a\x2a\x00\x00"
_EPOCH = datetime(1601, 1, 1, tzinfo=UTC)


def _filetime(v: int) -> str | None:
    if not v:
        return None
    try:
        return (_EPOCH + timedelta(microseconds=v // 10)).isoformat().replace("+00:00", "Z")
    except OverflowError:
        return None


def _read_exact(fh: BinaryIO, n: int) -> bytes:
    parts, got = [], 0
    while got < n:
        b = fh.read(n - got)
        if not b:
            break
        parts.append(b)
        got += len(b)
    return b"".join(parts)


def summarize_evtx(fh: BinaryIO, size: int | None, budget: int) -> StructureSummary:
    hdr = _read_exact(fh, FILE_HEADER)
    if len(hdr) < 128:
        return StructureSummary(
            kind="evtx",
            error="file header incomplete",
            complete=False,
            fields={"record_count": 0, "truncated": True},
        )
    _first_chunk, _last_chunk, next_record, _hdr_size = struct.unpack("<QQQI", hdr[8:36])
    minor, major, _block_size, chunk_count = struct.unpack("<HHHH", hdr[36:44])
    flags = struct.unpack("<I", hdr[120:124])[0]
    truncated = len(hdr) < FILE_HEADER
    expected_size = FILE_HEADER + chunk_count * CHUNK
    if size is not None and size < expected_size:
        truncated = True

    records = 0
    chunks_seen = 0
    chunks_partial = 0
    first_ts = last_ts = None
    first_id = last_id = None
    zero_ts = 0
    read = len(hdr)
    while read < budget:
        chunk = _read_exact(fh, CHUNK)
        if not chunk:
            break
        read += len(chunk)
        if not chunk.startswith(b"ElfChnk\x00"):
            if chunk.strip(b"\x00"):
                chunks_seen += 1  # unknown block: counted, not walked
            continue
        chunks_seen += 1
        if len(chunk) < CHUNK:
            chunks_partial += 1
            truncated = True
        free_off = struct.unpack("<I", chunk[48:52])[0] if len(chunk) >= 52 else 0
        end = min(len(chunk), free_off if 512 <= free_off <= CHUNK else len(chunk))
        pos = 512
        while pos + 24 <= end:
            if chunk[pos : pos + 4] != RECORD_MAGIC:
                break
            rsize, rid, rts = struct.unpack("<IQQ", chunk[pos + 4 : pos + 24])
            if rsize < 24 or pos + rsize > end:
                if pos + rsize > len(chunk):
                    truncated = True  # record cut by the end of the data
                break
            records += 1
            if first_id is None:
                first_id = rid
            last_id = rid
            if rts == 0:  # the record's time field is unset (seen in real samples)
                zero_ts += 1
            else:
                if first_ts is None:
                    first_ts = rts
                last_ts = rts
            pos += rsize
        if len(chunk) < CHUNK:
            break
    complete = read < budget
    return StructureSummary(
        kind="evtx",
        complete=complete,
        fields={
            "version": f"{major}.{minor}",
            "header_chunk_count": chunk_count,
            "header_next_record_id": next_record,
            "header_records_estimate": max(next_record - 1, 0),
            "dirty": bool(flags & 1),
            "full": bool(flags & 2),
            "chunks_seen": chunks_seen,
            "chunks_partial": chunks_partial,
            "record_count": records,
            "first_record_id": first_id,
            "last_record_id": last_id,
            "first_ts": _filetime(first_ts) if first_ts else None,  # records with a time
            "last_ts": _filetime(last_ts) if last_ts else None,
            "records_without_time": zero_ts,
            "truncated": truncated,
        },
    )


RECORD_HEAD_BYTES = FILE_HEADER + 8 * CHUNK  # same bounded head for every source
MAX_RECORDS = 500
TOP = 10


def summarize_records(head: bytes) -> dict:
    """Channels, providers, event IDs and computers of the first records (bounded).

    Uses the ``evtx`` library (BinXML decoding). Reads at most ``RECORD_HEAD_BYTES`` and
    ``MAX_RECORDS``; a record that fails to decode raises (the caller reports where).
    A missing value (e.g. ETW-converted logs have no Channel) is counted as "(none)".
    """
    channels: Counter[str] = Counter()
    providers: Counter[str] = Counter()
    event_ids: Counter[str] = Counter()
    computers: Counter[str] = Counter()
    n = 0
    parser = evtx.PyEvtxParser(io.BytesIO(head[:RECORD_HEAD_BYTES]), number_of_threads=1)
    for rec in islice(parser.records_json(), MAX_RECORDS):
        system = json.loads(rec["data"])["Event"]["System"]
        n += 1
        channels[str(system.get("Channel") or "(none)")] += 1
        provider = system.get("Provider", {}).get("#attributes", {})
        providers[str(provider.get("Name") or "(none)")] += 1
        eid = system.get("EventID")
        event_ids[str(eid["#text"] if isinstance(eid, dict) else eid)] += 1
        computers[str(system.get("Computer") or "(none)")] += 1
    return {
        "records_read": n,
        "records_read_limit": MAX_RECORDS,
        "top_channels": channels.most_common(TOP),
        "top_providers": providers.most_common(TOP),
        "top_event_ids": event_ids.most_common(TOP),
        "top_computers": computers.most_common(TOP),
    }
