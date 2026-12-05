"""Capture files: own header walk (no scapy). pcap, pcapng and Microsoft NetMon.

Counts packets, reads link type and first/last timestamps, and stops at the first
incomplete record (``truncated``). Bounded by a byte budget.
"""

from __future__ import annotations

import struct
from datetime import UTC, datetime
from typing import BinaryIO

from sherlog.models import StructureSummary
from sherlog.peek.structure.packets import PacketStats

MAX_RECORD = 64 * 1024 * 1024  # a larger record length means corrupt data

LINKTYPES = {
    0: "NULL",
    1: "ETHERNET",
    6: "IEEE802_5",
    101: "RAW",
    105: "IEEE802_11",
    113: "LINUX_SLL",
    127: "IEEE802_11_RADIOTAP",
    228: "IPV4",
    229: "IPV6",
    276: "LINUX_SLL2",
}


def _iso(seconds: float | None) -> str | None:
    if seconds is None:
        return None
    try:
        return datetime.fromtimestamp(seconds, UTC).isoformat().replace("+00:00", "Z")
    except OverflowError, OSError, ValueError:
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


def _skip(fh: BinaryIO, n: int) -> int:
    """Skip n bytes; return how many were actually there."""
    skipped = 0
    while skipped < n:
        b = fh.read(min(n - skipped, 1024 * 1024))
        if not b:
            break
        skipped += len(b)
    return skipped


def summarize_pcap(fh: BinaryIO, budget: int) -> StructureSummary:
    hdr = _read_exact(fh, 24)
    if len(hdr) < 24:
        return StructureSummary(
            kind="pcap",
            error="global header incomplete",
            complete=False,
            fields={"packet_count": 0, "truncated": True},
        )
    magic = hdr[:4]
    endian = "<" if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1") else ">"
    nano = magic in (b"\xa1\xb2\x3c\x4d", b"\x4d\x3c\xb2\xa1")
    vmaj, vmin, _tz, _sig, snaplen, network = struct.unpack(endian + "HHiIII", hdr[4:24])
    linktype = network & 0x0FFFFFFF
    stats = PacketStats()
    count = 0
    first = last = None
    truncated = False
    error = None
    read = 24
    div = 1e9 if nano else 1e6
    while read < budget:
        rec = _read_exact(fh, 16)
        if not rec:
            break
        if len(rec) < 16:
            truncated = True
            break
        sec, frac, incl, _orig = struct.unpack(endian + "IIII", rec)
        if incl > MAX_RECORD:
            error = f"record {count + 1}: length {incl} is implausible (corrupt?)"
            truncated = True
            break
        if stats.full:
            got = _skip(fh, incl)
        else:
            data = _read_exact(fh, incl)
            got = len(data)
        read += 16 + got
        if got < incl:
            truncated = True
            break
        if not stats.full:
            stats.add(linktype, data)
        count += 1
        ts = sec + frac / div
        if first is None:
            first = ts
        last = ts
    complete = read < budget or truncated
    return StructureSummary(
        kind="pcap",
        complete=complete,
        error=error,
        fields={
            "version": f"{vmaj}.{vmin}",
            "timestamp_resolution": "ns" if nano else "us",
            "snaplen": snaplen,
            "linktype": linktype,
            "linktype_name": LINKTYPES.get(linktype),
            "packet_count": count,
            "packet_count_complete": complete,
            "first_ts": _iso(first),
            "last_ts": _iso(last),
            "truncated": truncated,
            **stats.fields(),
        },
    )


def summarize_pcapng(fh: BinaryIO, budget: int) -> StructureSummary:
    endian = "<"
    count = 0
    first = last = None
    truncated = False
    error = None
    read = 0
    interfaces: list[dict] = []
    sections = 0
    stats = PacketStats()
    while read < budget:
        head = _read_exact(fh, 12)
        if not head:
            break
        if len(head) < 12:
            truncated = True
            break
        btype_raw = head[:4]
        if btype_raw == b"\x0a\x0d\x0d\x0a":
            bom = head[8:12]
            endian = "<" if bom == b"\x4d\x3c\x2b\x1a" else ">"
            sections += 1
        btype, blen = struct.unpack(endian + "II", head[:8])
        if blen < 12 or blen % 4 or blen > MAX_RECORD:
            error = f"block at {read}: length {blen} is implausible (corrupt?)"
            truncated = True
            break
        body = _read_exact(fh, blen - 12)
        read += 12 + len(body)
        if len(body) < blen - 12:
            truncated = True
            break
        data = head[8:12] + body[:-4]  # block body without the trailing length
        if btype == 1 and len(data) >= 8:  # interface description
            link, _res, snap = struct.unpack(endian + "HHI", data[:8])
            interfaces.append(
                {
                    "linktype": link,
                    "linktype_name": LINKTYPES.get(link),
                    "snaplen": snap,
                    "tsresol": _tsresol(data[8:], endian),
                }
            )
        elif btype in (6, 2) and len(data) >= 12:  # enhanced / obsolete packet
            iface, hi, lo = struct.unpack(endian + "III", data[:12])
            if btype == 2:
                iface &= 0xFFFF
            if iface >= len(interfaces):
                error = f"packet {count + 1} refers to interface {iface}, which is not described"
                break
            res = interfaces[iface]["tsresol"]
            ts = ((hi << 32) | lo) * res
            if not stats.full and len(data) >= 20:
                caplen = struct.unpack(endian + "I", data[12:16])[0]
                stats.add(interfaces[iface]["linktype"], data[20 : 20 + caplen])
            if first is None:
                first = ts
            last = ts
            count += 1
        elif btype == 3:  # simple packet: no timestamp
            count += 1
    complete = read < budget or truncated
    return StructureSummary(
        kind="pcapng",
        complete=complete,
        error=error,
        fields={
            "sections": sections,
            "interfaces": interfaces[:8],
            "packet_count": count,
            "packet_count_complete": complete,
            "first_ts": _iso(first),
            "last_ts": _iso(last),
            "truncated": truncated,
            **stats.fields(),
        },
    )


def _tsresol(options: bytes, endian: str) -> float:
    pos = 0
    while pos + 4 <= len(options):
        code, length = struct.unpack(endian + "HH", options[pos : pos + 4])
        if code == 0:
            break
        value = options[pos + 4 : pos + 4 + length]
        if code == 9 and value:
            v = value[0]
            return 2.0 ** -(v & 0x7F) if v & 0x80 else 10.0**-v
        pos += 4 + length + (-length % 4)
    return 1e-6


NETMON_READ_CAP = 64 * 1024 * 1024  # frames are reached through a table at the end
NETMON_MAC_TO_LINKTYPE = {1: 1}  # NetMon MAC type 1 = Ethernet; others are counted only


def summarize_netmon(fh: BinaryIO, size: int | None) -> StructureSummary:
    """Microsoft Network Monitor 2.x: header, frame table, and the first frames' content."""
    data = _read_exact(fh, NETMON_READ_CAP)
    if len(data) < 32:
        return StructureSummary(
            kind="netmon", error="header incomplete", complete=False, fields={"truncated": True}
        )
    vmin, vmaj, mac = data[4], data[5], struct.unpack("<H", data[6:8])[0]
    y, mo, _dow, d, h, mi, s, ms = struct.unpack("<8H", data[8:24])
    table_off, table_len = struct.unpack("<II", data[24:32])
    truncated = size is not None and table_off + table_len > size
    try:
        start = datetime(y, mo, d, h, mi, s, ms * 1000, UTC)
    except ValueError:
        start = None
    fields: dict = {
        "version": f"{vmaj}.{vmin}",
        "mac_type": mac,
        "capture_start": start.isoformat().replace("+00:00", "Z") if start else None,
        "packet_count": table_len // 4,
        "truncated": truncated,
    }
    if size is not None and size > NETMON_READ_CAP:
        fields["frames_not_decoded"] = f"file over {NETMON_READ_CAP} bytes"
        return StructureSummary(kind="netmon", complete=False, fields=fields)
    stats = PacketStats()
    linktype = NETMON_MAC_TO_LINKTYPE.get(mac, -mac)  # negative: counted as not decoded
    last_offset_us = None
    table = data[table_off : table_off + table_len]
    for i in range(0, len(table) - 3, 4):
        if stats.full:
            break
        off = struct.unpack("<I", table[i : i + 4])[0]
        if off + 16 > len(data):
            truncated = True
            break
        t_us, _wire_len, cap_len = struct.unpack("<QII", data[off : off + 16])
        frame = data[off + 16 : off + 16 + cap_len]
        if len(frame) < cap_len:
            truncated = True
            break
        stats.add(linktype, frame)
        last_offset_us = t_us
    if start and last_offset_us is not None:
        last = start.timestamp() + last_offset_us / 1e6
        fields["last_examined_ts"] = _iso(last)
    fields["truncated"] = truncated
    fields.update(stats.fields())
    return StructureSummary(kind="netmon", fields=fields)
