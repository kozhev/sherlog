"""Log lines -> rows with common columns. One pipeline for every log format:

1. envelope: syslog header (RFC 5424, RFC 3164, Cisco ASA variants, ISO prefix) -> time,
   host, program
2. body: CEF, PAN-OS CSV, Cisco %XXX-n-ID message, key=value, "Key: value, ..." -> fields
3. common columns: src_ip, src_port, dst_ip, dst_port, transport, user, action, taken
   from the fields by name, and accepted only when the value is valid (a real IP, a port
   0-65535); Cisco free text gets the address pairs it writes ("src a:IP/port dst ...").

Nothing is guessed: a value that cannot be read stays in ``fields`` and ``raw``.
"""

from __future__ import annotations

import csv
import ipaddress
import re
from dataclasses import dataclass

from sherlog.parse import timestamps as T

# PAN-OS syslog CSV columns (index -> name), per the PAN-OS log field documentation.
PANOS_COMMON = {
    1: "receive_time",
    2: "serial",
    3: "type",
    4: "subtype",
    6: "generated_time",
    7: "src",
    8: "dst",
    9: "natsrc",
    10: "natdst",
    11: "rule",
    12: "srcuser",
    13: "dstuser",
    14: "app",
    15: "vsys",
    16: "from_zone",
    17: "to_zone",
    18: "inbound_if",
    19: "outbound_if",
    22: "session_id",
    24: "sport",
    25: "dport",
    26: "natsport",
    27: "natdport",
    29: "proto",
    30: "action",
}
PANOS = {
    "TRAFFIC": {
        **PANOS_COMMON,
        31: "bytes",
        32: "bytes_sent",
        33: "bytes_received",
        34: "packets",
        35: "start",
        36: "elapsed",
        37: "category",
        46: "session_end_reason",
        52: "device_name",
    },
    "THREAT": {
        **PANOS_COMMON,
        31: "url_or_filename",
        32: "threat_id",
        33: "category",
        34: "severity",
        35: "direction",
        46: "user_agent",
        47: "file_type",
        49: "referer",
        59: "device_name",
    },
    "GLOBALPROTECT": {
        1: "receive_time",
        2: "serial",
        3: "type",
        4: "subtype",
        6: "generated_time",
        7: "vsys",
        8: "event_id",
        9: "stage",
        10: "auth_method",
        11: "tunnel_type",
        12: "srcuser",
        13: "source_region",
        14: "machine_name",
        15: "public_ip",
        17: "private_ip",
        19: "host_id",
        20: "serial_number",
        21: "client_ver",
        22: "client_os",
        23: "client_os_ver",
        25: "reason",
        26: "error",
        27: "description",
        28: "status",
        29: "location",
        30: "login_duration",
        31: "connect_method",
        33: "portal",
    },
}
# Field names that carry each common column, in order of preference.
ALIASES = {
    "src_ip": (
        "src",
        "srcip",
        "src_ip",
        "SRC",
        "source-address",
        "SrcIP",
        "client_ip",
        "private_ip",
    ),
    "dst_ip": ("dst", "dstip", "dst_ip", "DST", "destination-address", "DstIP"),
    "src_port": ("sport", "srcport", "spt", "src_port", "SPT", "s_port", "source-port", "SrcPort"),
    "dst_port": (
        "dport",
        "dstport",
        "dpt",
        "dst_port",
        "DPT",
        "service",
        "destination-port",
        "DstPort",
    ),
    "transport": ("proto", "PROTO", "protocol", "Protocol", "protocol-id"),
    "user": (
        "srcuser",
        "user",
        "suser",
        "user_name",
        "username",
        "SrcUser",
        "source-user",
        "duser",
    ),
    "action": ("action", "act", "AccessControlRuleAction", "status"),
}
IANA = {"1": "icmp", "6": "tcp", "17": "udp", "47": "gre", "50": "esp", "58": "ipv6-icmp"}

RFC5424 = re.compile(r"1 (\S+) (\S+) (\S+) (\S+) (\S+) ?(.*)$")
PROGRAM = re.compile(r"([A-Za-z][\w./-]*)(?:\[(\d+)\])?: (.*)$", re.DOTALL)
CISCO = re.compile(r"%([A-Z0-9_]+(?:-[a-z]+)?)-(\d)-([A-Z0-9_]+):?\s*(.*)$", re.DOTALL)
KV = re.compile(r"""(?:^|(?<=[\s\[\]]))([A-Za-z_][\w.-]*)=("(?:[^"\\]|\\.)*"|\S*)""")
CP_KV = re.compile(r'([\w-]+):"((?:[^"\\]|\\.)*)"')  # Check Point key:"value"
SD = re.compile(r'\[([^\s=\]]+)((?:\s+[^\s=\]]+="(?:[^"\\]|\\.)*")+)\]')
SD_PARAM = re.compile(r'([^\s=\]]+)="((?:[^"\\]|\\.)*)"')
COLON_KV = re.compile(r"(?:^|, )([A-Za-z][\w ]*?): ([^,]*)")
CEF_EXT = re.compile(r"(\w+)=((?:\\=|[^=])*?)(?=\s+\w+=|$)")
IPV4 = r"\d{1,3}(?:\.\d{1,3}){3}"
IP = rf"({IPV4}|[0-9A-Fa-f]{{1,4}}(?::[0-9A-Fa-f]{{0,4}}){{2,7}})"  # validated by _ip() later
IFACE = r"(?:([A-Za-z][\w.-]*)[:/])?"  # "outside:" / "inside/"; starts with a letter
ADDR = rf"{IFACE}\(?{IP}\)?(?:/(\d+)|\((\d+)\))?"
TO = rf"{IFACE}\(?({IPV4}|[0-9A-Fa-f]{{1,4}}(?::[0-9A-Fa-f]{{0,4}}){{2,7}}|[A-Za-z][\w.-]*)\)?(?:/(\d+)|\((\d+)\))?"
# Cisco free text: address pairs, source first, as the message writes them. A destination
# written as a name (dmz:OCSP_Server/5678) keeps its port; _ip() rejects the name.
PAIRS = [
    re.compile(rf"\b(?:src|SRC) {ADDR}.*?\b(?:dst|DEST) {TO}"),
    re.compile(rf"\bfrom (?:laddr )?{ADDR}.*?\bto {TO}"),
    re.compile(rf"\bfor {ADDR}.*?\bto {TO}"),
    re.compile(rf"(?:^|\s){ADDR} -> {TO}"),
    re.compile(rf"(?:^|[\s@]){ADDR}(?:\([^)]*\))? Accessed URL {TO}"),
]
FADDR = re.compile(rf"\bfaddr {ADDR}.*?\bladdr {ADDR}")  # source = laddr, destination = faddr
SOURCE_ONLY = re.compile(rf"\bfrom (?:laddr )?{ADDR}")
# OpenSSH (sshd) authentication messages. Anchored at both ends: the action starts the
# message and sshd's own "from IP port N" ends it, so a username (chosen by the client,
# may contain spaces or a forged "Accepted ... from" line) is everything in between.
SSHD = re.compile(
    r"^(?P<action>Accepted|Failed|Invalid user|Connection closed by|Disconnected from)"
    r"(?: (?P<method>password|publickey|keyboard-interactive/pam|none))?"
    r"(?: for)?(?: invalid user)?(?: (?P<user>.*?))? from (?P<ip>\S+) port (?P<port>\d+)"
    r"(?: ssh2)?(?: \[preauth\])?$"
)
TRANSPORT_WORD = re.compile(r"\b(tcp|udp|icmp|igmp|gre|esp)\b", re.IGNORECASE)


@dataclass
class Settings:
    """What the user told us about times the files do not state."""

    year: int | None = None
    date_order: str | None = None  # "day_first" | "month_first"
    tz: str | None = None  # offset for files that write no timezone, e.g. "+02:00"


def _unquote(v: str) -> str:
    if len(v) >= 2 and v[0] == v[-1] == '"':
        v = v[1:-1]
    return v.replace('\\"', '"').replace("\\\\", "\\")


def _ip(v) -> str | None:
    try:
        return str(ipaddress.ip_address(str(v).strip()))
    except ValueError:
        return None


def _port(v) -> int | None:
    s = str(v).strip()
    return int(s) if s.isdigit() and int(s) <= 65535 else None


def envelope(line: str, year: int | None) -> tuple[T.Stamp | None, dict, str]:
    """Strip the syslog header. Returns (time, {host, program, pid, pri}, body)."""
    head: dict = {}
    m = re.match(r"<(\d{1,3})>", line)
    if m:
        head["pri"] = int(m.group(1))
        line = line[m.end() :]
    m = RFC5424.match(line)
    if m and T.iso(m.group(1)):
        ts, host, app, procid, _msgid, rest = m.groups()
        head.update(
            host=None if host == "-" else host,
            program=None if app == "-" else app,
            pid=None if procid == "-" else procid,
        )
        return T.iso(ts), head, rest
    stamp = T.iso(line) or T.syslog(line, year)
    if stamp is None:
        return None, head, line
    rest = line[len(stamp.raw) :]
    tz = re.match(r" ([A-Z]{3,4})\b:?", rest)  # "Apr 15 2014 09:34:34 EDT: %ASA..."
    if tz and T.parse_offset(tz.group(1)):
        stamp = T.Stamp(stamp.local, T.parse_offset(tz.group(1)), stamp.raw + tz.group(0))
        rest = rest[tz.end() :]
    if rest.startswith(":"):
        rest = rest[1:].lstrip()
    else:
        parts = rest.strip().split(" ", 1)
        if parts[0] and not parts[0].startswith("%"):
            head["host"] = parts[0].rstrip(":")
            rest = parts[1].lstrip(" :") if len(parts) > 1 else ""
        else:
            rest = rest.strip()
    m = PROGRAM.match(rest)
    if m and "=" not in m.group(1):
        head["program"], head["pid"] = m.group(1), m.group(2)
        rest = m.group(3)
    return stamp, head, rest


def body_fields(body: str) -> tuple[str, dict, str]:
    """(kind, fields, message) for the part after the header."""
    if body.startswith("CEF:"):
        parts = re.split(r"(?<!\\)\|", body, maxsplit=7)
        names = ("cef_version", "vendor", "product", "version", "signature_id", "name", "severity")
        fields = dict(zip(names, (p.replace("\\|", "|") for p in parts[:7]), strict=False))
        if len(parts) > 7:
            fields.update((k, v.replace("\\=", "=")) for k, v in CEF_EXT.findall(parts[7]))
        return "cef", fields, fields.get("name", "")
    if "," in body:
        cols = next(csv.reader([body]))
        if len(cols) > 4 and cols[3] in PANOS:
            names = PANOS[cols[3]]
            fields = {name: cols[i] for i, name in names.items() if i < len(cols) and cols[i]}
            return "panos", fields, f"{cols[3]} {cols[4]}"
    m = CISCO.search(body)
    if m:
        fac, sev, mnem, msg = m.groups()
        fields = {"facility": fac, "severity": int(sev), "mnemonic": mnem}
        colon = dict(COLON_KV.findall(msg))
        if len(colon) >= 3:
            fields.update(colon)
        return "cisco", fields, msg
    if body.startswith("[") and CP_KV.search(body):
        fields = dict(CP_KV.findall(body))
        return "kv", fields, fields.get("sys_message", "")
    sd = SD.match(body)
    if sd:  # RFC 5424 structured data, e.g. [junos@2636 source-address="10.0.0.1" ...]
        fields = {k: v.replace('\\"', '"') for k, v in SD_PARAM.findall(sd.group(2))}
        return "kv", fields, body[sd.end() :].strip()
    kv = KV.findall(body)
    if len(kv) >= 3:
        return "kv", {k: _unquote(v) for k, v in kv}, body
    return "text", {}, body


def common(fields: dict, message: str, kind: str) -> dict:
    out: dict = {}
    for col, names in ALIASES.items():
        for n in names:
            if n not in fields or fields[n] in ("", None):
                continue
            v = fields[n]
            if col.endswith("_ip"):
                v = _ip(v)
            elif col.endswith("_port"):
                v = _port(v)
            elif col == "transport":
                s = str(v).strip().lower()
                v = IANA.get(s, s if s.isalpha() else None)
            else:
                v = str(v)
            if v is not None:
                out[col] = v
                break
    if kind == "cisco" and "src_ip" not in out:
        pair = None
        m = FADDR.search(message)
        if m:
            g = m.groups()
            pair = (g[4:8], g[0:4])
        else:
            for pattern in PAIRS:
                m = pattern.search(message)
                if m:
                    g = m.groups()
                    pair = (g[0:4], g[4:8])
                    break
        if pair is None:
            m = SOURCE_ONLY.search(message)
            if m:
                pair = (m.groups(), (None, None, None, None))
        if pair:
            (_, a_ip, a_p1, a_p2), (_, b_ip, b_p1, b_p2) = pair
            out["src_ip"], out["src_port"] = _ip(a_ip), _port(a_p1 or a_p2 or "")
            out["dst_ip"], out["dst_port"] = _ip(b_ip), _port(b_p1 or b_p2 or "")
    if kind == "text":
        m = SSHD.search(message)
        if m:
            out["src_ip"], out["src_port"] = _ip(m.group("ip")), _port(m.group("port"))
            if m.group("user") and m.group("user") not in ("user", "authenticating"):
                out["user"] = m.group("user")
            out["action"] = (
                m.group("action") + (f" {m.group('method')}" if m.group("method") else "")
            ).lower()
    if kind in ("cisco", "text") and "transport" not in out:
        m = TRANSPORT_WORD.search(message)
        if m:
            out["transport"] = m.group(1).lower()
    return {k: v for k, v in out.items() if v is not None}


def record_time(stamp: T.Stamp | None, fields: dict, kind: str, s: Settings) -> T.Stamp | None:
    """The record's own full time wins over the syslog header's (often year-less) time."""
    if kind == "panos" and fields.get("generated_time"):
        gen = fields["generated_time"]
        return T.slash_ymd(gen) or T.iso(gen)
    if fields.get("date") and fields.get("time"):
        return T.date_time_fields(
            fields["date"], fields["time"], fields.get("tz") or fields.get("timezone")
        )
    return stamp


def parse_line(line: str, s: Settings) -> dict:
    stamp, head, body = envelope(line, s.year)
    kind, fields, message = body_fields(body)
    stamp = record_time(stamp, fields, kind, s)
    if stamp and stamp.tz is None and s.tz:
        stamp = T.Stamp(stamp.local, T.parse_offset(s.tz), stamp.raw)
    row = {
        "ts": stamp.local if stamp else None,
        "tz": str(stamp.tz) if stamp and stamp.tz else None,
        "ts_utc": stamp.utc if stamp else None,
        "ts_raw": stamp.raw if stamp else None,
        "host": head.get("host"),
        "program": head.get("program"),
        "event_code": "-".join(str(fields[k]) for k in ("facility", "severity", "mnemonic"))
        if kind == "cisco"
        else fields.get("logid") or fields.get("log_id") or None,
        "message": message[:4000],
        "fields": fields,
        "parser": kind,
    }
    row.update(common(fields, message, kind))
    if kind == "text" and "src_ip" not in row:
        ips = [ip for ip in re.findall(IPV4, message) if _ip(ip)]
        if ips:
            row["fields"] = {"ips": ips}
    return row
