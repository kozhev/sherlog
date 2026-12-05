"""Physical type: libmagic first, our byte table only as fallback and cross-check.

Order (plan, stage 0 step 2):
1. libmagic's MIME type / description, mapped to a physical type.
2. If libmagic is unavailable or only says "data": the small magic-byte table below.
3. Still nothing: the encoding fallback decides text vs binary (UTF-16 without BOM and
   NUL-padded text are what libmagic calls "data").
The byte table always runs too; when it disagrees with libmagic the report records it.
"""

from __future__ import annotations

import zipfile

# libmagic MIME type -> physical type. Prefixes end with "*".
_MIME: dict[str, str] = {
    "application/x-ms-evtx": "evtx",
    "application/etl": "etl",
    "application/vnd.tcpdump.pcap": "pcap",
    "application/x-pcapng": "pcapng",
    "application/gzip": "compressed_gzip",
    "application/x-gzip": "compressed_gzip",
    "application/x-bzip2": "compressed_bz2",
    "application/x-xz": "compressed_xz",
    "application/zstd": "compressed_zstd",
    "application/x-zstd": "compressed_zstd",
    "application/zip": "archive_zip",
    "application/x-tar": "archive_tar",
    "application/x-7z-compressed": "archive_7z",
    "application/x-rar": "archive_rar",
    "application/vnd.rar": "archive_rar",
    "application/vnd.sqlite3": "sqlite",
    "application/x-sqlite3": "sqlite",
    "application/pdf": "pdf",
    "application/vnd.openxmlformats-officedocument.*": "office_ooxml",
    "application/msword": "office_ole",
    "application/vnd.ms-excel": "office_ole",
    "application/vnd.ms-powerpoint": "office_ole",
    "application/vnd.ms-outlook": "office_ole",
    "application/x-ole-storage": "office_ole",
    "application/cdfv2": "office_ole",
    "image/*": "image",
    "application/x-dosexec": "executable_pe",
    "application/vnd.microsoft.portable-executable": "executable_pe",
    "application/x-mach-binary": "executable_macho",
    "application/x-executable": "executable_elf",
    "application/x-sharedlib": "executable_elf",
    "application/x-pie-executable": "executable_elf",
    "application/json": "json?",
    "application/x-ndjson": "json?",
    "text/xml": "xml",
    "application/xml": "xml",
    "text/html": "html",
    "application/x-empty": "empty",
    "inode/x-empty": "empty",
}
# Descriptions for formats whose MIME type is generic.
_DESCRIPTION: tuple[tuple[str, str], ...] = (
    ("NetMon capture file", "netmon"),
    ("pcapng capture file", "pcapng"),
    ("MS Windows Vista", "evtx"),
    ("Windows Event Trace Log", "etl"),
)


def from_libmagic(mime: str | None, description: str | None) -> str | None:
    """Physical type from libmagic's answer; None when it only says "data" (or nothing)."""
    if not mime:
        return None
    for needle, kind in _DESCRIPTION:
        if description and needle in description:
            return kind
    mime = mime.lower()
    kind = _MIME.get(mime)
    if kind is None:
        for key, value in _MIME.items():
            if key.endswith("*") and mime.startswith(key[:-1]):
                kind = value
                break
    if kind is None and mime.startswith("text/"):
        executable = description and "script" in description and "executable" in description
        kind = "script" if executable else "text"
    # None: "data", or a specific format we have no physical type for (git pack, .pyc...).
    # The caller falls back to the byte table and the encoding check; libmagic's own
    # description stays in the report for the model.
    return kind


def refine_zip(opener) -> str:
    """``office_ooxml`` if the zip holds ``[Content_Types].xml`` (required by OOXML)."""
    try:
        with opener() as fh, zipfile.ZipFile(fh) as zf:
            names = zf.namelist()
    except zipfile.BadZipFile:  # corrupt zip: the container step reports the details
        return "archive_zip"
    return "office_ooxml" if "[Content_Types].xml" in names else "archive_zip"


def json_candidate(text_head: str) -> bool:
    """Starts like JSON: the streaming scan then decides document / lines / not JSON."""
    return text_head.lstrip("﻿ \t\r\n\x00")[:1] in ("{", "[")


TEXTUAL = {"text", "json_document", "json_lines", "xml", "html", "script", "empty"}

# Extension -> physical types it may be. Unknown extensions never mismatch.
EXPECTED: dict[str, set[str]] = {
    ".log": TEXTUAL,
    ".txt": TEXTUAL,
    ".md": TEXTUAL,
    ".csv": {"text", "empty"},
    ".tsv": {"text", "empty"},
    ".json": {"json_document", "json_lines", "empty"},
    ".jsonl": {"json_lines", "json_document", "empty"},
    ".ndjson": {"json_lines", "json_document", "empty"},
    ".xml": {"xml", "empty"},
    ".html": {"html", "xml", "empty"},
    ".htm": {"html", "xml", "empty"},
    ".gz": {"compressed_gzip", "archive_tar"},
    ".tgz": {"archive_tar", "compressed_gzip"},
    ".tar.gz": {"archive_tar", "compressed_gzip"},
    ".bz2": {"compressed_bz2", "archive_tar"},
    ".xz": {"compressed_xz", "archive_tar"},
    ".zst": {"compressed_zstd", "archive_tar"},
    ".tar": {"archive_tar"},
    ".zip": {"archive_zip", "office_ooxml"},
    ".7z": {"archive_7z"},
    ".rar": {"archive_rar"},
    ".pcap": {"pcap", "pcapng"},
    ".pcapng": {"pcapng", "pcap"},
    ".cap": {"pcap", "pcapng", "netmon"},
    ".evtx": {"evtx"},
    ".etl": {"etl"},
    ".sqlite": {"sqlite"},
    ".sqlite3": {"sqlite"},
    ".pdf": {"pdf"},
    ".docx": {"office_ooxml"},
    ".xlsx": {"office_ooxml"},
    ".pptx": {"office_ooxml"},
    ".doc": {"office_ole"},
    ".xls": {"office_ole"},
    ".ppt": {"office_ole"},
    ".png": {"image"},
    ".jpg": {"image"},
    ".jpeg": {"image"},
    ".gif": {"image"},
    ".exe": {"executable_pe"},
    ".dll": {"executable_pe"},
}


def extension_mismatch(extension: str, physical: str) -> bool:
    allowed = EXPECTED.get(extension)
    return bool(allowed) and physical not in allowed  # type: ignore[operator]
