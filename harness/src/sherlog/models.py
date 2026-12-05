"""Contracts for every stage. These Pydantic models are the public API.

Stage 0 (``PeekReport``) is deterministic: the same bytes always give the same report.
Stage 1 models (``DirectiveBrief``, ``Identification``, ``Relevance``) are produced by a
model and checked by code. ``RunManifest`` is deterministic, once per run.
"""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

PEEK_VERSION = "peek-2"  # bump when stage-0 output changes (cache key)


class Contract(BaseModel):
    model_config = ConfigDict(extra="forbid")


# --------------------------------------------------------------------------- stage 0

PhysicalType = Literal[
    "executable_pe",
    "executable_elf",
    "executable_macho",
    "script",
    "archive_zip",
    "archive_tar",
    "archive_7z",
    "archive_rar",
    "compressed_gzip",
    "compressed_bz2",
    "compressed_xz",
    "compressed_zstd",
    "pcap",
    "pcapng",
    "netmon",
    "etl",
    "evtx",
    "sqlite",
    "pdf",
    "office_ooxml",
    "office_ole",
    "image",
    "json_document",
    "json_lines",
    "xml",
    "html",
    "text",
    "binary_unknown",
    "empty",
]

Encoding = Literal["utf-8", "utf-8-bom", "utf-16-le", "utf-16-be", "cp1252", "latin-1", "unknown"]
LineEnding = Literal["lf", "crlf", "cr", "mixed", "none"]


class NameHints(Contract):
    """Weak evidence from the file name and path. Never decides the type alone."""

    tokens: list[str] = Field(default_factory=list)  # name + two parent folders, lowercase
    rotation_index: int | None = None  # auth.log.2.gz -> 2
    date_in_name: str | None = None  # normalized YYYY-MM-DD


class SampleLine(Contract):
    line_no: int | None  # 1-based; None when unknown (tail of a file past the scan budget)
    offset: int | None  # byte offset of the line start in the (decompressed) source
    text: str  # decoded, ANSI and NUL stripped, capped
    truncated: bool = False  # the line was longer than the per-line cap


class Samples(Contract):
    head: list[SampleLine] = Field(default_factory=list)
    tail: list[SampleLine] = Field(default_factory=list)
    middle: list[list[SampleLine]] = Field(default_factory=list)  # k evenly spaced windows
    hex_head: str | None = None  # binary files only
    strings: list[str] = Field(default_factory=list)  # binary files only: printable runs >= 6


class ProfileShape(Contract):
    shape: str  # Drain3 template, e.g. "Failed password for <*> from <IP> port <NUM> ssh2"
    count: int
    first_line: int
    example: str


class Profile(Contract):
    """Streaming view of the lines (within budgets), clustered into templates."""

    shapes: list[ProfileShape] = Field(default_factory=list)  # top N by count
    distinct_shapes: int = 0
    distinct_capped: bool = False  # the cluster cap was reached: rare shapes were evicted
    lines_seen: int = 0  # all lines in the scanned bytes
    lines_profiled: int = 0  # lines fed to the template miner (line budget)
    blank_lines: int = 0
    indented_lines: int = 0  # start with whitespace: continuation of a multi-line record?
    complete: bool = True
    bytes_covered: int = 0


class ToolVerdict(Contract):
    """One established detector's raw answer, recorded as-is."""

    tool: str
    version: str
    label: str | None = None  # libmagic: MIME type; magika: content type label
    description: str | None = None  # libmagic: description; magika: raw model label
    encoding: str | None = None  # libmagic: MIME encoding
    score: float | None = None


class SniffResult(Contract):
    """How the physical type was decided, with every tool's raw vote."""

    decided_by: Literal["libmagic", "encoding_check", "empty"] = "libmagic"
    libmagic: ToolVerdict | None = None  # None only for empty files
    magika: ToolVerdict | None = None  # second vote only, never decides; None when disabled


class ContainerMember(Contract):
    name: str
    size: int | None = None  # declared uncompressed size
    compressed_size: int | None = None
    encrypted: bool = False
    is_dir: bool = False
    symlink: bool = False
    link_target: str | None = None
    source_id: str | None = None  # set when the member became its own Source


class SkippedMember(Contract):
    name: str
    reason: str


class ContainerInfo(Contract):
    kind: Literal["zip", "tar", "gzip", "bz2", "xz", "zstd", "7z", "rar"]
    compression: str | None = None  # tar inside gzip/bz2/xz/zstd
    members: list[ContainerMember] = Field(default_factory=list)
    member_count: int = 0  # all entries, including ones not listed past the cap
    stream_members: int | None = None  # gzip: concatenated members
    nested_depth: int = 0
    suspicious_paths: list[str] = Field(default_factory=list)
    ratio_exceeded: bool = False
    size_cap_reached: bool = False
    decompressed_bytes: int | None = None  # bytes actually decompressed (bounded)
    complete: bool = True  # listing / decompression reached the real end
    skipped: list[SkippedMember] = Field(default_factory=list)
    error: str | None = None


class StructureSummary(Contract):
    """Bounded, per-format metadata a model can read. Never a full parse."""

    kind: str  # json, pcap, pcapng, netmon, evtx, ...
    fields: dict[str, Any] = Field(default_factory=dict)
    complete: bool = True
    error: str | None = None


class PeekFlags(Contract):
    executable: bool = False
    password_protected: bool = False
    truncated: bool = False
    huge: bool = False
    possible_prompt_injection: bool = False
    suspicious_unicode: bool = False  # bidi controls, mixed-script (homoglyph) tokens
    notes: list[str] = Field(default_factory=list)  # why a flag was set


class PeekReport(Contract):
    source_id: str
    parent_id: str | None = None
    depth: int = 0
    filename: str
    extension: str
    size_bytes: int
    size_complete: bool = True  # False when a decompressed member hit a cap
    sha256: str
    md5: str
    status: Literal["ok", "error"] = "ok"
    error: str | None = None

    physical_type: PhysicalType = "binary_unknown"
    sniff: SniffResult = Field(default_factory=SniffResult)
    extension_mismatch: bool = False
    name_hints: NameHints = Field(default_factory=NameHints)

    is_text: bool = False
    encoding: Encoding = "unknown"
    encoding_confidence: float = 0.0
    invalid_byte_count: int = 0

    line_count: int = 0
    line_ending: LineEnding = "none"
    max_line_len: int = 0
    median_line_len: int = 0
    nul_byte_count: int = 0
    ansi_escapes: bool = False
    scan_complete: bool = True  # line stats covered the whole content
    bytes_scanned: int = 0

    profile: Profile | None = None
    structure: StructureSummary | None = None
    entropy: float | None = None
    container: ContainerInfo | None = None
    samples: Samples = Field(default_factory=Samples)
    flags: PeekFlags = Field(default_factory=PeekFlags)
    peek_version: str = PEEK_VERSION


# --------------------------------------------------------------------------- stage 1

Domain = Literal[
    "security", "communications", "finance", "personal", "legal", "operations", "other"
]


class DirectiveBrief(Contract):
    directive: str = ""
    goal: str = ""
    domain: Domain = "other"
    entities: list[str] = Field(default_factory=list)
    time_window: str | None = None
    data_wanted: list[str] = Field(default_factory=list)
    empty_directive: bool = False


RecordShape = Literal[
    "line",
    "multiline",
    "json_document_array",
    "json_lines",
    "csv",
    "tsv_with_header",
    "key_value",
    "binary_records",
    "document",
    "not_records",
]


class ContentShare(Contract):
    type_id: str
    share: float = Field(ge=0.0, le=1.0)


class TimestampInfo(Contract):
    example: str
    format_guess: str
    regex: str
    timezone_note: str | None = None
    ambiguous: bool = False


class FieldHint(Contract):
    name: str
    example: str | None = None


class ParserRecommendation(Contract):
    parser: str
    params: dict[str, Any] = Field(default_factory=dict)
    reason: str | None = None


class Evidence(Contract):
    claim: str
    quoted_sample: str


class VerificationCheck(Contract):
    name: str
    passed: bool
    detail: str = ""


class Identification(Contract):
    source_id: str
    sha256: str
    type_id: str  # taxonomy id or "new:<proposed.id>"
    type_label: str
    category: str
    vendor_product: str | None = None
    content_mix: list[ContentShare] = Field(default_factory=list)
    record_shape: RecordShape
    record_boundary: str | None = None
    timestamp: TimestampInfo | None = None
    field_hints: list[FieldHint] = Field(default_factory=list)
    parser_recommendation: ParserRecommendation
    evidence: list[Evidence] = Field(default_factory=list)
    questions_for_user: list[str] = Field(default_factory=list)
    observations: list[str] = Field(default_factory=list)
    confidence: float = Field(ge=0.0, le=1.0)
    verified_confidence: float = Field(default=0.0, ge=0.0, le=1.0)
    verification: list[VerificationCheck] = Field(default_factory=list)
    decided_by: Literal["detector", "model", "user_override"]
    model: str | None = None
    prompt_version: str | None = None
    identify_version: str | None = None


class Candidate(Contract):
    """A detector's proposal (M3). Detectors propose; the model and verification decide."""

    signature_id: str  # e.g. "lnav:syslog_log", "plaso:chrome_27_history", "local:cef.header"
    type_ids: list[str]  # via signature_map.yaml
    score: float = Field(ge=0.0, le=1.0)
    detector: str
    evidence: str | None = None


class Relevance(Contract):
    source_id: str
    score: float = Field(ge=0.0, le=1.0)
    reason: str
    matched_data_wanted: list[str] = Field(default_factory=list)
    entities_seen: list[str] = Field(default_factory=list)  # checked by code
    suggested_focus: str | None = None


# --------------------------------------------------------------------------- run


class ManifestSource(Contract):
    source_id: str
    parent_id: str | None = None
    depth: int = 0
    sha256: str | None = None
    physical_type: PhysicalType | None = None
    type_id: str | None = None
    category: str | None = None
    children: list[str] = Field(default_factory=list)


class ManifestGroup(Contract):
    kind: Literal["rotation", "same_type_host", "split_export"]
    key: str
    source_ids: list[str]


class RunManifest(Contract):
    run_id: str
    sources: list[ManifestSource] = Field(default_factory=list)
    duplicates: list[list[str]] = Field(default_factory=list)  # same sha256
    groups: list[ManifestGroup] = Field(default_factory=list)
    totals_by_category: dict[str, int] = Field(default_factory=dict)
