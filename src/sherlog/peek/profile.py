"""Profile: every line clustered into templates with Drain3 (logpai/Drain3, MIT).

Head/tail samples miss what is in between (a syslog that is 95% cron and 5% sshd); the
profile does not. Masking (IPs, numbers, hex, ids) is Drain3 configuration, taken from
Drain3's own ``examples/drain3.ini``; we add only a UUID mask. Drain3 is required.

Deterministic: Drain is order-dependent but not random, and lines are fed in file order.
"""

from __future__ import annotations

from drain3 import TemplateMiner
from drain3.masking import MaskingInstruction
from drain3.template_miner_config import TemplateMinerConfig

from sherlog.models import Profile, ProfileShape

# Upstream: https://github.com/logpai/Drain3/blob/master/examples/drain3.ini ([MASKING]),
# minus its app-specific "executed cmd" example, plus UUID (first, so it wins over NUM).
DRAIN3_MASKING: tuple[tuple[str, str], ...] = (
    (
        (
            r"((?<=[^A-Za-z0-9])|^)([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}"
            r"-[0-9a-fA-F]{12})((?=[^A-Za-z0-9])|$)"
        ),
        "UUID",
    ),
    (r"((?<=[^A-Za-z0-9])|^)(([0-9a-f]{2,}:){3,}([0-9a-f]{2,}))((?=[^A-Za-z0-9])|$)", "ID"),
    (r"((?<=[^A-Za-z0-9])|^)(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})((?=[^A-Za-z0-9])|$)", "IP"),
    (r"((?<=[^A-Za-z0-9])|^)([0-9a-f]{6,} ?){3,}((?=[^A-Za-z0-9])|$)", "SEQ"),
    (r"((?<=[^A-Za-z0-9])|^)([0-9A-F]{4} ?){4,}((?=[^A-Za-z0-9])|$)", "SEQ"),
    (r"((?<=[^A-Za-z0-9])|^)(0x[a-f0-9A-F]+)((?=[^A-Za-z0-9])|$)", "HEX"),
    (r"((?<=[^A-Za-z0-9])|^)([\-\+]?\d+)((?=[^A-Za-z0-9])|$)", "NUM"),
)
SHAPE_CHARS = 512  # Drain sees at most this much of a line


def _new_miner(max_clusters: int) -> TemplateMiner:
    cfg = TemplateMinerConfig()
    # Upstream example values: sim_th 0.4, depth 4, max_children 100. Not its extra "_"
    # delimiter: that rewrites "pam_unix" to "pam unix" in templates, so the model could
    # quote text that is not in the file.
    cfg.drain_sim_th = 0.4
    cfg.drain_depth = 4
    cfg.drain_max_children = 100
    cfg.drain_max_clusters = max_clusters
    cfg.drain_extra_delimiters = []
    cfg.masking_instructions = [MaskingInstruction(p, m) for p, m in DRAIN3_MASKING]
    cfg.profiling_enabled = False
    return TemplateMiner(config=cfg)


class ProfileBuilder:
    def __init__(self, top: int, max_clusters: int, example_chars: int, max_lines: int):
        self.top = top
        self.max_clusters = max_clusters
        self.example_chars = example_chars
        self.max_lines = max_lines
        self.miner = _new_miner(max_clusters)
        self.first: dict[int, tuple[int, str]] = {}  # cluster id -> (first_line, example)
        self.lines = 0
        self.profiled = 0
        self.blank = 0
        self.indented = 0
        self.capped = False

    def add(self, number: int, text: str) -> None:
        """``text`` is the cleaned line prefix."""
        self.lines += 1
        if not text.strip():
            self.blank += 1
            return
        if text[0] in " \t":
            self.indented += 1
        if self.profiled >= self.max_lines:
            return
        self.profiled += 1
        result = self.miner.add_log_message(text[:SHAPE_CHARS])
        key = result["cluster_id"]
        if result["cluster_count"] >= self.max_clusters:
            self.capped = True
        if key not in self.first:
            self.first[key] = (number, text[: self.example_chars])

    def build(self, complete: bool, bytes_covered: int) -> Profile:
        rows = [
            (c.get_template(), c.size, *self.first[c.cluster_id]) for c in self.miner.drain.clusters
        ]
        rows.sort(key=lambda r: (-r[1], r[2]))
        return Profile(
            shapes=[
                ProfileShape(shape=s, count=n, first_line=first, example=ex)
                for s, n, first, ex in rows[: self.top]
            ],
            distinct_shapes=len(rows),
            distinct_capped=self.capped,
            lines_seen=self.lines,
            lines_profiled=self.profiled,
            blank_lines=self.blank,
            indented_lines=self.indented,
            complete=complete and self.profiled == self.lines - self.blank,
            bytes_covered=bytes_covered,
        )
