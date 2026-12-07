"""Parser vs. Elastic's expected output for the 17 vendor sample files (ground truth).

Needs samples/vendor-logs/<vendor>/<file>.expected.json (fetched from elastic/beats@a1a384d,
see samples/vendor-logs/EXPECTED_SOURCE.txt); skipped otherwise. Elastic's tests inject a
-02:00 timezone, so a time matches on the same instant or the same written wall time.
"""

import json
from datetime import datetime
from pathlib import Path

import pytest

from sherlog.parse.logs import Settings, parse_line

VENDOR = Path(__file__).resolve().parents[1] / "samples" / "vendor-logs"
FIELDS = {
    "src_ip": "source.ip",
    "src_port": "source.port",
    "dst_ip": "destination.ip",
    "dst_port": "destination.port",
    "transport": "network.transport",
}
FILES = sorted(VENDOR.glob("*/*.log.expected.json")) if VENDOR.is_dir() else []


def score(expected_file: Path) -> dict[str, list[int]]:
    source = Path(str(expected_file).removesuffix(".expected.json"))
    lines = source.read_text().splitlines()
    expected = json.loads(expected_file.read_text())
    assert len(lines) == len(expected), "one expected event per line"
    stats: dict[str, list[int]] = {}
    for line, e in zip(lines, expected, strict=True):
        r = parse_line(line, Settings())
        for ours, theirs in FIELDS.items():
            if theirs in e:
                s = stats.setdefault(ours, [0, 0])
                s[0] += str(r.get(ours)).lower() == str(e[theirs]).lower()
                s[1] += 1
        if "@timestamp" in e and r["ts_raw"] and (r["ts"] or r["ts_utc"]):
            want = datetime.fromisoformat(e["@timestamp"])
            ok = r["ts_utc"] == want or r["ts"] == want.replace(tzinfo=None)
            s = stats.setdefault("ts", [0, 0])
            s[0] += ok
            s[1] += 1
    return stats


@pytest.mark.skipif(not FILES, reason="Elastic expected outputs not in samples/")
def test_parser_matches_elastic_ground_truth():
    total: dict[str, list[int]] = {}
    for f in FILES:
        for k, (ok, n) in score(f).items():
            t = total.setdefault(k, [0, 0])
            t[0] += ok
            t[1] += n
    report = {k: f"{ok}/{n}" for k, (ok, n) in total.items()}
    print("\nground truth:", report)
    for k, (ok, n) in total.items():
        assert ok / n >= 0.995, f"{k}: {ok}/{n} below 99.5%"
