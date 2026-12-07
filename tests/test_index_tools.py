"""Integration: Zeek, Suricata and Hayabusa on real samples. Needs docker + scripts/fetch_tools.sh;
opt in with SHERLOG_TOOLS=1."""

import os
from pathlib import Path

import pytest

from sherlog.config import Config
from sherlog.index.build import build_index
from sherlog.peek import peek_paths

SAMPLES = Path(__file__).resolve().parents[1] / "samples"
pytestmark = pytest.mark.skipif(
    not os.environ.get("SHERLOG_TOOLS"),
    reason="set SHERLOG_TOOLS=1 (needs docker and the fetched tools)",
)


def test_pcap_and_evtx_tools(tmp_path):
    pcap = SAMPLES / "wireshark-samples" / "dns.cap"
    evtx = SAMPLES / "evtx-attack-samples" / "Credential Access" / "CA_DCSync_4662.evtx"
    res = build_index(peek_paths([pcap, evtx]), {}, tmp_path, Config())
    rows = {t.name: t.rows for t in res.tables}
    assert rows["zeek_dns"] > 0 and rows["zeek_conn"] > 0
    assert rows["evtx_events"] == 3 and rows["hayabusa_detections"] == 3
    assert "suricata_eve" in rows
    assert set(res.tool_versions) >= {"zeek_image", "suricata_rules_sha256", "hayabusa_sha256"}
