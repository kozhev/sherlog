import json

import pytest

from sherlog.peek.encoding import detect_encoding
from sherlog.peek.profile import ProfileBuilder
from sherlog.peek.structure.jsondoc import JsonScanner
from sherlog.peek.text_stats import LineSplitter


def split(chunks: list[str], keep: int = 100):
    lines = []
    sp = LineSplitter(keep, len, lines.append)
    for c in chunks:
        sp.feed(c)
    sp.finish()
    return sp, lines


def test_crlf_split_across_chunks_counts_once():
    sp, lines = split(["a\r", "\nb\r", "c\n", "d"])
    assert [x.text for x in lines] == ["a", "b", "c", "d"]
    assert sp.ends["\r\n"] == 1 and sp.ends["\r"] == 1 and sp.ends["\n"] == 1
    assert sp.line_ending == "mixed"
    assert [x.offset for x in lines] == [0, 3, 5, 7]


def test_trailing_cr_at_end_of_input():
    sp, lines = split(["a\r"])
    assert len(lines) == 1 and sp.line_ending == "cr"


def test_long_line_kept_as_prefix_with_full_length():
    _, lines = split(["x" * 1000 + "\nshort\n"], keep=10)
    assert lines[0].text == "x" * 10 and lines[0].length == 1000 and lines[0].truncated
    assert lines[1].offset == 1001 and not lines[1].truncated


def test_nul_padding_does_not_consume_prefix():
    _, lines = split(["\x00" * 500 + "real text\n"], keep=10)
    assert lines[0].text == "real text" and not lines[0].truncated


def test_empty_input_has_no_lines():
    sp, lines = split([""])
    assert lines == [] and sp.line_ending == "none"


@pytest.mark.parametrize(
    ("data", "enc"),
    [
        (b"plain ascii\n" * 5, "utf-8"),
        ("héllo wörld\n".encode(), "utf-8"),
        (b"\xef\xbb\xbfbom\n", "utf-8-bom"),
        ("abc\n".encode("utf-16-le"), "utf-16-le"),
        ("some longer ascii text\n".encode("utf-16-be"), "utf-16-be"),
        ("café crème brûlée\n".encode("cp1252"), "cp1252"),
    ],
)
def test_encoding_detection(data, enc):
    g = detect_encoding(data, more_follows=False)
    assert g.is_text and g.encoding == enc


def test_scattered_nuls_are_binary_but_nul_runs_are_not():
    scattered = b"ab\x00cd\x00ef\x00gh\x00" * 50
    assert not detect_encoding(scattered, False).is_text
    run = b"line one\n" + b"\x00" * 4096 + b"line two\n"
    assert detect_encoding(run, False).encoding == "utf-8"


def _profile(lines: list[str]):
    pb = ProfileBuilder(top=30, max_clusters=1024, example_chars=200, max_lines=10_000)
    for i, line in enumerate(lines, 1):
        pb.add(i, line)
    return pb.build(True, 0)


def test_drain3_templates_mask_variables_and_keep_examples():
    p = _profile(
        [
            "Nov 03 14:02:05 web01 sshd[2211]: Failed password for root from 203.0.113.45 port 22",
            "Nov 13 04:12:59 web01 sshd[9]: Failed password for root from 10.0.0.1 port 4022",
            "Dec 13 04:13:00 web01 CRON[77]: pam_unix(cron:session): session closed for user root",
        ]
    )
    assert p.distinct_shapes == 2
    top = p.shapes[0]
    assert top.count == 2 and "<IP>" in top.shape and top.first_line == 1
    assert top.example.startswith("Nov 03 14:02:05")
    assert "pam_unix" in p.shapes[1].shape  # no extra delimiters: template text stays real


def test_drain3_is_deterministic():
    lines = [f"job {i % 7} took {i} ms on host-{i % 3}" for i in range(500)]
    assert _profile(lines) == _profile(lines)


def _scan(text: str, step: int | None = None, budget: int = 10**9) -> JsonScanner:
    s = JsonScanner(budget)
    if step is None:
        s.feed(text)
    else:
        for i in range(0, len(text), step):
            s.feed(text[i : i + step])
    s.finish()
    return s


DOC = json.dumps(
    {
        "meta": {"n": 3, "tags": ["a", "b"]},
        "messages": [{"from": "Dana", "text": 'he said "hi", ok\\'}, {"from": "Avi"}, 7],
        'escaped "key"': [],
    }
)


@pytest.mark.parametrize("step", [None, 1, 2, 3, 7, 64])
def test_json_scanner_is_chunking_independent(step):
    s = _scan(DOC, step)
    summary = s.summary()
    assert s.complete_document
    assert summary["top_level_keys"] == ["meta", "messages", 'escaped "key"']
    assert summary["records_path"] == "$.messages" and summary["records_count"] == 3
    assert summary["arrays"][0]["first_record_keys"] == ["from", "text"]
    counts = {a["path"]: a["count"] for a in summary["arrays"]}
    assert counts == {"$.messages": 3, "$.meta.tags": 2, '$.escaped "key"': 0}


def test_json_scanner_rejects_non_json_and_detects_many_values():
    assert not _scan("[03/Nov/2026:14:02:05 +0000] GET /").valid
    many = _scan('{"a":1}\n{"a":2}\n')
    assert many.valid and many.top_values >= 2


def test_json_scanner_budget_gives_lower_bound():
    text = json.dumps({"Records": [{"i": i} for i in range(1000)]})
    s = _scan(text, step=100, budget=2000)
    summary = s.summary()
    assert s.budget_hit and 0 < summary["records_count"] < 1000
    assert not summary["records_count_complete"]


def test_rare_stray_nuls_stay_text():
    line = b'192.0.2.1 - - [11/Jul/2018:08:41:28 +0300] "GET /a.php?x=%00 HTTP/1.1" 200 1\r\n'
    data = line * 200
    data = data[:500] + b"\x00" + data[500:3000] + b"\x00" + data[3000:]
    assert detect_encoding(data, False).encoding == "utf-8"
