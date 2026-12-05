"""The peek eval cases (edge cases from samples/edge-cases/README.md) as tests."""

import os
import resource
import time
from pathlib import Path

import pytest
import yaml

from sherlog.evals import run_peek_eval
from sherlog.peek import iter_sources, peek_source
from sherlog.source import Source

HARNESS = Path(__file__).resolve().parents[1]
CASES = HARNESS / "evals" / "peek_cases.yaml"
CASE_PATHS = [c["path"] for c in yaml.safe_load(CASES.read_text())["cases"]]


@pytest.fixture(scope="module")
def results():
    samples = HARNESS.parent / "samples"
    if not (samples / "edge-cases").is_dir():
        pytest.skip("samples/ not present (git-ignored)")
    return {r.path: r for r in run_peek_eval(CASES, samples)}


def test_all_39_edge_cases_are_covered():
    edge = [p for p in CASE_PATHS if p.startswith("edge-cases/")]
    assert len(edge) == len(set(edge)) == 39


@pytest.mark.parametrize("path", CASE_PATHS)
def test_peek_case(results, path):
    r = results[path]
    assert r.passed, "\n".join(r.failures)


def test_edge_cases_deterministic(samples):
    for p in sorted((samples / "edge-cases").iterdir()):
        src = lambda p=p: Source.from_path(p)
        a = peek_source(src())[0].model_dump_json()
        b = peek_source(src())[0].model_dump_json()
        assert a == b, p.name


@pytest.mark.skipif(not os.environ.get("SHERLOG_SWEEP"), reason="set SHERLOG_SWEEP=1 (~3 min)")
def test_sweep_all_samples(samples):
    """Every file under samples/, containers expanded: no exceptions, under a time budget."""
    start = time.perf_counter()
    errors, count = [], 0

    def walk(src: Source) -> None:
        nonlocal count
        report, members = peek_source(src)
        count += 1
        if report.status != "ok":
            errors.append((report.source_id, report.error))
        for m in sorted(members, key=lambda m: m.id):
            walk(m)

    for item in iter_sources([samples]):
        if isinstance(item, Source):
            walk(item)
    elapsed = time.perf_counter() - start
    peak_mb = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024
    print(f"\nsweep: {count} reports in {elapsed:.1f}s, peak RSS {peak_mb:.0f} MB")
    assert not errors, errors
    assert elapsed < 900
    assert peak_mb < 1024
