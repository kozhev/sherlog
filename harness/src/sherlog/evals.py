"""Eval scoreboards. ``peek`` is deterministic; ``identify`` arrives with M6.

Case files are YAML. Each expectation is ``dotted.path: expected`` checked against the
report's JSON. ``expected`` is a value (equality) or one operator mapping:
``{gte: n}``, ``{lte: n}``, ``{in: [...]}``, ``{contains: x}``, ``{not_contains: x}``,
``{len: n}``. Pseudo-paths: ``samples_text`` (all sample lines joined by newlines),
``notes`` (flag notes joined), ``member_ids`` (ids of member reports).
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from sherlog.config import Config
from sherlog.models import PeekReport
from sherlog.peek import peek_tree
from sherlog.source import Source

_MISSING = object()


def _get(data: Any, path: str) -> Any:
    cur = data
    for part in path.split("."):
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        elif isinstance(cur, list) and part.lstrip("-").isdigit():
            idx = int(part)
            if -len(cur) <= idx < len(cur):
                cur = cur[idx]
            else:
                return _MISSING
        else:
            return _MISSING
    return cur


def _pseudo(report: PeekReport, members: list[PeekReport], path: str) -> Any:
    if path == "samples_text":
        s = report.samples
        lines = s.head + [x for w in s.middle for x in w] + s.tail
        return "\n".join(x.text for x in lines)
    if path == "notes":
        return "\n".join(report.flags.notes)
    if path == "member_ids":
        return [m.source_id for m in members]
    return _MISSING


def check(actual: Any, expected: Any) -> tuple[bool, str]:
    if isinstance(expected, dict) and len(expected) == 1:
        ((op, val),) = expected.items()
        if actual is _MISSING:
            return False, "missing"
        match op:
            case "gte":
                return actual is not None and actual >= val, f"{actual!r} >= {val!r}"
            case "lte":
                return actual is not None and actual <= val, f"{actual!r} <= {val!r}"
            case "in":
                return actual in val, f"{actual!r} in {val!r}"
            case "contains":
                return actual is not None and val in actual, f"{val!r} in value"
            case "not_contains":
                return actual is None or val not in actual, f"{val!r} not in value"
            case "len":
                return actual is not None and len(actual) == val, f"len {len(actual)} == {val}"
    if actual is _MISSING:
        return False, "missing"
    return actual == expected, f"{actual!r} == {expected!r}"


@dataclass
class CaseResult:
    path: str
    passed: bool
    failures: list[str] = field(default_factory=list)
    checks: int = 0
    seconds: float = 0.0


def _check_report(
    report: PeekReport, members: list[PeekReport], expect: dict
) -> tuple[int, list[str]]:
    data = report.model_dump(mode="json")
    failures, n = [], 0
    for path, expected in expect.items():
        n += 1
        actual = _pseudo(report, members, path)
        if actual is _MISSING:
            actual = _get(data, path)
        ok, _detail = check(actual, expected)
        if not ok:
            shown = actual if actual is not _MISSING else "<missing>"
            failures.append(f"{path}: expected {expected!r}, got {str(shown)[:200]!r}")
    return n, failures


def run_peek_eval(
    cases_file: str | Path, samples_root: str | Path | None = None, config: Config | None = None
) -> list[CaseResult]:
    cases_file = Path(cases_file)
    spec = yaml.safe_load(cases_file.read_text())
    root = Path(samples_root) if samples_root else (cases_file.parent / spec["samples_root"])
    results = []
    for case in spec["cases"]:
        rel = case["path"]
        path = root / rel
        if not path.is_file():
            results.append(CaseResult(rel, False, [f"sample missing: {path}"]))
            continue
        start = time.perf_counter()
        source = Source.from_path(path)
        source.id = rel  # stable ids, independent of where samples/ lives
        reports = peek_tree(source, config)
        elapsed = time.perf_counter() - start
        top, members = reports[0], reports[1:]
        n, failures = _check_report(top, members, case.get("expect", {}))
        for suffix, mexpect in (case.get("members") or {}).items():
            match = [m for m in members if m.source_id.endswith(suffix)]
            if not match:
                failures.append(f"member {suffix!r}: not found")
                n += 1
                continue
            mn, mf = _check_report(match[0], [], mexpect)
            n += mn
            failures.extend(f"member {suffix}: {f}" for f in mf)
        results.append(CaseResult(rel, not failures, failures, n, elapsed))
    return results


def format_scoreboard(results: list[CaseResult]) -> str:
    passed = sum(r.passed for r in results)
    checks = sum(r.checks for r in results)
    lines = [f"peek eval: {passed}/{len(results)} cases passed ({checks} checks)", ""]
    for r in results:
        mark = "PASS" if r.passed else "FAIL"
        lines.append(f"  {mark}  {r.path}  ({r.checks} checks, {r.seconds * 1000:.0f} ms)")
        lines.extend(f"        - {f}" for f in r.failures)
    return "\n".join(lines)
