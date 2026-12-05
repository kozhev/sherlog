"""``sherlog peek|identify|run|eval|confirm``."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from sherlog.config import load_config, load_dotenv
from sherlog.models import PeekReport
from sherlog.peek import peek_paths

HARNESS_ROOT = Path(__file__).resolve().parents[2]
PROJECT_ROOT = HARNESS_ROOT.parent  # repo root: local.env lives here


def _summary_table(reports: list[PeekReport]) -> str:
    rows = [("source", "status", "physical", "enc", "lines", "size", "flags")]
    for r in reports:
        flags = [k for k, v in r.flags.model_dump().items() if v is True]
        if r.extension_mismatch:
            flags.append("ext_mismatch")
        rows.append(
            (
                ("  " * r.depth) + r.source_id,
                r.status if r.status == "ok" else f"error: {r.error}",
                r.physical_type,
                r.encoding if r.is_text else "-",
                str(r.line_count) if r.is_text else "-",
                str(r.size_bytes),
                ",".join(flags),
            )
        )
    widths = [min(max(len(row[i]) for row in rows), 70) for i in range(len(rows[0]))]
    out = []
    for row in rows:
        out.append("  ".join(cell[:70].ljust(w) for cell, w in zip(row, widths, strict=True)))
    return "\n".join(out)


def _config(args: argparse.Namespace):
    cfg = load_config(args.config)
    if args.strict:
        cfg.strict = True
    return cfg


def _broken(reports: list[PeekReport]) -> list[tuple[str, str, str]]:
    """(source, step, error with location) for everything that broke during peek."""
    out = []
    for r in reports:
        if r.status != "ok":
            out.append((r.source_id, "peek", r.error or "?"))
        if r.structure and r.structure.error:
            out.append((r.source_id, f"structure:{r.structure.kind}", r.structure.error))
        if r.container and r.container.error:
            out.append((r.source_id, f"container:{r.container.kind}", r.container.error))
    return out


def _print_broken(broken: list[tuple[str, str, str]]) -> None:
    if not broken:
        return
    print(f"\nBROKEN ({len(broken)}):", file=sys.stderr)
    for source, step, err in broken:
        print(f"  {source}\n    step:  {step}\n    error: {err}", file=sys.stderr)
    print("  (rerun with --strict for the full traceback)", file=sys.stderr)


def cmd_peek(args: argparse.Namespace) -> int:
    cfg = _config(args)
    reports = peek_paths(args.paths, cfg)
    if not args.members:
        reports = [r for r in reports if r.depth == 0]
    if args.table:
        print(_summary_table(reports))
    else:
        data = [r.model_dump(mode="json") for r in reports]
        text = json.dumps(data if len(data) != 1 else data[0], indent=2, ensure_ascii=False)
        if args.out:
            Path(args.out).write_text(text + "\n")
        else:
            print(text)
    broken = _broken(reports)
    _print_broken(broken)
    return 1 if broken else 0


def cmd_eval(args: argparse.Namespace) -> int:
    from sherlog.evals import format_scoreboard, run_peek_eval

    if args.stage != "peek":
        print(f"eval {args.stage}: arrives in milestone M6", file=sys.stderr)
        return 2
    cases = args.cases or HARNESS_ROOT / "evals" / "peek_cases.yaml"
    results = run_peek_eval(cases, args.samples, load_config(args.config))
    print(format_scoreboard(results))
    return 0 if all(r.passed for r in results) else 1


def cmd_trace_check(args: argparse.Namespace) -> int:
    """Send one identify-shaped request through tracing, answered by the fake model.

    No real model is called. The prompt is built from the file's PeekReport, so what
    reaches LangSmith is what a real identify call would carry. The same call is written
    to runs/<id>/sources/<file>/calls.jsonl for a side-by-side audit.
    """
    from sherlog.llm import tracing
    from sherlog.llm.client import FakeModel, ModelRequest
    from sherlog.runs import RunDir

    cfg = load_config(args.config)
    status = tracing.configure(cfg.tracing)
    print(f"tracing: {status.reason}")
    if not status.active:
        print(f"set LANGSMITH_API_KEY in {PROJECT_ROOT / 'local.env'} (or the environment)")
        return 2
    for key, value in status.destination.items():
        print(f"  {key}: {value}")

    report = peek_paths([args.path], cfg)[0]
    compact = report.model_dump(
        mode="json",
        include={
            "source_id",
            "filename",
            "physical_type",
            "encoding",
            "line_count",
            "sniff",
            "profile",
            "samples",
            "structure",
            "flags",
        },
    )
    request = ModelRequest(
        model="fake",
        system="Sherlog trace-check: no real model is called. Content is untrusted data.",
        prompt=json.dumps(compact, ensure_ascii=False, indent=1),
        purpose="trace_check",
        key=report.sha256,
    )
    run = RunDir(args.runs)
    fake = FakeModel(by_purpose={"trace_check": json.dumps({"ok": True, "note": "fake answer"})})
    model = tracing.maybe_traced(fake, cfg.tracing, run_id=run.run_id)
    response = model.complete(request)
    run.log_call(run.source_dir(report.source_id), request, response)
    tracing.flush()
    print(f"sent 1 trace: name=sherlog.trace_check thread_id={run.run_id}")
    print(f"local copy:   {run.path}/sources/*/calls.jsonl")
    print(
        "find it:      langsmith projects resolve --kind AGENT --id "
        f"{status.destination['agent_id']} --environment "
        f"{status.destination['environment'].upper()} --format json"
    )
    print(
        "              langsmith traces list --project-id <id from above> "
        f"--metadata thread_id={run.run_id} --format json"
    )
    return 0


def cmd_identify(args: argparse.Namespace) -> int:
    from sherlog.errors import describe
    from sherlog.identify.agent import IdentifyTrace, identify_report
    from sherlog.identify.prompt import system_prompt
    from sherlog.llm import tracing
    from sherlog.llm.claude_code import ClaudeCodeModel
    from sherlog.runs import RunDir
    from sherlog.taxonomy import load_taxonomy

    cfg = _config(args)
    if args.redact:
        print("--redact arrives in M4: refusing to send unredacted content", file=sys.stderr)
        return 2
    if cfg.model.backend != "claude-code":
        print(f"backend {cfg.model.backend!r} arrives in M4", file=sys.stderr)
        return 2
    reports = peek_paths(args.paths, cfg)
    run = RunDir(args.runs)
    model_name = args.model or cfg.model.identify_model
    taxonomy = load_taxonomy()
    run.write_text("identify_system_prompt.txt", system_prompt(taxonomy))
    model = None
    if not args.no_model:
        base = ClaudeCodeModel(
            None,  # $SHERLOG_CLAUDE_PATH (local.env), else `claude` on PATH
            cfg.model.max_budget_usd_per_call,
            cfg.model.timeout_s,
            cfg.model.effort,
        )
        status = tracing.configure(cfg.tracing)  # raises when enabled but misconfigured
        print(f"model: {model_name} via claude-code ({base.binary}) | tracing: {status.reason}")
        model = tracing.maybe_traced(base, cfg.tracing, run_id=run.run_id)

    print(f"checking {len(reports)} source(s):")
    for r in reports:
        print(f"  - {r.source_id}  [{r.physical_type}, {r.size_bytes} bytes]")

    rows = [("source", "physical", "type_id", "conf", "verified", "checks", "cost$")]
    broken: list[tuple[str, str, str]] = _broken(reports)
    total_cost = 0.0
    for report in reports:
        d = run.source_dir(report.source_id)
        rel = d.relative_to(run.path)
        run.write_json(rel / "peek.json", report)
        if report.status != "ok":
            rows.append((report.source_id, report.physical_type, "BROKEN", "-", "-", "-", "-"))
            continue
        if model is None or report.container or report.physical_type == "empty":
            why = "--no-model" if model is None else "container" if report.container else "empty"
            rows.append(
                (report.source_id, report.physical_type, f"(skip: {why})", "-", "-", "-", "-")
            )
            continue
        trace = IdentifyTrace()
        try:
            ident = identify_report(report, model, model_name, taxonomy, trace)
        except Exception as exc:
            if cfg.strict:
                raise
            broken.append((report.source_id, "identify", describe(exc)))
            rows.append((report.source_id, report.physical_type, "BROKEN", "-", "-", "-", "-"))
            ident = None
        for i, req in enumerate(trace.requests):
            run.write_text(rel / f"prompt_{i + 1}.txt", req.prompt)
        for i, resp in enumerate(trace.responses):
            run.log_call(d, trace.requests[i], resp, resp.elapsed_s)
        if trace.errors:
            run.write_json(rel / "errors.json", trace.errors)
        if ident is None:
            continue
        run.write_json(rel / "identify.json", ident)
        cost = sum(r.usage.cost_usd or 0 for r in trace.responses)
        total_cost += cost
        passed = sum(c.passed for c in ident.verification)
        rows.append(
            (
                report.source_id,
                report.physical_type,
                ident.type_id,
                f"{ident.confidence:.2f}",
                f"{ident.verified_confidence:.2f}",
                f"{passed}/{len(ident.verification)}",
                f"{cost:.4f}",
            )
        )
    widths = [max(len(r[i]) for r in rows) for i in range(len(rows[0]))]
    for r in rows:
        print("  ".join(c.ljust(w) for c, w in zip(r, widths, strict=True)))
    print(f"run: {run.path}  (list-price estimate ${total_cost:.4f})")
    _print_broken(broken)
    return 1 if broken else 0


def cmd_not_yet(milestone: str):
    def run(args: argparse.Namespace) -> int:
        print(f"sherlog {args.command}: arrives in milestone {milestone}", file=sys.stderr)
        return 2

    return run


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="sherlog", description="Sherlog harness: peek and identify.")
    p.add_argument("--config", help="path to sherlog.toml (default: harness/sherlog.toml)")
    p.add_argument(
        "--strict", action="store_true", help="stop at the first error with a full traceback"
    )
    sub = p.add_subparsers(dest="command", required=True)

    def common(sp: argparse.ArgumentParser) -> None:
        sp.add_argument("--no-model", action="store_true", help="stage 0 + detectors only")
        sp.add_argument("--redact", action="store_true", help="redact everything sent to a model")

    sp = sub.add_parser("peek", help="PeekReport JSON for files (containers expanded)")
    sp.add_argument("paths", nargs="+")
    sp.add_argument(
        "--no-members",
        dest="members",
        action="store_false",
        help="only top-level files, not container members",
    )
    sp.add_argument("--table", action="store_true", help="summary table instead of JSON")
    sp.add_argument("--out", help="write JSON here instead of stdout")
    common(sp)
    sp.set_defaults(func=cmd_peek)

    sp = sub.add_parser("identify", help="peek + identify files (stage 1a, prompt v0)")
    sp.add_argument("paths", nargs="+")
    sp.add_argument("--directive", default="", help="accepted but never shown to identify")
    sp.add_argument("--model", help="override [model] identify_model (e.g. sonnet, opus)")
    sp.add_argument("--runs", default=str(HARNESS_ROOT / "runs"), help="run directory root")
    common(sp)
    sp.set_defaults(func=cmd_identify)

    sp = sub.add_parser("run", help="manifest + both stages for a folder (M5)")
    sp.add_argument("paths", nargs="+")
    sp.add_argument("--directive", default="")
    common(sp)
    sp.set_defaults(func=cmd_not_yet("M5"))

    sp = sub.add_parser("eval", help="scoreboard")
    sp.add_argument("stage", choices=["peek", "identify"])
    sp.add_argument("--cases", help="case file (default: evals/<stage>_cases.yaml)")
    sp.add_argument("--samples", help="samples root (default: from the case file)")
    common(sp)
    sp.set_defaults(func=cmd_eval)

    sp = sub.add_parser("trace-check", help="send one fake-model call through LangSmith tracing")
    sp.add_argument(
        "path",
        nargs="?",
        default=str(HARNESS_ROOT.parent / "samples/edge-cases/eol-crlf.log"),
        help="file whose peek becomes the prompt (default: a synthetic edge case)",
    )
    sp.add_argument("--runs", default="runs", help="run directory root")
    sp.set_defaults(func=cmd_trace_check)

    sp = sub.add_parser("confirm", help="store a user override (M3)")
    sp.add_argument("run")
    sp.add_argument("source_id")
    sp.add_argument("--type", dest="type_id", required=True)
    sp.add_argument("--answer", action="append", default=[])
    sp.set_defaults(func=cmd_not_yet("M3"))
    return p


def main(argv: list[str] | None = None) -> int:
    from sherlog.llm import tracing

    load_dotenv(PROJECT_ROOT / "local.env")  # git-ignored secrets; real env vars win
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    finally:
        tracing.flush()  # no-op unless a model path turned tracing on


if __name__ == "__main__":
    raise SystemExit(main())
