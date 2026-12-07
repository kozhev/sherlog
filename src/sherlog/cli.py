"""``sherlog peek|identify|run|eval|confirm``."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from sherlog.config import REPO_ROOT, load_config, load_dotenv
from sherlog.models import PeekReport
from sherlog.peek import peek_paths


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
    cases = args.cases or REPO_ROOT / "evals" / "peek_cases.yaml"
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
        print(f"set LANGSMITH_API_KEY in {REPO_ROOT / 'local.env'} (or the environment)")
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


def cmd_ask(args: argparse.Namespace) -> int:
    """New case: directive + files -> identify -> index -> agent -> explanation.
    Follow-up (``--case RUN``): the agent only, on that case's index."""
    from sherlog.llm import tracing
    from sherlog.llm.claude_code import ClaudeCodeModel
    from sherlog.runs import RunDir

    if bool(args.paths) == bool(args.case):
        raise SystemExit("sherlog ask: give either files (a new case) or --case RUN (a follow-up)")
    cfg = _config(args)
    m = cfg.model
    case_dir = _case_dir(args.case, args.runs) if args.case else None
    run = RunDir(case_dir / "asks" if case_dir else args.runs)
    case_id = case_dir.name if case_dir else run.run_id
    print(f"run {run.run_id}  ({run.path})")
    print(f"directive: {args.directive}")
    run.write_text("directive.txt", args.directive + "\n")
    base = ClaudeCodeModel(None, m.max_budget_usd_per_call, m.timeout_s, m.effort)
    status = tracing.configure(cfg.tracing)
    print(
        f"model: identify={m.identify_model} agent={args.model or m.agent_model} "
        f"via claude-code | tracing: {status.reason}"
    )
    model = tracing.maybe_traced(base, cfg.tracing, run_id=case_id)  # one thread per case

    if case_dir:
        case = (case_dir / "index" / "agent_case.txt").read_text()
        db_path = case_dir / "index" / "index.duckdb"
        case_md = [f"Follow-up question on case `{case_id}` (its files and index are reused)."]
        identify_cost, earlier = 0.0, _earlier(case_dir)
    else:
        made = _new_case(args, cfg, run, model)
        if made is None:
            return 1
        case, db_path, case_md, identify_cost = made
        earlier = ""
    return _answer(args, cfg, run, model, case, db_path, case_md, identify_cost, earlier)


def _new_case(args, cfg, run, model):
    """peek -> identify -> questions -> index. Returns (case text, db, report lines, cost),
    or None when a file could not be read."""
    from sherlog.agent.loop import case_text
    from sherlog.agent.report import case_sections
    from sherlog.identify.agent import IdentifyTrace, cache_key, identify_report
    from sherlog.index.build import build_index
    from sherlog.models import Identification
    from sherlog.taxonomy import load_taxonomy

    m = cfg.model
    reports = peek_paths(args.paths, cfg)
    broken = _broken(reports)
    if broken:
        _print_broken(broken)
        return None
    taxonomy = load_taxonomy()
    cache = Path(args.runs) / ".cache" / "identify"
    idents, identify_cost = {}, 0.0
    for r in reports:
        rel = run.source_dir(r.source_id).relative_to(run.path)
        run.write_json(rel / "peek.json", r)
        if r.depth or r.container or r.physical_type == "empty":
            continue
        cached = cache / f"{cache_key(r, m.identify_model, taxonomy)}.json"
        if cached.is_file():
            ident = Identification.model_validate_json(cached.read_text())
            ident = ident.model_copy(update={"source_id": r.source_id})
            how = f"cached {cached.name[:12]}"
        else:
            trace = IdentifyTrace()
            ident = identify_report(r, model, m.identify_model, taxonomy, trace)
            identify_cost += sum(x.usage.cost_usd or 0 for x in trace.responses)
            for req, resp in zip(trace.requests, trace.responses, strict=False):
                run.log_call(run.path / rel, req, resp, resp.elapsed_s)
            cached.parent.mkdir(parents=True, exist_ok=True)
            cached.write_text(ident.model_dump_json(indent=2))
            how = "model"
        idents[r.source_id] = ident
        run.write_json(rel / "identify.json", ident)
        print(
            f"identify: {r.filename} -> {ident.type_id} ({ident.type_label}), "
            f"confidence {ident.verified_confidence:.2f} ({how})"
        )

    # Questions from identify go to the user before anything depends on them.
    given = list(args.answer)
    answers: list[tuple[str, str, str]] = []
    for sid, ident in idents.items():
        for q in ident.questions_for_user:
            if given:
                a = given.pop(0)
            elif sys.stdin.isatty():
                a = input(f"\nquestion about {Path(sid).name}: {q}\nyour answer: ").strip()
            else:
                a = "(not answered: treat as unknown)"
            print(f"question: {q}\n  answer: {a}")
            answers.append((sid, q, a))

    settings = _time_settings(args, reports, idents)
    index = build_index(reports, idents, run.path / "index", cfg, settings)
    catalog = index.catalog()
    run.write_json("index/catalog.json", catalog)
    print(f"index: {len(index.tables)} table(s), {len(index.skipped)} source(s) not indexed")

    context = "\n".join(
        f"- {sid}: {i.type_label} ({i.type_id})" for sid, i in idents.items()
    ) + "".join(f"\n- user answered about {Path(s).name}: {q} -> {a}" for s, q, a in answers)
    context += "".join(
        f"\n- {Path(s).name}: {need} not known, so its ts column is empty"
        for s, need in index.needs
    )
    case = case_text(context, catalog)
    run.write_text("index/agent_case.txt", case)  # follow-ups reuse these exact bytes
    return case, index.db_path, case_sections(reports, idents, answers, index), identify_cost


def _case_dir(case: str, runs: str) -> Path:
    """``--case``: a run id under ``--runs`` or a run folder path."""
    d = Path(case) if Path(case).is_dir() else Path(runs) / case
    if not (d / "index" / "agent_case.txt").is_file():
        raise SystemExit(f"sherlog ask --case: {d} is not a case folder (no index/agent_case.txt)")
    return d


def _earlier(case_dir: Path, answer_chars: int = 1500) -> str:
    """The case's earlier questions and answers, oldest first (not their steps)."""
    out = []
    for d in [case_dir, *sorted((case_dir / "asks").glob("*"))]:
        q, a = d / "directive.txt", d / "agent" / "answer.json"
        if q.is_file() and a.is_file():
            answer = (json.loads(a.read_text())["answer"] or {}).get("explanation", "")
            out.append(f"Q: {q.read_text().strip()}\nA: {answer[:answer_chars]}")
    return "\n\n".join(out)


def _answer(args, cfg, run, model, case, db_path, case_md, identify_cost, earlier) -> int:
    """The agent loop on one case, then the record of it."""
    from sherlog.agent.loop import run_agent
    from sherlog.agent.query import QueryTool
    from sherlog.agent.report import render

    m = cfg.model
    tool = QueryTool(str(db_path))
    agent_model = args.model or m.agent_model
    try:
        agent = run_agent(
            args.directive,
            case,
            tool,
            model,
            agent_model,
            run.run_id,
            args.max_steps or m.agent_max_steps,
            args.budget_usd or m.agent_budget_usd,
            earlier,
        )
    finally:
        tool.close()
    for req, resp in zip(agent.requests, agent.responses, strict=False):
        run.log_call(run.path / "agent", req, resp, resp.elapsed_s)
    for s in agent.steps:
        print(f"step {s.n}: {s.thought}")
        if s.sql:
            print(f"  sql: {' '.join(s.sql.split())[:160]}")
            print(f"  -> {(s.result or '').splitlines()[-1] if s.result else ''}")
    run.write_json("agent/steps.json", [s.__dict__ for s in agent.steps])
    run.write_json(
        "agent/answer.json",
        {
            "answer": agent.answer.model_dump() if agent.answer else None,
            "checked_findings": [c.__dict__ for c in agent.checked],
            "forced": agent.forced,
            "cost_usd": agent.cost_usd,
        },
    )
    md = render(run.run_id, args.directive, case_md, agent, agent_model, identify_cost)
    path = run.write_text("conversation.md", md)
    a = agent.answer
    print("\n" + "=" * 78 + "\nANSWER\n" + "=" * 78)
    print(a.explanation.strip())
    print("\nfindings checked by code:")
    for c in agent.checked:
        print(f"  [{c.status.upper()}] {c.claim}")
    cached = sum(r.usage.cache_read_tokens or 0 for r in agent.responses)
    sent = sum(r.usage.input_tokens or 0 for r in agent.responses)
    print(
        f"\nagent cost ${agent.cost_usd:.4f} (list-price estimate), "
        f"{cached:,} of {sent:,} input tokens from the prompt cache"
    )
    print(f"conversation: {path}\nrun folder:   {run.path}")
    print(f"follow-up:    sherlog ask --case {args.case or run.run_id} --directive ...")
    return 0


def _time_settings(args: argparse.Namespace, reports, idents):
    """Facts the files do not state (year, day/month order): from flags, else asked once
    when the parser finds them missing, else left unknown (times stay empty, not guessed)."""
    from sherlog.parse import Settings, parse_source

    order = {"day-first": "day_first", "month-first": "month_first"}.get(args.date_order or "")
    settings = Settings(year=args.year, date_order=order, tz=args.tz)
    for r in reports:
        ident = idents.get(r.source_id)
        if not r.is_text or r.depth or (ident and ident.record_shape in ("csv", "tsv_with_header")):
            continue
        needs = parse_source(
            Path(r.source_id), ident.type_id if ident else "", r.encoding, settings
        ).needs
        for need in needs:
            if need == "year" and settings.year is None and sys.stdin.isatty():
                a = input(f"\n{r.filename}: its times have no year. Which year? (empty = unknown) ")
                settings.year = int(a) if a.strip().isdigit() else None
            if need == "date_order" and settings.date_order is None and sys.stdin.isatty():
                a = input(f"\n{r.filename}: is 03/11 the 3rd of November (d) or March 11 (m)? ")
                settings.date_order = {"d": "day_first", "m": "month_first"}.get(a.strip()[:1])
    print(f"time facts: year={settings.year} date_order={settings.date_order} tz={settings.tz}")
    return settings


def cmd_not_yet(milestone: str):
    def run(args: argparse.Namespace) -> int:
        print(f"sherlog {args.command}: arrives in milestone {milestone}", file=sys.stderr)
        return 2

    return run


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="sherlog", description="Sherlog: answer a directive about evidence files."
    )
    p.add_argument("--config", help="path to sherlog.toml (default: the repository's)")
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
    sp.add_argument("--runs", default=str(REPO_ROOT / "runs"), help="run directory root")
    common(sp)
    sp.set_defaults(func=cmd_identify)

    sp = sub.add_parser("run", help="manifest + both stages for a folder (M5)")
    sp.add_argument("paths", nargs="+")
    sp.add_argument("--directive", default="")
    common(sp)
    sp.set_defaults(func=cmd_not_yet("M5"))

    sp = sub.add_parser("ask", help="directive + files -> identify, index, agent, answer")
    sp.add_argument("paths", nargs="*", help="evidence files (a new case)")
    sp.add_argument("--case", help="run id or folder of an earlier ask: follow-up on its index")
    sp.add_argument("--directive", required=True)
    sp.add_argument(
        "--answer",
        action="append",
        default=[],
        help="answer to identify's questions, in order (else asked interactively)",
    )
    sp.add_argument("--model", help="agent model (default [model] agent_model)")
    sp.add_argument("--max-steps", type=int, help="agent step budget")
    sp.add_argument("--budget-usd", type=float, help="agent cost budget (list-price estimate)")
    sp.add_argument("--year", type=int, help="year of log times that do not state one")
    sp.add_argument(
        "--date-order",
        choices=["day-first", "month-first"],
        help="how to read dates like 03/11 when the file cannot tell",
    )
    sp.add_argument("--tz", help='timezone of times that state none, e.g. "+02:00" or "UTC"')
    sp.add_argument("--runs", default=str(REPO_ROOT / "runs"), help="run directory root")
    sp.set_defaults(func=cmd_ask)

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
        default=str(REPO_ROOT / "samples/edge-cases/eol-crlf.log"),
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

    load_dotenv(REPO_ROOT / "local.env")  # git-ignored secrets; real env vars win
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    finally:
        tracing.flush()  # no-op unless a model path turned tracing on


if __name__ == "__main__":
    raise SystemExit(main())
