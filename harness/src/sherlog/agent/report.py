"""Human-readable record of one ``sherlog ask`` run (conversation.md) for review."""

from __future__ import annotations

from sherlog.agent.loop import AgentRun
from sherlog.index.build import IndexResult
from sherlog.models import Identification, PeekReport

STATUS_MARK = {"verified": "VERIFIED", "partial": "PARTIAL", "unsupported": "UNSUPPORTED"}


def render(
    run_id: str,
    directive: str,
    reports: list[PeekReport],
    idents: dict[str, Identification],
    answers: list[tuple[str, str, str]],
    index: IndexResult,
    agent: AgentRun,
    model_name: str,
    identify_cost: float,
) -> str:
    out: list[str] = [f"# Sherlog ask: run `{run_id}`", ""]
    out += ["## 1. The user's request", "", f"> {directive}", ""]
    out += ["Files given:", ""]
    for r in reports:
        if r.depth == 0:
            out.append(f"- `{r.source_id}` ({r.size_bytes:,} bytes, {r.physical_type})")
    out += ["", "## 2. What each file is (identify, before the directive is used)", ""]
    for r in reports:
        i = idents.get(r.source_id)
        if i:
            out.append(
                f"- `{r.filename}` → **{i.type_id}**: {i.type_label} "
                f"(confidence {i.confidence:.2f}, after checks "
                f"{i.verified_confidence:.2f})"
            )
    if answers:
        out += ["", "## 3. Questions asked to the user", ""]
        for source, q, a in answers:
            out.append(f"- `{source}`: {q}\n  - **answer:** {a}")
    out += ["", "## 4. Index built from the files", ""]
    out += ["| table | rows | produced by |", "|---|---:|---|"]
    for t in index.tables:
        out.append(f"| `{t.name}` | {t.rows:,} | {t.produced_by} |")
    if index.skipped:
        out += ["", "Not indexed:"] + [f"- `{s}`: {why}" for s, why in index.skipped]
    if index.tool_versions:
        out += ["", "Tools: " + ", ".join(f"{k}=`{v}`" for k, v in index.tool_versions.items())]
    out += ["", f"## 5. Agent steps ({model_name})", ""]
    for s in agent.steps:
        out.append(f"### Step {s.n}: {s.action}")
        out.append("")
        out.append(f"**Thought:** {s.thought}")
        if s.sql:
            out += [
                "",
                "```sql",
                s.sql.strip(),
                "```",
                "",
                "Result (exactly as the agent saw it):",
                "",
                "```",
                (s.result or "").strip(),
                "```",
            ]
        out.append("")
    a = agent.answer
    if a is None:
        out.append("**No answer.**")
        return "\n".join(out) + "\n"
    out += ["## 6. Answer to the user", ""]
    if agent.forced:
        out += [
            "*(the step or cost budget ran out: the agent was told to answer with what it had)*",
            "",
        ]
    out += [a.explanation.strip(), "", f"Confidence: {a.confidence:.2f}", ""]
    if a.open_questions:
        out += ["Open questions:", ""] + [f"- {q}" for q in a.open_questions] + [""]
    out += [
        "## 7. Findings checked by code",
        "",
        (
            "Each finding's evidence query was re-run on the index; the cited values must "
            "appear in its result."
        ),
        "",
        "| # | finding | check | detail |",
        "|---|---|---|---|",
    ]
    for n, c in enumerate(agent.checked, 1):
        claim = c.claim.replace("|", "\\|")
        out.append(f"| {n} | {claim} | **{STATUS_MARK[c.status]}** | {c.detail} |")
    out += ["", "<details><summary>Evidence queries</summary>", ""]
    for n, c in enumerate(agent.checked, 1):
        out += [
            f"{n}. values: {', '.join(f'`{v}`' for v in c.expected_values)}"
            + (f" (missing: {', '.join(c.missing)})" if c.missing else ""),
            "",
            "```sql",
            c.evidence_sql.strip(),
            "```",
            "",
        ]
    out += [
        "</details>",
        "",
        "## 8. Cost",
        "",
        f"- identify: ${identify_cost:.4f} (list-price estimate)",
        f"- agent: {len(agent.steps)} step(s), ${agent.cost_usd:.4f} (list-price estimate)",
        "",
    ]
    return "\n".join(out) + "\n"
