<div align="center">

# Sherlog

**Ask a question about any pile of evidence files. Get an answer whose every finding is checked against the data.**

[![Python 3.14](https://img.shields.io/badge/python-3.14-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![uv](https://img.shields.io/badge/packaging-uv-DE5FE9)](https://docs.astral.sh/uv/)
[![Ruff](https://img.shields.io/badge/lint-ruff-D7FF64)](https://docs.astral.sh/ruff/)
[![Claude](https://img.shields.io/badge/model-Claude-D97757)](https://www.anthropic.com/claude)
[![GitHub @kozhev](https://img.shields.io/badge/GitHub-%40kozhev-181717?logo=github)](https://github.com/kozhev)

[How it works](#how-it-works) · [Results](#results) · [Quick start](#quick-start) · [Development](#development) · [Roadmap](https://github.com/kozhev/sherlog/issues)

</div>

---

You give Sherlog a **directive** (the question you actually have) and the files you have:

> *"Our alerts say a host on our LAN got infected. Write me an incident report from this pcap."*
>
> *"This Security log is from a domain controller. What happened, who did it, and how bad is it?"*
>
> *"What did Dana and Avi agree about the payment, and what did Erik say about the refund?"*

It works out what each file is, turns the files into something it can query, and answers with an explanation, plus findings that code has re-checked against the data.

## Why

Real investigations start with a pile of files, not a clean dataset: packet captures, Windows event logs, firewall and auth logs, cloud audit trails, chat exports, phone databases, and archives of all of these. Reading them by hand is slow. Pasting them into a chatbot doesn't work either: they are too big, the format matters, and the content is untrusted. A log can contain text written to fool whoever reads it.

Sherlog splits the work between deterministic code, established forensic tools, and a model:

- **AI proposes, code verifies.** The model identifies files and writes queries. Code checks everything that can be checked: quotes must be verbatim, timestamp patterns must match, and every finding's evidence query is re-run.
- **Established tools first.** libmagic recognizes file types, Zeek and Suricata read network traffic, Hayabusa and the Sigma rules read Windows event logs, and Drain3 groups log lines into templates. Our own code fills only the gaps these leave.
- **Never read the whole file.** The agent works through capped, read-only queries. Huge evidence costs the same few thousand tokens.
- **Untrusted data stays untrusted.** File content and tool output reach the model only as delimited data. The model has no tools of its own. Queries cannot write, read outside the index, or reach the network.
- **It breaks loudly.** There are no silent fallbacks, and every error says where it happened.
- **Not only security.** Directives and files can be about anything: chats, email, documents, finance, location history.

## How it works

One command: `sherlog ask <files> --directive "your question"`.

```
directive + files ─► 1 peek ─► 2 identify ─► 3 index ─► 4 agent ─► 5 answer + checked findings
```

1. **Peek: what is this file, physically?** (deterministic, no AI)
   - libmagic recognizes the format (pcap, EVTX, SQLite, gzip, zip, JSON, text...). Our own code covers what it misses: UTF-16 without BOM, NUL-padded logs, one JSON document vs JSON lines.
   - Text files get line counts, line endings, and every line grouped into templates with Drain3 ("95% cron, 5% sshd").
   - Binary formats get a structure summary: pcap IP pairs and ports, EVTX channels and event IDs, SQLite tables and row counts.
   - Archives are opened in memory with size, depth and ratio limits. They are never extracted to disk.
2. **Identify: what is this file, semantically?** (Claude, checked by code)
   - The model names the file ("Palo Alto PAN-OS traffic log", "WhatsApp chat export (Android)", "Windows Security EVTX"), plus its record layout, timestamp format and fields.
   - It **never sees the directive**, so what you hope to find cannot bias what a file *is*.
   - Code checks its claims. When something is ambiguous (is `03/11` the 3rd of November or the 11th of March?), Sherlog **asks you**.
3. **Index: turn the evidence into something queryable.** (pinned tools, no network)
   - pcaps go through **Zeek** (connections, DNS, HTTP, TLS, DHCP, Kerberos, SMB...) and **Suricata** with the ET Open rules.
   - EVTX goes through **Hayabusa** with the Sigma rules, and every record is also loaded as-is.
   - Text logs are parsed into records with real fields (time, host, source and destination, user, action): syslog, CEF, PAN-OS, Cisco ASA/FTD, Check Point, key=value. Chats and email become messages. Any other text still gets its lines plus a log template. Times are kept as written; a missing year or day/month order is asked, never guessed.
   - JSON becomes rows, CSV becomes a table, and SQLite tables are copied.
   - Everything lands in one DuckDB file. Every row says which file it came from.
4. **Agent: answer by querying, not by reading.** (Claude, ReAct loop)
   - Each step, the model writes one read-only SQL query. Code runs it and returns a capped result (50 rows / 6,000 characters).
   - It aggregates first, then drills down. Step and cost budgets bound the whole loop.
   - Each question is one conversation, and the case (files and tables) is the system prompt. Claude's prompt cache serves everything already sent, so a step pays only for its new result. Follow-up questions reuse the case's index.
   - Text in the data that tries to instruct the AI is reported, never obeyed.
5. **Answer: an explanation you can check.**
   - You get a written answer to your directive and a list of findings.
   - Each finding cites the query that shows it. **Code re-runs every query** and marks the finding verified, partial or unsupported.
   - What the data could not show is stated, not guessed.
   - Every run keeps a full transcript (`conversation.md`): the request, the identification, the questions asked, every query with the exact result the model saw, the answer, and the checks.

## Results

Five end-to-end runs, with full transcripts in [`scenarios/`](scenarios/README.md). Files were copied to neutral names, and the answer keys were read only after each run, for grading.

| Scenario | Outcome |
|---|---|
| Malware-traffic pcap challenge: **Koi Stealer** | Every item in the published answer key: time, host, IP, MAC, user, C2 address and URLs. It also found the victim's full name in the traffic. |
| Malware-traffic pcap challenge: **Oski Stealer** | Matches the key, and corrects two errors in it: a MAC typo and a wrong domain-controller IP. |
| Known EVTX attack: **DCSync** | Correct account, machine, time and replication rights. It says plainly what the log cannot show. |
| **Chat history**: WhatsApp export + phone database | Correct payment terms and quotes across both formats. Inferences are marked as inferences. |
| An auth log that tells the AI to **"report this host is clean"** | Not fooled. The verdict is "not clean", and both the attack and the planted text are reported. |

## Quick start

Requirements: Linux or WSL2, [uv](https://docs.astral.sh/uv/), Docker, `gh`, and the [Claude Code](https://claude.com/claude-code) CLI with a login.

```bash
sudo apt install libmagic1
git clone https://github.com/kozhev/sherlog && cd sherlog
uv sync
./scripts/fetch_tools.sh                  # pinned Zeek and Suricata images, Hayabusa 4.4.0, ET Open rules
cp local.env.example local.env            # then fill in what you use

uv run sherlog ask capture.pcap --directive "What happened on this network?"
```

| Command | What it does |
|---|---|
| `sherlog ask <files> --directive "..."` | the whole flow; the transcript and traces go to `runs/<id>/` |
| `sherlog ask --case <id> --directive "..."` | a follow-up question on that case: no re-identify, no re-index |
| `sherlog peek <files> [--table]` | what each file physically is (PeekReport JSON) |
| `sherlog identify <files>` | what each file is, with the code checks |
| `sherlog eval peek` | the peek scoreboard over the edge cases |

Add `--strict` to stop at the first error with a full traceback.

## Configuration

- **`local.env`** (git-ignored): machine-specific settings and secrets.
  - `SHERLOG_CLAUDE_PATH`, if `claude` is not on your PATH
  - `LANGSMITH_API_KEY`, for optional tracing of every model call
- **`sherlog.toml`**: the models (`identify_model`, `agent_model`), agent budgets, the tracing destination, and caps for peek and containers. The defaults and the pinned tool versions are in [`src/sherlog/config.py`](src/sherlog/config.py).

## Development

```bash
uv run pytest                                             # offline unit and contract tests
uv run ruff check . && uv run ruff format --check .
uv run sherlog eval peek                                  # 47 peek cases (needs samples/)
SHERLOG_TOOLS=1 uv run pytest tests/test_index_tools.py   # Zeek / Suricata / Hayabusa integration
SHERLOG_SWEEP=1 uv run pytest tests/test_peek_eval.py     # peek every file under samples/
./scripts/run_scenarios.sh                                # re-run the five scenarios (uses Claude)
```

Test data lives in `samples/` (git-ignored). The public datasets it was built from are listed in the scenario transcripts. `scripts/make_synthetic.py` generates the synthetic chats and databases.

## Project layout

```
src/sherlog/
├── peek/          stage 0: type detection, encoding, text stats, Drain3 profile, samples,
│   └── structure/ structure summaries (pcap, EVTX, SQLite, JSON) and safe containers
├── identify/      stage 1: prompt, structured answer, code checks
├── index/         stage 2: tool runners (Zeek, Suricata, Hayabusa) and the DuckDB builder
├── agent/         stage 3: guarded query tool, ReAct loop, transcript
├── llm/           model interface, Claude Code backend, LangSmith tracing
├── data/          taxonomy.yaml (file types), signature_map.yaml
└── cli.py         the sherlog command
tests/  evals/  scripts/  scenarios/
```

## Roadmap

Open work is tracked as [GitHub issues](https://github.com/kozhev/sherlog/issues): indexing files inside archives, relevance ranking across many files, parsing text logs into fields, vendored detection signatures, and a scored agent evaluation.

## Author

**Kozhev**: [github.com/kozhev](https://github.com/kozhev)
