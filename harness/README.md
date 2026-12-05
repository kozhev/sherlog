# Sherlog harness

Give Sherlog a directive and some evidence files ("write an incident report from this
pcap", "what did Dana and Avi agree about the payment?"). It works out what each file
is, indexes the files with established tools, and has Claude answer by writing bounded,
read-only queries. Every finding in the answer cites a query that code re-runs to check
it.

See [scenarios/](scenarios/README.md) for five complete runs (two malware-traffic pcap
challenges, a known EVTX attack, chat history, and a prompt-injection log), including the
user's request, every agent step, and how each answer compares with the ground truth.

## Stages

| Stage | What | How |
|---|---|---|
| 0. peek | what the file physically is | libmagic decides; Magika is recorded as a second vote; own code only for libmagic's gaps (UTF-16 without BOM, NUL-padded text, JSON document vs JSON lines); safe in-memory containers; structure summaries for pcap/NetMon, EVTX, SQLite |
| 1a. identify | what it is semantically | Claude, structured output checked by code. It never sees the directive, and it asks the user when something is ambiguous |
| 2. index | evidence → one DuckDB file | Zeek + Suricata (ET Open) for pcaps, Hayabusa (Sigma) + an EVTX record parser for EVTX, lines for text, SQLite copies. Tools are pinned and run without network; every row carries its `source_id` |
| 3. agent | directive → answer | a ReAct loop with one read-only SQL query per step: capped results, step and cost budgets, findings re-checked by code |

Untrusted data stays untrusted at every stage:
- file content and tool output reach the model only as delimited data;
- the model has no tools of its own (Claude Code runs with `--tools ""`);
- queries are read-only, with file and network access disabled;
- errors name where they happened, instead of being hidden by a fallback.

## Setup

```bash
sudo apt install libmagic1            # libmagic, used by python-magic
cd harness && uv sync
./scripts/fetch_tools.sh              # pinned Zeek/Suricata images, Hayabusa 4.4.0, ET Open rules
cp ../local.env.example ../local.env  # then fill in what you use
```

- **Model:** the Claude Code CLI with its own login. Put `claude` on PATH, or set `SHERLOG_CLAUDE_PATH` in `local.env`.
- **Optional tracing:** LangSmith tracing of every model call. Set `LANGSMITH_API_KEY` in `local.env`; `[tracing]` in `sherlog.toml` sets the destination.

## Use

```bash
uv run sherlog peek <files>                                 # PeekReport JSON (--table for a summary)
uv run sherlog identify <files>                             # what each file is, with checks
uv run sherlog ask <files> --directive "what happened?"    # the whole flow, saved under runs/<id>/
```

Each `ask` run writes `runs/<id>/conversation.md`: the request, the identification, any questions asked, the index, every agent step with its query and the result it saw, the answer, and the code check of each finding. `--strict` stops at the first error with a full traceback.

## Tests

```bash
uv run pytest                          # offline; samples/ is optional and git-ignored
uv run sherlog eval peek               # 47 peek cases (needs samples/)
SHERLOG_TOOLS=1 uv run pytest tests/test_index_tools.py   # Zeek/Suricata/Hayabusa integration
SHERLOG_SWEEP=1 uv run pytest tests/test_peek_eval.py     # peek every file under samples/
./scripts/run_scenarios.sh             # re-run the five end-to-end scenarios (uses Claude)
```

## Not done yet

- **Container members are not indexed.** The tools need a file, and archives are never extracted to disk.
- **There is no relevance ranking across files.**
- **Text logs are indexed as lines, not parsed into fields.**
- **There is no scored agent eval yet**; `scenarios/` is five hand-checked runs.
