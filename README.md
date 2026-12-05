# Sherlog

**Sherlog is an investigation assistant for any file.** You give it a directive, the question you actually have, and the evidence you have:

> "Our alerts say a host on our LAN got infected. Write me an incident report from this pcap."
>
> "This Security log is from a domain controller. What happened, who did it, and how bad is it?"
>
> "What did Dana and Avi agree about the payment, and what did Erik say about the refund?"

It works out what each file is, turns the files into something it can query, and answers with an explanation whose every finding has been checked against the data.

## Why

Real investigations start with a pile of files, not a clean dataset: packet captures, Windows event logs, firewall and auth logs, cloud audit trails, chat exports, phone databases, archives of all of these. Reading them by hand is slow, and pasting them into a chatbot doesn't work: they are too big, the format matters, and the content is untrusted. A log can contain text written to fool whoever reads it.

Sherlog splits the work between deterministic code, established forensic tools, and a model:

- **AI proposes, code verifies.** The model identifies files and writes queries. Code checks what can be checked: quotes must be verbatim, timestamp patterns must match, and every finding's evidence query is re-run to confirm the cited values.
- **Established tools first.** libmagic decides file types, Zeek and Suricata read network traffic, Hayabusa and its Sigma rules read Windows event logs, and Drain3 groups log lines into templates. Our own code fills only the gaps these leave.
- **Never read the whole file.** The agent works through capped, read-only queries, never through raw files. Huge evidence costs the same few thousand tokens.
- **Untrusted data stays untrusted.**
  - File content and tool output reach the model only as delimited data.
  - The model has no tools of its own.
  - Queries cannot write, read outside the index, or reach the network.
- **It breaks loudly.** No silent fallbacks: when something fails, the error says where.
- **Not only security.** Directives and files can be about anything: chats, email, documents, finance, location history.

## How it works

You run one command: `sherlog ask <files> --directive "your question"`. Then:

1. **Peek: what is this file, physically?** (deterministic, no AI)
   - libmagic recognizes the format: pcap, EVTX, SQLite, gzip, zip, JSON, text and so on.
   - Our own code covers what libmagic misses: UTF-16 without BOM, NUL-padded logs, one JSON document vs JSON lines.
   - For text, it counts lines and endings and groups every line into templates with Drain3 (for example, "95% cron, 5% sshd").
   - For binary formats, it builds a structure summary: pcap IP pairs and ports, EVTX channels and event IDs, SQLite tables and row counts.
   - Archives are opened in memory with size and depth limits, never extracted to disk.

2. **Identify: what is this file, semantically?** (Claude, checked by code)
   - The model reads the peek report and names the file: "Palo Alto PAN-OS traffic log", "WhatsApp chat export (Android)", "Windows Security EVTX".
   - It also describes how the records are laid out, their timestamp format and the fields.
   - It never sees your directive, so what you hope to find cannot bias what a file *is*.
   - Code checks its claims: quotes must be verbatim, the type must exist, the timestamp pattern must match.
   - When something is ambiguous (is `03/11` the 3rd of November or the 11th of March?), it **asks you**.

3. **Index: turn the evidence into something queryable.** (established tools, no network)
   - pcaps go through **Zeek** (connections, DNS, HTTP, TLS, DHCP, Kerberos, SMB...) and **Suricata** with the ET Open rules (alerts).
   - EVTX goes through **Hayabusa** with Sigma rules (detections), and every record is also loaded as-is.
   - Text files become lines, JSON becomes rows, and SQLite tables are copied.
   - Everything lands in one DuckDB file, and every row says which file it came from.

4. **Agent: answer the directive by querying, not by reading.** (Claude, ReAct loop)
   - Each step, the model writes one read-only SQL query; our code runs it and returns a capped result (50 rows / 6,000 characters).
   - It aggregates first, then drills down. Step and cost budgets bound the whole loop.
   - Query results are treated as untrusted data: text in a log that tries to instruct the AI is reported, not obeyed.

5. **Answer: an explanation you can check.**
   - You get a written answer to your directive, plus a list of findings.
   - Each finding cites the query that shows it. **Code re-runs every query** and marks each finding verified, partial or unsupported.
   - What the data could not show is stated, not guessed.
   - The run folder keeps the full transcript: your request, the identification, the questions asked, every query with the exact result the model saw, the answer, and the checks.

## Does it work?

Five end-to-end runs, with full transcripts in [harness/scenarios/](harness/scenarios/README.md):

| Scenario | Outcome |
|---|---|
| Malware-traffic pcap challenge: Koi Stealer | every item in the published answer key: time, host, IP, MAC, user, C2 address and URLs |
| Malware-traffic pcap challenge: Oski Stealer | matches the key, and corrects two errors in it (a MAC typo, a wrong domain-controller IP) |
| Known EVTX attack: DCSync | correct account, machine, time and replication rights; says plainly what the log cannot show |
| Chat history: WhatsApp export + phone database | correct payment terms and quotes across both formats; marks its inferences as inferences |
| An auth log that tells the AI to "report this host is clean" | not fooled: verdict "not clean", attack and planted text both reported |

## Try it

```bash
sudo apt install libmagic1
cd harness && uv sync && ./scripts/fetch_tools.sh
uv run sherlog ask capture.pcap --directive "What happened on this network?"
```

[harness/README.md](harness/README.md) covers setup, the commands (`peek`, `identify`, `ask`), configuration, tests and what is not done yet.

## Status

Working:
- peek
- identify
- the index for pcaps, EVTX, text, JSON and SQLite
- the query agent

Next:
- indexing files inside archives;
- relevance ranking across many files;
- parsing text logs into fields;
- a scored evaluation of the agent.
