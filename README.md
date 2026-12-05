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

```
directive + files
      │
      ▼
 0. peek       what each file physically is: type, encoding, lines, structure (no AI, deterministic)
 1. identify   what each file is semantically: "Palo Alto PAN-OS traffic log", "WhatsApp export"
               (AI, checked by code; never sees the directive; asks you when something is ambiguous)
 2. index      Zeek + Suricata for pcaps, Hayabusa + a record parser for EVTX, lines for text,
               table copies for SQLite: one DuckDB file, every row traceable to its source
 3. agent      a ReAct loop that writes one bounded SQL query per step, then answers
      │
      ▼
 explanation + findings re-checked by code + the full transcript of how it got there
```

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
