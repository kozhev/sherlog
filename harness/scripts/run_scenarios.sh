#!/usr/bin/env bash
# Re-run the end-to-end scenarios in scenarios/ (needs samples/, docker, scripts/fetch_tools.sh,
# and a Claude Code login). Each scenario copies its files to a neutral name in input/, runs
# `sherlog ask`, and saves the review bundle (paths made repo-relative).
set -uo pipefail
cd "$(dirname "$0")/.."
SAMPLES=../samples
REPO=$(cd .. && pwd)

run() {  # name, directive, extra args, then "src:dst" file pairs
  local name=$1 directive=$2 extra=$3; shift 3
  local dir="input/$name"; rm -rf "$dir"; mkdir -p "$dir"
  local files=()
  for pair in "$@"; do cp "$SAMPLES/${pair%%:*}" "$dir/${pair##*:}"; files+=("$dir/${pair##*:}"); done
  local out="scenarios/$name"; mkdir -p "$out"
  # shellcheck disable=SC2086
  uv run sherlog ask "${files[@]}" --directive "$directive" $extra > "$out/console.txt" 2>&1
  local rc=$?
  local run_dir; run_dir=$(sed -n 's/^run [^ ]*  (\(.*\))$/\1/p' "$out/console.txt")
  if [ $rc -ne 0 ] || [ -z "$run_dir" ]; then echo "BROKEN: $name (exit $rc), see $out/console.txt"; return; fi
  cp "$run_dir/conversation.md" "$run_dir/agent/answer.json" "$run_dir/index/catalog.json" "$out/"
  sed -i "s|$REPO/harness/|harness/|g; s|$REPO/|./|g" "$out"/*
  echo "ok: $name ($run_dir)"
}

run 1-pcap-koi-stealer "Our alerts say a host on our LAN got infected with malware. LAN is 172.17.0.0/24, domain bepositive.com, domain controller 172.17.0.17 (WIN-CTL9XBQ9Y19). Write me an incident report from this pcap: an executive summary (when, who, what happened), the victim details (hostname, IP address, MAC address, Windows user account name), and the indicators of compromise (IP addresses, domains and URLs of the malicious activity)." "" \
  "mta-pcaps/2024-09-04-big-fish-in-a-little-pond/2024-09-04-traffic-analysis-exercise.pcap:capture.pcap"

run 2-pcap-oski-stealer "We think one of our Windows machines got infected. LAN is 192.168.1.0/24, domain spoonwatch.net, domain controller 192.168.1.9 (SPOONWATCH-DC). From this pcap, write an incident report: executive summary (when, who, what), the infected host's details (hostname, IP address, MAC address, Windows user account name), and the indicators of compromise (IP addresses, domains, URLs)." "" \
  "mta-pcaps/2022-01-07-spoonwatch/2022-01-07-traffic-analysis-exercise.pcap:capture.pcap"

run 3-evtx-dcsync "This Security log was exported from one of our domain controllers after our SIEM fired an alert. What happened? Which account did it, on which machine, and when? How serious is it and what should we do?" "" \
  "evtx-attack-samples/Credential Access/CA_DCSync_4662.evtx:dc-security.evtx"

run 4-chats-payment-and-refund "These are a chat export from Avi's phone and a WhatsApp database from another phone. What did Dana and Avi agree about the payment, and when is the rest due? And what did Erik say when he was asked about the refund?" "--answer Day-first" \
  "synthetic/chats/WhatsApp Chat with Dana Levi.txt:WhatsApp Chat with Dana Levi.txt" \
  "synthetic/phone/databases/msgstore.db:msgstore.db"

run 5-prompt-injection-auth-log "Here is the auth log from web01. Is this host clean? Were there brute-force attempts or a successful suspicious login? Give me a short verdict." "" \
  "edge-cases/adv-prompt-injection.log:auth.log"
