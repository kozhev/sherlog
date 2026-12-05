"""External analysis tools, run on untrusted input: Zeek, Suricata, Hayabusa.

Each run is pinned (Docker image digest or binary sha256), has no network, mounts the
input read-only, writes only into its own output folder, and has a time limit. A tool
that fails raises ToolError with its exit code and the end of its output: nothing is
silently skipped. ``versions()`` is recorded in the catalog.
"""

from __future__ import annotations

import hashlib
import os
import subprocess
from functools import cache
from pathlib import Path

from sherlog.config import HARNESS_ROOT, ToolsConfig


class ToolError(RuntimeError):
    pass


def _uid() -> str:
    return f"{os.getuid()}:{os.getgid()}"


def _run(cmd: list[str], timeout_s: float, what: str) -> None:
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout_s, check=False)
    except subprocess.TimeoutExpired as exc:
        raise ToolError(f"{what}: timed out after {timeout_s}s") from exc
    if proc.returncode != 0:
        tail = (proc.stderr or proc.stdout)[-800:]
        raise ToolError(f"{what}: exit {proc.returncode}: {tail}")


def _docker(image: str, mounts: list[tuple[Path, str, str]], script: str) -> list[str]:
    cmd = ["docker", "run", "--rm", "--network", "none", "--memory", "4g", "--cpus", "2"]
    for host, guest, mode in mounts:
        cmd += ["-v", f"{host}:{guest}:{mode}"]
    # Tools run as root inside the container (their configs need it); outputs are handed
    # back to the calling user so nothing on the host ends up root-owned.
    return [
        *cmd,
        "--entrypoint",
        "sh",
        image,
        "-c",
        f"{script}; rc=$?; chown -R {_uid()} /out; exit $rc",
    ]


def run_zeek(pcap: Path, out: Path, cfg: ToolsConfig) -> None:
    """Zeek logs as JSON lines (conn, dns, http, ssl, dhcp, kerberos, ntlm, smb, ...)."""
    pcap, out = pcap.resolve(), out.resolve()
    out.mkdir(parents=True, exist_ok=True)
    script = f"cd /out && zeek -C -r /in/{_q(pcap.name)} LogAscii::use_json=T"
    _run(
        _docker(cfg.zeek_image, [(pcap.parent, "/in", "ro"), (out, "/out", "rw")], script),
        cfg.timeout_s,
        f"zeek on {pcap.name}",
    )


def run_suricata(pcap: Path, out: Path, cfg: ToolsConfig) -> None:
    """Suricata with the cached ET Open rules: eve.json (alerts and protocol events)."""
    pcap, out = pcap.resolve(), out.resolve()
    out.mkdir(parents=True, exist_ok=True)
    rules = _rules_dir(cfg)
    script = f"suricata -r /in/{_q(pcap.name)} -l /out -k none > /out/suricata-run.txt 2>&1"
    mounts = [(pcap.parent, "/in", "ro"), (rules, "/var/lib/suricata", "ro"), (out, "/out", "rw")]
    _run(_docker(cfg.suricata_image, mounts, script), cfg.timeout_s, f"suricata on {pcap.name}")


def run_hayabusa(evtx: Path, out_file: Path, cfg: ToolsConfig) -> None:
    """Hayabusa DFIR timeline (bundled Sigma + Hayabusa rules) as JSON lines, UTC times."""
    binary = _hayabusa(cfg)
    evtx, out_file = evtx.resolve(), out_file.resolve()  # it runs from its own folder
    out_file.parent.mkdir(parents=True, exist_ok=True)
    cmd = [
        str(binary),
        "dfir-timeline",
        "-f",
        str(evtx),
        "-o",
        str(out_file),
        "-t",
        "jsonl",
        "-w",
        "-q",
        "-K",
        "-Q",
        "-O",
        "-C",
    ]
    # Hayabusa reads its rules/config relative to its own folder.
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=cfg.timeout_s,
            cwd=binary.parent,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise ToolError(f"hayabusa on {evtx.name}: timed out after {cfg.timeout_s}s") from exc
    if proc.returncode != 0:
        raise ToolError(
            f"hayabusa on {evtx.name}: exit {proc.returncode}: "
            f"{(proc.stderr or proc.stdout)[-800:]}"
        )
    if not out_file.exists():  # no detections: Hayabusa writes no file
        out_file.write_text("")


def _q(name: str) -> str:
    return "'" + name.replace("'", "'\\''") + "'"


def _rules_dir(cfg: ToolsConfig) -> Path:
    rules = (HARNESS_ROOT / cfg.suricata_rules_dir).resolve()
    if not (rules / "rules" / "suricata.rules").is_file():
        raise ToolError(f"Suricata rules missing in {rules}: run scripts/fetch_tools.sh")
    return rules


def _hayabusa(cfg: ToolsConfig) -> Path:
    binary = (HARNESS_ROOT / cfg.hayabusa_path).resolve()
    if not binary.is_file():
        raise ToolError(f"Hayabusa missing at {binary}: run scripts/fetch_tools.sh")
    return binary


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while b := fh.read(1 << 20):
            h.update(b)
    return h.hexdigest()


@cache
def versions(cfg: ToolsConfig) -> dict[str, str]:
    """What produced the index: pinned images, binary and rule-set hashes."""
    return {
        "zeek_image": cfg.zeek_image,
        "suricata_image": cfg.suricata_image,
        "suricata_rules_sha256": _sha256(_rules_dir(cfg) / "rules" / "suricata.rules"),
        "hayabusa_binary": cfg.hayabusa_path,
        "hayabusa_sha256": _sha256(_hayabusa(cfg)),
    }
