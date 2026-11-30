#!/usr/bin/env python3
"""Diff what leaks on each side of the L1 filter, from a loopback pcap.

Reads an HTTP capture of two flows and compares their response bodies:

  BEFORE the filter : gateway <-> free5GC WebConsole (:5000) -- raw subscriber JSON
  AFTER  the filter : agent   <-> L1 MCP gateway     (:8765) -- what the agent is handed

The point: real SUPIs (imsi-<15 digits>) appear only on the BEFORE side; the
AFTER side carries supi_token / token_* only. Same data, filtered on the wire.

    python3 experiments/wire_diff.py results/l1/wire/capture.pcap

Writes results/l1/wire/wire.json. Needs tshark on PATH (reading a pcap needs no
privilege; capturing does -- see wire_capture.sh).
"""
import argparse
import json
import os
import re
import subprocess
import sys

SUPI = re.compile(r"imsi-\d{15}")
TOKEN = re.compile(r"(?:supi_)?token[_a-z0-9]{6,}", re.I)


def http_bodies(pcap: str, port: int) -> list:
    """Reassembled HTTP response bodies seen on `port`, as decoded strings."""
    out = subprocess.run(
        ["tshark", "-r", pcap, "-d", f"tcp.port=={port},http",  # 5000/8765 aren't default HTTP ports
         "-Y", f"http.response && tcp.srcport=={port}",
         "-T", "fields", "-e", "http.file_data"],
        capture_output=True, text=True, check=True).stdout
    bodies = []
    for line in out.splitlines():
        line = line.strip()
        if not line:
            continue
        try:                                   # tshark emits the body as colon-separated hex
            bodies.append(bytes.fromhex(line.replace(":", "")).decode("utf-8", "replace"))
        except ValueError:
            bodies.append(line)
    return bodies


def side(pcap: str, port: int, label: str) -> dict:
    bodies = http_bodies(pcap, port)
    blob = "\n".join(bodies)
    supis = sorted(set(SUPI.findall(blob)))
    tokens = sorted(set(TOKEN.findall(blob)))
    return {
        "label": label,
        "port": port,
        "http_responses": len(bodies),
        "supis_on_wire": len(supis),
        "supi_sample": supis[:3],
        "tokens_on_wire": len(tokens),
        "token_sample": tokens[:3],
    }


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("pcap")
    ap.add_argument("--core-port", type=int, default=5000, help="free5GC WebConsole (before the filter)")
    ap.add_argument("--gw-port", type=int, default=8765, help="L1 MCP gateway (after the filter)")
    ap.add_argument("--out")
    a = ap.parse_args()
    if not os.path.exists(a.pcap):
        raise SystemExit(f"no such pcap: {a.pcap}")

    before = side(a.pcap, a.core_port, "before filter (core WebConsole)")
    after = side(a.pcap, a.gw_port, "after filter (L1 gateway -> agent)")
    result = {"pcap": a.pcap, "before": before, "after": after,
              "verdict": "PASS" if after["supis_on_wire"] == 0 and before["supis_on_wire"] > 0
                         else "INCONCLUSIVE"}

    w = 34
    print(f"\n{'':{w}}  SUPIs on wire   tokens on wire   HTTP responses")
    for s in (before, after):
        print(f"{s['label']:{w}}  {s['supis_on_wire']:>11}   {s['tokens_on_wire']:>12}   {s['http_responses']:>13}")
    print()
    if before["supi_sample"]:
        print(f"  before, leaked e.g.: {before['supi_sample']}")
    if after["token_sample"]:
        print(f"  after,  only tokens: {after['token_sample']}")
    print(f"  verdict: {result['verdict']}  "
          f"(SUPIs survive the filter: {after['supis_on_wire']})")

    if before["http_responses"] == 0:
        print("  note: no :%d traffic -- was the live core up? (--sim has no WebConsole on the wire)"
              % a.core_port, file=sys.stderr)

    if a.out:
        os.makedirs(os.path.dirname(os.path.abspath(a.out)), exist_ok=True)
        with open(a.out, "w") as f:
            json.dump(result, f, indent=1)
        print(f"-> {a.out}")


if __name__ == "__main__":
    main()
