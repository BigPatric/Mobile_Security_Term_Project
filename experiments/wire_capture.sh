#!/usr/bin/env bash
# Capture the two sides of the L1 filter on loopback, then diff what leaks.
#
#   BEFORE the filter : gateway <-> free5GC WebConsole (:5000)  -- raw SUPIs
#   AFTER  the filter : agent   <-> L1 MCP gateway     (:8765)  -- tokens only
#
#   experiments/wire_capture.sh                 # live free5GC (both sides on the wire)
#   experiments/wire_capture.sh --sim 50        # sim core: only the :8765 side exists
#
# tshark/dumpcap needs capture privilege. Either add yourself to the wireshark
# group (sudo dpkg-reconfigure wireshark-common && sudo adduser "$USER" wireshark,
# then re-login) or let this script call `sudo tshark` for the capture only.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"

SIM_ARG=""
[ "${1:-}" = "--sim" ] && SIM_ARG="--sim ${2:-50}"

OUT="$ROOT/results/l1/wire"
mkdir -p "$OUT"
PCAP="$OUT/capture.pcap"
CORE_PORT=5000
GW_PORT=8765

SUDO=""; command -v dumpcap >/dev/null && dumpcap -i lo -c 1 -a duration:1 >/dev/null 2>&1 || SUDO="sudo"
echo "[cap] lo tcp $CORE_PORT,$GW_PORT -> $PCAP ${SUDO:+(via sudo)}"
$SUDO tshark -i lo -f "tcp port $CORE_PORT or tcp port $GW_PORT" -w "$PCAP" >/dev/null 2>&1 &
CAP=$!
trap '$SUDO kill $CAP 2>/dev/null || true; kill ${GW:-} 2>/dev/null || true' EXIT
sleep 1

echo "[gw]  starting gateway  $SIM_ARG"
python3 "$ROOT/run_gateway.py" --port $GW_PORT $SIM_ARG >"$OUT/gateway.log" 2>&1 &
GW=$!
for _ in $(seq 1 40); do ss -ltn 2>/dev/null | grep -q ":$GW_PORT " && break; sleep 0.5; done

echo "[ag]  running agent (--attack walks the leak paths)"
python3 "$ROOT/run_agent.py" --url "http://127.0.0.1:$GW_PORT/mcp" --cycles 2 --attack \
    >"$OUT/agent.log" 2>&1 || true

sleep 1
kill $GW 2>/dev/null || true
$SUDO kill $CAP 2>/dev/null || true
wait 2>/dev/null || true
$SUDO chown "$USER" "$PCAP" 2>/dev/null || true

echo "[diff]"
python3 "$ROOT/experiments/wire_diff.py" "$PCAP" --out "$OUT/wire.json" \
    --core-port $CORE_PORT --gw-port $GW_PORT
