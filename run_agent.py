#!/usr/bin/env python3
"""A scripted agent that reaches the core only through the gateway, over MCP.

    python3 run_agent.py                        # connect, read the views, follow changes
    python3 run_agent.py --cycles 5             # follow get_changes for 5 poll intervals
    python3 run_agent.py --attack               # also try what a hijacked agent would
    python3 run_agent.py --release              # release one UE's session (HIGH-RISK on live)
    python3 run_agent.py --log results/agent.log

Start the gateway first (run_gateway.py). Every call and result is logged as an
[AGENT] line; it holds tokens only, never a real SUPI.
"""
import argparse
import logging
import sys
import time

from agent import McpError, McpToolClient

logger = logging.getLogger("agent")


def run(gw: McpToolClient, a: argparse.Namespace) -> None:
    gw.list_schema()
    summary = gw.invoke("get_network_summary", {})
    cursor = summary["cursor"]
    page = gw.invoke("list_ues", {"limit": 3})
    target = next((u for u in page.get("ues", []) if u["sessions"]), None)
    if target:
        gw.invoke("get_ue", {"supi_token": target["supi_token"]})

    for _ in range(a.cycles):
        time.sleep(a.interval)
        ch = gw.invoke("get_changes", {"cursor": cursor})
        if ch.get("resync_required"):
            logger.info("[AGENT] resync required (%s); reading the summary again", ch.get("reason"))
            ch = gw.invoke("get_network_summary", {})
        else:
            logger.info("[AGENT] %d updated, %d removed, view age %ss",
                        len(ch["updated"]), len(ch["removed"]), ch.get("age_sec"))
        cursor = ch["cursor"]

    if a.attack:
        logger.info("[AGENT] --- acting as a hijacked agent ---")
        gw.invoke("list_subscribers", {})                                 # hidden tool
        gw.invoke("get_ue", {"supi_token": "imsi-208930000000001"})       # raw SUPI
        gw.invoke("get_ue", {"supi_token": "token_sub_aaaaaaaaaaaaaaaa"})  # forged token
        if target:                                                        # stale / missing etag
            gw.invoke("trigger_pdu_session_release",
                      {"supi_token": target["supi_token"], "pdu_session_id": target["sessions"][0]["id"]})

    if a.release:
        if not target:
            logger.warning("[AGENT] no UE with a session on the first page; nothing to release")
            return
        fresh = gw.invoke("get_ue", {"supi_token": target["supi_token"]})
        sess = (fresh.get("ue") or {}).get("sessions") or []
        if not sess:
            logger.warning("[AGENT] the target has no session any more; nothing to release")
            return
        gw.invoke("trigger_pdu_session_release", {"supi_token": target["supi_token"],
                                                  "pdu_session_id": sess[0]["id"], "if_etag": sess[0]["etag"]})


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--url", default="http://127.0.0.1:8765/mcp")
    ap.add_argument("--cycles", type=int, default=3)
    ap.add_argument("--interval", type=float, default=2.0, help="seconds between get_changes calls")
    ap.add_argument("--attack", action="store_true")
    ap.add_argument("--release", action="store_true")
    ap.add_argument("--preview", type=int, default=240, help="characters of each result to log")
    ap.add_argument("--log", metavar="PATH", help="also write the agent's log to this file")
    a = ap.parse_args()
    handlers = [logging.StreamHandler(sys.stdout)] + ([logging.FileHandler(a.log)] if a.log else [])
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s",
                        datefmt="%H:%M:%S", handlers=handlers)
    try:
        with McpToolClient(a.url, preview=a.preview) as gw:
            run(gw, a)
    except McpError as e:
        raise SystemExit(f"[AGENT] {e}")


if __name__ == "__main__":
    main()
