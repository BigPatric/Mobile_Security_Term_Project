#!/usr/bin/env python3
"""Run the L1 gateway as an MCP server in front of the core.

    python3 run_gateway.py                 # live free5GC (endpoints from config.yaml)
    python3 run_gateway.py --sim 200       # simulated core with churn
    python3 run_gateway.py --port 8765 --status-every 10

The gateway polls the core in the background every l1.sync.interval_sec and serves
MCP (JSON-RPC 2.0 over Streamable HTTP) at http://HOST:PORT/mcp. Each MCP session
gets its own token scope. An agent connects with agent.McpToolClient (run_agent.py).

This terminal is the trusted side: [TOOL] lines may show real SUPIs. The agent's
terminal only ever sees tokens.
"""
import argparse
import logging
import os
import signal
import threading
import time

import yaml

from agent import LocalToolClient, default_local_client
from free5gc_tools import TOOL_SCHEMA
from free5gc_tools import core_state as cs
from gateway import build_l1_gateway
from gateway.l1 import Free5GCSource, SyncEngine
from gateway.mcp_server import McpGatewayServer
from gateway.secret import ENV_VAR, load_master_secret

logger = logging.getLogger("gateway")


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--sim", type=int, metavar="N", help="use a simulated core with N UEs")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8765)
    ap.add_argument("--status-every", type=float, default=10.0, metavar="SEC",
                    help="print one sync status line every SEC seconds (0 = never)")
    a = ap.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s",
                        datefmt="%H:%M:%S")
    with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "config.yaml")) as f:
        cfg = yaml.safe_load(f)
    cs.set_config(cfg)

    core = None
    if a.sim:
        from sim import SimCore
        core = SimCore(a.sim)
        inner = LocalToolClient(core.tools(), TOOL_SCHEMA)
    else:
        inner = default_local_client()

    sync = SyncEngine(Free5GCSource(core.get if core else None), **cfg["l1"]["sync"])
    if not sync.step():
        raise SystemExit(f"cannot read the core: {sync.last_error}")
    stop = threading.Event()
    if core:                                   # the simulated core churns in real time
        def churn() -> None:
            while not stop.wait(0.5):
                core.advance(0.5)
        threading.Thread(target=churn, name="sim-churn", daemon=True).start()
    sync.start()                               # background poll: the gateway keeps itself in sync

    secret = load_master_secret()
    server = McpGatewayServer((a.host, a.port),
                              lambda scope: build_l1_gateway(inner, sync, cfg["l1"], secret, scope=scope))
    threading.Thread(target=server.serve_forever, name="mcp", daemon=True).start()
    logger.info("[GW] L1 gateway up: MCP at %s | core: %s | %d UEs | poll every %gs | key: %s",
                server.url, f"simulated ({a.sim} UEs)" if core else "live free5GC", len(sync.store),
                sync.interval_sec, f"env {ENV_VAR}" if os.environ.get(ENV_VAR) else "random (this process only)")

    def _terminate(*_):
        raise KeyboardInterrupt
    signal.signal(signal.SIGTERM, _terminate)     # `kill` / service stop: shut down cleanly too
    try:
        while True:
            time.sleep(a.status_every if a.status_every > 0 else 3600)
            if a.status_every > 0:
                age = sync.store.age()
                logger.info("[L1:sync] ver=%d ues=%d age=%ss stale=%s sessions=%d stats=%s%s",
                            sync.store.version, len(sync.store),
                            "-" if age is None else f"{age:.1f}", sync.is_stale(), len(server.sessions),
                            sync.stats, f" ERR={sync.last_error}" if sync.last_error else "")
    except KeyboardInterrupt:
        pass
    finally:
        stop.set()
        server.shutdown()
        sync.stop()
        logger.info("[GW] stopped. sync: %s", sync.stats)


if __name__ == "__main__":
    main()
