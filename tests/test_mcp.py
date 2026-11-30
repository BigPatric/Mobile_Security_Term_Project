"""The gateway as an MCP server: agent <-MCP-> gateway <-> simulated core.
Run: pytest tests"""

import json
import os
import re
import sys
import threading
import urllib.error
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import pytest  # noqa: E402
import yaml  # noqa: E402

from agent import LocalToolClient, McpError, McpToolClient  # noqa: E402
from free5gc_tools import TOOL_SCHEMA  # noqa: E402
from gateway import build_l1_gateway  # noqa: E402
from gateway.l1 import Free5GCSource, SyncEngine  # noqa: E402
from gateway.mcp_server import McpGatewayServer  # noqa: E402
from sim import SimCore  # noqa: E402

KEY = b"k" * 32
with open(os.path.join(ROOT, "config.yaml")) as f:
    L1 = yaml.safe_load(f)["l1"]


@pytest.fixture
def served():
    core = SimCore(60)
    sync = SyncEngine(Free5GCSource(core.get), interval_sec=0.05, audit_per_cycle=0)
    assert sync.step()
    inner = LocalToolClient(core.tools(), TOOL_SCHEMA)
    srv = McpGatewayServer(("127.0.0.1", 0), lambda scope: build_l1_gateway(inner, sync, L1, KEY, scope))
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    yield core, sync, srv
    srv.shutdown()
    sync.stop()


def raw(url, body=None, method="POST", headers=None):
    req = urllib.request.Request(url, method=method, headers={"Content-Type": "application/json", **(headers or {})},
                                 data=json.dumps(body).encode() if body is not None else None)
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            return r.status, dict(r.headers), r.read()
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers), e.read()


def test_tools_list_hides_unsafe_tools(served):
    _, _, srv = served
    with McpToolClient(srv.url) as gw:
        names = {t["name"] for t in gw.list_schema()}
    assert {"get_network_summary", "list_ues", "get_ue", "get_changes", "trigger_pdu_session_release"} <= names
    assert not names & {"list_subscribers", "query_subscriber_session"}


def test_agent_sees_tokens_only_over_mcp(served):
    core, _, srv = served
    with McpToolClient(srv.url) as gw:
        page = gw.invoke("list_ues", {"limit": 50})
        one = gw.invoke("get_ue", {"supi_token": page["ues"][0]["supi_token"]})
    text = json.dumps([page, one])
    assert page["status"] == "ok" and one["registered"] is True
    assert not re.search(r"imsi-\d", text) and not any(s in text for s in core.ues)


def test_checks_still_block_over_mcp(served):
    _, _, srv = served
    with McpToolClient(srv.url) as gw:
        assert gw.invoke("get_ue", {"supi_token": "imsi-208930000000001"})["violation"] == "raw-identifier"
        assert gw.invoke("get_ue", {"supi_token": "token_sub_aaaaaaaaaaaaaaaa"})["violation"] == "unknown-token"
        assert gw.invoke("list_subscribers", {})["error"] == "Unknown tool: list_subscribers"


def test_release_over_mcp_needs_the_etag(served):
    core, _, srv = served
    with McpToolClient(srv.url) as gw:
        ue = next(u for u in gw.invoke("list_ues", {"limit": 50})["ues"] if u["sessions"])
        s = ue["sessions"][0]
        args = {"supi_token": ue["supi_token"], "pdu_session_id": s["id"]}
        assert gw.invoke("trigger_pdu_session_release", args)["violation"] == "stale-view"
        out = gw.invoke("trigger_pdu_session_release", {**args, "if_etag": s["etag"]})
    assert out["status"] == "ok" and out["verified"] is True
    assert not re.search(r"imsi-\d", json.dumps(out))


def test_each_mcp_session_has_its_own_tokens(served):
    _, _, srv = served
    with McpToolClient(srv.url) as a, McpToolClient(srv.url) as b:
        ta = {u["supi_token"] for u in a.invoke("list_ues", {"limit": 50})["ues"]}
        tb = {u["supi_token"] for u in b.invoke("list_ues", {"limit": 50})["ues"]}
        assert ta and not ta & tb
        assert b.invoke("get_ue", {"supi_token": next(iter(ta))})["violation"] == "unknown-token"


def test_background_sync_feeds_get_changes(served):
    core, sync, srv = served
    with McpToolClient(srv.url) as gw:
        cursor = gw.invoke("get_network_summary", {})["cursor"]
        v0 = sync.store.version
        sync.start()
        core.advance(30)
        deadline = threading.Event()
        while sync.store.version == v0 and not deadline.wait(0.05):
            pass
        ch = gw.invoke("get_changes", {"cursor": cursor})
    assert sync.store.version > v0
    assert ch["status"] == "ok" and (ch["resync_required"] or ch["updated"] or ch["removed"])


def test_transport_rules(served):
    _, _, srv = served
    url = srv.url
    init = {"jsonrpc": "2.0", "id": 1, "method": "initialize",
            "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t"}}}
    code, hdrs, _ = raw(url, init)
    sid = next(v for k, v in hdrs.items() if k.lower() == "mcp-session-id")
    assert code == 200
    assert raw(url, {"jsonrpc": "2.0", "method": "notifications/initialized"},
               headers={"Mcp-Session-Id": sid})[0] == 202
    assert raw(url, {"jsonrpc": "2.0", "id": 2, "method": "tools/list"})[0] == 400          # no session
    assert raw(url, {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
               headers={"Mcp-Session-Id": "nope"})[0] == 404
    assert raw(url, init, headers={"Origin": "http://evil.example"})[0] == 403
    assert raw(url, method="GET")[0] == 405
    code, _, body = raw(url, {"jsonrpc": "2.0", "id": 3, "method": "bogus"}, headers={"Mcp-Session-Id": sid})
    assert json.loads(body)["error"]["code"] == -32601
    assert raw(url, method="DELETE", headers={"Mcp-Session-Id": sid})[0] == 200
    assert raw(url, {"jsonrpc": "2.0", "id": 4, "method": "ping"}, headers={"Mcp-Session-Id": sid})[0] == 404


def test_client_reports_unreachable_gateway():
    with pytest.raises(McpError):
        McpToolClient("http://127.0.0.1:9/mcp", timeout=2).connect()
