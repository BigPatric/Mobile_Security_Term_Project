"""
gateway/mcp_server.py — the gateway as an MCP server
====================================================
    agent (agent.McpToolClient) --POST /mcp, JSON-RPC 2.0--> McpGatewayServer
        --> GatewayToolClient (one per MCP session) --> L1ViewClient --> core tools

A dependency-free implementation of the MCP Streamable HTTP transport (spec
2025-06-18), limited to what a tool server needs: initialize,
notifications/initialized, ping, tools/list and tools/call. Every answer is plain
application/json; the server offers no SSE stream (GET /mcp -> 405). The official
`mcp` SDK needs Python >= 3.10 and the testbed runs 3.8, hence stdlib only.

Sessions: `initialize` builds a GatewayToolClient with a fresh token scope and
returns its id in the Mcp-Session-Id header, so two agent sessions hold different
tokens for the same UE. DELETE /mcp ends a session. Bind to localhost: requests
carrying a non-local Origin are refused (DNS-rebinding guard required by the spec).
"""

from __future__ import annotations

import json
import logging
import secrets
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Callable, Dict, Optional, Tuple
from urllib.parse import urlparse

from .mcp_gateway import GatewayToolClient

logger = logging.getLogger(__name__)

PROTOCOL_VERSION = "2025-06-18"
SUPPORTED_VERSIONS = ("2025-06-18", "2025-03-26")
ENDPOINT = "/mcp"
SESSION_HEADER = "Mcp-Session-Id"
_LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1"}

# JSON-RPC 2.0 error codes
PARSE_ERROR, INVALID_REQUEST, METHOD_NOT_FOUND, INVALID_PARAMS, INTERNAL_ERROR = (
    -32700, -32600, -32601, -32602, -32603)


def to_mcp_tool(decl: Dict[str, Any]) -> Dict[str, Any]:
    """ToolClient declaration ({name, description, parameters}) -> MCP Tool."""
    return {"name": decl["name"], "description": decl.get("description", ""),
            "inputSchema": decl.get("parameters") or {"type": "object", "properties": {}}}


def _error(msg_id: Any, code: int, message: str) -> Dict[str, Any]:
    return {"jsonrpc": "2.0", "id": msg_id, "error": {"code": code, "message": message}}


class _Session:
    def __init__(self, gw: GatewayToolClient) -> None:
        self.gw = gw
        self.lock = threading.Lock()      # one call at a time per agent session


class McpGatewayServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, address: Tuple[str, int], make_gateway: Callable[[str], GatewayToolClient],
                 max_sessions: int = 64) -> None:
        """`make_gateway(scope)` builds one gateway per MCP session (build_l1_gateway)."""
        super().__init__(address, _Handler)
        self.make_gateway = make_gateway
        self.max_sessions = max_sessions
        self.sessions: Dict[str, _Session] = {}
        self._lock = threading.Lock()

    @property
    def url(self) -> str:
        host, port = self.server_address[:2]
        return f"http://{host}:{port}{ENDPOINT}"

    # -- sessions -------------------------------------------------------------
    def _open(self) -> Optional[str]:
        with self._lock:
            if len(self.sessions) >= self.max_sessions:
                return None
            sid = secrets.token_hex(16)
            self.sessions[sid] = _Session(self.make_gateway(sid))
        logger.info("[MCP %s] session opened (%d active)", sid[:8], len(self.sessions))
        return sid

    def _close(self, sid: str) -> bool:
        with self._lock:
            gone = self.sessions.pop(sid, None) is not None
        if gone:
            logger.info("[MCP %s] session closed", sid[:8])
        return gone

    # -- JSON-RPC -------------------------------------------------------------
    def _initialize(self, msg: Dict[str, Any]) -> Tuple[Dict[str, Any], Optional[str]]:
        sid = self._open()
        if sid is None:
            return _error(msg.get("id"), INTERNAL_ERROR, "too many sessions"), None
        asked = (msg.get("params") or {}).get("protocolVersion")
        version = asked if asked in SUPPORTED_VERSIONS else PROTOCOL_VERSION
        return {"jsonrpc": "2.0", "id": msg.get("id"), "result": {
            "protocolVersion": version,
            "capabilities": {"tools": {"listChanged": False}},
            "serverInfo": {"name": "l1-gateway", "version": "1.0"},
            "instructions": ("UEs are named by opaque supi_token values from the views. "
                             "Start with get_network_summary, page with list_ues, follow "
                             "get_changes. Pass if_etag from the view when releasing.")}}, sid

    def _call(self, sess: _Session, sid: str, msg: Dict[str, Any]) -> Dict[str, Any]:
        msg_id, method, params = msg.get("id"), msg.get("method"), msg.get("params") or {}
        if method == "ping":
            return {"jsonrpc": "2.0", "id": msg_id, "result": {}}
        if method == "tools/list":
            tools = [to_mcp_tool(d) for d in sess.gw.list_schema()]
            return {"jsonrpc": "2.0", "id": msg_id, "result": {"tools": tools}}
        if method == "tools/call":
            name, args = params.get("name"), params.get("arguments") or {}
            if not isinstance(name, str) or not isinstance(args, dict):
                return _error(msg_id, INVALID_PARAMS, "tools/call needs a name and an arguments object")
            try:
                with sess.lock:
                    out = sess.gw.invoke(name, args)
            except Exception:                 # never echo internals: they may hold real identifiers
                logger.exception("[MCP %s] tools/call %s crashed", sid[:8], name)
                return _error(msg_id, INTERNAL_ERROR, "gateway error")
            status = out.get("status") if isinstance(out, dict) else None
            text = json.dumps(out)
            logger.info("[MCP %s] tools/call %s -> %s (%d B)", sid[:8], name, status, len(text))
            return {"jsonrpc": "2.0", "id": msg_id, "result": {
                "content": [{"type": "text", "text": text}],
                "structuredContent": out,
                "isError": status in ("error", "blocked")}}
        return _error(msg_id, METHOD_NOT_FOUND, f"method not found: {method}")


class _Handler(BaseHTTPRequestHandler):
    server: McpGatewayServer
    protocol_version = "HTTP/1.1"

    def log_message(self, *_: Any) -> None:     # the server logs what matters itself
        pass

    def _send(self, code: int, body: Optional[Dict[str, Any]] = None,
              headers: Optional[Dict[str, str]] = None) -> None:
        data = json.dumps(body).encode() if body is not None else b""
        self.send_response(code)
        if body is not None:
            self.send_header("Content-Type", "application/json")
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _checked(self) -> bool:
        if urlparse(self.path).path != ENDPOINT:
            self._send(404)
            return False
        origin = self.headers.get("Origin")
        if origin and urlparse(origin).hostname not in _LOCAL_HOSTS:
            self._send(403, _error(None, INVALID_REQUEST, "origin not allowed"))
            return False
        return True

    def do_GET(self) -> None:
        if self._checked():
            self._send(405, headers={"Allow": "POST, DELETE"})

    def do_DELETE(self) -> None:
        if self._checked():
            sid = self.headers.get(SESSION_HEADER, "")
            self._send(200 if self.server._close(sid) else 404)

    def do_POST(self) -> None:
        if not self._checked():
            return
        try:
            msg = json.loads(self.rfile.read(int(self.headers.get("Content-Length") or 0)) or b"null")
        except (ValueError, UnicodeDecodeError):
            return self._send(400, _error(None, PARSE_ERROR, "parse error"))
        if not isinstance(msg, dict) or msg.get("jsonrpc") != "2.0" or "method" not in msg:
            if isinstance(msg, dict) and msg.get("jsonrpc") == "2.0" and ("result" in msg or "error" in msg):
                return self._send(202)        # a response to a server request: none are sent
            return self._send(400, _error(None, INVALID_REQUEST, "expected one JSON-RPC 2.0 message"))

        if msg["method"] == "initialize":
            resp, sid = self.server._initialize(msg)
            return self._send(200, resp, {SESSION_HEADER: sid} if sid else None)

        sid = self.headers.get(SESSION_HEADER)
        if not sid:
            return self._send(400, _error(msg.get("id"), INVALID_REQUEST, f"missing {SESSION_HEADER}"))
        sess = self.server.sessions.get(sid)
        if sess is None:
            return self._send(404, _error(msg.get("id"), INVALID_REQUEST, "unknown session; initialize again"))
        if "id" not in msg:                   # notification (e.g. notifications/initialized)
            return self._send(202)
        self._send(200, self.server._call(sess, sid, msg))
