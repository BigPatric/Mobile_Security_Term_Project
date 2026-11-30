"""
agent/mcp_client.py — the agent's ToolClient over MCP
=====================================================
Same contract as LocalToolClient (list_schema / invoke), but every call goes over
MCP (JSON-RPC 2.0, Streamable HTTP) to the gateway server started by
run_gateway.py. The agent holds no key, no UE store and no core endpoint: only the
gateway URL.

Every call and its result are logged as [AGENT] lines, so the agent's side of the
conversation is visible next to the gateway terminal's [MCP]/[GW]/[TOOL] lines.
Results hold tokens only, so this log is safe to keep.
"""

from __future__ import annotations

import itertools
import json
import logging
import urllib.error
import urllib.request
from typing import Any, Dict, List, Optional, Tuple

from .tool_client import ToolClient

logger = logging.getLogger("agent")

PROTOCOL_VERSION = "2025-06-18"
SESSION_HEADER = "Mcp-Session-Id"


class McpError(RuntimeError):
    pass


def _preview(obj: Any, limit: int) -> str:
    text = json.dumps(obj, ensure_ascii=False)
    return text if len(text) <= limit else text[:limit] + f"... ({len(text)} B)"


class McpToolClient(ToolClient):
    def __init__(self, url: str, timeout: float = 60.0, preview: int = 240,
                 client_name: str = "l1-agent") -> None:
        self.url, self.timeout, self.preview, self.client_name = url, timeout, preview, client_name
        self.session_id: Optional[str] = None
        self.protocol_version: Optional[str] = None
        self.server_info: Dict[str, Any] = {}
        self._ids = itertools.count(1)
        self._schema: Optional[List[Dict[str, Any]]] = None

    # -- transport --------------------------------------------------------------
    def _http(self, method: str, body: Optional[Dict[str, Any]] = None) -> Tuple[int, Dict[str, str], Any]:
        headers = {"Accept": "application/json, text/event-stream"}
        if body is not None:
            headers["Content-Type"] = "application/json"
        if self.session_id:
            headers[SESSION_HEADER] = self.session_id
        if self.protocol_version:
            headers["MCP-Protocol-Version"] = self.protocol_version
        req = urllib.request.Request(self.url, method=method, headers=headers,
                                     data=json.dumps(body).encode() if body is not None else None)
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as r:
                code, hdrs, raw = r.status, dict(r.headers), r.read()
        except urllib.error.HTTPError as e:
            code, hdrs, raw = e.code, dict(e.headers), e.read()
        except urllib.error.URLError as e:
            raise McpError(f"gateway unreachable at {self.url}: {e.reason}") from e
        return code, hdrs, json.loads(raw) if raw else None

    def _rpc(self, method: str, params: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        msg: Dict[str, Any] = {"jsonrpc": "2.0", "id": next(self._ids), "method": method}
        if params is not None:
            msg["params"] = params
        code, hdrs, body = self._http("POST", msg)
        if code == 404 and self.session_id:
            raise McpError("gateway session expired (server restarted?); connect again")
        if not isinstance(body, dict):
            raise McpError(f"{method}: HTTP {code} without a JSON-RPC answer")
        if "error" in body:
            raise McpError(f"{method}: {body['error'].get('message')} ({body['error'].get('code')})")
        if method == "initialize":
            self.session_id = next((v for k, v in hdrs.items() if k.lower() == SESSION_HEADER.lower()), None)
        return body["result"]

    # -- MCP lifecycle ------------------------------------------------------------
    def connect(self) -> "McpToolClient":
        res = self._rpc("initialize", {"protocolVersion": PROTOCOL_VERSION, "capabilities": {},
                                       "clientInfo": {"name": self.client_name, "version": "1.0"}})
        self.protocol_version = res.get("protocolVersion", PROTOCOL_VERSION)
        self.server_info = res.get("serverInfo") or {}
        self._http("POST", {"jsonrpc": "2.0", "method": "notifications/initialized"})
        logger.info("[AGENT] connected to %s (%s, MCP %s, session %s)", self.url,
                    self.server_info.get("name", "?"), self.protocol_version, (self.session_id or "-")[:8])
        return self

    def close(self) -> None:
        if self.session_id:
            self._http("DELETE")
            logger.info("[AGENT] session %s closed", self.session_id[:8])
            self.session_id = None

    def __enter__(self) -> "McpToolClient":
        return self.connect()

    def __exit__(self, *_: Any) -> None:
        self.close()

    # -- ToolClient -----------------------------------------------------------------
    def list_schema(self) -> List[Dict[str, Any]]:
        if self._schema is None:
            tools = self._rpc("tools/list").get("tools") or []
            self._schema = [{"name": t["name"], "description": t.get("description", ""),
                             "parameters": t.get("inputSchema") or {}} for t in tools]
            logger.info("[AGENT] tools offered: %s", ", ".join(t["name"] for t in self._schema))
        return self._schema

    def invoke(self, name: str, arguments: Dict[str, Any]) -> Dict[str, Any]:
        arguments = arguments or {}
        logger.info("[AGENT] -> %s(%s)", name, _preview(arguments, self.preview))
        res = self._rpc("tools/call", {"name": name, "arguments": arguments})
        out = res.get("structuredContent")
        if out is None:
            text = next((c.get("text") for c in res.get("content") or [] if c.get("type") == "text"), "{}")
            out = json.loads(text)
        level = logging.WARNING if res.get("isError") else logging.INFO
        logger.log(level, "[AGENT] <- %s: %s", name, _preview(out, self.preview))
        return out
