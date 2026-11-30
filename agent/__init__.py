"""agent — the tool-call seam the gateway sits behind."""
from .tool_client import ToolClient, LocalToolClient, default_local_client  # noqa: F401
from .mcp_client import McpError, McpToolClient  # noqa: F401
