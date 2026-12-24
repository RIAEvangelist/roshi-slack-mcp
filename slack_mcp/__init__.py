"""Roshi's Slack MCP — 100% Local-First Hybrid Slack Integration & SHA-256 FTS5 Vault."""

from __future__ import annotations

__version__ = "0.1.0"
SERVICE_ID = "roshi-slack-mcp"
SERVICE_NAME = "Roshi's Slack MCP"
CANONICAL_HOSTNAME = "roshi.slack.local"
CANONICAL_URL = f"https://{CANONICAL_HOSTNAME}"
DEFAULT_DASHBOARD_PORT = 8822
DEFAULT_MCP_HTTP_PORT = 8922

SUPPORTED_MODES: tuple[str, ...] = (
    "twin_bridge",
    "slack_api",
    "socket_mode",
    "webhook",
    "offline_export",
)

SLACK_APP_URL = "https://app.slack.com/client"
SLACK_API_BASE_URL = "https://slack.com/api"
