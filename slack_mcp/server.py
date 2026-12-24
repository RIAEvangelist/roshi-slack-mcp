"""Roshi's Slack MCP — FastMCP Server (stdio & Streamable HTTP).

100% local-first Slack integration covering `app.slack.com` TWiN's Bridge Web sessions,
official Slack API (`xoxp-`/`xoxb-`), Socket Mode (`xapp-`), Incoming Webhooks, offline
Workspace JSON/ZIP export imports, declarative watch rules, scheduled outbox, and a
non-destructive SHA-256 SQLite FTS5 vault.
"""

from __future__ import annotations

import json
import sys
from typing import Any

try:
    from mcp.server.mcpserver import MCPServer as FastMCP
except ImportError:  # pragma: no cover - mcp 1.x fallback
    from mcp.server.fastmcp import FastMCP

from . import CANONICAL_URL, DEFAULT_DASHBOARD_PORT, SERVICE_ID, SERVICE_NAME, SUPPORTED_MODES, __version__
from .config import get_service_root
from .desktop_app import open_dashboard_window
from .hosting import disable_intranet, enable_intranet, get_hosting_status, rotate_token
from .importers import import_slack_export
from .live_browser import SlackBrowserController, get_browser_diagnostics
from .policy import load_policy, save_policy
from .process_identity import apply_current_process_identity
from .roshi_ecosystem import (
    ensure_service_started_via_server_manager,
    get_ecosystem_status,
    register_with_server_manager,
)
from .slack_api import SlackApiClient, store_incoming_webhook, store_slack_credentials
from .socket_mode import SlackSocketModeClient
from .vault import SlackVault
from .watcher import SlackWatchEngine

mcp = FastMCP(
    name=SERVICE_ID,
    instructions=(
        "Roshi's Slack MCP — 100% local-first hybrid Slack integration (app.slack.com TWiN's Bridge, "
        "official xoxp-/xoxb- API, Socket Mode xapp-, Incoming Webhooks, offline Workspace ZIP/JSON importer, "
        "and SHA-256 SQLite FTS5 vault). "
        "Always preview outbound sends, edits, deletes, reactions, file uploads, scheduled sends, and webhooks "
        "with dry_run=True first, and confirm exact workspace, channel/recipient, thread, and text with the user "
        "before passing dry_run=False, confirm=True. Never leak Slack tokens, webhook URLs, or cookies."
    ),
)

_VAULT = SlackVault()
_API = SlackApiClient(vault=_VAULT)
_BROWSER = SlackBrowserController(vault=_VAULT)
_SOCKET = SlackSocketModeClient(vault=_VAULT, api=_API)
_WATCHER = SlackWatchEngine(vault=_VAULT, api=_API)


def _json(data: Any) -> str:
    return json.dumps(data, indent=2, default=str)


@mcp.tool()
def slack_doctor() -> str:
    """Inspect Roshi's Slack MCP health, storage paths, TWiN's Bridge readiness, Socket Mode, vault counts, policy, and Roshi ecosystem status."""
    return _json(
        {
            "service_id": SERVICE_ID,
            "service_name": SERVICE_NAME,
            "version": __version__,
            "canonical_url": f"{CANONICAL_URL}/",
            "supported_modes": list(SUPPORTED_MODES),
            "storage_root": str(get_service_root()),
            "vault": _VAULT.get_stats(),
            "socket_mode": _SOCKET.status(),
            "hosting": get_hosting_status(),
            "browser": get_browser_diagnostics(),
            "ecosystem": get_ecosystem_status(),
            "policy": load_policy().to_dict(),
        }
    )


@mcp.tool()
def list_accounts() -> str:
    """List connected Slack accounts across TWiN's Bridge and official Slack APIs."""
    return _json({"accounts": _VAULT.list_accounts()})


@mcp.tool()
def list_workspaces() -> str:
    """List vaulted Slack workspaces."""
    return _json({"workspaces": _VAULT.list_workspaces()})


@mcp.tool()
def connect_browser_session(
    workspace_url: str = "https://app.slack.com/client",
    browser_id: str | None = None,
    profile_directory: str | None = None,
    account_hint: str | None = None,
) -> str:
    """Connect to `app.slack.com` via TWiN's Bridge MV3 first (zero CDP prompts, explicit profile routing)."""
    return _json(
        _BROWSER.connect_session(
            workspace_url=workspace_url,
            browser_id=browser_id,
            profile_directory=profile_directory,
            account_hint=account_hint,
        )
    )


@mcp.tool()
def store_slack_credentials_tool(
    account_id: str,
    access_token: str = "",
    bot_token: str = "",
    user_token: str = "",
    app_token: str = "",
    signing_secret: str = "",
    workspace_id: str = "",
    workspace_name: str = "",
    team_domain: str = "",
    display_name: str = "",
    scopes: list[str] | None = None,
) -> str:
    """Encrypt (DPAPI/PBKDF2) and store official Slack xoxb-/xoxp-/xapp- credentials locally outside source repos."""
    return _json(
        store_slack_credentials(
            account_id=account_id,
            access_token=access_token,
            bot_token=bot_token,
            user_token=user_token,
            app_token=app_token,
            signing_secret=signing_secret,
            workspace_id=workspace_id,
            workspace_name=workspace_name,
            team_domain=team_domain,
            display_name=display_name,
            scopes=scopes,
            vault=_VAULT,
        )
    )


@mcp.tool()
def store_slack_webhook(
    webhook_id: str,
    webhook_url: str,
    name: str = "",
    workspace_id: str = "",
    channel_name: str = "",
) -> str:
    """Encrypt and store a Slack Incoming Webhook URL locally (never logs or returns the raw URL)."""
    return _json(
        store_incoming_webhook(
            webhook_id=webhook_id,
            webhook_url=webhook_url,
            name=name,
            workspace_id=workspace_id,
            channel_name=channel_name,
            vault=_VAULT,
        )
    )


@mcp.tool()
def verify_slack_account(account_id: str) -> str:
    """Verify stored Slack API credentials via `auth.test` and update workspace metadata."""
    return _json(_API.verify_account(account_id))


@mcp.tool()
def sync_slack_workspace(
    mode: str = "auto",
    account_id: str = "",
    workspace_url: str = "https://app.slack.com/client",
    types: str = "public_channel,private_channel,mpim,im",
    limit: int = 40,
    include_threads: bool = True,
    include_files: bool = True,
) -> str:
    """Sync Slack channels, DMs/MPIMs, messages, threads, and files into the local SHA-256 FTS5 vault."""
    eff = mode.strip().lower()
    if eff == "slack_api" or (eff == "auto" and account_id):
        acct = _VAULT.get_account(account_id) if account_id else None
        if eff == "slack_api" or (acct and acct.get("token_configured")):
            return _json(
                _API.sync_workspace(
                    account_id,
                    types=types,
                    messages_per_channel=limit,
                    include_threads=include_threads,
                    include_files=include_files,
                )
            )
    return _json(_BROWSER.sync_browser_workspace(workspace_url=workspace_url, limit=limit))


@mcp.tool()
def manage_socket_mode(action: str = "status", account_id: str = "") -> str:
    """Manage the real-time Slack Socket Mode (`xapp-`) WebSocket listener (action='status'|'start'|'stop')."""
    act = action.strip().lower()
    if act == "start":
        if not account_id:
            raise ValueError("account_id is required to start Socket Mode.")
        return _json(_SOCKET.start(account_id))
    if act == "stop":
        return _json(_SOCKET.stop())
    return _json(_SOCKET.status())


@mcp.tool()
def search_slack_vault(
    query: str,
    workspace_id: str | None = None,
    channel_id: str | None = None,
    item_type: str | None = None,
    limit: int = 30,
) -> str:
    """Full-text FTS5 search across all locally vaulted Slack messages, threads, and files (policy & redaction enforced)."""
    return _json(
        {
            "query": query,
            "results": _VAULT.search(
                query,
                workspace_id=workspace_id,
                channel_id=channel_id,
                item_type=item_type,
                limit=limit,
            ),
        }
    )


@mcp.tool()
def list_channels(
    workspace_id: str | None = None,
    channel_type: str | None = None,
    limit: int = 100,
) -> str:
    """List vaulted public channels, private channels, DMs (`im`), and group DMs (`mpim`)."""
    return _json({"channels": _VAULT.list_channels(workspace_id=workspace_id, channel_type=channel_type, limit=limit)})


@mcp.tool()
def get_channel_messages(channel_id: str, limit: int = 100) -> str:
    """Read vaulted messages in a Slack channel or DM (policy & redaction enforced)."""
    return _json({"channel_id": channel_id, "messages": _VAULT.get_messages(channel_id, limit=limit)})


@mcp.tool()
def get_thread_replies(channel_id: str, thread_ts: str, limit: int = 200) -> str:
    """Read all messages in a Slack thread (`thread_ts`)."""
    return _json({"channel_id": channel_id, "thread_ts": thread_ts, "messages": _VAULT.get_thread_replies(channel_id, thread_ts, limit=limit)})


@mcp.tool()
def list_files(workspace_id: str | None = None, channel_id: str | None = None, limit: int = 100) -> str:
    """List vaulted Slack files and attachments."""
    return _json({"files": _VAULT.list_files(workspace_id=workspace_id, channel_id=channel_id, limit=limit)})


@mcp.tool()
def send_slack_message(
    channel: str,
    text: str,
    account_id: str = "",
    thread_ts: str = "",
    reply_broadcast: bool = False,
    mode: str = "auto",
    dry_run: bool = True,
    confirm: bool = False,
) -> str:
    """Send a Slack message or thread reply via API or TWiN's Bridge. ALWAYS defaults to dry_run=True; requires dry_run=False, confirm=True."""
    eff = mode.strip().lower()
    use_api = eff == "slack_api" or (eff == "auto" and bool(account_id))
    if use_api:
        return _json(
            _API.post_message(
                account_id=account_id,
                channel=channel,
                text=text,
                thread_ts=thread_ts,
                reply_broadcast=reply_broadcast,
                dry_run=dry_run,
                confirm=confirm,
            )
        )
    return _json(
        _BROWSER.send_browser_message(
            channel=channel,
            text=text,
            thread_ts=thread_ts,
            dry_run=dry_run,
            confirm=confirm,
        )
    )


@mcp.tool()
def update_slack_message(
    account_id: str,
    channel: str,
    ts: str,
    text: str,
    dry_run: bool = True,
    confirm: bool = False,
) -> str:
    """Edit an existing Slack message (preserves original_text & edit_history in vault). Defaults to dry_run=True."""
    return _json(_API.update_message(account_id=account_id, channel=channel, ts=ts, text=text, dry_run=dry_run, confirm=confirm))


@mcp.tool()
def delete_slack_message(
    account_id: str,
    channel: str,
    ts: str,
    dry_run: bool = True,
    confirm: bool = False,
) -> str:
    """Delete a Slack message remotely while preserving vault chain-of-custody. Defaults to dry_run=True."""
    return _json(_API.delete_message(account_id=account_id, channel=channel, ts=ts, dry_run=dry_run, confirm=confirm))


@mcp.tool()
def manage_slack_reaction(
    account_id: str,
    channel: str,
    ts: str,
    emoji: str,
    action: str = "add",
    dry_run: bool = True,
    confirm: bool = False,
) -> str:
    """Add or remove a Slack emoji reaction. Defaults to dry_run=True."""
    return _json(
        _API.manage_reaction(
            account_id=account_id,
            channel=channel,
            ts=ts,
            name=emoji,
            action=action,
            dry_run=dry_run,
            confirm=confirm,
        )
    )


@mcp.tool()
def upload_slack_file(
    account_id: str,
    channel: str,
    file_path: str,
    title: str = "",
    initial_comment: str = "",
    thread_ts: str = "",
    dry_run: bool = True,
    confirm: bool = False,
) -> str:
    """Upload a local file to a Slack channel or thread via files.getUploadURLExternal. Defaults to dry_run=True."""
    return _json(
        _API.upload_file(
            account_id=account_id,
            channel=channel,
            file_path=file_path,
            title=title,
            initial_comment=initial_comment,
            thread_ts=thread_ts,
            dry_run=dry_run,
            confirm=confirm,
        )
    )


@mcp.tool()
def send_slack_webhook(
    webhook_id: str,
    text: str,
    dry_run: bool = True,
    confirm: bool = False,
) -> str:
    """Post to a stored encrypted Incoming Webhook (redacted automatically). Defaults to dry_run=True."""
    return _json(_API.send_webhook(webhook_id=webhook_id, text=text, dry_run=dry_run, confirm=confirm))


@mcp.tool()
def schedule_slack_message(
    action: str = "list",
    account_id: str = "",
    channel: str = "",
    text: str = "",
    send_at: str = "",
    thread_ts: str = "",
    schedule_id: str = "",
    dry_run: bool = True,
    confirm: bool = False,
) -> str:
    """Manage scheduled Slack outbox messages (action='list'|'schedule'|'cancel'|'process_due')."""
    act = action.strip().lower()
    if act == "schedule":
        return _json(
            _WATCHER.schedule_message(
                account_id=account_id,
                channel=channel,
                text=text,
                send_at=send_at,
                thread_ts=thread_ts,
                dry_run=dry_run,
                confirm=confirm,
            )
        )
    if act == "cancel":
        return _json(_WATCHER.cancel_scheduled(schedule_id))
    if act == "process_due":
        return _json(_WATCHER.process_outbox())
    return _json({"scheduled": _WATCHER.list_scheduled()})


@mcp.tool()
def import_slack_workspace_export(
    source_path: str,
    workspace_id: str = "",
    workspace_name: str = "",
    account_id: str = "",
) -> str:
    """Import an offline Slack Workspace Export ZIP/folder/JSON into the local SHA-256 FTS5 vault."""
    return _json(
        import_slack_export(
            _VAULT,
            source_path,
            workspace_id=workspace_id,
            workspace_name=workspace_name,
            account_id=account_id,
        )
    )


@mcp.tool()
def export_slack_archive(
    workspace_id: str | None = None,
    channel_id: str | None = None,
    label: str = "slack-archive",
) -> str:
    """Export a SHA-256 verified archive bundle (JSON, CSV, Markdown + manifest.json) to `<TWiN/Roshi-MCP>/slack/exports/`."""
    return _json(_VAULT.export_archive_bundle(workspace_id=workspace_id, channel_id=channel_id, label=label))


@mcp.tool()
def manage_drafts(
    action: str = "list",
    workspace_id: str | None = None,
    draft_id: str | None = None,
    kind: str = "message",
    channel_id: str = "",
    thread_ts: str = "",
    body: str = "",
    target_label: str = "",
    scheduled_for: str = "",
) -> str:
    """Manage local staged drafts (action='list'|'save'|'delete')."""
    act = action.strip().lower()
    if act == "save":
        return _json(
            {
                "draft": _VAULT.save_draft(
                    kind=kind,
                    workspace_id=workspace_id or "",
                    channel_id=channel_id,
                    thread_ts=thread_ts,
                    body=body,
                    target_label=target_label,
                    scheduled_for=scheduled_for,
                    draft_id=draft_id,
                )
            }
        )
    if act == "delete":
        if not draft_id:
            raise ValueError("draft_id is required for action='delete'.")
        return _json({"deleted": _VAULT.delete_draft(draft_id), "draft_id": draft_id})
    return _json({"drafts": _VAULT.list_drafts(workspace_id=workspace_id)})


@mcp.tool()
def manage_watch_rules(
    action: str = "list",
    rule_id: str | None = None,
    name: str = "",
    workspace_id: str = "all",
    channel_filter: str = "",
    keyword: str = "",
    regex: str = "",
    sender_filter: str = "",
    rule_action: str = "notify_agent_board",
    enabled: bool = True,
) -> str:
    """Manage local watch rules for Slack messages/threads/files (action='list'|'add'|'toggle'|'delete')."""
    act = action.strip().lower()
    if act == "add":
        return _json(
            {
                "rule": _VAULT.add_watch_rule(
                    name=name or f"Watch {keyword or sender_filter or channel_filter}",
                    workspace_id=workspace_id,
                    channel_filter=channel_filter,
                    keyword=keyword,
                    regex=regex,
                    sender_filter=sender_filter,
                    action=rule_action,
                )
            }
        )
    if act == "toggle" and rule_id:
        return _json({"updated": _VAULT.toggle_watch_rule(rule_id, enabled), "rule_id": rule_id})
    if act == "delete" and rule_id:
        return _json({"deleted": _VAULT.delete_watch_rule(rule_id), "rule_id": rule_id})
    return _json({"rules": _VAULT.list_watch_rules()})


@mcp.tool()
def manage_privacy_policy(
    action: str = "get",
    read_only_mode: bool | None = None,
    allowed_workspaces: list[str] | None = None,
    add_ignored_channel: str = "",
    add_ignored_user: str = "",
    add_ignored_keyword: str = "",
) -> str:
    """Inspect or tighten the local Slack privacy & safety policy (cannot weaken a CLI-locked policy)."""
    pol = load_policy()
    if action.strip().lower() == "update":
        if read_only_mode is not None:
            pol.read_only_mode = bool(read_only_mode)
        if allowed_workspaces is not None:
            pol.allowed_workspaces = [str(w) for w in allowed_workspaces]
        if add_ignored_channel and add_ignored_channel not in pol.ignored_channels:
            pol.ignored_channels.append(add_ignored_channel)
        if add_ignored_user and add_ignored_user not in pol.ignored_users:
            pol.ignored_users.append(add_ignored_user)
        if add_ignored_keyword and add_ignored_keyword not in pol.ignored_keywords:
            pol.ignored_keywords.append(add_ignored_keyword)
        pol = save_policy(pol, from_cli=False)
    return _json(pol.to_dict())


@mcp.tool()
def manage_hosting(action: str = "status", require_auth: bool = True, port: int = DEFAULT_DASHBOARD_PORT) -> str:
    """Manage Local-Only vs opt-in Intranet (LAN) hosting for Roshi's Slack Studio (action='status'|'enable_intranet'|'disable_intranet'|'rotate_token'|'start')."""
    act = action.strip().lower()
    if act == "enable_intranet":
        return _json(enable_intranet(require_auth=require_auth, port=port))
    if act == "disable_intranet":
        return _json(disable_intranet(port=port))
    if act == "rotate_token":
        return _json(rotate_token(port=port))
    if act == "start":
        return _json(ensure_service_started_via_server_manager(port=port))
    return _json(get_hosting_status(port=port))


@mcp.tool()
def open_dashboard(url_path: str = "/", port: int = DEFAULT_DASHBOARD_PORT) -> str:
    """Start Roshi's Slack Studio daemon (via Server Manager when online) and open `https://roshi.slack.local/` in a chromeless desktop app window."""
    return _json(open_dashboard_window(port=port, url_path=url_path))


def main() -> None:
    apply_current_process_identity(SERVICE_ID, SERVICE_NAME)
    register_with_server_manager(port=DEFAULT_DASHBOARD_PORT, expected_exposure="local_only")
    if "--http" in sys.argv:
        mcp.run(transport="streamable-http")
    else:
        mcp.run(transport="stdio")


if __name__ == "__main__":
    main()
