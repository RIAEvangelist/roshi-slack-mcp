"""Non-destructive SHA-256 SQLite FTS5 local vault for Roshi's Slack MCP.

Stores accounts, workspaces, channels (public, private, DM, MPIM), users,
messages, threads (`thread_ts`), reactions, file attachments, webhooks, drafts,
watch rules, and immutable audit logs under `<TWiN/Roshi-MCP>/slack/vault/slack_vault.db`.

Chain-of-Custody Invariants:
  - Never deletes historical vaulted messages when edited or deleted remotely;
    preserves `original_text`, `edit_history_json`, `deleted_remotely_at`, and `sha256`.
  - All read/search/export methods enforce `SlackPolicy` ignore lists and redaction rules.
"""

from __future__ import annotations

import csv
import datetime as dt
import hashlib
import json
import sqlite3
import uuid
from pathlib import Path
from typing import Any

from .config import ensure_private_dir, get_default_exports_dir, get_default_vault_dir, mask_secret
from .policy import SlackPolicy, load_policy


def _utc_now() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat()


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def slack_ts_to_iso(ts: str | float | int | None) -> str:
    raw = str(ts or "").strip()
    if not raw:
        return _utc_now()
    if "T" in raw and ("+" in raw or raw.endswith("Z")):
        return raw
    try:
        epoch = float(raw.split(".", 1)[0])
        if epoch > 0:
            return dt.datetime.fromtimestamp(epoch, tz=dt.timezone.utc).isoformat()
    except ValueError:
        pass
    return raw


class SlackVault:
    """SQLite FTS5 vault spanning Slack workspaces, channels, DMs/MPIMs, threads, reactions, and files."""

    def __init__(self, db_path: Path | None = None, *, config_dir: Path | None = None) -> None:
        vault_dir = ensure_private_dir(db_path.parent if db_path else get_default_vault_dir())
        self.db_path = (db_path or (vault_dir / "slack_vault.db")).resolve()
        self.config_dir = config_dir
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=15.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA foreign_keys=ON;")
        return conn

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS accounts (
                    account_id TEXT PRIMARY KEY,
                    workspace_id TEXT DEFAULT '',
                    workspace_name TEXT DEFAULT '',
                    team_domain TEXT DEFAULT '',
                    user_id TEXT DEFAULT '',
                    user_name TEXT DEFAULT '',
                    display_name TEXT DEFAULT '',
                    connection_mode TEXT DEFAULT 'twin_bridge',
                    profile_directory TEXT DEFAULT '',
                    browser_id TEXT DEFAULT 'chrome',
                    token_configured INTEGER DEFAULT 0,
                    token_preview TEXT DEFAULT '',
                    app_token_configured INTEGER DEFAULT 0,
                    scopes_json TEXT DEFAULT '[]',
                    status TEXT DEFAULT 'configured',
                    last_synced_at TEXT DEFAULT '',
                    metadata_json TEXT DEFAULT '{}',
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS workspaces (
                    workspace_id TEXT PRIMARY KEY,
                    name TEXT DEFAULT '',
                    domain TEXT DEFAULT '',
                    url TEXT DEFAULT '',
                    icon_url TEXT DEFAULT '',
                    enterprise_id TEXT DEFAULT '',
                    is_enterprise INTEGER DEFAULT 0,
                    metadata_json TEXT DEFAULT '{}',
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS users (
                    user_key TEXT PRIMARY KEY,
                    workspace_id TEXT NOT NULL,
                    external_user_id TEXT NOT NULL,
                    username TEXT DEFAULT '',
                    display_name TEXT DEFAULT '',
                    real_name TEXT DEFAULT '',
                    title TEXT DEFAULT '',
                    is_bot INTEGER DEFAULT 0,
                    is_deleted INTEGER DEFAULT 0,
                    avatar_url TEXT DEFAULT '',
                    metadata_json TEXT DEFAULT '{}',
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS channels (
                    channel_id TEXT PRIMARY KEY,
                    workspace_id TEXT DEFAULT '',
                    external_channel_id TEXT DEFAULT '',
                    channel_type TEXT DEFAULT 'public_channel',
                    name TEXT DEFAULT '',
                    topic TEXT DEFAULT '',
                    purpose TEXT DEFAULT '',
                    members_json TEXT DEFAULT '[]',
                    is_private INTEGER DEFAULT 0,
                    is_archived INTEGER DEFAULT 0,
                    is_dm INTEGER DEFAULT 0,
                    is_mpim INTEGER DEFAULT 0,
                    unread_count INTEGER DEFAULT 0,
                    last_message_ts TEXT DEFAULT '',
                    last_message_at TEXT DEFAULT '',
                    last_snippet TEXT DEFAULT '',
                    metadata_json TEXT DEFAULT '{}',
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS messages (
                    message_id TEXT PRIMARY KEY,
                    channel_id TEXT NOT NULL,
                    workspace_id TEXT DEFAULT '',
                    account_id TEXT DEFAULT '',
                    external_ts TEXT DEFAULT '',
                    thread_ts TEXT DEFAULT '',
                    reply_count INTEGER DEFAULT 0,
                    user_id TEXT DEFAULT '',
                    sender_name TEXT DEFAULT '',
                    direction TEXT DEFAULT 'inbound',
                    subtype TEXT DEFAULT '',
                    body TEXT DEFAULT '',
                    original_text TEXT DEFAULT '',
                    edit_history_json TEXT DEFAULT '[]',
                    files_json TEXT DEFAULT '[]',
                    reactions_json TEXT DEFAULT '[]',
                    blocks_json TEXT DEFAULT '[]',
                    sent_at TEXT DEFAULT '',
                    deleted_remotely_at TEXT DEFAULT '',
                    source TEXT DEFAULT 'live_sync',
                    sha256 TEXT NOT NULL,
                    raw_json TEXT DEFAULT '{}',
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS files (
                    file_id TEXT PRIMARY KEY,
                    workspace_id TEXT DEFAULT '',
                    channel_id TEXT DEFAULT '',
                    message_ts TEXT DEFAULT '',
                    external_file_id TEXT DEFAULT '',
                    name TEXT DEFAULT '',
                    title TEXT DEFAULT '',
                    mimetype TEXT DEFAULT '',
                    filetype TEXT DEFAULT '',
                    size_bytes INTEGER DEFAULT 0,
                    url_private TEXT DEFAULT '',
                    local_path TEXT DEFAULT '',
                    sha256 TEXT DEFAULT '',
                    downloaded_at TEXT DEFAULT '',
                    metadata_json TEXT DEFAULT '{}',
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS webhooks (
                    webhook_id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    workspace_id TEXT DEFAULT '',
                    channel_name TEXT DEFAULT '',
                    token_configured INTEGER DEFAULT 1,
                    url_preview TEXT DEFAULT '',
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS drafts (
                    draft_id TEXT PRIMARY KEY,
                    workspace_id TEXT DEFAULT '',
                    channel_id TEXT DEFAULT '',
                    thread_ts TEXT DEFAULT '',
                    kind TEXT NOT NULL,
                    target_label TEXT DEFAULT '',
                    body TEXT DEFAULT '',
                    files_json TEXT DEFAULT '[]',
                    scheduled_for TEXT DEFAULT '',
                    status TEXT DEFAULT 'draft',
                    last_preview_at TEXT DEFAULT '',
                    published_ts TEXT DEFAULT '',
                    metadata_json TEXT DEFAULT '{}',
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS watch_rules (
                    rule_id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    workspace_id TEXT DEFAULT 'all',
                    channel_filter TEXT DEFAULT '',
                    event_types_json TEXT DEFAULT '["message_added"]',
                    keyword TEXT DEFAULT '',
                    regex TEXT DEFAULT '',
                    sender_filter TEXT DEFAULT '',
                    mentions_only INTEGER DEFAULT 0,
                    action TEXT DEFAULT 'notify_agent_board',
                    action_config_json TEXT DEFAULT '{}',
                    cooldown_seconds INTEGER DEFAULT 10,
                    enabled INTEGER DEFAULT 1,
                    hits_count INTEGER DEFAULT 0,
                    last_hit_at TEXT DEFAULT '',
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS audit_log (
                    audit_id TEXT PRIMARY KEY,
                    action TEXT NOT NULL,
                    workspace_id TEXT DEFAULT '',
                    account_id TEXT DEFAULT '',
                    dry_run INTEGER DEFAULT 1,
                    status TEXT DEFAULT 'ok',
                    summary TEXT DEFAULT '',
                    sha256 TEXT DEFAULT '',
                    details_json TEXT DEFAULT '{}',
                    created_at TEXT NOT NULL
                );

                CREATE VIRTUAL TABLE IF NOT EXISTS vault_fts USING fts5(
                    item_type,
                    item_id UNINDEXED,
                    workspace_id,
                    channel_id,
                    author,
                    title,
                    body,
                    timestamp UNINDEXED
                );

                CREATE INDEX IF NOT EXISTS idx_channels_ws ON channels(workspace_id, last_message_at DESC);
                CREATE INDEX IF NOT EXISTS idx_messages_chan ON messages(channel_id, sent_at DESC);
                CREATE INDEX IF NOT EXISTS idx_messages_thread ON messages(channel_id, thread_ts, external_ts ASC);
                CREATE INDEX IF NOT EXISTS idx_messages_ws ON messages(workspace_id, sent_at DESC);
                CREATE INDEX IF NOT EXISTS idx_files_ws ON files(workspace_id, created_at DESC);
                """
            )

    def _policy(self, policy: SlackPolicy | None = None) -> SlackPolicy:
        return policy if policy is not None else load_policy(self.config_dir)

    def _upsert_fts(
        self,
        conn: sqlite3.Connection,
        *,
        item_type: str,
        item_id: str,
        workspace_id: str,
        channel_id: str,
        author: str,
        title: str,
        body: str,
        timestamp: str,
    ) -> None:
        conn.execute(
            "DELETE FROM vault_fts WHERE item_type = ? AND item_id = ?",
            (item_type, item_id),
        )
        conn.execute(
            """
            INSERT INTO vault_fts (item_type, item_id, workspace_id, channel_id, author, title, body, timestamp)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (item_type, item_id, workspace_id, channel_id, author, title, body, timestamp),
        )

    # ── Accounts & Workspaces ────────────────────────────────────────────────

    def upsert_workspace(
        self,
        *,
        workspace_id: str,
        name: str = "",
        domain: str = "",
        url: str = "",
        icon_url: str = "",
        enterprise_id: str = "",
        is_enterprise: bool = False,
        metadata: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        wid = str(workspace_id or "").strip()
        if not wid:
            raise ValueError("workspace_id is required.")
        now = _utc_now()
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO workspaces (workspace_id, name, domain, url, icon_url, enterprise_id, is_enterprise, metadata_json, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(workspace_id) DO UPDATE SET
                    name = CASE WHEN excluded.name != '' THEN excluded.name ELSE workspaces.name END,
                    domain = CASE WHEN excluded.domain != '' THEN excluded.domain ELSE workspaces.domain END,
                    url = CASE WHEN excluded.url != '' THEN excluded.url ELSE workspaces.url END,
                    icon_url = CASE WHEN excluded.icon_url != '' THEN excluded.icon_url ELSE workspaces.icon_url END,
                    enterprise_id = CASE WHEN excluded.enterprise_id != '' THEN excluded.enterprise_id ELSE workspaces.enterprise_id END,
                    is_enterprise = excluded.is_enterprise,
                    metadata_json = excluded.metadata_json,
                    updated_at = excluded.updated_at
                """,
                (
                    wid,
                    name,
                    domain,
                    url or (f"https://{domain}.slack.com/" if domain else ""),
                    icon_url,
                    enterprise_id,
                    1 if is_enterprise else 0,
                    json.dumps(metadata or {}),
                    now,
                ),
            )
            row = conn.execute("SELECT * FROM workspaces WHERE workspace_id = ?", (wid,)).fetchone()
        return self._ws_row(row)

    def list_workspaces(self, *, policy: SlackPolicy | None = None) -> list[dict[str, Any]]:
        pol = self._policy(policy)
        with self._connect() as conn:
            rows = conn.execute("SELECT * FROM workspaces ORDER BY updated_at DESC").fetchall()
        return [
            self._ws_row(r)
            for r in rows
            if pol.is_workspace_allowed(r["workspace_id"])
        ]

    def _ws_row(self, r: sqlite3.Row) -> dict[str, Any]:
        return {
            "workspace_id": r["workspace_id"],
            "name": r["name"],
            "domain": r["domain"],
            "url": r["url"],
            "icon_url": r["icon_url"],
            "enterprise_id": r["enterprise_id"],
            "is_enterprise": bool(r["is_enterprise"]),
            "metadata": json.loads(r["metadata_json"] or "{}"),
            "updated_at": r["updated_at"],
        }

    def upsert_account(
        self,
        *,
        account_id: str | None = None,
        workspace_id: str = "",
        workspace_name: str = "",
        team_domain: str = "",
        user_id: str = "",
        user_name: str = "",
        display_name: str = "",
        connection_mode: str = "twin_bridge",
        profile_directory: str = "",
        browser_id: str = "chrome",
        token_configured: bool | None = None,
        token_preview: str | None = None,
        app_token_configured: bool | None = None,
        scopes: list[str] | None = None,
        status: str = "connected",
        metadata: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        now = _utc_now()
        slug = (workspace_id or team_domain or user_name or display_name or "default").strip().lower().replace(" ", "_")
        aid = (account_id or f"slack:{slug}").strip()
        with self._connect() as conn:
            existing = conn.execute("SELECT * FROM accounts WHERE account_id = ?", (aid,)).fetchone()
            if existing:
                meta_merged = json.loads(existing["metadata_json"] or "{}")
                if metadata:
                    meta_merged.update(metadata)
                tok_cfg = existing["token_configured"] if token_configured is None else (1 if token_configured else 0)
                tok_prev = existing["token_preview"] if token_preview is None else mask_secret(token_preview)
                app_cfg = existing["app_token_configured"] if app_token_configured is None else (1 if app_token_configured else 0)
                scopes_json = json.dumps(scopes) if scopes is not None else existing["scopes_json"]
                conn.execute(
                    """
                    UPDATE accounts
                    SET workspace_id=?, workspace_name=?, team_domain=?, user_id=?, user_name=?,
                        display_name=?, connection_mode=?, profile_directory=?, browser_id=?,
                        token_configured=?, token_preview=?, app_token_configured=?, scopes_json=?,
                        status=?, metadata_json=?, updated_at=?
                    WHERE account_id=?
                    """,
                    (
                        workspace_id or existing["workspace_id"],
                        workspace_name or existing["workspace_name"],
                        team_domain or existing["team_domain"],
                        user_id or existing["user_id"],
                        user_name or existing["user_name"],
                        display_name or existing["display_name"],
                        connection_mode or existing["connection_mode"],
                        profile_directory or existing["profile_directory"],
                        browser_id or existing["browser_id"],
                        tok_cfg,
                        tok_prev,
                        app_cfg,
                        scopes_json,
                        status or existing["status"],
                        json.dumps(meta_merged),
                        now,
                        aid,
                    ),
                )
            else:
                conn.execute(
                    """
                    INSERT INTO accounts (
                        account_id, workspace_id, workspace_name, team_domain, user_id, user_name,
                        display_name, connection_mode, profile_directory, browser_id,
                        token_configured, token_preview, app_token_configured, scopes_json,
                        status, metadata_json, created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        aid,
                        workspace_id,
                        workspace_name,
                        team_domain,
                        user_id,
                        user_name,
                        display_name or workspace_name or user_name or aid,
                        connection_mode,
                        profile_directory,
                        browser_id,
                        1 if token_configured else 0,
                        mask_secret(token_preview) if token_preview else "",
                        1 if app_token_configured else 0,
                        json.dumps(scopes or []),
                        status,
                        json.dumps(metadata or {}),
                        now,
                        now,
                    ),
                )
            row = conn.execute("SELECT * FROM accounts WHERE account_id = ?", (aid,)).fetchone()
        return self._account_row(row)

    def get_account(self, account_id: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM accounts WHERE account_id = ?", (account_id,)).fetchone()
        return self._account_row(row) if row else None

    def mark_account_synced(self, account_id: str) -> None:
        now = _utc_now()
        with self._connect() as conn:
            conn.execute(
                "UPDATE accounts SET last_synced_at = ?, updated_at = ? WHERE account_id = ?",
                (now, now, account_id),
            )

    def list_accounts(self, *, policy: SlackPolicy | None = None) -> list[dict[str, Any]]:
        pol = self._policy(policy)
        with self._connect() as conn:
            rows = conn.execute("SELECT * FROM accounts ORDER BY updated_at DESC").fetchall()
        return [
            self._account_row(r)
            for r in rows
            if not pol.is_ignored(account_id=r["account_id"], workspace_id=r["workspace_id"])
        ]

    def remove_account(self, account_id: str) -> bool:
        with self._connect() as conn:
            cur = conn.execute("DELETE FROM accounts WHERE account_id = ?", (account_id,))
            return cur.rowcount > 0

    def _account_row(self, r: sqlite3.Row) -> dict[str, Any]:
        return {
            "account_id": r["account_id"],
            "workspace_id": r["workspace_id"],
            "workspace_name": r["workspace_name"],
            "team_domain": r["team_domain"],
            "user_id": r["user_id"],
            "user_name": r["user_name"],
            "display_name": r["display_name"],
            "connection_mode": r["connection_mode"],
            "profile_directory": r["profile_directory"],
            "browser_id": r["browser_id"],
            "token_configured": bool(r["token_configured"]),
            "token_preview": r["token_preview"],
            "app_token_configured": bool(r["app_token_configured"]),
            "scopes": json.loads(r["scopes_json"] or "[]"),
            "status": r["status"],
            "last_synced_at": r["last_synced_at"],
            "metadata": json.loads(r["metadata_json"] or "{}"),
            "created_at": r["created_at"],
            "updated_at": r["updated_at"],
        }

    # ── Users ────────────────────────────────────────────────────────────────

    def upsert_user(
        self,
        *,
        workspace_id: str,
        external_user_id: str,
        username: str = "",
        display_name: str = "",
        real_name: str = "",
        title: str = "",
        is_bot: bool = False,
        is_deleted: bool = False,
        avatar_url: str = "",
        metadata: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        key = f"{workspace_id}:{external_user_id}"
        now = _utc_now()
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO users (
                    user_key, workspace_id, external_user_id, username, display_name, real_name,
                    title, is_bot, is_deleted, avatar_url, metadata_json, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(user_key) DO UPDATE SET
                    username = CASE WHEN excluded.username != '' THEN excluded.username ELSE users.username END,
                    display_name = CASE WHEN excluded.display_name != '' THEN excluded.display_name ELSE users.display_name END,
                    real_name = CASE WHEN excluded.real_name != '' THEN excluded.real_name ELSE users.real_name END,
                    title = CASE WHEN excluded.title != '' THEN excluded.title ELSE users.title END,
                    is_bot = excluded.is_bot,
                    is_deleted = excluded.is_deleted,
                    avatar_url = CASE WHEN excluded.avatar_url != '' THEN excluded.avatar_url ELSE users.avatar_url END,
                    metadata_json = excluded.metadata_json,
                    updated_at = excluded.updated_at
                """,
                (
                    key,
                    workspace_id,
                    external_user_id,
                    username,
                    display_name,
                    real_name,
                    title,
                    1 if is_bot else 0,
                    1 if is_deleted else 0,
                    avatar_url,
                    json.dumps(metadata or {}),
                    now,
                ),
            )
            row = conn.execute("SELECT * FROM users WHERE user_key = ?", (key,)).fetchone()
        return {
            "user_key": row["user_key"],
            "workspace_id": row["workspace_id"],
            "external_user_id": row["external_user_id"],
            "username": row["username"],
            "display_name": row["display_name"] or row["real_name"] or row["username"] or row["external_user_id"],
            "real_name": row["real_name"],
            "title": row["title"],
            "is_bot": bool(row["is_bot"]),
            "is_deleted": bool(row["is_deleted"]),
            "avatar_url": row["avatar_url"],
        }

    def resolve_user_name(self, workspace_id: str, external_user_id: str) -> str:
        if not external_user_id:
            return ""
        with self._connect() as conn:
            row = conn.execute(
                "SELECT display_name, real_name, username FROM users WHERE workspace_id = ? AND external_user_id = ?",
                (workspace_id, external_user_id),
            ).fetchone()
        if not row:
            return external_user_id
        return str(row["display_name"] or row["real_name"] or row["username"] or external_user_id)

    # ── Channels (Public, Private, DM, MPIM) ─────────────────────────────────

    def upsert_channel(
        self,
        *,
        workspace_id: str,
        external_channel_id: str = "",
        channel_id: str | None = None,
        channel_type: str = "public_channel",
        name: str = "",
        topic: str = "",
        purpose: str = "",
        members: list[str] | None = None,
        is_private: bool = False,
        is_archived: bool = False,
        is_dm: bool = False,
        is_mpim: bool = False,
        unread_count: int = 0,
        last_message_ts: str = "",
        last_message_at: str = "",
        last_snippet: str = "",
        metadata: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        ext_id = external_channel_id or _sha256_text(f"{workspace_id}|{channel_type}|{name}")[:12]
        cid = channel_id or f"slack:{workspace_id}:{ext_id}"
        now = _utc_now()
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO channels (
                    channel_id, workspace_id, external_channel_id, channel_type, name, topic, purpose,
                    members_json, is_private, is_archived, is_dm, is_mpim, unread_count,
                    last_message_ts, last_message_at, last_snippet, metadata_json, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(channel_id) DO UPDATE SET
                    channel_type = CASE WHEN excluded.channel_type != '' THEN excluded.channel_type ELSE channels.channel_type END,
                    name = CASE WHEN excluded.name != '' THEN excluded.name ELSE channels.name END,
                    topic = CASE WHEN excluded.topic != '' THEN excluded.topic ELSE channels.topic END,
                    purpose = CASE WHEN excluded.purpose != '' THEN excluded.purpose ELSE channels.purpose END,
                    members_json = CASE WHEN excluded.members_json != '[]' THEN excluded.members_json ELSE channels.members_json END,
                    is_private = excluded.is_private,
                    is_archived = excluded.is_archived,
                    is_dm = excluded.is_dm,
                    is_mpim = excluded.is_mpim,
                    unread_count = excluded.unread_count,
                    last_message_ts = CASE WHEN excluded.last_message_ts >= channels.last_message_ts THEN excluded.last_message_ts ELSE channels.last_message_ts END,
                    last_message_at = CASE WHEN excluded.last_message_at >= channels.last_message_at THEN excluded.last_message_at ELSE channels.last_message_at END,
                    last_snippet = CASE WHEN excluded.last_snippet != '' THEN excluded.last_snippet ELSE channels.last_snippet END,
                    metadata_json = excluded.metadata_json,
                    updated_at = excluded.updated_at
                """,
                (
                    cid,
                    workspace_id,
                    ext_id,
                    channel_type,
                    name or ext_id,
                    topic,
                    purpose,
                    json.dumps(members or []),
                    1 if is_private else 0,
                    1 if is_archived else 0,
                    1 if is_dm else 0,
                    1 if is_mpim else 0,
                    int(unread_count or 0),
                    last_message_ts,
                    last_message_at or (slack_ts_to_iso(last_message_ts) if last_message_ts else now),
                    last_snippet,
                    json.dumps(metadata or {}),
                    now,
                ),
            )
            row = conn.execute("SELECT * FROM channels WHERE channel_id = ?", (cid,)).fetchone()
        return self._chan_row(row)

    def list_channels(
        self,
        *,
        workspace_id: str | None = None,
        channel_type: str | None = None,
        limit: int = 100,
        policy: SlackPolicy | None = None,
    ) -> list[dict[str, Any]]:
        pol = self._policy(policy)
        clauses: list[str] = []
        params: list[Any] = []
        if workspace_id:
            clauses.append("workspace_id = ?")
            params.append(workspace_id)
        if channel_type:
            clauses.append("channel_type = ?")
            params.append(channel_type.strip().lower())
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        with self._connect() as conn:
            rows = conn.execute(
                f"SELECT * FROM channels {where} ORDER BY last_message_at DESC LIMIT ?",
                (*params, max(1, min(int(limit), 500))),
            ).fetchall()
        out: list[dict[str, Any]] = []
        for r in rows:
            if pol.is_ignored(
                workspace_id=r["workspace_id"],
                channel=f"{r['channel_id']} {r['external_channel_id']} {r['name']}",
                text=r["last_snippet"],
            ):
                continue
            item = self._chan_row(r)
            item["last_snippet"] = pol.redact_text(item["last_snippet"])
            out.append(item)
        return out

    def get_channel(self, channel_id: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM channels WHERE channel_id = ?", (channel_id,)).fetchone()
        return self._chan_row(row) if row else None

    def _chan_row(self, r: sqlite3.Row) -> dict[str, Any]:
        return {
            "channel_id": r["channel_id"],
            "workspace_id": r["workspace_id"],
            "external_channel_id": r["external_channel_id"],
            "channel_type": r["channel_type"],
            "name": r["name"],
            "topic": r["topic"],
            "purpose": r["purpose"],
            "members": json.loads(r["members_json"] or "[]"),
            "is_private": bool(r["is_private"]),
            "is_archived": bool(r["is_archived"]),
            "is_dm": bool(r["is_dm"]),
            "is_mpim": bool(r["is_mpim"]),
            "unread_count": int(r["unread_count"] or 0),
            "last_message_ts": r["last_message_ts"],
            "last_message_at": r["last_message_at"],
            "last_snippet": r["last_snippet"],
            "metadata": json.loads(r["metadata_json"] or "{}"),
            "updated_at": r["updated_at"],
        }

    # ── Messages, Threads, Reactions & Non-Destructive History ───────────────

    def upsert_message(
        self,
        *,
        channel_id: str,
        workspace_id: str = "",
        account_id: str = "",
        external_ts: str = "",
        thread_ts: str = "",
        reply_count: int = 0,
        user_id: str = "",
        sender_name: str = "",
        direction: str = "inbound",
        subtype: str = "",
        body: str = "",
        files: list[dict[str, Any]] | None = None,
        reactions: list[dict[str, Any]] | None = None,
        blocks: list[dict[str, Any]] | None = None,
        sent_at: str = "",
        source: str = "live_sync",
        raw: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        ts_val = str(external_ts or "").strip()
        iso_ts = sent_at or (slack_ts_to_iso(ts_val) if ts_val else _utc_now())
        now = _utc_now()
        files_seed = json.dumps(files or [], sort_keys=True) if files else ""
        dedup_seed = f"{channel_id}|{ts_val or ''}|{sender_name}|{iso_ts}|{body}|{files_seed}"
        mid = (
            f"{channel_id}:{ts_val}"
            if ts_val
            else f"{channel_id}:{_sha256_text(dedup_seed)[:20]}"
        )
        eff_sender = sender_name or (self.resolve_user_name(workspace_id, user_id) if workspace_id and user_id else user_id)
        digest = _sha256_text(f"{mid}|{eff_sender}|{iso_ts}|{body}")

        with self._connect() as conn:
            existing = conn.execute("SELECT * FROM messages WHERE message_id = ?", (mid,)).fetchone()
            if existing:
                edit_hist = json.loads(existing["edit_history_json"] or "[]")
                if existing["body"] != body and body:
                    edit_hist.append({"previous_body": existing["body"], "recorded_at": now})
                conn.execute(
                    """
                    UPDATE messages
                    SET body=?, thread_ts=?, reply_count=?, edit_history_json=?,
                        files_json=?, reactions_json=?, blocks_json=?, sha256=?, updated_at=?
                    WHERE message_id=?
                    """,
                    (
                        body or existing["body"],
                        thread_ts or existing["thread_ts"],
                        max(int(reply_count or 0), int(existing["reply_count"] or 0)),
                        json.dumps(edit_hist),
                        json.dumps(files if files is not None else json.loads(existing["files_json"] or "[]")),
                        json.dumps(reactions if reactions is not None else json.loads(existing["reactions_json"] or "[]")),
                        json.dumps(blocks if blocks is not None else json.loads(existing["blocks_json"] or "[]")),
                        digest,
                        now,
                        mid,
                    ),
                )
            else:
                conn.execute(
                    """
                    INSERT INTO messages (
                        message_id, channel_id, workspace_id, account_id, external_ts, thread_ts,
                        reply_count, user_id, sender_name, direction, subtype, body, original_text,
                        edit_history_json, files_json, reactions_json, blocks_json, sent_at,
                        source, sha256, raw_json, created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, '[]', ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        mid,
                        channel_id,
                        workspace_id,
                        account_id,
                        ts_val,
                        thread_ts,
                        int(reply_count or 0),
                        user_id,
                        eff_sender,
                        direction,
                        subtype,
                        body,
                        body,
                        json.dumps(files or []),
                        json.dumps(reactions or []),
                        json.dumps(blocks or []),
                        iso_ts,
                        source,
                        digest,
                        json.dumps(raw or {}),
                        now,
                        now,
                    ),
                )
            self._upsert_fts(
                conn,
                item_type="message",
                item_id=mid,
                workspace_id=workspace_id,
                channel_id=channel_id,
                author=eff_sender,
                title=thread_ts or ts_val or channel_id,
                body=body,
                timestamp=iso_ts,
            )
            conn.execute(
                """
                UPDATE channels
                SET last_message_ts = CASE WHEN ? >= last_message_ts THEN ? ELSE last_message_ts END,
                    last_message_at = CASE WHEN ? >= last_message_at THEN ? ELSE last_message_at END,
                    last_snippet = CASE WHEN ? >= last_message_at THEN ? ELSE last_snippet END,
                    updated_at = ?
                WHERE channel_id = ?
                """,
                (ts_val, ts_val, iso_ts, iso_ts, iso_ts, body[:180], now, channel_id),
            )
            row = conn.execute("SELECT * FROM messages WHERE message_id = ?", (mid,)).fetchone()
        self._evaluate_watch_rules(
            workspace_id=workspace_id,
            channel_id=channel_id,
            author=eff_sender,
            text=body,
            item_ref=mid,
        )
        return self._msg_row(row, policy=None)

    def mark_message_deleted_remotely(self, channel_id: str, external_ts: str) -> dict[str, Any] | None:
        """Non-destructively mark a message as deleted remotely while preserving original_text & sha256."""
        mid = f"{channel_id}:{external_ts}"
        now = _utc_now()
        with self._connect() as conn:
            conn.execute(
                "UPDATE messages SET deleted_remotely_at = ?, updated_at = ? WHERE message_id = ?",
                (now, now, mid),
            )
            row = conn.execute("SELECT * FROM messages WHERE message_id = ?", (mid,)).fetchone()
        return self._msg_row(row, policy=None) if row else None

    def get_messages(
        self,
        channel_id: str,
        *,
        limit: int = 100,
        policy: SlackPolicy | None = None,
    ) -> list[dict[str, Any]]:
        pol = self._policy(policy)
        pol.assert_allowed(channel=channel_id)
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM messages WHERE channel_id = ? ORDER BY sent_at DESC LIMIT ?",
                (channel_id, max(1, min(int(limit), 500))),
            ).fetchall()
        out: list[dict[str, Any]] = []
        for r in rows:
            if pol.is_ignored(
                account_id=r["account_id"],
                workspace_id=r["workspace_id"],
                channel=r["channel_id"],
                user=r["sender_name"],
                thread_ts=r["thread_ts"],
                text=r["body"],
            ):
                continue
            out.append(self._msg_row(r, policy=pol))
        return out

    def get_thread_replies(
        self,
        channel_id: str,
        thread_ts: str,
        *,
        limit: int = 200,
        policy: SlackPolicy | None = None,
    ) -> list[dict[str, Any]]:
        pol = self._policy(policy)
        pol.assert_allowed(channel=channel_id, thread_ts=thread_ts)
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT * FROM messages
                WHERE channel_id = ? AND (thread_ts = ? OR external_ts = ?)
                ORDER BY sent_at ASC LIMIT ?
                """,
                (channel_id, thread_ts, thread_ts, max(1, min(int(limit), 500))),
            ).fetchall()
        out: list[dict[str, Any]] = []
        for r in rows:
            if pol.is_ignored(
                account_id=r["account_id"],
                workspace_id=r["workspace_id"],
                channel=r["channel_id"],
                user=r["sender_name"],
                thread_ts=r["thread_ts"],
                text=r["body"],
            ):
                continue
            out.append(self._msg_row(r, policy=pol))
        return out

    def _msg_row(self, r: sqlite3.Row, *, policy: SlackPolicy | None) -> dict[str, Any]:
        body = policy.redact_text(r["body"]) if policy else r["body"]
        orig = policy.redact_text(r["original_text"]) if policy else r["original_text"]
        return {
            "message_id": r["message_id"],
            "channel_id": r["channel_id"],
            "workspace_id": r["workspace_id"],
            "account_id": r["account_id"],
            "external_ts": r["external_ts"],
            "thread_ts": r["thread_ts"],
            "reply_count": int(r["reply_count"] or 0),
            "user_id": r["user_id"],
            "sender_name": r["sender_name"],
            "direction": r["direction"],
            "subtype": r["subtype"],
            "body": body,
            "original_text": orig,
            "edit_history": json.loads(r["edit_history_json"] or "[]"),
            "files": json.loads(r["files_json"] or "[]"),
            "reactions": json.loads(r["reactions_json"] or "[]"),
            "blocks": json.loads(r["blocks_json"] or "[]"),
            "sent_at": r["sent_at"],
            "deleted_remotely_at": r["deleted_remotely_at"],
            "source": r["source"],
            "sha256": r["sha256"],
        }

    # ── Files ────────────────────────────────────────────────────────────────

    def upsert_file(
        self,
        *,
        workspace_id: str,
        external_file_id: str,
        channel_id: str = "",
        message_ts: str = "",
        name: str = "",
        title: str = "",
        mimetype: str = "",
        filetype: str = "",
        size_bytes: int = 0,
        url_private: str = "",
        local_path: str = "",
        sha256: str = "",
        downloaded_at: str = "",
        metadata: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        fid = f"slack:{workspace_id}:file:{external_file_id}"
        now = _utc_now()
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO files (
                    file_id, workspace_id, channel_id, message_ts, external_file_id, name, title,
                    mimetype, filetype, size_bytes, url_private, local_path, sha256, downloaded_at,
                    metadata_json, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(file_id) DO UPDATE SET
                    channel_id = CASE WHEN excluded.channel_id != '' THEN excluded.channel_id ELSE files.channel_id END,
                    local_path = CASE WHEN excluded.local_path != '' THEN excluded.local_path ELSE files.local_path END,
                    sha256 = CASE WHEN excluded.sha256 != '' THEN excluded.sha256 ELSE files.sha256 END,
                    downloaded_at = CASE WHEN excluded.downloaded_at != '' THEN excluded.downloaded_at ELSE files.downloaded_at END,
                    metadata_json = excluded.metadata_json
                """,
                (
                    fid,
                    workspace_id,
                    channel_id,
                    message_ts,
                    external_file_id,
                    name,
                    title or name,
                    mimetype,
                    filetype,
                    int(size_bytes or 0),
                    url_private,
                    local_path,
                    sha256,
                    downloaded_at,
                    json.dumps(metadata or {}),
                    now,
                ),
            )
            self._upsert_fts(
                conn,
                item_type="file",
                item_id=fid,
                workspace_id=workspace_id,
                channel_id=channel_id,
                author="",
                title=title or name,
                body=f"{name} {title} {mimetype} {filetype}".strip(),
                timestamp=now,
            )
            row = conn.execute("SELECT * FROM files WHERE file_id = ?", (fid,)).fetchone()
        return self._file_row(row)

    def list_files(
        self,
        *,
        workspace_id: str | None = None,
        channel_id: str | None = None,
        limit: int = 100,
        policy: SlackPolicy | None = None,
    ) -> list[dict[str, Any]]:
        pol = self._policy(policy)
        clauses: list[str] = []
        params: list[Any] = []
        if workspace_id:
            clauses.append("workspace_id = ?")
            params.append(workspace_id)
        if channel_id:
            clauses.append("channel_id = ?")
            params.append(channel_id)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        with self._connect() as conn:
            rows = conn.execute(
                f"SELECT * FROM files {where} ORDER BY created_at DESC LIMIT ?",
                (*params, max(1, min(int(limit), 500))),
            ).fetchall()
        return [
            self._file_row(r)
            for r in rows
            if not pol.is_ignored(workspace_id=r["workspace_id"], channel=r["channel_id"], text=r["name"])
        ]

    def _file_row(self, r: sqlite3.Row) -> dict[str, Any]:
        return {
            "file_id": r["file_id"],
            "workspace_id": r["workspace_id"],
            "channel_id": r["channel_id"],
            "message_ts": r["message_ts"],
            "external_file_id": r["external_file_id"],
            "name": r["name"],
            "title": r["title"],
            "mimetype": r["mimetype"],
            "filetype": r["filetype"],
            "size_bytes": int(r["size_bytes"] or 0),
            "url_private": r["url_private"],
            "local_path": r["local_path"],
            "sha256": r["sha256"],
            "downloaded_at": r["downloaded_at"],
            "metadata": json.loads(r["metadata_json"] or "{}"),
            "created_at": r["created_at"],
        }

    # ── Webhooks & Drafts ────────────────────────────────────────────────────

    def upsert_webhook(
        self,
        *,
        webhook_id: str,
        name: str,
        workspace_id: str = "",
        channel_name: str = "",
        url_preview: str = "",
    ) -> dict[str, Any]:
        now = _utc_now()
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO webhooks (webhook_id, name, workspace_id, channel_name, token_configured, url_preview, created_at, updated_at)
                VALUES (?, ?, ?, ?, 1, ?, ?, ?)
                ON CONFLICT(webhook_id) DO UPDATE SET
                    name = excluded.name,
                    workspace_id = excluded.workspace_id,
                    channel_name = excluded.channel_name,
                    url_preview = excluded.url_preview,
                    updated_at = excluded.updated_at
                """,
                (webhook_id, name, workspace_id, channel_name, url_preview, now, now),
            )
            row = conn.execute("SELECT * FROM webhooks WHERE webhook_id = ?", (webhook_id,)).fetchone()
        return dict(row)

    def list_webhooks(self) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute("SELECT * FROM webhooks ORDER BY updated_at DESC").fetchall()
        return [dict(r) for r in rows]

    def save_draft(
        self,
        *,
        kind: str = "message",
        body: str = "",
        workspace_id: str = "",
        channel_id: str = "",
        thread_ts: str = "",
        target_label: str = "",
        files: list[str] | None = None,
        scheduled_for: str = "",
        status: str = "dry_run_preview",
        draft_id: str | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        did = draft_id or f"drf_{uuid.uuid4().hex[:12]}"
        now = _utc_now()
        with self._connect() as conn:
            existing = conn.execute("SELECT * FROM drafts WHERE draft_id = ?", (did,)).fetchone()
            if existing:
                conn.execute(
                    """
                    UPDATE drafts
                    SET workspace_id=?, channel_id=?, thread_ts=?, kind=?, target_label=?, body=?,
                        files_json=?, scheduled_for=?, status=?, last_preview_at=?, metadata_json=?, updated_at=?
                    WHERE draft_id=?
                    """,
                    (
                        workspace_id or existing["workspace_id"],
                        channel_id or existing["channel_id"],
                        thread_ts or existing["thread_ts"],
                        kind,
                        target_label or existing["target_label"],
                        body,
                        json.dumps(files if files is not None else json.loads(existing["files_json"] or "[]")),
                        scheduled_for or existing["scheduled_for"],
                        status,
                        now,
                        json.dumps(metadata or json.loads(existing["metadata_json"] or "{}")),
                        now,
                        did,
                    ),
                )
            else:
                conn.execute(
                    """
                    INSERT INTO drafts (
                        draft_id, workspace_id, channel_id, thread_ts, kind, target_label, body,
                        files_json, scheduled_for, status, last_preview_at, metadata_json, created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        did,
                        workspace_id,
                        channel_id,
                        thread_ts,
                        kind,
                        target_label,
                        body,
                        json.dumps(files or []),
                        scheduled_for,
                        status,
                        now,
                        json.dumps(metadata or {}),
                        now,
                        now,
                    ),
                )
            row = conn.execute("SELECT * FROM drafts WHERE draft_id = ?", (did,)).fetchone()
        return self._draft_row(row)

    def mark_draft_published(self, draft_id: str, published_ts: str = "") -> None:
        now = _utc_now()
        with self._connect() as conn:
            conn.execute(
                "UPDATE drafts SET status='published', published_ts=?, updated_at=? WHERE draft_id=?",
                (published_ts, now, draft_id),
            )

    def list_drafts(self, *, workspace_id: str | None = None, limit: int = 50) -> list[dict[str, Any]]:
        sql = "SELECT * FROM drafts"
        params: list[Any] = []
        if workspace_id:
            sql += " WHERE workspace_id = ?"
            params.append(workspace_id)
        sql += " ORDER BY updated_at DESC LIMIT ?"
        params.append(max(1, min(int(limit), 200)))
        with self._connect() as conn:
            rows = conn.execute(sql, params).fetchall()
        return [self._draft_row(r) for r in rows]

    def delete_draft(self, draft_id: str) -> bool:
        with self._connect() as conn:
            cur = conn.execute("DELETE FROM drafts WHERE draft_id = ?", (draft_id,))
            return cur.rowcount > 0

    def _draft_row(self, r: sqlite3.Row) -> dict[str, Any]:
        return {
            "draft_id": r["draft_id"],
            "workspace_id": r["workspace_id"],
            "channel_id": r["channel_id"],
            "thread_ts": r["thread_ts"],
            "kind": r["kind"],
            "target_label": r["target_label"],
            "body": r["body"],
            "files": json.loads(r["files_json"] or "[]"),
            "scheduled_for": r["scheduled_for"],
            "status": r["status"],
            "last_preview_at": r["last_preview_at"],
            "published_ts": r["published_ts"],
            "metadata": json.loads(r["metadata_json"] or "{}"),
            "created_at": r["created_at"],
            "updated_at": r["updated_at"],
        }

    # ── Watch Rules & Audit Log ──────────────────────────────────────────────

    def add_watch_rule(
        self,
        *,
        name: str,
        workspace_id: str = "all",
        channel_filter: str = "",
        event_types: list[str] | None = None,
        keyword: str = "",
        regex: str = "",
        sender_filter: str = "",
        mentions_only: bool = False,
        action: str = "notify_agent_board",
        action_config: dict[str, Any] | None = None,
        cooldown_seconds: int = 10,
    ) -> dict[str, Any]:
        rid = f"wch_{uuid.uuid4().hex[:10]}"
        now = _utc_now()
        ev_list = event_types or ["message_added"]
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO watch_rules (
                    rule_id, name, workspace_id, channel_filter, event_types_json, keyword, regex,
                    sender_filter, mentions_only, action, action_config_json, cooldown_seconds, enabled, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?)
                """,
                (
                    rid,
                    name,
                    workspace_id.strip() or "all",
                    channel_filter,
                    json.dumps(ev_list),
                    keyword,
                    regex,
                    sender_filter,
                    1 if mentions_only else 0,
                    action,
                    json.dumps(action_config or {}),
                    int(max(0, cooldown_seconds)),
                    now,
                ),
            )
            row = conn.execute("SELECT * FROM watch_rules WHERE rule_id = ?", (rid,)).fetchone()
        return self._rule_row(row)

    def list_watch_rules(self) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute("SELECT * FROM watch_rules ORDER BY created_at DESC").fetchall()
        return [self._rule_row(r) for r in rows]

    def toggle_watch_rule(self, rule_id: str, enabled: bool) -> bool:
        with self._connect() as conn:
            cur = conn.execute("UPDATE watch_rules SET enabled=? WHERE rule_id=?", (1 if enabled else 0, rule_id))
            return cur.rowcount > 0

    def delete_watch_rule(self, rule_id: str) -> bool:
        with self._connect() as conn:
            cur = conn.execute("DELETE FROM watch_rules WHERE rule_id = ?", (rule_id,))
            return cur.rowcount > 0

    def _rule_row(self, r: sqlite3.Row) -> dict[str, Any]:
        return {
            "rule_id": r["rule_id"],
            "name": r["name"],
            "workspace_id": r["workspace_id"],
            "channel_filter": r["channel_filter"],
            "event_types": json.loads(r["event_types_json"] or '["message_added"]'),
            "keyword": r["keyword"],
            "regex": r["regex"],
            "sender_filter": r["sender_filter"],
            "mentions_only": bool(r["mentions_only"]),
            "action": r["action"],
            "action_config": json.loads(r["action_config_json"] or "{}"),
            "cooldown_seconds": int(r["cooldown_seconds"] or 10),
            "enabled": bool(r["enabled"]),
            "hits_count": int(r["hits_count"] or 0),
            "last_hit_at": r["last_hit_at"],
            "created_at": r["created_at"],
        }

    def _evaluate_watch_rules(
        self,
        *,
        workspace_id: str,
        channel_id: str,
        author: str,
        text: str,
        item_ref: str,
    ) -> list[str]:
        import re

        now = _utc_now()
        matched_ids: list[str] = []
        with self._connect() as conn:
            rules = conn.execute("SELECT * FROM watch_rules WHERE enabled = 1").fetchall()
            for r in rules:
                rw = str(r["workspace_id"] or "all").strip()
                if rw not in ("all", "", workspace_id):
                    continue
                cf = str(r["channel_filter"] or "").strip().lower()
                if cf and cf not in channel_id.lower():
                    continue
                kw = str(r["keyword"] or "").strip().lower()
                rx = str(r["regex"] or "").strip()
                sf = str(r["sender_filter"] or "").strip().lower()
                if kw and kw not in text.lower():
                    continue
                if rx:
                    try:
                        if not re.search(rx, text, re.IGNORECASE):
                            continue
                    except re.error:
                        continue
                if sf and sf not in author.lower():
                    continue
                if kw or rx or sf or cf:
                    matched_ids.append(r["rule_id"])
            for rid in matched_ids:
                conn.execute(
                    "UPDATE watch_rules SET hits_count = hits_count + 1, last_hit_at = ? WHERE rule_id = ?",
                    (now, rid),
                )
        return matched_ids

    def record_audit(
        self,
        *,
        action: str,
        workspace_id: str = "",
        account_id: str = "",
        dry_run: bool = True,
        status: str = "ok",
        summary: str = "",
        details: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        aid = f"aud_{uuid.uuid4().hex[:14]}"
        now = _utc_now()
        payload_str = json.dumps(details or {}, sort_keys=True)
        digest = _sha256_text(f"{aid}|{action}|{workspace_id}|{now}|{payload_str}")
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO audit_log (audit_id, action, workspace_id, account_id, dry_run, status, summary, sha256, details_json, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (aid, action, workspace_id, account_id, 1 if dry_run else 0, status, summary, digest, payload_str, now),
            )
        return {
            "audit_id": aid,
            "action": action,
            "workspace_id": workspace_id,
            "dry_run": bool(dry_run),
            "status": status,
            "summary": summary,
            "sha256": digest,
            "created_at": now,
        }

    def list_audit_log(self, *, limit: int = 50) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM audit_log ORDER BY created_at DESC LIMIT ?",
                (max(1, min(int(limit), 500)),),
            ).fetchall()
        return [
            {
                "audit_id": r["audit_id"],
                "action": r["action"],
                "workspace_id": r["workspace_id"],
                "account_id": r["account_id"],
                "dry_run": bool(r["dry_run"]),
                "status": r["status"],
                "summary": r["summary"],
                "sha256": r["sha256"],
                "details": json.loads(r["details_json"] or "{}"),
                "created_at": r["created_at"],
            }
            for r in rows
        ]

    # ── FTS5 Search & Stats ──────────────────────────────────────────────────

    def search(
        self,
        query: str,
        *,
        workspace_id: str | None = None,
        channel_id: str | None = None,
        item_type: str | None = None,
        limit: int = 30,
        policy: SlackPolicy | None = None,
    ) -> list[dict[str, Any]]:
        pol = self._policy(policy)
        clean_q = (query or "").strip()
        if not clean_q:
            return []
        safe_q = " ".join(f'"{tok.replace(chr(34), "")}"' for tok in clean_q.split() if tok.strip())
        clauses = ["vault_fts MATCH ?"]
        params: list[Any] = [safe_q]
        if workspace_id:
            clauses.append("workspace_id = ?")
            params.append(workspace_id)
        if channel_id:
            clauses.append("channel_id = ?")
            params.append(channel_id)
        if item_type:
            clauses.append("item_type = ?")
            params.append(item_type.strip().lower())
        sql = f"""
            SELECT item_type, item_id, workspace_id, channel_id, author, title, body, timestamp,
                   bm25(vault_fts) AS rank
            FROM vault_fts
            WHERE {' AND '.join(clauses)}
            ORDER BY rank ASC
            LIMIT ?
        """
        with self._connect() as conn:
            rows = conn.execute(sql, (*params, max(1, min(int(limit) * 2, 400)))).fetchall()
        results: list[dict[str, Any]] = []
        for r in rows:
            if pol.is_ignored(
                workspace_id=r["workspace_id"],
                channel=r["channel_id"],
                user=r["author"],
                text=r["body"],
            ):
                continue
            results.append(
                {
                    "item_type": r["item_type"],
                    "item_id": r["item_id"],
                    "workspace_id": r["workspace_id"],
                    "channel_id": r["channel_id"],
                    "author": r["author"],
                    "title": pol.redact_text(r["title"]),
                    "snippet": pol.redact_text(r["body"])[:360],
                    "timestamp": r["timestamp"],
                }
            )
            if len(results) >= limit:
                break
        return results

    def get_stats(self, *, policy: SlackPolicy | None = None) -> dict[str, Any]:
        pol = self._policy(policy)
        with self._connect() as conn:
            counts = {
                "accounts": conn.execute("SELECT COUNT(*) FROM accounts").fetchone()[0],
                "workspaces": conn.execute("SELECT COUNT(*) FROM workspaces").fetchone()[0],
                "channels": conn.execute("SELECT COUNT(*) FROM channels").fetchone()[0],
                "users": conn.execute("SELECT COUNT(*) FROM users").fetchone()[0],
                "messages": conn.execute("SELECT COUNT(*) FROM messages").fetchone()[0],
                "files": conn.execute("SELECT COUNT(*) FROM files").fetchone()[0],
                "webhooks": conn.execute("SELECT COUNT(*) FROM webhooks").fetchone()[0],
                "drafts": conn.execute("SELECT COUNT(*) FROM drafts WHERE status != 'published'").fetchone()[0],
                "watch_rules": conn.execute("SELECT COUNT(*) FROM watch_rules WHERE enabled = 1").fetchone()[0],
            }
        return {
            "db_path": str(self.db_path),
            "counts": counts,
            "policy_locked": pol.locked,
            "read_only_mode": pol.read_only_mode,
        }

    # ── SHA-256 Verified Export Bundle ───────────────────────────────────────

    def export_archive_bundle(
        self,
        *,
        workspace_id: str | None = None,
        channel_id: str | None = None,
        output_dir: Path | None = None,
        label: str = "slack-archive",
        policy: SlackPolicy | None = None,
    ) -> dict[str, Any]:
        pol = self._policy(policy)
        base_out = ensure_private_dir(output_dir or get_default_exports_dir())
        stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        safe_label = "".join(c if c.isalnum() or c in "-_" else "_" for c in (label or "slack-archive"))[:48]
        bundle_dir = ensure_private_dir(base_out / f"{safe_label}_{stamp}")

        workspaces = self.list_workspaces(policy=pol)
        channels = self.list_channels(workspace_id=workspace_id, limit=500, policy=pol)
        if channel_id:
            channels = [c for c in channels if c["channel_id"] == channel_id]
        messages: list[dict[str, Any]] = []
        for ch in channels:
            messages.extend(self.get_messages(ch["channel_id"], limit=500, policy=pol))
        files_list = self.list_files(workspace_id=workspace_id, channel_id=channel_id, limit=500, policy=pol)

        json_path = bundle_dir / "archive.json"
        json_path.write_text(
            json.dumps(
                {
                    "exported_at": _utc_now(),
                    "workspace_filter": workspace_id or "all",
                    "channel_filter": channel_id or "all",
                    "workspaces": workspaces,
                    "channels": channels,
                    "messages": messages,
                    "files": files_list,
                },
                indent=2,
            )
            + "\n",
            encoding="utf-8",
        )

        csv_path = bundle_dir / "messages.csv"
        with csv_path.open("w", newline="", encoding="utf-8") as fh:
            w = csv.writer(fh)
            w.writerow(["message_id", "workspace_id", "channel_id", "external_ts", "thread_ts", "sender_name", "sent_at", "body", "sha256"])
            for m in messages:
                w.writerow([
                    m["message_id"],
                    m["workspace_id"],
                    m["channel_id"],
                    m["external_ts"],
                    m["thread_ts"],
                    m["sender_name"],
                    m["sent_at"],
                    m["body"],
                    m["sha256"],
                ])

        md_lines = [
            f"# Roshi's Slack MCP — Verified Local Archive ({workspace_id or 'All Workspaces'})",
            f"- Exported: `{_utc_now()}`",
            f"- Workspaces: `{len(workspaces)}` | Channels: `{len(channels)}` | Messages: `{len(messages)}` | Files: `{len(files_list)}`",
            "",
            "## Messages",
        ]
        for m in messages[:300]:
            thread_note = f" (thread `{m['thread_ts']}`)" if m["thread_ts"] else ""
            md_lines.append(
                f"- **[{m['channel_id']}] {m['sent_at']} — {m['sender_name']}**{thread_note}: {m['body'][:300]} (`{m['sha256'][:12]}`)"
            )
        md_path = bundle_dir / "archive.md"
        md_path.write_text("\n".join(md_lines) + "\n", encoding="utf-8")

        files = [json_path, csv_path, md_path]
        manifest = {
            "service": "roshi-slack-mcp",
            "exported_at": _utc_now(),
            "workspace_filter": workspace_id or "all",
            "channel_filter": channel_id or "all",
            "counts": {
                "workspaces": len(workspaces),
                "channels": len(channels),
                "messages": len(messages),
                "files": len(files_list),
            },
            "files": [{"name": f.name, "bytes": f.stat().st_size, "sha256": _sha256_file(f)} for f in files],
        }
        manifest_path = bundle_dir / "manifest.json"
        manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
        manifest_sha = _sha256_file(manifest_path)

        self.record_audit(
            action="export_archive_bundle",
            workspace_id=workspace_id or "all",
            dry_run=False,
            status="ok",
            summary=f"Exported {len(channels)} channels, {len(messages)} messages to {bundle_dir}",
            details={"manifest_sha256": manifest_sha, "bundle_dir": str(bundle_dir)},
        )
        return {
            "status": "exported",
            "bundle_dir": str(bundle_dir),
            "manifest_path": str(manifest_path),
            "manifest_sha256": manifest_sha,
            "counts": manifest["counts"],
            "files": manifest["files"],
        }
