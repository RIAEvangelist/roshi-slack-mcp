---
name: roshi-slack-mcp
description: >-
  100% local-first Slack MCP covering app.slack.com TWiN's Bridge Web sessions, official Slack
  OAuth/Bot/User APIs (xoxp-/xoxb-), Socket Mode (xapp-), Incoming Webhooks, offline Slack
  Workspace JSON/ZIP export imports, declarative watch rules, scheduled outbox, SHA-256 SQLite
  FTS5 vault, and dry-run-safe Studio dashboard (`https://roshi.slack.local/`).
  Use when connecting Slack, syncing workspaces/channels/DMs/threads/files, searching Slack
  history locally, importing workspace exports, or safely staging/sending Slack messages.
---

# Roshi's Slack MCP

Roshi's Slack MCP connects **Antigravity, Hermes, OpenClaw, Claude Code, Codex, VS Code / Copilot, and local CLI scripts** to Slack while keeping 100% of your vault, tokens, files, and SHA-256 archives strictly on hardware you control.

## Supported Modes & Entities
- **TWiN's Bridge MV3 (`app.slack.com`)**: Live browser session attachment with zero CDP prompts and visual "Under Agent Control" indicator.
- **Official Slack API (`xoxb-` / `xoxp-`)**: Workspace info, public/private channels, DMs/MPIMs, threads (`thread_ts`), reactions, file list/download/upload, and message posting/editing.
- **Socket Mode (`xapp-`)**: Real-time WebSocket event ingestion (`message`, `reaction_added`, `app_mention`, `file_shared`) directly into the FTS5 vault and watch rules.
- **Incoming Webhooks**: Encrypted webhook URL storage and dry-run-gated webhook posting.
- **Offline Workspace Export Importer**: Ingests Slack Workspace Export `.zip` archives or extracted folders (`users.json`, `channels.json`, `groups.json`, `dms.json`, `mpims.json`, and per-channel JSON logs).

## Core Workflows
1. **Health & Diagnostics**: Call `slack_doctor()` to inspect TWiN's Bridge readiness, vault counts, Socket Mode state, privacy policy, and Roshi ecosystem status.
2. **Connect via TWiN's Bridge First**: Call `connect_browser_session()` for `https://app.slack.com/client` with explicit browser/profile resolution.
3. **Optional Official API / Socket Mode / Webhook**: Call `store_slack_credentials(...)` (DPAPI/PBKDF2 encrypted locally) and `verify_slack_account(account_id=...)`, then `sync_slack_workspace(...)` or `manage_socket_mode(action="start", account_id=...)`.
4. **Offline Export & Search**: Call `import_slack_workspace_export(source_path=...)` and search everything with `search_slack_vault(query=...)` or export SHA-256 bundles via `export_slack_archive(...)`.
5. **Dry-Run-Gated Mutations**: Always call `send_slack_message`, `update_slack_message`, `delete_slack_message`, `manage_slack_reaction`, `upload_slack_file`, or `send_slack_webhook` with `dry_run=True` first, confirm exact channel/thread/text with the user, and only then pass `dry_run=False, confirm=True`.
6. **Studio Dashboard**: Call `open_dashboard()` to open `https://roshi.slack.local/` in a chromeless desktop app window (with theme toggle, resizable/collapsible rails, Theater & Fullscreen modes, and opt-in Intranet QR sharing via `manage_hosting`).
