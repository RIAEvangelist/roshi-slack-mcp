# Roshi's Slack MCP (`roshi-slack-mcp`)

![Roshi's Slack MCP](assets/roshi-slack-mcp-header.png)

> **100% Local-First Hybrid Slack MCP Server, CLI & Studio Dashboard** (`https://roshi.slack.local/`, port `8822`) — built for **Antigravity, Hermes, OpenClaw, Claude Code, Codex, VS Code / Copilot**, and headless scripts.

## Why Roshi's Slack MCP?

- **Hybrid Connection Engine**:
  1. **Live `app.slack.com` via TWiN's Bridge MV3** — zero remote-debugging prompts, explicit Chrome/Edge `--profile-directory` targeting, and Roshi's visual *"Under Agent Control"* tab indicator.
  2. **Official Slack API (`xoxb-` / `xoxp-`)** — workspaces, public & private channels, DMs (`im`) & group DMs (`mpim`), threads (`thread_ts`), emoji reactions, file metadata/downloads, and `files.getUploadURLExternal` uploads.
  3. **Socket Mode (`xapp-`)** — zero-dependency stdlib TLS WebSocket event stream (`message`, `message_changed`, `message_deleted`, `app_mention`, `file_shared`) writing straight into the local vault.
  4. **Incoming Webhooks** — DPAPI / PBKDF2-HMAC-SHA256 encrypted webhook URL storage with redacted dry-run-gated delivery.
  5. **Offline Slack Workspace Export Importer** — ingest Slack Workspace Export `.zip` archives or folders (`users.json`, `channels.json`, `groups.json`, `dms.json`, `mpims.json`, and per-channel JSON logs).
- **Non-Destructive SHA-256 SQLite FTS5 Vault**:
  - Stored strictly outside source repos under `%LOCALAPPDATA%\TWiN\Roshi-MCP\slack\` (Windows), `~/Library/Application Support/TWiN/Roshi-MCP/slack/` (macOS), or `${XDG_DATA_HOME:-~/.local/share}/TWiN/Roshi-MCP/slack/` (Linux).
  - Preserves `original_text`, `edit_history`, `deleted_remotely_at`, and SHA-256 digests on every message, plus verifiable export bundles (`archive.json`, `messages.csv`, `archive.md`, `manifest.json`).
- **Strict Safety & Endpoint Hygiene**:
  - Every outbound send, edit, delete, reaction, file upload, scheduled message, and webhook defaults to `dry_run=True` preview (`confirm=True` required for live mutations).
  - CLI-lockable privacy policy (`roshi-slack-cli policy lock`) with channel/user/workspace/keyword ignore lists and token/OTP/SSN redaction (`PolicyLockedError`).
  - Smart App Control / Avast safe process identity — zero runtime PE `.exe` patching.
  - On-demand lifecycle (`auto_start=False` in `roshi-server-manager-mcp`), `local_only` default hosting (`127.0.0.1:8822`) with opt-in Intranet QR sharing (`https://roshi.slack.local/`).

## Quick Install

```bash
git clone https://github.com/RIAEvangelist/roshi-slack-mcp.git
cd roshi-slack-mcp
pip install -e ".[dev]"
roshi-slack-cli doctor
```

## Documentation

Browse the concise topic-focused docs in [`site/`](site/index.html) or online at [https://riaevangelist.github.io/roshi-slack-mcp/](https://riaevangelist.github.io/roshi-slack-mcp/).

## License

MIT License — see [LICENSE](LICENSE).
