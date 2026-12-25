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

Browse the concise topic-focused docs in [`site/`](site/index.html) ([modes](site/modes.html), [tools](site/tools.html), [security](site/security.html)) or inspect the local Studio at `https://roshi.slack.local/`.

## Accessibility & Internationalization (WAI-ARIA 1.2 + 10 Locales)

Both the documentation site ([`site/i18n.js`](site/i18n.js)) and the local Slack Studio & Intranet sign-in experience ([`slack_mcp/dashboard.py`](slack_mcp/dashboard.py), [`slack_mcp/hosting.py`](slack_mcp/hosting.py), [`slack_mcp/lan_share.py`](slack_mcp/lan_share.py)) support standards-based accessibility and browser locale detection:

- **WAI-ARIA 1.2 & Keyboard Ergonomics:** Semantic landmarks, skip-to-content navigation, accessible labels/live status regions, responsive mobile navigation, and keyboard focus management.
- **10 Languages with RTL Support (`Intl.Locale`):** Browser auto-detection and switcher support for `en`, `es`, `fr`, `de`, `ja`, `ko`, `zh`, `ar` (RTL `dir="rtl"`), `pt`, and `hi`.

## The Wizard Nexus & Roshi Ecosystem

**Roshi's Slack MCP** (`v0.1.0`) is built by **RIAEvangelist (Roshi)** as part of **The Wizard Nexus (TWiN)** local-first AI & workspace evidence archive ecosystem:

- **The Wizard Nexus:** [https://thewizardnexus.com/](https://thewizardnexus.com/) · **Technology & Architecture:** [https://thewizardnexus.com/technology.html](https://thewizardnexus.com/technology.html)
- **Roshi MCP Environment & Storefront:** [https://roshi.thewizardnexus.com/](https://roshi.thewizardnexus.com/)
- **Companion TWiN Platforms:** **Redress** ([https://redress.thewizardnexus.com/](https://redress.thewizardnexus.com/)) · **Sentinel** ([https://sentinel.thewizardnexus.com/](https://sentinel.thewizardnexus.com/)) · **PreCrisis** ([https://precrisis.ai/](https://precrisis.ai/))
- **Local Documentation Site Source:** [site/index.html](site/index.html) (`https://roshi.slack.local/` Studio)

## License

MIT License — see [LICENSE](LICENSE). Built by **RIAEvangelist (Roshi)**; commercial storefront & ecosystem information: [https://roshi.thewizardnexus.com/](https://roshi.thewizardnexus.com/).
