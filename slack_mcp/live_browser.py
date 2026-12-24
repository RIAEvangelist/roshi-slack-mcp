"""Live Browser Controller for `app.slack.com` — TWiN's Bridge MV3 first.

Follows Roshi's `twin-bridge-first.md`, `roshi-google-web-signin.md`, and `mcp-auth-attention.md` standards:
  1. Always tries **TWiN's Bridge MV3 extension** (`ensure_twin_bridge_session(..., raise_if_installed=True)`)
     first so there are ZERO "Allow remote debugging?" prompts and ZERO browser freezes.
  2. Resolves the exact owning browser `--profile-directory` via `browser_profiles.py`.
  3. Injects Roshi's "Under Agent Control" tab indicator while driving `app.slack.com` and clears
     it cleanly on exit.
  4. Never collects passwords or bypasses SSO/2FA/CAPTCHAs — reports honest `needs_user_login` status.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import os
from pathlib import Path
from typing import Any

from . import SERVICE_ID, SERVICE_NAME, SLACK_APP_URL
from .browser_profiles import (
    discover_browser_profiles,
    find_browser_executable,
    resolve_profile_for_account,
)
from .config import ensure_private_dir, get_default_config_dir, get_shared_dir
from .policy import SlackPolicy, load_policy
from .roshi_ecosystem import notify_speech
from .twin_bridge_client import (
    TwinBridgeClient,
    TwinBridgeInstalledButUnavailableError,
    ensure_twin_bridge_session,
    get_twin_bridge_status,
)
from .vault import SlackVault

AUTH_PREFS_FILENAME = "auth_preferences.json"
_SLACK_MATCH_PREFIXES = ["https://app.slack.com/", "https://slack.com/signin"]
_LOGIN_URL_HINTS = ("/signin", "/workspace-signin", "/ssb/signin", "/openid", "/sso")


def get_preferred_browser(config_dir: Path | None = None) -> dict[str, Any]:
    for base in (Path(config_dir or get_default_config_dir()), get_shared_dir()):
        p = base / AUTH_PREFS_FILENAME
        if p.is_file():
            try:
                raw = json.loads(p.read_text(encoding="utf-8"))
                if isinstance(raw, dict):
                    return raw
            except Exception:
                pass
    return {"preferred_browser": "chrome", "profile_directory": ""}


def set_preferred_browser(
    browser_id: str,
    *,
    profile_directory: str = "",
    config_dir: Path | None = None,
) -> dict[str, Any]:
    data = get_preferred_browser(config_dir)
    data["preferred_browser"] = str(browser_id or "chrome").strip().lower()
    if profile_directory:
        data["profile_directory"] = profile_directory
    path = ensure_private_dir(Path(config_dir or get_default_config_dir())) / AUTH_PREFS_FILENAME
    path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    return data


def get_browser_diagnostics(
    *,
    browser_id: str | None = None,
    profile_directory: str | None = None,
    config_dir: Path | None = None,
) -> dict[str, Any]:
    prefs = get_preferred_browser(config_dir)
    eff_browser = (browser_id or prefs.get("preferred_browser") or "chrome").strip().lower()
    eff_profile = (profile_directory or prefs.get("profile_directory") or "").strip()
    browsers = [
        {"id": bid, "name": label, "installed": bool(find_browser_executable(bid))}
        for bid, label in (("chrome", "Google Chrome"), ("msedge", "Microsoft Edge"), ("brave", "Brave"), ("chromium", "Chromium"))
        if find_browser_executable(bid)
    ] or [{"id": "chrome", "name": "Google Chrome", "installed": False}]
    profiles = discover_browser_profiles(eff_browser)
    bridge = get_twin_bridge_status(
        browser_id=eff_browser,
        profile_directory=eff_profile or None,
        mcp_id=SERVICE_ID,
    )
    return {
        "preferred_browser": eff_browser,
        "preferred_profile": eff_profile,
        "installed_browsers": browsers,
        "profiles": profiles,
        "twin_bridge": {
            "server_manager_online": bool(bridge.get("server_manager_online")),
            "extension_installed": bool(bridge.get("extension_installed")),
            "connected": bool(bridge.get("connected")),
            "active_session_count": int(bridge.get("active_session_count") or 0),
        },
    }


class SlackBrowserController:
    """Live `app.slack.com` session manager via TWiN's Bridge MV3."""

    def __init__(
        self,
        *,
        vault: SlackVault | None = None,
        config_dir: Path | None = None,
        policy: SlackPolicy | None = None,
    ) -> None:
        self.config_dir = config_dir
        self.vault = vault or SlackVault(config_dir=config_dir)
        self._policy_override = policy

    def _policy(self) -> SlackPolicy:
        return self._policy_override if self._policy_override is not None else load_policy(self.config_dir)

    def _resolve_target(
        self,
        *,
        browser_id: str | None = None,
        profile_directory: str | None = None,
        account_hint: str | None = None,
    ) -> tuple[str, str]:
        prefs = get_preferred_browser(self.config_dir)
        bid = (browser_id or prefs.get("preferred_browser") or "chrome").strip().lower()
        pdir = (profile_directory or prefs.get("profile_directory") or "").strip()
        if not pdir and account_hint:
            resolved = resolve_profile_for_account(browser_id=bid, account_hint=account_hint, mcp_id=SERVICE_ID)
            if isinstance(resolved, dict) and resolved.get("profile_directory"):
                pdir = str(resolved["profile_directory"])
        return bid, pdir

    def _open_bridge_page(
        self,
        target_url: str = SLACK_APP_URL,
        *,
        browser_id: str | None = None,
        profile_directory: str | None = None,
        account_hint: str | None = None,
        status_text: str = "Syncing Slack…",
        activate: bool = False,
    ) -> tuple[TwinBridgeClient, Any, dict[str, Any]]:
        bid, pdir = self._resolve_target(
            browser_id=browser_id,
            profile_directory=profile_directory,
            account_hint=account_hint,
        )
        session = ensure_twin_bridge_session(
            target_url,
            browser_id=bid,
            profile_directory=pdir or None,
            account_hint=account_hint,
            mcp_id=SERVICE_ID,
            wake_if_closed=True,
            raise_if_installed=True,
        )
        if session is None:
            raise RuntimeError(
                f"TWiN's Bridge is not connected for {bid} ({pdir or 'Default'}). "
                "Open your browser with TWiN's Bridge enabled or store an official Slack OAuth token."
            )
        client = TwinBridgeClient(
            mcp_id=SERVICE_ID,
            session_id=str(session.get("session_id") or ""),
            browser_id=str(session.get("browser") or bid),
            profile_directory=str(session.get("profile_directory") or pdir),
            account_hint=account_hint or "",
        )
        _ctx, page, opened_new = client.open_context_and_page(
            target_url,
            match_prefixes=_SLACK_MATCH_PREFIXES,
            activate=activate,
            service_name=SERVICE_NAME,
            status_text=status_text,
        )
        return client, page, {"session": session, "opened_new": opened_new, "browser": bid, "profile": pdir}

    def connect_session(
        self,
        *,
        workspace_url: str = SLACK_APP_URL,
        browser_id: str | None = None,
        profile_directory: str | None = None,
        account_hint: str | None = None,
    ) -> dict[str, Any]:
        target = workspace_url.strip() or SLACK_APP_URL
        try:
            _client, page, meta = self._open_bridge_page(
                target,
                browser_id=browser_id,
                profile_directory=profile_directory,
                account_hint=account_hint,
                status_text="Checking Slack Session",
                activate=True,
            )
        except TwinBridgeInstalledButUnavailableError as exc:
            return {"status": "bridge_unavailable", "error": str(exc)}
        except Exception as exc:
            return {"status": "error", "error": str(exc)}

        try:
            cur_url = page.url
            low_url = cur_url.lower()
            needs_login = any(h in low_url for h in _LOGIN_URL_HINTS)
            if needs_login:
                notify_speech(
                    f"Roshi, Slack MCP needs {meta['browser']} open"
                    + (f" with profile {meta['profile']}" if meta["profile"] else "")
                    + " signed into app.slack.com.",
                    priority="normal",
                )
                return {
                    "status": "needs_user_login",
                    "url": cur_url,
                    "browser": meta["browser"],
                    "profile_directory": meta["profile"],
                    "message": "Please sign into Slack in the open browser tab (SSO/2FA never automated).",
                }

            info = page.evaluate(
                """() => {
                    const teams = [];
                    let activeTeamId = '';
                    let activeTeamName = '';
                    try {
                        const raw = localStorage.getItem('localConfig_v2');
                        if (raw) {
                            const cfg = JSON.parse(raw);
                            const tmap = cfg.teams || {};
                            for (const [tid, t] of Object.entries(tmap)) {
                                teams.push({
                                    workspace_id: tid,
                                    name: t.name || tid,
                                    domain: t.domain || '',
                                    url: t.url || ''
                                });
                            }
                            activeTeamId = cfg.lastActiveTeamId || (teams[0] && teams[0].workspace_id) || '';
                        }
                    } catch (_) {}
                    const title = document.title || '';
                    return { teams, activeTeamId, activeTeamName, title, href: location.href };
                }"""
            ) or {}
            teams = info.get("teams") or []
            for t in teams:
                wid = str(t.get("workspace_id") or "")
                if wid:
                    self.vault.upsert_workspace(
                        workspace_id=wid,
                        name=str(t.get("name") or ""),
                        domain=str(t.get("domain") or ""),
                        url=str(t.get("url") or ""),
                    )
                    self.vault.upsert_account(
                        account_id=f"slack:{wid}",
                        workspace_id=wid,
                        workspace_name=str(t.get("name") or ""),
                        team_domain=str(t.get("domain") or ""),
                        connection_mode="twin_bridge",
                        profile_directory=meta["profile"],
                        browser_id=meta["browser"],
                        status="connected",
                    )
            if not teams:
                wid = "T_WEB"
                self.vault.upsert_workspace(workspace_id=wid, name="Slack Web", url=cur_url)
                self.vault.upsert_account(
                    account_id="slack:web",
                    workspace_id=wid,
                    workspace_name="Slack Web",
                    connection_mode="twin_bridge",
                    profile_directory=meta["profile"],
                    browser_id=meta["browser"],
                    status="connected",
                )
            return {
                "status": "connected",
                "mode": "twin_bridge",
                "url": cur_url,
                "browser": meta["browser"],
                "profile_directory": meta["profile"],
                "workspaces_discovered": len(teams) or 1,
                "teams": teams,
            }
        finally:
            page.clear_indicator()

    def sync_browser_workspace(
        self,
        *,
        workspace_url: str = SLACK_APP_URL,
        limit: int = 40,
        browser_id: str | None = None,
        profile_directory: str | None = None,
        account_hint: str | None = None,
    ) -> dict[str, Any]:
        pol = self._policy()
        try:
            _client, page, meta = self._open_bridge_page(
                workspace_url or SLACK_APP_URL,
                browser_id=browser_id,
                profile_directory=profile_directory,
                account_hint=account_hint,
                status_text="Syncing Channels & Messages…",
                activate=False,
            )
        except Exception as exc:
            return {"status": "error", "error": str(exc)}

        try:
            low_url = page.url.lower()
            if any(h in low_url for h in _LOGIN_URL_HINTS):
                return {"status": "needs_user_login", "url": page.url}

            scraped = page.evaluate(
                """(maxMsgs) => {
                    const out = { workspace_id: 'T_WEB', workspace_name: document.title || 'Slack', channels: [], active_channel: '', messages: [] };
                    try {
                        const cfg = JSON.parse(localStorage.getItem('localConfig_v2') || '{}');
                        const tid = cfg.lastActiveTeamId || Object.keys(cfg.teams || {})[0] || '';
                        if (tid) {
                            out.workspace_id = tid;
                            out.workspace_name = (cfg.teams[tid] && cfg.teams[tid].name) || out.workspace_name;
                        }
                    } catch (_) {}

                    document.querySelectorAll('[data-qa="channel_sidebar_name_page"], .p-channel_sidebar__channel').forEach((el) => {
                        const name = (el.innerText || '').trim();
                        const cid = el.getAttribute('data-qa-channel-sidebar-channel-id') || el.getAttribute('data-channel-id') || '';
                        if (name) out.channels.push({ id: cid || name, name: name.replace(/^#/, '') });
                    });

                    const header = document.querySelector('[data-qa="channel_name"], .p-view_header__channel_title');
                    out.active_channel = header ? (header.innerText || '').trim().replace(/^#/, '') : 'general';

                    const msgEls = Array.from(document.querySelectorAll('[data-qa="virtual-list-item"], .c-message_kit__background'));
                    for (const el of msgEls.slice(-maxMsgs)) {
                        const senderEl = el.querySelector('[data-qa="message_sender_name"], .c-message__sender_button');
                        const bodyEl = el.querySelector('[data-qa="message-text"], .p-rich_text_section, .c-message_kit__blocks');
                        const timeEl = el.querySelector('a.c-timestamp, [data-ts]');
                        const sender = senderEl ? (senderEl.innerText || '').trim() : 'Slack Member';
                        const body = bodyEl ? (bodyEl.innerText || '').trim() : '';
                        const ts = (timeEl && (timeEl.getAttribute('data-ts') || '')) || (el.getAttribute('data-item-key') || '');
                        const attachments = [];
                        const seenAtt = new Set();
                        const pushAtt = (kind, node, explicitUrl) => {
                            if (!node) return;
                            if (node.closest && node.closest('.c-avatar, [data-qa="member_avatar"], .c-message__sender, a.c-timestamp, .c-reaction, [data-qa="reaction"], .c-emoji')) return;
                            const href = (node.getAttribute && node.getAttribute('href')) || '';
                            const src = (node.getAttribute && node.getAttribute('src')) || node.currentSrc || '';
                            const url = String(explicitUrl || href || src || '').trim();
                            const alt = ((node.getAttribute && node.getAttribute('alt')) || '').trim();
                            const title = ((node.getAttribute && node.getAttribute('title')) || '').trim();
                            const ariaLabel = ((node.getAttribute && node.getAttribute('aria-label')) || '').trim();
                            const text = (node.innerText || '').trim().slice(0, 140);
                            const name = title || alt || ariaLabel || text || (url ? url.split('/').pop().split('?')[0] : '') || kind;
                            if (!url && !alt && !title && !ariaLabel && !text) return;
                            const key = `${kind}|${url}|${name}`;
                            if (seenAtt.has(key)) return;
                            seenAtt.add(key);
                            attachments.push({ kind, name, title, alt, aria_label: ariaLabel, href, src, url });
                        };
                        el.querySelectorAll('[data-qa="file_attachment"], [data-qa="message_attachment"], [data-qa="image_file"], .c-message_kit__file, .c-file__container, .c-message_kit__attachments').forEach((n) => {
                            const link = n.querySelector('a[href]');
                            const media = n.querySelector('img[src], audio[src], video[src]');
                            const u = (link && link.getAttribute('href')) || (media && media.getAttribute('src')) || '';
                            pushAtt('file', n, u);
                        });
                        el.querySelectorAll('a[href*="files.slack.com"], a[download]').forEach((n) => pushAtt('file', n, n.getAttribute('href')));
                        el.querySelectorAll('img[src]').forEach((n) => pushAtt('image', n, n.getAttribute('src')));
                        el.querySelectorAll('audio, [data-qa*="audio"], [aria-label*="audio" i], [aria-label*="voice" i]').forEach((n) => {
                            const srcNode = n.querySelector && n.querySelector('source');
                            pushAtt('audio', n, (n.getAttribute && n.getAttribute('src')) || (srcNode && srcNode.getAttribute('src')) || '');
                        });
                        el.querySelectorAll('video, [data-qa*="video"]').forEach((n) => {
                            const srcNode = n.querySelector && n.querySelector('source');
                            pushAtt('video', n, (n.getAttribute && n.getAttribute('src')) || (srcNode && srcNode.getAttribute('src')) || '');
                        });
                        if (body || attachments.length > 0) {
                            out.messages.push({ sender, body, ts, attachments });
                        }
                    }
                    return out;
                }""",
                max(1, min(int(limit), 200)),
            ) or {}

            wid = str(scraped.get("workspace_id") or "T_WEB")
            pol.assert_allowed(workspace_id=wid)
            self.vault.upsert_workspace(workspace_id=wid, name=str(scraped.get("workspace_name") or "Slack"))

            chan_count = 0
            for ch in scraped.get("channels") or []:
                cname = str(ch.get("name") or "")
                cid = str(ch.get("id") or cname)
                if cname and not pol.is_ignored(workspace_id=wid, channel=cname):
                    self.vault.upsert_channel(workspace_id=wid, external_channel_id=cid, name=cname)
                    chan_count += 1

            active_name = str(scraped.get("active_channel") or "general")
            vchan = self.vault.upsert_channel(workspace_id=wid, external_channel_id=active_name, name=active_name)
            msg_count = 0
            for m in scraped.get("messages") or []:
                body = str(m.get("body") or "").strip()
                attachments = [
                    a
                    for a in (m.get("attachments") or [])
                    if isinstance(a, dict)
                    and any(
                        str(a.get(k) or "").strip()
                        for k in ("url", "href", "src", "name", "title", "alt", "aria_label")
                    )
                ]
                if not body and not attachments:
                    continue
                msg_ts = str(m.get("ts") or "")
                self.vault.upsert_message(
                    channel_id=vchan["channel_id"],
                    workspace_id=wid,
                    external_ts=msg_ts,
                    sender_name=str(m.get("sender") or "Slack Member"),
                    body=body,
                    files=attachments,
                    source="twin_bridge",
                )
                for idx, att in enumerate(attachments):
                    att_url = str(att.get("url") or att.get("href") or att.get("src") or "").strip()
                    att_name = str(
                        att.get("name")
                        or att.get("title")
                        or att.get("alt")
                        or att.get("aria_label")
                        or f"attachment_{idx}"
                    ).strip()
                    ext_fid = hashlib.sha256(
                        f"{vchan['channel_id']}|{msg_ts}|{idx}|{att_url}|{att_name}".encode("utf-8")
                    ).hexdigest()[:16]
                    self.vault.upsert_file(
                        workspace_id=wid,
                        external_file_id=ext_fid,
                        channel_id=vchan["channel_id"],
                        message_ts=msg_ts,
                        name=att_name,
                        title=str(att.get("title") or att_name),
                        filetype=str(att.get("kind") or "attachment"),
                        url_private=att_url,
                        metadata=att,
                    )
                msg_count += 1

            return {
                "status": "synced",
                "mode": "twin_bridge",
                "workspace_id": wid,
                "channels_discovered": chan_count,
                "messages_synced": msg_count,
                "browser": meta["browser"],
                "profile_directory": meta["profile"],
            }
        finally:
            page.clear_indicator()

    def send_browser_message(
        self,
        *,
        channel: str,
        text: str,
        thread_ts: str = "",
        dry_run: bool = True,
        confirm: bool = False,
        browser_id: str | None = None,
        profile_directory: str | None = None,
        account_hint: str | None = None,
    ) -> dict[str, Any]:
        pol = self._policy()
        pol.assert_mutation_allowed(
            "send_browser_message",
            dry_run=dry_run,
            confirm=confirm,
            channel=channel,
            thread_ts=thread_ts,
        )
        if dry_run:
            draft = self.vault.save_draft(
                kind="browser_message",
                channel_id=channel,
                thread_ts=thread_ts,
                target_label=channel,
                body=text,
            )
            return {
                "status": "dry_run_preview",
                "draft_id": draft["draft_id"],
                "channel": channel,
                "thread_ts": thread_ts,
                "body": text,
                "message": "Preview staged. Confirm channel & text, then pass dry_run=False, confirm=True.",
            }

        try:
            _client, page, meta = self._open_bridge_page(
                SLACK_APP_URL,
                browser_id=browser_id,
                profile_directory=profile_directory,
                account_hint=account_hint,
                status_text=f"Sending to {channel}…",
                activate=True,
            )
        except Exception as exc:
            return {"status": "error", "error": str(exc)}

        try:
            if any(h in page.url.lower() for h in _LOGIN_URL_HINTS):
                return {"status": "needs_user_login", "url": page.url}
            composer = page.locator('[data-qa="message_input"] [contenteditable="true"], div.ql-editor[contenteditable="true"]').first
            composer.wait_for(state="visible", timeout=15_000)
            composer.click()
            composer.fill(text)
            page.keyboard.press("Enter")
            self.vault.record_audit(
                action="send_browser_message",
                dry_run=False,
                summary=f"Sent browser message to {channel}",
            )
            return {
                "status": "sent",
                "mode": "twin_bridge",
                "channel": channel,
                "body": text,
                "browser": meta["browser"],
                "profile_directory": meta["profile"],
            }
        finally:
            page.clear_indicator()
