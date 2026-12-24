"""Official Slack Web API (`xoxb-` / `xoxp-` / `xapp-`) & Incoming Webhook client.

Supports:
  - Encrypted per-account token storage under `<TWiN/Roshi-MCP>/slack/state/tokens/<slug>.enc.json`
    (Windows DPAPI / cross-platform authenticated PBKDF2-HMAC-SHA256).
  - Encrypted Incoming Webhook URL storage under `<TWiN/Roshi-MCP>/slack/state/webhooks/<slug>.enc.json`.
  - Workspace verification (`auth.test`, `team.info`), users (`users.list`), channels/DMs/MPIMs
    (`conversations.list`), history & thread replies (`conversations.history`, `conversations.replies`),
    and file metadata + authenticated file downloads (`files.list`).
  - Strictly dry-run-gated mutations (`post_message`, `update_message`, `delete_message`,
    `add_reaction`, `remove_reaction`, `upload_file`, `send_webhook`): ALL default to `dry_run=True`
    and require explicit `dry_run=False, confirm=True`.

SECURITY CONTRACT:
  - NEVER logs or returns raw `xoxb-`, `xoxp-`, `xapp-` tokens, signing secrets, or webhook URLs.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import re
from pathlib import Path
from typing import Any

import httpx

from . import SLACK_API_BASE_URL
from .config import (
    ensure_private_dir,
    get_default_config_dir,
    get_default_files_dir,
    mask_secret,
)
from .crypto import read_encrypted_json, write_encrypted_json
from .policy import SlackPolicy, load_policy
from .vault import SlackVault, slack_ts_to_iso

_TOKEN_SCRUB_RE = re.compile(
    r"(?:xox[bpars]-[A-Za-z0-9\-]{8,}|xapp-\d+-[A-Za-z0-9\-]{8,}|https://hooks\.slack\.com/services/[A-Za-z0-9/_-]{8,})"
)


def _scrub_tokens(text: str) -> str:
    return _TOKEN_SCRUB_RE.sub("[REDACTED-SLACK-SECRET]", str(text or ""))


def _slug(value: str) -> str:
    return "".join(ch if ch.isalnum() or ch in "-_" else "_" for ch in (value or "default").strip().lower())[:64]


def _token_path(account_id: str, config_dir: Path | None = None) -> Path:
    base = ensure_private_dir(Path(config_dir or get_default_config_dir()) / "tokens")
    return base / f"{_slug(account_id)}.enc.json"


def _webhook_path(webhook_id: str, config_dir: Path | None = None) -> Path:
    base = ensure_private_dir(Path(config_dir or get_default_config_dir()) / "webhooks")
    return base / f"{_slug(webhook_id)}.enc.json"


def store_slack_credentials(
    *,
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
    vault: SlackVault | None = None,
    config_dir: Path | None = None,
) -> dict[str, Any]:
    """Encrypt and store Slack OAuth/Bot/User/App tokens locally (zero plaintext on disk)."""
    primary = str(access_token or bot_token or user_token or "").strip()
    bot_tok = str(bot_token or (primary if primary.startswith("xoxb-") else "")).strip()
    usr_tok = str(user_token or (primary if primary.startswith("xoxp-") else "")).strip()
    app_tok = str(app_token or "").strip()
    if not primary and not app_tok:
        raise ValueError("Provide at least one Slack token (access_token, bot_token, user_token, or app_token).")

    payload = {
        "account_id": account_id,
        "access_token": primary or bot_tok or usr_tok,
        "bot_token": bot_tok,
        "user_token": usr_tok,
        "app_token": app_tok,
        "signing_secret": str(signing_secret or "").strip(),
        "workspace_id": str(workspace_id or "").strip(),
        "workspace_name": str(workspace_name or "").strip(),
        "team_domain": str(team_domain or "").strip(),
        "saved_at": dt.datetime.now(dt.timezone.utc).isoformat(),
    }
    path = _token_path(account_id, config_dir)
    write_encrypted_json(path, payload, config_dir=config_dir)

    if vault is not None:
        vault.upsert_account(
            account_id=account_id,
            workspace_id=workspace_id,
            workspace_name=workspace_name,
            team_domain=team_domain,
            display_name=display_name or workspace_name or account_id,
            connection_mode="slack_api",
            token_configured=bool(primary),
            token_preview=primary,
            app_token_configured=bool(app_tok),
            scopes=scopes or [],
            status="connected",
        )
    return {
        "status": "stored_encrypted",
        "account_id": account_id,
        "token_configured": bool(primary),
        "token_preview": mask_secret(primary),
        "app_token_configured": bool(app_tok),
        "app_token_preview": mask_secret(app_tok),
        "storage_path": str(path),
    }


def load_slack_credentials(account_id: str, config_dir: Path | None = None) -> dict[str, Any]:
    path = _token_path(account_id, config_dir)
    if not path.is_file():
        raise FileNotFoundError(f"No encrypted Slack credentials found for account_id={account_id!r}.")
    return read_encrypted_json(path, config_dir=config_dir)


def store_incoming_webhook(
    *,
    webhook_id: str,
    webhook_url: str,
    name: str = "",
    workspace_id: str = "",
    channel_name: str = "",
    vault: SlackVault | None = None,
    config_dir: Path | None = None,
) -> dict[str, Any]:
    url = str(webhook_url or "").strip()
    if not url.startswith("https://"):
        raise ValueError("webhook_url must start with https://")
    wid = webhook_id.strip() or f"wh_{_slug(name or channel_name or 'default')}"
    path = _webhook_path(wid, config_dir)
    write_encrypted_json(
        path,
        {
            "webhook_id": wid,
            "name": name or wid,
            "webhook_url": url,
            "workspace_id": workspace_id,
            "channel_name": channel_name,
            "saved_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        },
        config_dir=config_dir,
    )
    preview = mask_secret(url)
    if vault is not None:
        vault.upsert_webhook(
            webhook_id=wid,
            name=name or wid,
            workspace_id=workspace_id,
            channel_name=channel_name,
            url_preview=preview,
        )
    return {
        "status": "stored_encrypted",
        "webhook_id": wid,
        "name": name or wid,
        "url_preview": preview,
        "storage_path": str(path),
    }


def load_incoming_webhook(webhook_id: str, config_dir: Path | None = None) -> dict[str, Any]:
    path = _webhook_path(webhook_id, config_dir)
    if not path.is_file():
        raise FileNotFoundError(f"No encrypted webhook found for webhook_id={webhook_id!r}.")
    return read_encrypted_json(path, config_dir=config_dir)


class SlackApiClient:
    """Official Slack Web API & Webhook client backed by DPAPI/PBKDF2 encrypted credentials."""

    def __init__(
        self,
        *,
        vault: SlackVault | None = None,
        config_dir: Path | None = None,
        policy: SlackPolicy | None = None,
        http_client: httpx.Client | None = None,
    ) -> None:
        self.config_dir = config_dir
        self.vault = vault or SlackVault(config_dir=config_dir)
        self._policy_override = policy
        self._http = http_client

    def _policy(self) -> SlackPolicy:
        return self._policy_override if self._policy_override is not None else load_policy(self.config_dir)

    def _client(self) -> httpx.Client:
        if self._http is not None:
            return self._http
        return httpx.Client(timeout=25.0)

    def _api_call(
        self,
        method: str,
        endpoint: str,
        token: str,
        *,
        params: dict[str, Any] | None = None,
        json_body: dict[str, Any] | None = None,
        data: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        url = f"{SLACK_API_BASE_URL}/{endpoint.lstrip('/')}"
        headers = {"Authorization": f"Bearer {token}"}
        client = self._client()
        should_close = self._http is None
        try:
            resp = client.request(method, url, headers=headers, params=params, json=json_body, data=data)
            resp.raise_for_status()
            payload = resp.json()
        except httpx.HTTPError as exc:
            raise RuntimeError(_scrub_tokens(f"Slack API HTTP error on {endpoint}: {exc}")) from exc
        finally:
            if should_close:
                client.close()
        if not isinstance(payload, dict):
            raise RuntimeError(f"Unexpected Slack API response type for {endpoint}")
        if not payload.get("ok"):
            raise RuntimeError(_scrub_tokens(f"Slack API error on {endpoint}: {payload.get('error', 'unknown_error')}"))
        return payload

    def _get_token(self, account_id: str, *, kind: str = "access_token") -> tuple[str, dict[str, Any]]:
        creds = load_slack_credentials(account_id, self.config_dir)
        tok = str(creds.get(kind) or creds.get("access_token") or creds.get("bot_token") or creds.get("user_token") or "").strip()
        if not tok:
            raise RuntimeError(f"Account {account_id!r} does not have a {kind} configured.")
        return tok, creds

    # ── Verification & Sync ──────────────────────────────────────────────────

    def verify_account(self, account_id: str) -> dict[str, Any]:
        tok, creds = self._get_token(account_id)
        auth = self._api_call("POST", "auth.test", tok)
        wid = str(auth.get("team_id") or creds.get("workspace_id") or "")
        team_name = str(auth.get("team") or creds.get("workspace_name") or "")
        team_url = str(auth.get("url") or "")
        user_id = str(auth.get("user_id") or "")
        user_name = str(auth.get("user") or "")
        domain = team_url.replace("https://", "").split(".", 1)[0] if ".slack.com" in team_url else creds.get("team_domain", "")

        if wid:
            self.vault.upsert_workspace(
                workspace_id=wid,
                name=team_name,
                domain=domain,
                url=team_url,
            )
        acct = self.vault.upsert_account(
            account_id=account_id,
            workspace_id=wid,
            workspace_name=team_name,
            team_domain=domain,
            user_id=user_id,
            user_name=user_name,
            display_name=f"{team_name} ({user_name})".strip(),
            connection_mode="slack_api",
            token_configured=True,
            token_preview=tok,
            app_token_configured=bool(creds.get("app_token")),
            status="verified",
        )
        return {"status": "verified", "account": acct, "team_id": wid, "team": team_name, "user_id": user_id}

    def sync_workspace(
        self,
        account_id: str,
        *,
        types: str = "public_channel,private_channel,mpim,im",
        channel_limit: int = 50,
        messages_per_channel: int = 40,
        include_threads: bool = True,
        include_files: bool = True,
    ) -> dict[str, Any]:
        pol = self._policy()
        tok, creds = self._get_token(account_id)
        wid = str(creds.get("workspace_id") or "")
        if not wid:
            ver = self.verify_account(account_id)
            wid = ver.get("team_id", "")
        pol.assert_allowed(account_id=account_id, workspace_id=wid)

        synced = {"users": 0, "channels": 0, "messages": 0, "threads": 0, "files": 0}

        # 1. Users
        try:
            u_res = self._api_call("GET", "users.list", tok, params={"limit": 200})
            for u in u_res.get("members") or []:
                prof = u.get("profile") or {}
                self.vault.upsert_user(
                    workspace_id=wid,
                    external_user_id=str(u.get("id") or ""),
                    username=str(u.get("name") or ""),
                    display_name=str(prof.get("display_name") or ""),
                    real_name=str(u.get("real_name") or prof.get("real_name") or ""),
                    title=str(prof.get("title") or ""),
                    is_bot=bool(u.get("is_bot")),
                    is_deleted=bool(u.get("deleted")),
                    avatar_url=str(prof.get("image_72") or ""),
                )
                synced["users"] += 1
        except Exception:
            pass

        # 2. Channels / DMs / MPIMs
        c_res = self._api_call(
            "GET",
            "conversations.list",
            tok,
            params={"types": types, "limit": max(1, min(int(channel_limit), 200)), "exclude_archived": "false"},
        )
        channels = c_res.get("channels") or []
        for ch in channels:
            ext_cid = str(ch.get("id") or "")
            if not ext_cid:
                continue
            is_dm = bool(ch.get("is_im"))
            is_mpim = bool(ch.get("is_mpim"))
            is_priv = bool(ch.get("is_private") or ch.get("is_group"))
            ctype = "im" if is_dm else ("mpim" if is_mpim else ("private_channel" if is_priv else "public_channel"))
            cname = str(ch.get("name") or (self.vault.resolve_user_name(wid, str(ch.get("user") or "")) if is_dm else ext_cid))
            if pol.is_ignored(workspace_id=wid, channel=f"{ext_cid} {cname}"):
                continue
            vchan = self.vault.upsert_channel(
                workspace_id=wid,
                external_channel_id=ext_cid,
                channel_type=ctype,
                name=cname,
                topic=str((ch.get("topic") or {}).get("value") or ""),
                purpose=str((ch.get("purpose") or {}).get("value") or ""),
                is_private=is_priv,
                is_archived=bool(ch.get("is_archived")),
                is_dm=is_dm,
                is_mpim=is_mpim,
            )
            synced["channels"] += 1

            hist = self._api_call(
                "GET",
                "conversations.history",
                tok,
                params={"channel": ext_cid, "limit": max(1, min(int(messages_per_channel), 200))},
            )
            for m in hist.get("messages") or []:
                ts = str(m.get("ts") or "")
                thread_ts = str(m.get("thread_ts") or "")
                rc = int(m.get("reply_count") or 0)
                uid = str(m.get("user") or m.get("bot_id") or "")
                self.vault.upsert_message(
                    channel_id=vchan["channel_id"],
                    workspace_id=wid,
                    account_id=account_id,
                    external_ts=ts,
                    thread_ts=thread_ts,
                    reply_count=rc,
                    user_id=uid,
                    sender_name=str(m.get("username") or self.vault.resolve_user_name(wid, uid)),
                    subtype=str(m.get("subtype") or ""),
                    body=str(m.get("text") or ""),
                    files=list(m.get("files") or []),
                    reactions=list(m.get("reactions") or []),
                    blocks=list(m.get("blocks") or []),
                    sent_at=slack_ts_to_iso(ts),
                    source="slack_api",
                    raw=m,
                )
                synced["messages"] += 1
                if include_threads and rc > 0 and ts:
                    rep = self._api_call(
                        "GET",
                        "conversations.replies",
                        tok,
                        params={"channel": ext_cid, "ts": ts, "limit": 100},
                    )
                    for rm in (rep.get("messages") or [])[1:]:
                        rts = str(rm.get("ts") or "")
                        ruid = str(rm.get("user") or rm.get("bot_id") or "")
                        self.vault.upsert_message(
                            channel_id=vchan["channel_id"],
                            workspace_id=wid,
                            account_id=account_id,
                            external_ts=rts,
                            thread_ts=str(rm.get("thread_ts") or ts),
                            user_id=ruid,
                            sender_name=str(rm.get("username") or self.vault.resolve_user_name(wid, ruid)),
                            body=str(rm.get("text") or ""),
                            files=list(rm.get("files") or []),
                            reactions=list(rm.get("reactions") or []),
                            sent_at=slack_ts_to_iso(rts),
                            source="slack_api",
                            raw=rm,
                        )
                        synced["threads"] += 1

        # 3. Files
        if include_files:
            try:
                f_res = self._api_call("GET", "files.list", tok, params={"count": 50})
                for f in f_res.get("files") or []:
                    fid = str(f.get("id") or "")
                    if not fid:
                        continue
                    ch_list = list(f.get("channels") or f.get("groups") or f.get("ims") or [])
                    ch_ref = f"slack:{wid}:{ch_list[0]}" if ch_list else ""
                    self.vault.upsert_file(
                        workspace_id=wid,
                        external_file_id=fid,
                        channel_id=ch_ref,
                        name=str(f.get("name") or ""),
                        title=str(f.get("title") or ""),
                        mimetype=str(f.get("mimetype") or ""),
                        filetype=str(f.get("filetype") or ""),
                        size_bytes=int(f.get("size") or 0),
                        url_private=str(f.get("url_private_download") or f.get("url_private") or ""),
                    )
                    synced["files"] += 1
            except Exception:
                pass

        self.vault.mark_account_synced(account_id)
        self.vault.record_audit(
            action="sync_workspace",
            workspace_id=wid,
            account_id=account_id,
            dry_run=False,
            status="ok",
            summary=f"Synced {synced['channels']} channels, {synced['messages']} messages, {synced['files']} files",
            details=synced,
        )
        return {"status": "synced", "account_id": account_id, "workspace_id": wid, "synced": synced}

    # ── Dry-Run-Gated Mutations ──────────────────────────────────────────────

    def post_message(
        self,
        *,
        account_id: str,
        channel: str,
        text: str,
        thread_ts: str = "",
        reply_broadcast: bool = False,
        blocks: list[dict[str, Any]] | None = None,
        dry_run: bool = True,
        confirm: bool = False,
    ) -> dict[str, Any]:
        pol = self._policy()
        pol.assert_mutation_allowed(
            "post_message",
            dry_run=dry_run,
            confirm=confirm,
            account_id=account_id,
            channel=channel,
            thread_ts=thread_ts,
        )
        if dry_run:
            draft = self.vault.save_draft(
                kind="message",
                channel_id=channel,
                thread_ts=thread_ts,
                target_label=channel,
                body=text,
                metadata={"account_id": account_id, "reply_broadcast": reply_broadcast},
            )
            self.vault.record_audit(
                action="post_message",
                account_id=account_id,
                dry_run=True,
                summary=f"Dry-run preview staged for channel {channel}",
                details={"draft_id": draft["draft_id"], "thread_ts": thread_ts},
            )
            return {
                "status": "dry_run_preview",
                "draft_id": draft["draft_id"],
                "channel": channel,
                "thread_ts": thread_ts,
                "body": text,
                "message": "Preview staged. Review target & text, then pass dry_run=False, confirm=True to send.",
            }

        tok, creds = self._get_token(account_id)
        payload: dict[str, Any] = {"channel": channel, "text": text}
        if thread_ts:
            payload["thread_ts"] = thread_ts
        if reply_broadcast:
            payload["reply_broadcast"] = True
        if blocks:
            payload["blocks"] = blocks
        res = self._api_call("POST", "chat.postMessage", tok, json_body=payload)
        ts = str(res.get("ts") or "")
        wid = str(creds.get("workspace_id") or "")
        vchan_id = channel if channel.startswith("slack:") else (f"slack:{wid}:{channel}" if wid else channel)
        self.vault.upsert_message(
            channel_id=vchan_id,
            workspace_id=wid,
            account_id=account_id,
            external_ts=ts,
            thread_ts=thread_ts,
            direction="outbound",
            sender_name="Me",
            body=text,
            sent_at=slack_ts_to_iso(ts),
            source="slack_api",
        )
        self.vault.record_audit(
            action="post_message",
            workspace_id=wid,
            account_id=account_id,
            dry_run=False,
            summary=f"Sent Slack message {ts} to {channel}",
        )
        return {"status": "sent", "channel": channel, "ts": ts, "thread_ts": thread_ts}

    def update_message(
        self,
        *,
        account_id: str,
        channel: str,
        ts: str,
        text: str,
        dry_run: bool = True,
        confirm: bool = False,
    ) -> dict[str, Any]:
        pol = self._policy()
        pol.assert_mutation_allowed(
            "update_message",
            dry_run=dry_run,
            confirm=confirm,
            account_id=account_id,
            channel=channel,
            thread_ts=ts,
        )
        if dry_run:
            return {
                "status": "dry_run_preview",
                "action": "update_message",
                "channel": channel,
                "ts": ts,
                "new_text": text,
            }
        tok, creds = self._get_token(account_id)
        res = self._api_call("POST", "chat.update", tok, json_body={"channel": channel, "ts": ts, "text": text})
        wid = str(creds.get("workspace_id") or "")
        vchan_id = channel if channel.startswith("slack:") else (f"slack:{wid}:{channel}" if wid else channel)
        self.vault.upsert_message(
            channel_id=vchan_id,
            workspace_id=wid,
            account_id=account_id,
            external_ts=ts,
            body=text,
            source="slack_api",
        )
        return {"status": "updated", "channel": channel, "ts": str(res.get("ts") or ts)}

    def delete_message(
        self,
        *,
        account_id: str,
        channel: str,
        ts: str,
        dry_run: bool = True,
        confirm: bool = False,
    ) -> dict[str, Any]:
        pol = self._policy()
        pol.assert_mutation_allowed(
            "delete_message",
            dry_run=dry_run,
            confirm=confirm,
            account_id=account_id,
            channel=channel,
            thread_ts=ts,
        )
        if dry_run:
            return {"status": "dry_run_preview", "action": "delete_message", "channel": channel, "ts": ts}
        tok, creds = self._get_token(account_id)
        self._api_call("POST", "chat.delete", tok, json_body={"channel": channel, "ts": ts})
        wid = str(creds.get("workspace_id") or "")
        vchan_id = channel if channel.startswith("slack:") else (f"slack:{wid}:{channel}" if wid else channel)
        self.vault.mark_message_deleted_remotely(vchan_id, ts)
        return {"status": "deleted_remotely", "channel": channel, "ts": ts, "vault_preserved": True}

    def manage_reaction(
        self,
        *,
        account_id: str,
        channel: str,
        ts: str,
        name: str,
        action: str = "add",
        dry_run: bool = True,
        confirm: bool = False,
    ) -> dict[str, Any]:
        pol = self._policy()
        pol.assert_mutation_allowed(
            f"reaction_{action}",
            dry_run=dry_run,
            confirm=confirm,
            account_id=account_id,
            channel=channel,
            thread_ts=ts,
        )
        emoji_name = name.strip().strip(":")
        if dry_run:
            return {
                "status": "dry_run_preview",
                "action": action,
                "channel": channel,
                "ts": ts,
                "emoji": emoji_name,
            }
        tok, _ = self._get_token(account_id)
        ep = "reactions.remove" if action == "remove" else "reactions.add"
        self._api_call("POST", ep, tok, json_body={"channel": channel, "timestamp": ts, "name": emoji_name})
        return {"status": "ok", "action": action, "channel": channel, "ts": ts, "emoji": emoji_name}

    def upload_file(
        self,
        *,
        account_id: str,
        channel: str,
        file_path: str | Path,
        title: str = "",
        initial_comment: str = "",
        thread_ts: str = "",
        dry_run: bool = True,
        confirm: bool = False,
    ) -> dict[str, Any]:
        pol = self._policy()
        p = Path(file_path).expanduser().resolve()
        if not p.is_file():
            raise FileNotFoundError(f"File not found: {p}")
        pol.assert_mutation_allowed(
            "upload_file",
            dry_run=dry_run,
            confirm=confirm,
            account_id=account_id,
            channel=channel,
            thread_ts=thread_ts,
        )
        if dry_run:
            return {
                "status": "dry_run_preview",
                "channel": channel,
                "file_path": str(p),
                "filename": p.name,
                "size_bytes": p.stat().st_size,
                "title": title or p.name,
                "initial_comment": initial_comment,
                "thread_ts": thread_ts,
            }

        tok, _ = self._get_token(account_id)
        size = p.stat().st_size
        ext = self._api_call(
            "GET",
            "files.getUploadURLExternal",
            tok,
            params={"filename": p.name, "length": size},
        )
        upload_url = str(ext.get("upload_url") or "")
        file_id = str(ext.get("file_id") or "")
        client = self._client()
        should_close = self._http is None
        try:
            up = client.post(upload_url, content=p.read_bytes())
            up.raise_for_status()
        finally:
            if should_close:
                client.close()
        comp_body: dict[str, Any] = {
            "files": [{"id": file_id, "title": title or p.name}],
            "channel_id": channel,
        }
        if initial_comment:
            comp_body["initial_comment"] = initial_comment
        if thread_ts:
            comp_body["thread_ts"] = thread_ts
        comp = self._api_call("POST", "files.completeUploadExternal", tok, json_body=comp_body)
        return {"status": "uploaded", "file_id": file_id, "channel": channel, "files": comp.get("files", [])}

    def download_file(
        self,
        *,
        account_id: str,
        url_private: str,
        filename: str,
        workspace_id: str = "",
        external_file_id: str = "",
    ) -> dict[str, Any]:
        tok, _ = self._get_token(account_id)
        out_dir = ensure_private_dir(get_default_files_dir() / _slug(workspace_id or account_id))
        safe_name = Path(filename or "slack_file.bin").name
        dest = out_dir / safe_name
        client = self._client()
        should_close = self._http is None
        try:
            resp = client.get(url_private, headers={"Authorization": f"Bearer {tok}"})
            resp.raise_for_status()
            data = resp.content
        finally:
            if should_close:
                client.close()
        dest.write_bytes(data)
        digest = hashlib.sha256(data).hexdigest()
        if external_file_id and workspace_id:
            self.vault.upsert_file(
                workspace_id=workspace_id,
                external_file_id=external_file_id,
                name=safe_name,
                size_bytes=len(data),
                url_private=url_private,
                local_path=str(dest),
                sha256=digest,
                downloaded_at=dt.datetime.now(dt.timezone.utc).isoformat(),
            )
        return {"status": "downloaded", "local_path": str(dest), "size_bytes": len(data), "sha256": digest}

    def send_webhook(
        self,
        *,
        webhook_id: str,
        text: str,
        blocks: list[dict[str, Any]] | None = None,
        dry_run: bool = True,
        confirm: bool = False,
    ) -> dict[str, Any]:
        pol = self._policy()
        pol.assert_mutation_allowed("send_webhook", dry_run=dry_run, confirm=confirm)
        redacted = pol.redact_text(text)
        if dry_run:
            return {
                "status": "dry_run_preview",
                "webhook_id": webhook_id,
                "text": redacted,
                "has_blocks": bool(blocks),
            }
        wh = load_incoming_webhook(webhook_id, self.config_dir)
        url = str(wh["webhook_url"])
        payload: dict[str, Any] = {"text": redacted}
        if blocks:
            payload["blocks"] = blocks
        client = self._client()
        should_close = self._http is None
        try:
            resp = client.post(url, json=payload)
            resp.raise_for_status()
        except httpx.HTTPError as exc:
            raise RuntimeError(_scrub_tokens(f"Webhook delivery failed: {exc}")) from exc
        finally:
            if should_close:
                client.close()
        self.vault.record_audit(
            action="send_webhook",
            workspace_id=str(wh.get("workspace_id") or ""),
            dry_run=False,
            summary=f"Delivered webhook payload via {webhook_id}",
        )
        return {"status": "sent", "webhook_id": webhook_id, "text_preview": redacted[:120]}
