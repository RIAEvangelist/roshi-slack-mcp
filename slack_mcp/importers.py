"""Offline Slack Workspace Export ZIP / Folder / JSON Importer.

Supports standard Slack Workspace Exports containing:
  - `users.json` (workspace member directory)
  - `channels.json` (public channels)
  - `groups.json` (private channels, Business+/Enterprise exports)
  - `dms.json` / `mpims.json` (direct messages & multi-party DMs)
  - Per-channel folders (`<channel_name>/<YYYY-MM-DD>.json`) with messages, `thread_ts`,
    `reply_count`, `reactions`, `files`, and `subtype` edits/deletions.
"""

from __future__ import annotations

import hashlib
import json
import zipfile
from pathlib import Path
from typing import Any

from .vault import SlackVault, slack_ts_to_iso


def _ingest_users(vault: SlackVault, workspace_id: str, users_list: list[Any]) -> int:
    count = 0
    for u in users_list:
        if not isinstance(u, dict) or not u.get("id"):
            continue
        prof = u.get("profile") or {}
        vault.upsert_user(
            workspace_id=workspace_id,
            external_user_id=str(u["id"]),
            username=str(u.get("name") or ""),
            display_name=str(prof.get("display_name") or ""),
            real_name=str(u.get("real_name") or prof.get("real_name") or ""),
            title=str(prof.get("title") or ""),
            is_bot=bool(u.get("is_bot")),
            is_deleted=bool(u.get("deleted")),
            avatar_url=str(prof.get("image_72") or ""),
        )
        count += 1
    return count


def _ingest_channels(
    vault: SlackVault,
    workspace_id: str,
    items: list[Any],
    *,
    channel_type: str,
) -> dict[str, str]:
    folder_to_cid: dict[str, str] = {}
    for ch in items:
        if not isinstance(ch, dict) or not ch.get("id"):
            continue
        ext_id = str(ch["id"])
        name = str(ch.get("name") or ext_id)
        is_dm = channel_type == "im"
        is_mpim = channel_type == "mpim"
        is_priv = channel_type in ("private_channel", "mpim") or bool(ch.get("is_private"))
        vchan = vault.upsert_channel(
            workspace_id=workspace_id,
            external_channel_id=ext_id,
            channel_type=channel_type,
            name=name,
            topic=str((ch.get("topic") or {}).get("value") or ""),
            purpose=str((ch.get("purpose") or {}).get("value") or ""),
            members=[str(m) for m in (ch.get("members") or []) if m],
            is_private=is_priv,
            is_archived=bool(ch.get("is_archived")),
            is_dm=is_dm,
            is_mpim=is_mpim,
        )
        folder_to_cid[name] = vchan["channel_id"]
        folder_to_cid[ext_id] = vchan["channel_id"]
    return folder_to_cid


def _ingest_messages(
    vault: SlackVault,
    workspace_id: str,
    channel_id: str,
    msgs: list[Any],
    *,
    account_id: str = "",
) -> dict[str, int]:
    counts = {"messages": 0, "files": 0}
    for m in msgs:
        if not isinstance(m, dict):
            continue
        ts = str(m.get("ts") or "").strip()
        uid = str(m.get("user") or m.get("bot_id") or "")
        up = m.get("user_profile") or {}
        sender = str(
            up.get("display_name")
            or up.get("real_name")
            or m.get("username")
            or (vault.resolve_user_name(workspace_id, uid) if uid else "")
            or "Slack User"
        )
        body = str(m.get("text") or "")
        files = [f for f in (m.get("files") or []) if isinstance(f, dict)]
        if not body and files:
            body = f"[{len(files)} file(s): {', '.join(str(f.get('name') or 'file') for f in files[:3])}]"
        if not body and not ts:
            continue

        vault.upsert_message(
            channel_id=channel_id,
            workspace_id=workspace_id,
            account_id=account_id,
            external_ts=ts,
            thread_ts=str(m.get("thread_ts") or ""),
            reply_count=int(m.get("reply_count") or 0),
            user_id=uid,
            sender_name=sender,
            subtype=str(m.get("subtype") or ""),
            body=body,
            files=files,
            reactions=[r for r in (m.get("reactions") or []) if isinstance(r, dict)],
            blocks=[b for b in (m.get("blocks") or []) if isinstance(b, dict)],
            sent_at=slack_ts_to_iso(ts),
            source="offline_export",
            raw=m,
        )
        counts["messages"] += 1
        for f in files:
            fid = str(f.get("id") or hashlib.sha256(str(f).encode("utf-8")).hexdigest()[:12])
            vault.upsert_file(
                workspace_id=workspace_id,
                external_file_id=fid,
                channel_id=channel_id,
                message_ts=ts,
                name=str(f.get("name") or ""),
                title=str(f.get("title") or ""),
                mimetype=str(f.get("mimetype") or ""),
                filetype=str(f.get("filetype") or ""),
                size_bytes=int(f.get("size") or 0),
                url_private=str(f.get("url_private_download") or f.get("url_private") or ""),
            )
            counts["files"] += 1
    return counts


def import_slack_export(
    vault: SlackVault,
    source_path: str | Path,
    *,
    workspace_id: str = "",
    workspace_name: str = "",
    account_id: str = "",
) -> dict[str, Any]:
    """Import a Slack Workspace Export `.zip` or directory into the local SHA-256 FTS5 vault."""
    src = Path(source_path).expanduser().resolve()
    if not src.exists():
        raise FileNotFoundError(f"Slack export source not found: {src}")

    wid = workspace_id.strip() or f"T_{hashlib.sha256(src.stem.encode('utf-8')).hexdigest()[:8].upper()}"
    wname = workspace_name.strip() or src.stem.replace("_", " ").strip() or "Slack Workspace"
    vault.upsert_workspace(workspace_id=wid, name=wname)

    totals = {"files_processed": 0, "users": 0, "channels": 0, "messages": 0, "files": 0}
    errors: list[str] = []

    entries: list[tuple[str, bytes]] = []
    if src.is_file() and src.suffix.lower() == ".zip":
        with zipfile.ZipFile(src, "r") as zf:
            for info in sorted(zf.infolist(), key=lambda i: i.filename):
                if info.is_dir() or not info.filename.lower().endswith(".json"):
                    continue
                entries.append((info.filename.replace("\\", "/"), zf.read(info)))
    elif src.is_dir():
        for p in sorted(src.rglob("*.json")):
            rel = str(p.relative_to(src)).replace("\\", "/")
            entries.append((rel, p.read_bytes()))
    elif src.is_file() and src.suffix.lower() == ".json":
        entries.append((src.name, src.read_bytes()))
    else:
        raise ValueError(f"Unsupported Slack export format: {src.name} (expected .zip, directory, or .json)")

    folder_to_cid: dict[str, str] = {}
    deferred_messages: list[tuple[str, list[Any]]] = []

    # Pass 1: metadata files (users, channels, groups, dms, mpims)
    for rel, raw_bytes in entries:
        try:
            data = json.loads(raw_bytes.decode("utf-8", errors="replace"))
        except Exception as exc:
            errors.append(f"{rel}: {exc}")
            continue
        base = Path(rel).name.lower()
        parts = [p for p in rel.split("/") if p]
        if base == "users.json" and isinstance(data, list):
            totals["users"] += _ingest_users(vault, wid, data)
            totals["files_processed"] += 1
        elif base == "channels.json" and isinstance(data, list):
            mapped = _ingest_channels(vault, wid, data, channel_type="public_channel")
            folder_to_cid.update(mapped)
            totals["channels"] += len(data)
            totals["files_processed"] += 1
        elif base == "groups.json" and isinstance(data, list):
            mapped = _ingest_channels(vault, wid, data, channel_type="private_channel")
            folder_to_cid.update(mapped)
            totals["channels"] += len(data)
            totals["files_processed"] += 1
        elif base == "dms.json" and isinstance(data, list):
            mapped = _ingest_channels(vault, wid, data, channel_type="im")
            folder_to_cid.update(mapped)
            totals["channels"] += len(data)
            totals["files_processed"] += 1
        elif base == "mpims.json" and isinstance(data, list):
            mapped = _ingest_channels(vault, wid, data, channel_type="mpim")
            folder_to_cid.update(mapped)
            totals["channels"] += len(data)
            totals["files_processed"] += 1
        elif isinstance(data, list):
            folder = parts[-2] if len(parts) >= 2 else Path(rel).stem
            deferred_messages.append((folder, data))
            totals["files_processed"] += 1

    # Pass 2: per-channel message logs
    for folder, msgs in deferred_messages:
        cid = folder_to_cid.get(folder)
        if not cid:
            vchan = vault.upsert_channel(
                workspace_id=wid,
                external_channel_id=folder,
                channel_type="im" if folder.startswith("D") else "public_channel",
                name=folder,
            )
            cid = vchan["channel_id"]
            folder_to_cid[folder] = cid
            totals["channels"] += 1
        res = _ingest_messages(vault, wid, cid, msgs, account_id=account_id)
        totals["messages"] += res["messages"]
        totals["files"] += res["files"]

    vault.record_audit(
        action="import_slack_export",
        workspace_id=wid,
        account_id=account_id,
        dry_run=False,
        status="ok" if not errors else "partial",
        summary=f"Imported {totals['channels']} channels, {totals['messages']} messages from {src.name}",
        details={"source": str(src), "totals": totals, "error_count": len(errors)},
    )
    return {
        "status": "imported",
        "workspace_id": wid,
        "workspace_name": wname,
        "source": str(src),
        "totals": totals,
        "errors": errors[:20],
    }
