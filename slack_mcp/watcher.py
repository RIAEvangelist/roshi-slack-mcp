"""Scheduled Outbox Queue & Declarative Watch Trigger Engine for Roshi's Slack MCP.

Handles:
  - Scheduled Slack message outbox (`schedule_message`, `list_scheduled`, `cancel_scheduled`, `process_outbox`)
  - Watch rule evaluation with redacted `SLACK_*` environment variables (`webhook`, `command`, `notify_agent_board`)
"""

from __future__ import annotations

import datetime as dt
import json
import os
import subprocess
import uuid
from pathlib import Path
from typing import Any

from .config import ensure_private_dir, get_default_config_dir, tighten_file_permissions
from .policy import SlackPolicy, load_policy
from .roshi_ecosystem import publish_agent_board_event
from .slack_api import SlackApiClient
from .vault import SlackVault


def _utc_now() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


def _atomic_write_json(path: Path, data: Any) -> None:
    ensure_private_dir(path.parent)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    tighten_file_permissions(tmp)
    tmp.replace(path)
    tighten_file_permissions(path)


class SlackWatchEngine:
    """Scheduled outbox queue and declarative event action dispatcher."""

    def __init__(
        self,
        *,
        vault: SlackVault | None = None,
        api: SlackApiClient | None = None,
        config_dir: Path | None = None,
        policy: SlackPolicy | None = None,
    ) -> None:
        self.config_dir = config_dir or get_default_config_dir()
        self.vault = vault or SlackVault(config_dir=self.config_dir)
        self.api = api or SlackApiClient(vault=self.vault, config_dir=self.config_dir, policy=policy)
        self._policy_override = policy
        self.outbox_path = Path(self.config_dir) / "outbox.json"

    def _policy(self) -> SlackPolicy:
        return self._policy_override if self._policy_override is not None else load_policy(self.config_dir)

    def _load_outbox(self) -> list[dict[str, Any]]:
        if not self.outbox_path.is_file():
            return []
        try:
            raw = json.loads(self.outbox_path.read_text(encoding="utf-8"))
            if isinstance(raw, dict) and isinstance(raw.get("items"), list):
                return raw["items"]
            if isinstance(raw, list):
                return raw
        except Exception:
            pass
        return []

    def _save_outbox(self, items: list[dict[str, Any]]) -> None:
        _atomic_write_json(self.outbox_path, {"version": 1, "updated_at": _utc_now().isoformat(), "items": items})

    def schedule_message(
        self,
        *,
        account_id: str,
        channel: str,
        text: str,
        send_at: str,
        thread_ts: str = "",
        dry_run: bool = True,
        confirm: bool = False,
    ) -> dict[str, Any]:
        pol = self._policy()
        pol.assert_mutation_allowed(
            "schedule_message",
            dry_run=dry_run,
            confirm=confirm,
            account_id=account_id,
            channel=channel,
            thread_ts=thread_ts,
        )
        raw_ts = send_at.strip().replace("Z", "+00:00")
        dt_target = dt.datetime.fromisoformat(raw_ts)
        if dt_target.tzinfo is None:
            dt_target = dt_target.replace(tzinfo=dt.timezone.utc)
        item = {
            "schedule_id": f"sch_{uuid.uuid4().hex[:10]}",
            "account_id": account_id,
            "channel": channel,
            "thread_ts": thread_ts,
            "text": text,
            "send_at": dt_target.astimezone(dt.timezone.utc).isoformat(),
            "status": "dry_run_preview" if dry_run else "queued",
            "created_at": _utc_now().isoformat(),
        }
        if dry_run:
            return {
                "status": "dry_run_preview",
                "item": item,
                "message": "Preview staged. Pass dry_run=False, confirm=True to enqueue in outbox.",
            }
        items = self._load_outbox()
        items.append(item)
        self._save_outbox(items)
        self.vault.record_audit(
            action="schedule_message",
            account_id=account_id,
            dry_run=False,
            summary=f"Scheduled message {item['schedule_id']} for {channel} at {item['send_at']}",
        )
        return {"status": "queued", "item": item}

    def list_scheduled(self) -> list[dict[str, Any]]:
        return self._load_outbox()

    def cancel_scheduled(self, schedule_id: str) -> dict[str, Any]:
        items = self._load_outbox()
        updated = False
        for it in items:
            if it.get("schedule_id") == schedule_id and it.get("status") == "queued":
                it["status"] = "cancelled"
                updated = True
        if updated:
            self._save_outbox(items)
        return {"cancelled": updated, "schedule_id": schedule_id}

    def process_outbox(self, *, now: dt.datetime | None = None) -> dict[str, Any]:
        cur = now or _utc_now()
        items = self._load_outbox()
        dispatched: list[dict[str, Any]] = []
        errors: list[dict[str, Any]] = []
        for it in items:
            if it.get("status") != "queued":
                continue
            due = dt.datetime.fromisoformat(str(it["send_at"]).replace("Z", "+00:00"))
            if due > cur:
                continue
            try:
                res = self.api.post_message(
                    account_id=str(it["account_id"]),
                    channel=str(it["channel"]),
                    text=str(it["text"]),
                    thread_ts=str(it.get("thread_ts") or ""),
                    dry_run=False,
                    confirm=True,
                )
                it["status"] = "sent"
                it["sent_ts"] = res.get("ts", "")
                dispatched.append(it)
            except Exception as exc:
                it["status"] = "error"
                it["error"] = str(exc)
                errors.append({"schedule_id": it.get("schedule_id"), "error": str(exc)})
        if dispatched or errors:
            self._save_outbox(items)
        return {"processed": len(dispatched), "errors": errors, "dispatched": dispatched}

    def dispatch_rule_action(
        self,
        rule: dict[str, Any],
        *,
        workspace_id: str,
        channel_id: str,
        sender: str,
        text: str,
    ) -> dict[str, Any]:
        pol = self._policy()
        redacted_text = pol.redact_text(text)
        action = str(rule.get("action") or "notify_agent_board").lower()
        cfg = rule.get("action_config") or {}
        if action == "notify_agent_board":
            return publish_agent_board_event(
                subject=f"Slack Watch: {rule.get('name', 'Rule')}",
                body=f"[{workspace_id}/{channel_id}] {sender}: {redacted_text[:280]}",
                topic="slack.watch",
            )
        if action == "webhook" and cfg.get("webhook_id"):
            return self.api.send_webhook(
                webhook_id=str(cfg["webhook_id"]),
                text=f"[{rule.get('name')}] {sender}: {redacted_text[:300]}",
                dry_run=False,
                confirm=True,
            )
        if action == "command" and cfg.get("command"):
            env = dict(os.environ)
            env["SLACK_WORKSPACE_ID"] = workspace_id
            env["SLACK_CHANNEL_ID"] = channel_id
            env["SLACK_SENDER"] = sender
            env["SLACK_TEXT"] = redacted_text[:1000]
            proc = subprocess.run(
                cfg["command"],
                shell=isinstance(cfg["command"], str),
                env=env,
                capture_output=True,
                text=True,
                timeout=15,
            )
            return {"status": "executed", "returncode": proc.returncode}
        return {"status": "recorded", "action": action}
