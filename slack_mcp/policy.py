"""CLI-lockable privacy, workspace scope, ignore lists, redaction & outbound-mutation safety policy.

Stored strictly outside source repositories under `<TWiN/Roshi-MCP>/slack/state/policy.json`.

Security invariants:
  - Outbound mutations (posting messages, updating/deleting messages, adding/removing reactions,
    uploading files, firing Incoming Webhooks) ALWAYS default to `dry_run=True` and require
    explicit `dry_run=False, confirm=True` — AND are blocked if `read_only_mode=True`.
  - When locked from the CLI (`roshi-slack-cli policy lock`), no AI agent can weaken
    ignore lists, redaction rules, `read_only_mode`, or allowed workspaces.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .config import ensure_private_dir, get_default_config_dir, get_shared_dir, tighten_file_permissions


class PolicyLockedError(PermissionError):
    """Raised when an MCP tool attempts to modify a CLI-locked Slack privacy policy."""


class PolicyViolationError(PermissionError):
    """Raised when an operation is blocked by the local Slack safety or privacy policy."""


def _load_shared_privacy_patterns() -> list[dict[str, str]]:
    """Load optional cross-MCP user redaction patterns from `<TWiN/Roshi-MCP>/shared/privacy_patterns.json`."""
    path = get_shared_dir() / "privacy_patterns.json"
    if not path.is_file():
        return []
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(raw, list):
            return [r for r in raw if isinstance(r, dict) and r.get("pattern")]
        if isinstance(raw, dict) and isinstance(raw.get("patterns"), list):
            return [r for r in raw["patterns"] if isinstance(r, dict) and r.get("pattern")]
    except Exception:
        pass
    return []


DEFAULT_REDACTION_PATTERNS: list[dict[str, str]] = [
    {"name": "slack_token", "pattern": r"\bxox[bpars]-[A-Za-z0-9\-]{10,}\b", "replacement": "[REDACTED-SLACK-TOKEN]"},
    {"name": "slack_app_token", "pattern": r"\bxapp-\d+-[A-Za-z0-9\-]{10,}\b", "replacement": "[REDACTED-SLACK-APP-TOKEN]"},
    {"name": "slack_webhook", "pattern": r"https://hooks\.slack\.com/services/[A-Za-z0-9/_-]{10,}", "replacement": "[REDACTED-SLACK-WEBHOOK]"},
    {"name": "otp_code", "pattern": r"(?i)\b(?:confirmation|verification|security|login|two-factor|2fa)\s+code(?:\s+is)?[:\s]+(\d{4,8})\b", "replacement": "[REDACTED-2FA-CODE]"},
    {"name": "ssn", "pattern": r"\b\d{3}-\d{2}-\d{4}\b", "replacement": "[REDACTED-SSN]"},
    {"name": "card_number", "pattern": r"\b(?:\d[ -]*?){13,16}\b", "replacement": "[REDACTED-CARD]"},
]


@dataclass
class SlackPolicy:
    locked: bool = False
    read_only_mode: bool = False
    require_dry_run_confirmation: bool = True
    max_batch_mutations: int = 10
    allowed_workspaces: list[str] = field(default_factory=list)  # empty = all allowed unless ignored
    ignored_accounts: list[str] = field(default_factory=list)
    ignored_workspaces: list[str] = field(default_factory=list)
    ignored_channels: list[str] = field(default_factory=list)
    ignored_users: list[str] = field(default_factory=list)
    ignored_threads: list[str] = field(default_factory=list)
    ignored_keywords: list[str] = field(default_factory=list)
    redaction_patterns: list[dict[str, str]] = field(
        default_factory=lambda: [dict(p) for p in DEFAULT_REDACTION_PATTERNS]
    )

    def to_dict(self) -> dict[str, Any]:
        return {
            "locked": bool(self.locked),
            "read_only_mode": bool(self.read_only_mode),
            "require_dry_run_confirmation": bool(self.require_dry_run_confirmation),
            "max_batch_mutations": int(max(1, self.max_batch_mutations)),
            "allowed_workspaces": list(self.allowed_workspaces),
            "ignored_accounts": list(self.ignored_accounts),
            "ignored_workspaces": list(self.ignored_workspaces),
            "ignored_channels": list(self.ignored_channels),
            "ignored_users": list(self.ignored_users),
            "ignored_threads": list(self.ignored_threads),
            "ignored_keywords": list(self.ignored_keywords),
            "redaction_patterns": list(self.redaction_patterns),
        }

    def is_workspace_allowed(self, workspace_id: str) -> bool:
        wid = str(workspace_id or "").strip().lower()
        if not wid:
            return True
        if wid in {w.strip().lower() for w in self.ignored_workspaces}:
            return False
        if self.allowed_workspaces:
            return wid in {w.strip().lower() for w in self.allowed_workspaces}
        return True

    def is_ignored(
        self,
        *,
        account_id: str = "",
        workspace_id: str = "",
        channel: str = "",
        user: str = "",
        thread_ts: str = "",
        text: str = "",
    ) -> bool:
        if account_id and account_id.strip().lower() in {a.strip().lower() for a in self.ignored_accounts}:
            return True
        if workspace_id and not self.is_workspace_allowed(workspace_id):
            return True
        if thread_ts and thread_ts.strip().lower() in {t.strip().lower() for t in self.ignored_threads}:
            return True
        if channel:
            low_c = channel.strip().lower()
            for pat in self.ignored_channels:
                clean = pat.strip().lower()
                if clean and (clean == low_c or clean in low_c):
                    return True
        if user:
            low_u = user.strip().lower()
            for pat in self.ignored_users:
                clean = pat.strip().lower()
                if clean and clean in low_u:
                    return True
        if text:
            low_t = text.lower()
            for kw in self.ignored_keywords:
                clean = kw.strip().lower()
                if clean and clean in low_t:
                    return True
        return False

    def assert_allowed(
        self,
        *,
        account_id: str = "",
        workspace_id: str = "",
        channel: str = "",
        user: str = "",
        thread_ts: str = "",
        text: str = "",
    ) -> None:
        if self.is_ignored(
            account_id=account_id,
            workspace_id=workspace_id,
            channel=channel,
            user=user,
            thread_ts=thread_ts,
            text=text,
        ):
            raise PolicyViolationError(
                "Access blocked by local Roshi Slack MCP privacy/ignore policy."
            )

    def assert_mutation_allowed(
        self,
        operation: str,
        *,
        dry_run: bool = True,
        confirm: bool = False,
        account_id: str = "",
        workspace_id: str = "",
        channel: str = "",
        user: str = "",
        thread_ts: str = "",
    ) -> None:
        self.assert_allowed(
            account_id=account_id,
            workspace_id=workspace_id,
            channel=channel,
            user=user,
            thread_ts=thread_ts,
        )
        if not dry_run:
            if self.read_only_mode:
                raise PolicyViolationError(
                    f"Mutation {operation!r} blocked: Roshi's Slack MCP is currently in read_only_mode."
                )
            if self.require_dry_run_confirmation and not confirm:
                raise PolicyViolationError(
                    f"Mutation {operation!r} requires explicit confirmation (dry_run=False, confirm=True) "
                    "after reviewing a dry_run preview."
                )

    def redact_text(self, text: str) -> str:
        out = str(text or "")
        if not out:
            return out
        patterns = list(self.redaction_patterns) + _load_shared_privacy_patterns()
        for rule in patterns:
            pat = str(rule.get("pattern") or "")
            rep = str(rule.get("replacement") or "[REDACTED]")
            if not pat:
                continue
            try:
                out = re.sub(pat, rep, out)
            except re.error:
                continue
        return out


def policy_path(config_dir: Path | None = None) -> Path:
    base = Path(config_dir or get_default_config_dir()).expanduser().resolve()
    return base / "policy.json"


def load_policy(config_dir: Path | None = None) -> SlackPolicy:
    path = policy_path(config_dir)
    if not path.is_file():
        return SlackPolicy()
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(raw, dict):
            return SlackPolicy()
        return SlackPolicy(
            locked=bool(raw.get("locked", False)),
            read_only_mode=bool(raw.get("read_only_mode", False)),
            require_dry_run_confirmation=bool(raw.get("require_dry_run_confirmation", True)),
            max_batch_mutations=int(max(1, raw.get("max_batch_mutations", 10))),
            allowed_workspaces=[str(x) for x in raw.get("allowed_workspaces", []) if str(x).strip()],
            ignored_accounts=[str(x) for x in raw.get("ignored_accounts", []) if str(x).strip()],
            ignored_workspaces=[str(x) for x in raw.get("ignored_workspaces", []) if str(x).strip()],
            ignored_channels=[str(x) for x in raw.get("ignored_channels", []) if str(x).strip()],
            ignored_users=[str(x) for x in raw.get("ignored_users", []) if str(x).strip()],
            ignored_threads=[str(x) for x in raw.get("ignored_threads", []) if str(x).strip()],
            ignored_keywords=[str(x) for x in raw.get("ignored_keywords", []) if str(x).strip()],
            redaction_patterns=(
                [r for r in raw.get("redaction_patterns", []) if isinstance(r, dict) and r.get("pattern")]
                or [dict(p) for p in DEFAULT_REDACTION_PATTERNS]
            ),
        )
    except Exception:
        return SlackPolicy()


def save_policy(policy: SlackPolicy, config_dir: Path | None = None, *, from_cli: bool = False) -> SlackPolicy:
    current = load_policy(config_dir)
    if current.locked and not from_cli:
        raise PolicyLockedError(
            "Slack privacy policy is locked via CLI. Unlock it explicitly from `roshi-slack-cli policy unlock`."
        )
    path = policy_path(config_dir)
    ensure_private_dir(path.parent)
    data = policy.to_dict()
    tmp = path.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    tighten_file_permissions(tmp)
    tmp.replace(path)
    tighten_file_permissions(path)
    return load_policy(config_dir)
