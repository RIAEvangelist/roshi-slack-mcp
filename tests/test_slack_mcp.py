"""Comprehensive test suite for Roshi's Slack MCP (100% synthetic fixtures, zero PII)."""

from __future__ import annotations

import datetime as dt
import hashlib
import inspect
import json
import urllib.request
import zipfile
from pathlib import Path

import httpx
import pytest

import slack_mcp.process_identity as proc_id_mod
from slack_mcp import CANONICAL_HOSTNAME, CANONICAL_URL, DEFAULT_DASHBOARD_PORT, SERVICE_ID
from slack_mcp.cli import main as cli_main
from slack_mcp.crypto import read_encrypted_json, write_encrypted_json
from slack_mcp.dashboard import serve_dashboard
from slack_mcp.hosting import authorize_request, disable_intranet, enable_intranet, get_hosting_status, rotate_token
from slack_mcp.importers import import_slack_export
from slack_mcp.live_browser import SlackBrowserController
from slack_mcp.policy import PolicyLockedError, PolicyViolationError, SlackPolicy, load_policy, save_policy
from slack_mcp.process_identity import apply_current_process_identity, ensure_branded_launcher
from slack_mcp.server import mcp as slack_mcp_server
from slack_mcp.slack_api import (
    SlackApiClient,
    _scrub_tokens,
    load_incoming_webhook,
    load_slack_credentials,
    store_incoming_webhook,
    store_slack_credentials,
)
from slack_mcp.socket_mode import SlackSocketModeClient
from slack_mcp.vault import SlackVault
from slack_mcp.watcher import SlackWatchEngine


def test_mcp_server_import_and_constants() -> None:
    assert slack_mcp_server is not None
    assert SERVICE_ID == "roshi-slack-mcp"
    assert CANONICAL_HOSTNAME == "roshi.slack.local"
    assert CANONICAL_URL == "https://roshi.slack.local"
    assert DEFAULT_DASHBOARD_PORT == 8822


def test_process_identity_smart_app_control_safe(tmp_path: Path) -> None:
    import ast

    src = inspect.getsource(proc_id_mod)
    tree = ast.parse(src)
    attr_names = {node.attr for node in ast.walk(tree) if isinstance(node, ast.Attribute)}
    func_names = {node.name for node in ast.walk(tree) if isinstance(node, ast.FunctionDef)}
    for forbidden in ("BeginUpdateResourceW", "UpdateResourceW", "EndUpdateResourceW", "LoadLibraryExW"):
        assert forbidden not in attr_names
    assert "stamp_windows_exe_identity" not in func_names
    venv_dir = tmp_path / "venv"
    (venv_dir / "Scripts").mkdir(parents=True, exist_ok=True)
    fake_py = venv_dir / "Scripts" / "python.exe"
    fake_py.write_bytes(b"MZ-native-python-placeholder")
    launcher, _env = ensure_branded_launcher(
        plugin_id=SERVICE_ID,
        display_name="Roshi's Slack MCP",
        venv_dir=venv_dir,
    )
    assert launcher.exists()
    res = apply_current_process_identity(SERVICE_ID, "Roshi's Slack MCP")
    assert res["pe_patched"] is False


def test_encrypted_token_and_webhook_roundtrip(tmp_path: Path) -> None:
    cfg = tmp_path / "state"
    vault = SlackVault(db_path=tmp_path / "vault" / "slack.db", config_dir=cfg)
    fake_bot = "xoxb-synthetic-1234567890-abcdef"
    fake_app = "xapp-1-A0123456789-9999999999-syntheticapp"
    fake_hook = "https://hooks.slack.com/services/T000000/B000000/syntheticwebhooksecret"

    res = store_slack_credentials(
        account_id="slack:T_DEMO",
        bot_token=fake_bot,
        app_token=fake_app,
        workspace_id="T_DEMO",
        workspace_name="Demo Workspace",
        vault=vault,
        config_dir=cfg,
    )
    assert res["token_configured"] is True
    assert res["app_token_configured"] is True
    assert fake_bot not in json.dumps(res)
    assert fake_app not in json.dumps(res)
    raw_disk = Path(res["storage_path"]).read_text(encoding="utf-8")
    assert fake_bot not in raw_disk
    assert fake_app not in raw_disk
    loaded = load_slack_credentials("slack:T_DEMO", cfg)
    assert loaded["bot_token"] == fake_bot
    assert loaded["app_token"] == fake_app

    wh_res = store_incoming_webhook(
        webhook_id="wh_demo",
        webhook_url=fake_hook,
        name="Deploys",
        workspace_id="T_DEMO",
        channel_name="#deploys",
        vault=vault,
        config_dir=cfg,
    )
    assert fake_hook not in json.dumps(wh_res)
    assert fake_hook not in Path(wh_res["storage_path"]).read_text(encoding="utf-8")
    assert load_incoming_webhook("wh_demo", cfg)["webhook_url"] == fake_hook

    scrubbed = _scrub_tokens(f"err bot={fake_bot} app={fake_app} hook={fake_hook}")
    assert fake_bot not in scrubbed
    assert fake_app not in scrubbed
    assert fake_hook not in scrubbed


def test_encrypted_json_helper(tmp_path: Path) -> None:
    p = tmp_path / "secret.enc.json"
    write_encrypted_json(p, {"secret_key": "synthetic_secret_xyz", "num": 7}, config_dir=tmp_path)
    assert "synthetic_secret_xyz" not in p.read_text(encoding="utf-8")
    assert read_encrypted_json(p, config_dir=tmp_path) == {"secret_key": "synthetic_secret_xyz", "num": 7}


def test_policy_lock_redaction_and_mutation_guards(tmp_path: Path) -> None:
    cfg = tmp_path / "state"
    pol = SlackPolicy(
        locked=True,
        read_only_mode=False,
        require_dry_run_confirmation=True,
        ignored_channels=["#hr-private"],
        ignored_users=["secret-bot"],
        ignored_keywords=["confidential"],
    )
    save_policy(pol, cfg, from_cli=True)

    loaded = load_policy(cfg)
    assert loaded.locked is True
    with pytest.raises(PolicyLockedError):
        save_policy(SlackPolicy(locked=False), cfg, from_cli=False)

    loaded.assert_mutation_allowed("post_message", channel="#general", dry_run=True, confirm=False)
    with pytest.raises(PolicyViolationError):
        loaded.assert_mutation_allowed("post_message", channel="#general", dry_run=False, confirm=False)
    with pytest.raises(PolicyViolationError):
        loaded.assert_mutation_allowed("post_message", channel="#hr-private", dry_run=True, confirm=False)
    loaded.assert_mutation_allowed("post_message", channel="#general", dry_run=False, confirm=True)

    fake_tok = "xoxp-synthetic-1234567890-token"
    fake_hook = "https://hooks.slack.com/services/T111111/B222222/secretvalue123"
    sample = f"Your verification code is 482910 token {fake_tok} hook {fake_hook}"
    redacted = loaded.redact_text(sample)
    assert "482910" not in redacted
    assert fake_tok not in redacted
    assert fake_hook not in redacted


def test_vault_crud_threads_non_destructive_and_export(tmp_path: Path) -> None:
    cfg = tmp_path / "state"
    vault = SlackVault(db_path=tmp_path / "vault" / "slack.db", config_dir=cfg)

    vault.upsert_workspace(workspace_id="T100", name="TWiN Sandbox", domain="twinsandbox")
    vault.upsert_user(workspace_id="T100", external_user_id="U1", username="alice", display_name="Alice")
    vault.add_watch_rule(name="Release Watch", workspace_id="all", keyword="release")

    ch = vault.upsert_channel(
        workspace_id="T100",
        external_channel_id="C100",
        channel_type="public_channel",
        name="engineering",
    )
    m1 = vault.upsert_message(
        channel_id=ch["channel_id"],
        workspace_id="T100",
        external_ts="1700000000.000100",
        user_id="U1",
        body="Preparing release v0.1.0",
    )
    # Non-destructive edit
    m2 = vault.upsert_message(
        channel_id=ch["channel_id"],
        workspace_id="T100",
        external_ts="1700000000.000100",
        user_id="U1",
        body="Preparing release v0.1.0 (updated)",
    )
    assert m1["message_id"] == m2["message_id"]
    assert m2["original_text"] == "Preparing release v0.1.0"
    assert len(m2["edit_history"]) == 1

    # Thread reply
    vault.upsert_message(
        channel_id=ch["channel_id"],
        workspace_id="T100",
        external_ts="1700000010.000200",
        thread_ts="1700000000.000100",
        sender_name="Bob",
        body="Thread reply confirmed for release",
    )
    thread = vault.get_thread_replies(ch["channel_id"], "1700000000.000100")
    assert len(thread) == 2

    # Non-destructive remote deletion
    del_rec = vault.mark_message_deleted_remotely(ch["channel_id"], "1700000010.000200")
    assert del_rec is not None and del_rec["deleted_remotely_at"]
    assert len(vault.get_messages(ch["channel_id"])) == 2

    hits = vault.search("release")
    assert len(hits) == 2
    rules = vault.list_watch_rules()
    assert rules[0]["hits_count"] >= 2

    bundle = vault.export_archive_bundle(output_dir=tmp_path / "exports", label="unit-test")
    assert bundle["status"] == "exported"
    manifest = json.loads(Path(bundle["manifest_path"]).read_text(encoding="utf-8"))
    assert manifest["counts"]["messages"] == 2
    for fentry in manifest["files"]:
        fp = Path(bundle["bundle_dir"]) / fentry["name"]
        assert hashlib.sha256(fp.read_bytes()).hexdigest() == fentry["sha256"]


def test_slack_api_mocked_sync_and_dry_run_mutations(tmp_path: Path) -> None:
    cfg = tmp_path / "state"
    vault = SlackVault(db_path=tmp_path / "vault" / "slack.db", config_dir=cfg)
    store_slack_credentials(
        account_id="slack:T_MOCK",
        bot_token="xoxb-synthetic-mock-token-999",
        workspace_id="T_MOCK",
        vault=vault,
        config_dir=cfg,
    )
    store_incoming_webhook(
        webhook_id="wh_mock",
        webhook_url="https://hooks.slack.com/services/T_MOCK/B_MOCK/synthetic123",
        workspace_id="T_MOCK",
        vault=vault,
        config_dir=cfg,
    )

    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path.endswith("/auth.test"):
            return httpx.Response(200, json={"ok": True, "team_id": "T_MOCK", "team": "MockTeam", "url": "https://mockteam.slack.com/", "user_id": "U_BOT", "user": "kitbot"})
        if path.endswith("/users.list"):
            return httpx.Response(200, json={"ok": True, "members": [{"id": "U1", "name": "alice", "real_name": "Alice", "profile": {"display_name": "Alice"}}]})
        if path.endswith("/conversations.list"):
            return httpx.Response(200, json={"ok": True, "channels": [{"id": "C1", "name": "general", "is_private": False}]})
        if path.endswith("/conversations.history"):
            return httpx.Response(200, json={"ok": True, "messages": [{"ts": "1700000001.000100", "user": "U1", "text": "Hello from API", "reply_count": 1, "thread_ts": "1700000001.000100"}]})
        if path.endswith("/conversations.replies"):
            return httpx.Response(200, json={"ok": True, "messages": [{"ts": "1700000001.000100", "user": "U1", "text": "Hello from API"}, {"ts": "1700000002.000200", "user": "U_BOT", "thread_ts": "1700000001.000100", "text": "Threaded reply"}]})
        if path.endswith("/files.list"):
            return httpx.Response(200, json={"ok": True, "files": [{"id": "F1", "name": "spec.txt", "filetype": "text", "size": 128, "channels": ["C1"]}]})
        if path.endswith("/chat.postMessage"):
            return httpx.Response(200, json={"ok": True, "ts": "1700000099.000100"})
        if path.endswith("/chat.update"):
            return httpx.Response(200, json={"ok": True, "ts": "1700000099.000100"})
        if path.endswith("/chat.delete"):
            return httpx.Response(200, json={"ok": True})
        if path.endswith("/reactions.add"):
            return httpx.Response(200, json={"ok": True})
        if path.endswith("/files.getUploadURLExternal"):
            return httpx.Response(200, json={"ok": True, "upload_url": "https://files.slack.com/upload/v1/abc", "file_id": "F_UP"})
        if "files.slack.com/upload" in str(request.url):
            return httpx.Response(200, text="OK")
        if path.endswith("/files.completeUploadExternal"):
            return httpx.Response(200, json={"ok": True, "files": [{"id": "F_UP"}]})
        if "hooks.slack.com/services" in str(request.url):
            return httpx.Response(200, text="ok")
        return httpx.Response(404, json={"ok": False, "error": "not_found"})

    client = httpx.Client(transport=httpx.MockTransport(handler))
    api = SlackApiClient(vault=vault, config_dir=cfg, http_client=client)

    ver = api.verify_account("slack:T_MOCK")
    assert ver["status"] == "verified"
    sync = api.sync_workspace("slack:T_MOCK")
    assert sync["synced"]["channels"] == 1
    assert sync["synced"]["messages"] == 1
    assert sync["synced"]["threads"] == 1
    assert sync["synced"]["files"] == 1

    # Dry-run preview vs confirmed send
    prev = api.post_message(account_id="slack:T_MOCK", channel="C1", text="Test post", dry_run=True)
    assert prev["status"] == "dry_run_preview"
    with pytest.raises(PolicyViolationError):
        api.post_message(account_id="slack:T_MOCK", channel="C1", text="Unconfirmed", dry_run=False, confirm=False)
    sent = api.post_message(account_id="slack:T_MOCK", channel="C1", text="Confirmed post", dry_run=False, confirm=True)
    assert sent["status"] == "sent"

    upd = api.update_message(account_id="slack:T_MOCK", channel="C1", ts="1700000099.000100", text="Edited post", dry_run=False, confirm=True)
    assert upd["status"] == "updated"

    rx = api.manage_reaction(account_id="slack:T_MOCK", channel="C1", ts="1700000099.000100", name="rocket", dry_run=False, confirm=True)
    assert rx["status"] == "ok"

    sample_file = tmp_path / "note.txt"
    sample_file.write_text("hello slack upload", encoding="utf-8")
    up = api.upload_file(account_id="slack:T_MOCK", channel="C1", file_path=sample_file, dry_run=False, confirm=True)
    assert up["status"] == "uploaded"

    wh = api.send_webhook(webhook_id="wh_mock", text="Webhook check", dry_run=False, confirm=True)
    assert wh["status"] == "sent"

    dl = api.delete_message(account_id="slack:T_MOCK", channel="C1", ts="1700000099.000100", dry_run=False, confirm=True)
    assert dl["vault_preserved"] is True


def test_socket_mode_envelope_processing(tmp_path: Path) -> None:
    cfg = tmp_path / "state"
    vault = SlackVault(db_path=tmp_path / "vault" / "slack.db", config_dir=cfg)
    sock = SlackSocketModeClient(vault=vault, config_dir=cfg)

    ack1 = sock.process_envelope(
        {
            "envelope_id": "env_001",
            "type": "events_api",
            "payload": {
                "team_id": "T_SOCK",
                "event": {"type": "message", "channel": "C_SOCK", "user": "U9", "ts": "1700000100.000100", "text": "Socket hello"},
            },
        }
    )
    assert ack1["ack"] == {"envelope_id": "env_001"}
    assert ack1["handled"] is True
    assert len(vault.search("Socket hello")) == 1

    sock.process_envelope(
        {
            "envelope_id": "env_002",
            "type": "events_api",
            "payload": {
                "team_id": "T_SOCK",
                "event": {
                    "type": "message",
                    "subtype": "message_changed",
                    "channel": "C_SOCK",
                    "message": {"ts": "1700000100.000100", "user": "U9", "text": "Socket hello edited"},
                },
            },
        }
    )
    msgs = vault.get_messages("slack:T_SOCK:C_SOCK")
    assert msgs[0]["original_text"] == "Socket hello"
    assert msgs[0]["body"] == "Socket hello edited"


def test_offline_slack_export_importer(tmp_path: Path) -> None:
    vault = SlackVault(db_path=tmp_path / "vault" / "slack.db", config_dir=tmp_path / "state")
    zpath = tmp_path / "workspace_export.zip"
    with zipfile.ZipFile(zpath, "w") as zf:
        zf.writestr("users.json", json.dumps([{"id": "U1", "name": "jordan", "real_name": "Jordan Lee", "profile": {"display_name": "Jordan"}}]))
        zf.writestr("channels.json", json.dumps([{"id": "C1", "name": "general", "topic": {"value": "Main"}}]))
        zf.writestr("groups.json", json.dumps([{"id": "G1", "name": "ops-private", "is_private": True}]))
        zf.writestr("dms.json", json.dumps([{"id": "D1", "members": ["U1", "U2"]}]))
        zf.writestr("mpims.json", json.dumps([{"id": "G2", "name": "mpdm-a-b", "members": ["U1", "U2", "U3"]}]))
        zf.writestr(
            "general/2026-12-01.json",
            json.dumps(
                [
                    {
                        "type": "message",
                        "user": "U1",
                        "text": "Quarterly roadmap synced!",
                        "ts": "1701388800.000100",
                        "reactions": [{"name": "tada", "count": 2, "users": ["U1", "U2"]}],
                        "files": [{"id": "F99", "name": "roadmap.pdf", "filetype": "pdf", "size": 2048}],
                    }
                ]
            ),
        )
    res = import_slack_export(vault, zpath, workspace_id="T_EXP", workspace_name="Exported WS")
    assert res["status"] == "imported"
    assert res["totals"]["users"] == 1
    assert res["totals"]["channels"] == 4
    assert res["totals"]["messages"] == 1
    assert res["totals"]["files"] == 1
    hits = vault.search("roadmap")
    assert len(hits) == 2
    assert {h["item_type"] for h in hits} == {"message", "file"}


def test_scheduled_outbox_and_browser_dry_run(tmp_path: Path) -> None:
    cfg = tmp_path / "state"
    vault = SlackVault(db_path=tmp_path / "vault" / "slack.db", config_dir=cfg)
    store_slack_credentials(account_id="slack:T_OUT", bot_token="xoxb-synthetic-outbox", workspace_id="T_OUT", vault=vault, config_dir=cfg)

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"ok": True, "ts": "1700000200.000100"})

    api = SlackApiClient(vault=vault, config_dir=cfg, http_client=httpx.Client(transport=httpx.MockTransport(handler)))
    engine = SlackWatchEngine(vault=vault, api=api, config_dir=cfg)

    past = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(minutes=5)).isoformat()
    prev = engine.schedule_message(account_id="slack:T_OUT", channel="C1", text="Scheduled ping", send_at=past, dry_run=True)
    assert prev["status"] == "dry_run_preview"

    queued = engine.schedule_message(account_id="slack:T_OUT", channel="C1", text="Scheduled ping", send_at=past, dry_run=False, confirm=True)
    assert queued["status"] == "queued"

    proc = engine.process_outbox()
    assert proc["processed"] == 1

    browser = SlackBrowserController(vault=vault, config_dir=cfg)
    b_prev = browser.send_browser_message(channel="#general", text="Browser draft", dry_run=True)
    assert b_prev["status"] == "dry_run_preview"


def test_browser_sync_preserves_media_only_messages(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    cfg = tmp_path / "state"
    vault = SlackVault(db_path=tmp_path / "vault" / "slack.db", config_dir=cfg)
    browser = SlackBrowserController(vault=vault, config_dir=cfg)

    class FakePage:
        url = "https://app.slack.com/client/T_MEDIA/C_MEDIA"

        def __init__(self) -> None:
            self.cleared = 0
            self.last_js = ""

        def evaluate(self, js_code: str, *_args: object) -> dict[str, object]:
            self.last_js = js_code
            return {
                "workspace_id": "T_MEDIA",
                "workspace_name": "Media WS",
                "channels": [{"id": "C_MEDIA", "name": "design-drops"}],
                "active_channel": "design-drops",
                "messages": [
                    {
                        "sender": "Alice",
                        "body": "",
                        "ts": "1700000300.000100",
                        "attachments": [
                            {
                                "kind": "image",
                                "name": "screenshot.png",
                                "alt": "screenshot.png",
                                "src": "https://files.slack.com/files-pri/T_MEDIA/screenshot.png",
                                "url": "https://files.slack.com/files-pri/T_MEDIA/screenshot.png",
                            }
                        ],
                    },
                    {
                        "sender": "Bob",
                        "body": "",
                        "ts": "1700000301.000200",
                        "attachments": [
                            {
                                "kind": "file",
                                "name": "architecture.pdf",
                                "title": "architecture.pdf",
                                "href": "https://files.slack.com/files-pri/T_MEDIA/architecture.pdf",
                                "url": "https://files.slack.com/files-pri/T_MEDIA/architecture.pdf",
                            }
                        ],
                    },
                    {
                        "sender": "Carol",
                        "body": "",
                        "ts": "1700000302.000300",
                        "attachments": [
                            {
                                "kind": "audio",
                                "name": "voice-clip",
                                "aria_label": "Voice clip 0:12",
                                "src": "https://files.slack.com/files-pri/T_MEDIA/voice.ogg",
                                "url": "https://files.slack.com/files-pri/T_MEDIA/voice.ogg",
                            }
                        ],
                    },
                    {
                        "sender": "Empty",
                        "body": "",
                        "ts": "1700000303.000400",
                        "attachments": [],
                    },
                ],
            }

        def clear_indicator(self) -> None:
            self.cleared += 1

    fake_page = FakePage()
    monkeypatch.setattr(
        browser,
        "_open_bridge_page",
        lambda *_a, **_kw: (object(), fake_page, {"browser": "chrome", "profile": "Default", "opened_new": False}),
    )

    res = browser.sync_browser_workspace(limit=20)
    assert res["status"] == "synced"
    assert res["messages_synced"] == 3
    assert fake_page.cleared == 1
    assert "if (body || attachments.length > 0)" in fake_page.last_js

    msgs = vault.get_messages("slack:T_MEDIA:design-drops")
    assert len(msgs) == 3
    by_ts = {m["external_ts"]: m for m in msgs}
    assert by_ts["1700000300.000100"]["body"] == ""
    assert by_ts["1700000300.000100"]["files"][0]["alt"] == "screenshot.png"
    assert by_ts["1700000301.000200"]["files"][0]["title"] == "architecture.pdf"
    assert by_ts["1700000302.000300"]["files"][0]["aria_label"] == "Voice clip 0:12"

    files = vault.list_files(workspace_id="T_MEDIA")
    assert len(files) == 3
    assert {f["name"] for f in files} == {"screenshot.png", "architecture.pdf", "voice-clip"}
    assert len(vault.search("screenshot.png")) >= 1


def test_hosting_and_live_dashboard_endpoints(tmp_path: Path) -> None:
    cfg = tmp_path / "state"
    st = get_hosting_status(cfg)
    assert st["mode"] == "local_only"
    assert st["port"] == 8822
    assert st["canonical_url"] == "https://roshi.slack.local/"

    lan = enable_intranet(cfg)
    assert lan["mode"] == "intranet"
    assert lan["token_configured"] is True
    ok_lan, _ = authorize_request("192.168.1.50", {}, cfg)
    assert ok_lan is False

    rot = rotate_token(cfg)
    assert rot["token_preview"] != lan["token_preview"]
    off = disable_intranet(cfg)
    assert off["mode"] == "local_only"

    httpd, actual_port = serve_dashboard(
        port=0,
        state_dir=cfg,
        vault_path=tmp_path / "vault" / "slack.db",
        blocking=False,
    )
    try:
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with opener.open(f"http://127.0.0.1:{actual_port}/api/v1/health", timeout=3) as resp:
            health = json.loads(resp.read().decode("utf-8"))
            assert health["status"] == "ok"
            assert health["service"] == "roshi-slack-mcp"

        with opener.open(f"http://127.0.0.1:{actual_port}/api/v1/status", timeout=8) as resp:
            status = json.loads(resp.read().decode("utf-8"))
            assert status["canonical_url"] == "https://roshi.slack.local/"
            assert "socket_mode" in status["supported_modes"]

        with opener.open(f"http://127.0.0.1:{actual_port}/manifest.webmanifest", timeout=3) as resp:
            manifest = json.loads(resp.read().decode("utf-8"))
            assert manifest["name"] == "Roshi's Slack Studio"

        with opener.open(f"http://127.0.0.1:{actual_port}/assets/logo.png", timeout=3) as resp:
            assert resp.status == 200
            assert len(resp.read()) > 1000

        with opener.open(f"http://127.0.0.1:{actual_port}/", timeout=3) as resp:
            html_body = resp.read().decode("utf-8")
            assert "Roshi's Slack Studio" in html_body
            assert "toggleTheme" in html_body
            assert "toggleTheater" in html_body
            assert "toggleFullscreen" in html_body
    finally:
        httpd.shutdown()
        httpd.server_close()


def test_cli_end_to_end(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    monkeypatch.setenv("ROSHI_SLACK_HOME", str(tmp_path / "roshi_slack_home"))
    assert cli_main(["doctor"]) == 0
    doc = json.loads(capsys.readouterr().out)
    assert doc["service_id"] == "roshi-slack-mcp"
    assert doc["canonical_url"] == "https://roshi.slack.local/"

    assert cli_main(["policy", "lock"]) == 0
    pol = json.loads(capsys.readouterr().out)
    assert pol["locked"] is True

    assert cli_main(["policy", "unlock"]) == 0
    pol2 = json.loads(capsys.readouterr().out)
    assert pol2["locked"] is False

    assert cli_main(["send", "#general", "--text", "CLI dry-run"]) == 0
    send_res = json.loads(capsys.readouterr().out)
    assert send_res["status"] == "dry_run_preview"
