"""Zero-dependency Slack Socket Mode (`xapp-`) WebSocket listener & envelope processor.

Connects via `apps.connections.open` using an encrypted App-Level Token (`xapp-...`) and
maintains an RFC 6455 TLS WebSocket stream using Python stdlib (`ssl`, `socket`, `struct`,
`hashlib`, `base64`), acknowledging every `envelope_id` immediately and ingesting live Slack
events (`message`, `message_changed`, `message_deleted`, `reaction_added`, `app_mention`,
`file_shared`) into `SlackVault`.
"""

from __future__ import annotations

import base64
import datetime as dt
import hashlib
import os
import json
import socket
import ssl
import struct
import threading
import time
import urllib.parse
from pathlib import Path
from typing import Any

from .slack_api import SlackApiClient, load_slack_credentials
from .vault import SlackVault, slack_ts_to_iso


def _ws_encode_frame(text: str, *, opcode: int = 0x1) -> bytes:
    payload = text.encode("utf-8")
    mask_key = os.urandom(4)
    header = bytearray([0x80 | (opcode & 0x0F)])
    n = len(payload)
    if n < 126:
        header.append(0x80 | n)
    elif n < 65536:
        header.append(0x80 | 126)
        header.extend(struct.pack("!H", n))
    else:
        header.append(0x80 | 127)
        header.extend(struct.pack("!Q", n))
    header.extend(mask_key)
    masked = bytes(b ^ mask_key[i % 4] for i, b in enumerate(payload))
    return bytes(header) + masked


def _ws_recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("Socket Mode WebSocket closed")
        buf.extend(chunk)
    return bytes(buf)


def _ws_read_frame(sock: socket.socket) -> tuple[int, bytes]:
    b1, b2 = _ws_recv_exact(sock, 2)
    opcode = b1 & 0x0F
    masked = bool(b2 & 0x80)
    length = b2 & 0x7F
    if length == 126:
        length = struct.unpack("!H", _ws_recv_exact(sock, 2))[0]
    elif length == 127:
        length = struct.unpack("!Q", _ws_recv_exact(sock, 8))[0]
    mask = _ws_recv_exact(sock, 4) if masked else b""
    data = _ws_recv_exact(sock, length) if length else b""
    if masked and data:
        data = bytes(b ^ mask[i % 4] for i, b in enumerate(data))
    return opcode, data


class SlackSocketModeClient:
    """Background Socket Mode event receiver & deterministic envelope processor."""

    def __init__(
        self,
        *,
        vault: SlackVault | None = None,
        api: SlackApiClient | None = None,
        config_dir: Path | None = None,
    ) -> None:
        self.config_dir = config_dir
        self.vault = vault or SlackVault(config_dir=config_dir)
        self.api = api or SlackApiClient(vault=self.vault, config_dir=config_dir)
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._account_id: str = ""
        self._running: bool = False
        self._events_processed: int = 0
        self._last_event_at: str = ""
        self._last_error: str = ""

    def status(self) -> dict[str, Any]:
        return {
            "running": self._running,
            "account_id": self._account_id,
            "events_processed": self._events_processed,
            "last_event_at": self._last_event_at,
            "last_error": self._last_error,
        }

    def open_wss_url(self, account_id: str) -> str:
        creds = load_slack_credentials(account_id, self.config_dir)
        app_tok = str(creds.get("app_token") or "").strip()
        if not app_tok.startswith("xapp-"):
            raise ValueError(f"Account {account_id!r} requires an App-Level Token (xapp-...) for Socket Mode.")
        res = self.api._api_call("POST", "apps.connections.open", app_tok)
        url = str(res.get("url") or "").strip()
        if not url.startswith("wss://"):
            raise RuntimeError("Slack apps.connections.open did not return a wss:// URL.")
        return url

    def process_envelope(self, envelope: dict[str, Any], *, account_id: str = "") -> dict[str, Any]:
        """Process a single Socket Mode envelope and persist events into `SlackVault`."""
        env_id = str(envelope.get("envelope_id") or "")
        env_type = str(envelope.get("type") or "")
        payload = envelope.get("payload") or {}
        if not isinstance(payload, dict):
            payload = {}

        wid = str(payload.get("team_id") or envelope.get("team_id") or "T_SOCKET")
        event = payload.get("event") or {}
        handled = False

        if env_type == "events_api" and isinstance(event, dict):
            etype = str(event.get("type") or "")
            subtype = str(event.get("subtype") or "")
            ext_chan = str(event.get("channel") or "")
            vchan_id = f"slack:{wid}:{ext_chan}" if ext_chan else ""

            if etype in ("message", "app_mention"):
                if ext_chan:
                    self.vault.upsert_channel(workspace_id=wid, external_channel_id=ext_chan, name=ext_chan)
                if subtype == "message_changed" and isinstance(event.get("message"), dict):
                    msg = event["message"]
                    ts = str(msg.get("ts") or "")
                    uid = str(msg.get("user") or "")
                    self.vault.upsert_message(
                        channel_id=vchan_id,
                        workspace_id=wid,
                        account_id=account_id,
                        external_ts=ts,
                        thread_ts=str(msg.get("thread_ts") or ""),
                        user_id=uid,
                        body=str(msg.get("text") or ""),
                        sent_at=slack_ts_to_iso(ts),
                        source="socket_mode",
                        raw=event,
                    )
                    handled = True
                elif subtype == "message_deleted":
                    del_ts = str(event.get("deleted_ts") or "")
                    if vchan_id and del_ts:
                        self.vault.mark_message_deleted_remotely(vchan_id, del_ts)
                        handled = True
                else:
                    ts = str(event.get("ts") or "")
                    uid = str(event.get("user") or event.get("bot_id") or "")
                    if vchan_id:
                        self.vault.upsert_message(
                            channel_id=vchan_id,
                            workspace_id=wid,
                            account_id=account_id,
                            external_ts=ts,
                            thread_ts=str(event.get("thread_ts") or ""),
                            user_id=uid,
                            subtype=subtype,
                            body=str(event.get("text") or ""),
                            files=list(event.get("files") or []),
                            sent_at=slack_ts_to_iso(ts),
                            source="socket_mode",
                            raw=event,
                        )
                        handled = True
            elif etype == "file_shared":
                fid = str(event.get("file_id") or "")
                if fid:
                    self.vault.upsert_file(
                        workspace_id=wid,
                        external_file_id=fid,
                        channel_id=vchan_id,
                        name=fid,
                    )
                    handled = True

        self._events_processed += 1
        self._last_event_at = dt.datetime.now(dt.timezone.utc).isoformat()
        return {
            "ack": {"envelope_id": env_id} if env_id else None,
            "type": env_type,
            "handled": handled,
        }

    def start(self, account_id: str) -> dict[str, Any]:
        if self._running:
            return {"status": "already_running", **self.status()}
        wss_url = self.open_wss_url(account_id)
        self._account_id = account_id
        self._stop.clear()
        self._running = True
        self._last_error = ""
        self._thread = threading.Thread(
            target=self._run_loop,
            args=(account_id, wss_url),
            daemon=True,
            name="roshi-slack-socket-mode",
        )
        self._thread.start()
        return {"status": "started", **self.status()}

    def stop(self) -> dict[str, Any]:
        self._stop.set()
        self._running = False
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=2.0)
        return {"status": "stopped", **self.status()}

    def _run_loop(self, account_id: str, initial_wss: str) -> None:
        wss_url = initial_wss
        while not self._stop.is_set():
            sock: socket.socket | None = None
            try:
                parsed = urllib.parse.urlparse(wss_url)
                host = parsed.hostname or ""
                port = parsed.port or 443
                path = parsed.path or "/"
                if parsed.query:
                    path = f"{path}?{parsed.query}"
                raw_sock = socket.create_connection((host, port), timeout=15.0)
                ctx = ssl.create_default_context()
                sock = ctx.wrap_socket(raw_sock, server_hostname=host)
                ws_key = base64.b64encode(os.urandom(16)).decode("ascii")
                handshake = (
                    f"GET {path} HTTP/1.1\r\n"
                    f"Host: {host}\r\n"
                    "Upgrade: websocket\r\n"
                    "Connection: Upgrade\r\n"
                    f"Sec-WebSocket-Key: {ws_key}\r\n"
                    "Sec-WebSocket-Version: 13\r\n\r\n"
                )
                sock.sendall(handshake.encode("ascii"))
                resp_buf = bytearray()
                while b"\r\n\r\n" not in resp_buf:
                    chunk = sock.recv(4096)
                    if not chunk:
                        raise ConnectionError("Handshake closed")
                    resp_buf.extend(chunk)
                if b" 101 " not in resp_buf.split(b"\r\n", 1)[0]:
                    raise ConnectionError("WebSocket upgrade rejected")
                sock.settimeout(2.0)

                while not self._stop.is_set():
                    try:
                        opcode, data = _ws_read_frame(sock)
                    except socket.timeout:
                        continue
                    if opcode == 0x8:  # Close
                        break
                    if opcode == 0x9:  # Ping
                        sock.sendall(_ws_encode_frame(data.decode("utf-8", errors="ignore"), opcode=0xA))
                        continue
                    if opcode == 0x1 and data:
                        env = json.loads(data.decode("utf-8"))
                        res = self.process_envelope(env, account_id=account_id)
                        if res.get("ack"):
                            sock.sendall(_ws_encode_frame(json.dumps(res["ack"])))
                        if env.get("type") == "disconnect":
                            break
            except Exception as exc:
                self._last_error = str(exc)
            finally:
                if sock is not None:
                    try:
                        sock.close()
                    except OSError:
                        pass
            if not self._stop.is_set():
                time.sleep(2.0)
                try:
                    wss_url = self.open_wss_url(account_id)
                except Exception as exc:
                    self._last_error = str(exc)
                    time.sleep(5.0)
        self._running = False
