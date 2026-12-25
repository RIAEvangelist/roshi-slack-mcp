"""Roshi's Slack Studio — Multi-column local web dashboard & REST API (`https://roshi.slack.local/`).

Features:
  - Resizable & independently collapsible Left Workspace/Channel Rail and Right Composer/Inspector
    Rail (`localStorage` persisted, double-click to reset) + Theater Mode (`T`) + Immersive
    Fullscreen (`F`) + Dark/Light Theme Toggle.
  - Zen Mokugyo & Mallet animated loader (`/assets/mokugyo.png` + `/assets/mokugyo-mallet.png`).
  - Local-Only default (`127.0.0.1:8822`) + opt-in Intranet (LAN) Bearer-auth & offline QR pairing.
  - PWA manifest (`/manifest.webmanifest`), passthrough `/sw.js`, and canonical HTTPS install modal.
"""

from __future__ import annotations

import json
import mimetypes
import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from . import CANONICAL_HOSTNAME, CANONICAL_URL, SERVICE_ID, SERVICE_NAME, SUPPORTED_MODES, __version__
from .config import get_default_config_dir
from .desktop_app import (
    SERVICE_WORKER_JS,
    build_web_manifest,
    get_app_install_status,
    mark_app_install_state,
    open_dashboard_window,
)
from .hosting import (
    DEFAULT_PORT,
    authorize_request,
    disable_intranet,
    enable_intranet,
    get_hosting_status,
    is_loopback_request,
    load_hosting_config,
    rotate_token,
)
from .importers import import_slack_export
from .lan_share import bind_http_server_with_fallback, wrap_handler_with_lan_share
from .live_browser import SlackBrowserController, get_browser_diagnostics, set_preferred_browser
from .policy import PolicyLockedError, PolicyViolationError, load_policy, save_policy
from .roshi_ecosystem import get_ecosystem_status, register_with_server_manager
from .slack_api import SlackApiClient, store_incoming_webhook, store_slack_credentials
from .socket_mode import SlackSocketModeClient
from .vault import SlackVault
from .watcher import SlackWatchEngine

ASSETS_DIR = Path(__file__).resolve().parent.parent / "assets"


def _render_dashboard_html() -> str:
    return f"""<!DOCTYPE html>
<html lang="en" dir="ltr">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<meta name="theme-color" content="#08101c" />
<link rel="manifest" href="/manifest.webmanifest" />
<link rel="icon" type="image/png" href="/assets/logo.png" />
<title>Roshi's Slack Studio</title>
<style>
:root {{
  --bg: #08101c;
  --panel: #0e192c;
  --panel-2: #122138;
  --border: rgba(212, 168, 83, 0.25);
  --border-soft: rgba(148, 163, 184, 0.2);
  --gold: #d4a853;
  --gold-bright: #f5d27b;
  --cyan: #67d3ff;
  --green: #34d399;
  --rose: #fb7185;
  --text: #eef4fb;
  --muted: #b6c5d8;
  --left-w: 270px;
  --right-w: 350px;
}}
:root[data-theme="light"] {{
  --bg: #f4f6fa;
  --panel: #ffffff;
  --panel-2: #eef2f8;
  --border: rgba(180, 130, 35, 0.34);
  --border-soft: rgba(15, 23, 42, 0.14);
  --gold: #a67418;
  --gold-bright: #8a5b0c;
  --cyan: #0284c7;
  --green: #059669;
  --rose: #e11d48;
  --text: #0f172a;
  --muted: #475569;
}}
* {{ box-sizing: border-box; }}
html {{ color-scheme: dark light; }}
html, body {{
  margin: 0; padding: 0; height: 100%; overflow: hidden;
  background: var(--bg); color: var(--text);
  font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Inter, Roboto, sans-serif;
  font-size: 14px;
}}
.sr-only {{
  position: absolute; width: 1px; height: 1px; padding: 0; margin: -1px;
  overflow: hidden; clip-path: inset(50%); white-space: nowrap; border: 0;
}}
.skip-link {{
  position: absolute; inset-inline-start: 12px; top: -120px; z-index: 9999;
  padding: 9px 14px; border-radius: 9px; background: var(--gold-bright); color: #08101c;
  font-weight: 800; text-decoration: none; box-shadow: 0 10px 28px rgba(0, 0, 0, 0.65);
}}
.skip-link:focus, .skip-link:focus-visible {{ top: 10px; }}
a {{ color: var(--cyan); text-decoration: none; }}
a:focus-visible, button:focus-visible, select:focus-visible, input:focus-visible, textarea:focus-visible, [tabindex]:focus-visible {{
  outline: 3px solid var(--gold-bright); outline-offset: 2px;
}}
button, input, textarea, select {{
  font: inherit; color: var(--text); background: var(--panel-2);
  border: 1px solid var(--border-soft); border-radius: 8px;
}}
button {{
  cursor: pointer; padding: 6px 11px; min-height: 36px; transition: border-color .15s, background .15s, transform .08s;
}}
.lang-select {{
  width: auto; min-height: 36px; padding: 5px 8px; font-size: 12.5px;
}}
button:hover {{ border-color: var(--gold); filter: brightness(1.06); }}
button.primary {{
  background: linear-gradient(135deg, #c6953b, #e3bc6b); color: #08101c; font-weight: 600; border: none;
}}
button.cyan-btn {{
  background: rgba(56, 189, 248, 0.14); border-color: rgba(56, 189, 248, 0.45); color: var(--cyan);
}}
button.danger {{
  background: rgba(251, 113, 133, 0.14); border-color: rgba(251, 113, 133, 0.45); color: var(--rose);
}}
input, textarea, select {{ padding: 7px 10px; width: 100%; }}
textarea {{ resize: vertical; min-height: 76px; }}

/* Top Bar */
.topbar {{
  min-height: 54px; display: flex; align-items: center; justify-content: space-between;
  padding: 6px 14px; gap: 10px; flex-wrap: wrap;
  background: var(--panel);
  border-bottom: 1px solid var(--border);
}}
.brand {{ display: flex; align-items: center; gap: 10px; font-weight: 700; letter-spacing: .2px; min-width: 0; }}
.brand h1 {{ margin: 0; font-size: 15px; line-height: 1.25; }}
.brand img {{ width: 32px; height: 32px; object-fit: contain; flex-shrink: 0; }}
.brand .sub {{ font-size: 11px; color: var(--muted); font-weight: 500; }}
.top-controls {{ display: flex; align-items: center; gap: 7px; flex-wrap: wrap; }}
.pill {{
  display: inline-flex; align-items: center; gap: 6px; padding: 4px 10px;
  border-radius: 999px; font-size: 11.5px; font-weight: 600;
  border: 1px solid var(--border-soft); background: var(--panel-2);
}}
.pill.local {{ border-color: rgba(52, 211, 153, 0.45); color: var(--green); }}
.pill.lan {{ border-color: rgba(56, 189, 248, 0.55); color: var(--cyan); }}
.pill.ro {{ border-color: rgba(251, 113, 133, 0.55); color: var(--rose); }}
.search-wrap {{ flex: 1 1 220px; max-width: 380px; min-width: 0; display: flex; gap: 6px; }}
.search-wrap input {{ height: 36px; min-width: 0; }}

/* Studio 3-Column Shell */
.studio {{
  display: flex; height: calc(100vh - 54px); width: 100%; max-width: 100vw; overflow: hidden;
}}
body.theater .left-rail, body.theater .right-rail,
body.theater .splitter {{ display: none !important; }}
.left-rail {{
  width: var(--left-w); min-width: 195px; max-width: 440px;
  background: var(--panel); border-inline-end: 1px solid var(--border-soft);
  display: flex; flex-direction: column; overflow-y: auto; padding: 12px; gap: 10px;
}}
.left-rail.collapsed, .right-rail.collapsed {{ display: none !important; }}
.right-rail {{
  width: var(--right-w); min-width: 250px; max-width: 560px;
  background: var(--panel); border-inline-start: 1px solid var(--border-soft);
  display: flex; flex-direction: column; overflow-y: auto; padding: 12px; gap: 12px;
}}
.splitter {{
  width: 5px; cursor: col-resize; background: transparent; flex-shrink: 0;
  transition: background .15s;
}}
.splitter:hover, .splitter.active {{ background: rgba(212, 168, 83, 0.45); }}
.main-pane {{
  flex: 1; min-width: 0; display: flex; flex-direction: column; overflow: hidden;
}}
.main-pane:focus {{ outline: none; }}
.tabs {{
  display: flex; gap: 4px; padding: 8px 14px 0; border-bottom: 1px solid var(--border-soft);
  background: var(--panel); overflow-x: auto; flex-shrink: 0; max-width: 100%;
}}
.tab {{
  padding: 8px 13px; border-radius: 8px 8px 0 0; border: 1px solid transparent;
  border-bottom: none; background: transparent; color: var(--muted); font-weight: 600; white-space: nowrap;
}}
.tab.active {{
  color: var(--gold-bright); background: var(--bg);
  border-color: var(--border);
}}
.content {{
  flex: 1; overflow-y: auto; padding: 16px; display: flex; flex-direction: column; gap: 14px; min-width: 0;
}}
.content:focus {{ outline: none; }}

/* Cards & Lists */
.card {{
  background: var(--panel); border: 1px solid var(--border-soft); border-radius: 12px; padding: 14px;
}}
.card h3 {{ margin: 0 0 8px; font-size: 14px; color: var(--gold-bright); display: flex; align-items: center; justify-content: space-between; }}
.stats-grid {{
  display: grid; grid-template-columns: repeat(auto-fit, minmax(130px, 1fr)); gap: 10px;
}}
.stat {{
  background: var(--panel-2); border: 1px solid var(--border-soft); border-radius: 10px; padding: 11px;
}}
.stat .num {{ font-size: 22px; font-weight: 700; color: var(--cyan); }}
.stat .lbl {{ font-size: 11.5px; color: var(--muted); margin-top: 2px; }}

.chan-btn {{
  display: flex; align-items: center; justify-content: space-between; width: 100%;
  padding: 7px 10px; border-radius: 8px; text-align: left; background: var(--panel-2);
  border: 1px solid var(--border-soft); margin-bottom: 4px; font-size: 12.5px;
}}
.chan-btn.active {{ border-color: var(--gold); background: rgba(212, 168, 83, 0.14); }}
.item-row {{
  padding: 10px 12px; border-radius: 9px; background: var(--panel-2);
  border: 1px solid var(--border-soft); margin-bottom: 8px;
}}
.item-row:hover {{ border-color: rgba(56, 189, 248, 0.45); }}
.meta-line {{ font-size: 11.5px; color: var(--muted); display: flex; gap: 8px; flex-wrap: wrap; margin-bottom: 4px; }}
.badge {{
  padding: 2px 7px; border-radius: 6px; font-size: 11px; font-weight: 600;
  background: rgba(56, 189, 248, 0.14); color: var(--cyan);
}}
.badge.gold {{ background: rgba(212, 168, 83, 0.18); color: var(--gold-bright); }}
.badge.green {{ background: rgba(52, 211, 153, 0.16); color: var(--green); }}

/* Zen Mokugyo Loader */
.mokugyo-overlay {{
  position: fixed; inset: 0; background: rgba(8, 16, 28, 0.72); backdrop-filter: blur(4px);
  display: none; align-items: center; justify-content: center; z-index: 9999;
}}
.mokugyo-overlay.show {{ display: flex; }}
.mokugyo-card {{
  background: var(--panel); border: 1px solid var(--gold); border-radius: 16px;
  padding: 22px 28px; text-align: center; box-shadow: 0 18px 48px rgba(0,0,0,.55);
}}
.mokugyo-stage {{ position: relative; width: 116px; height: 96px; margin: 0 auto 10px; }}
.mokugyo-body {{
  position: absolute; bottom: 4px; left: 16px; width: 82px; height: 64px; object-fit: contain;
  animation: mokPulse 1.05s ease-in-out infinite;
}}
.mokugyo-mallet {{
  position: absolute; top: 0; right: 2px; width: 68px; height: 52px; object-fit: contain;
  transform-origin: 85% 78%; animation: malletTap 1.05s ease-in-out infinite;
}}
.mokugyo-ripple {{
  position: absolute; top: 28px; left: 40px; width: 34px; height: 34px; border-radius: 50%;
  border: 2px solid var(--gold); opacity: 0; animation: rippleOut 1.05s ease-out infinite;
}}
@keyframes malletTap {{
  0%, 100% {{ transform: rotate(16deg); }}
  40% {{ transform: rotate(-18deg); }}
  52% {{ transform: rotate(10deg); }}
}}
@keyframes mokPulse {{
  0%, 38%, 100% {{ transform: scale(1); }}
  44% {{ transform: scale(1.04, 0.96); }}
}}
@keyframes rippleOut {{
  0%, 38% {{ transform: scale(0.5); opacity: 0; }}
  44% {{ transform: scale(0.8); opacity: 0.85; border-color: var(--gold); }}
  95% {{ transform: scale(2.1); opacity: 0; border-color: var(--cyan); }}
}}

.modal-bg {{
  position: fixed; inset: 0; background: rgba(4, 10, 20, 0.78);
  display: none; align-items: center; justify-content: center; z-index: 9000;
}}
.modal-bg.show {{ display: flex; }}
.modal {{
  width: min(520px, 92vw); background: var(--panel); border: 1px solid var(--gold);
  border-radius: 14px; padding: 18px 20px;
}}
.fullscreen-exit {{
  display: none; position: fixed; top: 10px; right: 14px; z-index: 9500;
}}
:fullscreen .fullscreen-exit {{ display: inline-flex; }}
.form-row {{ margin-bottom: 10px; }}
.form-row label {{ display: block; font-size: 12px; color: var(--muted); margin-bottom: 4px; }}
.toast {{
  position: fixed; bottom: 16px; inset-inline-end: 16px; background: var(--panel);
  border: 1px solid var(--gold); color: var(--text); padding: 10px 14px;
  border-radius: 10px; z-index: 9900; display: none; max-width: 420px;
}}
@media (max-width: 960px) {{
  html, body {{ height: auto; min-height: 100%; overflow-y: auto; overflow-x: hidden; }}
  .topbar {{ height: auto; padding: 10px 12px; }}
  .brand .sub {{ display: none; }}
  .search-wrap {{ flex: 1 1 100%; max-width: 100%; }}
  .studio {{ flex-direction: column; height: auto; overflow: visible; }}
  .left-rail, .right-rail {{
    width: 100%; max-width: 100%; min-width: 0; border: none;
    border-bottom: 1px solid var(--border-soft); overflow: visible;
  }}
  .splitter {{ display: none; }}
  .main-pane {{ overflow: visible; }}
  .content {{ overflow: visible; padding: 14px 12px; }}
}}
@media (prefers-reduced-motion: reduce) {{
  *, *::before, *::after {{
    animation-duration: 0.01ms !important; animation-iteration-count: 1 !important; transition-duration: 0.01ms !important;
  }}
}}
</style>
</head>
<body>
<a class="skip-link" href="#main-pane" id="skipToMain" data-i18n="skip_main">Skip to live Slack workspace</a>
<div id="studioLiveStatus" class="sr-only" role="status" aria-live="polite"></div>
<button type="button" class="fullscreen-exit primary" onclick="toggleFullscreen()">Exit Fullscreen (Esc)</button>

<header class="topbar" role="banner">
  <div class="brand">
    <img src="/assets/logo.png" alt="Roshi Slack" />
    <div>
      <h1 data-i18n="studio_title">Roshi's Slack Studio</h1>
      <div class="sub" data-i18n="studio_sub">TWiN's Bridge · OAuth/Socket Mode · Webhooks · ZIP Importer · FTS5</div>
    </div>
  </div>
  <div class="search-wrap" role="search" aria-label="Vault FTS5 search">
    <label for="globalSearch" class="sr-only">Search Slack vault</label>
    <input id="globalSearch" placeholder="FTS5 search across channels, DMs, threads & files..." onkeydown="if(event.key==='Enter') runSearch()" />
    <button type="button" class="cyan-btn" onclick="runSearch()">Search</button>
  </div>
  <div class="top-controls">
    <label for="studioLangSelect" class="sr-only">Language</label>
    <select id="studioLangSelect" class="lang-select" aria-label="Select studio language">
      <option value="en">English</option><option value="es">Español</option><option value="fr">Français</option><option value="de">Deutsch</option><option value="ja">日本語</option><option value="ko">한국어</option><option value="zh">中文</option><option value="ar">العربية</option><option value="pt">Português</option><option value="hi">हिन्दी</option>
    </select>
    <span id="hostingBadge" class="pill local">LOCAL ONLY</span>
    <button type="button" id="themeToggleBtn" aria-pressed="false" title="Toggle Dark/Light Theme" onclick="toggleTheme()">Theme</button>
    <button type="button" id="installAppBtn" class="cyan-btn" style="display:none" onclick="openInstallModal()">Install App</button>
    <button type="button" id="toggleLeftBtn" aria-expanded="true" aria-controls="leftRail" aria-label="Toggle left workspaces panel" title="Toggle Left Rail" onclick="toggleRail('left')">◧</button>
    <button type="button" id="toggleRightBtn" aria-expanded="true" aria-controls="rightRail" aria-label="Toggle right inspector panel" title="Toggle Right Inspector" onclick="toggleRail('right')">◨</button>
    <button type="button" id="toggleTheaterBtn" aria-pressed="false" title="Theater Mode (T)" onclick="toggleTheater()">Theater</button>
    <button type="button" id="toggleFullscreenBtn" aria-pressed="false" aria-label="Toggle Fullscreen (F)" title="Fullscreen (F)" onclick="toggleFullscreen()">⛶</button>
  </div>
</header>

<div class="studio">
  <aside id="leftRail" class="left-rail" aria-label="Workspaces, channels and quick actions">
    <div style="font-size:11.5px;color:var(--muted);font-weight:700;text-transform:uppercase;letter-spacing:.6px">Workspaces &amp; Channels</div>
    <div id="channelList">Loading…</div>
    <div class="card" style="padding:10px">
      <div style="font-size:12px;font-weight:700;color:var(--gold-bright);margin-bottom:6px">Accounts</div>
      <div id="accountMiniList" style="font-size:12px;color:var(--muted)">Loading…</div>
    </div>
    <div class="card" style="padding:10px">
      <div style="font-size:12px;font-weight:700;color:var(--cyan);margin-bottom:6px">Quick Actions</div>
      <button type="button" class="primary" style="width:100%;margin-bottom:6px" onclick="syncActive()">Sync Workspace</button>
      <button type="button" style="width:100%" onclick="exportBundle()">Export SHA-256 Archive</button>
    </div>
  </aside>

  <div id="leftSplitter" class="splitter" role="separator" aria-orientation="vertical" aria-label="Resize left workspaces panel" tabindex="0" title="Drag to resize · Double-click to reset"></div>

  <main id="main-pane" class="main-pane" tabindex="-1">
    <nav class="tabs" id="studioTabList" role="tablist" aria-label="Slack workspace sections">
      <button id="tab-btn-overview" type="button" role="tab" aria-selected="true" aria-controls="tabContent" tabindex="0" class="tab active" data-tab="overview" onclick="switchTab('overview')">Overview</button>
      <button id="tab-btn-channels" type="button" role="tab" aria-selected="false" aria-controls="tabContent" tabindex="-1" class="tab" data-tab="channels" onclick="switchTab('channels')">Channels &amp; DMs</button>
      <button id="tab-btn-files" type="button" role="tab" aria-selected="false" aria-controls="tabContent" tabindex="-1" class="tab" data-tab="files" onclick="switchTab('files')">Files &amp; Threads</button>
      <button id="tab-btn-drafts" type="button" role="tab" aria-selected="false" aria-controls="tabContent" tabindex="-1" class="tab" data-tab="drafts" onclick="switchTab('drafts')">Drafts &amp; Outbox</button>
      <button id="tab-btn-connect" type="button" role="tab" aria-selected="false" aria-controls="tabContent" tabindex="-1" class="tab" data-tab="connect" onclick="switchTab('connect')">Connect &amp; Import</button>
      <button id="tab-btn-privacy" type="button" role="tab" aria-selected="false" aria-controls="tabContent" tabindex="-1" class="tab" data-tab="privacy" onclick="switchTab('privacy')">Privacy &amp; Watch</button>
      <button id="tab-btn-hosting" type="button" role="tab" aria-selected="false" aria-controls="tabContent" tabindex="-1" class="tab" data-tab="hosting" onclick="switchTab('hosting')">Hosting &amp; LAN QR</button>
    </nav>
    <section id="tabContent" class="content" role="tabpanel" aria-labelledby="tab-btn-overview" tabindex="0"></section>
  </main>

  <div id="rightSplitter" class="splitter" role="separator" aria-orientation="vertical" aria-label="Resize right inspector panel" tabindex="0" title="Drag to resize · Double-click to reset"></div>

  <aside id="rightRail" class="right-rail" aria-label="Dry-run Slack composer and diagnostics">
    <div class="card">
      <h3>Dry-Run Safe Composer</h3>
      <div class="form-row">
        <label for="compAccount">Account ID (blank for TWiN's Bridge)</label>
        <input id="compAccount" placeholder="e.g. slack:T012345 or leave blank" />
      </div>
      <div class="form-row">
        <label for="compChannel">Channel / DM ID</label>
        <input id="compChannel" placeholder="e.g. C012345 or #general" />
      </div>
      <div class="form-row">
        <label for="compThread">Thread TS (optional)</label>
        <input id="compThread" placeholder="1700000000.000100" />
      </div>
      <div class="form-row">
        <label for="compBody">Message Text</label>
        <textarea id="compBody" placeholder="Draft your Slack message or thread reply..."></textarea>
      </div>
      <button type="button" class="primary" style="width:100%" onclick="stageDryRunDraft()">Stage Dry-Run Preview</button>
      <div style="font-size:11px;color:var(--muted);margin-top:6px">
        All outbound sends, edits, reactions &amp; webhooks default strictly to <strong>dry-run preview</strong>.
      </div>
    </div>

    <div class="card">
      <h3>Ecosystem &amp; Socket Mode</h3>
      <div id="ecoBox" style="font-size:12px;color:var(--muted);line-height:1.6">Checking Roshi ecosystem…</div>
    </div>

    <div class="card">
      <h3>Recent Audit Trail</h3>
      <div id="auditMini" style="font-size:11.5px;color:var(--muted)">No events yet.</div>
    </div>
  </aside>
</div>

<div id="mokugyoLoader" class="mokugyo-overlay" role="status" aria-live="polite" aria-busy="true">
  <div class="mokugyo-card">
    <div class="mokugyo-stage" aria-hidden="true">
      <div class="mokugyo-ripple"></div>
      <img class="mokugyo-body" src="/assets/mokugyo.png" alt="" />
      <img class="mokugyo-mallet" src="/assets/mokugyo-mallet.png" alt="" />
    </div>
    <div id="mokugyoText" style="color:var(--gold-bright);font-weight:600">Working…</div>
  </div>
</div>

<div id="installModal" class="modal-bg" role="dialog" aria-modal="true" aria-labelledby="installModalTitle">
  <div class="modal">
    <h3 id="installModalTitle" style="margin-top:0;color:var(--gold-bright)">Install Roshi's Slack Studio as a Local App</h3>
    <p style="color:var(--muted);line-height:1.5">
      Run Roshi's Slack Studio in its own dedicated chromeless window directly on <strong>https://{CANONICAL_HOSTNAME}/</strong>.
    </p>
    <div style="display:flex;gap:8px;justify-content:flex-end;margin-top:14px">
      <button type="button" onclick="dismissInstallModal()">Not now</button>
      <button type="button" class="primary" onclick="triggerPwaInstall()">Install Local App</button>
    </div>
  </div>
</div>

<div id="toast" class="toast" role="status" aria-live="polite"></div>

<script>
let state = {{
  activeChannel: '',
  activeTab: 'overview',
  status: null,
  channels: [],
  deferredInstallPrompt: null,
}};

function applySavedTheme() {{
  const t = localStorage.getItem('roshi_slack_theme') || 'dark';
  if (t === 'light') document.documentElement.setAttribute('data-theme', 'light');
  else document.documentElement.removeAttribute('data-theme');
}}
function toggleTheme() {{
  const cur = document.documentElement.getAttribute('data-theme') === 'light' ? 'light' : 'dark';
  const next = cur === 'light' ? 'dark' : 'light';
  localStorage.setItem('roshi_slack_theme', next);
  applySavedTheme();
}}
applySavedTheme();

function showLoader(msg) {{
  document.getElementById('mokugyoText').textContent = msg || 'Working…';
  document.getElementById('mokugyoLoader').classList.add('show');
}}
function hideLoader() {{
  document.getElementById('mokugyoLoader').classList.remove('show');
}}
function toast(msg) {{
  const el = document.getElementById('toast');
  el.textContent = msg;
  el.style.display = 'block';
  clearTimeout(window._toastT);
  window._toastT = setTimeout(() => el.style.display = 'none', 3600);
}}
async function api(path, opts) {{
  const res = await fetch(path, Object.assign({{ headers: {{ 'Content-Type': 'application/json' }} }}, opts || {{}}));
  const data = await res.json().catch(() => ({{}}));
  if (!res.ok) throw new Error(data.error || ('HTTP ' + res.status));
  return data;
}}
function esc(s) {{
  return String(s == null ? '' : s).replace(/[&<>"']/g, c => ({{'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}}[c]));
}}

function initLayoutControls() {{
  const lw = localStorage.getItem('roshi_slack_left_w');
  const rw = localStorage.getItem('roshi_slack_right_w');
  if (lw) document.documentElement.style.setProperty('--left-w', lw + 'px');
  if (rw) document.documentElement.style.setProperty('--right-w', rw + 'px');
  if (localStorage.getItem('roshi_slack_left_col') === '1') document.getElementById('leftRail').classList.add('collapsed');
  if (localStorage.getItem('roshi_slack_right_col') === '1') document.getElementById('rightRail').classList.add('collapsed');

  function bindSplitter(id, side, defW) {{
    const sp = document.getElementById(id);
    sp.addEventListener('dblclick', () => {{
      document.documentElement.style.setProperty(side === 'left' ? '--left-w' : '--right-w', defW + 'px');
      localStorage.setItem('roshi_slack_' + side + '_w', String(defW));
    }});
    sp.addEventListener('mousedown', (ev) => {{
      ev.preventDefault();
      sp.classList.add('active');
      const onMove = (e) => {{
        const w = side === 'left'
          ? Math.max(195, Math.min(440, e.clientX))
          : Math.max(250, Math.min(560, window.innerWidth - e.clientX));
        document.documentElement.style.setProperty(side === 'left' ? '--left-w' : '--right-w', w + 'px');
        localStorage.setItem('roshi_slack_' + side + '_w', String(w));
      }};
      const onUp = () => {{
        sp.classList.remove('active');
        window.removeEventListener('mousemove', onMove);
        window.removeEventListener('mouseup', onUp);
      }};
      window.addEventListener('mousemove', onMove);
      window.addEventListener('mouseup', onUp);
    }});
  }}
  bindSplitter('leftSplitter', 'left', 270);
  bindSplitter('rightSplitter', 'right', 350);

  document.addEventListener('keydown', (e) => {{
    const tag = (e.target && e.target.tagName || '').toLowerCase();
    if (tag === 'input' || tag === 'textarea' || tag === 'select' || (e.target && e.target.isContentEditable)) return;
    if (e.key === 't' || e.key === 'T') toggleTheater();
    if (e.key === 'f' || e.key === 'F') toggleFullscreen();
  }});
}}
function toggleRail(side) {{
  const el = document.getElementById(side === 'left' ? 'leftRail' : 'rightRail');
  el.classList.toggle('collapsed');
  const collapsed = el.classList.contains('collapsed');
  localStorage.setItem('roshi_slack_' + side + '_col', collapsed ? '1' : '0');
  const btn = document.getElementById(side === 'left' ? 'toggleLeftBtn' : 'toggleRightBtn');
  if (btn) btn.setAttribute('aria-expanded', collapsed ? 'false' : 'true');
}}
function toggleTheater() {{
  const on = document.body.classList.toggle('theater');
  const btn = document.getElementById('toggleTheaterBtn');
  if (btn) btn.setAttribute('aria-pressed', on ? 'true' : 'false');
}}
function toggleFullscreen() {{
  const btn = document.getElementById('toggleFullscreenBtn');
  if (!document.fullscreenElement) {{
    document.body.classList.add('theater');
    if (btn) btn.setAttribute('aria-pressed', 'true');
    document.documentElement.requestFullscreen().catch(() => {{}});
  }} else {{
    document.exitFullscreen().catch(() => {{}});
  }}
}}
document.addEventListener('fullscreenchange', () => {{
  const active = !!document.fullscreenElement;
  if (!active) document.body.classList.remove('theater');
  const btn = document.getElementById('toggleFullscreenBtn');
  if (btn) btn.setAttribute('aria-pressed', active ? 'true' : 'false');
}});
function openInstallModal() {{ document.getElementById('installModal').classList.add('show'); }}
function dismissInstallModal() {{
  document.getElementById('installModal').classList.remove('show');
  api('/api/v1/app/dismiss-install', {{ method: 'POST', body: '{{}}' }}).catch(() => {{}});
}}
document.addEventListener('keydown', (e) => {{
  if (e.key === 'Escape' && document.getElementById('installModal').classList.contains('show')) {{
    dismissInstallModal();
  }}
}});
async function triggerPwaInstall() {{
  if (state.deferredInstallPrompt) {{
    state.deferredInstallPrompt.prompt();
    await state.deferredInstallPrompt.userChoice;
  }}
  await api('/api/v1/app/install', {{ method: 'POST', body: '{{}}' }}).catch(() => {{}});
  document.getElementById('installModal').classList.remove('show');
  toast('Roshi Slack Studio app state saved.');
}}

function switchTab(tab) {{
  state.activeTab = tab;
  const tabs = document.querySelectorAll('#studioTabList [role="tab"]');
  tabs.forEach(b => {{
    const active = b.dataset.tab === tab;
    b.classList.toggle('active', active);
    b.setAttribute('aria-selected', active ? 'true' : 'false');
    b.setAttribute('tabindex', active ? '0' : '-1');
    if (active) {{
      const panel = document.getElementById('tabContent');
      if (panel && b.id) panel.setAttribute('aria-labelledby', b.id);
    }}
  }});
  renderMain();
}}
(function bindTablistKeyboard() {{
  const list = document.getElementById('studioTabList');
  if (!list) return;
  list.addEventListener('keydown', (ev) => {{
    const tabs = Array.from(list.querySelectorAll('[role="tab"]'));
    const idx = tabs.indexOf(document.activeElement);
    if (idx === -1) return;
    const isRtl = document.documentElement.dir === 'rtl';
    let next = -1;
    if (ev.key === 'ArrowRight') next = (idx + (isRtl ? tabs.length - 1 : 1)) % tabs.length;
    else if (ev.key === 'ArrowLeft') next = (idx + (isRtl ? 1 : tabs.length - 1)) % tabs.length;
    else if (ev.key === 'Home') next = 0;
    else if (ev.key === 'End') next = tabs.length - 1;
    if (next !== -1) {{
      ev.preventDefault();
      tabs[next].focus();
      switchTab(tabs[next].dataset.tab);
    }}
  }});
}})();

async function refreshAll() {{
  try {{
    const [st, chans, accts, audit] = await Promise.all([
      api('/api/v1/status'),
      api('/api/v1/channels'),
      api('/api/v1/accounts'),
      api('/api/v1/audit?limit=6'),
    ]);
    state.status = st;
    state.channels = chans.channels || [];
    if (!state.activeChannel && state.channels.length) state.activeChannel = state.channels[0].channel_id;
    renderHeader(st);
    renderLeftRail(state.channels, accts.accounts || []);
    renderRightRail(st, audit.entries || []);
    await renderMain();
  }} catch (err) {{
    toast('Refresh failed: ' + err.message);
  }}
}}

function renderHeader(st) {{
  const b = document.getElementById('hostingBadge');
  const h = st.hosting || {{}};
  if (st.vault && st.vault.read_only_mode) {{
    b.className = 'pill ro'; b.textContent = 'READ ONLY';
  }} else if (h.mode === 'intranet') {{
    b.className = 'pill lan'; b.textContent = 'INTRANET QR';
  }} else {{
    b.className = 'pill local'; b.textContent = 'LOCAL ONLY';
  }}
}}

function renderLeftRail(channels, accounts) {{
  const cl = document.getElementById('channelList');
  if (!channels.length) {{
    cl.innerHTML = '<div style="color:var(--muted);font-size:12px">No channels yet. Sync or import a Workspace ZIP.</div>';
  }} else {{
    cl.innerHTML = channels.slice(0, 40).map(c => {{
      const prefix = c.is_dm ? '@' : (c.is_private ? '🔒 ' : '#');
      const active = state.activeChannel === c.channel_id ? 'active' : '';
      return `<button class="chan-btn ${{active}}" onclick="selectChannel('${{esc(c.channel_id)}}')">
        <span>${{prefix}}${{esc(c.name)}}</span>
        <span class="badge">${{esc(c.channel_type === 'im' ? 'DM' : (c.channel_type === 'mpim' ? 'MPIM' : 'CH'))}}</span>
      </button>`;
    }}).join('');
  }}
  const al = document.getElementById('accountMiniList');
  al.innerHTML = accounts.length
    ? accounts.map(a => `<div>• <strong>${{esc(a.display_name || a.account_id)}}</strong> (${{esc(a.connection_mode)}})</div>`).join('')
    : 'No accounts connected yet.';
}}

function selectChannel(cid) {{
  state.activeChannel = cid;
  document.getElementById('compChannel').value = cid;
  switchTab('channels');
  refreshAll();
}}

function renderRightRail(st, entries) {{
  const eco = st.ecosystem || {{}};
  const sm = st.socket_mode || {{}};
  document.getElementById('ecoBox').innerHTML = `
    <div>Server Manager: <strong>${{eco.server_manager_online ? 'Online' : 'Standalone'}}</strong></div>
    <div>Agent Board: <strong>${{eco.agent_board_online ? 'Online' : 'Offline'}}</strong></div>
    <div>Speech Daemon: <strong>${{eco.speech_daemon_online ? 'Online' : 'Offline'}}</strong></div>
    <div>Socket Mode: <strong>${{sm.running ? 'Connected' : 'Stopped'}}</strong> (${{sm.events_processed || 0}} events)</div>
  `;
  const au = document.getElementById('auditMini');
  au.innerHTML = entries.length
    ? entries.map(e => `<div style="margin-bottom:4px">• <code>${{esc(e.action)}}</code> — ${{esc(e.summary)}}</div>`).join('')
    : 'No events yet.';
}}

async function renderMain() {{
  const box = document.getElementById('tabContent');
  const st = state.status || {{}};
  const c = (st.vault && st.vault.counts) || {{}};

  if (state.activeTab === 'overview') {{
    box.innerHTML = `
      <div class="card">
        <h3>Vault Overview <span class="badge gold">${{esc(st.canonical_url || 'https://roshi.slack.local/')}}</span></h3>
        <div class="stats-grid">
          <div class="stat"><div class="num">${{c.workspaces || 0}}</div><div class="lbl">Workspaces</div></div>
          <div class="stat"><div class="num">${{c.channels || 0}}</div><div class="lbl">Channels &amp; DMs</div></div>
          <div class="stat"><div class="num">${{c.messages || 0}}</div><div class="lbl">Messages</div></div>
          <div class="stat"><div class="num">${{c.files || 0}}</div><div class="lbl">Files</div></div>
          <div class="stat"><div class="num">${{c.drafts || 0}}</div><div class="lbl">Staged Drafts</div></div>
          <div class="stat"><div class="num">${{c.watch_rules || 0}}</div><div class="lbl">Watch Rules</div></div>
        </div>
      </div>
      <div class="card">
        <h3>Quick Start</h3>
        <p style="color:var(--muted);margin:0 0 10px">Connect via <strong>TWiN's Bridge MV3</strong> on <code>app.slack.com</code>, store encrypted <code>xoxb-/xoxp-/xapp-</code> API tokens, or import a Slack Workspace ZIP export.</p>
        <div style="display:flex;gap:8px;flex-wrap:wrap">
          <button class="primary" onclick="connectBrowser()">Connect app.slack.com (TWiN's Bridge)</button>
          <button class="cyan-btn" onclick="switchTab('connect')">Import Workspace ZIP</button>
          <button onclick="switchTab('privacy')">Privacy &amp; Watch Rules</button>
        </div>
      </div>
    `;
    return;
  }}

  if (state.activeTab === 'channels') {{
    if (!state.activeChannel) {{
      box.innerHTML = '<div class="card"><h3>Channels &amp; DMs</h3><p style="color:var(--muted)">Select a channel from the left rail or import a workspace export.</p></div>';
      return;
    }}
    const data = await api('/api/v1/messages?channel_id=' + encodeURIComponent(state.activeChannel));
    const msgs = data.messages || [];
    box.innerHTML = `<div class="card"><h3>Channel History: ${{esc(state.activeChannel)}} <span class="badge">${{msgs.length}} messages</span></h3>` +
      (msgs.length ? msgs.map(m => `
        <div class="item-row">
          <div class="meta-line">
            <strong>${{esc(m.sender_name || m.user_id || 'Member')}}</strong>
            <span>${{esc(m.sent_at)}}</span>
            ${{m.thread_ts ? `<span class="badge gold">thread ${{esc(m.thread_ts)}}</span>` : ''}}
            ${{m.deleted_remotely_at ? '<span class="badge">deleted remotely (preserved)</span>' : ''}}
          </div>
          <div>${{esc(m.body)}}</div>
        </div>`).join('') : '<div style="color:var(--muted)">No messages recorded in this channel yet.</div>') +
      '</div>';
    return;
  }}

  if (state.activeTab === 'files') {{
    const data = await api('/api/v1/files');
    const files = data.files || [];
    box.innerHTML = `<div class="card"><h3>Vaulted Slack Files <span class="badge">${{files.length}}</span></h3>` +
      (files.length ? files.map(f => `
        <div class="item-row">
          <div class="meta-line"><strong>${{esc(f.name || f.title)}}</strong><span>${{esc(f.filetype)}}</span><span>${{f.size_bytes || 0}} bytes</span></div>
          <div style="font-size:11.5px;color:var(--muted)">Channel: ${{esc(f.channel_id)}} ${{f.local_path ? '· Local: ' + esc(f.local_path) : ''}}</div>
        </div>`).join('') : '<div style="color:var(--muted)">No files vaulted yet.</div>') +
      '</div>';
    return;
  }}

  if (state.activeTab === 'drafts') {{
    const [dRes, sRes] = await Promise.all([api('/api/v1/drafts'), api('/api/v1/scheduled')]);
    const drafts = dRes.drafts || [];
    const sched = sRes.scheduled || [];
    box.innerHTML = `
      <div class="card"><h3>Staged Dry-Run Drafts (${{drafts.length}})</h3>
        ${{drafts.length ? drafts.map(d => `<div class="item-row"><div class="meta-line"><strong>${{esc(d.target_label || d.channel_id)}}</strong><span class="badge gold">${{esc(d.status)}}</span></div><div>${{esc(d.body)}}</div></div>`).join('') : '<div style="color:var(--muted)">No drafts staged.</div>'}}
      </div>
      <div class="card"><h3>Scheduled Outbox (${{sched.length}})</h3>
        ${{sched.length ? sched.map(s => `<div class="item-row"><div class="meta-line"><strong>${{esc(s.channel)}}</strong><span>${{esc(s.send_at)}}</span><span class="badge">${{esc(s.status)}}</span></div><div>${{esc(s.text)}}</div></div>`).join('') : '<div style="color:var(--muted)">No scheduled messages queued.</div>'}}
      </div>`;
    return;
  }}

  if (state.activeTab === 'connect') {{
    box.innerHTML = `
      <div class="card">
        <h3>1. Live Browser (TWiN's Bridge MV3)</h3>
        <p style="color:var(--muted)">Zero CDP prompts — attaches directly to your signed-in Chrome/Edge profile on <code>app.slack.com</code>.</p>
        <button type="button" class="primary" onclick="connectBrowser()">Connect app.slack.com</button>
      </div>
      <div class="card">
        <h3>2. Official Slack API (xoxb- / xoxp- / xapp-)</h3>
        <div class="form-row"><label for="apiAcct">Account ID</label><input id="apiAcct" placeholder="slack:workspace_main" /></div>
        <div class="form-row"><label for="apiTok">Bot or User Token (xoxb-/xoxp-)</label><input id="apiTok" type="password" placeholder="xoxb-..." /></div>
        <div class="form-row"><label for="apiAppTok">Optional App-Level Token for Socket Mode (xapp-)</label><input id="apiAppTok" type="password" placeholder="xapp-1-..." /></div>
        <button type="button" class="primary" onclick="saveApiCreds()">Encrypt &amp; Store Credentials</button>
      </div>
      <div class="card">
        <h3>3. Import Offline Slack Workspace Export (.zip / folder)</h3>
        <div class="form-row"><label for="impPath">Source Path</label><input id="impPath" placeholder="C:\\path\\to\\slack-export.zip" /></div>
        <button type="button" class="cyan-btn" onclick="runImport()">Import Into SHA-256 FTS5 Vault</button>
      </div>
    `;
    return;
  }}

  if (state.activeTab === 'privacy') {{
    const [pol, wr] = await Promise.all([api('/api/v1/policy'), api('/api/v1/watch-rules')]);
    const rules = wr.rules || [];
    box.innerHTML = `
      <div class="card">
        <h3>Privacy &amp; Safety Policy</h3>
        <div style="margin-bottom:8px">Locked via CLI: <strong>${{pol.locked ? 'YES (CLI-Locked)' : 'No'}}</strong> · Read-Only Mode: <strong>${{pol.read_only_mode ? 'ON' : 'OFF'}}</strong></div>
        <button type="button" class="danger" onclick="toggleReadOnly(${{!pol.read_only_mode}})">${{pol.read_only_mode ? 'Disable Read-Only Mode' : 'Enable Read-Only Mode'}}</button>
      </div>
      <div class="card">
        <h3>Watch Rules (${{rules.length}})</h3>
        <div class="form-row"><label for="wrName">Rule Name</label><input id="wrName" placeholder="Urgent Deploy Alert" /></div>
        <div class="form-row"><label for="wrKw">Keyword</label><input id="wrKw" placeholder="deploy" /></div>
        <button type="button" class="cyan-btn" onclick="addWatchRule()">Add Watch Rule</button>
        <div style="margin-top:12px">
          ${{rules.map(r => `<div class="item-row"><strong>${{esc(r.name)}}</strong> — keyword: <code>${{esc(r.keyword)}}</code> · hits: ${{r.hits_count}}</div>`).join('')}}
        </div>
      </div>
    `;
    return;
  }}

  if (state.activeTab === 'hosting') {{
    const h = st.hosting || {{}};
    box.innerHTML = `
      <div id="hosting-card" class="card">
        <h3>Hosting &amp; Opt-In Intranet (LAN) QR</h3>
        <p style="color:var(--muted)">Mode: <strong>${{esc(h.mode)}}</strong> · Canonical URL: <strong>${{esc(h.canonical_url)}}</strong> · Port: <strong>${{esc(h.port)}}</strong></p>
        <div style="display:flex;gap:8px;flex-wrap:wrap">
          <button class="primary" onclick="hostingAct('enable_intranet')">Enable Intranet (LAN)</button>
          <button onclick="hostingAct('disable_intranet')">Local-Only</button>
          <button class="cyan-btn" onclick="hostingAct('rotate_token')">Rotate Bearer Token</button>
        </div>
      </div>
    `;
  }}
}}

async function runSearch() {{
  const q = document.getElementById('globalSearch').value.trim();
  if (!q) return;
  const res = await api('/api/v1/search?q=' + encodeURIComponent(q));
  const box = document.getElementById('tabContent');
  const hits = res.results || [];
  box.innerHTML = `<div class="card"><h3>FTS5 Search Results for "${{esc(q)}}" (${{hits.length}})</h3>` +
    (hits.length ? hits.map(h => `<div class="item-row"><div class="meta-line"><span class="badge">${{esc(h.item_type)}}</span><strong>${{esc(h.author || h.channel_id)}}</strong><span>${{esc(h.timestamp)}}</span></div><div>${{esc(h.snippet)}}</div></div>`).join('') : '<div style="color:var(--muted)">No matches found.</div>') +
    '</div>';
}}
async function connectBrowser() {{
  showLoader("Connecting via TWiN's Bridge…");
  try {{
    const res = await api('/api/v1/accounts/connect-browser', {{ method: 'POST', body: '{{}}' }});
    toast('Browser status: ' + res.status);
    await refreshAll();
  }} catch (e) {{ toast(e.message); }} finally {{ hideLoader(); }}
}}
async function syncActive() {{
  showLoader('Syncing Slack workspace…');
  try {{
    const res = await api('/api/v1/sync', {{ method: 'POST', body: JSON.stringify({{ account_id: document.getElementById('compAccount').value.trim() }}) }});
    toast('Sync complete: ' + res.status);
    await refreshAll();
  }} catch (e) {{ toast(e.message); }} finally {{ hideLoader(); }}
}}
async function stageDryRunDraft() {{
  const res = await api('/api/v1/messages/send', {{
    method: 'POST',
    body: JSON.stringify({{
      account_id: document.getElementById('compAccount').value.trim(),
      channel: document.getElementById('compChannel').value.trim() || state.activeChannel || '#general',
      thread_ts: document.getElementById('compThread').value.trim(),
      text: document.getElementById('compBody').value,
      dry_run: true,
      confirm: false,
    }})
  }});
  toast('Dry-run preview staged (' + (res.draft_id || 'ok') + ')');
  await refreshAll();
}}
async function exportBundle() {{
  showLoader('Exporting SHA-256 bundle…');
  try {{
    const res = await api('/api/v1/export', {{ method: 'POST', body: '{{}}' }});
    toast('Exported bundle: ' + res.manifest_sha256.slice(0, 12));
    await refreshAll();
  }} catch (e) {{ toast(e.message); }} finally {{ hideLoader(); }}
}}
async function saveApiCreds() {{
  const res = await api('/api/v1/accounts/api-token', {{
    method: 'POST',
    body: JSON.stringify({{
      account_id: document.getElementById('apiAcct').value.trim() || 'slack:api_default',
      access_token: document.getElementById('apiTok').value.trim(),
      app_token: document.getElementById('apiAppTok').value.trim(),
    }})
  }});
  toast('Encrypted credentials stored: ' + res.token_preview);
  await refreshAll();
}}
async function runImport() {{
  showLoader('Importing Slack Workspace export…');
  try {{
    const res = await api('/api/v1/import', {{
      method: 'POST',
      body: JSON.stringify({{ source_path: document.getElementById('impPath').value.trim() }})
    }});
    toast('Imported ' + (res.totals && res.totals.messages || 0) + ' messages.');
    await refreshAll();
  }} catch (e) {{ toast(e.message); }} finally {{ hideLoader(); }}
}}
async function toggleReadOnly(val) {{
  await api('/api/v1/policy', {{ method: 'POST', body: JSON.stringify({{ read_only_mode: val }}) }});
  toast('Policy updated.');
  await refreshAll();
}}
async function addWatchRule() {{
  await api('/api/v1/watch-rules', {{
    method: 'POST',
    body: JSON.stringify({{
      name: document.getElementById('wrName').value.trim() || 'Watch Rule',
      keyword: document.getElementById('wrKw').value.trim(),
    }})
  }});
  toast('Watch rule added.');
  await refreshAll();
}}
async function hostingAct(action) {{
  await api('/api/v1/hosting', {{ method: 'POST', body: JSON.stringify({{ action }}) }});
  toast('Hosting updated: ' + action);
  await refreshAll();
}}

if ('serviceWorker' in navigator) {{
  navigator.serviceWorker.register('/sw.js').catch(() => {{}});
}}
window.addEventListener('beforeinstallprompt', (e) => {{
  e.preventDefault();
  state.deferredInstallPrompt = e;
  if (location.hostname === '{CANONICAL_HOSTNAME}') {{
    document.getElementById('installAppBtn').style.display = 'inline-flex';
  }}
}});

const STUDIO_LOCALES = ['en','es','fr','de','ja','ko','zh','ar','pt','hi'];
const STUDIO_I18N = {{
  en: {{ skip_main: 'Skip to live Slack workspace', studio_title: "Roshi's Slack Studio", studio_sub: "TWiN's Bridge · OAuth/Socket Mode · Webhooks · ZIP Importer · FTS5" }},
  es: {{ skip_main: 'Saltar al espacio de trabajo de Slack', studio_title: 'Estudio Slack de Roshi', studio_sub: 'TWiN Bridge · API OAuth/Socket Mode · Webhooks · Importador ZIP · FTS5' }},
  fr: {{ skip_main: 'Aller à l’espace de travail Slack', studio_title: 'Studio Slack de Roshi', studio_sub: 'TWiN Bridge · API OAuth/Socket Mode · Webhooks · Import ZIP · FTS5' }},
  de: {{ skip_main: 'Zum Slack-Arbeitsbereich springen', studio_title: 'Roshis Slack Studio', studio_sub: 'TWiN Bridge · OAuth/Socket-Mode · Webhooks · ZIP-Importer · FTS5' }},
  ja: {{ skip_main: 'Slack ワークスペースへ移動', studio_title: 'Roshi Slack スタジオ', studio_sub: 'TWiN Bridge · OAuth/Socket Mode · Webhook · ZIP インポート · FTS5' }},
  ko: {{ skip_main: 'Slack 작업 공간으로 건너뛰기', studio_title: 'Roshi Slack 스튜디오', studio_sub: 'TWiN Bridge · OAuth/Socket Mode · 웹훅 · ZIP 가져오기 · FTS5' }},
  zh: {{ skip_main: '跳到 Slack 工作区', studio_title: 'Roshi Slack 工作室', studio_sub: 'TWiN Bridge · OAuth/Socket Mode · Webhook · ZIP 导入 · FTS5' }},
  ar: {{ skip_main: 'تخطي إلى مساحة عمل Slack', studio_title: 'استوديو Slack من Roshi', studio_sub: 'TWiN Bridge · OAuth/Socket Mode · ويب هوك · أرشيف ZIP · FTS5' }},
  pt: {{ skip_main: 'Ir para o espaço de trabalho Slack', studio_title: 'Estúdio Slack da Roshi', studio_sub: 'TWiN Bridge · OAuth/Socket Mode · Webhooks · Importação ZIP · FTS5' }},
  hi: {{ skip_main: 'Slack कार्यक्षेत्र पर जाएं', studio_title: 'Roshi Slack स्टूडियो', studio_sub: 'TWiN Bridge · OAuth/Socket Mode · वेबहुक · ZIP आयात · FTS5' }}
}};
function normStudioLoc(t) {{
  if (!t) return '';
  const raw = String(t).trim().replace(/_/g, '-');
  try {{
    if (typeof Intl !== 'undefined' && typeof Intl.Locale === 'function') {{
      const b = (new Intl.Locale(raw)).language.toLowerCase();
      if (STUDIO_LOCALES.includes(b)) return b;
    }}
  }} catch (_) {{}}
  const sub = raw.split('-')[0].toLowerCase();
  return STUDIO_LOCALES.includes(sub) ? sub : '';
}}
function initStudioLoc() {{
  try {{ const q = normStudioLoc(new URLSearchParams(window.location.search || '').get('lang')); if (q) return q; }} catch (_) {{}}
  try {{ const sv = normStudioLoc(localStorage.getItem('roshi_locale')); if (sv) return sv; }} catch (_) {{}}
  const arr = [...(Array.isArray(navigator.languages) ? navigator.languages : []), navigator.language].filter(Boolean);
  for (const tag of arr) {{ const hit = normStudioLoc(tag); if (hit) return hit; }}
  return 'en';
}}
function applyStudioLoc(code, announce) {{
  const l = normStudioLoc(code) || 'en';
  const d = STUDIO_I18N[l] || STUDIO_I18N.en;
  document.documentElement.lang = l;
  document.documentElement.dir = l === 'ar' ? 'rtl' : 'ltr';
  document.querySelectorAll('[data-i18n]').forEach(el => {{
    const k = el.getAttribute('data-i18n');
    if (k && d[k]) el.textContent = d[k];
  }});
  const sel = document.getElementById('studioLangSelect');
  if (sel) sel.value = l;
  if (announce) {{
    const st = document.getElementById('studioLiveStatus');
    if (st) st.textContent = 'Language switched to ' + l;
  }}
}}
applyStudioLoc(initStudioLoc(), false);
const langSel = document.getElementById('studioLangSelect');
if (langSel) {{
  langSel.addEventListener('change', () => {{
    applyStudioLoc(langSel.value, true);
    try {{ localStorage.setItem('roshi_locale', langSel.value); }} catch (_) {{}}
  }});
}}

initLayoutControls();
refreshAll();
</script>
</body>
</html>"""


def create_dashboard_handler(
    *,
    vault: SlackVault | None = None,
    state_dir: Path | None = None,
    port: int = DEFAULT_PORT,
) -> type:
    cfg_dir = state_dir or get_default_config_dir()
    vault_obj = vault or SlackVault(config_dir=cfg_dir)
    api = SlackApiClient(vault=vault_obj, config_dir=cfg_dir)
    browser = SlackBrowserController(vault=vault_obj, config_dir=cfg_dir)
    socket_client = SlackSocketModeClient(vault=vault_obj, api=api, config_dir=cfg_dir)
    watcher = SlackWatchEngine(vault=vault_obj, api=api, config_dir=cfg_dir)

    class SlackDashboardHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def _is_loopback(self) -> bool:
            return is_loopback_request(self.client_address[0], self.headers)

        def _check_auth(self) -> bool:
            ok, reason = authorize_request(self.client_address[0], self.headers, cfg_dir)
            if not ok:
                self._send_json(401, {"error": reason})
            return ok

        def _send_bytes(self, status: int, data: bytes, ctype: str) -> None:
            self.send_response(status)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(data)

        def _send_json(self, status: int, obj: Any) -> None:
            self._send_bytes(status, json.dumps(obj, default=str).encode("utf-8"), "application/json; charset=utf-8")

        def _read_json(self) -> dict[str, Any]:
            length = int(self.headers.get("Content-Length") or "0")
            if length <= 0:
                return {}
            raw = self.rfile.read(min(length, 2_000_000)).decode("utf-8", errors="replace")
            data = json.loads(raw) if raw.strip() else {}
            if not isinstance(data, dict):
                raise ValueError("JSON body must be an object")
            return data

        def do_GET(self) -> None:  # noqa: N802
            parsed = urllib.parse.urlparse(self.path)
            path = parsed.path
            qs = urllib.parse.parse_qs(parsed.query)

            if path == "/api/v1/health":
                self._send_json(
                    200,
                    {
                        "status": "ok",
                        "service": SERVICE_ID,
                        "version": __version__,
                        "canonical_url": f"{CANONICAL_URL}/",
                    },
                )
                return

            if path == "/manifest.webmanifest":
                self._send_bytes(
                    200,
                    json.dumps(build_web_manifest()).encode("utf-8"),
                    "application/manifest+json; charset=utf-8",
                )
                return

            if path == "/sw.js":
                self._send_bytes(200, SERVICE_WORKER_JS.encode("utf-8"), "application/javascript; charset=utf-8")
                return

            if path.startswith("/assets/"):
                name = Path(path[len("/assets/") :]).name
                fp = (ASSETS_DIR / name).resolve()
                if fp.is_file() and fp.parent == ASSETS_DIR.resolve():
                    ctype, _ = mimetypes.guess_type(str(fp))
                    self._send_bytes(200, fp.read_bytes(), ctype or "application/octet-stream")
                else:
                    self._send_json(404, {"error": "Asset not found"})
                return

            if not self._check_auth():
                return

            if path in ("/", "/index.html"):
                self._send_bytes(200, _render_dashboard_html().encode("utf-8"), "text/html; charset=utf-8")
                return

            if path == "/api/v1/status":
                self._send_json(
                    200,
                    {
                        "service_id": SERVICE_ID,
                        "service_name": SERVICE_NAME,
                        "version": __version__,
                        "canonical_url": f"{CANONICAL_URL}/",
                        "supported_modes": list(SUPPORTED_MODES),
                        "vault": vault_obj.get_stats(),
                        "socket_mode": socket_client.status(),
                        "hosting": get_hosting_status(cfg_dir, port=port),
                        "ecosystem": get_ecosystem_status(),
                        "browser": get_browser_diagnostics(config_dir=cfg_dir),
                        "app_install": get_app_install_status(cfg_dir),
                    },
                )
                return

            if path == "/api/v1/accounts":
                self._send_json(200, {"accounts": vault_obj.list_accounts()})
                return

            if path == "/api/v1/workspaces":
                self._send_json(200, {"workspaces": vault_obj.list_workspaces()})
                return

            if path == "/api/v1/channels":
                wid = (qs.get("workspace_id") or [""])[0] or None
                ctype = (qs.get("channel_type") or [""])[0] or None
                self._send_json(200, {"channels": vault_obj.list_channels(workspace_id=wid, channel_type=ctype, limit=200)})
                return

            if path == "/api/v1/messages":
                cid = (qs.get("channel_id") or [""])[0]
                if not cid:
                    self._send_json(400, {"error": "channel_id is required"})
                    return
                try:
                    self._send_json(200, {"messages": vault_obj.get_messages(cid, limit=200)})
                except PolicyViolationError as exc:
                    self._send_json(403, {"error": str(exc)})
                return

            if path == "/api/v1/threads":
                cid = (qs.get("channel_id") or [""])[0]
                tts = (qs.get("thread_ts") or [""])[0]
                if not cid or not tts:
                    self._send_json(400, {"error": "channel_id and thread_ts are required"})
                    return
                try:
                    self._send_json(200, {"messages": vault_obj.get_thread_replies(cid, tts, limit=200)})
                except PolicyViolationError as exc:
                    self._send_json(403, {"error": str(exc)})
                return

            if path == "/api/v1/files":
                wid = (qs.get("workspace_id") or [""])[0] or None
                cid = (qs.get("channel_id") or [""])[0] or None
                self._send_json(200, {"files": vault_obj.list_files(workspace_id=wid, channel_id=cid, limit=200)})
                return

            if path == "/api/v1/drafts":
                wid = (qs.get("workspace_id") or [""])[0] or None
                self._send_json(200, {"drafts": vault_obj.list_drafts(workspace_id=wid, limit=100)})
                return

            if path == "/api/v1/scheduled":
                self._send_json(200, {"scheduled": watcher.list_scheduled()})
                return

            if path == "/api/v1/search":
                q = (qs.get("q") or [""])[0]
                wid = (qs.get("workspace_id") or [""])[0] or None
                self._send_json(200, {"query": q, "results": vault_obj.search(q, workspace_id=wid, limit=50)})
                return

            if path == "/api/v1/policy":
                self._send_json(200, load_policy(cfg_dir).to_dict())
                return

            if path == "/api/v1/watch-rules":
                self._send_json(200, {"rules": vault_obj.list_watch_rules()})
                return

            if path == "/api/v1/audit":
                lim = int((qs.get("limit") or ["50"])[0])
                self._send_json(200, {"entries": vault_obj.list_audit_log(limit=lim)})
                return

            if path == "/api/v1/hosting":
                self._send_json(200, get_hosting_status(cfg_dir, port=port))
                return

            if path == "/api/v1/socket/status":
                self._send_json(200, socket_client.status())
                return

            if path == "/api/v1/app/status":
                self._send_json(200, get_app_install_status(cfg_dir))
                return

            self._send_json(404, {"error": f"Unknown endpoint: {path}"})

        def do_POST(self) -> None:  # noqa: N802
            parsed = urllib.parse.urlparse(self.path)
            path = parsed.path

            if not self._check_auth():
                return

            if not self._is_loopback():
                self._send_json(403, {"error": "Mutating actions are host-only and blocked from LAN clients."})
                return

            try:
                body = self._read_json()

                if path == "/api/v1/browser/prefer":
                    res = set_preferred_browser(
                        str(body.get("browser_id") or "chrome"),
                        profile_directory=str(body.get("profile_directory") or ""),
                        config_dir=cfg_dir,
                    )
                    self._send_json(200, res)
                    return

                if path == "/api/v1/accounts/connect-browser":
                    res = browser.connect_session(
                        workspace_url=str(body.get("workspace_url") or "https://app.slack.com/client"),
                        browser_id=body.get("browser_id"),
                        profile_directory=body.get("profile_directory"),
                        account_hint=body.get("account_hint"),
                    )
                    self._send_json(200, res)
                    return

                if path == "/api/v1/accounts/api-token":
                    res = store_slack_credentials(
                        account_id=str(body.get("account_id") or ""),
                        access_token=str(body.get("access_token") or ""),
                        bot_token=str(body.get("bot_token") or ""),
                        user_token=str(body.get("user_token") or ""),
                        app_token=str(body.get("app_token") or ""),
                        signing_secret=str(body.get("signing_secret") or ""),
                        workspace_id=str(body.get("workspace_id") or ""),
                        workspace_name=str(body.get("workspace_name") or ""),
                        team_domain=str(body.get("team_domain") or ""),
                        display_name=str(body.get("display_name") or ""),
                        vault=vault_obj,
                        config_dir=cfg_dir,
                    )
                    self._send_json(200, res)
                    return

                if path == "/api/v1/accounts/webhook":
                    res = store_incoming_webhook(
                        webhook_id=str(body.get("webhook_id") or ""),
                        webhook_url=str(body.get("webhook_url") or ""),
                        name=str(body.get("name") or ""),
                        workspace_id=str(body.get("workspace_id") or ""),
                        channel_name=str(body.get("channel_name") or ""),
                        vault=vault_obj,
                        config_dir=cfg_dir,
                    )
                    self._send_json(200, res)
                    return

                if path == "/api/v1/sync":
                    acc_id = str(body.get("account_id") or "")
                    mode = str(body.get("mode") or "auto")
                    if mode == "slack_api" or (acc_id and mode == "auto"):
                        res = api.sync_workspace(acc_id, messages_per_channel=int(body.get("limit") or 40))
                    else:
                        res = browser.sync_browser_workspace(limit=int(body.get("limit") or 40))
                    self._send_json(200, res)
                    return

                if path == "/api/v1/messages/send":
                    acc_id = str(body.get("account_id") or "")
                    chan = str(body.get("channel") or "")
                    text = str(body.get("text") or "")
                    tts = str(body.get("thread_ts") or "")
                    dry = bool(body.get("dry_run", True))
                    conf = bool(body.get("confirm", False))
                    if acc_id:
                        res = api.post_message(
                            account_id=acc_id,
                            channel=chan,
                            text=text,
                            thread_ts=tts,
                            dry_run=dry,
                            confirm=conf,
                        )
                    else:
                        res = browser.send_browser_message(
                            channel=chan,
                            text=text,
                            thread_ts=tts,
                            dry_run=dry,
                            confirm=conf,
                        )
                    self._send_json(200, res)
                    return

                if path == "/api/v1/drafts":
                    draft = vault_obj.save_draft(
                        kind=str(body.get("kind") or "message"),
                        workspace_id=str(body.get("workspace_id") or ""),
                        channel_id=str(body.get("channel_id") or ""),
                        thread_ts=str(body.get("thread_ts") or ""),
                        target_label=str(body.get("target_label") or ""),
                        body=str(body.get("body") or ""),
                        scheduled_for=str(body.get("scheduled_for") or ""),
                    )
                    self._send_json(200, {"status": "saved", "draft": draft})
                    return

                if path == "/api/v1/scheduled":
                    res = watcher.schedule_message(
                        account_id=str(body.get("account_id") or ""),
                        channel=str(body.get("channel") or ""),
                        text=str(body.get("text") or ""),
                        send_at=str(body.get("send_at") or ""),
                        thread_ts=str(body.get("thread_ts") or ""),
                        dry_run=bool(body.get("dry_run", True)),
                        confirm=bool(body.get("confirm", False)),
                    )
                    self._send_json(200, res)
                    return

                if path == "/api/v1/import":
                    res = import_slack_export(
                        vault_obj,
                        str(body.get("source_path") or ""),
                        workspace_id=str(body.get("workspace_id") or ""),
                        workspace_name=str(body.get("workspace_name") or ""),
                        account_id=str(body.get("account_id") or ""),
                    )
                    self._send_json(200, res)
                    return

                if path == "/api/v1/export":
                    res = vault_obj.export_archive_bundle(
                        workspace_id=body.get("workspace_id"),
                        channel_id=body.get("channel_id"),
                    )
                    self._send_json(200, res)
                    return

                if path == "/api/v1/watch-rules":
                    rule = vault_obj.add_watch_rule(
                        name=str(body.get("name") or "Watch Rule"),
                        workspace_id=str(body.get("workspace_id") or "all"),
                        channel_filter=str(body.get("channel_filter") or ""),
                        keyword=str(body.get("keyword") or ""),
                        regex=str(body.get("regex") or ""),
                        sender_filter=str(body.get("sender_filter") or ""),
                        action=str(body.get("action") or "notify_agent_board"),
                    )
                    self._send_json(200, {"status": "created", "rule": rule})
                    return

                if path == "/api/v1/policy":
                    cur = load_policy(cfg_dir)
                    if "read_only_mode" in body:
                        cur.read_only_mode = bool(body["read_only_mode"])
                    if "require_dry_run_confirmation" in body:
                        cur.require_dry_run_confirmation = bool(body["require_dry_run_confirmation"])
                    if "allowed_workspaces" in body and isinstance(body["allowed_workspaces"], list):
                        cur.allowed_workspaces = [str(x) for x in body["allowed_workspaces"]]
                    saved = save_policy(cur, cfg_dir, from_cli=False)
                    self._send_json(200, saved.to_dict())
                    return

                if path == "/api/v1/hosting":
                    act = str(body.get("action") or "status").lower()
                    if act == "enable_intranet":
                        self._send_json(200, enable_intranet(cfg_dir, port=port))
                    elif act == "disable_intranet":
                        self._send_json(200, disable_intranet(cfg_dir, port=port))
                    elif act == "rotate_token":
                        self._send_json(200, rotate_token(cfg_dir, port=port))
                    else:
                        self._send_json(200, get_hosting_status(cfg_dir, port=port))
                    return

                if path == "/api/v1/socket":
                    act = str(body.get("action") or "status").lower()
                    if act == "start":
                        self._send_json(200, socket_client.start(str(body.get("account_id") or "")))
                    elif act == "stop":
                        self._send_json(200, socket_client.stop())
                    else:
                        self._send_json(200, socket_client.status())
                    return

                if path == "/api/v1/app/install":
                    self._send_json(200, mark_app_install_state(installed=True, dismissed=False, state_dir=cfg_dir))
                    return

                if path == "/api/v1/app/dismiss-install":
                    self._send_json(200, mark_app_install_state(dismissed=True, state_dir=cfg_dir))
                    return

                if path == "/api/v1/app/open":
                    self._send_json(200, open_dashboard_window(port=port))
                    return

                self._send_json(404, {"error": f"Unknown endpoint: {path}"})
            except (PolicyLockedError, PolicyViolationError) as exc:
                self._send_json(403, {"error": str(exc)})
            except Exception as exc:
                self._send_json(400, {"error": str(exc)})

    def _get_lan_state(handler: Any) -> dict[str, Any]:
        hcfg = load_hosting_config(cfg_dir)
        actual_p = port
        try:
            actual_p = int(handler.server.server_address[1])
        except Exception:
            pass
        return {
            "intranet_enabled": hcfg.get("mode") == "intranet",
            "require_auth": bool(hcfg.get("require_auth", True)),
            "bearer_token": str(hcfg.get("bearer_token") or ""),
            "port": actual_p,
        }

    return wrap_handler_with_lan_share(
        SlackDashboardHandler,
        service_name=SERVICE_NAME,
        local_hostname=CANONICAL_HOSTNAME,
        get_state_fn=_get_lan_state,
    )


def serve_dashboard(
    *,
    port: int = DEFAULT_PORT,
    state_dir: Path | None = None,
    vault_path: Path | None = None,
    blocking: bool = True,
) -> tuple[Any, int]:
    cfg_dir = state_dir or get_default_config_dir()
    vault = SlackVault(db_path=vault_path, config_dir=cfg_dir)
    hcfg = load_hosting_config(cfg_dir)
    bind_host = "0.0.0.0" if hcfg.get("mode") == "intranet" else "127.0.0.1"
    handler_cls = create_dashboard_handler(vault=vault, state_dir=cfg_dir, port=port)
    httpd, actual_port, _fell_back = bind_http_server_with_fallback(
        ThreadingHTTPServer, bind_host, int(port), handler_cls
    )
    if port != 0:
        register_with_server_manager(
            port=actual_port,
            expected_exposure="intranet" if hcfg.get("mode") == "intranet" else "local_only",
        )
    if blocking:
        try:
            httpd.serve_forever()
        except KeyboardInterrupt:
            pass
        finally:
            httpd.server_close()
    else:
        t = threading.Thread(target=httpd.serve_forever, daemon=True)
        t.start()
    return httpd, actual_port
