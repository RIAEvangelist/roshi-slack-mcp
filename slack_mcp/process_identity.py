"""Smart App Control / Avast-safe Cross-OS Process Identity for Roshi's Slack MCP.

Security & Endpoint-Protection Contract:
  - Performs ZERO runtime PE `.exe` copying or Win32 resource patching (no
    `BeginUpdateResourceW`, `UpdateResourceW`, `EndUpdateResourceW`, or unsigned shim clones)
    so Windows Smart App Control, Defender, and Avast never flag the launcher.
  - On Windows: resolves the signed/native Python executable (`<venv>/Scripts/python.exe` or
    base `python.exe`), preserves `ROSHI_PYTHON_HOME` / `PATH`, and applies runtime identity via
    `SetConsoleTitleW` + `SetCurrentProcessExplicitAppUserModelID`.
  - On Linux/macOS: creates a clean `<venv>/bin/<plugin_id>` symlink to `python` and sets
    `prctl(PR_SET_NAME, ...)` / `setproctitle` when available.
"""

from __future__ import annotations

import ctypes
import os
import re
import sys
from pathlib import Path
from typing import Any


def _parse_pyvenv_home(venv_dir: Path) -> Path | None:
    cfg = venv_dir / "pyvenv.cfg"
    if not cfg.exists():
        return None
    try:
        for line in cfg.read_text(encoding="utf-8", errors="replace").splitlines():
            if "=" in line:
                k, v = line.split("=", 1)
                if k.strip().lower() == "home":
                    p = Path(v.strip())
                    if p.exists():
                        return p
    except Exception:
        pass
    return None


def _safe_slug(plugin_id: str) -> str:
    slug = re.sub(r"[^a-zA-Z0-9._-]+", "-", (plugin_id or "roshi-slack-mcp").strip()).strip("-")
    return slug or "roshi-slack-mcp"


def ensure_branded_launcher(
    *,
    plugin_id: str,
    display_name: str,
    venv_dir: Path,
    logo_png_path: Path | None = None,
    version: str = "0.1.0",
) -> tuple[Path, dict[str, str]]:
    """Return `(launcher_path, extra_env)` without modifying or copying any Windows `.exe` binary.

    - Windows: returns native `<venv>/Scripts/python.exe` (or `sys.executable`) untouched so
      Authenticode signatures and Smart App Control / Avast trust remain 100% intact.
    - POSIX (Linux/macOS): creates `<venv>/bin/<plugin_id>` symlink to `python` so `htop`/`ps`
      display `<plugin_id>`.
    """
    _ = (display_name, logo_png_path, version)  # kept for signature compatibility
    slug = _safe_slug(plugin_id)

    if sys.platform != "win32":
        bin_dir = venv_dir / "bin"
        py = bin_dir / "python"
        if not py.exists():
            py = Path(sys.executable)
        branded = bin_dir / slug
        if bin_dir.exists() and py.exists():
            try:
                if branded.is_symlink() or branded.exists():
                    if branded.resolve() != py.resolve():
                        branded.unlink()
                        branded.symlink_to(py)
                else:
                    branded.symlink_to(py)
                return (branded, {})
            except OSError:
                return (py, {})
        return (py, {})

    scripts_dir = venv_dir / "Scripts"
    venv_py = scripts_dir / "python.exe"
    home_dir = _parse_pyvenv_home(venv_dir)
    base_py = (home_dir / "python.exe") if home_dir else Path(sys.executable)
    if not base_py.exists():
        base_py = Path(sys.executable)
        home_dir = base_py.parent

    extra_env: dict[str, str] = {}
    if home_dir and home_dir.exists():
        extra_env["ROSHI_PYTHON_HOME"] = str(home_dir)
        cur_path = os.environ.get("PATH", "")
        if str(home_dir).lower() not in cur_path.lower():
            extra_env["PATH"] = str(home_dir) + os.pathsep + cur_path

    chosen = venv_py if venv_py.exists() else base_py
    return (chosen, extra_env)


def compact_launcher_env(plugin_dir: Path, venv_dir: Path) -> dict[str, str]:
    """Return compact env vars (PYTHONPATH + ROSHI_PYTHON_HOME) safe to store in Server Manager."""
    out: dict[str, str] = {"PYTHONPATH": str(plugin_dir)}
    if sys.platform == "win32":
        home_dir = _parse_pyvenv_home(venv_dir)
        if not home_dir:
            home_dir = Path(sys.executable).parent
        if home_dir.exists():
            out["ROSHI_PYTHON_HOME"] = str(home_dir)
    return out


def apply_current_process_identity(plugin_id: str, display_name: str) -> dict[str, Any]:
    """Set safe runtime process title / AppUserModelID (zero PE binary mutation)."""
    applied: dict[str, Any] = {
        "plugin_id": plugin_id,
        "display_name": display_name,
        "os": sys.platform,
        "pe_patched": False,
    }
    if sys.platform == "win32":
        try:
            ctypes.windll.kernel32.SetConsoleTitleW(display_name)
            applied["console_title"] = True
        except Exception:
            pass
        try:
            app_id = f"Roshi.{_safe_slug(plugin_id)}"
            ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID(app_id)
            applied["app_user_model_id"] = app_id
        except Exception:
            pass
    elif sys.platform.startswith("linux"):
        try:
            libc = ctypes.CDLL("libc.so.6")
            short = _safe_slug(plugin_id).encode("utf-8")[:15] + b"\x00"
            libc.prctl(15, ctypes.c_char_p(short), 0, 0, 0)  # PR_SET_NAME = 15
            applied["prctl_name"] = short.decode("utf-8", errors="ignore").rstrip("\x00")
        except Exception:
            pass
    try:
        import setproctitle  # type: ignore[import-not-found]

        setproctitle.setproctitle(f"{display_name} ({plugin_id})")
        applied["setproctitle"] = True
    except Exception:
        pass
    return applied
