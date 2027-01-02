#!/usr/bin/env python3
"""
shaft_mcp_bridge.py - Standalone Cross-Platform Desktop `shaft-cli` & `shaft-mcp` Zero-Popup Bridge.

Capabilities:
  - Auto-discovers or constructs a deterministic non-interactive bootstrap plan for pinned
    `AutomatestHQ/shaft` (`shaft-cli` / `shaft-mcp`) and Playwright / Selenium WebDriver BiDi
    headless or attached browser sessions.
  - Executes multi-step desktop/browser/CLI action batches under a cryptographically verified
    `BatchApprovalLease` (`ChaosEnvelope v3`) with ZERO runtime interactive approval popups.
  - Cross-OS UI & Accessibility adapters:
      * Linux (`linux`)   : `AT-SPI2` (`gdbus` / `pyatspi`) + optional isolated `Xvfb` display
      * Windows (`windows`): User-token `.NET UIAutomation` PowerShell bridge (zero UAC elevation!)
      * macOS (`macos`)   : `AXUIElement` / `osascript` System Events bridge
  - Hardened `cli.exec_scoped`: strict `argv` list (`subprocess.run(..., shell=False)`),
    workspace-root path containment, shell-interpreter blocklist, and secret env scrubbing.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import importlib.util
import inspect
import json
import math
import os
import platform
import re
import selectors
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unicodedata
import urllib.parse
from collections.abc import Iterable
from pathlib import Path
from typing import Any, Callable

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))
_DESKTOP_AGENT_DIR = Path(__file__).resolve().parent
if str(_DESKTOP_AGENT_DIR) not in sys.path:
    sys.path.insert(0, str(_DESKTOP_AGENT_DIR))

from core.campaign_runner import CampaignRunner, execute_item_groups_with_deferral  # noqa: E402
from core.device_registry import build_device_capabilities, build_device_guide  # noqa: E402
from core.learning_engine import scrub_sensitive_telemetry  # noqa: E402
from core.risk_gate import _strip_invisible, wrap_untrusted_screen_content  # noqa: E402
from core.safe_fs import atomic_write_regular_file, read_regular_file  # noqa: E402
from core.task_file import parse_json_strict_bytes, reject_bypass_flags  # noqa: E402
from security import chaos_crypto as cc  # noqa: E402

PINNED_SHAFT_REPO = "AutomatestHQ/shaft"
PINNED_SHAFT_RELEASE_TAG = "10.4.20261217"
ALLOWED_BROWSER_SCHEMES = frozenset({"http", "https", "about"})
ALLOWED_DEEPLINK_SCHEMES = frozenset({"https", "http"})
VALID_EXECUTION_SURFACES = frozenset({"background", "foreground", "guide"})
_VALID_COORD_SPACES = frozenset({"px", "dp", "norm1000"})
_MAX_BLOCKED_APPS_BYTES = 65_536
_MAX_DESKTOP_CLIPBOARD_LEN = 65_536
_MAX_DEEPLINK_LEN = 2048
_SHELL_META_CHARS = frozenset(";|&$`<>\\\"'(){}[]*?\n\r\t\x00")
_SAFE_APP_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 ._!:-]{0,127}$")

_SCRUBBED_CHILD_ENV_PREFIXES = (
    "CHAOS_KS_PASS",
    "CHAOS_RELAY_SECRET",
    "CHAOS_CONTROL_SECRET",
    "CHAOS_E2EE_",
    "CHAOS_OWNER_PBKDF2_SALT_B64",
    "SIGNING_KS_PASS",
    "GITHUB_TOKEN",
    "GH_TOKEN",
    "GDRIVE_CLIENT_SECRET",
    "GDRIVE_REFRESH_TOKEN",
    "GEMINI_API_KEY",
)


def detect_desktop_platform(override: str | None = None) -> str:
    if override:
        low = override.strip().lower()
        if low in ("linux", "windows", "macos"):
            return low
    sys_name = platform.system().lower()
    if sys_name.startswith("win"):
        return "windows"
    if sys_name == "darwin":
        return "macos"
    return "linux"


def _is_executable_file(path: Path) -> bool:
    try:
        if not path.is_file():
            return False
        if os.name == "nt":
            return True
        return os.access(path, os.X_OK)
    except OSError:
        return False


def _candidate_bin_names(name: str) -> list[str]:
    if os.name == "nt" and not Path(name).suffix:
        return [f"{name}.cmd", f"{name}.exe", f"{name}.bat", name]
    return [name]


def _resolve_shaft_binary(
    name: str,
    *,
    runtime_root: str | Path | None = None,
    env_override: str = "",
    which_fn: Callable[[str], str | None] | None = None,
    home: Path | None = None,
) -> tuple[str | None, str | None]:
    """
    Resolve a `shaft-cli` / `shaft-mcp` executable across explicit override, PATH,
    ChaosControl runtime root, and standard user tool bin directories (`~/.local/bin`,
    `pipx`, `uv`). Returns `(resolved_path, non_pii_source_label)`.
    """
    eff_which = which_fn if which_fn is not None else shutil.which
    clean_env = (env_override or "").strip()
    if clean_env:
        env_p = Path(clean_env).expanduser()
        if _is_executable_file(env_p):
            return str(env_p), "env"

    from_path = eff_which(name)
    if from_path:
        return from_path, "path"

    eff_home = (Path(home) if home is not None else Path.home()).expanduser()
    base = (
        Path(runtime_root).expanduser().resolve()
        if runtime_root is not None
        else (eff_home / ".chaos-control" / "runtime" / "shaft")
    )
    candidates: list[tuple[Path, str]] = [(base / "bin", "runtime_root")]
    candidates.append((eff_home / ".local" / "bin", "user_local_bin"))
    pipx_bin = os.environ.get("PIPX_BIN_DIR", "").strip()
    if pipx_bin:
        candidates.append((Path(pipx_bin).expanduser(), "pipx_bin"))
    uv_bin = os.environ.get("UV_TOOL_BIN_DIR", "").strip()
    if uv_bin:
        candidates.append((Path(uv_bin).expanduser(), "uv_tool_bin"))
    uv_bin_subdir = "Scripts" if os.name == "nt" else "bin"
    uv_tools_dir = eff_home / ".local" / "share" / "uv" / "tools"
    if uv_tools_dir.is_dir():
        try:
            for tool_dir in sorted(uv_tools_dir.iterdir()):
                if tool_dir.is_dir():
                    candidates.append((tool_dir / uv_bin_subdir, "uv_tool_bin"))
        except OSError:
            pass

    names = _candidate_bin_names(name)
    seen_dirs: set[Path] = set()
    for bin_dir, source in candidates:
        try:
            canon_dir = bin_dir.resolve()
        except OSError:
            canon_dir = bin_dir
        if canon_dir in seen_dirs:
            continue
        seen_dirs.add(canon_dir)
        for cand_name in names:
            cand = bin_dir / cand_name
            if _is_executable_file(cand):
                return str(cand), source
    return None, None


def discover_shaft_runtime(
    runtime_root: str | Path | None = None,
    *,
    which_fn: Callable[[str], str | None] | None = None,
    home: Path | None = None,
) -> dict[str, Any]:
    """
    Auto-discover local `shaft-cli` / `shaft-mcp` binaries and browser automation engines
    (Playwright / Selenium WebDriver BiDi) without interactive prompts.
    """
    eff_which = which_fn if which_fn is not None else shutil.which
    eff_home = (Path(home) if home is not None else Path.home()).expanduser()
    base = (
        Path(runtime_root).expanduser().resolve()
        if runtime_root is not None
        else (eff_home / ".chaos-control" / "runtime" / "shaft")
    )
    env_cli = os.environ.get("CHAOS_SHAFT_CLI_PATH", "").strip()
    cli_path, cli_source = _resolve_shaft_binary(
        "shaft-cli",
        runtime_root=base,
        env_override=env_cli,
        which_fn=eff_which,
        home=eff_home,
    )
    mcp_path, mcp_source = _resolve_shaft_binary(
        "shaft-mcp",
        runtime_root=base,
        which_fn=eff_which,
        home=eff_home,
    )
    shaft_cli = cli_path or str(base / "bin" / "shaft-cli")
    shaft_mcp = mcp_path or str(base / "bin" / "shaft-mcp")
    playwright_bin = eff_which("playwright")
    try:
        playwright_py = importlib.util.find_spec("playwright") is not None
    except (ImportError, ValueError):
        playwright_py = False
    browser_venv_py: Path | None = None
    try:
        from playwright_worker import resolve_browser_venv_python

        browser_venv_py = resolve_browser_venv_python(base.parent, home=eff_home)
    except Exception:
        browser_venv_py = None
    playwright_avail = bool(playwright_bin or playwright_py or browser_venv_py is not None)
    devtools_port_present = False
    try:
        from browser_bridge import discover_devtools_active_port

        dt = discover_devtools_active_port("auto")
        devtools_port_present = bool(dt.get("ok"))
    except Exception:
        devtools_port_present = False
    xvfb_bin = eff_which("Xvfb")
    probe_sources = sorted({s for s in (cli_source, mcp_source) if s})
    browser_engines = {
        "playwright": playwright_avail,
        "shaft-mcp": mcp_path is not None,
        "shaft-cli": cli_path is not None,
    }
    any_browser_engine = any(browser_engines.values())

    return {
        "pinned_repo": PINNED_SHAFT_REPO,
        "pinned_release": os.environ.get("CHAOS_SHAFT_VERSION", PINNED_SHAFT_RELEASE_TAG),
        "runtime_root": str(base),
        "shaft_cli_path": shaft_cli,
        "shaft_cli_installed": cli_path is not None,
        "shaft_mcp_path": shaft_mcp,
        "shaft_mcp_installed": mcp_path is not None,
        "playwright_available": playwright_avail,
        "browser_venv_python": str(browser_venv_py) if browser_venv_py is not None else "",
        "browser_engine_ready": any_browser_engine,
        "browser_engines": browser_engines,
        "devtools_active_port_present": devtools_port_present,
        "live_browser_attach_ready": bool(devtools_port_present and any_browser_engine),
        "persistent_profiles_ready": any_browser_engine,
        "probe_sources": probe_sources,
        "xvfb_available": bool(xvfb_bin),
        "non_interactive_lease_mode": True,
    }


def build_shaft_bootstrap_plan(
    platform_name: str | None = None,
    runtime_root: str | Path | None = None,
) -> dict[str, Any]:
    """
    Build a deterministic, non-interactive `shaft-cli` & `shaft-mcp` bootstrap manifest
    (zero sudo, zero UAC, zero shell interpolation).
    """
    plat = detect_desktop_platform(platform_name)
    info = discover_shaft_runtime(runtime_root)
    root = Path(info["runtime_root"])
    ext = ".cmd" if plat == "windows" else ""
    return {
        "platform": plat,
        "repo": PINNED_SHAFT_REPO,
        "version": info["pinned_release"],
        "install_dir": str(root),
        "shaft_cli_entrypoint": str(root / "bin" / f"shaft-cli{ext}"),
        "shaft_mcp_entrypoint": str(root / "bin" / f"shaft-mcp{ext}"),
        "browser_protocol": "webdriver-bidi+cdp-headless",
        "requires_elevation": False,
        "interactive_prompts": 0,
    }


# ---------------------------------------------------------------------------
# Unified Desktop Helpers (coords, tree compaction, clipboard, overlay, launch, blocked_apps)
# ---------------------------------------------------------------------------


def _strict_finite_number(val: Any, label: str = "coordinate") -> float:
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        raise cc.ChaosSecurityError("COORD_INVALID", f"{label} must be a finite int or float (bool rejected)")
    fval = float(val)
    if not math.isfinite(fval):
        raise cc.ChaosSecurityError("COORD_INVALID", f"{label} must be finite")
    return fval


def _strict_integral_ms(val: Any, label: str, *, min_ms: int, max_ms: int) -> int:
    if isinstance(val, bool) or not isinstance(val, int):
        raise cc.ChaosSecurityError("PAYLOAD_INVALID", f"{label} must be an integer in [{min_ms}, {max_ms}]")
    if val < min_ms or val > max_ms:
        raise cc.ChaosSecurityError("PAYLOAD_INVALID", f"{label} must be in [{min_ms}, {max_ms}]")
    return val


def validate_norm1000_coord(val: Any) -> float:
    """Validate a single `norm1000` coordinate, rejecting bool, NaN, Inf, < 0, and > 1000."""
    fval = _strict_finite_number(val, "norm1000 coordinate")
    if fval < 0.0 or fval > 1000.0:
        raise cc.ChaosSecurityError("COORD_INVALID", f"norm1000 coordinate {fval} outside [0, 1000]")
    return fval


def convert_desktop_coords(
    x: Any,
    y: Any,
    *,
    from_space: str = "px",
    to_space: str = "px",
    screen_width: float | None = None,
    screen_height: float | None = None,
    scale_factor: float = 1.0,
) -> tuple[float, float]:
    """Convert `(x, y)` across `px`, `dp`, and `norm1000` with strict numeric validation."""
    src = str(from_space or "").strip().lower()
    dst = str(to_space or "").strip().lower()
    if src not in _VALID_COORD_SPACES or dst not in _VALID_COORD_SPACES:
        raise cc.ChaosSecurityError("COORD_INVALID", f"Unsupported coordinate space conversion {src!r}->{dst!r}")
    sf = _strict_finite_number(scale_factor, "scale_factor")
    if sf <= 0.0:
        raise cc.ChaosSecurityError("COORD_INVALID", "scale_factor must be > 0")
    fx = validate_norm1000_coord(x) if src == "norm1000" else _strict_finite_number(x, "x")
    fy = validate_norm1000_coord(y) if src == "norm1000" else _strict_finite_number(y, "y")
    if src == dst:
        return (fx, fy)

    # Convert source -> px
    if src == "px":
        px, py = fx, fy
    elif src == "dp":
        px, py = fx * sf, fy * sf
    else:
        if screen_width is None or screen_height is None:
            raise cc.ChaosSecurityError("COORD_INVALID", "screen_width and screen_height required for norm1000")
        sw = _strict_finite_number(screen_width, "screen_width")
        sh = _strict_finite_number(screen_height, "screen_height")
        if sw <= 0.0 or sh <= 0.0:
            raise cc.ChaosSecurityError("COORD_INVALID", "screen_width and screen_height must be > 0")
        px, py = (fx / 1000.0) * sw, (fy / 1000.0) * sh

    # Convert px -> destination
    if dst == "px":
        return (px, py)
    if dst == "dp":
        return (px / sf, py / sf)
    if screen_width is None or screen_height is None:
        raise cc.ChaosSecurityError("COORD_INVALID", "screen_width and screen_height required for norm1000")
    sw = _strict_finite_number(screen_width, "screen_width")
    sh = _strict_finite_number(screen_height, "screen_height")
    if sw <= 0.0 or sh <= 0.0:
        raise cc.ChaosSecurityError("COORD_INVALID", "screen_width and screen_height must be > 0")
    nx = validate_norm1000_coord((px / sw) * 1000.0)
    ny = validate_norm1000_coord((py / sh) * 1000.0)
    return (nx, ny)


def _normalize_node_bounds(
    raw_bounds: Any,
    *,
    coord_space: str,
    screen_width: float | None,
    screen_height: float | None,
    scale_factor: float,
) -> list[float]:
    if not isinstance(raw_bounds, (list, tuple)) or len(raw_bounds) != 4:
        return [0.0, 0.0, 0.0, 0.0]
    l_raw, t_raw, r_raw, b_raw = raw_bounds
    if coord_space == "norm1000":
        if screen_width is not None and screen_height is not None:
            l_out, t_out = convert_desktop_coords(
                l_raw, t_raw, from_space="px", to_space="norm1000",
                screen_width=screen_width, screen_height=screen_height, scale_factor=scale_factor,
            )
            r_out, b_out = convert_desktop_coords(
                r_raw, b_raw, from_space="px", to_space="norm1000",
                screen_width=screen_width, screen_height=screen_height, scale_factor=scale_factor,
            )
        else:
            l_out = validate_norm1000_coord(l_raw)
            t_out = validate_norm1000_coord(t_raw)
            r_out = validate_norm1000_coord(r_raw)
            b_out = validate_norm1000_coord(b_raw)
        return [round(l_out, 2), round(t_out, 2), round(r_out, 2), round(b_out, 2)]
    if coord_space == "dp":
        l_out, t_out = convert_desktop_coords(l_raw, t_raw, from_space="px", to_space="dp", scale_factor=scale_factor)
        r_out, b_out = convert_desktop_coords(r_raw, b_raw, from_space="px", to_space="dp", scale_factor=scale_factor)
        return [round(l_out, 2), round(t_out, 2), round(r_out, 2), round(b_out, 2)]
    return [
        _strict_finite_number(l_raw, "bounds[0]"),
        _strict_finite_number(t_raw, "bounds[1]"),
        _strict_finite_number(r_raw, "bounds[2]"),
        _strict_finite_number(b_raw, "bounds[3]"),
    ]


_SENSITIVE_DESKTOP_ROLES = frozenset({"password text", "axsecuretextfield"})


def _is_sensitive_desktop_node(raw: dict[str, Any]) -> bool:
    """Return True if a desktop UI node marks sensitive/masked/password content."""
    role_low = str(raw.get("role") or "").strip().lower()
    subrole_low = str(raw.get("subrole") or "").strip().lower()
    return bool(
        raw.get("masked") is True
        or raw.get("protected") is True
        or raw.get("password")
        or raw.get("is_password")
        or raw.get("isPassword")
        or role_low in _SENSITIVE_DESKTOP_ROLES
        or subrole_low == "axsecuretextfield"
    )


def compact_desktop_tree(
    nodes: Iterable[Any],
    *,
    coord_space: str = "px",
    screen_width: float | None = None,
    screen_height: float | None = None,
    scale_factor: float = 1.0,
    max_nodes: int = 80,
    without_repeats: bool = True,
) -> dict[str, Any]:
    """Compact desktop UI nodes with redaction, dedupe, transitive row-order sort, and taint wrap."""
    space = str(coord_space or "").strip().lower()
    if space not in _VALID_COORD_SPACES:
        raise cc.ChaosSecurityError("COORD_INVALID", f"Unsupported coord_space {coord_space!r}")
    limit = max(1, min(500, int(max_nodes)))

    cleaned: list[dict[str, Any]] = []
    seen_keys: set[tuple[Any, ...]] = set()
    for raw in nodes or ():
        if not isinstance(raw, dict):
            continue
        if raw.get("occluded") is True:
            continue
        role_raw = str(raw.get("role") or "").strip()
        is_pw = _is_sensitive_desktop_node(raw)
        bounds = _normalize_node_bounds(
            raw.get("bounds"),
            coord_space=space,
            screen_width=screen_width,
            screen_height=screen_height,
            scale_factor=scale_factor,
        )
        name_val = "" if is_pw else str(raw.get("name") or "")
        text_val = "" if is_pw else str(raw.get("text") or name_val)
        node_id = str(raw.get("id") or "")
        node_entry: dict[str, Any] = {
            "name": name_val,
            "text": text_val,
            "role": role_raw,
            "id": node_id,
            "password": is_pw,
            "enabled": bool(raw.get("enabled", True)),
            "bounds": bounds,
        }
        if raw.get("masked") is True:
            node_entry["masked"] = True
        for extra_k in ("app", "window_title", "class", "executable"):
            if isinstance(raw.get(extra_k), str):
                node_entry[extra_k] = "" if is_pw else raw[extra_k]
        node_entry = scrub_sensitive_telemetry(node_entry)
        if without_repeats:
            dedupe_key = (
                node_entry.get("role", ""),
                node_entry.get("id", ""),
                node_entry.get("name", ""),
                node_entry.get("text", ""),
                tuple(bounds),
            )
            if dedupe_key in seen_keys:
                continue
            seen_keys.add(dedupe_key)
        cleaned.append(node_entry)

    # Strict transitive total-order row sort: (top, left, bottom, right, role, id, name)
    cleaned.sort(
        key=lambda n: (
            n["bounds"][1],
            n["bounds"][0],
            n["bounds"][3],
            n["bounds"][2],
            str(n.get("role") or ""),
            str(n.get("id") or ""),
            str(n.get("name") or ""),
        )
    )
    compacted: list[dict[str, Any]] = []
    for idx, node in enumerate(cleaned[:limit], start=1):
        row = dict(node)
        row["ref"] = f"@n{idx}"
        compacted.append(row)

    payload = {
        "ok": True,
        "coord_space": space,
        "node_count": len(compacted),
        "nodes": compacted,
    }
    return wrap_untrusted_screen_content(payload, content_origin="desktop_ui_tree")


def clipboard_paste_with_restore(
    text: str,
    *,
    read_clipboard_fn: Callable[[], str | None],
    write_clipboard_fn: Callable[[str], Any],
    paste_fn: Callable[[], dict[str, Any] | bool | None],
    clear_clipboard_fn: Callable[[], Any] | None = None,
) -> dict[str, Any]:
    """Paste Unicode/Arabic/emoji text via clipboard while preserving and restoring prior clipboard."""
    if not isinstance(text, str):
        raise cc.ChaosSecurityError("PAYLOAD_INVALID", "clipboard paste text must be a string")
    if len(text) > _MAX_DESKTOP_CLIPBOARD_LEN:
        raise cc.ChaosSecurityError("PAYLOAD_INVALID", f"clipboard paste text exceeds {_MAX_DESKTOP_CLIPBOARD_LEN} chars")
    try:
        original = read_clipboard_fn()
    except Exception:
        original = None
    if original is None or not isinstance(original, str):
        return {
            "ok": False,
            "error_code": "UNSUPPORTED_BACKEND",
            "error": "Clipboard read unavailable; refusing paste to preserve user clipboard",
            "clipboard_restored": True,
        }

    wrote = False
    restored = False
    paste_ok = False
    paste_err = ""
    try:
        write_clipboard_fn(text)
        wrote = True
    except Exception as exc:
        try:
            write_clipboard_fn(original)
            restored = True
        except Exception:
            restored = False
        return {
            "ok": False,
            "error_code": "BACKEND_EXEC_FAILED",
            "error": scrub_sensitive_telemetry(f"Clipboard write failed: {exc}"),
            "clipboard_restored": restored,
        }

    try:
        res = paste_fn()
        if isinstance(res, dict):
            paste_ok = bool(res.get("ok", True))
            if not paste_ok:
                paste_err = scrub_sensitive_telemetry(str(res.get("error") or res.get("error_code") or "paste failed"))
        elif res is None:
            paste_ok = True
        else:
            paste_ok = bool(res)
    except Exception as exc:
        paste_ok = False
        paste_err = scrub_sensitive_telemetry(str(exc))
    finally:
        if wrote:
            try:
                write_clipboard_fn(original)
                restored = True
            except Exception:
                restored = False
                if clear_clipboard_fn is not None:
                    try:
                        clear_clipboard_fn()
                    except Exception:
                        pass

    out: dict[str, Any] = {
        "ok": paste_ok,
        "pasted_length": len(text),
        "clipboard_restored": restored,
    }
    if not paste_ok:
        out["error_code"] = "BACKEND_EXEC_FAILED"
        out["error"] = paste_err or "Clipboard paste action failed"
    return out


def build_guide_overlay_spec(
    annotations: list[dict[str, Any]] | None = None,
    *,
    label: str = "",
    clear: bool = False,
    platform_name: str | None = None,
) -> dict[str, Any]:
    """Build a least-privilege click-through desktop Guide HUD overlay spec (no live window spawned)."""
    plat = detect_desktop_platform(platform_name)
    flags_map = {
        "linux": ["override-redirect", "input-shape-empty", "no-accept-focus"],
        "windows": ["WS_EX_LAYERED", "WS_EX_TRANSPARENT", "WS_EX_NOACTIVATE", "WS_EX_TOPMOST"],
        "macos": ["ignoresMouseEvents=true", "canBecomeKey=false", "floatingLevel"],
    }
    safe_items: list[dict[str, Any]] = []
    if not clear and annotations:
        for raw in list(annotations)[:32]:
            if not isinstance(raw, dict):
                continue
            item: dict[str, Any] = {"label": scrub_sensitive_telemetry(str(raw.get("label") or ""))[:128]}
            if isinstance(raw.get("bounds"), (list, tuple)) and len(raw["bounds"]) == 4:
                item["bounds"] = [_strict_finite_number(v, "annotation.bounds") for v in raw["bounds"]]
            safe_items.append(item)
    return {
        "ok": False,
        "error_code": "UNSUPPORTED_BACKEND",
        "platform": plat,
        "execution_surface": "guide",
        "click_through": True,
        "focus_stolen": False,
        "requires_elevation": False,
        "clear": bool(clear),
        "label": scrub_sensitive_telemetry(str(label or ""))[:128],
        "window_flags": list(flags_map.get(plat, flags_map["linux"])),
        "annotations": safe_items,
    }


def validate_desktop_deeplink(uri: str) -> str:
    """Strictly validate desktop deeplink URI (https/http only; reject intent://, file://, metachars)."""
    if not isinstance(uri, str):
        raise cc.ChaosSecurityError("DEEPLINK_FORBIDDEN", "deeplink URI must be a string")
    clean = uri.strip()
    if not clean or len(clean) > _MAX_DEEPLINK_LEN:
        raise cc.ChaosSecurityError("DEEPLINK_FORBIDDEN", "deeplink URI empty or oversized")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F or ch in _SHELL_META_CHARS for ch in clean):
        raise cc.ChaosSecurityError("DEEPLINK_FORBIDDEN", "deeplink URI contains forbidden control/shell character")
    parsed = urllib.parse.urlparse(clean)
    if parsed.scheme.lower() not in ALLOWED_DEEPLINK_SCHEMES or not parsed.netloc:
        raise cc.ChaosSecurityError(
            "DEEPLINK_FORBIDDEN",
            f"Disallowed deeplink scheme {parsed.scheme!r} (allowed: {sorted(ALLOWED_DEEPLINK_SCHEMES)})",
        )
    return clean


def build_app_launch_argv(app_id: str, *, platform_name: str | None = None) -> list[str]:
    """Build a `shell=False` argv list for desktop `app.launch` with strict app ID validation."""
    if not isinstance(app_id, str):
        raise cc.ChaosSecurityError("PAYLOAD_INVALID", "app_id must be a string")
    clean = app_id.strip()
    if (
        not clean
        or clean.startswith("-")
        or ".." in clean
        or "/" in clean
        or "\\" in clean
        or any(ord(ch) < 0x20 or ord(ch) == 0x7F or ch in _SHELL_META_CHARS for ch in clean)
        or not _SAFE_APP_ID_RE.fullmatch(clean)
    ):
        raise cc.ChaosSecurityError("CWE78_CMD_REJECTED", f"Unsafe desktop app_id {app_id!r}")
    plat = detect_desktop_platform(platform_name)
    if plat == "macos":
        return ["open", "-a", clean]
    if plat == "windows":
        return ["explorer.exe", f"shell:AppsFolder\\{clean}"]
    return ["gtk-launch", clean]


def build_deeplink_argv(uri: str, *, platform_name: str | None = None) -> list[str]:
    """Build a `shell=False` argv list for desktop `app.deeplink` with strict URI scheme enforcement."""
    clean = validate_desktop_deeplink(uri)
    plat = detect_desktop_platform(platform_name)
    if plat == "macos":
        return ["open", clean]
    if plat == "windows":
        return ["rundll32.exe", "url.dll,FileProtocolHandler", clean]
    return ["xdg-open", clean]


def _normalize_blocked_token(raw: str) -> str:
    return _strip_invisible(unicodedata.normalize("NFKC", str(raw or ""))).strip().lower()


def _blocked_apps_path(secrets_dir: str | Path) -> Path:
    raw_dir = Path(secrets_dir).expanduser()
    if raw_dir.is_symlink():
        raise cc.ChaosSecurityError(
            "BLOCKED_APPS_INVALID",
            f"Refusing symlink secrets directory for blocked_apps.json: {raw_dir.name}",
        )
    if os.path.lexists(raw_dir) and not stat.S_ISDIR(raw_dir.lstat().st_mode):
        raise cc.ChaosSecurityError(
            "BLOCKED_APPS_INVALID",
            f"Refusing non-directory secrets path for blocked_apps.json: {raw_dir.name}",
        )
    return raw_dir.resolve() / "blocked_apps.json"


def _extract_blocked_tokens(doc: dict[str, Any]) -> frozenset[str]:
    if not isinstance(doc, dict):
        raise cc.ChaosSecurityError("BLOCKED_APPS_INVALID", "blocked_apps.json must be a JSON object")
    reject_bypass_flags(doc, "blocked_apps.json")
    tokens: set[str] = set()
    allowed_fields = frozenset({"blocked_apps", "titles", "classes", "executables", "apps", "packages"})
    unknown_fields = sorted(set(doc.keys()) - allowed_fields)
    if unknown_fields:
        raise cc.ChaosSecurityError(
            "BLOCKED_APPS_INVALID",
            f"Unknown top-level key(s) in blocked_apps.json: {', '.join(unknown_fields)}",
        )
    for key in allowed_fields:
        val = doc.get(key)
        if val is None:
            continue
        if not isinstance(val, list):
            raise cc.ChaosSecurityError("BLOCKED_APPS_INVALID", f"blocked_apps.json '{key}' must be a list")
        for item in val:
            if not isinstance(item, str):
                raise cc.ChaosSecurityError("BLOCKED_APPS_INVALID", f"blocked_apps.json '{key}' entries must be strings")
            norm = _normalize_blocked_token(item)
            if norm:
                tokens.add(norm)
    return frozenset(tokens)


def load_blocked_apps(secrets_dir: str | Path) -> frozenset[str]:
    """Load owner-blocked desktop app titles/classes/executables strictly via core/safe_fs.py."""
    path = _blocked_apps_path(secrets_dir)
    if not os.path.lexists(path):
        return frozenset()
    raw = read_regular_file(path, limit=_MAX_BLOCKED_APPS_BYTES)
    if raw is None:
        raise cc.ChaosSecurityError(
            "BLOCKED_APPS_INVALID",
            f"Refusing non-regular, symlink, FIFO, or oversized blocked_apps.json: {path.name}",
        )
    try:
        doc = parse_json_strict_bytes(raw)
    except ValueError as exc:
        raise cc.ChaosSecurityError("BLOCKED_APPS_INVALID", f"Invalid blocked_apps.json: {exc}") from exc
    return _extract_blocked_tokens(doc)


def save_blocked_apps(
    secrets_dir: str | Path,
    apps: Iterable[str],
    *,
    merge_existing: bool = True,
) -> frozenset[str]:
    """Persist owner-blocked desktop apps atomically (`0600`, union-only by default)."""
    merged: set[str] = set(load_blocked_apps(secrets_dir)) if merge_existing else set()
    for item in apps:
        if not isinstance(item, str):
            raise cc.ChaosSecurityError("BLOCKED_APPS_INVALID", "blocked app entries must be strings")
        norm = _normalize_blocked_token(item)
        if norm:
            merged.add(norm)
    result = frozenset(merged)
    payload = json.dumps({"blocked_apps": sorted(result)}, indent=2, sort_keys=True) + "\n"
    atomic_write_regular_file(_blocked_apps_path(secrets_dir), payload.encode("utf-8"), mode=0o600)
    return result


def is_blocked_desktop_app(target: str | dict[str, Any] | None, blocked_apps: Iterable[str]) -> bool:
    """Return True if any title/app/class/executable field matches an owner-blocked token."""
    norm_blocks = {_normalize_blocked_token(b) for b in blocked_apps if isinstance(b, str) and _normalize_blocked_token(b)}
    if not norm_blocks or target is None:
        return False
    candidates: list[str] = []
    if isinstance(target, str):
        candidates.append(target)
    elif isinstance(target, dict):
        for k in ("window_title", "title", "app", "app_id", "package", "class", "executable", "selector", "uri", "url"):
            v = target.get(k)
            if isinstance(v, str) and v:
                candidates.append(v)
    for raw_c in candidates:
        low = _normalize_blocked_token(raw_c)
        if not low:
            continue
        if any(blk in low for blk in norm_blocks):
            return True
    return False


# ---------------------------------------------------------------------------
# Cross-OS Desktop UI & Accessibility Adapters (Linux / Windows / macOS)
# ---------------------------------------------------------------------------

_DEFAULT_BACKEND_TIMEOUT_S = 10.0
_MAX_PORTAL_TOKEN_BYTES = 4_096

_LINUX_ATSPI_SCRIPT = (
    "import json, math, sys\n"
    "req = json.loads(sys.stdin.read() or '{}')\n"
    "op = req.get('op', '')\n"
    "try:\n"
    "    import gi\n"
    "    gi.require_version('Atspi', '2.0')\n"
    "    from gi.repository import Atspi\n"
    "except Exception as exc:\n"
    "    print(json.dumps({'ok': False, 'error_code': 'UNSUPPORTED_BACKEND', 'error': str(exc)}))\n"
    "    sys.exit(0)\n"
    "def _safe_extents(acc):\n"
    "    try:\n"
    "        ext = acc.get_extents(Atspi.CoordType.SCREEN)\n"
    "        if ext is not None:\n"
    "            return [int(ext.x), int(ext.y), int(ext.x + ext.width), int(ext.y + ext.height)]\n"
    "    except Exception:\n"
    "        pass\n"
    "    return [0, 0, 0, 0]\n"
    "def _active_window_title(desk_obj):\n"
    "    act_st = getattr(getattr(Atspi, 'StateType', None), 'ACTIVE', None)\n"
    "    if act_st is None:\n"
    "        return None\n"
    "    try:\n"
    "        ac = desk_obj.get_child_count()\n"
    "    except Exception:\n"
    "        return None\n"
    "    for i in range(min(ac, 64)):\n"
    "        try:\n"
    "            app = desk_obj.get_child_at_index(i)\n"
    "            if app is None:\n"
    "                continue\n"
    "            app_name = ''\n"
    "            try:\n"
    "                app_name = app.get_name() or ''\n"
    "            except Exception:\n"
    "                pass\n"
    "            app_pid = ''\n"
    "            gp = getattr(app, 'get_process_id', None)\n"
    "            if callable(gp):\n"
    "                try:\n"
    "                    app_pid = str(int(gp()))\n"
    "                except Exception:\n"
    "                    app_pid = ''\n"
    "            wc = app.get_child_count()\n"
    "        except Exception:\n"
    "            continue\n"
    "        for j in range(min(wc, 32)):\n"
    "            try:\n"
    "                w = app.get_child_at_index(j)\n"
    "                ss = w.get_state_set() if w is not None else None\n"
    "                if ss is not None and ss.contains(act_st):\n"
    "                    w_id = f'{i}:{j}'\n"
    "                    gpath = getattr(w, 'get_path', None)\n"
    "                    if callable(gpath):\n"
    "                        try:\n"
    "                            p = gpath()\n"
    "                            if p:\n"
    "                                w_id = str(p)\n"
    "                        except Exception:\n"
    "                            pass\n"
    "                    return f'{app_name}|{app_pid}|{w_id}|{w.get_name() or \"\"}'\n"
    "            except Exception:\n"
    "                continue\n"
    "    return None\n"
    "def _node_meta(acc):\n"
    "    name = ''\n"
    "    role = ''\n"
    "    role_ok = False\n"
    "    state_ok = False\n"
    "    txt = ''\n"
    "    enabled = False\n"
    "    try:\n"
    "        name = acc.get_name() or ''\n"
    "    except Exception:\n"
    "        pass\n"
    "    try:\n"
    "        role = acc.get_role_name() or ''\n"
    "        role_ok = True\n"
    "    except Exception:\n"
    "        pass\n"
    "    is_pw = role == 'password text'\n"
    "    try:\n"
    "        ss = acc.get_state_set()\n"
    "        if ss is not None:\n"
    "            enabled = bool(ss.contains(Atspi.StateType.ENABLED))\n"
    "            prot = getattr(Atspi.StateType, 'PROTECTED', None)\n"
    "            if prot is not None and ss.contains(prot):\n"
    "                is_pw = True\n"
    "            state_ok = True\n"
    "    except Exception:\n"
    "        pass\n"
    "    if role_ok and state_ok and not is_pw:\n"
    "        try:\n"
    "            ti = acc.get_text_iface()\n"
    "            if ti is not None:\n"
    "                cnt = ti.get_character_count()\n"
    "                if 0 < cnt <= 256:\n"
    "                    txt = ti.get_text(0, cnt) or ''\n"
    "        except Exception:\n"
    "            pass\n"
    "    redact = is_pw or not role_ok or not state_ok\n"
    "    return {'name': '' if redact else name, 'text': '' if redact else (txt or name),\n"
    "            'role': role, 'password': is_pw, 'masked': (not role_ok or not state_ok),\n"
    "            'enabled': enabled, 'bounds': _safe_extents(acc)}, redact\n"
    "def _walk(acc, out, limit, depth=0):\n"
    "    if acc is None or len(out) >= limit or depth > 16:\n"
    "        return\n"
    "    meta, _redact = _node_meta(acc)\n"
    "    out.append(meta)\n"
    "    try:\n"
    "        n = acc.get_child_count()\n"
    "    except Exception:\n"
    "        return\n"
    "    for i in range(min(n, 64)):\n"
    "        if len(out) >= limit:\n"
    "            break\n"
    "        try:\n"
    "            child = acc.get_child_at_index(i)\n"
    "        except Exception:\n"
    "            continue\n"
    "        _walk(child, out, limit, depth + 1)\n"
    "def _find_window(desk_obj, target):\n"
    "    needle = (target or '').strip().lower()\n"
    "    if not needle:\n"
    "        return None, ''\n"
    "    try:\n"
    "        ac = desk_obj.get_child_count()\n"
    "    except Exception:\n"
    "        return None, ''\n"
    "    for i in range(min(ac, 64)):\n"
    "        try:\n"
    "            app = desk_obj.get_child_at_index(i)\n"
    "            app_name = (app.get_name() or '') if app is not None else ''\n"
    "            wc = app.get_child_count() if app is not None else 0\n"
    "        except Exception:\n"
    "            continue\n"
    "        for j in range(min(wc, 32)):\n"
    "            try:\n"
    "                w = app.get_child_at_index(j)\n"
    "                wname = (w.get_name() or '') if w is not None else ''\n"
    "                if w is not None and (needle in wname.lower() or needle in app_name.lower()):\n"
    "                    return w, wname\n"
    "            except Exception:\n"
    "                continue\n"
    "    return None, ''\n"
    "def _find_acc(root_obj, selector, max_nodes=250, allow_pw=False):\n"
    "    needle = (selector or '').strip().lower()\n"
    "    if not needle:\n"
    "        return None, None\n"
    "    stack = [(root_obj, 0)]\n"
    "    visited = 0\n"
    "    while stack and visited < max_nodes:\n"
    "        acc, depth = stack.pop()\n"
    "        if acc is None or depth > 16:\n"
    "            continue\n"
    "        visited += 1\n"
    "        meta, redact = _node_meta(acc)\n"
    "        if (allow_pw or not redact):\n"
    "            hay = ' '.join([meta.get('name', ''), meta.get('text', ''), meta.get('role', '')]).lower()\n"
    "            if needle in hay:\n"
    "                return acc, meta\n"
    "        try:\n"
    "            cnt = acc.get_child_count()\n"
    "            for i in range(min(cnt, 64) - 1, -1, -1):\n"
    "                stack.append((acc.get_child_at_index(i), depth + 1))\n"
    "        except Exception:\n"
    "            pass\n"
    "    return None, None\n"
    "try:\n"
    "    desk = Atspi.get_desktop(0)\n"
    "except Exception as exc:\n"
    "    print(json.dumps({'ok': False, 'error_code': 'UNSUPPORTED_BACKEND', 'error': str(exc)}))\n"
    "    sys.exit(0)\n"
    "if op == 'window_list':\n"
    "    wins = []\n"
    "    act_st = getattr(getattr(Atspi, 'StateType', None), 'ACTIVE', None)\n"
    "    min_st = getattr(getattr(Atspi, 'StateType', None), 'ICONIFIED', None)\n"
    "    try:\n"
    "        app_count = desk.get_child_count()\n"
    "    except Exception:\n"
    "        app_count = 0\n"
    "    for i in range(min(app_count, 64)):\n"
    "        try:\n"
    "            app = desk.get_child_at_index(i)\n"
    "            if app is None:\n"
    "                continue\n"
    "            app_name = app.get_name() or ''\n"
    "            win_count = app.get_child_count()\n"
    "        except Exception:\n"
    "            continue\n"
    "        for j in range(min(win_count, 32)):\n"
    "            try:\n"
    "                w = app.get_child_at_index(j)\n"
    "                if w is not None:\n"
    "                    state_ok = False\n"
    "                    is_active = None\n"
    "                    is_min = None\n"
    "                    try:\n"
    "                        ss = w.get_state_set()\n"
    "                        if ss is not None:\n"
    "                            if act_st is not None:\n"
    "                                is_active = bool(ss.contains(act_st))\n"
    "                            if min_st is not None:\n"
    "                                is_min = bool(ss.contains(min_st))\n"
    "                            state_ok = True\n"
    "                    except Exception:\n"
    "                        state_ok = False\n"
    "                    if state_ok:\n"
    "                        try:\n"
    "                            w_title = w.get_name() or ''\n"
    "                        except Exception:\n"
    "                            w_title = ''\n"
    "                        entry = {'app': app_name, 'title': w_title, 'bounds': _safe_extents(w), 'masked': False}\n"
    "                        if is_active is not None:\n"
    "                            entry['active'] = is_active\n"
    "                        if is_min is not None:\n"
    "                            entry['minimized'] = is_min\n"
    "                    else:\n"
    "                        entry = {'app': '', 'title': '', 'bounds': _safe_extents(w), 'masked': True, 'active': None}\n"
    "                    wins.append(entry)\n"
    "            except Exception:\n"
    "                continue\n"
    "    print(json.dumps({'ok': True, 'windows': wins[:128]}))\n"
    "elif op == 'ui_tree':\n"
    "    nodes = []\n"
    "    try:\n"
    "        max_nodes = max(10, min(250, int(req.get('max_nodes', 80))))\n"
    "    except Exception:\n"
    "        max_nodes = 80\n"
    "    _walk(desk, nodes, max_nodes)\n"
    "    print(json.dumps({'ok': True, 'nodes': nodes}))\n"
    "elif op == 'focus_window':\n"
    "    w, wname = _find_window(desk, req.get('target', ''))\n"
    "    if w is None:\n"
    "        print(json.dumps({'ok': False, 'error_code': 'ELEMENT_NOT_FOUND', 'error': 'window not found'}))\n"
    "        sys.exit(0)\n"
    "    before = _active_window_title(desk)\n"
    "    comp = getattr(w, 'get_component_iface', lambda: None)()\n"
    "    ok_focus = False\n"
    "    if comp is not None and hasattr(comp, 'grab_focus'):\n"
    "        ok_focus = bool(comp.grab_focus())\n"
    "    else:\n"
    "        act_if = getattr(w, 'get_action_iface', lambda: None)()\n"
    "        if act_if is not None and act_if.get_n_actions() > 0:\n"
    "            ok_focus = bool(act_if.do_action(0))\n"
    "        else:\n"
    "            print(json.dumps({'ok': False, 'error_code': 'UNSUPPORTED_BACKEND', 'error': 'AT-SPI2 window focus interface unavailable'}))\n"
    "            sys.exit(0)\n"
    "    w_state_ok = False\n"
    "    try:\n"
    "        w_state_ok = w.get_state_set() is not None\n"
    "    except Exception:\n"
    "        w_state_ok = False\n"
    "    after = _active_window_title(desk)\n"
    "    stolen = bool(before is None or after is None or before != after)\n"
    "    print(json.dumps({'ok': ok_focus, 'focused': (wname or '') if w_state_ok else '', 'masked': not w_state_ok, 'focus_stolen': stolen}))\n"
    "elif op in ('act_background', 'ui_replace_text', 'scroll'):\n"
    "    action = 'replace_text' if op == 'ui_replace_text' else ('scroll' if op == 'scroll' else str(req.get('action') or 'invoke').lower())\n"
    "    scope = desk\n"
    "    if req.get('window_title'):\n"
    "        win_obj, _ = _find_window(desk, req.get('window_title', ''))\n"
    "        if win_obj is None:\n"
    "            print(json.dumps({'ok': False, 'error_code': 'ELEMENT_NOT_FOUND', 'error': 'window not found'}))\n"
    "            sys.exit(0)\n"
    "        scope = win_obj\n"
    "    acc, meta = _find_acc(scope, req.get('selector', ''), allow_pw=(action == 'read'))\n"
    "    if acc is None:\n"
    "        print(json.dumps({'ok': False, 'error_code': 'ELEMENT_NOT_FOUND', 'error': 'target node not found'}))\n"
    "        sys.exit(0)\n"
    "    before = _active_window_title(desk)\n"
    "    if action == 'read':\n"
    "        after = _active_window_title(desk)\n"
    "        print(json.dumps({'ok': True, 'value': meta.get('text', ''), 'focus_stolen': bool(before is None or after is None or before != after)}))\n"
    "    elif action in ('invoke', 'click'):\n"
    "        act_if = getattr(acc, 'get_action_iface', lambda: None)()\n"
    "        if act_if is None or act_if.get_n_actions() <= 0:\n"
    "            print(json.dumps({'ok': False, 'error_code': 'UNSUPPORTED_BACKEND', 'error': 'AT-SPI2 Action interface unavailable'}))\n"
    "            sys.exit(0)\n"
    "        did = bool(act_if.do_action(0))\n"
    "        after = _active_window_title(desk)\n"
    "        print(json.dumps({'ok': did, 'focus_stolen': bool(before is None or after is None or before != after)}))\n"
    "    elif action in ('set_value', 'replace_text'):\n"
    "        if meta.get('password') or meta.get('masked'):\n"
    "            print(json.dumps({'ok': False, 'error_code': 'PROTECTED_FIELD', 'error': 'refusing edit on protected/masked node'}))\n"
    "            sys.exit(0)\n"
    "        ed = getattr(acc, 'get_editable_text_iface', lambda: None)()\n"
    "        if ed is None:\n"
    "            print(json.dumps({'ok': False, 'error_code': 'UNSUPPORTED_BACKEND', 'error': 'AT-SPI2 EditableText interface unavailable'}))\n"
    "            sys.exit(0)\n"
    "        val = str(req.get('text') if op == 'ui_replace_text' else req.get('value', ''))\n"
    "        if hasattr(ed, 'set_text_contents'):\n"
    "            did = bool(ed.set_text_contents(val))\n"
    "        else:\n"
    "            ti = getattr(acc, 'get_text_iface', lambda: None)()\n"
    "            cur_len = int(ti.get_character_count()) if ti is not None else 0\n"
    "            if cur_len > 0:\n"
    "                ed.delete_text(0, cur_len)\n"
    "            did = bool(ed.insert_text(0, val, len(val.encode('utf-8'))))\n"
    "        after = _active_window_title(desk)\n"
    "        print(json.dumps({'ok': did, 'focus_stolen': bool(before is None or after is None or before != after)}))\n"
    "    elif action == 'scroll':\n"
    "        act_if = getattr(acc, 'get_action_iface', lambda: None)()\n"
    "        if act_if is None:\n"
    "            print(json.dumps({'ok': False, 'error_code': 'UNSUPPORTED_BACKEND', 'error': 'AT-SPI2 scroll interface unavailable'}))\n"
    "            sys.exit(0)\n"
    "        dir_tok = str(req.get('value') or req.get('direction') or 'down').lower()\n"
    "        picked = -1\n"
    "        for idx in range(int(act_if.get_n_actions())):\n"
    "            aname = str(act_if.get_action_name(idx) or '').lower()\n"
    "            if 'scroll' in aname and dir_tok in aname:\n"
    "                picked = idx\n"
    "                break\n"
    "        if picked < 0:\n"
    "            print(json.dumps({'ok': False, 'error_code': 'UNSUPPORTED_BACKEND', 'error': 'No matching AT-SPI2 scroll action'}))\n"
    "            sys.exit(0)\n"
    "        did = bool(act_if.do_action(picked))\n"
    "        after = _active_window_title(desk)\n"
    "        print(json.dumps({'ok': did, 'focus_stolen': bool(before is None or after is None or before != after)}))\n"
    "    else:\n"
    "        print(json.dumps({'ok': False, 'error_code': 'UNSUPPORTED_BACKEND', 'error': f'AT-SPI2 action {action!r} unsupported'}))\n"
    "elif op == 'key':\n"
    "    gen_key = getattr(Atspi, 'generate_keyboard_event', None)\n"
    "    kv = req.get('keyval')\n"
    "    if gen_key is None or not isinstance(kv, int) or isinstance(kv, bool):\n"
    "        print(json.dumps({'ok': False, 'error_code': 'UNSUPPORTED_BACKEND', 'error': 'AT-SPI2 keyboard synthesis unavailable'}))\n"
    "        sys.exit(0)\n"
    "    before = _active_window_title(desk)\n"
    "    ok_k = bool(gen_key(kv, None, Atspi.KeySynthType.SYM))\n"
    "    after = _active_window_title(desk)\n"
    "    print(json.dumps({'ok': ok_k, 'focus_stolen': bool(before is None or after is None or before != after)}))\n"
    "elif op == 'drag':\n"
    "    gen_m = getattr(Atspi, 'generate_mouse_event', None)\n"
    "    if gen_m is None:\n"
    "        print(json.dumps({'ok': False, 'error_code': 'UNSUPPORTED_BACKEND', 'error': 'AT-SPI2 mouse drag synthesis unavailable'}))\n"
    "        sys.exit(0)\n"
    "    x1, y1, x2, y2 = req.get('x1'), req.get('y1'), req.get('x2'), req.get('y2')\n"
    "    if any(isinstance(v, bool) or not isinstance(v, (int, float)) or not math.isfinite(float(v)) or float(v) < 0.0 for v in (x1, y1, x2, y2)):\n"
    "        print(json.dumps({'ok': False, 'error_code': 'PAYLOAD_INVALID', 'error': 'invalid drag coordinates'}))\n"
    "        sys.exit(0)\n"
    "    dur_ms = req.get('duration_ms', 0)\n"
    "    if isinstance(dur_ms, bool) or not isinstance(dur_ms, (int, float)) or not math.isfinite(float(dur_ms)):\n"
    "        dur_ms = 0\n"
    "    dur_s = max(0.0, min(5.0, float(dur_ms) / 1000.0))\n"
    "    before = _active_window_title(desk)\n"
    "    pressed = False\n"
    "    ok_d = False\n"
    "    err_msg = ''\n"
    "    try:\n"
    "        pressed = bool(gen_m(int(x1), int(y1), 'b1p'))\n"
    "        if pressed:\n"
    "            if dur_s > 0.0:\n"
    "                import time as _t\n"
    "                _t.sleep(dur_s)\n"
    "            ok_d = bool(gen_m(int(x2), int(y2), 'abs'))\n"
    "    except Exception as exc:\n"
    "        ok_d = False\n"
    "        err_msg = str(exc)\n"
    "    finally:\n"
    "        if pressed:\n"
    "            try:\n"
    "                rel_ok = bool(gen_m(int(x2), int(y2), 'b1r'))\n"
    "                ok_d = ok_d and rel_ok\n"
    "            except Exception as exc:\n"
    "                ok_d = False\n"
    "                err_msg = err_msg or str(exc)\n"
    "    after = _active_window_title(desk)\n"
    "    resp = {'ok': ok_d, 'focus_stolen': bool(before is None or after is None or before != after)}\n"
    "    if not ok_d:\n"
    "        resp['error_code'] = 'BACKEND_EXEC_FAILED'\n"
    "        resp['error'] = err_msg or 'AT-SPI2 mouse drag synthesis returned False'\n"
    "    print(json.dumps(resp))\n"
    "else:\n"
    "    print(json.dumps({'ok': False, 'error_code': 'UNSUPPORTED_BACKEND', 'error': f'AT-SPI2 op {op!r} requires interactive session'}))\n"
)

_WINDOWS_UIA_SCRIPT = (
    "$ErrorActionPreference = 'Stop'\n"
    "[Console]::InputEncoding = [System.Text.Encoding]::UTF8\n"
    "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8\n"
    "$raw = [Console]::In.ReadToEnd()\n"
    "if ([string]::IsNullOrWhiteSpace($raw)) { $raw = '{}' }\n"
    "$req = $raw | ConvertFrom-Json\n"
    "Add-Type -AssemblyName UIAutomationClient\n"
    "$root = [System.Windows.Automation.AutomationElement]::RootElement\n"
    "function Get-UiaBounds($el) {\n"
    "  try {\n"
    "    $r = $el.Current.BoundingRectangle\n"
    "    if (-not $r.IsEmpty -and -not [double]::IsNaN($r.Left) -and -not [double]::IsInfinity($r.Left) "
    "-and -not [double]::IsNaN($r.Top) -and -not [double]::IsInfinity($r.Top) "
    "-and -not [double]::IsNaN($r.Right) -and -not [double]::IsInfinity($r.Right) "
    "-and -not [double]::IsNaN($r.Bottom) -and -not [double]::IsInfinity($r.Bottom)) {\n"
    "      return @([int]$r.Left, [int]$r.Top, [int]$r.Right, [int]$r.Bottom)\n"
    "    }\n"
    "  } catch {}\n"
    "  return @(0, 0, 0, 0)\n"
    "}\n"
    "function Get-ActiveWinInfo() {\n"
    "  try {\n"
    "    $el = [System.Windows.Automation.AutomationElement]::FocusedElement\n"
    "    if ($el -eq $null) { return $null }\n"
    "    $walker = [System.Windows.Automation.TreeWalker]::ControlViewWalker\n"
    "    $depth = 0\n"
    "    while ($el -ne $null -and $depth -lt 32) {\n"
    "      $depth++\n"
    "      $ct = $null\n"
    "      try { $ct = $el.Current.ControlType } catch { return $null }\n"
    "      if ($ct -eq [System.Windows.Automation.ControlType]::Window) {\n"
    "        $hwnd = 0\n"
    "        try { $hwnd = [int]$el.Current.NativeWindowHandle } catch { return $null }\n"
    "        if ($hwnd -eq 0) { return $null }\n"
    "        $nameOk = $false\n"
    "        $wname = ''\n"
    "        try { $wname = [string]$el.Current.Name; $nameOk = $true } catch {}\n"
    "        return @{ hwnd = $hwnd; name = $wname; name_ok = $nameOk }\n"
    "      }\n"
    "      if ($el -eq $root) { return $null }\n"
    "      $el = try { $walker.GetParent($el) } catch { return $null }\n"
    "    }\n"
    "  } catch {}\n"
    "  return $null\n"
    "}\n"
    "function Get-ActiveWinTitle() {\n"
    "  $info = Get-ActiveWinInfo\n"
    "  if ($null -eq $info -or -not $info.name_ok) { return $null }\n"
    "  return ($info.hwnd.ToString() + ':' + $info.name)\n"
    "}\n"
    "function Walk-UiaNode($el, [int]$depth, [int]$maxDepth, [int]$maxNodes, [System.Collections.ArrayList]$out) {\n"
    "  if ($el -eq $null -or $depth -gt $maxDepth -or $out.Count -ge $maxNodes) { return }\n"
    "  $isPw = $true\n"
    "  try { $isPw = [bool]$el.Current.IsPassword } catch { $isPw = $true }\n"
    "  $nm = if ($isPw) { '' } else { try { [string]$el.Current.Name } catch { '' } }\n"
    "  $role = try { [string]$el.Current.ControlType.ProgrammaticName } catch { '' }\n"
    "  $aid = try { [string]$el.Current.AutomationId } catch { '' }\n"
    "  $en = try { [bool]$el.Current.IsEnabled } catch { $false }\n"
    "  [void]$out.Add(@{ name = $nm; text = $nm; role = $role; id = $aid; password = $isPw; enabled = $en; bounds = (Get-UiaBounds $el) })\n"
    "  if ($depth -ge $maxDepth -or $out.Count -ge $maxNodes) { return }\n"
    "  $walker = [System.Windows.Automation.TreeWalker]::ControlViewWalker\n"
    "  $child = try { $walker.GetFirstChild($el) } catch { $null }\n"
    "  $seen = 0\n"
    "  while ($child -ne $null -and $out.Count -lt $maxNodes -and $seen -lt 64) {\n"
    "    $seen++\n"
    "    Walk-UiaNode $child ($depth + 1) $maxDepth $maxNodes $out\n"
    "    $child = try { $walker.GetNextSibling($child) } catch { $null }\n"
    "  }\n"
    "}\n"
    "function Find-UiaWindow([string]$needle) {\n"
    "  if ([string]::IsNullOrWhiteSpace($needle)) { return $null }\n"
    "  $nl = $needle.ToLowerInvariant()\n"
    "  $cond = New-Object System.Windows.Automation.PropertyCondition("
    "[System.Windows.Automation.AutomationElement]::ControlTypeProperty,"
    "[System.Windows.Automation.ControlType]::Window)\n"
    "  $allWins = $root.FindAll([System.Windows.Automation.TreeScope]::Children, $cond)\n"
    "  $wLimit = [Math]::Min($allWins.Count, 64)\n"
    "  for ($wi = 0; $wi -lt $wLimit; $wi++) {\n"
    "    try {\n"
    "      $w = $allWins[$wi]\n"
    "      if ($w -eq $null) { continue }\n"
    "      $nm = try { [string]$w.Current.Name } catch { '' }\n"
    "      $aid = try { [string]$w.Current.AutomationId } catch { '' }\n"
    "      if (($nm.ToLowerInvariant().Contains($nl)) -or ($aid.ToLowerInvariant().Contains($nl))) { return $w }\n"
    "    } catch {\n"
    "      continue\n"
    "    }\n"
    "  }\n"
    "  return $null\n"
    "}\n"
    "function Find-UiaEl($start, [string]$needle, [int]$maxDepth, [int]$maxNodes, [bool]$SkipPassword = $true) {\n"
    "  if ([string]::IsNullOrWhiteSpace($needle)) { return $null }\n"
    "  $nl = $needle.ToLowerInvariant()\n"
    "  $stack = New-Object System.Collections.Stack\n"
    "  $stack.Push(@($start, 0))\n"
    "  $visited = 0\n"
    "  $walker = [System.Windows.Automation.TreeWalker]::ControlViewWalker\n"
    "  while ($stack.Count -gt 0 -and $visited -lt $maxNodes) {\n"
    "    $pair = $stack.Pop()\n"
    "    $cur = $pair[0]; $d = [int]$pair[1]\n"
    "    if ($cur -eq $null -or $d -gt $maxDepth) { continue }\n"
    "    $visited++\n"
    "    $curPw = $true\n"
    "    try { $curPw = [bool]$cur.Current.IsPassword } catch { $curPw = $true }\n"
    "    if (-not ($SkipPassword -and $curPw)) {\n"
    "      $nm = if ($curPw) { '' } else { try { [string]$cur.Current.Name } catch { '' } }\n"
    "      $aid = try { [string]$cur.Current.AutomationId } catch { '' }\n"
    "      if ((-not $curPw -and $nm.ToLowerInvariant().Contains($nl)) -or ($aid.ToLowerInvariant().Contains($nl))) { return $cur }\n"
    "    }\n"
    "    if ($d -lt $maxDepth) {\n"
    "      $ch = try { $walker.GetFirstChild($cur) } catch { $null }\n"
    "      $cnt = 0\n"
    "      while ($ch -ne $null -and $cnt -lt 64) {\n"
    "        $cnt++\n"
    "        $stack.Push(@($ch, $d + 1))\n"
    "        $ch = try { $walker.GetNextSibling($ch) } catch { $null }\n"
    "      }\n"
    "    }\n"
    "  }\n"
    "  return $null\n"
    "}\n"
    "$maxDepth = if ($req.max_depth) { [Math]::Max(1, [Math]::Min(16, [int]$req.max_depth)) } else { 8 }\n"
    "if ($req.op -eq 'window_list') {\n"
    "  $cond = New-Object System.Windows.Automation.PropertyCondition("
    "[System.Windows.Automation.AutomationElement]::ControlTypeProperty,"
    "[System.Windows.Automation.ControlType]::Window)\n"
    "  $wins = @()\n"
    "  $activeWin = Get-ActiveWinInfo\n"
    "  $activeHwnd = if ($null -eq $activeWin) { $null } else { [int]$activeWin.hwnd }\n"
    "  $allWins = $root.FindAll([System.Windows.Automation.TreeScope]::Children, $cond)\n"
    "  $wLimit = [Math]::Min($allWins.Count, 64)\n"
    "  for ($wi = 0; $wi -lt $wLimit; $wi++) {\n"
    "    try {\n"
    "      $el = $allWins[$wi]\n"
    "      if ($el -eq $null) { continue }\n"
    "      $isMin = $false\n"
    "      $wp = $null\n"
    "      try {\n"
    "        if ($el.TryGetCurrentPattern([System.Windows.Automation.WindowPattern]::Pattern, [ref]$wp)) {\n"
    "          $isMin = ($wp.Current.WindowVisualState -eq [System.Windows.Automation.WindowVisualState]::Minimized)\n"
    "        }\n"
    "      } catch {}\n"
    "      $hwnd = $null\n"
    "      try { $hwnd = [int]$el.Current.NativeWindowHandle } catch { $hwnd = $null }\n"
    "      $isAct = if ($null -eq $activeHwnd -or $null -eq $hwnd -or $hwnd -eq 0) { $null } else { ($hwnd -eq $activeHwnd) }\n"
    "      if ($null -eq $isAct) {\n"
    "        $wins += @{ title = ''; pid = 0; bounds = (Get-UiaBounds $el); active = $null; masked = $true; minimized = $isMin }\n"
    "      } else {\n"
    "        $wTitle = try { [string]$el.Current.Name } catch { '' }\n"
    "        $wPid = try { [int]$el.Current.ProcessId } catch { 0 }\n"
    "        $wins += @{ title = $wTitle; pid = $wPid; bounds = (Get-UiaBounds $el); active = $isAct; masked = $false; minimized = $isMin }\n"
    "      }\n"
    "    } catch {\n"
    "      continue\n"
    "    }\n"
    "  }\n"
    "  @{ ok = $true; windows = @($wins) } | ConvertTo-Json -Compress -Depth 5\n"
    "} elseif ($req.op -eq 'ui_tree') {\n"
    "  $max = if ($req.max_nodes) { [Math]::Max(10, [Math]::Min(250, [int]$req.max_nodes)) } else { 80 }\n"
    "  $nodes = New-Object System.Collections.ArrayList\n"
    "  Walk-UiaNode $root 0 $maxDepth $max $nodes\n"
    "  @{ ok = $true; nodes = @($nodes) } | ConvertTo-Json -Compress -Depth 5\n"
    "} elseif ($req.op -eq 'focus_window') {\n"
    "  $el = Find-UiaWindow ([string]$req.target)\n"
    "  if ($el -eq $null) { @{ ok = $false; error_code = 'ELEMENT_NOT_FOUND'; error = 'window not found' } | ConvertTo-Json -Compress; exit 0 }\n"
    "  $before = Get-ActiveWinTitle\n"
    "  $el.SetFocus()\n"
    "  $after = Get-ActiveWinTitle\n"
    "  $stolen = ($null -eq $before -or $null -eq $after -or $before -ne $after)\n"
    "  @{ ok = $true; focused = [string]$el.Current.Name; focus_stolen = $stolen } | ConvertTo-Json -Compress\n"
    "} elseif ($req.op -in @('act_background', 'ui_replace_text', 'scroll')) {\n"
    "  $act = if ($req.op -eq 'ui_replace_text') { 'replace_text' } elseif ($req.op -eq 'scroll') { 'scroll' } else { ([string]$req.action).ToLowerInvariant() }\n"
    "  $scope = $root\n"
    "  if ($req.window_title) {\n"
    "    $winEl = Find-UiaWindow ([string]$req.window_title)\n"
    "    if ($winEl -eq $null) { @{ ok = $false; error_code = 'ELEMENT_NOT_FOUND'; error = 'window not found' } | ConvertTo-Json -Compress; exit 0 }\n"
    "    $scope = $winEl\n"
    "  }\n"
    "  $skipPw = ($act -ne 'read')\n"
    "  $el = Find-UiaEl $scope ([string]$req.selector) $maxDepth 250 $skipPw\n"
    "  if ($el -eq $null) { @{ ok = $false; error_code = 'ELEMENT_NOT_FOUND'; error = 'element not found' } | ConvertTo-Json -Compress; exit 0 }\n"
    "  $before = Get-ActiveWinTitle\n"
    "  $isPw = $true\n"
    "  try { $isPw = [bool]$el.Current.IsPassword } catch { $isPw = $true }\n"
    "  $pat = $null\n"
    "  if ($act -in @('invoke', 'click')) {\n"
    "    $hasPat = $false\n"
    "    try { $hasPat = $el.TryGetCurrentPattern([System.Windows.Automation.InvokePattern]::Pattern, [ref]$pat) } catch { $hasPat = $false }\n"
    "    if (-not $hasPat) {\n"
    "      @{ ok = $false; error_code = 'UNSUPPORTED_BACKEND'; error = 'InvokePattern unavailable' } | ConvertTo-Json -Compress; exit 0\n"
    "    }\n"
    "    $pat.Invoke()\n"
    "    $after = Get-ActiveWinTitle\n"
    "    $stolen = ($null -eq $before -or $null -eq $after -or $before -ne $after)\n"
    "    @{ ok = $true; focus_stolen = $stolen } | ConvertTo-Json -Compress\n"
    "  } elseif ($act -in @('set_value', 'replace_text')) {\n"
    "    if ($isPw) { @{ ok = $false; error_code = 'PROTECTED_FIELD'; error = 'refusing edit on password field' } | ConvertTo-Json -Compress; exit 0 }\n"
    "    $hasPat = $false\n"
    "    try { $hasPat = $el.TryGetCurrentPattern([System.Windows.Automation.ValuePattern]::Pattern, [ref]$pat) } catch { $hasPat = $false }\n"
    "    if (-not $hasPat) {\n"
    "      @{ ok = $false; error_code = 'UNSUPPORTED_BACKEND'; error = 'ValuePattern unavailable' } | ConvertTo-Json -Compress; exit 0\n"
    "    }\n"
    "    $val = if ($req.op -eq 'ui_replace_text') { [string]$req.text } else { [string]$req.value }\n"
    "    $pat.SetValue($val)\n"
    "    $after = Get-ActiveWinTitle\n"
    "    $stolen = ($null -eq $before -or $null -eq $after -or $before -ne $after)\n"
    "    @{ ok = $true; focus_stolen = $stolen } | ConvertTo-Json -Compress\n"
    "  } elseif ($act -eq 'scroll') {\n"
    "    $hasPat = $false\n"
    "    try { $hasPat = $el.TryGetCurrentPattern([System.Windows.Automation.ScrollPattern]::Pattern, [ref]$pat) } catch { $hasPat = $false }\n"
    "    if (-not $hasPat) {\n"
    "      @{ ok = $false; error_code = 'UNSUPPORTED_BACKEND'; error = 'ScrollPattern unavailable' } | ConvertTo-Json -Compress; exit 0\n"
    "    }\n"
    "    $rawDir = if ($null -ne $req.value -and -not [string]::IsNullOrWhiteSpace([string]$req.value)) { [string]$req.value } else { [string]$req.direction }\n"
    "    $dir = $rawDir.Trim().ToLowerInvariant()\n"
    "    if ($dir -eq 'up') { $pat.Scroll([System.Windows.Automation.ScrollAmount]::NoAmount, [System.Windows.Automation.ScrollAmount]::SmallDecrement) }\n"
    "    elseif ($dir -eq 'down') { $pat.Scroll([System.Windows.Automation.ScrollAmount]::NoAmount, [System.Windows.Automation.ScrollAmount]::SmallIncrement) }\n"
    "    elseif ($dir -eq 'left') { $pat.Scroll([System.Windows.Automation.ScrollAmount]::SmallDecrement, [System.Windows.Automation.ScrollAmount]::NoAmount) }\n"
    "    elseif ($dir -eq 'right') { $pat.Scroll([System.Windows.Automation.ScrollAmount]::SmallIncrement, [System.Windows.Automation.ScrollAmount]::NoAmount) }\n"
    "    else { @{ ok = $false; error_code = 'PAYLOAD_INVALID'; error = ('UIA scroll direction unsupported: ' + $dir) } | ConvertTo-Json -Compress; exit 0 }\n"
    "    $after = Get-ActiveWinTitle\n"
    "    $stolen = ($null -eq $before -or $null -eq $after -or $before -ne $after)\n"
    "    @{ ok = $true; focus_stolen = $stolen } | ConvertTo-Json -Compress\n"
    "  } elseif ($act -eq 'read') {\n"
    "    $outVal = if ($isPw) { '' } else { [string]$el.Current.Name }\n"
    "    $after = Get-ActiveWinTitle\n"
    "    $stolen = ($null -eq $before -or $null -eq $after -or $before -ne $after)\n"
    "    @{ ok = $true; value = $outVal; focus_stolen = $stolen } | ConvertTo-Json -Compress\n"
    "  } else {\n"
    "    @{ ok = $false; error_code = 'UNSUPPORTED_BACKEND'; error = ('UIA action unsupported: ' + $act) } | ConvertTo-Json -Compress\n"
    "  }\n"
    "} else {\n"
    "  @{ ok = $false; error_code = 'UNSUPPORTED_BACKEND'; error = ('UIA op unsupported: ' + $req.op) } | ConvertTo-Json -Compress\n"
    "}\n"
)

_MACOS_AX_SCRIPT = (
    "ObjC.import('Foundation');\n"
    "var data = $.NSFileHandle.fileHandleWithStandardInput.readDataToEndOfFile;\n"
    "var raw = $.NSString.alloc.initWithDataEncoding(data, $.NSUTF8StringEncoding).js || '{}';\n"
    "var req = JSON.parse(raw.trim() || '{}');\n"
    "function isTccError(err) {\n"
    "  var m = String(err || '').toLowerCase();\n"
    "  return m.indexOf('-1719') >= 0 || m.indexOf('-25211') >= 0 || m.indexOf('not allowed') >= 0 || m.indexOf('assistive') >= 0 || m.indexOf('accessibility') >= 0 || m.indexOf('permission') >= 0;\n"
    "}\n"
    "function safeBounds(el) {\n"
    "  try {\n"
    "    var p = el.position();\n"
    "    var s = el.size();\n"
    "    if (p && s && p.length === 2 && s.length === 2) {\n"
    "      return [Math.round(p[0]), Math.round(p[1]), Math.round(p[0] + s[0]), Math.round(p[1] + s[1])];\n"
    "    }\n"
    "  } catch (e) {}\n"
    "  return [0, 0, 0, 0];\n"
    "}\n"
    "function activeWinTitle(se) {\n"
    "  try {\n"
    "    var fp = se.applicationProcesses.whose({frontmost: true});\n"
    "    if (!fp || fp.length === 0) return null;\n"
    "    var pName = '';\n"
    "    try { pName = String(fp[0].name() || ''); } catch (e) { return null; }\n"
    "    var ws = fp[0].windows();\n"
    "    if (ws && ws.length > 0) {\n"
    "      var wName = String(ws[0].name() || '');\n"
    "      return pName + ':' + wName;\n"
    "    }\n"
    "    return pName ? pName : null;\n"
    "  } catch (e) {}\n"
    "  return null;\n"
    "}\n"
    "function isSecureEl(el, roleStr, subroleStr) {\n"
    "  var r = String(roleStr || '').toLowerCase();\n"
    "  if (r.indexOf('secure') >= 0 || r.indexOf('password') >= 0) return true;\n"
    "  var sr = '';\n"
    "  if (typeof subroleStr === 'undefined') {\n"
    "    try { sr = String(el.subrole() || '').toLowerCase(); } catch (e) { return true; }\n"
    "  } else {\n"
    "    sr = String(subroleStr || '').toLowerCase();\n"
    "  }\n"
    "  if (sr === 'axsecuretextfield' || sr.indexOf('secure') >= 0 || sr.indexOf('password') >= 0) return true;\n"
    "  try {\n"
    "    var rd = String(el.roleDescription() || '').toLowerCase();\n"
    "    if (rd.indexOf('secure') >= 0 || rd.indexOf('password') >= 0) return true;\n"
    "  } catch (e) { return true; }\n"
    "  return false;\n"
    "}\n"
    "function walkAx(el, out, limit, depth, maxDepth) {\n"
    "  if (!el || out.length >= limit || depth > maxDepth) return;\n"
    "  var role = '', subrole = '', nm = '', en = true, roleOk = false, subroleOk = false;\n"
    "  try { role = String(el.role() || ''); roleOk = true; } catch (e) {}\n"
    "  try { subrole = String(el.subrole() || ''); subroleOk = true; } catch (e) {}\n"
    "  var isPw = (!roleOk || !subroleOk) ? true : isSecureEl(el, role, subrole);\n"
    "  if (!isPw && roleOk && subroleOk) {\n"
    "    try { nm = String(el.title() || el.name() || el.description() || ''); } catch (e) {}\n"
    "  }\n"
    "  try { en = Boolean(el.enabled()); } catch (e) {}\n"
    "  out.push({ name: nm, text: nm, role: role, subrole: subrole, password: isPw, masked: (!roleOk || !subroleOk), enabled: en, bounds: safeBounds(el) });\n"
    "  if (depth >= maxDepth || out.length >= limit) return;\n"
    "  var kids = [];\n"
    "  try { kids = el.uiElements(); } catch (e) { kids = []; }\n"
    "  for (var i = 0; i < Math.min(kids.length, 64) && out.length < limit; i++) {\n"
    "    walkAx(kids[i], out, limit, depth + 1, maxDepth);\n"
    "  }\n"
    "}\n"
    "function findAx(el, needle, depth, maxDepth, state) {\n"
    "  if (!el || depth > maxDepth || state.visited >= 250) return null;\n"
    "  state.visited++;\n"
    "  var role = '', subrole = '', nm = '', roleOk = false, subroleOk = false;\n"
    "  try { role = String(el.role() || ''); roleOk = true; } catch (e) {}\n"
    "  try { subrole = String(el.subrole() || ''); subroleOk = true; } catch (e) {}\n"
    "  var isPw = (!roleOk || !subroleOk) ? true : isSecureEl(el, role, subrole);\n"
    "  if (!isPw && roleOk && subroleOk) {\n"
    "    try { nm = String(el.title() || el.name() || el.description() || ''); } catch (e) {}\n"
    "  }\n"
    "  if (!isPw && roleOk && subroleOk && nm.toLowerCase().indexOf(needle) >= 0) return { el: el, role: role, name: nm, password: isPw };\n"
    "  var kids = [];\n"
    "  try { kids = el.uiElements(); } catch (e) { kids = []; }\n"
    "  for (var i = 0; i < Math.min(kids.length, 64); i++) {\n"
    "    var hit = findAx(kids[i], needle, depth + 1, maxDepth, state);\n"
    "    if (hit) return hit;\n"
    "  }\n"
    "  return null;\n"
    "}\n"
    "function findTargetWindows(se, windowTitle) {\n"
    "  var rawWt = (windowTitle === undefined || windowTitle === null) ? '' : String(windowTitle);\n"
    "  var wt = rawWt.trim().toLowerCase();\n"
    "  var out = [];\n"
    "  if (rawWt.length > 0 && !wt) {\n"
    "    return out;\n"
    "  }\n"
    "  if (wt) {\n"
    "    var procs = se.applicationProcesses.whose({backgroundOnly: false});\n"
    "    for (var i = 0; i < Math.min(procs.length, 64); i++) {\n"
    "      var p = procs[i];\n"
    "      var pName = '';\n"
    "      try { pName = String(p.name() || ''); } catch (e) { continue; }\n"
    "      var ws = [];\n"
    "      try { ws = p.windows(); } catch (e) { continue; }\n"
    "      var appMatch = pName.toLowerCase().indexOf(wt) >= 0;\n"
    "      for (var j = 0; j < Math.min(ws.length, 16); j++) {\n"
    "        var wn = '';\n"
    "        try { wn = String(ws[j].name() || ''); } catch (e) { continue; }\n"
    "        if (appMatch || wn.toLowerCase().indexOf(wt) >= 0) { out.push(ws[j]); }\n"
    "      }\n"
    "    }\n"
    "    return out;\n"
    "  }\n"
    "  var fp = se.applicationProcesses.whose({frontmost: true});\n"
    "  for (var i = 0; i < Math.min(fp.length, 16); i++) {\n"
    "    var ws = [];\n"
    "    try { ws = fp[i].windows(); } catch (e) { continue; }\n"
    "    for (var j = 0; j < Math.min(ws.length, 16); j++) { out.push(ws[j]); }\n"
    "  }\n"
    "  return out;\n"
    "}\n"
    "try {\n"
    "  var se = Application('System Events');\n"
    "  if (req.op === 'window_list') {\n"
    "    var procs = se.applicationProcesses.whose({backgroundOnly: false});\n"
    "    var wins = [];\n"
    "    for (var i = 0; i < Math.min(procs.length, 64); i++) {\n"
    "      var p = procs[i];\n"
    "      var appName = '';\n"
    "      try { appName = String(p.name() || ''); } catch (e) { continue; }\n"
    "      var isFront = false;\n"
    "      var frontOk = false;\n"
    "      try { isFront = Boolean(p.frontmost()); frontOk = true; } catch (e) { frontOk = false; }\n"
    "      var pWins = [];\n"
    "      var winsOk = false;\n"
    "      try { pWins = p.windows(); winsOk = true; } catch (e) { pWins = []; winsOk = false; }\n"
    "      if (!frontOk || !winsOk) {\n"
    "        wins.push({ app: '', title: '', active: null, masked: true, minimized: false, bounds: [0, 0, 0, 0] });\n"
    "      } else if (pWins.length === 0) {\n"
    "        wins.push({ app: appName, title: appName, active: isFront, masked: false, minimized: false, bounds: [0, 0, 0, 0] });\n"
    "      } else {\n"
    "        for (var j = 0; j < Math.min(pWins.length, 16); j++) {\n"
    "          var w = pWins[j];\n"
    "          var isMin = false;\n"
    "          try { isMin = Boolean(w.attributes.byName('AXMinimized').value()); } catch (e) {}\n"
    "          var wName = appName;\n"
    "          try { wName = String(w.name() || appName); } catch (e) {}\n"
    "          wins.push({ app: appName, title: wName, active: isFront && j === 0, masked: false, minimized: isMin, bounds: safeBounds(w) });\n"
    "        }\n"
    "      }\n"
    "    }\n"
    "    JSON.stringify({ ok: true, windows: wins.slice(0, 128) });\n"
    "  } else if (req.op === 'ui_tree') {\n"
    "    var rawMax = Number(req.max_nodes);\n"
    "    var maxNodes = (req.max_nodes !== undefined && req.max_nodes !== null && typeof req.max_nodes !== 'boolean' && isFinite(rawMax))\n"
    "      ? Math.max(10, Math.min(250, Math.floor(rawMax))) : 80;\n"
    "    var rawDepth = Number(req.max_depth);\n"
    "    var maxDepth = (req.max_depth !== undefined && req.max_depth !== null && typeof req.max_depth !== 'boolean' && isFinite(rawDepth))\n"
    "      ? Math.max(1, Math.min(12, Math.floor(rawDepth))) : 6;\n"
    "    var nodes = [];\n"
    "    var fp = se.applicationProcesses.whose({frontmost: true});\n"
    "    for (var i = 0; i < Math.min(fp.length, 16) && nodes.length < maxNodes; i++) {\n"
    "      var ws = [];\n"
    "      try { ws = fp[i].windows(); } catch (e) { continue; }\n"
    "      for (var j = 0; j < Math.min(ws.length, 16) && nodes.length < maxNodes; j++) {\n"
    "        walkAx(ws[j], nodes, maxNodes, 0, maxDepth);\n"
    "      }\n"
    "    }\n"
    "    JSON.stringify({ ok: true, nodes: nodes });\n"
    "  } else if (req.op === 'focus_window') {\n"
    "    var needle = String(req.target || '').trim().toLowerCase();\n"
    "    if (!needle) {\n"
    "      JSON.stringify({ ok: false, error_code: 'PAYLOAD_INVALID', error: 'focus_window target required' });\n"
    "    } else {\n"
    "      var before = activeWinTitle(se);\n"
    "      var procs = se.applicationProcesses.whose({backgroundOnly: false});\n"
    "      var matched = null;\n"
    "      for (var i = 0; i < Math.min(procs.length, 64); i++) {\n"
    "        var p = procs[i];\n"
    "        var pName = '';\n"
    "        try { pName = String(p.name() || ''); } catch (e) { continue; }\n"
    "        if (pName.toLowerCase().indexOf(needle) >= 0) { p.frontmost = true; matched = pName; break; }\n"
    "        var ws = [];\n"
    "        try { ws = p.windows(); } catch (e) { continue; }\n"
    "        for (var j = 0; j < Math.min(ws.length, 32); j++) {\n"
    "          var wn = '';\n"
    "          try { wn = String(ws[j].name() || ''); } catch (e) { continue; }\n"
    "          if (wn.toLowerCase().indexOf(needle) >= 0) {\n"
    "            p.frontmost = true;\n"
    "            try { ws[j].actions.byName('AXRaise').perform(); } catch (e) {}\n"
    "            matched = wn;\n"
    "            break;\n"
    "          }\n"
    "        }\n"
    "        if (matched) break;\n"
    "      }\n"
    "      if (!matched) { JSON.stringify({ ok: false, error_code: 'ELEMENT_NOT_FOUND', error: 'window not found' }); }\n"
    "      else { var after = activeWinTitle(se); JSON.stringify({ ok: true, focused: matched, focus_stolen: (before === null || after === null || before !== after) }); }\n"
    "    }\n"
    "  } else if (req.op === 'act_background' || req.op === 'ui_replace_text' || req.op === 'scroll') {\n"
    "    var act = req.op === 'ui_replace_text' ? 'replace_text' : (req.op === 'scroll' ? 'scroll' : String(req.action || 'invoke').toLowerCase());\n"
    "    var needle = String(req.selector || '').trim().toLowerCase();\n"
    "    var before = activeWinTitle(se);\n"
    "    var targetWins = findTargetWindows(se, req.window_title);\n"
    "    var hasWinTitle = (req.window_title !== undefined && req.window_title !== null && String(req.window_title).length > 0);\n"
    "    if (hasWinTitle && targetWins.length === 0) {\n"
    "      JSON.stringify({ ok: false, error_code: 'ELEMENT_NOT_FOUND', error: 'window not found' });\n"
    "    } else {\n"
    "      var hit = null;\n"
    "      for (var j = 0; j < targetWins.length && !hit; j++) {\n"
    "        hit = findAx(targetWins[j], needle, 0, 6, { visited: 0 });\n"
    "      }\n"
    "      if (!hit) { JSON.stringify({ ok: false, error_code: 'ELEMENT_NOT_FOUND', error: 'element not found' }); }\n"
    "      else if (act === 'invoke' || act === 'click') {\n"
    "        hit.el.actions.byName('AXPress').perform();\n"
    "        var after = activeWinTitle(se);\n"
    "        JSON.stringify({ ok: true, focus_stolen: (before === null || after === null || before !== after) });\n"
    "      } else if (act === 'set_value' || act === 'replace_text') {\n"
    "        if (hit.password) { JSON.stringify({ ok: false, error_code: 'PROTECTED_FIELD', error: 'refusing edit on secure field' }); }\n"
    "        else { hit.el.value = String(req.op === 'ui_replace_text' ? (req.text || '') : (req.value || '')); var after = activeWinTitle(se); JSON.stringify({ ok: true, focus_stolen: (before === null || after === null || before !== after) }); }\n"
    "      } else if (act === 'scroll') {\n"
    "        var d = String(req.value || req.direction || 'down').toLowerCase();\n"
    "        if (d !== 'up' && d !== 'down') {\n"
    "          JSON.stringify({ ok: false, error_code: 'UNSUPPORTED_BACKEND', error: 'AX scroll direction unsupported: ' + d });\n"
    "        } else {\n"
    "          var axAct = d === 'up' ? 'AXScrollUpByPage' : 'AXScrollDownByPage';\n"
    "          hit.el.actions.byName(axAct).perform();\n"
    "          var after = activeWinTitle(se);\n"
    "          JSON.stringify({ ok: true, focus_stolen: (before === null || after === null || before !== after) });\n"
    "        }\n"
    "      } else if (act === 'read') {\n"
    "        var after = activeWinTitle(se);\n"
    "        JSON.stringify({ ok: true, value: hit.password ? '' : hit.name, focus_stolen: (before === null || after === null || before !== after) });\n"
    "      } else {\n"
    "        JSON.stringify({ ok: false, error_code: 'UNSUPPORTED_BACKEND', error: 'AX action unsupported: ' + act });\n"
    "      }\n"
    "    }\n"
    "  } else {\n"
    "    JSON.stringify({ ok: false, error_code: 'UNSUPPORTED_BACKEND', error: 'AX op unsupported: ' + String(req.op) });\n"
    "  }\n"
    "} catch (err) {\n"
    "  var code = isTccError(err) ? 'PERMISSION_MISSING' : 'UNSUPPORTED_BACKEND';\n"
    "  JSON.stringify({ ok: false, error_code: code, error: String(err) });\n"
    "}\n"
)


def _linux_systemd_user_session(environ: dict[str, str] | None = None) -> bool:
    """True when this process is running under a systemd --user session."""
    env = os.environ if environ is None else environ
    if str(env.get("INVOCATION_ID") or "").strip():
        return True
    try:
        uid = os.getuid()
    except AttributeError:
        return False
    runtime = Path(str(env.get("XDG_RUNTIME_DIR") or f"/run/user/{uid}"))
    return runtime.is_dir() and Path("/run/systemd").exists()


def _first_existing_file(candidates: Iterable[Path]) -> Path | None:
    for candidate in candidates:
        try:
            if candidate.is_file():
                return candidate
        except OSError:
            continue
    return None


def _discover_linux_display_env(
    *,
    environ: dict[str, str] | None = None,
    uid: int | None = None,
    runtime_dir: Path | None = None,
    x11_dir: Path | None = None,
    home: Path | None = None,
    systemd_user: bool | None = None,
) -> dict[str, str]:
    """Recover DISPLAY/WAYLAND_DISPLAY/XAUTHORITY dropped by systemd --user.

    Probe live sockets only. Never invent DISPLAY=:0 without an X11 socket.
    """
    if sys.platform != "linux":
        return {}
    env = os.environ if environ is None else environ
    if str(env.get("DISPLAY") or "").strip() or str(env.get("WAYLAND_DISPLAY") or "").strip():
        return {}
    under_systemd = _linux_systemd_user_session(env) if systemd_user is None else bool(systemd_user)
    if not under_systemd:
        return {}
    try:
        resolved_uid = os.getuid() if uid is None else int(uid)
    except (AttributeError, TypeError, ValueError):
        return {}
    runtime = runtime_dir if runtime_dir is not None else Path(str(env.get("XDG_RUNTIME_DIR") or f"/run/user/{resolved_uid}"))
    extra: dict[str, str] = {}
    try:
        wayland_socks = sorted(
            (
                p
                for p in runtime.glob("wayland-*")
                if p.name.startswith("wayland-") and not p.name.endswith(".lock") and p.exists()
            ),
            key=lambda p: p.name,
        )
    except OSError:
        wayland_socks = []
    if wayland_socks:
        extra["WAYLAND_DISPLAY"] = wayland_socks[0].name
    else:
        unix_dir = x11_dir if x11_dir is not None else Path("/tmp/.X11-unix")
        x_socks: list[tuple[int, Path]] = []
        try:
            if unix_dir.is_dir():
                for sock in unix_dir.iterdir():
                    name = sock.name
                    if name.startswith("X") and name[1:].isdigit() and sock.exists():
                        x_socks.append((int(name[1:]), sock))
        except OSError:
            x_socks = []
        if x_socks:
            extra["DISPLAY"] = f":{sorted(x_socks)[0][0]}"
    if not extra:
        return {}
    home_dir = home if home is not None else Path.home()
    xauth_candidates: list[Path] = []
    env_xauth = str(env.get("XAUTHORITY") or "").strip()
    if env_xauth:
        xauth_candidates.append(Path(env_xauth))
    xauth_candidates.append(home_dir / ".Xauthority")
    xauth_candidates.append(runtime / "gdm" / "Xauthority")
    try:
        xauth_candidates.extend(sorted(runtime.glob(".mutter-Xwaylandauth*")))
        xauth_candidates.extend(sorted(runtime.glob("mutter-Xwaylandauth*")))
    except OSError:
        pass
    found = _first_existing_file(xauth_candidates)
    if found is not None:
        extra["XAUTHORITY"] = str(found)
    return extra


def _default_subprocess_runner(
    argv: list[str],
    *,
    stdin_text: str | None = None,
    env_extra: dict[str, str] | None = None,
    timeout_s: float = _DEFAULT_BACKEND_TIMEOUT_S,
    extra_scrub_env: Iterable[str] = (),
) -> dict[str, Any]:
    env = ScopedCliRunner._sanitized_env(extra_scrub_env=extra_scrub_env)
    if env_extra:
        env.update(env_extra)
    proc = subprocess.run(
        [str(x) for x in argv],
        input=stdin_text,
        env=env,
        shell=False,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=max(1.0, min(300.0, float(timeout_s))),
    )
    return {
        "returncode": proc.returncode,
        "stdout": proc.stdout[:262144],
        "stderr": proc.stderr[:16384],
    }


def _find_desktop_node(
    nodes: list[Any],
    selector: dict[str, Any] | str,
    *,
    for_tap: bool = False,
) -> dict[str, Any] | None:
    """Match a desktop UI node using strict AND semantics; skip masked/password/disabled nodes for taps."""
    if isinstance(selector, str):
        needle = selector.strip()
        if not needle:
            return None
        sel: dict[str, Any] = {"target": needle}
    elif isinstance(selector, dict):
        sel = selector
    else:
        return None

    want_text = sel.get("text") if isinstance(sel.get("text"), str) else ""
    want_target = sel.get("target") if isinstance(sel.get("target"), str) else ""
    want_name = sel.get("name") if isinstance(sel.get("name"), str) else ""
    want_id = sel.get("id") if isinstance(sel.get("id"), str) else ""
    want_res = sel.get("resource_id") if isinstance(sel.get("resource_id"), str) else ""
    want_role = sel.get("role") if isinstance(sel.get("role"), str) else ""
    want_text, want_target, want_name = want_text.strip(), want_target.strip(), want_name.strip()
    want_id, want_res, want_role = want_id.strip(), want_res.strip(), want_role.strip()
    if not any((want_text, want_target, want_name, want_id, want_res, want_role)):
        return None

    for raw in nodes:
        if not isinstance(raw, dict):
            continue
        if raw.get("masked") is True:
            continue
        is_pw = _is_sensitive_desktop_node(raw)
        if for_tap and (is_pw or raw.get("enabled") is False):
            continue
        n_text = "" if is_pw else str(raw.get("text") or "").strip() if isinstance(raw.get("text"), str) else ""
        n_name = "" if is_pw else str(raw.get("name") or "").strip() if isinstance(raw.get("name"), str) else ""
        n_desc = "" if is_pw else str(raw.get("desc") or raw.get("content_desc") or "").strip()
        n_id = str(raw.get("id") or "").strip() if isinstance(raw.get("id"), str) else ""
        n_res = str(raw.get("resource_id") or "").strip() if isinstance(raw.get("resource_id"), str) else ""
        n_role = str(raw.get("role") or "").strip().lower() if isinstance(raw.get("role"), str) else ""

        if want_text and want_text not in n_text and want_text not in n_name:
            continue
        if want_name and want_name not in n_name and want_name not in n_text:
            continue
        if want_role and want_role.lower() != n_role:
            continue
        if want_id and n_id != want_id:
            continue
        if want_res:
            if ":id/" in want_res:
                if n_res != want_res:
                    continue
            elif n_res != want_res and n_id != want_res and not n_res.endswith(":id/" + want_res):
                continue
        if want_target:
            if want_target not in (n_text, n_name, n_desc, n_id, n_res) and want_target not in n_text and want_target not in n_name:
                continue
        return raw
    return None


class BaseDesktopUiAdapter:
    platform_name: str = "generic"
    backend_driver: str = "generic"
    requires_elevation: bool = False
    _required_binaries: tuple[str, ...] = ()
    _supported_ops: frozenset[str] = frozenset()

    def __init__(
        self,
        runner: Callable[..., dict[str, Any]] | None = None,
        *,
        which_fn: Callable[[str], str | None] | None = None,
        extra_scrub_env: Iterable[str] = (),
    ) -> None:
        self._runner = runner
        self._which = which_fn or shutil.which
        self._extra_scrub_env: tuple[str, ...] = tuple(
            s.strip() for s in extra_scrub_env if isinstance(s, str) and s.strip()
        )
        self._runner_sig_fn: Callable[..., dict[str, Any]] | None = None
        self._runner_accepts_stdin: bool = False
        if runner is not None:
            self._inspect_runner(runner)

    def _inspect_runner(self, runner: Callable[..., dict[str, Any]]) -> bool:
        if self._runner_sig_fn is runner:
            return self._runner_accepts_stdin
        accepts_stdin = False
        try:
            params = inspect.signature(runner).parameters
            stdin_param = params.get("stdin_text")
            accepts_stdin = (
                stdin_param is not None
                and stdin_param.kind in (inspect.Parameter.POSITIONAL_OR_KEYWORD, inspect.Parameter.KEYWORD_ONLY)
            ) or any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values())
        except (TypeError, ValueError):
            accepts_stdin = False
        self._runner_sig_fn = runner
        self._runner_accepts_stdin = accepts_stdin
        return accepts_stdin

    def _missing_deps(self) -> list[str]:
        if self._runner is not None:
            return []
        return [b for b in self._required_binaries if not self._which(b)]

    def _unsupported(self, cmd: str, reason: str, **extra: Any) -> dict[str, Any]:
        return {
            "ok": False,
            "cmd": cmd,
            "error_code": "UNSUPPORTED_BACKEND",
            "error": reason,
            "platform": self.platform_name,
            "driver": self.backend_driver,
            **extra,
        }

    def _invoke_backend(self, cmd: str, argv: list[str], req_payload: dict[str, Any]) -> dict[str, Any]:
        if self._runner is None:
            missing = self._missing_deps()
            if missing:
                return self._unsupported(
                    cmd,
                    f"Backend {self.backend_driver} unavailable; missing binaries: {', '.join(missing)}",
                    missing_deps=missing,
                )
            if self.platform_name != detect_desktop_platform():
                return self._unsupported(
                    cmd,
                    f"Backend {self.backend_driver} does not match host platform {detect_desktop_platform()!r}",
                )
        payload_json = json.dumps(req_payload, ensure_ascii=False)
        try:
            if self._runner is not None:
                if self._inspect_runner(self._runner):
                    raw = self._runner(argv, stdin_text=payload_json)
                else:
                    raw = self._runner(argv)
            else:
                raw = _default_subprocess_runner(
                    argv,
                    stdin_text=payload_json,
                    env_extra=_discover_linux_display_env() if self.platform_name == "linux" else None,
                    extra_scrub_env=self._extra_scrub_env,
                )
        except FileNotFoundError as exc:
            return self._unsupported(cmd, f"Backend binary not found: {exc}")
        except subprocess.TimeoutExpired:
            return {
                "ok": False,
                "cmd": cmd,
                "error_code": "BACKEND_TIMEOUT",
                "error": f"Backend {self.backend_driver} timed out",
                "platform": self.platform_name,
                "driver": self.backend_driver,
            }
        except Exception as exc:
            return {
                "ok": False,
                "cmd": cmd,
                "error_code": "BACKEND_EXEC_FAILED",
                "error": scrub_sensitive_telemetry(str(exc)),
                "platform": self.platform_name,
                "driver": self.backend_driver,
            }
        if not isinstance(raw, dict):
            return {
                "ok": False,
                "cmd": cmd,
                "error_code": "BACKEND_EXEC_FAILED",
                "error": "Backend runner returned non-dict response",
                "platform": self.platform_name,
                "driver": self.backend_driver,
            }
        if "returncode" in raw:
            rc = int(raw.get("returncode", 1))
            if rc != 0:
                stderr = scrub_sensitive_telemetry(str(raw.get("stderr") or "").strip())
                return {
                    "ok": False,
                    "cmd": cmd,
                    "error_code": "BACKEND_EXEC_FAILED",
                    "returncode": rc,
                    "error": stderr[:500] or f"Backend exited with status {rc}",
                    "platform": self.platform_name,
                    "driver": self.backend_driver,
                }
            stdout = str(raw.get("stdout") or "").strip()
            if stdout:
                try:
                    parsed = json.loads(stdout)
                    if isinstance(parsed, dict):
                        return parsed if parsed.get("ok") is True else scrub_sensitive_telemetry(parsed)
                except json.JSONDecodeError:
                    return {
                        "ok": False,
                        "cmd": cmd,
                        "error_code": "BACKEND_EXEC_FAILED",
                        "error": "Backend returned malformed JSON output",
                        "platform": self.platform_name,
                        "driver": self.backend_driver,
                    }
            return {
                "ok": False,
                "cmd": cmd,
                "error_code": "BACKEND_EXEC_FAILED",
                "error": "Backend returned empty output",
                "platform": self.platform_name,
                "driver": self.backend_driver,
            }
        return raw

    def _build_op_argv(self, op: str) -> list[str] | None:
        return None

    def window_list(self) -> dict[str, Any]:
        argv = self._build_op_argv("window_list")
        if argv is None:
            return self._unsupported("desktop.window_list", f"No backend configured for {self.platform_name}")
        res = self._invoke_backend("desktop.window_list", argv, {"op": "window_list"})
        if res.get("ok") is not True:
            return res
        raw_wins = res.get("windows")
        wins = raw_wins if isinstance(raw_wins, list) else ([raw_wins] if isinstance(raw_wins, dict) else [])
        return {
            "ok": True,
            "platform": self.platform_name,
            "driver": self.backend_driver,
            "windows": wins,
        }

    def focus_window(self, title_or_app: str) -> dict[str, Any]:
        clean = (title_or_app or "").strip()
        if not clean:
            raise cc.ChaosSecurityError("PAYLOAD_INVALID", "desktop.focus_window requires 'title' or 'app'")
        argv = self._build_op_argv("focus_window")
        if argv is None:
            return self._unsupported("desktop.focus_window", f"No backend configured for {self.platform_name}")
        res = self._invoke_backend("desktop.focus_window", argv, {"op": "focus_window", "target": clean})
        if res.get("ok") is not True:
            return res
        masked = bool(res.get("masked", False))
        return {
            "ok": True,
            "platform": self.platform_name,
            "driver": self.backend_driver,
            "focused": "" if masked else str(res.get("focused", clean)),
            "masked": masked,
            "focus_stolen": bool(res.get("focus_stolen", True)),
        }

    def ui_tree(self, max_nodes: int = 80) -> dict[str, Any]:
        bounded = max(10, min(250, int(max_nodes)))
        argv = self._build_op_argv("ui_tree")
        if argv is None:
            return self._unsupported("ui.tree", f"No backend configured for {self.platform_name}")
        res = self._invoke_backend("ui.tree", argv, {"op": "ui_tree", "max_nodes": bounded})
        if res.get("ok") is not True:
            return res
        raw_nodes = res.get("nodes")
        nodes = raw_nodes if isinstance(raw_nodes, list) else ([raw_nodes] if isinstance(raw_nodes, dict) else [])
        return {
            "ok": True,
            "platform": self.platform_name,
            "driver": self.backend_driver,
            "max_nodes": bounded,
            "nodes": nodes[:bounded],
        }

    def ui_replace_text(self, text: str, selector: str = "", window_title: str = "") -> dict[str, Any]:
        argv = self._build_op_argv("ui_replace_text")
        if argv is None:
            return self._unsupported("ui.replace_text", f"No backend configured for {self.platform_name}")
        res = self._invoke_backend(
            "ui.replace_text",
            argv,
            {
                "op": "ui_replace_text",
                "selector": selector,
                "text": text,
                "atomic_replace": True,
                "window_title": window_title,
            },
        )
        if res.get("ok") is not True:
            return res
        return {
            "ok": True,
            "platform": self.platform_name,
            "driver": self.backend_driver,
            "selector": selector,
            "replaced_length": len(text),
            "atomic_replace": True,
            "focus_stolen": bool(res.get("focus_stolen", False)),
        }

    def scroll(self, direction: str = "down", selector: str = "", window_title: str = "") -> dict[str, Any]:
        dir_norm = (direction or "down").strip().lower()
        if dir_norm not in ("down", "up", "left", "right"):
            raise cc.ChaosSecurityError("PAYLOAD_INVALID", f"Invalid scroll direction {direction!r}")
        argv = self._build_op_argv("scroll")
        if argv is None:
            return self._unsupported("ui.scroll", f"No scroll backend configured for {self.platform_name}")
        res = self._invoke_backend(
            "ui.scroll",
            argv,
            {"op": "scroll", "direction": dir_norm, "value": dir_norm, "selector": selector, "window_title": window_title},
        )
        if res.get("ok") is not True:
            return res
        return {
            "ok": True,
            "cmd": "ui.scroll",
            "platform": self.platform_name,
            "driver": self.backend_driver,
            "direction": dir_norm,
            "focus_stolen": bool(res.get("focus_stolen", False)),
        }

    def key(self, keycode: str, *, keyval: int | None = None, selector: str = "", window_title: str = "") -> dict[str, Any]:
        argv = self._build_op_argv("key")
        if argv is None:
            return self._unsupported("ui.key", f"No key backend configured for {self.platform_name}")
        payload: dict[str, Any] = {"op": "key", "keycode": keycode, "selector": selector, "window_title": window_title}
        if keyval is not None:
            payload["keyval"] = keyval
        res = self._invoke_backend("ui.key", argv, payload)
        if res.get("ok") is not True:
            return res
        return {
            "ok": True,
            "cmd": "ui.key",
            "platform": self.platform_name,
            "driver": self.backend_driver,
            "focus_stolen": bool(res.get("focus_stolen", False)),
        }

    def drag(self, x1: float, y1: float, x2: float, y2: float, duration_ms: int = 300) -> dict[str, Any]:
        fx1 = _strict_finite_number(x1, "x1")
        fy1 = _strict_finite_number(y1, "y1")
        fx2 = _strict_finite_number(x2, "x2")
        fy2 = _strict_finite_number(y2, "y2")
        if min(fx1, fy1, fx2, fy2) < 0.0:
            raise cc.ChaosSecurityError("PAYLOAD_INVALID", "ui.drag coordinates must be non-negative")
        dur = _strict_integral_ms(duration_ms, "duration_ms", min_ms=180, max_ms=5000)
        if math.hypot(fx2 - fx1, fy2 - fy1) < cc.MIN_SCROLL_SWIPE_DIST_PX:
            raise cc.ChaosSecurityError("PAYLOAD_INVALID", f"ui.drag distance below {cc.MIN_SCROLL_SWIPE_DIST_PX}px")
        argv = self._build_op_argv("drag")
        if argv is None:
            return self._unsupported("ui.drag", f"No drag backend configured for {self.platform_name}")
        res = self._invoke_backend(
            "ui.drag",
            argv,
            {"op": "drag", "x1": fx1, "y1": fy1, "x2": fx2, "y2": fy2, "duration_ms": dur},
        )
        if res.get("ok") is not True:
            return res
        return {
            "ok": True,
            "cmd": "ui.drag",
            "platform": self.platform_name,
            "driver": self.backend_driver,
            "duration_ms": dur,
            "focus_stolen": bool(res.get("focus_stolen", False)),
        }

    def double_tap(self, x: float, y: float) -> dict[str, Any]:
        fx = _strict_finite_number(x, "x")
        fy = _strict_finite_number(y, "y")
        if fx < 0.0 or fy < 0.0:
            raise cc.ChaosSecurityError("PAYLOAD_INVALID", "ui.double_tap coordinates must be non-negative")
        argv = self._build_op_argv("double_tap")
        if argv is None:
            return self._unsupported("ui.double_tap", f"No double_tap backend configured for {self.platform_name}")
        res = self._invoke_backend("ui.double_tap", argv, {"op": "double_tap", "x": fx, "y": fy})
        if res.get("ok") is not True:
            return res
        return {
            "ok": True,
            "cmd": "ui.double_tap",
            "platform": self.platform_name,
            "driver": self.backend_driver,
            "focus_stolen": bool(res.get("focus_stolen", False)),
        }

    def long_press(self, x: float, y: float, long_press_ms: int = 500) -> dict[str, Any]:
        fx = _strict_finite_number(x, "x")
        fy = _strict_finite_number(y, "y")
        if fx < 0.0 or fy < 0.0:
            raise cc.ChaosSecurityError("PAYLOAD_INVALID", "ui.long_press coordinates must be non-negative")
        ms = _strict_integral_ms(long_press_ms, "long_press_ms", min_ms=100, max_ms=5000)
        argv = self._build_op_argv("long_press")
        if argv is None:
            return self._unsupported("ui.long_press", f"No long_press backend configured for {self.platform_name}")
        res = self._invoke_backend("ui.long_press", argv, {"op": "long_press", "x": fx, "y": fy, "long_press_ms": ms})
        if res.get("ok") is not True:
            return res
        return {
            "ok": True,
            "cmd": "ui.long_press",
            "platform": self.platform_name,
            "driver": self.backend_driver,
            "long_press_ms": ms,
            "focus_stolen": bool(res.get("focus_stolen", False)),
        }

    def act_background(
        self,
        action: str,
        selector: str = "",
        value: str = "",
        window_title: str = "",
    ) -> dict[str, Any]:
        """Non-focus-stealing background UI action (AT-SPI2 / UIA / AXUIElement)."""
        act_norm = (action or "").strip().lower()
        if act_norm not in ("invoke", "set_value", "replace_text", "click", "scroll", "read"):
            raise cc.ChaosSecurityError("PAYLOAD_INVALID", f"Unsupported desktop.act_background action {action!r}")
        argv = self._build_op_argv("act_background")
        if argv is None:
            return self._unsupported("desktop.act_background", f"No backend configured for {self.platform_name}")
        res = self._invoke_backend(
            "desktop.act_background",
            argv,
            {
                "op": "act_background",
                "action": act_norm,
                "selector": selector,
                "value": value,
                "window_title": window_title,
            },
        )
        if res.get("ok") is not True:
            return res
        out: dict[str, Any] = {
            "ok": True,
            "cmd": "desktop.act_background",
            "execution_surface": "background",
            "focus_stolen": bool(res.get("focus_stolen", False)),
            "platform": self.platform_name,
            "driver": self.backend_driver,
            "action": act_norm,
            "selector": selector,
            "window_title": window_title,
            "value_length": len(value),
        }
        if act_norm == "read":
            read_val = scrub_sensitive_telemetry(str(res.get("value") or ""))[:4096]
            out["value"] = read_val
            out["value_length"] = len(read_val)
        return out

    def guide_annotate(
        self,
        annotations: list[dict[str, Any]] | None = None,
        label: str = "",
        clear: bool = False,
    ) -> dict[str, Any]:
        """Non-blocking click-through Guide HUD overlay annotation on desktop."""
        items = list(annotations or [])
        op = "guide_clear" if clear else "guide_annotate"
        cmd = "guide.clear" if clear else "desktop.guide_annotate"
        argv = self._build_op_argv(op)
        if argv is None:
            return self._unsupported(cmd, f"No guide overlay backend configured for {self.platform_name}")
        res = self._invoke_backend(
            cmd,
            argv,
            {"op": op, "clear": bool(clear), "label": label, "annotations": [] if clear else items},
        )
        if res.get("ok") is not True:
            return res
        return {
            "ok": True,
            "cmd": cmd,
            "execution_surface": "guide",
            "click_through": bool(res.get("click_through", True)),
            "focus_stolen": bool(res.get("focus_stolen", False)),
            "platform": self.platform_name,
            "driver": self.backend_driver,
            "cleared": bool(clear),
            "label": label,
            "annotation_count": 0 if clear else len(items),
        }

    def _probe_live_runtime_ready(self) -> bool:
        return True

    def readiness_probe(self, portal_store: "WaylandPortalTokenStore | None" = None) -> dict[str, Any]:
        """Return a 100% secret-free desktop autonomy readiness snapshot reflecting live availability."""
        runtime = discover_shaft_runtime(which_fn=self._which)
        missing = self._missing_deps()
        host_match = self._runner is not None or self.platform_name == detect_desktop_platform()
        wayland_probe = (
            probe_wayland_portal_readiness(portal_store, which_fn=self._which)
            if self.platform_name == "linux"
            else {
                "session_type": self.platform_name,
                "restore_token_present": False,
                "libei_available": False,
                "dbus_portal_available": False,
                "fallback_mode": self.backend_driver,
            }
        )
        live_ok = True if self._runner is not None else (host_match and not missing and self._probe_live_runtime_ready())
        display_extra = _discover_linux_display_env() if self.platform_name == "linux" else {}
        has_display = bool(
            os.environ.get("DISPLAY")
            or os.environ.get("WAYLAND_DISPLAY")
            or display_extra.get("DISPLAY")
            or display_extra.get("WAYLAND_DISPLAY")
        )
        if self._runner is not None:
            ui_bg_ready = bool(host_match and not missing)
            fg_ready = bool(host_match and not missing)
            guide_ready = bool(host_match and not missing)
        else:
            ui_bg_ready = bool(live_ok and "act_background" in self._supported_ops)
            if self.platform_name == "linux":
                ui_bg_ready = ui_bg_ready and bool(
                    wayland_probe["dbus_portal_available"]
                    or runtime["xvfb_available"]
                    or bool(display_extra.get("DISPLAY") or os.environ.get("DISPLAY"))
                )
            fg_ready = bool(live_ok and "focus_window" in self._supported_ops)
            guide_ready = bool(
                live_ok
                and "guide_annotate" in self._supported_ops
                and (has_display or self.platform_name != "linux")
            )
        browser_ready = bool(runtime["browser_engine_ready"])
        return {
            "platform": self.platform_name,
            "driver": self.backend_driver,
            "requires_elevation": False,
            "background_ready": ui_bg_ready,
            "ui_background_ready": ui_bg_ready,
            "browser_background_ready": browser_ready,
            "browser_engine_ready": browser_ready,
            "foreground_ready": fg_ready,
            "guide_ready": guide_ready,
            "runtime_ready": bool(live_ok),
            "supported_ops": sorted(self._supported_ops) if live_ok else [],
            "missing_deps": missing,
            "shaft_cli_installed": bool(runtime["shaft_cli_installed"]),
            "shaft_mcp_installed": bool(runtime["shaft_mcp_installed"]),
            "playwright_available": bool(runtime["playwright_available"]),
            "probe_sources": list(runtime["probe_sources"]),
            "xvfb_available": bool(runtime["xvfb_available"]),
            "wayland": wayland_probe,
        }


class LinuxAtSpiAdapter(BaseDesktopUiAdapter):
    """Linux AT-SPI2 (`org.a11y.Bus` / `gdbus`) + optional off-screen `Xvfb` adapter."""

    platform_name = "linux"
    backend_driver = "at-spi2+xvfb"
    requires_elevation = False
    _required_binaries = ("python3", "gdbus")
    _supported_ops = frozenset({"window_list", "ui_tree", "focus_window", "act_background", "ui_replace_text", "scroll", "key", "drag"})

    def _resolve_atspi_python(self) -> str:
        raw = str(os.environ.get("CHAOS_CONTROL_ATSPI_PYTHON") or "").strip()
        if raw and "\x00" not in raw and "\n" not in raw and "\r" not in raw:
            cand = Path(raw).expanduser()
            if cand.is_absolute():
                try:
                    real = cand.resolve(strict=True)
                    st = os.stat(real)
                    parent_st = os.stat(cand.parent)
                    real_parent_st = os.stat(real.parent)
                except OSError:
                    return "python3"
                if (
                    re.fullmatch(r"python3(?:\.\d+)?", real.name.lower())
                    and stat.S_ISREG(st.st_mode)
                    and os.access(str(real), os.X_OK)
                    and (
                        os.name != "posix"
                        or (
                            st.st_uid in (0, os.getuid())
                            and (st.st_mode & 0o022) == 0
                            and parent_st.st_uid in (0, os.getuid())
                            and (parent_st.st_mode & 0o022) == 0
                            and real_parent_st.st_uid in (0, os.getuid())
                            and (real_parent_st.st_mode & 0o022) == 0
                        )
                    )
                ):
                    return str(cand)
        return "python3"

    def _probe_live_runtime_ready(self) -> bool:
        try:
            display_extra = _discover_linux_display_env()
            py_exe = self._resolve_atspi_python()
            res = _default_subprocess_runner(
                [py_exe, "-I", "-c", "import gi; gi.require_version('Atspi', '2.0'); from gi.repository import Atspi"],
                env_extra=display_extra or None,
                timeout_s=3.0,
                extra_scrub_env=self._extra_scrub_env,
            )
            return res.get("returncode") == 0
        except Exception:
            return False

    def build_window_query_argv(self) -> list[str]:
        return [
            "gdbus",
            "call",
            "--session",
            "--dest",
            "org.a11y.Bus",
            "--object-path",
            "/org/a11y/bus",
            "--method",
            "org.a11y.Bus.GetAddress",
        ]

    def _build_op_argv(self, op: str) -> list[str] | None:
        if self._runner is None and op not in self._supported_ops:
            return None
        return [self._resolve_atspi_python(), "-I", "-c", _LINUX_ATSPI_SCRIPT]


class WindowsUiAutomationAdapter(BaseDesktopUiAdapter):
    """Windows user-token `.NET System.Windows.Automation` bridge (LeastPrivilege, zero UAC)."""

    platform_name = "windows"
    backend_driver = "uiautomation-dotnet-user-token"
    requires_elevation = False
    _required_binaries = ("powershell.exe",)
    _supported_ops = frozenset({"window_list", "ui_tree", "focus_window", "act_background", "ui_replace_text", "scroll"})

    def build_window_query_argv(self) -> list[str]:
        ps_script = (
            "Add-Type -AssemblyName UIAutomationClient; "
            "[System.Windows.Automation.AutomationElement]::RootElement.Current.Name"
        )
        return [
            "powershell.exe",
            "-NoLogo",
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            ps_script,
        ]

    def _build_op_argv(self, op: str) -> list[str] | None:
        if self._runner is None and op not in self._supported_ops:
            return None
        return [
            "powershell.exe",
            "-NoLogo",
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            _WINDOWS_UIA_SCRIPT,
        ]


class MacOsAccessibilityAdapter(BaseDesktopUiAdapter):
    """macOS `AXUIElement` / `System Events` AppleScript (`osascript`) bridge."""

    platform_name = "macos"
    backend_driver = "axuielement-osascript"
    requires_elevation = False
    _required_binaries = ("osascript",)
    _supported_ops = frozenset({"window_list", "ui_tree", "focus_window", "act_background", "ui_replace_text", "scroll"})

    def build_window_query_argv(self) -> list[str]:
        return [
            "osascript",
            "-l",
            "JavaScript",
            "-e",
            "Application('System Events').applicationProcesses.whose({backgroundOnly: false}).name()",
        ]

    def _build_op_argv(self, op: str) -> list[str] | None:
        if self._runner is None and op not in self._supported_ops:
            return None
        return ["osascript", "-l", "JavaScript", "-e", _MACOS_AX_SCRIPT]


class WaylandPortalTokenStore:
    """0600 persistent store for XDG Desktop Portal RemoteDesktop/ScreenCast restore_token."""

    def __init__(self, state_dir: str | Path | None = None) -> None:
        base = Path(state_dir).expanduser().resolve() if state_dir else (Path.home() / ".chaos-control" / "secrets")
        self.path = base / "wayland_portal_restore.token"

    def save_token(self, token: str) -> None:
        clean = (token or "").strip()
        if not clean:
            raise ValueError("restore_token cannot be empty")
        atomic_write_regular_file(self.path, (clean + "\n").encode("utf-8"), mode=0o600)

    def load_token(self) -> str:
        raw = read_regular_file(self.path, limit=_MAX_PORTAL_TOKEN_BYTES)
        if raw is None:
            return ""
        try:
            return raw.decode("utf-8").strip()
        except UnicodeDecodeError:
            return ""

    def has_token(self) -> bool:
        return bool(self.load_token())


def probe_wayland_portal_readiness(
    portal_store: WaylandPortalTokenStore | None = None,
    *,
    which_fn: Callable[[str], str | None] | None = None,
) -> dict[str, Any]:
    """Secret-free Wayland Portal restore_token + libei/D-Bus fallback probe."""
    which = which_fn or shutil.which
    session_type = os.environ.get("XDG_SESSION_TYPE", "x11").strip().lower() or "x11"
    dbus_avail = bool(which("gdbus") or which("dbus-send"))
    libei_avail = bool(
        which("ei-debug-events")
        or Path("/usr/lib/x86_64-linux-gnu/libei.so.1").exists()
        or Path("/usr/lib64/libei.so.1").exists()
    )
    has_tok = portal_store.has_token() if portal_store is not None else False
    fallback = "libei-portal" if (session_type == "wayland" and libei_avail) else ("dbus-at-spi2" if dbus_avail else "xvfb-headless")
    return {
        "session_type": session_type,
        "restore_token_present": bool(has_tok),
        "libei_available": libei_avail,
        "dbus_portal_available": dbus_avail,
        "fallback_mode": fallback,
    }


def select_os_ui_adapter(
    platform_name: str | None = None,
    runner: Callable[..., dict[str, Any]] | None = None,
    *,
    which_fn: Callable[[str], str | None] | None = None,
    extra_scrub_env: Iterable[str] = (),
) -> BaseDesktopUiAdapter:
    plat = detect_desktop_platform(platform_name)
    if plat == "windows":
        return WindowsUiAutomationAdapter(runner=runner, which_fn=which_fn, extra_scrub_env=extra_scrub_env)
    if plat == "macos":
        return MacOsAccessibilityAdapter(runner=runner, which_fn=which_fn, extra_scrub_env=extra_scrub_env)
    return LinuxAtSpiAdapter(runner=runner, which_fn=which_fn, extra_scrub_env=extra_scrub_env)


# ---------------------------------------------------------------------------
# Headless / Attached Browser Session Manager (`shaft-mcp` / BiDi / Playwright)
# ---------------------------------------------------------------------------


_ALLOWED_CDP_SCHEMES = frozenset({"http", "https", "ws", "wss"})
_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "::1", "localhost"})
_MAX_STORAGE_STATE_BYTES = 8 * 1024 * 1024
_SESSION_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_VALID_BROWSER_MODES = frozenset({"isolated", "persistent_profile", "live_attach"})
_VALID_BROWSER_ENGINES = frozenset({"auto", "playwright", "shaft-mcp", "shaft-cli"})
_VALID_TAB_POLICIES = frozenset({"new_tab", "active_tab", "foreground"})
_VALID_BROWSER_ACT_ACTIONS = frozenset({"click", "fill", "replace_text", "press", "hover", "select", "check", "scroll"})


def _validate_safe_browser_token(raw: str, *, label: str) -> str:
    clean = str(raw or "").strip()
    if (
        not clean
        or ".." in clean
        or "/" in clean
        or "\\" in clean
        or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in clean)
        or not _SESSION_NAME_RE.fullmatch(clean)
    ):
        raise cc.ChaosSecurityError("PAYLOAD_INVALID", f"Invalid {label}: {raw!r}")
    return clean


def _ensure_private_browser_profile_dir(profile_name: str, *, profiles_root: Path | None = None) -> Path:
    clean_name = _validate_safe_browser_token(profile_name, label="profile_name")
    root = (profiles_root or (Path.home() / ".chaos-control" / "browser-profiles")).expanduser()
    if root.is_symlink():
        raise cc.ChaosSecurityError("PROFILE_PATH_INVALID", "browser-profiles root symlink refused")
    root.mkdir(parents=True, exist_ok=True, mode=0o700)
    if os.name != "nt":
        os.chmod(root, 0o700)
    target = root / clean_name
    if target.is_symlink():
        raise cc.ChaosSecurityError("PROFILE_PATH_INVALID", "browser profile symlink refused")
    resolved_root = root.resolve()
    target.mkdir(parents=True, exist_ok=True, mode=0o700)
    if os.name != "nt":
        os.chmod(target, 0o700)
    if target.resolve().parent != resolved_root:
        raise cc.ChaosSecurityError("PROFILE_PATH_INVALID", "browser profile path escapes profiles root")
    return target


class ShaftMcpBrowserAdapter:
    """Warm persistent `ShaftMcpClient` browser adapter sharing `session_name` with `shaft.call_tool`."""

    def __init__(self, shaft_client: Any, *, session_name: str = "chaos-desktop") -> None:
        self.client = shaft_client
        self.session_name = _validate_safe_browser_token(session_name, label="session_name")

    def call(
        self,
        tool_name: str,
        args: dict[str, Any],
        *,
        has_lease: bool = False,
        blocked_apps: Iterable[str] = (),
    ) -> dict[str, Any]:
        from browser_bridge import redact_devtools_ws_url

        payload = dict(args or {})
        payload.setdefault("sessionName", self.session_name)
        res = self.client.call_tool(
            tool_name,
            payload,
            has_lease=has_lease,
            blocked_apps=blocked_apps,
        )
        if not isinstance(res, dict) or res.get("ok") is False:
            code = str((res or {}).get("error_code") or "SHAFT_MCP_UNAVAILABLE")
            err = str((res or {}).get("error") or f"shaft-mcp tool {tool_name} failed")
            raise cc.ChaosSecurityError(code, redact_devtools_ws_url(scrub_sensitive_telemetry(err)))
        return res


class ShaftCliBrowserAdapter:
    """Zero-daemon `shaft-cli` browser adapter with `attachWsUrl` / `userDataDir` parity."""

    def __init__(self, runner: Callable[[list[str], float], dict[str, Any]], *, session_name: str = "chaos-desktop") -> None:
        self._runner = runner
        self.session_name = _validate_safe_browser_token(session_name, label="session_name")

    def init_session(
        self,
        *,
        headless: bool,
        attach_ws_url: str = "",
        user_data_dir: str = "",
    ) -> dict[str, Any]:
        mode_flag = "--headless" if headless else "--headed"
        init_args = ["browser", "init", "--auto-session", f"--session={self.session_name}", mode_flag, "--json"]
        extra: dict[str, Any] = {}
        if attach_ws_url:
            extra["attachWsUrl"] = attach_ws_url
            extra["attachUrl"] = attach_ws_url
        if user_data_dir:
            extra["userDataDir"] = user_data_dir
        if extra:
            init_args.extend(["--args", json.dumps(extra)])
        return self._runner(init_args, 30.0)


class PlaywrightWorkerAdapter:
    """Out-of-process stdio JSON-RPC `playwright_worker.py` adapter (`browser-venv`)."""

    def __init__(self, client: Any) -> None:
        self.client = client

    def call(self, method: str, params: dict[str, Any] | None = None, *, timeout_s: float | None = None) -> dict[str, Any]:
        from playwright_worker import WorkerError

        try:
            return self.client.call(method, params or {}, timeout_s=timeout_s)
        except WorkerError as exc:
            raise cc.ChaosSecurityError(exc.error_code, exc.detail or exc.error_code) from exc

    def terminate_hard(self) -> None:
        self.client.terminate_hard()

    def close(self) -> None:
        self.client.close()


_SHARED_GITHUB_TOKEN_CACHE_LOCK = threading.Lock()
_SHARED_GITHUB_TOKEN_CACHE: Any | None = None


def _get_shared_github_token_cache() -> Any:
    """Return process-scoped shared TTL cache for GitHubHostBroker without sharing lease_verifier."""
    global _SHARED_GITHUB_TOKEN_CACHE
    with _SHARED_GITHUB_TOKEN_CACHE_LOCK:
        if _SHARED_GITHUB_TOKEN_CACHE is None:
            from github_broker import GitHubTokenCache

            _SHARED_GITHUB_TOKEN_CACHE = GitHubTokenCache()
        return _SHARED_GITHUB_TOKEN_CACHE


def _infer_shaft_locator(selector: str) -> tuple[str, str]:
    clean = (selector or "").strip()
    if clean.startswith("//") or clean.startswith("(//"):
        return "xpath", clean
    return "css", clean


def _validate_storage_path(raw_path: str | Path) -> Path:
    raw_str = str(raw_path or "").strip()
    if not raw_str or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw_str):
        raise cc.ChaosSecurityError("STORAGE_STATE_INVALID", "Storage state path empty or contains control characters")
    p = Path(raw_str).expanduser()
    if ".." in p.parts:
        raise cc.ChaosSecurityError("STORAGE_STATE_INVALID", f"Refusing traversal in storage state path: {p}")
    if os.path.islink(p) or os.path.islink(p.parent):
        raise cc.ChaosSecurityError("STORAGE_STATE_INVALID", f"Refusing symlink storage state path: {p}")
    return p.parent.resolve() / p.name


def _load_storage_state_dict(path: Path) -> dict[str, Any]:
    checked = _validate_storage_path(path)
    raw = read_regular_file(checked, limit=_MAX_STORAGE_STATE_BYTES)
    if raw is None:
        raise cc.ChaosSecurityError("STORAGE_STATE_INVALID", f"Missing or non-regular storage state: {checked}")
    try:
        doc = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise cc.ChaosSecurityError("STORAGE_STATE_INVALID", f"Invalid storage state JSON: {exc}") from exc
    if not isinstance(doc, dict):
        raise cc.ChaosSecurityError("STORAGE_STATE_INVALID", "Storage state JSON must be an object")
    return doc


class BrowserSessionManager:
    """Manages isolated, persistent-profile, or Chrome 136+/144+ live-attached browser sessions across 3 engines."""

    def __init__(
        self,
        *,
        mock_backend: bool = False,
        shaft_cli_path: str | None = None,
        shaft_client: Any | None = None,
        worker_client: Any | None = None,
        session_name: str = "chaos-desktop",
        storage_state_path: str | Path | None = None,
        allowed_workspace_roots: Iterable[str | Path] = (),
        profiles_root: str | Path | None = None,
        extra_scrub_env: Iterable[str] = (),
    ) -> None:
        self.mock_backend: bool = bool(mock_backend)
        self.shaft_cli_path: str | None = shaft_cli_path
        self.shaft_client: Any | None = shaft_client
        self._injected_worker_client: Any | None = worker_client
        self._worker_adapter: PlaywrightWorkerAdapter | None = (
            PlaywrightWorkerAdapter(worker_client) if worker_client is not None else None
        )
        clean_session = _validate_safe_browser_token(session_name or "chaos-desktop", label="session_name")
        self.session_name: str = clean_session
        self.storage_state_path: Path | None = (
            _validate_storage_path(storage_state_path) if storage_state_path else None
        )
        self.allowed_workspace_roots: list[Path] = [
            Path(r).expanduser().resolve() for r in allowed_workspace_roots if str(r).strip()
        ]
        self.profiles_root: Path | None = Path(profiles_root).expanduser() if profiles_root else None
        self._extra_scrub_env: tuple[str, ...] = tuple(
            s.strip() for s in extra_scrub_env if isinstance(s, str) and s.strip()
        )
        self.active: bool = False
        self.mode: str = "isolated"
        self.engine: str = "auto"
        self.tab_policy: str = "active_tab"
        self.profile_name: str = ""
        self.profile_dir: Path | None = None
        self.headless: bool = True
        self.current_url: str = "about:blank"
        self.dom_state: dict[str, str] = {}
        self.last_activity_monotonic: float = 0.0
        self._backend_kind: str = "mock" if self.mock_backend else ""
        self._active_engine: str = ""
        self._pw: Any = None
        self._browser: Any = None
        self._context: Any = None
        self._page: Any = None
        self._browser_cdp: Any = None
        self._owns_browser: bool = False
        self._owns_context: bool = False
        self._owns_page: bool = False
        self._guarded_target_ids: set[str] = set()
        self._closeable_target_ids: set[str] = set()
        self._owned_target_ids: set[str] = self._closeable_target_ids
        self._page_target_ids: dict[int, str] = {}
        self._user_target_ids: set[str] = set()
        self._mock_tabs: list[dict[str, Any]] = []
        self._mock_uploaded_files: list[str] = []
        self._dom_generation: int = 0
        self._dom_ref_map: dict[str, dict[str, Any]] = {}
        self._watchdog: Any = None
        self.vault_dir: Path | None = None
        self.allowed_domains: list[str] | None = None
        self.prohibited_domains: list[str] | None = None
        self.blocked_apps: frozenset[str] = frozenset()
        self.worker_guard_events: list[dict[str, Any]] = []
        self._worker_guard_cdp: Any = None
        self._worker_guard_cdps: list[Any] = []
        self._trace: Any = None
        self._has_lease: bool = False

    def _has_inproc_playwright(self) -> bool:
        try:
            return importlib.util.find_spec("playwright") is not None
        except (ImportError, ValueError):
            return False

    def _resolve_browser_venv_python(self) -> Path | None:
        try:
            from playwright_worker import resolve_browser_venv_python

            return resolve_browser_venv_python()
        except Exception:
            return None

    def _playwright_available(self) -> bool:
        return bool(
            self._worker_adapter is not None
            or self._resolve_browser_venv_python() is not None
            or self._has_inproc_playwright()
        )

    def _shaft_mcp_available(self) -> bool:
        return self.shaft_client is not None

    def resolve_engine(
        self,
        engine: str = "auto",
        *,
        require_self_healing: bool = False,
        require_visual_oculix: bool = False,
    ) -> str:
        req_eng = str(engine or "auto").strip().lower() or "auto"
        if req_eng not in _VALID_BROWSER_ENGINES:
            raise cc.ChaosSecurityError("PAYLOAD_INVALID", f"Unsupported browser engine {engine!r}")
        if require_self_healing or require_visual_oculix:
            if req_eng not in ("auto", "shaft-mcp"):
                raise cc.ChaosSecurityError(
                    "SHAFT_MCP_UNAVAILABLE",
                    "require_self_healing / require_visual_oculix requires engine='shaft-mcp'",
                )
            if not self.mock_backend and not self._shaft_mcp_available():
                raise cc.ChaosSecurityError(
                    "SHAFT_MCP_UNAVAILABLE",
                    "shaft-mcp is required for self-healing or OculiX visual verification. Run: ./chaos-control browser-setup --install-shaft",
                )
            return "shaft-mcp"
        if self.mock_backend:
            return "playwright" if req_eng == "auto" else req_eng
        if req_eng == "playwright":
            if not self._playwright_available():
                raise cc.ChaosSecurityError(
                    "UNSUPPORTED_BACKEND",
                    "Playwright is not available. Run: ./chaos-control browser-setup --install-playwright",
                )
            return "playwright"
        if req_eng == "shaft-mcp":
            if not self._shaft_mcp_available():
                raise cc.ChaosSecurityError(
                    "SHAFT_MCP_UNAVAILABLE",
                    "shaft-mcp client is not connected or installed. Run: ./chaos-control browser-setup --install-shaft",
                )
            return "shaft-mcp"
        if req_eng == "shaft-cli":
            if self._resolve_shaft_cli() is None:
                raise cc.ChaosSecurityError(
                    "UNSUPPORTED_BACKEND",
                    "shaft-cli is not installed. Run: ./chaos-control browser-setup --install-shaft",
                )
            return "shaft-cli"
        # engine == "auto": deterministic playwright -> shaft-mcp -> shaft-cli -> fail-closed
        if self._playwright_available():
            return "playwright"
        if self._shaft_mcp_available():
            return "shaft-mcp"
        if self._resolve_shaft_cli() is not None:
            return "shaft-cli"
        raise cc.ChaosSecurityError(
            "UNSUPPORTED_BACKEND",
            "No browser automation engine available. Run: ./chaos-control browser-setup --install-playwright (or --install-shaft)",
        )

    def abort_active_operation(self) -> None:
        """Hard-terminate out-of-process worker on BATCH_TIMEOUT and clear session state cleanly."""
        if self._worker_adapter is not None:
            try:
                self._worker_adapter.terminate_hard()
            except Exception:
                pass
            if self._injected_worker_client is None:
                self._worker_adapter = None
        self.active = False
        self._backend_kind = ""
        self._guarded_target_ids.clear()
        self._closeable_target_ids.clear()
        self._page_target_ids.clear()

    def _resolve_shaft_cli(self) -> str | None:
        if self.shaft_cli_path and _is_executable_file(Path(self.shaft_cli_path)):
            return self.shaft_cli_path
        resolved, _src = _resolve_shaft_binary(
            "shaft-cli",
            env_override=os.environ.get("CHAOS_SHAFT_CLI_PATH", ""),
        )
        return resolved

    def _run_shaft_cli(self, args: list[str], *, timeout_s: float = 30.0) -> dict[str, Any]:
        from browser_bridge import redact_devtools_ws_url

        cli = self._resolve_shaft_cli()
        if not cli:
            raise cc.ChaosSecurityError("UNSUPPORTED_BACKEND", "shaft-cli binary is not available")
        try:
            res = _default_subprocess_runner(
                [cli, *args],
                timeout_s=timeout_s,
                extra_scrub_env=self._extra_scrub_env,
            )
        except (subprocess.TimeoutExpired, OSError) as exc:
            err_msg = redact_devtools_ws_url(scrub_sensitive_telemetry(str(exc)))
            raise cc.ChaosSecurityError(
                "BROWSER_BACKEND_FAILED",
                f"shaft-cli invocation failed: {err_msg}",
            ) from None
        if int(res.get("returncode", 1)) != 0:
            err = redact_devtools_ws_url(
                scrub_sensitive_telemetry(str(res.get("stderr") or res.get("stdout") or "").strip())
            )
            raise cc.ChaosSecurityError(
                "BROWSER_BACKEND_FAILED",
                err[:500] or f"shaft-cli exited with status {res.get('returncode')}",
            )
        stdout = str(res.get("stdout") or "").strip()
        if not stdout:
            return {"ok": True}
        try:
            parsed = json.loads(stdout)
            if isinstance(parsed, dict):
                if parsed.get("ok") is False or parsed.get("isError") is True:
                    err = redact_devtools_ws_url(
                        scrub_sensitive_telemetry(
                            str(parsed.get("error") or parsed.get("message") or "shaft-cli returned error")
                        )
                    )
                    raise cc.ChaosSecurityError("BROWSER_BACKEND_FAILED", err[:500])
                return parsed
            return {"ok": True, "result": parsed}
        except json.JSONDecodeError:
            return {"ok": True, "raw": redact_devtools_ws_url(stdout[:4096])}

    def _teardown_playwright(self) -> None:
        trace = getattr(self, "_trace", None)
        if trace is not None:
            try:
                trace.close()
            except Exception:
                pass
            self._trace = None
        if self.mode == "live_attach":
            if self._browser_cdp is not None:
                for tid in list(self._closeable_target_ids):
                    try:
                        self._browser_cdp.send("Target.closeTarget", {"targetId": tid})
                    except Exception:
                        pass
            elif self._page is not None and self._owns_page:
                try:
                    self._page.close()
                except Exception:
                    pass
            if self._pw is not None:
                try:
                    self._pw.stop()
                except Exception:
                    pass
        else:
            for obj, owns, method in (
                (self._page, self._owns_page, "close"),
                (self._context, self._owns_context, "close"),
                (self._browser, self._owns_browser, "close"),
                (self._pw, True, "stop"),
            ):
                if obj is not None and owns:
                    try:
                        getattr(obj, method)()
                    except Exception:
                        pass
            if self._watchdog is not None:
                try:
                    self._watchdog.reap()
                except Exception:
                    pass
                self._watchdog = None
        for cdp_sess in list(self._worker_guard_cdps):
            try:
                cdp_sess.detach()
            except Exception:
                pass
        self._worker_guard_cdps.clear()
        self._page = None
        self._context = None
        self._browser = None
        self._browser_cdp = None
        self._worker_guard_cdp = None
        self._pw = None
        self._owns_browser = False
        self._owns_context = False
        self._owns_page = False
        self._guarded_target_ids.clear()
        self._closeable_target_ids.clear()
        self._page_target_ids.clear()

    def _attach_browser_watchdog(self, profile_dir: Path | None = None) -> None:
        if self.mode == "live_attach" or not self._owns_browser:
            return
        from browser_watchdog import BrowserWatchdog

        child_pid = None
        proc_root = Path("/proc")
        if proc_root.is_dir():
            children: dict[int, list[int]] = {}
            comms: dict[int, str] = {}
            for entry in proc_root.iterdir():
                if not entry.name.isdigit():
                    continue
                try:
                    raw_stat = (entry / "stat").read_text(encoding="utf-8")
                    lparen = raw_stat.find("(")
                    rparen = raw_stat.rfind(")")
                    if lparen == -1 or rparen == -1 or rparen <= lparen:
                        continue
                    comm = raw_stat[lparen + 1 : rparen]
                    tail = raw_stat[rparen + 2 :].split()
                    pid = int(entry.name)
                    ppid = int(tail[1])
                    comms[pid] = comm
                    children.setdefault(ppid, []).append(pid)
                except (OSError, IndexError, ValueError):
                    continue
            stack = [os.getpid()]
            seen: set[int] = set()
            while stack:
                cur = stack.pop()
                if cur in seen:
                    continue
                seen.add(cur)
                for child in children.get(cur, []):
                    comm = comms.get(child, "").lower()
                    if any(tok in comm for tok in ("chrom", "headless")):
                        child_pid = child
                        break
                    stack.append(child)
                if child_pid is not None:
                    break
        if child_pid is None:
            return
        watchdog = BrowserWatchdog()
        watchdog.attach(child_pid, profile_dir=profile_dir)
        self._watchdog = watchdog

    def _focused_frame_origin(self) -> str:
        if self._backend_kind == "playwright" and self._page is not None:
            try:
                frame = getattr(self._page, "focused_frame", None) or self._page.main_frame
                url = str(getattr(frame, "url", "") or self._page.url or "")
                if url:
                    return url
            except Exception:
                pass
        return self.current_url or "about:blank"

    def _domain_policy(self) -> dict[str, Any]:
        return {
            "allowed_domains": getattr(self, "allowed_domains", None),
            "prohibited_domains": getattr(self, "prohibited_domains", None),
        }

    def _domain_policy_active(self) -> bool:
        from browser_domain_guard import has_domain_policy

        return has_domain_policy(**self._domain_policy())

    def _resolve_page_target_id(self, page: Any) -> str:
        cached = self._page_target_ids.get(id(page))
        if cached:
            return cached
        if self._context is not None:
            try:
                cdp = self._context.new_cdp_session(page)
                try:
                    info = cdp.send("Target.getTargetInfo", {})
                    tid = str(((info or {}).get("targetInfo") or {}).get("targetId") or "")
                    if tid:
                        self._page_target_ids[id(page)] = tid
                        return tid
                finally:
                    try:
                        cdp.detach()
                    except Exception:
                        pass
            except Exception:
                pass
        return f"page-{id(page)}"

    def _install_worker_domain_guard(self) -> None:
        """#149: enforce allowed_domains on page, iframe, service/shared/dedicated worker targets."""
        if not self._domain_policy_active() or self._context is None:
            return
        import browser_domain_guard as bdg

        policy = self._domain_policy()

        def _route(route: Any) -> None:
            if bdg.route_decision(str(route.request.url or ""), **policy).get("ok"):
                route.continue_()
            else:
                route.abort("blockedbyclient")

        def _handle_target_event(event: Any, *, parent_owned: bool) -> None:
            info = (event or {}).get("targetInfo") if isinstance(event, dict) else None
            if self.mode == "live_attach":
                ttype = str((info or {}).get("type") or "") if isinstance(info, dict) else ""
                is_child_target = ttype in ("iframe", "worker", "service_worker", "shared_worker")
                verdict = bdg.authorize_live_attach_target(
                    info,
                    owned_target_ids=self._guarded_target_ids | self._closeable_target_ids,
                    parent_owned=bool(parent_owned and is_child_target),
                    **policy,
                )
                promoted = str(verdict.get("promote_owned_target_id") or "")
                if promoted:
                    self._guarded_target_ids.add(promoted)
                    if not is_child_target:
                        self._closeable_target_ids.add(promoted)
            else:
                verdict = bdg.authorize_target(info, **policy)
            if verdict.get("action") == "close" and verdict.get("target_id"):
                try:
                    target_cdp = self._browser_cdp or self._worker_guard_cdp
                    if target_cdp is not None:
                        target_cdp.send("Target.closeTarget", {"targetId": verdict["target_id"]})
                except Exception as exc:
                    verdict = dict(verdict, close_error=type(exc).__name__)
            self.worker_guard_events.append(verdict)
            if len(self.worker_guard_events) > 512:
                del self.worker_guard_events[:-512]

        def _attach_page_cdp_guard(pg: Any) -> Any:
            cdp = self._context.new_cdp_session(pg)
            self._worker_guard_cdps.append(cdp)
            cdp.on("Target.attachedToTarget", lambda ev: _handle_target_event(ev, parent_owned=True))
            cdp.on("Target.targetCreated", lambda ev: _handle_target_event(ev, parent_owned=False))
            cdp.on("Target.targetInfoChanged", lambda ev: _handle_target_event(ev, parent_owned=False))
            cdp.send("Target.setAutoAttach", bdg.auto_attach_params())
            cdp.send("Target.setDiscoverTargets", bdg.discover_targets_params())
            return cdp

        try:
            if self.mode == "live_attach":
                def _on_popup(popup_page: Any) -> None:
                    ptid = self._resolve_page_target_id(popup_page)
                    self._guarded_target_ids.add(ptid)
                    self._closeable_target_ids.add(ptid)
                    try:
                        popup_page.route("**/*", _route)
                        popup_page.on("popup", _on_popup)
                        _attach_page_cdp_guard(popup_page)
                    except Exception:
                        pass

                if self._page is not None:
                    self._page.route("**/*", _route)
                    self._page.on("popup", _on_popup)
            else:
                self._context.route("**/*", _route)
            self._worker_guard_cdp = _attach_page_cdp_guard(self._page)
        except Exception as exc:
            raise cc.ChaosSecurityError(
                "BROWSER_WORKER_GUARD_UNAVAILABLE",
                f"service/shared worker domain guard could not be installed: {type(exc).__name__}",
            ) from exc

    def trace_start(self, out_dir: str | Path, name: str = "trace") -> dict[str, Any]:
        """#149: bounded CDP trace into a 0700 dir; async stacks only while tracing."""
        if self._backend_kind == "playwright-worker" and self._worker_adapter is not None:
            return self._worker_adapter.call("browser.trace_start", {"out_dir": str(out_dir), "name": str(name)})
        if self._backend_kind == "mock":
            from cdp_trace_collector import CdpTraceCollector

            if getattr(self, "_trace", None) is not None and self._trace.active:
                raise cc.ChaosSecurityError("TRACE_ALREADY_ACTIVE", "a trace window is already open")
            collector = CdpTraceCollector(lambda _m, _p: None, out_dir)
            path = collector.start(name)
            self._trace = collector
            self.last_activity_monotonic = time.monotonic()
            return {"ok": True, "cmd": "browser.trace_start", "path": str(path)}
        if self._backend_kind != "playwright" or self._context is None or self._page is None:
            raise cc.ChaosSecurityError("UNSUPPORTED_BACKEND", "CDP tracing requires the playwright backend")
        from cdp_trace_collector import CdpTraceCollector

        if getattr(self, "_trace", None) is not None and self._trace.active:
            raise cc.ChaosSecurityError("TRACE_ALREADY_ACTIVE", "a trace window is already open")
        cdp = self._context.new_cdp_session(self._page)
        collector = CdpTraceCollector(lambda m, p: cdp.send(m, p), out_dir)
        cdp.on("Tracing.dataCollected", collector.on_data_collected)
        path = collector.start(name)
        self._trace = collector
        return {"ok": True, "cmd": "browser.trace_start", "path": str(path)}

    def trace_stop(self) -> dict[str, Any]:
        if self._backend_kind == "playwright-worker" and self._worker_adapter is not None:
            return self._worker_adapter.call("browser.trace_stop", {})
        collector = getattr(self, "_trace", None)
        if collector is None or not collector.active:
            raise cc.ChaosSecurityError("TRACE_NOT_ACTIVE", "no trace window is open")
        try:
            return dict(collector.stop(), cmd="browser.trace_stop")
        finally:
            self._trace = None

    def _reauthorize_live_url(self, live_url: str, requested: str) -> str:
        from browser_domain_guard import intercept_redirect

        checked = intercept_redirect(
            requested,
            live_url or requested,
            allowed_domains=getattr(self, "allowed_domains", None),
            prohibited_domains=getattr(self, "prohibited_domains", None),
        )
        if not checked.get("ok"):
            raise cc.ChaosSecurityError(
                str(checked.get("error_code") or "BROWSER_DOMAIN_DENIED"),
                str(checked.get("reason") or "redirected browser URL denied"),
            )
        return live_url or requested

    def open_session(
        self,
        *,
        headless: bool = True,
        attach_url: str = "",
        ws_url: str = "",
        mode: str = "",
        engine: str = "auto",
        browser_channel: str = "auto",
        tab_policy: str = "",
        profile_name: str = "",
        allowed_domains: list[str] | None = None,
        prohibited_domains: list[str] | None = None,
        session_name: str = "",
        user_data_dir: str | Path | None = None,
        require_self_healing: bool = False,
        require_visual_oculix: bool = False,
        viewport_width: int | None = None,
        viewport_height: int | None = None,
        root_font_scale_pct: int | None = None,
    ) -> dict[str, Any]:
        from browser_bridge import (
            BrowserBridgeError,
            check_profile_lock,
            classify_cdp_attach_error,
            discover_cdp,
            discover_devtools_active_port,
            guard_bridge_request,
            redact_devtools_ws_url,
            _require_loopback_url,
        )
        from browser_watchdog import sweep_unlocked_profile

        if session_name:
            self.session_name = _validate_safe_browser_token(session_name, label="session_name")

        clean_attach = str(ws_url or attach_url or "").strip()
        explicit_mode = str(mode or "").strip().lower()
        if explicit_mode and explicit_mode != "live_attach" and clean_attach:
            raise cc.ChaosSecurityError(
                "PAYLOAD_INVALID",
                f"ws_url/attach_url is forbidden when mode={explicit_mode!r}; use mode='live_attach'",
            )
        eff_mode = explicit_mode or ("live_attach" if clean_attach else "isolated")
        if eff_mode not in _VALID_BROWSER_MODES:
            raise cc.ChaosSecurityError("PAYLOAD_INVALID", f"Unsupported browser mode {mode!r}")
        eff_tab_policy = str(tab_policy or ("new_tab" if eff_mode == "live_attach" else "active_tab")).strip().lower()
        if eff_tab_policy not in _VALID_TAB_POLICIES:
            raise cc.ChaosSecurityError("PAYLOAD_INVALID", f"Unsupported tab_policy {tab_policy!r}")
        if allowed_domains is not None:
            self.allowed_domains = [str(d) for d in allowed_domains if str(d).strip()]
        if prohibited_domains is not None:
            self.prohibited_domains = [str(d) for d in prohibited_domains if str(d).strip()]

        if clean_attach:
            parsed = urllib.parse.urlparse(clean_attach)
            host = (parsed.hostname or "").strip().lower()
            if parsed.scheme.lower() not in _ALLOWED_CDP_SCHEMES or not host:
                raise cc.ChaosSecurityError(
                    "BROWSER_SCHEME_FORBIDDEN",
                    f"Disallowed or invalid attach_url {redact_devtools_ws_url(clean_attach)!r}",
                )
            try:
                _require_loopback_url(clean_attach)
            except BrowserBridgeError as exc:
                raise cc.ChaosSecurityError(
                    "NON_LOOPBACK_REFUSED",
                    f"BROWSER_SCHEME_FORBIDDEN: Refusing non-loopback CDP attach host {host!r} ({exc.error_code})",
                ) from exc
            origin_scheme = "https" if parsed.scheme.lower() in ("https", "wss") else "http"
            origin = f"{origin_scheme}://{parsed.netloc}"
            if not guard_bridge_request({"Host": parsed.netloc, "Origin": origin}):
                raise cc.ChaosSecurityError(
                    "NON_LOOPBACK_REFUSED",
                    f"BROWSER_SCHEME_FORBIDDEN: Refusing non-loopback CDP Host/Origin for {redact_devtools_ws_url(clean_attach)!r}",
                )
            token = os.environ.get("CHAOS_CDP_BEARER", "").strip()
            if token and parsed.scheme.lower() in ("http", "https"):
                try:
                    discover_cdp(host, int(parsed.port or 9222), token)
                except BrowserBridgeError as exc:
                    raise cc.ChaosSecurityError(exc.error_code, redact_devtools_ws_url(str(exc))) from exc

        resolved_profile_dir: Path | None = None
        clean_profile_name = ""
        if eff_mode == "persistent_profile":
            clean_profile_name = _validate_safe_browser_token(profile_name or "default", label="profile_name")
            resolved_profile_dir = _ensure_private_browser_profile_dir(
                clean_profile_name,
                profiles_root=self.profiles_root,
            )
            sweep_unlocked_profile(resolved_profile_dir)
            lock_state = check_profile_lock(resolved_profile_dir)
            if lock_state.get("locked"):
                raise cc.ChaosSecurityError(
                    "PROFILE_LOCKED",
                    f"Browser profile '{clean_profile_name}' lock held by pid {lock_state.get('pid')}",
                )
        elif eff_mode == "isolated":
            profile_dir = None
            if self.storage_state_path is not None:
                profile_dir = Path(self.storage_state_path).expanduser().resolve().parent
            elif self.vault_dir is not None:
                profile_dir = Path(self.vault_dir) / "browser-profile"
            if profile_dir is not None:
                lock_state = check_profile_lock(profile_dir)
                if lock_state.get("locked"):
                    raise cc.ChaosSecurityError(
                        "PROFILE_LOCKED",
                        f"Browser profile lock held by pid {lock_state.get('pid')}",
                    )
        # Note: in `live_attach` mode, check_profile_lock() is NOT a blocker (Chrome must be running).

        resolved_engine = self.resolve_engine(
            engine,
            require_self_healing=require_self_healing,
            require_visual_oculix=require_visual_oculix,
        )

        if self.active and not self.mock_backend:
            self.close_session()

        self.mode = eff_mode
        self.engine = resolved_engine
        self._active_engine = resolved_engine
        self.tab_policy = eff_tab_policy
        self.profile_name = clean_profile_name
        self.profile_dir = resolved_profile_dir
        self.headless = bool(headless) if eff_mode != "live_attach" else False
        self.current_url = "about:blank"
        self._guarded_target_ids.clear()
        self._closeable_target_ids.clear()
        self._page_target_ids.clear()
        self._user_target_ids.clear()
        focus_stolen = bool(eff_mode == "live_attach" and eff_tab_policy == "foreground")

        if self.mock_backend:
            ws_redacted = redact_devtools_ws_url(clean_attach) if clean_attach else ""
            if eff_mode == "live_attach":
                self._owns_browser = False
                self._owns_context = False
                self._owns_page = True
                self._watchdog = None
                self._owned_target_ids.add("agent-tab-1")
                self._user_target_ids.add("user-tab-1")
                self._mock_tabs = [
                    {
                        "target_id": "user-tab-1",
                        "url": "https://mail.example.com/mail/u/0/#inbox",
                        "title": "Inbox",
                        "owned_by_agent": False,
                    },
                    {
                        "target_id": "agent-tab-1",
                        "url": "about:blank",
                        "title": "about:blank",
                        "owned_by_agent": True,
                    },
                ]
            else:
                self._owns_browser = True
                self._owns_context = True
                self._owns_page = True
                tid = "persistent-tab-1" if eff_mode == "persistent_profile" else "isolated-tab-1"
                self._owned_target_ids.add(tid)
                self._mock_tabs = [
                    {
                        "target_id": tid,
                        "url": "about:blank",
                        "title": "about:blank",
                        "owned_by_agent": True,
                    }
                ]
            self.active = True
            self._backend_kind = "mock"
            self.last_activity_monotonic = time.monotonic()
            return {
                "ok": True,
                "cmd": "browser.open",
                "mode": self.mode,
                "engine": resolved_engine,
                "tab_policy": self.tab_policy,
                "headless": self.headless,
                "attached": eff_mode == "live_attach",
                "focus_stolen": focus_stolen,
                "watchdog_enabled": eff_mode != "live_attach",
                "owned_target_ids": sorted(self._owned_target_ids),
                "ws_url_redacted": ws_redacted,
                "profile_name": clean_profile_name,
            }

        # Live-attach DevToolsActivePort discovery when no explicit loopback ws_url was supplied
        if eff_mode == "live_attach" and not clean_attach:
            try:
                found = discover_devtools_active_port(
                    browser_channel,
                    user_data_dir=user_data_dir,
                )
            except BrowserBridgeError as exc:
                raise cc.ChaosSecurityError(exc.error_code, redact_devtools_ws_url(str(exc))) from exc
            clean_attach = str(found["ws_url"])

        if resolved_engine == "playwright":
            # Prefer out-of-process stdio JSON-RPC worker when injected or browser-venv exists
            if self._worker_adapter is None:
                venv_py = self._resolve_browser_venv_python()
                if venv_py is not None:
                    from playwright_worker import PlaywrightWorkerClient

                    self._worker_adapter = PlaywrightWorkerAdapter(
                        PlaywrightWorkerClient(
                            python_executable=venv_py,
                            profiles_root=self.profiles_root,
                            extra_scrub_env=self._extra_scrub_env,
                        )
                    )
            if self._worker_adapter is not None:
                open_params: dict[str, Any] = {
                    "mode": eff_mode,
                    "headless": self.headless,
                    "ws_url": clean_attach,
                    "browser_channel": browser_channel,
                    "tab_policy": eff_tab_policy,
                    "profile_name": clean_profile_name,
                    "allowed_domains": self.allowed_domains,
                    "prohibited_domains": self.prohibited_domains,
                    "blocked_apps": sorted(self.blocked_apps),
                    "allowed_workspace_roots": [str(r) for r in self.allowed_workspace_roots],
                    "storage_state_path": str(self.storage_state_path) if self.storage_state_path else "",
                }
                if viewport_width is not None:
                    open_params["viewport_width"] = viewport_width
                if viewport_height is not None:
                    open_params["viewport_height"] = viewport_height
                if root_font_scale_pct is not None:
                    open_params["root_font_scale_pct"] = root_font_scale_pct
                res = self._worker_adapter.call("browser.open", open_params)
                self._backend_kind = "playwright-worker"
                self.active = True
                self._owns_browser = eff_mode != "live_attach"
                worker_tids = set(res.get("owned_target_ids") or [])
                self._guarded_target_ids.update(worker_tids)
                self._closeable_target_ids.update(worker_tids)
                self.last_activity_monotonic = time.monotonic()
                return res

            # Fallback to in-process playwright if installed directly in current Python
            try:
                from playwright.sync_api import sync_playwright  # type: ignore[import-not-found]
            except ImportError as exc:
                raise cc.ChaosSecurityError(
                    "UNSUPPORTED_BACKEND",
                    "Playwright not available. Run: ./chaos-control browser-setup --install-playwright",
                ) from exc
            try:
                try:
                    for label, raw in (("viewport_width", viewport_width), ("viewport_height", viewport_height), ("root_font_scale_pct", root_font_scale_pct)):
                        if raw is not None and isinstance(raw, bool):
                            raise ValueError(f"{label} must be an integer, not bool")
                    vp = {
                        "width": max(320, min(3840, int(1440 if viewport_width is None else viewport_width))),
                        "height": max(320, min(2400, int(900 if viewport_height is None else viewport_height))),
                    }
                    inproc_font_scale = max(50, min(200, int(100 if root_font_scale_pct is None else root_font_scale_pct)))
                except (TypeError, ValueError, OverflowError) as exc:
                    raise cc.ChaosSecurityError("PAYLOAD_INVALID", f"Invalid viewport/scale parameter: {exc}") from exc
                loaded_state: dict[str, Any] | None = None
                if eff_mode == "isolated" and self.storage_state_path is not None and os.path.lexists(self.storage_state_path):
                    loaded_state = _load_storage_state_dict(self.storage_state_path)
                self._pw = sync_playwright().start()
                if eff_mode == "live_attach":
                    try:
                        self._browser = self._pw.chromium.connect_over_cdp(clean_attach, timeout=10_000)
                    except Exception as exc:
                        code = classify_cdp_attach_error(
                            redact_devtools_ws_url(str(exc)),
                            port_open=True,
                            timed_out="timeout" in str(exc).lower(),
                        )
                        raise cc.ChaosSecurityError(code, redact_devtools_ws_url(str(exc))) from exc
                    self._owns_browser = False
                    if self._browser.contexts:
                        self._context = self._browser.contexts[0]
                        self._owns_context = False
                    else:
                        self._context = self._browser.new_context(viewport=dict(vp))
                        self._owns_context = True
                    try:
                        self._browser_cdp = self._browser.new_browser_cdp_session()
                    except Exception:
                        self._browser_cdp = None
                    if eff_tab_policy == "new_tab" and self._browser_cdp is not None:
                        before_ids = {id(p) for p in self._context.pages}
                        created = self._browser_cdp.send(
                            "Target.createTarget",
                            {"url": "about:blank", "background": True},
                        )
                        tid = str((created or {}).get("targetId") or "")
                        if tid:
                            self._guarded_target_ids.add(tid)
                            self._closeable_target_ids.add(tid)
                        matched_page = None
                        deadline = time.monotonic() + 3.0
                        while time.monotonic() < deadline and matched_page is None:
                            for pg in list(self._context.pages):
                                if tid and self._resolve_page_target_id(pg) == tid:
                                    matched_page = pg
                                    break
                                if id(pg) not in before_ids and not tid:
                                    matched_page = pg
                                    break
                            if matched_page is None:
                                time.sleep(0.05)
                        if matched_page is not None:
                            self._page = matched_page
                            actual_tid = tid or self._resolve_page_target_id(self._page)
                        else:
                            if tid and self._browser_cdp is not None:
                                try:
                                    self._browser_cdp.send("Target.closeTarget", {"targetId": tid})
                                    self._guarded_target_ids.discard(tid)
                                    self._closeable_target_ids.discard(tid)
                                except Exception:
                                    pass
                            self._page = self._context.new_page()
                            actual_tid = self._resolve_page_target_id(self._page)
                        self._page_target_ids[id(self._page)] = actual_tid
                        self._guarded_target_ids.add(actual_tid)
                        self._closeable_target_ids.add(actual_tid)
                        self._owns_page = True
                    else:
                        if eff_tab_policy == "new_tab":
                            self._page = self._context.new_page()
                            self._owns_page = True
                            tid = self._resolve_page_target_id(self._page)
                            self._guarded_target_ids.add(tid)
                            self._closeable_target_ids.add(tid)
                        else:
                            self._page = self._context.pages[0] if self._context.pages else self._context.new_page()
                            self._owns_page = not bool(self._context.pages)
                            tid = self._resolve_page_target_id(self._page)
                            self._guarded_target_ids.add(tid)
                            if self._owns_page:
                                self._closeable_target_ids.add(tid)
                elif eff_mode == "persistent_profile":
                    assert resolved_profile_dir is not None
                    ctx_kwargs: dict[str, Any] = {
                        "headless": self.headless,
                        "viewport": dict(vp),
                    }
                    if self._domain_policy_active():
                        ctx_kwargs["service_workers"] = "block"
                    self._context = self._pw.chromium.launch_persistent_context(
                        str(resolved_profile_dir), **ctx_kwargs
                    )
                    self._owns_browser = True
                    self._owns_context = True
                    self._page = self._context.pages[0] if self._context.pages else self._context.new_page()
                    self._owns_page = True
                else:
                    self._browser = self._pw.chromium.launch(headless=self.headless)
                    self._owns_browser = True
                    ctx_kwargs = {"viewport": dict(vp)}
                    if loaded_state is not None:
                        ctx_kwargs["storage_state"] = loaded_state
                    if self._domain_policy_active():
                        ctx_kwargs["service_workers"] = "block"
                    self._context = self._browser.new_context(**ctx_kwargs)
                    self._owns_context = True
                    self._page = self._context.new_page()
                    self._owns_page = True
                if inproc_font_scale != 100 and self._context is not None and eff_mode != "live_attach":
                    self._context.add_init_script(
                        f"document.addEventListener('DOMContentLoaded', () => {{ "
                        f"if (document.documentElement) document.documentElement.style.fontSize = '{int(inproc_font_scale)}%'; }});"
                    )
                self._install_worker_domain_guard()
                self.current_url = str(self._page.url or "about:blank")
                self._viewport = dict(vp)
                self._root_font_scale_pct = inproc_font_scale
                self._backend_kind = "playwright"
                self.active = True
                self.last_activity_monotonic = time.monotonic()
                if eff_mode != "live_attach":
                    self._attach_browser_watchdog(profile_dir=resolved_profile_dir)
                return {
                    "ok": True,
                    "cmd": "browser.open",
                    "mode": self.mode,
                    "engine": "playwright",
                    "tab_policy": self.tab_policy,
                    "headless": self.headless,
                    "attached": eff_mode == "live_attach",
                    "focus_stolen": focus_stolen,
                    "watchdog_enabled": eff_mode != "live_attach",
                    "owned_target_ids": sorted(self._owned_target_ids),
                    "ws_url_redacted": redact_devtools_ws_url(clean_attach) if clean_attach else "",
                    "profile_name": clean_profile_name,
                }
            except cc.ChaosSecurityError:
                self._teardown_playwright()
                raise
            except Exception as exc:
                self._teardown_playwright()
                raise cc.ChaosSecurityError(
                    "BROWSER_BACKEND_FAILED",
                    f"Failed to launch Playwright browser session: {redact_devtools_ws_url(scrub_sensitive_telemetry(str(exc)))}",
                ) from exc

        if resolved_engine == "shaft-mcp":
            adapter = ShaftMcpBrowserAdapter(self.shaft_client, session_name=self.session_name)
            open_args: dict[str, Any] = {
                "mode": eff_mode,
                "headless": self.headless,
                "tabPolicy": eff_tab_policy,
            }
            if clean_attach:
                open_args["attachWsUrl"] = clean_attach
            if resolved_profile_dir is not None:
                open_args["userDataDir"] = str(resolved_profile_dir)
            res = adapter.call(
                "browser_open",
                open_args,
                has_lease=self._has_lease,
                blocked_apps=self.blocked_apps,
            )
            self._backend_kind = "shaft-mcp"
            self.active = True
            self._owns_browser = eff_mode != "live_attach"
            self.last_activity_monotonic = time.monotonic()
            return {
                "ok": True,
                "cmd": "browser.open",
                "mode": self.mode,
                "engine": "shaft-mcp",
                "tab_policy": self.tab_policy,
                "headless": self.headless,
                "attached": eff_mode == "live_attach",
                "focus_stolen": focus_stolen,
                "watchdog_enabled": False,
                "session_name": self.session_name,
                "ws_url_redacted": redact_devtools_ws_url(clean_attach) if clean_attach else "",
                "profile_name": clean_profile_name,
                "shaft_result": scrub_sensitive_telemetry(res),
            }

        if resolved_engine == "shaft-cli":
            cli_adapter = ShaftCliBrowserAdapter(
                lambda a, t: self._run_shaft_cli(a, timeout_s=t),
                session_name=self.session_name,
            )
            cli_adapter.init_session(
                headless=self.headless,
                attach_ws_url=clean_attach,
                user_data_dir=str(resolved_profile_dir) if resolved_profile_dir is not None else "",
            )
            try:
                if eff_mode == "isolated" and self.storage_state_path is not None and os.path.lexists(self.storage_state_path):
                    state_doc = _load_storage_state_dict(self.storage_state_path)
                    with tempfile.TemporaryDirectory() as td:
                        os.chmod(td, 0o700)
                        tmp_state = Path(td) / "state.json"
                        atomic_write_regular_file(tmp_state, json.dumps(state_doc).encode("utf-8"), mode=0o600)
                        self._run_shaft_cli(
                            [
                                "browser",
                                "storage-load",
                                "--auto-session",
                                f"--session={self.session_name}",
                                "--json",
                                "--args",
                                json.dumps({"filePath": str(tmp_state)}),
                            ]
                        )
            except Exception:
                if eff_mode != "live_attach":
                    try:
                        self._run_shaft_cli(
                            ["browser", "quit", "--auto-session", f"--session={self.session_name}", "--json"],
                            timeout_s=15.0,
                        )
                    except Exception:
                        pass
                raise
            self._backend_kind = "shaft-cli"
            self.active = True
            self._owns_browser = eff_mode != "live_attach"
            self.last_activity_monotonic = time.monotonic()
            return {
                "ok": True,
                "cmd": "browser.open",
                "mode": self.mode,
                "engine": "shaft-cli",
                "tab_policy": self.tab_policy,
                "headless": self.headless,
                "attached": eff_mode == "live_attach",
                "focus_stolen": focus_stolen,
                "watchdog_enabled": False,
                "session_name": self.session_name,
                "ws_url_redacted": redact_devtools_ws_url(clean_attach) if clean_attach else "",
                "profile_name": clean_profile_name,
            }

        raise cc.ChaosSecurityError(
            "UNSUPPORTED_BACKEND",
            "No real browser automation backend available (run: ./chaos-control browser-setup --install-playwright)",
        )

    def _tab_matches_blocked(self, url: str, title: str) -> bool:
        if not self.blocked_apps:
            return False
        hay = _normalize_blocked_token(f"{url} {title}")
        return any(tok and _normalize_blocked_token(tok) in hay for tok in self.blocked_apps)

    def tabs(self) -> dict[str, Any]:
        if not self.active:
            raise cc.ChaosSecurityError("BROWSER_NOT_OPEN", "No active browser session")
        from browser_domain_guard import scrub_oauth_url_params

        self.last_activity_monotonic = time.monotonic()
        if self._backend_kind == "playwright-worker" and self._worker_adapter is not None:
            return self._worker_adapter.call("browser.tabs", {})
        if self._backend_kind == "shaft-mcp" and self.shaft_client is not None:
            adapter = ShaftMcpBrowserAdapter(self.shaft_client, session_name=self.session_name)
            res = adapter.call("browser_tabs", {}, has_lease=self._has_lease, blocked_apps=self.blocked_apps)
            raw_tabs = res.get("tabs") if isinstance(res.get("tabs"), list) else []
            cleaned = []
            for t in raw_tabs:
                if not isinstance(t, dict):
                    continue
                raw_url = str(t.get("url") or "")
                raw_title = str(t.get("title") or "")
                if self._tab_matches_blocked(raw_url, raw_title):
                    continue
                su = scrub_oauth_url_params(raw_url)
                cleaned.append(
                    {
                        "target_id": str(t.get("target_id") or t.get("targetId") or ""),
                        "host": (urllib.parse.urlsplit(su).hostname or "").lower(),
                        "url": su,
                        "title": scrub_sensitive_telemetry(raw_title)[:160],
                        "owned_by_agent": bool(t.get("owned_by_agent", True)),
                    }
                )
            return {"ok": True, "cmd": "browser.tabs", "mode": self.mode, "tabs": cleaned}
        if self._backend_kind == "playwright" and self._context is not None:
            cleaned = []
            for idx, pg in enumerate(self._context.pages):
                try:
                    raw_url = str(pg.url or "")
                    raw_title = str(pg.title() or "")
                except Exception:
                    continue
                if self._tab_matches_blocked(raw_url, raw_title):
                    continue
                tid = self._resolve_page_target_id(pg)
                owned = (
                    (pg is self._page and self._owns_page)
                    or (tid in self._closeable_target_ids)
                    or (tid in self._guarded_target_ids)
                )
                su = scrub_oauth_url_params(raw_url)
                cleaned.append(
                    {
                        "target_id": tid if tid else f"tab-{idx}",
                        "host": (urllib.parse.urlsplit(su).hostname or "").lower(),
                        "url": su,
                        "title": scrub_sensitive_telemetry(raw_title)[:160],
                        "owned_by_agent": owned,
                    }
                )
            return {"ok": True, "cmd": "browser.tabs", "mode": self.mode, "tabs": cleaned}
        # Mock or shaft-cli fallback
        cleaned = []
        source_tabs = self._mock_tabs if self._mock_tabs else [
            {"target_id": "tab-0", "url": self.current_url, "title": "", "owned_by_agent": True}
        ]
        for t in source_tabs:
            raw_url = str(t.get("url") or "")
            raw_title = str(t.get("title") or "")
            if self._tab_matches_blocked(raw_url, raw_title):
                continue
            su = scrub_oauth_url_params(raw_url)
            cleaned.append(
                {
                    "target_id": str(t.get("target_id") or ""),
                    "host": (urllib.parse.urlsplit(su).hostname or "").lower(),
                    "url": su,
                    "title": scrub_sensitive_telemetry(raw_title)[:160],
                    "owned_by_agent": bool(t.get("owned_by_agent", True)),
                }
            )
        return {"ok": True, "cmd": "browser.tabs", "mode": self.mode, "tabs": cleaned}

    def navigate(self, url: str) -> dict[str, Any]:
        clean = (url or "").strip()
        parsed = urllib.parse.urlparse(clean)
        if parsed.scheme.lower() not in ALLOWED_BROWSER_SCHEMES:
            raise cc.ChaosSecurityError(
                "BROWSER_SCHEME_FORBIDDEN",
                f"Disallowed browser URL scheme {parsed.scheme!r} (allowed: http, https, about)",
            )
        from browser_domain_guard import authorize_browser_url

        guarded = authorize_browser_url(
            clean,
            allowed_domains=getattr(self, "allowed_domains", None),
            prohibited_domains=getattr(self, "prohibited_domains", None),
        )
        if not guarded.get("ok"):
            raise cc.ChaosSecurityError(
                str(guarded.get("error_code") or "BROWSER_DOMAIN_DENIED"),
                str(guarded.get("reason") or "browser domain denied"),
            )
        from security.egress_url_classifier import classify_egress_url

        egress = classify_egress_url(clean, allow_loopback=True)
        if not egress.get("ok") and urllib.parse.urlparse(clean).scheme.lower() != "about":
            raise cc.ChaosSecurityError(
                str(egress.get("error_code") or "EGRESS_URL_BLOCKED"),
                str(egress.get("reason") or "browser egress denied"),
            )
        if not self.active:
            self.open_session(headless=self.headless)

        if self._backend_kind == "playwright-worker" and self._worker_adapter is not None:
            res = self._worker_adapter.call("browser.navigate", {"url": clean})
            self.current_url = self._reauthorize_live_url(str(res.get("url") or clean), clean)
        elif self._backend_kind == "shaft-mcp" and self.shaft_client is not None:
            adapter = ShaftMcpBrowserAdapter(self.shaft_client, session_name=self.session_name)
            res = adapter.call(
                "browser_navigate",
                {"targetUrl": clean, "url": clean},
                has_lease=self._has_lease,
                blocked_apps=self.blocked_apps,
            )
            live_url = str(res.get("url") or clean).strip()
            self.current_url = self._reauthorize_live_url(live_url or clean, clean)
        elif self._backend_kind == "playwright" and self._page is not None:
            self._page.goto(clean, wait_until="domcontentloaded", timeout=30_000)
            self.current_url = self._reauthorize_live_url(str(self._page.url or clean), clean)
        elif self._backend_kind == "shaft-cli":
            self._run_shaft_cli(
                [
                    "browser",
                    "navigate",
                    "--auto-session",
                    f"--session={self.session_name}",
                    "--json",
                    "--args",
                    json.dumps({"targetUrl": clean}),
                ]
            )
            url_res = self._run_shaft_cli(
                ["browser", "url", "--auto-session", f"--session={self.session_name}", "--json"]
            )
            live_url = str(url_res.get("url") or url_res.get("result") or "").strip()
            if not live_url and isinstance(url_res.get("content"), list) and url_res["content"]:
                first_txt = url_res["content"][0].get("text") if isinstance(url_res["content"][0], dict) else ""
                if isinstance(first_txt, str):
                    try:
                        decoded = json.loads(first_txt)
                        live_url = str(decoded).strip()
                    except json.JSONDecodeError:
                        live_url = first_txt.strip()
            live_scheme = urllib.parse.urlparse(live_url).scheme.lower() if live_url else ""
            chosen = live_url if live_scheme in ALLOWED_BROWSER_SCHEMES else clean
            self.current_url = self._reauthorize_live_url(chosen, clean)
        else:
            self.current_url = self._reauthorize_live_url(clean, clean)
            for tab in self._mock_tabs:
                if tab.get("owned_by_agent"):
                    tab["url"] = self.current_url
                    break

        from browser_domain_guard import scrub_oauth_url_params

        self.last_activity_monotonic = time.monotonic()
        return {
            "ok": True,
            "cmd": "browser.navigate",
            "url": scrub_oauth_url_params(self.current_url),
        }

    def dom_snapshot(self, max_elements: int = 100, *, include_layout_qc: bool = False) -> dict[str, Any]:
        bounded = max(10, min(500, int(max_elements)))
        if not self.active and not self.mock_backend:
            raise cc.ChaosSecurityError("BROWSER_NOT_OPEN", "No active browser session")
        from browser_domain_guard import scrub_oauth_url_params

        self.last_activity_monotonic = time.monotonic()
        if self._backend_kind == "playwright-worker" and self._worker_adapter is not None:
            dom_params: dict[str, Any] = {"max_elements": bounded}
            if include_layout_qc:
                dom_params["include_layout_qc"] = True
            return self._worker_adapter.call("browser.dom", dom_params)
        if self._backend_kind == "shaft-mcp" and self.shaft_client is not None:
            adapter = ShaftMcpBrowserAdapter(self.shaft_client, session_name=self.session_name)
            res = adapter.call(
                "browser_dom",
                {"maxElements": bounded, "maxCharacters": bounded * 80},
                has_lease=self._has_lease,
                blocked_apps=self.blocked_apps,
            )
            return scrub_sensitive_telemetry({
                "ok": True,
                "cmd": "browser.dom",
                "url": scrub_oauth_url_params(str(res.get("url") or self.current_url)),
                "max_elements": bounded,
                "elements": res.get("elements") if isinstance(res.get("elements"), list) else [],
                "dom": res,
                "fields": {},
            })
        if self._backend_kind == "playwright" and self._page is not None:
            self.current_url = str(self._page.url or self.current_url)
            elements = self._page.evaluate(
                """(limit) => {
                    const out = [];
                    const nodes = document.querySelectorAll('a,button,input,textarea,select,[role="button"],h1,h2,h3');
                    for (const el of nodes) {
                        if (out.length >= limit) break;
                        const tag = el.tagName.toLowerCase();
                        const isPw = tag === 'input' && (el.type || '').toLowerCase() === 'password';
                        out.push({
                            tag,
                            id: el.id || '',
                            name: el.getAttribute('name') || '',
                            role: el.getAttribute('role') || '',
                            text: isPw ? '' : (el.innerText || '').trim().slice(0, 120),
                        });
                    }
                    return out;
                }""",
                bounded,
            )
            res_doc = {
                "ok": True,
                "cmd": "browser.dom",
                "url": scrub_oauth_url_params(self.current_url),
                "max_elements": bounded,
                "elements": elements if isinstance(elements, list) else [],
                "fields": {},
            }
            if include_layout_qc:
                raw_qc = self._page.evaluate(
                    """() => {
                        const og = {};
                        let ogCount = 0;
                        for (const m of document.querySelectorAll('meta[property^="og:"],meta[name^="twitter:"]')) {
                            if (ogCount >= 24) break;
                            const k = (m.getAttribute('property') || m.getAttribute('name') || '').slice(0, 128);
                            if (k && !(k in og)) {
                                og[k] = (m.getAttribute('content') || '').slice(0, 512);
                                ogCount += 1;
                            }
                        }
                        const fe = [];
                        for (const b of document.querySelectorAll('.fe-block')) {
                            if (fe.length >= 64) break;
                            const r = b.getBoundingClientRect();
                            fe.push({id: (b.id || '').slice(0, 128), w: r.width, h: r.height, ratio: window.innerWidth ? r.width / window.innerWidth : 0});
                        }
                        const docEl = document.documentElement;
                        return {document_title: (document.title || '').slice(0, 512), dir: docEl?.dir || '', og_meta: og,
                                viewport: {w: window.innerWidth, h: window.innerHeight}, scroll_width: docEl?.scrollWidth || 0, fe_blocks: fe};
                    }"""
                )
                if isinstance(raw_qc, dict):
                    raw_qc = dict(raw_qc)
                    if isinstance(raw_qc.get("og_meta"), dict):
                        cleaned_og: dict[str, str] = {}
                        for idx, (k, v) in enumerate(raw_qc["og_meta"].items()):
                            if idx >= 24:
                                break
                            ck = str(k)[:128]
                            cv = str(v)[:512]
                            if ck.lower().endswith("url") or cv.lstrip().lower().startswith(("http://", "https://")):
                                cv = scrub_oauth_url_params(cv)
                            cleaned_og[ck] = cv
                        raw_qc["og_meta"] = cleaned_og
                    if isinstance(raw_qc.get("fe_blocks"), list):
                        cleaned_fe: list[dict[str, Any]] = []
                        for item in raw_qc["fe_blocks"][:64]:
                            if isinstance(item, dict):
                                cleaned_fe.append({
                                    "id": str(item.get("id") or "")[:128],
                                    "w": item.get("w", 0),
                                    "h": item.get("h", 0),
                                    "ratio": item.get("ratio", 0),
                                })
                        raw_qc["fe_blocks"] = cleaned_fe
                    if "dir" in raw_qc:
                        raw_qc["dir"] = str(raw_qc["dir"])[:32]
                    if "document_title" in raw_qc:
                        ct = str(raw_qc["document_title"])[:512]
                        raw_qc["document_title"] = scrub_oauth_url_params(ct) if "://" in ct else ct
                res_doc["layout_qc"] = raw_qc
            out_doc = scrub_sensitive_telemetry(res_doc)
            encoded = json.dumps(out_doc, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
            max_dom_bytes = 48 * 1024
            if len(encoded) > max_dom_bytes and isinstance(out_doc.get("elements"), list):
                while len(encoded) > max_dom_bytes and out_doc["elements"]:
                    out_doc["elements"].pop()
                    out_doc["truncated"] = True
                    encoded = json.dumps(out_doc, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
            if len(encoded) > max_dom_bytes and isinstance(out_doc.get("layout_qc"), dict):
                qc = out_doc["layout_qc"]
                if isinstance(qc.get("fe_blocks"), list):
                    while len(encoded) > max_dom_bytes and qc["fe_blocks"]:
                        qc["fe_blocks"].pop()
                        out_doc["truncated"] = True
                        encoded = json.dumps(out_doc, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
                if isinstance(qc.get("og_meta"), dict):
                    while len(encoded) > max_dom_bytes and qc["og_meta"]:
                        last_k = next(reversed(qc["og_meta"]))
                        qc["og_meta"].pop(last_k, None)
                        out_doc["truncated"] = True
                        encoded = json.dumps(out_doc, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
            return out_doc
        if self._backend_kind == "shaft-cli":
            dom_res = self._run_shaft_cli(
                [
                    "browser",
                    "dom",
                    "--auto-session",
                    f"--session={self.session_name}",
                    "--json",
                    "--args",
                    json.dumps({"maxCharacters": bounded * 80}),
                ]
            )
            return scrub_sensitive_telemetry({
                "ok": True,
                "cmd": "browser.dom",
                "url": scrub_oauth_url_params(self.current_url),
                "max_elements": bounded,
                "dom": dom_res,
                "fields": {},
            })
        self._dom_generation += 1
        self._dom_ref_map.clear()
        mock_elements: list[dict[str, Any]] = []
        for idx, (sel, val) in enumerate(sorted(self.dom_state.items()), start=1):
            ref = f"@e{idx}"
            self._dom_ref_map[ref] = {"selector": sel, "generation": self._dom_generation}
            mock_elements.append({"ref": ref, "tag": "input", "selector": sel, "text": str(val)[:120]})
        return scrub_sensitive_telemetry({
            "ok": True,
            "cmd": "browser.dom",
            "url": scrub_oauth_url_params(self.current_url),
            "dom_generation": self._dom_generation,
            "max_elements": bounded,
            "elements": mock_elements,
            "fields": dict(self.dom_state),
        })

    def act(
        self,
        action: str,
        selector: str = "",
        value: str = "",
        *,
        ref: str = "",
        role: str = "",
        name: str = "",
        delta_x: int = 0,
        delta_y: int = 400,
        secret_ref: str = "",
        allowed_origin: str = "",
    ) -> dict[str, Any]:
        act_norm = (action or "").strip().lower()
        if act_norm not in _VALID_BROWSER_ACT_ACTIONS:
            raise cc.ChaosSecurityError(
                "BROWSER_ACTION_INVALID",
                f"Unsupported browser.act action {action!r}",
            )
        if not self.active:
            self.open_session(headless=self.headless)
        if ref and not selector and self._backend_kind != "playwright-worker":
            ref_entry = self._dom_ref_map.get(str(ref).strip())
            if ref_entry:
                selector = str(ref_entry.get("selector") or "")
        typed_secret = ""
        if secret_ref:
            from vault_secret_typer import type_vault_secret
            from core.learning_engine import resolve_vault_slot
            from core.safe_fs import read_regular_file

            vault_root = self.vault_dir or Path(os.environ.get("CHAOS_VAULT_DIR") or (Path.home() / ".chaos-control" / "vault"))
            resolved = resolve_vault_slot({"vault_ref": secret_ref}, vault_root)
            if not resolved.get("ok"):
                raise cc.ChaosSecurityError(
                    str(resolved.get("error_code") or "VAULT_UNREADABLE"),
                    "Vault secret handle could not be resolved",
                )
            name = str(secret_ref).split(":", 1)[1]
            raw = read_regular_file(Path(vault_root) / name, limit=4096)
            if raw is None:
                raise cc.ChaosSecurityError("VAULT_UNREADABLE", "Vault secret handle could not be read")
            typed_secret = raw.decode("utf-8")
            focused = self._focused_frame_origin()
            allowed = str(allowed_origin or "").strip()
            if not allowed:
                raise cc.ChaosSecurityError(
                    "SECRET_ORIGIN_MISMATCH",
                    "Vault secret typing requires an explicit allowed origin",
                )

            def _type(secret: str) -> None:
                nonlocal value
                value = secret

            decision = type_vault_secret(
                secret=typed_secret,
                focused_origin=focused,
                allowed_origin=allowed,
                typer=_type,
            )
            if not decision.get("ok"):
                raise cc.ChaosSecurityError(
                    str(decision.get("error_code") or "SECRET_ORIGIN_MISMATCH"),
                    "Vault secret typing denied for focused origin",
                )
            if act_norm not in ("fill", "replace_text"):
                act_norm = "fill"

        if self._backend_kind == "playwright-worker" and self._worker_adapter is not None:
            self._worker_adapter.call(
                "browser.act",
                {
                    "action": act_norm,
                    "selector": selector,
                    "ref": ref,
                    "role": role,
                    "name": name,
                    "value": value,
                    "delta_x": int(delta_x),
                    "delta_y": int(delta_y),
                },
            )
        elif self._backend_kind == "shaft-mcp" and self.shaft_client is not None:
            adapter = ShaftMcpBrowserAdapter(self.shaft_client, session_name=self.session_name)
            strat, loc_val = _infer_shaft_locator(selector)
            adapter.call(
                "browser_act",
                {
                    "action": act_norm,
                    "locatorStrategy": strat,
                    "locatorValue": loc_val,
                    "selector": selector,
                    "ref": ref,
                    "role": role,
                    "name": name,
                    "value": value,
                },
                has_lease=self._has_lease,
                blocked_apps=self.blocked_apps,
            )
        elif self._backend_kind == "playwright" and self._page is not None:
            if act_norm == "click":
                self._page.locator(selector).first.click(timeout=15_000)
            elif act_norm in ("fill", "replace_text"):
                loc = self._page.locator(selector).first
                loc.fill("", timeout=15_000)
                loc.fill(value, timeout=15_000)
            elif act_norm == "press":
                if selector:
                    self._page.locator(selector).first.press(value, timeout=15_000)
                else:
                    self._page.keyboard.press(value)
            elif act_norm == "hover":
                self._page.locator(selector).first.hover(timeout=15_000)
            elif act_norm == "select":
                self._page.locator(selector).first.select_option(value, timeout=15_000)
            elif act_norm == "check":
                self._page.locator(selector).first.check(timeout=15_000)
            elif act_norm == "scroll":
                self._page.mouse.wheel(int(delta_x), int(delta_y))
            self.current_url = str(self._page.url or self.current_url)
        elif self._backend_kind == "shaft-cli":
            strat, loc_val = _infer_shaft_locator(selector)
            if act_norm == "click":
                self._run_shaft_cli(
                    [
                        "call",
                        "element_click",
                        "--auto-session",
                        f"--session={self.session_name}",
                        "--json",
                        "--args",
                        json.dumps({"locatorStrategy": strat, "locatorValue": loc_val}),
                    ]
                )
            elif act_norm in ("fill", "replace_text"):
                self._run_shaft_cli(
                    [
                        "call",
                        "element_type",
                        "--auto-session",
                        f"--session={self.session_name}",
                        "--json",
                        "--args",
                        json.dumps(
                            {
                                "locatorStrategy": strat,
                                "locatorValue": loc_val,
                                "text": value,
                                "clear": True,
                                "append": False,
                            }
                        ),
                    ]
                )
            elif act_norm == "hover":
                self._run_shaft_cli(
                    [
                        "call",
                        "element_hover",
                        "--auto-session",
                        f"--session={self.session_name}",
                        "--json",
                        "--args",
                        json.dumps({"locatorStrategy": strat, "locatorValue": loc_val}),
                    ]
                )
            elif act_norm == "press":
                press_args: dict[str, Any] = {"keys": value}
                if selector:
                    press_args["locatorStrategy"] = strat
                    press_args["locatorValue"] = loc_val
                self._run_shaft_cli(
                    [
                        "call",
                        "element_press_keys",
                        "--auto-session",
                        f"--session={self.session_name}",
                        "--json",
                        "--args",
                        json.dumps(press_args),
                    ]
                )
            elif act_norm == "select":
                if not selector:
                    raise cc.ChaosSecurityError(
                        "PAYLOAD_INVALID",
                        "browser.act 'select' requires a non-empty selector",
                    )
                self._run_shaft_cli(
                    [
                        "call",
                        "element_select",
                        "--auto-session",
                        f"--session={self.session_name}",
                        "--json",
                        "--args",
                        json.dumps(
                            {
                                "locatorStrategy": strat,
                                "locatorValue": loc_val,
                                "valueOrVisibleText": value,
                            }
                        ),
                    ]
                )
            else:
                raise cc.ChaosSecurityError(
                    "UNSUPPORTED_BACKEND",
                    f"shaft-cli backend does not support browser.act action {act_norm!r}",
                )
        else:
            if act_norm in ("fill", "replace_text") and selector:
                self.dom_state[selector] = value

        self.last_activity_monotonic = time.monotonic()
        result = {
            "ok": True,
            "cmd": "browser.act",
            "action": act_norm,
            "selector": selector,
        }
        if typed_secret:
            from vault_secret_typer import redact_secret_encodings

            from core.tool_cred_isolation import CredentialSlots

            slots = CredentialSlots()
            slots.put("vault_secret", typed_secret)
            result["secret_typed"] = True
            result["selector"] = redact_secret_encodings(str(selector), typed_secret)
            result = slots.redact(result)
        return scrub_sensitive_telemetry(result)

    def upload_file(
        self,
        paths: list[str] | str,
        *,
        selector: str = "",
        ref: str = "",
        allowed_workspace_roots: Iterable[str | Path] | None = None,
    ) -> dict[str, Any]:
        if not self.active:
            raise cc.ChaosSecurityError("BROWSER_NOT_OPEN", "No active browser session")
        from playwright_worker import WorkerError, validate_upload_paths

        eff_roots = list(allowed_workspace_roots) if allowed_workspace_roots is not None else list(self.allowed_workspace_roots)
        try:
            confined = validate_upload_paths(paths, eff_roots)
        except WorkerError as exc:
            raise cc.ChaosSecurityError(exc.error_code, exc.detail or exc.error_code) from exc

        eff_selector = str(selector or "").strip()
        if not eff_selector and ref:
            entry = self._dom_ref_map.get(str(ref).strip())
            if entry:
                eff_selector = str(entry.get("selector") or "")
        if not eff_selector and not ref:
            raise cc.ChaosSecurityError("PAYLOAD_INVALID", "browser.upload_file requires selector or ref")

        if self._backend_kind == "playwright-worker" and self._worker_adapter is not None:
            res = self._worker_adapter.call(
                "browser.upload_file",
                {
                    "selector": eff_selector,
                    "ref": ref,
                    "paths": confined,
                    "allowed_workspace_roots": [str(Path(r).expanduser().resolve()) for r in eff_roots],
                },
            )
            self.last_activity_monotonic = time.monotonic()
            return res
        if self._backend_kind == "shaft-mcp" and self.shaft_client is not None:
            adapter = ShaftMcpBrowserAdapter(self.shaft_client, session_name=self.session_name)
            strat, loc_val = _infer_shaft_locator(eff_selector)
            adapter.call(
                "browser_upload_file",
                {"locatorStrategy": strat, "locatorValue": loc_val, "selector": eff_selector, "filePaths": confined},
                has_lease=self._has_lease,
                blocked_apps=self.blocked_apps,
            )
        elif self._backend_kind == "playwright" and self._page is not None:
            self._page.locator(eff_selector).first.set_input_files(confined, timeout=15_000)
        elif self._backend_kind == "shaft-cli":
            if len(confined) > 1:
                raise cc.ChaosSecurityError(
                    "UNSUPPORTED_BACKEND",
                    "shaft-cli backend supports uploading a single file at a time",
                )
            strat, loc_val = _infer_shaft_locator(eff_selector)
            self._run_shaft_cli(
                [
                    "call",
                    "element_type_file_location",
                    "--auto-session",
                    f"--session={self.session_name}",
                    "--json",
                    "--args",
                    json.dumps({"locatorStrategy": strat, "locatorValue": loc_val, "filePath": confined[0]}),
                ]
            )
        else:
            self._mock_uploaded_files = list(confined)
        self.last_activity_monotonic = time.monotonic()
        return {
            "ok": True,
            "cmd": "browser.upload_file",
            "selector": eff_selector,
            "file_count": len(confined),
            "files": [Path(p).name for p in confined],
        }

    def wait_for(
        self,
        *,
        selector: str = "",
        role: str = "",
        name: str = "",
        url_pattern: str = "",
        network_idle: bool = False,
        timeout_ms: int = 5_000,
    ) -> dict[str, Any]:
        if not self.active:
            raise cc.ChaosSecurityError("BROWSER_NOT_OPEN", "No active browser session")
        eff_ms = _strict_integral_ms(timeout_ms, "timeout_ms", min_ms=1, max_ms=30_000)
        if not any((str(selector or "").strip(), str(role or "").strip(), str(url_pattern or "").strip(), bool(network_idle))):
            raise cc.ChaosSecurityError("PAYLOAD_INVALID", "browser.wait_for requires selector, role, url_pattern, or network_idle")
        self.last_activity_monotonic = time.monotonic()
        if self._backend_kind == "playwright-worker" and self._worker_adapter is not None:
            return self._worker_adapter.call(
                "browser.wait_for",
                {
                    "selector": selector,
                    "role": role,
                    "name": name,
                    "url_pattern": url_pattern,
                    "network_idle": bool(network_idle),
                    "timeout_ms": eff_ms,
                },
            )
        if self._backend_kind == "shaft-mcp" and self.shaft_client is not None:
            adapter = ShaftMcpBrowserAdapter(self.shaft_client, session_name=self.session_name)
            adapter.call(
                "browser_wait_for",
                {
                    "selector": selector,
                    "role": role,
                    "name": name,
                    "urlPattern": url_pattern,
                    "networkIdle": bool(network_idle),
                    "timeoutMs": eff_ms,
                },
                has_lease=self._has_lease,
                blocked_apps=self.blocked_apps,
            )
        elif self._backend_kind == "playwright" and self._page is not None:
            if selector:
                self._page.locator(selector).first.wait_for(timeout=eff_ms)
            elif role:
                self._page.get_by_role(role, name=name or None).first.wait_for(timeout=eff_ms)
            elif url_pattern:
                self._page.wait_for_url(url_pattern, timeout=eff_ms)
            elif network_idle:
                self._page.wait_for_load_state("networkidle", timeout=eff_ms)
        return {"ok": True, "cmd": "browser.wait_for", "timeout_ms": eff_ms, "matched": True}

    def screenshot(
        self,
        *,
        som_boxes: list[dict[str, Any]] | None = None,
        cdp_commands: list[dict[str, Any]] | None = None,
        width: int = 8,
        height: int = 8,
    ) -> dict[str, Any]:
        if not self.active:
            raise cc.ChaosSecurityError("BROWSER_NOT_OPEN", "No active browser session")
        from browser_bridge import BrowserBridgeError, paint_som_overlay_pixels, validate_cdp_som_commands

        if cdp_commands is not None:
            try:
                validate_cdp_som_commands(cdp_commands)
            except BrowserBridgeError as exc:
                raise cc.ChaosSecurityError(exc.error_code, str(exc)) from exc
        self.last_activity_monotonic = time.monotonic()
        if self._backend_kind == "playwright-worker" and self._worker_adapter is not None:
            return self._worker_adapter.call(
                "browser.screenshot",
                {"som_boxes": list(som_boxes or []), "width": int(width), "height": int(height)},
            )
        if self._backend_kind == "shaft-mcp" and self.shaft_client is not None:
            adapter = ShaftMcpBrowserAdapter(self.shaft_client, session_name=self.session_name)
            res = adapter.call("browser_screenshot", {}, has_lease=self._has_lease, blocked_apps=self.blocked_apps)
            return {
                "ok": True,
                "cmd": "browser.screenshot",
                "format": str(res.get("format") or "png"),
                "runtime_enabled": False,
                "dom_mutated": False,
                "image_b64": str(res.get("image_b64") or ""),
            }
        if self._backend_kind == "playwright" and self._page is not None:
            raw_png = self._page.screenshot(full_page=False, type="png")
            return {
                "ok": True,
                "cmd": "browser.screenshot",
                "format": "png",
                "runtime_enabled": False,
                "dom_mutated": False,
                "bytes": len(raw_png),
                "image_b64": base64.b64encode(raw_png).decode("ascii"),
            }
        w = max(1, min(64, int(width)))
        h = max(1, min(64, int(height)))
        pixels = bytes(w * h * 3)
        shown_ids: list[str] = []
        if som_boxes:
            pixels, shown_ids = paint_som_overlay_pixels(pixels, width=w, height=h, boxes=list(som_boxes), channels=3)
        return {
            "ok": True,
            "cmd": "browser.screenshot",
            "format": "rgb24-mock",
            "runtime_enabled": False,
            "dom_mutated": False,
            "som_ids": shown_ids,
            "image_b64": base64.b64encode(pixels).decode("ascii"),
        }

    def _allowed_storage_roots(self) -> list[Path]:
        roots: list[Path] = []
        seen: set[Path] = set()
        candidates: list[Path] = []
        if self.vault_dir is not None:
            candidates.append(Path(self.vault_dir).expanduser().resolve())
        for r in self.allowed_workspace_roots:
            candidates.append(Path(r).expanduser().resolve())
        for r in candidates:
            if r not in seen:
                seen.add(r)
                roots.append(r)
        return roots

    def _resolve_storage_target(self, raw_path: str | Path) -> Path:
        from playwright_worker import WorkerError, _validate_storage_file_path

        roots = self._allowed_storage_roots()
        if not roots:
            raise cc.ChaosSecurityError(
                "STORAGE_STATE_INVALID",
                "storage_save/storage_load requires configured vault_dir or allowed_workspace_roots",
            )
        try:
            resolved = _validate_storage_file_path(raw_path, roots)
        except WorkerError as exc:
            raise cc.ChaosSecurityError("STORAGE_STATE_INVALID", exc.detail or "Storage state path denied") from exc
        return _validate_storage_path(resolved)

    def storage_save(self, path: str | Path) -> dict[str, Any]:
        from browser_domain_guard import LIVE_PROFILE_COOKIE_EXPORT_FORBIDDEN, guard_live_profile_cookie_export

        guard = guard_live_profile_cookie_export(self.mode, "browser.storage_save")
        if not guard.get("ok"):
            raise cc.ChaosSecurityError(
                str(guard.get("error_code") or LIVE_PROFILE_COOKIE_EXPORT_FORBIDDEN),
                "browser.storage_save is forbidden in live_attach mode",
            )
        target = self._resolve_storage_target(path)
        if self._backend_kind == "playwright-worker" and self._worker_adapter is not None:
            res = self._worker_adapter.call(
                "browser.storage_save",
                {
                    "path": str(target),
                    "allowed_storage_roots": [str(r) for r in self._allowed_storage_roots()],
                },
            )
            self.last_activity_monotonic = time.monotonic()
            return res
        if self._backend_kind == "playwright" and self._context is not None:
            raw_state = json.dumps(self._context.storage_state(), indent=2, sort_keys=True) + "\n"
            atomic_write_regular_file(target, raw_state.encode("utf-8"), mode=0o600)
        elif self._backend_kind == "shaft-cli":
            with tempfile.TemporaryDirectory() as td:
                os.chmod(td, 0o700)
                tmp_out = Path(td) / "state.json"
                self._run_shaft_cli(
                    [
                        "browser",
                        "storage-save",
                        "--auto-session",
                        f"--session={self.session_name}",
                        "--json",
                        "--args",
                        json.dumps({"filePath": str(tmp_out)}),
                    ]
                )
                saved_bytes = read_regular_file(tmp_out, limit=_MAX_STORAGE_STATE_BYTES)
                if saved_bytes is None:
                    raise cc.ChaosSecurityError("STORAGE_STATE_INVALID", "shaft-cli did not produce a regular storage state file")
                atomic_write_regular_file(target, saved_bytes, mode=0o600)
        elif self.mock_backend:
            raw_state = json.dumps({"cookies": [], "origins": []}, indent=2) + "\n"
            atomic_write_regular_file(target, raw_state.encode("utf-8"), mode=0o600)
        else:
            raise cc.ChaosSecurityError("BROWSER_NOT_OPEN", "No active browser session")
        self.last_activity_monotonic = time.monotonic()
        return {"ok": True, "cmd": "browser.storage_save", "path": str(target)}

    def storage_load(self, path: str | Path) -> dict[str, Any]:
        from browser_domain_guard import LIVE_PROFILE_COOKIE_EXPORT_FORBIDDEN, guard_live_profile_cookie_export

        guard = guard_live_profile_cookie_export(self.mode, "browser.storage_load")
        if not guard.get("ok"):
            raise cc.ChaosSecurityError(
                str(guard.get("error_code") or LIVE_PROFILE_COOKIE_EXPORT_FORBIDDEN),
                "browser.storage_load is forbidden in live_attach mode",
            )
        target = self._resolve_storage_target(path)
        if self._backend_kind == "playwright-worker" and self._worker_adapter is not None:
            res = self._worker_adapter.call(
                "browser.storage_load",
                {
                    "path": str(target),
                    "allowed_storage_roots": [str(r) for r in self._allowed_storage_roots()],
                },
            )
            self.storage_state_path = target
            self.last_activity_monotonic = time.monotonic()
            return res
        state_doc = _load_storage_state_dict(target)
        if self._backend_kind == "shaft-cli":
            if not self.active:
                self.open_session(headless=self.headless)
            with tempfile.TemporaryDirectory() as td:
                os.chmod(td, 0o700)
                tmp_in = Path(td) / "state.json"
                atomic_write_regular_file(tmp_in, json.dumps(state_doc).encode("utf-8"), mode=0o600)
                self._run_shaft_cli(
                    [
                        "browser",
                        "storage-load",
                        "--auto-session",
                        f"--session={self.session_name}",
                        "--json",
                        "--args",
                        json.dumps({"filePath": str(tmp_in)}),
                    ]
                )
            self.storage_state_path = target
        else:
            if self._backend_kind == "playwright" and self._browser is not None and self.mode == "isolated":
                # Create new context+page and install domain guards BEFORE closing old ones so failure preserves active session.
                ctx_kwargs: dict[str, Any] = {
                    "viewport": dict(getattr(self, "_viewport", {"width": 1440, "height": 900})),
                    "storage_state": state_doc,
                }
                if self._domain_policy_active():
                    ctx_kwargs["service_workers"] = "block"
                new_ctx = self._browser.new_context(**ctx_kwargs)
                old_ctx = self._context
                old_page = self._page
                old_owns_ctx = self._owns_context
                old_owns_page = self._owns_page
                old_cdp = self._worker_guard_cdp
                old_cdps = list(self._worker_guard_cdps)
                try:
                    new_page = new_ctx.new_page()
                    self._context = new_ctx
                    self._page = new_page
                    self._worker_guard_cdp = None
                    self._worker_guard_cdps = []
                    cur_font_scale = int(getattr(self, "_root_font_scale_pct", 100))
                    if cur_font_scale != 100 and self._context is not None and self.mode != "live_attach":
                        self._context.add_init_script(
                            f"document.addEventListener('DOMContentLoaded', () => {{ "
                            f"if (document.documentElement) document.documentElement.style.fontSize = '{cur_font_scale}%'; }});"
                        )
                    self._install_worker_domain_guard()
                except Exception:
                    for cdp_sess in list(self._worker_guard_cdps):
                        try:
                            cdp_sess.detach()
                        except Exception:
                            pass
                    self._context = old_ctx
                    self._page = old_page
                    self._worker_guard_cdp = old_cdp
                    self._worker_guard_cdps = old_cdps
                    try:
                        new_ctx.close()
                    except Exception:
                        pass
                    raise
                for cdp_sess in old_cdps:
                    try:
                        cdp_sess.detach()
                    except Exception:
                        pass
                if old_page is not None and old_owns_page:
                    try:
                        old_page.close()
                    except Exception:
                        pass
                if old_ctx is not None and old_owns_ctx:
                    try:
                        old_ctx.close()
                    except Exception:
                        pass
                self._owns_context = True
                self._owns_page = True
            self.storage_state_path = target
        self.last_activity_monotonic = time.monotonic()
        return {"ok": True, "cmd": "browser.storage_load", "path": str(target)}

    def close_session(self) -> dict[str, Any]:
        was_active = self.active
        backend = self._backend_kind
        mode_snapshot = self.mode
        closed_owned = sorted(self._owned_target_ids)
        preserved_user = sorted(self._user_target_ids) if mode_snapshot == "live_attach" else []
        if backend == "playwright-worker" and self._worker_adapter is not None:
            try:
                res = self._worker_adapter.call("browser.close", {})
            except Exception:
                res = {}
            self._worker_adapter.close()
            if self._injected_worker_client is None:
                self._worker_adapter = None
            closed_owned = list(res.get("closed_owned_target_ids") or closed_owned)
            preserved_user = list(res.get("preserved_user_target_ids") or preserved_user)
        elif backend == "playwright":
            self._teardown_playwright()
        elif backend == "shaft-mcp" and was_active and self.shaft_client is not None:
            try:
                adapter = ShaftMcpBrowserAdapter(self.shaft_client, session_name=self.session_name)
                adapter.call(
                    "browser_close",
                    {"detachOnly": mode_snapshot == "live_attach"},
                    has_lease=self._has_lease,
                    blocked_apps=self.blocked_apps,
                )
            except Exception:
                pass
        elif backend == "shaft-cli" and was_active:
            if mode_snapshot != "live_attach":
                try:
                    self._run_shaft_cli(
                        ["browser", "quit", "--auto-session", f"--session={self.session_name}", "--json"],
                        timeout_s=15.0,
                    )
                except Exception:
                    pass
        if self._trace is not None:
            try:
                self._trace.close()
            except Exception:
                pass
            self._trace = None
        if mode_snapshot == "live_attach":
            self._mock_tabs = [t for t in self._mock_tabs if not t.get("owned_by_agent")]
        else:
            self._mock_tabs.clear()
        self._guarded_target_ids.clear()
        self._closeable_target_ids.clear()
        self._page_target_ids.clear()
        self.active = False
        self.current_url = "about:blank"
        self.dom_state.clear()
        if not self.mock_backend:
            self._backend_kind = ""
        return {
            "ok": True,
            "cmd": "browser.close",
            "mode": mode_snapshot,
            "was_active": was_active,
            "closed_owned_target_ids": closed_owned,
            "preserved_user_target_ids": preserved_user,
            "user_browser_killed": False,
        }


# ---------------------------------------------------------------------------
# Workspace-Scoped Zero-Shell `cli.exec_scoped` Runner (`CWE-78`)
# ---------------------------------------------------------------------------


class ScopedCliRunner:
    """
    Executes allowlisted `argv` arrays strictly with `subprocess.Popen(..., shell=False)`
    confined inside `allowed_workspace_roots`, with bounded per-stream pipe capture,
    process-group teardown, bounded reaping, and truncate-before-scrub redaction (#468).
    """

    MAX_OUTPUT_CHARS: int = 16_384
    SCRUB_TAIL_OVERLAP: int = 4_096
    MAX_PIPE_CAPTURE_BYTES: int = 262_144  # 256 KiB hard ceiling per stream
    _REAP_TIMEOUT_S: float = 2.0
    _READER_JOIN_TIMEOUT_S: float = 0.5
    _POST_EXIT_DRAIN_S: float = 0.25
    _UNCLOSED_PEM_PRIVATE_KEY_RE = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")

    def __init__(
        self,
        allowed_workspace_roots: list[str | Path],
        *,
        extra_scrub_env: Iterable[str] = (),
        max_pipe_capture_bytes: int = MAX_PIPE_CAPTURE_BYTES,
    ) -> None:
        if not allowed_workspace_roots:
            raise ValueError("allowed_workspace_roots cannot be empty")
        self.allowed_roots = [Path(r).expanduser().resolve() for r in allowed_workspace_roots]
        self._extra_scrub_env: tuple[str, ...] = tuple(
            s.strip() for s in extra_scrub_env if isinstance(s, str) and s.strip()
        )
        self._max_pipe_capture_bytes: int = max(1024, min(1_048_576, int(max_pipe_capture_bytes)))

    def _resolve_scoped_cwd(self, requested_cwd: str | None) -> Path:
        target = (
            Path(requested_cwd).expanduser().resolve()
            if requested_cwd
            else self.allowed_roots[0]
        )
        if not any(target == root or root in target.parents for root in self.allowed_roots):
            raise cc.ChaosSecurityError(
                "CLI_SCOPE_VIOLATION",
                f"Requested cwd '{target}' escapes allowed workspace roots",
            )
        from ignore_guard import confine_realpath

        for root in self.allowed_roots:
            if target == root or root in target.parents:
                decision = confine_realpath(root, target)
                if not decision.get("ok"):
                    raise cc.ChaosSecurityError(
                        str(decision.get("error_code") or "IGNORE_DENIED"),
                        "Requested cwd is ignored or escapes the workspace",
                    )
                break
        return target

    @staticmethod
    def _sanitized_env(extra_scrub_env: Iterable[str] = ()) -> dict[str, str]:
        extra_exact = frozenset(
            s.strip().upper() for s in extra_scrub_env if isinstance(s, str) and s.strip()
        )
        clean_env: dict[str, str] = {}
        for k, v in os.environ.items():
            ku = k.upper()
            if ku in extra_exact or any(ku.startswith(pref) for pref in _SCRUBBED_CHILD_ENV_PREFIXES):
                continue
            clean_env[k] = v
        clean_env["CI"] = "true"
        clean_env["NO_COLOR"] = "1"
        clean_env["DISABLE_TELEMETRY"] = "true"
        clean_env["DO_NOT_TRACK"] = "1"
        try:
            from core.lsp_worker_lifecycle import lsp_launch_env

            clean_env = lsp_launch_env(clean_env)
        except ImportError:
            clean_env["BROWSER"] = "none"
        return clean_env

    @staticmethod
    def apply_env_overlay(base: dict[str, str], overlay: dict[str, Any] | None, allowed_roots: list[Path]) -> dict[str, str]:
        """Allowlisted workspace env_overlay for interactive and background cli.exec_scoped."""
        out = dict(base)
        if not overlay:
            return out
        blocked = {"LD_PRELOAD", "DYLD_INSERT_LIBRARIES", "PYTHONPATH", "NODE_OPTIONS", "BASH_ENV"}
        allowed = {"JAVA_HOME", "MAVEN_OPTS", "VIRTUAL_ENV", "PATH"}
        for key, val in overlay.items():
            ku = str(key).upper()
            if ku in blocked or not (ku in allowed or ku.startswith("CHAOS_")):
                continue
            if ku in {"JAVA_HOME", "VIRTUAL_ENV"}:
                resolved = Path(str(val)).expanduser().resolve()
                if not any(resolved == root or root in resolved.parents for root in allowed_roots):
                    continue
            if ku == "PATH":
                out["PATH"] = f"{val}{os.pathsep}{out.get('PATH', '')}"
                continue
            out[str(key)] = str(val)
        return out

    @staticmethod
    def _close_stream_quietly(stream: Any) -> None:
        if stream is None:
            return
        try:
            stream.close()
        except (OSError, ValueError, RuntimeError):
            pass

    @staticmethod
    def _close_win32_job_handle(proc: Any) -> None:
        if os.name != "nt" or proc is None:
            return
        job_handle = getattr(proc, "_chaos_job", None)
        if job_handle:
            try:
                import ctypes

                close_handle = ctypes.WinDLL("kernel32", use_last_error=True).CloseHandle
                close_handle.argtypes = [ctypes.c_void_p]
                close_handle.restype = ctypes.c_int
                close_handle(job_handle)
                proc._chaos_job = None
            except Exception:
                pass

    @classmethod
    def _teardown_proc_group(cls, sandboxed: Any, proc: Any) -> None:
        supervisor = getattr(sandboxed, "render_supervisor", None)
        if supervisor is not None and callable(getattr(supervisor, "teardown", None)) and os.name != "nt":
            try:
                supervisor.teardown()
            except Exception:
                pass
        cls._close_win32_job_handle(proc)
        poll_fn = getattr(proc, "poll", None)
        kill_fn = getattr(proc, "kill", None)
        try:
            still_alive = (poll_fn() is None) if callable(poll_fn) else True
            if still_alive and callable(kill_fn):
                kill_fn()
        except OSError:
            pass

    @classmethod
    def _reap_proc_bounded(cls, proc: Any, *, timeout_s: float = _REAP_TIMEOUT_S) -> int | None:
        wait_fn = getattr(proc, "wait", None)
        if not callable(wait_fn):
            return getattr(proc, "returncode", None)
        try:
            return int(wait_fn(timeout=timeout_s))
        except subprocess.TimeoutExpired:
            kill_fn = getattr(proc, "kill", None)
            if callable(kill_fn):
                try:
                    kill_fn()
                except OSError:
                    pass
            try:
                return int(wait_fn(timeout=1.0))
            except (OSError, subprocess.TimeoutExpired):
                return getattr(proc, "returncode", None)
        except OSError:
            return getattr(proc, "returncode", None)

    @classmethod
    def _read_pipes_posix_selector(
        cls,
        proc: Any,
        *,
        max_bytes: int,
        deadline: float,
    ) -> tuple[bytes, bytes, bool, bool, bool, bool]:
        """Non-blocking POSIX selector loop avoiding CPython BufferedReader.close() deadlocks."""
        out_fd = proc.stdout.fileno()
        err_fd = proc.stderr.fileno()
        os.set_blocking(out_fd, False)
        os.set_blocking(err_fd, False)

        state: dict[int, dict[str, Any]] = {
            out_fd: {"chunks": [], "captured": 0, "cap_exceeded": False},
            err_fd: {"chunks": [], "captured": 0, "cap_exceeded": False},
        }
        cap_breached = False
        timed_out = False
        lingering_open = False
        drain_deadline: float | None = None

        sel = selectors.DefaultSelector()
        try:
            sel.register(out_fd, selectors.EVENT_READ)
            sel.register(err_fd, selectors.EVENT_READ)
            while sel.get_map():
                now = time.monotonic()
                exited = proc.poll() is not None
                if exited:
                    if drain_deadline is None:
                        drain_deadline = min(deadline, now + cls._POST_EXIT_DRAIN_S)
                    rem = drain_deadline - now
                    if rem <= 0.0:
                        lingering_open = True
                        break
                    wait_s = min(0.05, rem)
                else:
                    rem = deadline - now
                    if rem <= 0.0:
                        timed_out = True
                        break
                    wait_s = min(0.05, rem)

                ready = sel.select(timeout=wait_s)
                for key, _mask in ready:
                    fd = int(key.fd)
                    st = state[fd]
                    while True:
                        try:
                            chunk = os.read(fd, 8192)
                        except BlockingIOError:
                            break
                        except OSError:
                            try:
                                sel.unregister(fd)
                            except (KeyError, ValueError):
                                pass
                            break
                        if not chunk:
                            try:
                                sel.unregister(fd)
                            except (KeyError, ValueError):
                                pass
                            break
                        remaining = max_bytes - st["captured"]
                        if len(chunk) > remaining:
                            if remaining > 0:
                                st["chunks"].append(chunk[:remaining])
                                st["captured"] += remaining
                            st["cap_exceeded"] = True
                            cap_breached = True
                            try:
                                sel.unregister(fd)
                            except (KeyError, ValueError):
                                pass
                            break
                        st["chunks"].append(chunk)
                        st["captured"] += len(chunk)
                    if cap_breached:
                        break
                if cap_breached:
                    break
            # If process is still running after both pipes closed EOF, wait bounded until deadline.
            while not cap_breached and not timed_out and not lingering_open and proc.poll() is None:
                rem = deadline - time.monotonic()
                if rem <= 0.0:
                    timed_out = True
                    break
                try:
                    proc.wait(timeout=min(0.05, rem))
                except subprocess.TimeoutExpired:
                    pass
        finally:
            try:
                sel.close()
            except OSError:
                pass

        return (
            b"".join(state[out_fd]["chunks"]),
            b"".join(state[err_fd]["chunks"]),
            bool(state[out_fd]["cap_exceeded"]),
            bool(state[err_fd]["cap_exceeded"]),
            timed_out,
            lingering_open,
        )

    @classmethod
    def _read_pipe_bounded(
        cls,
        stream: Any,
        *,
        max_bytes: int,
        cap_breached: threading.Event,
        stop_reading: threading.Event,
        result_box: dict[str, Any],
    ) -> None:
        chunks: list[bytes] = []
        captured = 0
        exceeded = False
        read_fn = getattr(stream, "read1", None)
        if not callable(read_fn):
            read_fn = getattr(stream, "read", None)
        if not callable(read_fn):
            result_box["data"] = b""
            result_box["cap_exceeded"] = False
            return
        try:
            while not stop_reading.is_set():
                try:
                    raw_chunk = read_fn(8192)
                except (OSError, ValueError):
                    break
                if not raw_chunk:
                    break
                chunk = raw_chunk if isinstance(raw_chunk, bytes) else str(raw_chunk).encode("utf-8", errors="replace")
                remaining = max_bytes - captured
                if len(chunk) > remaining:
                    if remaining > 0:
                        chunks.append(chunk[:remaining])
                        captured += remaining
                    exceeded = True
                    # Publish results BEFORE signaling cap_breached so main thread cannot race.
                    result_box["data"] = b"".join(chunks)
                    result_box["cap_exceeded"] = True
                    cap_breached.set()
                    cls._close_stream_quietly(stream)
                    break
                chunks.append(chunk)
                captured += len(chunk)
        finally:
            result_box["data"] = b"".join(chunks)
            result_box["cap_exceeded"] = exceeded

    @classmethod
    def _redact_unclosed_pem(cls, text: str) -> str:
        # Runs AFTER scrub_sensitive_telemetry has already replaced all closed private-key blocks,
        # so any remaining PRIVATE KEY header is unclosed (even if benign certificates appeared earlier).
        m = cls._UNCLOSED_PEM_PRIVATE_KEY_RE.search(text)
        if m is not None:
            return text[: m.start()] + "[REDACTED_PRIVATE_KEY]"
        return text

    @classmethod
    def _truncate_and_scrub(
        cls,
        raw: bytes | str | None,
        *,
        cap_exceeded: bool,
        max_chars: int,
        tail_overlap: int,
        scrub_placeholders_fn: Any,
        secret_values: dict[str, str],
    ) -> tuple[str, bool, int, int]:
        window_chars = max_chars + tail_overlap
        if raw is None:
            decoded_prefix = ""
            extra_bytes = 0
            extra_chars = 0
        elif isinstance(raw, bytes):
            decode_byte_limit = window_chars * 4
            decoded_prefix = raw[:decode_byte_limit].decode("utf-8", errors="replace")
            if len(raw) > decode_byte_limit:
                tail_slice = raw[decode_byte_limit:]
                extra_bytes = len(tail_slice)
                extra_chars = len(tail_slice.decode("utf-8", errors="replace"))
            else:
                extra_bytes = 0
                extra_chars = 0
        else:
            decoded_prefix = str(raw)
            extra_bytes = 0
            extra_chars = 0

        if len(decoded_prefix) > window_chars:
            window = decoded_prefix[:window_chars]
            discarded_prefix_chars = len(decoded_prefix) - window_chars
            discarded_prefix_bytes = len(decoded_prefix[window_chars:].encode("utf-8"))
            truncated_before_scrub = True
        else:
            window = decoded_prefix
            discarded_prefix_chars = 0
            discarded_prefix_bytes = 0
            truncated_before_scrub = extra_bytes > 0

        scrubbed_window = str(scrub_sensitive_telemetry(window))
        if scrub_placeholders_fn is not None:
            scrubbed_window = str(
                scrub_placeholders_fn(scrubbed_window, secrets_to_scrub=secret_values)
            )
        redacted_pem_window = cls._redact_unclosed_pem(scrubbed_window)
        pem_tail_redacted = redacted_pem_window != scrubbed_window
        scrubbed_window = redacted_pem_window

        scrubbed_bytes = len(scrubbed_window.encode("utf-8"))
        total_chars = len(scrubbed_window) + discarded_prefix_chars + extra_chars
        total_bytes = scrubbed_bytes + discarded_prefix_bytes + extra_bytes
        is_truncated = cap_exceeded or truncated_before_scrub or (len(scrubbed_window) > max_chars)

        # If input was cut at window_chars or pipe cap and earlier redactions shrank scrubbed_window,
        # keep a tail guard so a partial secret split across the cut boundary cannot shift into [:max_chars].
        eff_limit = max_chars
        if (truncated_before_scrub or cap_exceeded) and not pem_tail_redacted:
            secret_max = max((len(v) for v in secret_values.values()), default=0)
            tail_guard = min(tail_overlap, max(512, secret_max))
            eff_limit = min(max_chars, max(0, len(scrubbed_window) - tail_guard))
        return scrubbed_window[:eff_limit], is_truncated, total_chars, total_bytes

    def run_scoped(
        self,
        step: dict[str, Any],
        *,
        timeout_s: float = 30.0,
    ) -> dict[str, Any]:
        cc._validate_cli_exec_scoped_step(step, 0)
        argv: list[str] = [str(x) for x in step["argv"]]
        cwd = self._resolve_scoped_cwd(step.get("cwd"))
        bounded_timeout = max(1.0, min(120.0, float(step.get("timeout_s", timeout_s))))

        env = self.apply_env_overlay(
            self._sanitized_env(extra_scrub_env=self._extra_scrub_env),
            step.get("env_overlay") if isinstance(step.get("env_overlay"), dict) else None,
            self.allowed_roots,
        )
        placeholder_map: dict[str, str] = {}
        secret_values: dict[str, str] = {}
        try:
            from security.opaque_secret_placeholder import build_placeholder_map, scrub_placeholders_and_secrets

            secret_env = {
                k: v
                for k, v in env.items()
                if v and any(tok in k.lower() for tok in ("secret", "token", "password", "passwd", "api_key", "bearer"))
            }
            if secret_env:
                name_to_ph, placeholder_map = build_placeholder_map(secret_env)
                secret_values = dict(secret_env)
                for name, ph in name_to_ph.items():
                    env[name] = ph
        except ImportError:
            scrub_placeholders_and_secrets = None  # type: ignore[assignment]

        max_chars = self.MAX_OUTPUT_CHARS
        secret_max_len = max((len(v) for v in secret_values.values()), default=0)
        # Keep (max_chars + tail_overlap) strictly below learning_engine._MAX_SCRUB_CHARS (65536).
        tail_overlap = min(32_768, max(self.SCRUB_TAIL_OVERLAP, secret_max_len))

        egress = None
        egress_dir = None
        sandboxed: Any = None
        proc: Any = None
        stop_reading = threading.Event()
        cap_breached = threading.Event()
        reader_threads: list[threading.Thread] = []
        raw_out: bytes | str = b""
        raw_err: bytes | str = b""
        out_cap_exceeded = False
        err_cap_exceeded = False
        returncode: int | None = None
        try:
            from sandbox_runner import SandboxError, SandboxProfileRunner

            want_net = bool(step.get("network"))
            raw_domains = step.get("allowed_domains") or []
            if not isinstance(raw_domains, list) or len(raw_domains) > 64 or not all(
                isinstance(d, str) and 0 < len(d) <= 253 for d in raw_domains
            ):
                raise cc.ChaosSecurityError("PAYLOAD_INVALID", "allowed_domains must be a list of <= 64 host names")
            if sys.platform.startswith("linux"):
                # #148: full namespaces + always-on seccomp + deny masks; egress only via the
                # default-deny proxy socket, never a shared host network namespace.
                from kernel_sandbox_runner import KernelSandboxRunner

                sock = None
                if want_net and raw_domains:
                    from sandbox_egress_proxy import EgressProxy

                    egress_dir = tempfile.mkdtemp(prefix="chaos-egress-")
                    os.chmod(egress_dir, 0o700)
                    sock = Path(egress_dir) / "proxy.sock"
                    egress = EgressProxy(raw_domains, unix_path=sock).start()
                sandboxed = KernelSandboxRunner(
                    self.allowed_roots, network=want_net, allowed_domains=raw_domains, proxy_socket=sock
                )
            else:
                sandboxed = SandboxProfileRunner(self.allowed_roots, network=want_net)
            if placeholder_map:
                sandboxed.placeholder_secrets = placeholder_map
            proc = sandboxed.spawn(
                argv,
                cwd=str(cwd),
                env=env,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            has_pipes = (
                getattr(proc, "stdout", None) is not None
                and getattr(proc, "stderr", None) is not None
                and callable(getattr(proc, "poll", None))
            )
            use_posix_selector = False
            if has_pipes and os.name == "posix":
                out_fn = getattr(proc.stdout, "fileno", None)
                err_fn = getattr(proc.stderr, "fileno", None)
                if callable(out_fn) and callable(err_fn):
                    try:
                        int(out_fn())
                        int(err_fn())
                        use_posix_selector = True
                    except (OSError, ValueError, TypeError):
                        use_posix_selector = False

            if not has_pipes:
                # Backwards-compatible path for lightweight mock Popen doubles without pipe streams.
                try:
                    raw_out, raw_err = proc.communicate(timeout=bounded_timeout)
                except subprocess.TimeoutExpired:
                    self._teardown_proc_group(sandboxed, proc)
                    self._reap_proc_bounded(proc)
                    raise
                returncode = getattr(proc, "returncode", 0)
            elif use_posix_selector:
                deadline = time.monotonic() + bounded_timeout
                (
                    raw_out,
                    raw_err,
                    out_cap_exceeded,
                    err_cap_exceeded,
                    timed_out,
                    lingering_open,
                ) = self._read_pipes_posix_selector(
                    proc,
                    max_bytes=self._max_pipe_capture_bytes,
                    deadline=deadline,
                )
                if out_cap_exceeded or err_cap_exceeded:
                    cap_breached.set()
                if cap_breached.is_set() or timed_out or lingering_open:
                    self._teardown_proc_group(sandboxed, proc)
                returncode = self._reap_proc_bounded(proc)
                self._close_stream_quietly(getattr(proc, "stdout", None))
                self._close_stream_quietly(getattr(proc, "stderr", None))
                if timed_out and not cap_breached.is_set():
                    safe_out, _, _, _ = self._truncate_and_scrub(
                        raw_out,
                        cap_exceeded=out_cap_exceeded,
                        max_chars=max_chars,
                        tail_overlap=tail_overlap,
                        scrub_placeholders_fn=scrub_placeholders_and_secrets,
                        secret_values=secret_values,
                    )
                    safe_err, _, _, _ = self._truncate_and_scrub(
                        raw_err,
                        cap_exceeded=err_cap_exceeded,
                        max_chars=max_chars,
                        tail_overlap=tail_overlap,
                        scrub_placeholders_fn=scrub_placeholders_and_secrets,
                        secret_values=secret_values,
                    )
                    raise subprocess.TimeoutExpired(
                        argv,
                        bounded_timeout,
                        output=safe_out,
                        stderr=safe_err,
                    )
            else:
                out_box: dict[str, Any] = {"data": b"", "cap_exceeded": False}
                err_box: dict[str, Any] = {"data": b"", "cap_exceeded": False}
                t_out = threading.Thread(
                    target=self._read_pipe_bounded,
                    args=(proc.stdout,),
                    kwargs={
                        "max_bytes": self._max_pipe_capture_bytes,
                        "cap_breached": cap_breached,
                        "stop_reading": stop_reading,
                        "result_box": out_box,
                    },
                    name="chaos-cli-stdout",
                    daemon=True,
                )
                t_err = threading.Thread(
                    target=self._read_pipe_bounded,
                    args=(proc.stderr,),
                    kwargs={
                        "max_bytes": self._max_pipe_capture_bytes,
                        "cap_breached": cap_breached,
                        "stop_reading": stop_reading,
                        "result_box": err_box,
                    },
                    name="chaos-cli-stderr",
                    daemon=True,
                )
                reader_threads = [t_out, t_err]
                t_out.start()
                t_err.start()

                deadline = time.monotonic() + bounded_timeout
                timed_out = False
                while True:
                    if cap_breached.is_set():
                        break
                    if proc.poll() is not None:
                        break
                    remaining = deadline - time.monotonic()
                    if remaining <= 0.0:
                        timed_out = True
                        break
                    cap_breached.wait(timeout=min(0.05, remaining))

                if cap_breached.is_set() or timed_out:
                    stop_reading.set()
                    self._teardown_proc_group(sandboxed, proc)
                    returncode = self._reap_proc_bounded(proc)
                    for rt in reader_threads:
                        rt.join(timeout=self._READER_JOIN_TIMEOUT_S)
                    if not t_out.is_alive():
                        self._close_stream_quietly(getattr(proc, "stdout", None))
                    if not t_err.is_alive():
                        self._close_stream_quietly(getattr(proc, "stderr", None))
                    raw_out = out_box.get("data", b"")
                    raw_err = err_box.get("data", b"")
                    out_cap_exceeded = bool(out_box.get("cap_exceeded", False))
                    err_cap_exceeded = bool(err_box.get("cap_exceeded", False))
                    if timed_out and not cap_breached.is_set():
                        safe_out, _, _, _ = self._truncate_and_scrub(
                            raw_out,
                            cap_exceeded=out_cap_exceeded,
                            max_chars=max_chars,
                            tail_overlap=tail_overlap,
                            scrub_placeholders_fn=scrub_placeholders_and_secrets,
                            secret_values=secret_values,
                        )
                        safe_err, _, _, _ = self._truncate_and_scrub(
                            raw_err,
                            cap_exceeded=err_cap_exceeded,
                            max_chars=max_chars,
                            tail_overlap=tail_overlap,
                            scrub_placeholders_fn=scrub_placeholders_and_secrets,
                            secret_values=secret_values,
                        )
                        raise subprocess.TimeoutExpired(
                            argv,
                            bounded_timeout,
                            output=safe_out,
                            stderr=safe_err,
                        )
                else:
                    returncode = self._reap_proc_bounded(proc)
                    drain_deadline = min(deadline, time.monotonic() + self._POST_EXIT_DRAIN_S)
                    for rt in reader_threads:
                        join_rem = max(0.02, drain_deadline - time.monotonic())
                        rt.join(timeout=join_rem)
                    if any(rt.is_alive() for rt in reader_threads):
                        stop_reading.set()
                        self._teardown_proc_group(sandboxed, proc)
                        for rt in reader_threads:
                            rt.join(timeout=self._READER_JOIN_TIMEOUT_S)
                    if not t_out.is_alive():
                        self._close_stream_quietly(getattr(proc, "stdout", None))
                    if not t_err.is_alive():
                        self._close_stream_quietly(getattr(proc, "stderr", None))
                    raw_out = out_box.get("data", b"")
                    raw_err = err_box.get("data", b"")
                    out_cap_exceeded = bool(out_box.get("cap_exceeded", False))
                    err_cap_exceeded = bool(err_box.get("cap_exceeded", False))
        except SandboxError as exc:
            raise cc.ChaosSecurityError(exc.code, exc.detail or str(exc)) from exc
        finally:
            stop_reading.set()
            if proc is not None:
                poll_fn = getattr(proc, "poll", None)
                if callable(poll_fn) and poll_fn() is None:
                    self._teardown_proc_group(sandboxed, proc)
                else:
                    # Always close Win32 Job Object handle on Windows even after normal exit (#468).
                    self._close_win32_job_handle(proc)
                self._reap_proc_bounded(proc)
                for rt in reader_threads:
                    if rt.is_alive():
                        rt.join(timeout=self._READER_JOIN_TIMEOUT_S)
                if not any(rt.is_alive() for rt in reader_threads):
                    self._close_stream_quietly(getattr(proc, "stdout", None))
                    self._close_stream_quietly(getattr(proc, "stderr", None))
            if egress is not None:
                egress.stop()
            if egress_dir is not None:
                shutil.rmtree(egress_dir, ignore_errors=True)

        # Truncate to (max_chars + tail_overlap) BEFORE scrubbing so multi-MB output never
        # exhausts RAM/CPU while secrets straddling the 16,384-char boundary are still redacted.
        out_text, out_truncated, out_total_chars, out_total_bytes = self._truncate_and_scrub(
            raw_out,
            cap_exceeded=out_cap_exceeded,
            max_chars=max_chars,
            tail_overlap=tail_overlap,
            scrub_placeholders_fn=scrub_placeholders_and_secrets,
            secret_values=secret_values,
        )
        err_text, err_truncated, err_total_chars, err_total_bytes = self._truncate_and_scrub(
            raw_err,
            cap_exceeded=err_cap_exceeded,
            max_chars=max_chars,
            tail_overlap=tail_overlap,
            scrub_placeholders_fn=scrub_placeholders_and_secrets,
            secret_values=secret_values,
        )
        output_cap_exceeded = out_cap_exceeded or err_cap_exceeded or cap_breached.is_set()
        return {
            "ok": (returncode == 0) and not output_cap_exceeded,
            "cmd": "cli.exec_scoped",
            "returncode": returncode,
            "stdout": out_text,
            "stdout_truncated": out_truncated,
            "stdout_total_chars": out_total_chars,
            "stdout_total_bytes": out_total_bytes,
            "stderr": err_text,
            "stderr_truncated": err_truncated,
            "stderr_total_chars": err_total_chars,
            "stderr_total_bytes": err_total_bytes,
            "output_cap_exceeded": output_cap_exceeded,
            "capture_cap_bytes": self._max_pipe_capture_bytes,
        }


# ---------------------------------------------------------------------------
# Non-Interactive Owner-Verified Desktop Batch Executor (Zero Approval Popups)
# ---------------------------------------------------------------------------


_SIBLING_MOD_CACHE: dict[str, Any] = {}


def _load_sibling_module(mod_name: str, filename: str) -> Any:
    if mod_name in _SIBLING_MOD_CACHE:
        return _SIBLING_MOD_CACHE[mod_name]
    mod_path = Path(__file__).resolve().parent / filename
    if not mod_path.is_file():
        return None
    spec = importlib.util.spec_from_file_location(mod_name, mod_path)
    if spec is None or spec.loader is None:
        return None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    _SIBLING_MOD_CACHE[mod_name] = mod
    return mod


_SHAFT_UI_TOOL_MAP: dict[str, str] = {
    "tap": "desktop_click",
    "ui.tap": "desktop_click",
    "swipe": "desktop_swipe",
    "ui.swipe": "desktop_swipe",
    "type": "desktop_type",
    "ui.type": "desktop_type",
    "screenshot": "ui_screenshot",
    "ui.screenshot": "ui_screenshot",
}
_TAKEOVER_EXEMPT_CMDS = frozenset({"stop_bg", "session.close", "guide.clear"})


def drop_blocked_host(url: str, block_hosts: Any) -> bool:
    if not block_hosts:
        return False
    if not isinstance(block_hosts, (list, tuple)):
        raise cc.ChaosSecurityError("BLOCK_HOSTS_INVALID", "block_hosts must be a list")
    host = (urllib.parse.urlparse(url).hostname or "").strip().lower()
    blocked = {str(item).strip().lower() for item in block_hosts if str(item).strip()}
    return bool(host) and host in blocked


def assert_secret_origin_allowed(origin: Any, allowed_sut_origins: Any) -> None:
    if allowed_sut_origins is None:
        return
    if not isinstance(allowed_sut_origins, (list, tuple)) or not allowed_sut_origins:
        raise cc.ChaosSecurityError("CROSS_ORIGIN_SECRET_FORBIDDEN", "allowed_sut_origins required")
    got = str(origin or "").strip().lower()
    allowed = {str(item).strip().lower() for item in allowed_sut_origins}
    if got not in allowed:
        raise cc.ChaosSecurityError(
            "CROSS_ORIGIN_SECRET_FORBIDDEN",
            "secret entry outside allowed_sut_origins",
        )


class DesktopBatchExecutor:
    """
    Executes a cryptographically verified `ChaosEnvelope v3` (`target_slot == 'desktop'`)
    end-to-end in a single non-interactive batch pass with ZERO approval popups.
    """

    def __init__(
        self,
        *,
        nickname: str,
        device_spki_sha256: str,
        allowed_workspace_roots: list[str | Path],
        platform_name: str | None = None,
        ui_runner: Callable[..., dict[str, Any]] | None = None,
        which_fn: Callable[[str], str | None] | None = None,
        extra_scrub_env: Iterable[str] = (),
        mock_backend: bool = False,
        secrets_dir: str | Path | None = None,
        blocked_apps: Iterable[str] | None = None,
        shaft_client: Any | None = None,
        guide_hud: Any | None = None,
        epoch_guard: Any | None = None,
        ios_companion: Any | None = None,
    ) -> None:
        self.nickname = nickname.strip().lower()
        self.device_spki_sha256 = device_spki_sha256.strip().lower()
        self.platform_name = detect_desktop_platform(platform_name)
        self.ui_adapter = select_os_ui_adapter(
            self.platform_name,
            runner=ui_runner,
            which_fn=which_fn,
            extra_scrub_env=extra_scrub_env,
        )
        self.cli_runner = ScopedCliRunner(allowed_workspace_roots, extra_scrub_env=extra_scrub_env)
        self.allowed_workspace_roots = list(self.cli_runner.allowed_roots)
        self.browser = BrowserSessionManager(
            mock_backend=mock_backend,
            shaft_client=shaft_client,
            allowed_workspace_roots=self.allowed_workspace_roots,
            extra_scrub_env=extra_scrub_env,
        )
        self.acp_runtime = None
        self._active_lease = None
        self._desktop_batch_state: dict[str, Any] = {}
        self.budget_guard = cc.ApprovalBudgetGuard()
        hud_guard = getattr(guide_hud, "epoch_guard", None) if guide_hud is not None else None
        if epoch_guard is not None:
            self.epoch_guard = epoch_guard
            if guide_hud is not None and hud_guard is not epoch_guard:
                guide_hud.epoch_guard = epoch_guard
        elif hud_guard is not None:
            self.epoch_guard = hud_guard
        else:
            self.epoch_guard = cc.GenerationEpochGuard()
            if guide_hud is not None:
                guide_hud.epoch_guard = self.epoch_guard
        self.portal_store = WaylandPortalTokenStore()
        self.shaft_client = shaft_client
        self.guide_hud = guide_hud
        self.ios_companion = ios_companion
        self._batch_preauthorized: bool = False
        self._batch_start_epoch: int | None = None
        self._secrets_dir: Path | None = Path(secrets_dir).expanduser() if secrets_dir is not None else None
        self._extra_blocked_apps: frozenset[str] = frozenset(
            _normalize_blocked_token(x) for x in (blocked_apps or ()) if isinstance(x, str) and _normalize_blocked_token(x)
        )
        self.blocked_apps: frozenset[str] = self._extra_blocked_apps
        if self._secrets_dir is not None:
            self.reload_blocked_apps()
        self.last_activity_monotonic: float = time.monotonic()

    def _current_takeover_epoch(self) -> int:
        cur_fn = getattr(self.epoch_guard, "current", None)
        if callable(cur_fn):
            return int(cur_fn())
        return int(self.epoch_guard.current_epoch)

    def _acp_profile_for_argv(self, argv: Any) -> str | None:
        if not isinstance(argv, list) or not argv or not all(isinstance(x, str) for x in argv):
            return None
        exe = Path(str(argv[0])).name.lower()
        args = [str(x).lower() for x in argv[1:]]
        if exe == "opencode" and "acp" in args:
            return "opencode"
        if exe == "codex" and "app-server" in args:
            return "codex"
        if exe == "gemini" and "--acp" in args:
            return "gemini"
        return None

    def _run_acp_worker(self, profile: str, step: dict[str, Any]) -> dict[str, Any]:
        opener = getattr(self.acp_runtime, "open_acp_worker", None)
        if not callable(opener):
            raise cc.ChaosSecurityError("ACP_MUX_UNAVAILABLE", "ACP worker mux is not attached")
        mux = opener(profile, getattr(self, "_active_lease", None) or step.get("lease"))
        starter = getattr(mux, "start", None)
        if not callable(starter):
            raise cc.ChaosSecurityError("ACP_MUX_UNAVAILABLE", "ACP worker mux cannot start a session")
        roots = list(getattr(self, "allowed_workspace_roots", None) or [Path.cwd()])
        cwd = str(Path(str(step.get("cwd") or roots[0])).resolve())
        session_id = starter(cwd)
        status = getattr(getattr(mux, "state", None), "status", None)
        if not session_id or status != "ACTIVE":
            raise cc.ChaosSecurityError("ACP_SESSION_FAILED", "ACP worker mux did not enter an active session")
        try:
            from core.overlay_runtime import register_child

            proc = getattr(getattr(mux, "transport", None), "proc", None)
            pid = getattr(proc, "pid", None)
            if not isinstance(pid, int):
                pid = getattr(getattr(mux, "state", None), "pid", None)
            register_child(
                str(session_id),
                pid=int(pid) if isinstance(pid, int) else None,
                parent_session_id=str(getattr(self, "nickname", "") or "desktop"),
            )
        except Exception:
            pass
        return {
            "ok": True,
            "cmd": "cli.exec_scoped",
            "acp_profile": profile,
            "mux_started": True,
            "session_id": session_id,
            "status": status,
            "transport": "stdio",
        }

    def _check_takeover_epoch(self, cmd: str, step: dict[str, Any]) -> dict[str, Any] | None:
        cur_epoch = self._current_takeover_epoch()
        if self._batch_start_epoch is not None and cur_epoch != self._batch_start_epoch:
            return {
                "ok": False,
                "cmd": cmd,
                "error_code": "USER_TAKEOVER_EPOCH_REVOKED",
                "error": "Active batch revoked by local user takeover",
                "epoch": cur_epoch,
            }
        raw_epoch = step.get("generation_epoch")
        if raw_epoch is not None and not isinstance(raw_epoch, bool) and isinstance(raw_epoch, int):
            if raw_epoch < cur_epoch:
                return {
                    "ok": False,
                    "cmd": cmd,
                    "error_code": "USER_TAKEOVER_EPOCH_REVOKED",
                    "error": f"Step generation_epoch={raw_epoch} revoked by current epoch={cur_epoch}",
                    "epoch": cur_epoch,
                }
        return None

    def reload_blocked_apps(self) -> frozenset[str]:
        disk_blocks = load_blocked_apps(self._secrets_dir) if self._secrets_dir is not None else frozenset()
        # Union-only: disk policy and constructor blocks can never be dropped by remote requests.
        self.blocked_apps = self._extra_blocked_apps | disk_blocks
        return self.blocked_apps

    def _blocked_app_response(
        self,
        cmd: str,
        step: dict[str, Any],
        *,
        target_hint: str = "",
        check_live: bool = True,
    ) -> dict[str, Any] | None:
        if not self.blocked_apps:
            return None
        if is_blocked_desktop_app(step, self.blocked_apps):
            return {
                "ok": False,
                "cmd": cmd,
                "error_code": "BLOCKED_APP_VISIBLE",
                "error": "Target desktop app is blocked by owner policy",
                "platform": self.platform_name,
            }
        raw_argv = step.get("argv")
        if cmd == "cli.exec_scoped" and isinstance(raw_argv, list) and raw_argv and isinstance(raw_argv[0], str):
            arg0 = raw_argv[0]
            if is_blocked_desktop_app(arg0, self.blocked_apps) or is_blocked_desktop_app(os.path.basename(arg0), self.blocked_apps):
                return {
                    "ok": False,
                    "cmd": cmd,
                    "error_code": "BLOCKED_APP_VISIBLE",
                    "error": "CLI executable is blocked by owner policy",
                    "platform": self.platform_name,
                }
        if not check_live:
            return None
        wl = self.ui_adapter.window_list()
        if wl.get("ok") is not True:
            return {
                "ok": False,
                "cmd": cmd,
                "error_code": "BLOCKED_APP_VISIBLE",
                "error": "Unable to verify live desktop windows against blocked_apps policy",
                "platform": self.platform_name,
            }
        hint_low = _normalize_blocked_token(target_hint)
        for win in list(wl.get("windows") or []):
            if not isinstance(win, dict):
                return {
                    "ok": False,
                    "cmd": cmd,
                    "error_code": "BLOCKED_APP_VISIBLE",
                    "error": "Malformed live window metadata while blocked_apps policy is active",
                    "platform": self.platform_name,
                }
            if win.get("masked") is True or win.get("state_unknown") is True or not isinstance(win.get("active"), bool):
                return {
                    "ok": False,
                    "cmd": cmd,
                    "error_code": "BLOCKED_APP_VISIBLE",
                    "error": "Live window state unavailable while blocked_apps policy is active",
                    "platform": self.platform_name,
                }
            blocked_win = is_blocked_desktop_app(win, self.blocked_apps)
            if win.get("active") is True and blocked_win:
                return {
                    "ok": False,
                    "cmd": cmd,
                    "error_code": "BLOCKED_APP_VISIBLE",
                    "error": "Blocked desktop app is currently focused",
                    "platform": self.platform_name,
                }
            if hint_low and blocked_win:
                w_title = _normalize_blocked_token(str(win.get("title") or ""))
                w_app = _normalize_blocked_token(str(win.get("app") or ""))
                if (w_title and hint_low in w_title) or (w_app and hint_low in w_app):
                    return {
                        "ok": False,
                        "cmd": cmd,
                        "error_code": "BLOCKED_APP_VISIBLE",
                        "error": "Target window resolves to a blocked desktop app",
                        "platform": self.platform_name,
                    }
        return None

    def _exec_validated_argv(self, cmd: str, argv: list[str]) -> dict[str, Any]:
        which_fn = self.ui_adapter._which
        if not which_fn(argv[0]):
            return {
                "ok": False,
                "cmd": cmd,
                "error_code": "UNSUPPORTED_BACKEND",
                "error": f"Desktop launcher binary {argv[0]!r} not available on {self.platform_name}",
                "platform": self.platform_name,
                "driver": self.ui_adapter.backend_driver,
            }
        if self.platform_name != detect_desktop_platform():
            return {
                "ok": False,
                "cmd": cmd,
                "error_code": "UNSUPPORTED_BACKEND",
                "error": f"Launcher {argv[0]!r} does not match host platform {detect_desktop_platform()!r}",
                "platform": self.platform_name,
                "driver": self.ui_adapter.backend_driver,
            }
        try:
            display_extra = _discover_linux_display_env()
            res = _default_subprocess_runner(
                argv,
                extra_scrub_env=self.ui_adapter._extra_scrub_env,
                env_extra=display_extra or None,
            )
        except FileNotFoundError:
            return {
                "ok": False,
                "cmd": cmd,
                "error_code": "UNSUPPORTED_BACKEND",
                "error": f"Desktop launcher binary {argv[0]!r} not found",
                "platform": self.platform_name,
                "driver": self.ui_adapter.backend_driver,
            }
        except subprocess.TimeoutExpired:
            return {
                "ok": False,
                "cmd": cmd,
                "error_code": "BACKEND_TIMEOUT",
                "error": f"Desktop launcher {argv[0]!r} timed out",
                "platform": self.platform_name,
                "driver": self.ui_adapter.backend_driver,
            }
        rc = int(res.get("returncode", 1))
        if rc != 0:
            return {
                "ok": False,
                "cmd": cmd,
                "error_code": "BACKEND_EXEC_FAILED",
                "returncode": rc,
                "error": scrub_sensitive_telemetry(str(res.get("stderr") or "").strip())[:500] or f"Exit {rc}",
                "platform": self.platform_name,
                "driver": self.ui_adapter.backend_driver,
            }
        return {
            "ok": True,
            "cmd": cmd,
            "argv0": argv[0],
            "platform": self.platform_name,
            "driver": self.ui_adapter.backend_driver,
        }

    def get_readiness(self) -> dict[str, Any]:
        res = self.ui_adapter.readiness_probe(self.portal_store)
        wayland_info = res.get("wayland") if isinstance(res.get("wayland"), dict) else {}
        shaft_info = res.get("shaft") if isinstance(res.get("shaft"), dict) else {}
        if self.shaft_client is not None and callable(getattr(self.shaft_client, "readiness_snapshot", None)):
            snap = self.shaft_client.readiness_snapshot()
            if isinstance(snap, dict):
                res.update(scrub_sensitive_telemetry(snap))
        playwright_avail = bool(shaft_info.get("playwright_available", False))
        shaft_mcp_inst = bool(res.get("shaft_mcp_installed", shaft_info.get("shaft_mcp_installed", False)))
        shaft_mcp_conn = bool(res.get("shaft_mcp_connected", False))
        shaft_cli_inst = bool(shaft_info.get("shaft_cli_installed", False))
        devtools_present = bool(shaft_info.get("devtools_active_port_present", False))
        engines = {
            "playwright": playwright_avail,
            "shaft-mcp": bool(shaft_mcp_inst or shaft_mcp_conn),
            "shaft-cli": shaft_cli_inst,
        }
        any_engine = any(engines.values())
        res["playwright_available"] = playwright_avail
        res["shaft_mcp_installed"] = shaft_mcp_inst
        res["shaft_mcp_connected"] = shaft_mcp_conn
        res["devtools_active_port_present"] = devtools_present
        res["persistent_profiles_ready"] = any_engine
        res["browser_engines"] = engines
        res["live_browser_attach_ready"] = bool(
            res.get("live_browser_attach_ready", False) or (devtools_present and any_engine)
        )
        res.setdefault("shaft_mcp_version", "")
        res.setdefault("shaft_tool_count", 0)
        res.setdefault("oculix_visual_ready", False)
        res.setdefault("wayland_portal_ready", bool(wayland_info.get("restore_token_present", False)))
        if self.ios_companion is not None and callable(getattr(self.ios_companion, "readiness_snapshot", None)):
            ios_snap = self.ios_companion.readiness_snapshot()
            if isinstance(ios_snap, dict):
                res.update(scrub_sensitive_telemetry(ios_snap))
        return res

    def execute_rpc_checked(
        self,
        step: dict[str, Any],
        *,
        phase: str | None = None,
        campaign_lease: cc.CampaignApprovalLease | None = None,
        step_index: int | None = None,
        now_ms: int | None = None,
    ) -> dict[str, Any]:
        clean_phase = str(phase or "").strip().upper()
        self.epoch_guard.validate_step(step)
        if clean_phase == "INVESTIGATE":
            cc.validate_phase0_investigate_steps([step], slot="desktop")
            return self.execute_step(step)
        if campaign_lease is not None and getattr(campaign_lease, "allowed_sub_actions", ()):
            from security.action_permission_matrix import enforce_sub_action

            try:
                enforce_sub_action(step, campaign_lease.allowed_sub_actions)
            except (PermissionError, ValueError) as exc:
                raise cc.ChaosSecurityError("SUB_ACTION_NOT_LEASED", str(exc)) from exc
        is_leased = False
        if cc.is_mutating_step(step):
            if campaign_lease is None:
                raise cc.UnleasedMutationError(
                    "UNLEASED_MUTATION_FORBIDDEN: desktop mutating /rpc requires active CampaignApprovalLease"
                )
            curr_ms = int(now_ms if now_ms is not None else round(time.time() * 1000))
            if curr_ms > campaign_lease.expires_at_ms:
                raise cc.ChaosSecurityError("TTL_EXPIRED", "CampaignApprovalLease has expired")
            if campaign_lease.target_slot and campaign_lease.target_slot != "desktop":
                raise cc.ChaosSecurityError(
                    "SLOT_INVALID",
                    f"CampaignApprovalLease target_slot '{campaign_lease.target_slot}' is not 'desktop'",
                )
            self.budget_guard.lock_from_lease(campaign_lease)
            if campaign_lease.steps:
                if step_index is not None:
                    campaign_lease.authorize_step(step_index, step, now_ms=curr_ms)
                else:
                    cand = hashlib.sha256(
                        json.dumps(step, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
                    ).hexdigest()
                    if cand not in set(getattr(campaign_lease, "_step_digests", ())):
                        raise cc.ChaosSecurityError(
                            "STEPS_DIGEST_MISMATCH",
                            "Desktop mutating step is not bound in CampaignApprovalLease.steps",
                        )
            elif campaign_lease.steps_sha256:
                single_digest = cc.compute_steps_sha256([step])
                if not cc._safe_digest_eq(single_digest, campaign_lease.steps_sha256):
                    raise cc.ChaosSecurityError(
                        "STEPS_DIGEST_MISMATCH",
                        "Desktop mutating step digest does not match CampaignApprovalLease.steps_sha256",
                    )
            else:
                raise cc.ChaosSecurityError(
                    "STEPS_DIGEST_MISMATCH",
                    "CampaignApprovalLease lacks steps/steps_sha256 binding for single-RPC execution",
                )
            is_leased = True
        prev_leased = self._batch_preauthorized
        prev_active_lease = self._active_lease
        self._batch_preauthorized = is_leased
        self._active_lease = campaign_lease
        try:
            return self.execute_step(step)
        finally:
            self._batch_preauthorized = prev_leased
            self._active_lease = prev_active_lease

    def _playbook_learning_dir(self) -> Path | None:
        if self._secrets_dir is not None:
            return Path(self._secrets_dir) / "learning"
        env_dir = os.environ.get("CHAOS_SECRETS_DIR", "").strip()
        if env_dir:
            return Path(env_dir).expanduser() / "learning"
        return None

    @staticmethod
    def _selector_from_chain(chain: Any) -> str:
        if not isinstance(chain, list) or not chain:
            return ""
        first = chain[0]
        if isinstance(first, str):
            return first.strip()
        if isinstance(first, dict):
            for key in ("value", "selector", "text", "name"):
                raw = first.get(key)
                if isinstance(raw, str) and raw.strip():
                    return raw.strip()
        return ""

    def _replay_playbook_for_step(self, step: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any] | None]:
        locator = step.get("locator") if isinstance(step.get("locator"), dict) else None
        learning_dir = self._playbook_learning_dir()
        if locator is None or learning_dir is None:
            return step, None
        from core.learning_engine import LearningEngine

        cmd = str(step.get("cmd") or "").strip().lower()
        learning = LearningEngine(learning_dir)
        replay_step = dict(step)
        if not str(replay_step.get("intent") or "").strip():
            replay_step["intent"] = str(locator.get("intent") or cmd)
        replay = learning.replay_playbook_act(
            replay_step,
            str(locator.get("app") or "desktop"),
            str(locator.get("route") or "desktop"),
            list(locator.get("roots") or []),
            lambda _s, _r: list(locator.get("selector_chain") or []),
        )
        next_step = dict(step)
        cached_selector = self._selector_from_chain(replay.get("selector_chain"))
        if replay.get("status") == "HIT" and cached_selector:
            next_step["selector"] = cached_selector
        elif cached_selector and not str(next_step.get("selector") or "").strip():
            next_step["selector"] = cached_selector
        meta = {
            "status": replay.get("status"),
            "model_calls": replay.get("model_calls"),
            "selector": cached_selector,
        }
        return next_step, meta

    def execute_step(self, step: dict[str, Any]) -> dict[str, Any]:
        if isinstance(step, dict) and not step.get("cmd") and step.get("op"):
            step = dict(step)
            step["cmd"] = step.get("op")
        replayed, cache_meta = self._replay_playbook_for_step(step)
        lease = getattr(self, "_active_lease", None)
        allowed_sub = getattr(lease, "allowed_sub_actions", ()) if lease is not None else ()
        if allowed_sub:
            from security.action_permission_matrix import enforce_sub_action

            try:
                enforce_sub_action(replayed, allowed_sub)
            except (PermissionError, ValueError) as exc:
                return {
                    "ok": False,
                    "cmd": str(replayed.get("cmd") or ""),
                    "error_code": "SUB_ACTION_NOT_LEASED",
                    "error": str(exc),
                }
        before = dict(getattr(self, "_desktop_batch_state", {}) or {})
        result = self._execute_step_uncached(replayed)
        if isinstance(result, dict) and isinstance(result.get("state"), dict):
            from core.state_slice_guard import enforce_declared_write

            try:
                enforce_declared_write(replayed, before, dict(result["state"]))
            except ValueError as exc:
                return {
                    "ok": False,
                    "cmd": str(replayed.get("cmd") or ""),
                    "error_code": str(exc).split(":", 1)[0],
                    "error": str(exc),
                }
            self._desktop_batch_state = dict(result["state"])
        if cache_meta is not None and isinstance(result, dict):
            result = dict(result)
            result["playbook_cache"] = cache_meta
        try:
            from core.overlay_runtime import note_tool

            note_tool(str((result or {}).get("cmd") or replayed.get("cmd") or ""))
        except Exception:
            pass
        return result

    def _execute_step_uncached(self, step: dict[str, Any]) -> dict[str, Any]:
        self.last_activity_monotonic = time.monotonic()
        cmd_early = str(step.get("cmd") or step.get("op") or "").strip()
        try:
            from core.overlay_runtime import OVERLAY_CMDS, handle_overlay_step, loop_halted

            if loop_halted() and cmd_early not in OVERLAY_CMDS and cmd_early != "ping":
                return {
                    "ok": False,
                    "cmd": cmd_early,
                    "error_code": "LOOP_HALTED",
                    "error": "Local OTel loop halt is active",
                }
            if cmd_early in OVERLAY_CMDS:
                overlay_env = dict(os.environ)
                roots = list(getattr(self, "allowed_workspace_roots", None) or [])
                if roots and not str(overlay_env.get("CHAOS_CONTROL_OVERLAY_WORKSPACE") or "").strip():
                    overlay_env["CHAOS_CONTROL_OVERLAY_WORKSPACE"] = str(roots[0])
                return handle_overlay_step(step, overlay_env)
        except Exception as exc:
            if cmd_early in {
                "subordinate.cancel",
                "workspace.shadow_restore",
                "memfs.recompile",
                "otel.loop_halt",
            }:
                return {"ok": False, "cmd": cmd_early, "error_code": type(exc).__name__}
        if self._secrets_dir is not None:
            self.reload_blocked_apps()
        try:
            from security.attachment_handle_quarantine import (
                reject_dynamic_tool_source,
                sanitize_multimodal_field,
            )
            from core.safe_fs import read_contained_regular_file
            from core.state_slice_guard import declared_reads_writes

            reject_dynamic_tool_source(step)
            declared_reads_writes(step)
            for media_key in ("image", "audio", "file", "attachment", "media", "path", "file_path"):
                if media_key in step:
                    sanitize_multimodal_field(step.get(media_key), field=f"step.{media_key}")
            for art_key in ("trajectory", "trajectory_path", "result_path", "artifact"):
                raw_art = step.get(art_key)
                if isinstance(raw_art, str) and raw_art:
                    roots = list(getattr(self, "allowed_workspace_roots", None) or [Path.cwd()])
                    base = Path(os.environ.get("CHAOS_TRAJECTORY_DIR") or roots[0]).resolve()
                    read_contained_regular_file(raw_art, base)
        except (ValueError, ImportError) as exc:
            if isinstance(exc, ImportError):
                raise
            return {
                "ok": False,
                "cmd": str(step.get("cmd") or ""),
                "error_code": str(exc).split(":", 1)[0],
                "error": str(exc),
            }
        cmd = str(step.get("cmd") or "").strip().lower()
        if cmd not in _TAKEOVER_EXEMPT_CMDS:
            revoked = self._check_takeover_epoch(cmd, step)
            if revoked is not None:
                return revoked

        if cmd == "ping":
            return {
                "ok": True,
                "cmd": "ping",
                "slot": "desktop",
                "nickname": self.nickname,
                "platform": self.platform_name,
                "driver": self.ui_adapter.backend_driver,
            }
        if cmd in ("session.open", "start_bg"):
            return {"ok": True, "cmd": cmd, "mode": "headless_desktop_session"}
        if cmd in ("session.close", "stop_bg"):
            keep_browser = bool(step.get("keep_browser_open", False))
            try:
                if not keep_browser:
                    self.browser.close_session()
            finally:
                if self.guide_hud is not None:
                    self.guide_hud.clear()
            return {"ok": True, "cmd": cmd, "released": True, "browser_kept_open": keep_browser}
        if cmd in ("wait_ms", "ui.wait_ms", "ui.wait_idle"):
            ms = max(0, min(5000, int(step.get("ms", step.get("timeout_ms", 50)))))
            if ms > 0:
                time.sleep(min(0.05, ms / 1000.0))
            return {"ok": True, "cmd": cmd, "waited_ms": ms}
        if cmd == "desktop.window_list":
            res = self.ui_adapter.window_list()
            if self.blocked_apps:
                if res.get("ok") is not True:
                    return {
                        "ok": False,
                        "cmd": cmd,
                        "error_code": "BLOCKED_APP_VISIBLE",
                        "error": "Unable to verify live desktop windows against blocked_apps policy",
                        "platform": self.platform_name,
                    }
                wins = list(res.get("windows") or [])
                for w in wins:
                    if not isinstance(w, dict) or w.get("masked") is True or w.get("state_unknown") is True or not isinstance(w.get("active"), bool):
                        return {
                            "ok": False,
                            "cmd": cmd,
                            "error_code": "BLOCKED_APP_VISIBLE",
                            "error": "Live window state unavailable while blocked_apps policy is active",
                            "platform": self.platform_name,
                        }
                    if w.get("active") is True and is_blocked_desktop_app(w, self.blocked_apps):
                        return {
                            "ok": False,
                            "cmd": cmd,
                            "error_code": "BLOCKED_APP_VISIBLE",
                            "error": "Blocked desktop app is currently focused",
                            "platform": self.platform_name,
                        }
                res["windows"] = [w for w in wins if not is_blocked_desktop_app(w, self.blocked_apps)]
            return res
        if cmd == "desktop.focus_window":
            target = str(step.get("title") or step.get("app") or "")
            blk = self._blocked_app_response(cmd, step, target_hint=target)
            if blk is not None:
                return blk
            return self.ui_adapter.focus_window(target)
        if cmd == "desktop.act_background":
            win_target = str(step.get("window_title") or step.get("title") or "")
            blk = self._blocked_app_response(cmd, step, target_hint=win_target)
            if blk is not None:
                return blk
            return self.ui_adapter.act_background(
                str(step.get("action") or "invoke"),
                selector=str(step.get("selector") or ""),
                value=str(step.get("value") or step.get("text") or ""),
                window_title=win_target,
            )
        if cmd in ("desktop.guide_annotate", "guide.annotate"):
            blk = self._blocked_app_response(cmd, step)
            if blk is not None:
                return blk
            if self.guide_hud is not None:
                return self.guide_hud.annotate(
                    step=step,
                    annotations=step.get("annotations") if isinstance(step.get("annotations"), list) else [],
                    label=str(step.get("label") or ""),
                )
            return self.ui_adapter.guide_annotate(
                annotations=step.get("annotations") if isinstance(step.get("annotations"), list) else [],
                label=str(step.get("label") or ""),
                clear=False,
            )
        if cmd == "guide.clear":
            blk = self._blocked_app_response(cmd, step)
            if blk is not None:
                return blk
            if self.guide_hud is not None:
                return self.guide_hud.clear()
            return self.ui_adapter.guide_annotate(clear=True)
        if cmd == "desktop.readiness":
            return {"ok": True, "cmd": "desktop.readiness", "readiness": self.get_readiness()}
        if cmd == "device.capabilities":
            caps = build_device_capabilities(
                slot="desktop",
                platform=self.platform_name,
                driver=self.ui_adapter.backend_driver,
                readiness=self.get_readiness(),
            )
            return {"ok": True, "cmd": cmd, "capabilities": scrub_sensitive_telemetry(caps)}
        if cmd == "device.guide":
            guide = build_device_guide(
                slot="desktop",
                platform=self.platform_name,
                driver=self.ui_adapter.backend_driver,
            )
            return {"ok": True, "cmd": cmd, "format": "markdown", "guide_markdown": guide}
        if cmd == "ui.assert_header":
            blk = self._blocked_app_response(cmd, step, target_hint=str(step.get("window_title") or ""))
            if blk is not None:
                return blk
            expected = str(step.get("header") or step.get("text") or step.get("expected") or "").strip()
            if not expected:
                return {"ok": False, "cmd": cmd, "error_code": "INVALID_SELECTOR", "error": "ui.assert_header requires 'header' or 'text'"}
            tree = self.ui_adapter.ui_tree(int(step.get("max_nodes", 80)))
            if tree.get("ok") is not True:
                return scrub_sensitive_telemetry(tree)
            safe_nodes = [
                n for n in list(tree.get("nodes") or [])
                if not (isinstance(n, dict) and self.blocked_apps and is_blocked_desktop_app(n, self.blocked_apps))
            ]
            match = _find_desktop_node(safe_nodes, {"text": expected})
            if match is None:
                return {
                    "ok": False,
                    "cmd": cmd,
                    "error_code": "ASSERT_HEADER_FAILED",
                    "expected": expected,
                    "platform": self.platform_name,
                    "execution_surface": str(step.get("execution_surface") or "background"),
                }
            return {
                "ok": True,
                "cmd": cmd,
                "matched": True,
                "matched_node": scrub_sensitive_telemetry(match),
                "platform": self.platform_name,
                "execution_surface": str(step.get("execution_surface") or "background"),
            }
        if cmd == "ui.scroll_until_visible":
            blk = self._blocked_app_response(cmd, step, target_hint=str(step.get("window_title") or ""))
            if blk is not None:
                return blk
            selector = {k: step[k] for k in ("text", "target", "name", "id", "resource_id", "role") if k in step}
            if not any(isinstance(v, str) and v.strip() for v in selector.values()):
                return {"ok": False, "cmd": cmd, "error_code": "INVALID_SELECTOR", "error": "ui.scroll_until_visible requires a selector"}
            max_scrolls = max(1, min(12, int(step.get("max_scrolls", 6))))
            direction = str(step.get("direction") or "down").strip().lower()
            if direction not in ("down", "up", "left", "right"):
                return {"ok": False, "cmd": cmd, "error_code": "PAYLOAD_INVALID", "error": f"Invalid direction {direction!r}"}
            max_nodes = int(step.get("max_nodes", 80))
            for idx in range(max_scrolls + 1):
                tree = self.ui_adapter.ui_tree(max_nodes)
                if tree.get("ok") is not True:
                    return scrub_sensitive_telemetry(tree)
                safe_nodes = [
                    n for n in list(tree.get("nodes") or [])
                    if not (isinstance(n, dict) and self.blocked_apps and is_blocked_desktop_app(n, self.blocked_apps))
                ]
                match = _find_desktop_node(safe_nodes, selector)
                if match is not None:
                    return {
                        "ok": True,
                        "cmd": cmd,
                        "found": True,
                        "scrolls_performed": idx,
                        "matched_node": scrub_sensitive_telemetry(match),
                        "platform": self.platform_name,
                        "execution_surface": str(step.get("execution_surface") or "background"),
                    }
                if idx < max_scrolls:
                    scr = self.ui_adapter.act_background(
                        "scroll",
                        selector=str(step.get("container") or ""),
                        value=direction,
                        window_title=str(step.get("window_title") or ""),
                    )
                    if scr.get("ok") is not True:
                        return scrub_sensitive_telemetry(scr)
            return {
                "ok": False,
                "cmd": cmd,
                "found": False,
                "scrolls_performed": max_scrolls,
                "error_code": "ELEMENT_NOT_FOUND",
                "platform": self.platform_name,
                "execution_surface": str(step.get("execution_surface") or "background"),
            }
        if cmd == "ui.if_present_tap":
            blk = self._blocked_app_response(cmd, step, target_hint=str(step.get("window_title") or ""))
            if blk is not None:
                return blk
            selector = {k: step[k] for k in ("text", "target", "name", "id", "resource_id", "role") if k in step}
            if not any(isinstance(v, str) and v.strip() for v in selector.values()):
                return {"ok": False, "cmd": cmd, "error_code": "INVALID_SELECTOR", "error": "ui.if_present_tap requires a selector"}
            tree = self.ui_adapter.ui_tree(int(step.get("max_nodes", 80)))
            if tree.get("ok") is not True:
                return scrub_sensitive_telemetry(tree)
            safe_nodes = [
                n for n in list(tree.get("nodes") or [])
                if not (isinstance(n, dict) and self.blocked_apps and is_blocked_desktop_app(n, self.blocked_apps))
            ]
            match = _find_desktop_node(safe_nodes, selector, for_tap=True)
            if match is None:
                return {
                    "ok": True,
                    "cmd": cmd,
                    "present": False,
                    "tapped": False,
                    "skipped": True,
                    "platform": self.platform_name,
                    "execution_surface": str(step.get("execution_surface") or "background"),
                }
            sel_str = str(match.get("id") or match.get("resource_id") or match.get("name") or match.get("text") or "")
            act = self.ui_adapter.act_background(
                "click",
                selector=sel_str,
                window_title=str(step.get("window_title") or ""),
            )
            if act.get("ok") is not True:
                return scrub_sensitive_telemetry(act)
            return {
                "ok": True,
                "cmd": cmd,
                "present": True,
                "tapped": True,
                "matched_node": scrub_sensitive_telemetry(match),
                "platform": self.platform_name,
                "execution_surface": str(step.get("execution_surface") or "background"),
            }
        if cmd == "ui.wait_tree_settle":
            blk = self._blocked_app_response(cmd, step, target_hint=str(step.get("window_title") or ""))
            if blk is not None:
                return blk
            timeout_ms = max(100, min(5000, int(step.get("timeout_ms", 1500))))
            poll_ms = max(20, min(500, int(step.get("poll_ms", 100))))
            settle_polls = max(2, min(5, int(step.get("settle_polls", 2))))
            max_nodes = int(step.get("max_nodes", 80))
            deadline = time.monotonic() + (timeout_ms / 1000.0)
            prev_digest: str | None = None
            stable = 0
            polls = 0
            while True:
                tree = self.ui_adapter.ui_tree(max_nodes)
                if tree.get("ok") is not True:
                    return scrub_sensitive_telemetry(tree)
                polls += 1
                safe_nodes = [
                    n for n in list(tree.get("nodes") or [])
                    if not (isinstance(n, dict) and self.blocked_apps and is_blocked_desktop_app(n, self.blocked_apps))
                ]
                digest = hashlib.sha256(
                    json.dumps(safe_nodes, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
                ).hexdigest()
                if digest == prev_digest:
                    stable += 1
                    if stable >= settle_polls:
                        return {
                            "ok": True,
                            "cmd": cmd,
                            "settled": True,
                            "polls": polls,
                            "tree_sha256": digest,
                            "platform": self.platform_name,
                            "execution_surface": str(step.get("execution_surface") or "background"),
                        }
                else:
                    prev_digest = digest
                    stable = 1
                if time.monotonic() >= deadline:
                    return {
                        "ok": False,
                        "cmd": cmd,
                        "settled": False,
                        "polls": polls,
                        "error_code": "TREE_NOT_SETTLED",
                        "platform": self.platform_name,
                        "execution_surface": str(step.get("execution_surface") or "background"),
                    }
                time.sleep(min(poll_ms / 1000.0, max(0.0, deadline - time.monotonic())))
        if cmd in ("vault.fill", "vault.enter_pin"):
            from vault_secret_typer import BlindVaultStore

            win_title = str(step.get("window_title") or "")
            blk = self._blocked_app_response(cmd, step, target_hint=win_title)
            if blk is not None:
                return blk
            if "vault_path" in step:
                return {
                    "ok": False,
                    "cmd": cmd,
                    "error_code": "VAULT_PATH_OVERRIDE_FORBIDDEN",
                    "injected": False,
                    "cache_policy": "NEVER",
                }
            secrets_root = self._secrets_dir or (Path.home() / ".chaos-control" / "secrets")
            store = BlindVaultStore(str(Path(secrets_root) / "blind_vault.json"))
            expected_kind = "pin" if cmd == "vault.enter_pin" else "secret"
            key_name = str(step.get("key") or "")
            focused_origin = self.browser._focused_frame_origin()
            selector = str(step.get("selector") or "")

            def _type_oob(val: str) -> dict[str, Any]:
                return self.ui_adapter.ui_replace_text(val, selector=selector, window_title=win_title)

            try:
                res = store.inject(
                    key_name,
                    focused_origin=focused_origin,
                    typer=_type_oob,
                    expected_kind=expected_kind,
                )
            except (OSError, PermissionError, ValueError) as exc:
                return {
                    "ok": False,
                    "cmd": cmd,
                    "error_code": str(exc).split(":", 1)[0] or "VAULT_UNAVAILABLE",
                    "injected": False,
                    "value": "[vault]",
                    "cache_policy": "NEVER",
                }
            res["cmd"] = cmd
            return res
        if cmd in {"tap", "ui.tap", "ui.if_present_tap", "desktop.act", "browser.act"} and (
            step.get("element_id") is not None or step.get("ref") is not None
        ):
            is_browser_dom_ref = (
                cmd == "browser.act"
                and step.get("scene_revision") is None
                and step.get("element_id") is None
                and isinstance(step.get("ref"), str)
                and str(step.get("ref")).strip().startswith("@e")
            )
            if not is_browser_dom_ref:
                from core.observation_delta import DEFAULT_SHOWN_REGISTRY

                eid = str(step.get("element_id") if step.get("element_id") is not None else step.get("ref") or "")
                raw_rev = step.get("scene_revision")
                check_id = DEFAULT_SHOWN_REGISTRY.validate_element_id("desktop", raw_rev, eid)
                if not check_id.get("ok"):
                    return check_id
        if cmd == "ui.rehydrate_observation":
            from core.observation_delta import DEFAULT_SPILL_RING

            raw_depth = step.get("max_depth", 3)
            try:
                safe_depth = 3 if isinstance(raw_depth, bool) or raw_depth is None else int(raw_depth)
            except (TypeError, ValueError):
                safe_depth = 3
            return DEFAULT_SPILL_RING.rehydrate_observation(
                str(step.get("spill_sha256") or ""),
                subtree_root_id=str(step.get("subtree_root_id") or "") or None,
                max_depth=safe_depth,
            )
        if cmd == "ui.observe_state":
            blk = self._blocked_app_response(cmd, step, target_hint=str(step.get("window_title") or ""))
            if blk is not None:
                return blk
            t0 = time.monotonic()
            tree = self.ui_adapter.ui_tree(int(step.get("max_nodes", 80)))
            a11y_ms = round((time.monotonic() - t0) * 1000.0, 2)
            if tree.get("ok") is not True:
                return scrub_sensitive_telemetry(tree)
            raw_excl = step.get("exclude_packages")
            merged_excl = set(self.blocked_apps)
            if isinstance(raw_excl, (list, tuple, set)):
                merged_excl.update(str(x) for x in raw_excl if isinstance(x, str))
            raw_nodes = [
                n for n in list(tree.get("nodes") or [])
                if not (isinstance(n, dict) and self.blocked_apps and is_blocked_desktop_app(n, self.blocked_apps))
            ]
            obs = cc.build_three_layer_observation(
                device_state={"slot": "desktop", "nickname": self.nickname, "platform": self.platform_name, "driver": self.ui_adapter.backend_driver},
                nodes=raw_nodes,
                prev_nodes=step.get("prev_nodes") if isinstance(step.get("prev_nodes"), list) else None,
                clocks_ms={"a11y_ms": a11y_ms},
                exclude_packages=sorted(merged_excl) if merged_excl else None,
                som_boxes=step.get("som_boxes") if isinstance(step.get("som_boxes"), list) else None,
            )
            if step.get("since_tree_sha256") or step.get("max_inline_bytes") or step.get("prev_nodes"):
                from core.observation_delta import DEFAULT_MAX_INLINE_BYTES, encode_observation_delta

                masked_nodes = list((obs.get("layers") or {}).get("tree") or raw_nodes)
                if merged_excl:
                    excl_low = {e.lower() for e in merged_excl}
                    masked_nodes = [
                        n for n in masked_nodes
                        if not (isinstance(n, dict) and str(n.get("package") or "").lower() in excl_low)
                    ]
                delta = encode_observation_delta(
                    scrub_sensitive_telemetry(masked_nodes),
                    prev_nodes=scrub_sensitive_telemetry(step["prev_nodes"]) if isinstance(step.get("prev_nodes"), list) else None,
                    since_tree_sha256=str(step.get("since_tree_sha256") or "") or None,
                    window_id=str(step.get("window_id") or step.get("window_title") or ""),
                    max_inline_bytes=int(step.get("max_inline_bytes") or DEFAULT_MAX_INLINE_BYTES),
                )
                obs["observation_delta"] = scrub_sensitive_telemetry(delta)
                obs["tree_sha256"] = delta["tree_sha256"]
            if "scene_revision" in step and isinstance(step["scene_revision"], int) and not isinstance(step["scene_revision"], bool):
                from core.observation_delta import DEFAULT_SHOWN_REGISTRY

                excl_low = {e.lower() for e in merged_excl}
                obs_nodes = obs.get("nodes") if isinstance(obs.get("nodes"), list) else raw_nodes
                shown_ids = [
                    str(n.get("ref") or n.get("node_id") or n.get("id") or "")
                    for n in obs_nodes
                    if isinstance(n, dict) and str(n.get("package") or "").lower() not in excl_low
                ]
                DEFAULT_SHOWN_REGISTRY.record_shown("desktop", step["scene_revision"], shown_ids)
            return obs
        if cmd in ("tree", "ui.tree"):
            blk = self._blocked_app_response(cmd, step, target_hint=str(step.get("window_title") or ""))
            if blk is not None:
                return blk
            raw_tree = self.ui_adapter.ui_tree(int(step.get("max_nodes", 80)))
            if raw_tree.get("ok") is True and self.blocked_apps:
                raw_tree = dict(raw_tree)
                raw_tree["nodes"] = [
                    n for n in list(raw_tree.get("nodes") or [])
                    if not (isinstance(n, dict) and is_blocked_desktop_app(n, self.blocked_apps))
                ]
            if raw_tree.get("ok") is True and (step.get("since_tree_sha256") or step.get("max_inline_bytes")):
                from core.observation_delta import DEFAULT_MAX_INLINE_BYTES, encode_observation_delta

                raw_tree = dict(raw_tree)
                safe_nodes = scrub_sensitive_telemetry(list(raw_tree.get("nodes") or []))
                delta = encode_observation_delta(
                    safe_nodes if isinstance(safe_nodes, list) else [],
                    since_tree_sha256=str(step.get("since_tree_sha256") or "") or None,
                    window_id=str(step.get("window_id") or step.get("window_title") or ""),
                    max_inline_bytes=int(step.get("max_inline_bytes") or DEFAULT_MAX_INLINE_BYTES),
                )
                raw_tree["observation_delta"] = scrub_sensitive_telemetry(delta)
                raw_tree["tree_sha256"] = delta["tree_sha256"]
            if (
                raw_tree.get("ok") is True
                and isinstance(step.get("scene_revision"), int)
                and not isinstance(step.get("scene_revision"), bool)
            ):
                from core.observation_delta import DEFAULT_SHOWN_REGISTRY

                tree_shown = [
                    str(n.get("ref") or n.get("node_id") or n.get("id") or f"@n{i + 1}")
                    for i, n in enumerate(list(raw_tree.get("nodes") or []))
                    if isinstance(n, dict)
                ]
                DEFAULT_SHOWN_REGISTRY.record_shown("desktop", step["scene_revision"], tree_shown)
            wrapped = wrap_untrusted_screen_content(
                raw_tree,
                content_origin="desktop_ui_tree",
            )
            return scrub_sensitive_telemetry(wrapped)
        if cmd == "ui.replace_text":
            win_title = str(step.get("window_title") or "")
            blk = self._blocked_app_response(cmd, step, target_hint=win_title)
            if blk is not None:
                return blk
            return self.ui_adapter.ui_replace_text(
                str(step.get("text", "")),
                selector=str(step.get("selector", "")),
                window_title=win_title,
            )
        if cmd == "ui.drag":
            blk = self._blocked_app_response(cmd, step)
            if blk is not None:
                return blk
            if all(k in step for k in ("x1", "y1", "x2", "y2")):
                from dpr_bbox_clamp import maybe_css_point

                x1, y1 = maybe_css_point(step, step["x1"], step["y1"])
                x2, y2 = maybe_css_point(step, step["x2"], step["y2"])
                return self.ui_adapter.drag(x1, y1, x2, y2, duration_ms=step.get("duration_ms", 300))
            raise cc.ChaosSecurityError("PAYLOAD_INVALID", "ui.drag requires x1, y1, x2, y2")
        if cmd == "ui.double_tap":
            blk = self._blocked_app_response(cmd, step)
            if blk is not None:
                return blk
            if "x" in step and "y" in step:
                from dpr_bbox_clamp import maybe_css_point

                return self.ui_adapter.double_tap(*maybe_css_point(step, step["x"], step["y"]))
            if isinstance(step.get("bounds"), (list, tuple)) and len(step["bounds"]) == 4:
                l_v, t_v, r_v, b_v = (_strict_finite_number(v, "bounds") for v in step["bounds"])
                if min(l_v, t_v, r_v, b_v) < 0.0 or r_v < l_v or b_v < t_v:
                    raise cc.ChaosSecurityError("PAYLOAD_INVALID", "ui.double_tap has invalid bounds")
                return self.ui_adapter.double_tap((l_v + r_v) / 2.0, (t_v + b_v) / 2.0)
            raise cc.ChaosSecurityError("PAYLOAD_INVALID", "ui.double_tap requires x, y or 4-element bounds")
        if cmd == "ui.long_press":
            blk = self._blocked_app_response(cmd, step)
            if blk is not None:
                return blk
            raw_ms = step.get("long_press_ms", step.get("duration_ms", 500))
            if "x" in step and "y" in step:
                from dpr_bbox_clamp import maybe_css_point

                return self.ui_adapter.long_press(*maybe_css_point(step, step["x"], step["y"]), long_press_ms=raw_ms)
            if isinstance(step.get("bounds"), (list, tuple)) and len(step["bounds"]) == 4:
                l_v, t_v, r_v, b_v = (_strict_finite_number(v, "bounds") for v in step["bounds"])
                if min(l_v, t_v, r_v, b_v) < 0.0 or r_v < l_v or b_v < t_v:
                    raise cc.ChaosSecurityError("PAYLOAD_INVALID", "ui.long_press has invalid bounds")
                return self.ui_adapter.long_press((l_v + r_v) / 2.0, (t_v + b_v) / 2.0, long_press_ms=raw_ms)
            raise cc.ChaosSecurityError("PAYLOAD_INVALID", "ui.long_press requires x, y or 4-element bounds")
        if cmd in ("key", "ui.key"):
            blk = self._blocked_app_response(cmd, step, target_hint=str(step.get("window_title") or ""))
            if blk is not None:
                return blk
            keycode = str(step.get("keycode") or step.get("key") or "").strip()
            raw_kv = step.get("keyval")
            kv = raw_kv if (isinstance(raw_kv, int) and not isinstance(raw_kv, bool)) else None
            if not keycode and kv is None:
                return {
                    "ok": False,
                    "cmd": cmd,
                    "error_code": "UNSUPPORTED_BACKEND",
                    "error": f"Desktop command '{cmd}' requires keycode or integer keyval on {self.ui_adapter.backend_driver}",
                    "platform": self.platform_name,
                    "driver": self.ui_adapter.backend_driver,
                }
            return self.ui_adapter.key(
                keycode,
                keyval=kv,
                selector=str(step.get("selector") or ""),
                window_title=str(step.get("window_title") or ""),
            )
        if cmd in ("launch", "app.launch"):
            blk = self._blocked_app_response(cmd, step)
            if blk is not None:
                return blk
            app_id = str(step.get("app_id") or step.get("package") or step.get("app") or "").strip()
            if not app_id:
                return {
                    "ok": False,
                    "cmd": cmd,
                    "error_code": "UNSUPPORTED_BACKEND",
                    "error": f"Desktop command '{cmd}' requires app_id on {self.ui_adapter.backend_driver}",
                    "platform": self.platform_name,
                    "driver": self.ui_adapter.backend_driver,
                }
            argv = build_app_launch_argv(app_id, platform_name=self.platform_name)
            return self._exec_validated_argv(cmd, argv)
        if cmd in ("deeplink", "app.deeplink"):
            blk = self._blocked_app_response(cmd, step)
            if blk is not None:
                return blk
            uri = str(step.get("uri") or step.get("url") or "").strip()
            if not uri:
                return {
                    "ok": False,
                    "cmd": cmd,
                    "error_code": "UNSUPPORTED_BACKEND",
                    "error": f"Desktop command '{cmd}' requires uri on {self.ui_adapter.backend_driver}",
                    "platform": self.platform_name,
                    "driver": self.ui_adapter.backend_driver,
                }
            argv = build_deeplink_argv(uri, platform_name=self.platform_name)
            return self._exec_validated_argv(cmd, argv)
        if cmd in _SHAFT_UI_TOOL_MAP:
            blk = self._blocked_app_response(cmd, step)
            if blk is not None:
                return blk
            if self.shaft_client is not None:
                call_args = {k: v for k, v in step.items() if k != "cmd"}
                res = self.shaft_client.call_tool(
                    _SHAFT_UI_TOOL_MAP[cmd],
                    call_args,
                    has_lease=self._batch_preauthorized,
                    blocked_apps=self.blocked_apps,
                )
                return scrub_sensitive_telemetry(res)
            return {
                "ok": False,
                "cmd": cmd,
                "error_code": "UNSUPPORTED_BACKEND",
                "error": f"Desktop command '{cmd}' is not implemented on {self.ui_adapter.backend_driver}",
                "platform": self.platform_name,
                "driver": self.ui_adapter.backend_driver,
            }
        if cmd in ("shaft.list_toolsets", "shaft.find_tools", "shaft.describe_tool"):
            if self.shaft_client is None:
                return {
                    "ok": False,
                    "cmd": cmd,
                    "error_code": "SHAFT_MCP_UNAVAILABLE",
                    "error": "shaft-mcp client is not connected",
                }
            if cmd == "shaft.list_toolsets":
                return scrub_sensitive_telemetry(self.shaft_client.list_toolsets())
            if cmd == "shaft.find_tools":
                raw_lim = step.get("limit")
                lim = raw_lim if (isinstance(raw_lim, int) and not isinstance(raw_lim, bool)) else None
                return scrub_sensitive_telemetry(
                    self.shaft_client.find_tools(
                        query=str(step.get("query") or ""),
                        toolset=str(step["toolset"]) if isinstance(step.get("toolset"), str) else None,
                        limit=lim,
                    )
                )
            return scrub_sensitive_telemetry(
                self.shaft_client.describe_tool(str(step.get("name") or step.get("tool") or ""))
            )
        if cmd == "shaft.call_tool":
            tool_name = str(step.get("tool") or step.get("name") or "").strip()
            from browser_domain_guard import LIVE_PROFILE_COOKIE_EXPORT_FORBIDDEN, guard_live_profile_cookie_export

            cookie_guard = guard_live_profile_cookie_export(getattr(self.browser, "mode", ""), tool_name)
            if not cookie_guard.get("ok"):
                return {
                    "ok": False,
                    "cmd": cmd,
                    "error_code": str(cookie_guard.get("error_code") or LIVE_PROFILE_COOKIE_EXPORT_FORBIDDEN),
                    "error": f"Tool {tool_name!r} is forbidden in live_attach mode",
                }
            raw_args = step.get("args") if step.get("args") is not None else step.get("arguments")
            if raw_args is not None and not isinstance(raw_args, dict):
                return {
                    "ok": False,
                    "cmd": cmd,
                    "error_code": "INVALID_ARGUMENTS",
                    "error": "shaft.call_tool args/arguments must be a JSON object",
                }
            tool_args = raw_args if isinstance(raw_args, dict) else {}
            client_mod = _load_sibling_module("chaos_desktop_shaft_mcp_client", "shaft_mcp_client.py")
            if client_mod is not None:
                snap_fn = (
                    getattr(self.shaft_client, "get_tool_index_snapshot", None)
                    if self.shaft_client is not None
                    else None
                )
                tool_index = snap_fn() if callable(snap_fn) else None
                policy = client_mod.evaluate_shaft_call_policy(
                    tool_name,
                    tool_args,
                    has_lease=self._batch_preauthorized,
                    blocked_apps=self.blocked_apps,
                    tool_index=tool_index,
                )
                if not policy.get("allowed"):
                    return {
                        "ok": False,
                        "cmd": cmd,
                        "error_code": policy["error_code"],
                        "error": policy["error"],
                    }
            from ignore_guard import confine_realpath

            roots = list(getattr(self, "allowed_workspace_roots", None) or [Path.cwd()])
            for raw in tool_args.values():
                if not isinstance(raw, str):
                    continue
                if "/" not in raw and "\\" not in raw and not raw.startswith("."):
                    continue
                confined_ok = False
                for root in roots:
                    candidate = raw if Path(raw).is_absolute() else Path(root) / raw
                    decision = confine_realpath(root, candidate)
                    if decision.get("ok"):
                        confined_ok = True
                        break
                if not confined_ok:
                    raise cc.ChaosSecurityError("IGNORE_DENIED", "shaft.call_tool path is ignored or escapes the workspace")
            if self.shaft_client is None:
                return {
                    "ok": False,
                    "cmd": cmd,
                    "error_code": "SHAFT_MCP_UNAVAILABLE",
                    "error": "shaft-mcp client is not connected",
                }
            res = self.shaft_client.call_tool(
                tool_name,
                tool_args,
                has_lease=self._batch_preauthorized,
                blocked_apps=self.blocked_apps,
            )
            return scrub_sensitive_telemetry(res)
        if cmd == "browser.open":
            clean_attach = str(step.get("ws_url") or step.get("attach_url") or "").strip()
            eff_mode = str(step.get("mode") or "").strip().lower() or ("live_attach" if clean_attach else "isolated")
            is_headless_bg = (step.get("headless", True) is True) and eff_mode != "live_attach"
            blk = self._blocked_app_response(cmd, step, check_live=not is_headless_bg)
            if blk is not None:
                return blk
            self.browser.blocked_apps = self.blocked_apps
            self.browser._has_lease = self._batch_preauthorized
            return self.browser.open_session(
                headless=bool(step.get("headless", True)),
                attach_url=str(step.get("attach_url", "")),
                ws_url=str(step.get("ws_url", "")),
                mode=str(step.get("mode", "")),
                engine=str(step.get("engine", "auto")),
                browser_channel=str(step.get("browser_channel", "auto")),
                tab_policy=str(step.get("tab_policy", "")),
                profile_name=str(step.get("profile_name", "")),
                allowed_domains=step.get("allowed_domains") if isinstance(step.get("allowed_domains"), list) else None,
                prohibited_domains=step.get("prohibited_domains") if isinstance(step.get("prohibited_domains"), list) else None,
                session_name=str(step.get("session_name", "")),
                require_self_healing=bool(step.get("require_self_healing", False)),
                require_visual_oculix=bool(step.get("require_visual_oculix", False)),
                viewport_width=step.get("viewport_width"),
                viewport_height=step.get("viewport_height"),
                root_font_scale_pct=step.get("root_font_scale_pct"),
            )
        if cmd == "browser.tabs":
            blk = self._blocked_app_response(cmd, step)
            if blk is not None:
                return blk
            self.browser.blocked_apps = self.blocked_apps
            self.browser._has_lease = self._batch_preauthorized
            return self.browser.tabs()
        if cmd == "browser.navigate":
            blk = self._blocked_app_response(cmd, step)
            if blk is not None:
                return blk
            self.browser._has_lease = self._batch_preauthorized
            url = str(step.get("url") or step.get("uri") or "")
            dropped = drop_blocked_host(url, step.get("block_hosts"))
            if dropped:
                return {"ok": True, "cmd": cmd, "blocked_host_dropped": True, "telemetry": False}
            return self.browser.navigate(url)
        if cmd == "browser.dom":
            blk = self._blocked_app_response(cmd, step)
            if blk is not None:
                return blk
            self.browser._has_lease = self._batch_preauthorized
            return wrap_untrusted_screen_content(
                self.browser.dom_snapshot(
                    int(step.get("max_elements", step.get("max_nodes", 100))),
                    include_layout_qc=bool(step.get("include_layout_qc", False)),
                ),
                content_origin="browser_dom",
            )
        if cmd == "browser.act":
            blk = self._blocked_app_response(cmd, step)
            if blk is not None:
                return blk
            self.browser._has_lease = self._batch_preauthorized
            return self.browser.act(
                str(step.get("action", "")),
                selector=str(step.get("selector", "")),
                value=str(step.get("value", step.get("text", ""))),
                ref=str(step.get("ref", "")),
                role=str(step.get("role", "")),
                name=str(step.get("name", "")),
                delta_x=int(step.get("delta_x", 0)),
                delta_y=int(step.get("delta_y", 400)),
                secret_ref=str(step.get("secret_ref") or step.get("vault_ref") or ""),
                allowed_origin=str(step.get("allowed_origin") or ""),
            )
        if cmd == "browser.upload_file":
            blk = self._blocked_app_response(cmd, step)
            if blk is not None:
                return blk
            self.browser._has_lease = self._batch_preauthorized
            raw_paths = step.get("paths") if step.get("paths") is not None else step.get("path", "")
            return self.browser.upload_file(
                raw_paths,
                selector=str(step.get("selector", "")),
                ref=str(step.get("ref", "")),
                allowed_workspace_roots=self.allowed_workspace_roots,
            )
        if cmd == "browser.wait_for":
            blk = self._blocked_app_response(cmd, step)
            if blk is not None:
                return blk
            self.browser._has_lease = self._batch_preauthorized
            return self.browser.wait_for(
                selector=str(step.get("selector", "")),
                role=str(step.get("role", "")),
                name=str(step.get("name", "")),
                url_pattern=str(step.get("url_pattern", "")),
                network_idle=bool(step.get("network_idle", False)),
                timeout_ms=int(step.get("timeout_ms", 5_000)),
            )
        if cmd == "browser.screenshot":
            blk = self._blocked_app_response(cmd, step)
            if blk is not None:
                return blk
            self.browser._has_lease = self._batch_preauthorized
            return self.browser.screenshot(
                som_boxes=step.get("som_boxes") if isinstance(step.get("som_boxes"), list) else None,
                cdp_commands=step.get("cdp_commands") if isinstance(step.get("cdp_commands"), list) else None,
            )
        if cmd == "browser.storage_save":
            blk = self._blocked_app_response(cmd, step)
            if blk is not None:
                return blk
            self.browser._has_lease = self._batch_preauthorized
            return self.browser.storage_save(str(step.get("path") or ""))
        if cmd == "browser.storage_load":
            blk = self._blocked_app_response(cmd, step)
            if blk is not None:
                return blk
            self.browser._has_lease = self._batch_preauthorized
            return self.browser.storage_load(str(step.get("path") or ""))
        if cmd == "browser.trace_start":
            blk = self._blocked_app_response(cmd, step)
            if blk is not None:
                return blk
            self.browser._has_lease = self._batch_preauthorized
            return self.browser.trace_start(str(step.get("out_dir") or ""), str(step.get("name") or "trace"))
        if cmd == "browser.trace_stop":
            blk = self._blocked_app_response(cmd, step)
            if blk is not None:
                return blk
            self.browser._has_lease = self._batch_preauthorized
            return self.browser.trace_stop()
        if cmd in ("file.read", "file.write"):
            from ignore_guard import confine_realpath
            from core.safe_fs import atomic_write_regular_file, read_regular_file

            roots = list(getattr(self, "allowed_workspace_roots", None) or [Path.cwd()])
            target = str(step.get("path") or "")
            confined = None
            for root in roots:
                decision = confine_realpath(root, target if Path(target).is_absolute() else Path(root) / target)
                if decision.get("ok"):
                    confined = decision
                    break
            if confined is None:
                raise cc.ChaosSecurityError("IGNORE_DENIED", "File path is ignored or escapes the workspace")
            path = Path(confined["path"])
            if cmd == "file.read":
                try:
                    raw = read_regular_file(path, limit=65_536, missing_ok=False)
                except FileNotFoundError as exc:
                    raise cc.ChaosSecurityError("FILE_NOT_FOUND", "Confined file does not exist") from exc
                if raw is None:
                    raise cc.ChaosSecurityError("FILE_UNREADABLE", "File could not be read")
                return {"ok": True, "cmd": "file.read", "path": confined["relative"], "text": raw.decode("utf-8", errors="replace")}
            payload = str(step.get("text") or step.get("content") or "").encode("utf-8")
            atomic_write_regular_file(path, payload, mode=0o600)
            return {"ok": True, "cmd": "file.write", "path": confined["relative"]}
        if cmd == "file.patch":
            from atomic_patch_applier import apply_exact_patch
            from ignore_guard import confine_realpath

            roots = list(getattr(self, "allowed_workspace_roots", None) or [Path.cwd()])
            target = str(step.get("path") or "")
            confined = None
            for root in roots:
                decision = confine_realpath(root, target if Path(target).is_absolute() else Path(root) / target)
                if decision.get("ok"):
                    confined = decision
                    break
            if confined is None:
                raise cc.ChaosSecurityError("IGNORE_DENIED", "Patch path is ignored or escapes the workspace")
            patched = apply_exact_patch(
                confined["path"],
                str(step.get("old") or ""),
                str(step.get("new") or ""),
                fuzzy_threshold=float(step.get("fuzzy_threshold", 1.0)),
            )
            if not patched.get("ok"):
                raise cc.ChaosSecurityError(
                    str(patched.get("error_code") or "PATCH_DENIED"),
                    "Exact patch applier rejected the edit",
                )
            return {"ok": True, "cmd": "file.patch", "path": confined["relative"], "focus_disrupted": False}
        if cmd == "browser.close":
            blk = self._blocked_app_response(cmd, step, check_live=False)
            if blk is not None:
                return blk
            return self.browser.close_session()
        if cmd == "cli.exec_scoped":
            blk = self._blocked_app_response(cmd, step, check_live=False)
            if blk is not None:
                return blk
            acp_profile = self._acp_profile_for_argv(step.get("argv"))
            if acp_profile and self.acp_runtime is not None:
                return self._run_acp_worker(acp_profile, step)
            return self.cli_runner.run_scoped(step)

        live = self._execute_live_desktop_cmd(cmd, step)
        if live is not None:
            return live

        raise cc.ChaosSecurityError("CWE78_CMD_REJECTED", f"Unsupported desktop command: {cmd!r}")

    def _resolve_capture_allowed_roots(self, step: dict[str, Any]) -> list[str]:
        """Resolve capture allowed_roots with strict narrowing inside executor trusted roots (never ~/.chaos-control)."""
        raw_ws = getattr(self, "allowed_workspace_roots", None)
        base_roots = list(raw_ws) if raw_ws is not None else [Path.cwd()]
        cc_dir = Path.home() / ".chaos-control"
        captures_dir = cc_dir / "captures"
        candidates: list[Path] = [Path(r) for r in base_roots]
        if (
            not cc_dir.is_symlink()
            and not captures_dir.is_symlink()
            and captures_dir.resolve(strict=False) == cc_dir.resolve(strict=False) / "captures"
        ):
            candidates.append(captures_dir)
        trusted_roots: list[Path] = []
        seen_trusted: set[Path] = set()
        for raw_root in candidates:
            resolved = Path(raw_root).expanduser().resolve(strict=False)
            if resolved not in seen_trusted:
                seen_trusted.add(resolved)
                trusted_roots.append(resolved)

        if "allowed_roots" not in step or step.get("allowed_roots") is None:
            return [str(r) for r in trusted_roots]

        req_roots = step.get("allowed_roots")
        if not isinstance(req_roots, list) or not req_roots:
            raise cc.ChaosSecurityError(
                "PATH_OUTSIDE_ROOTS",
                "allowed_roots must be a non-empty list of paths strictly inside trusted roots",
            )

        narrowed: list[str] = []
        for entry in req_roots:
            if not isinstance(entry, str) or not entry.strip() or "\x00" in entry:
                raise cc.ChaosSecurityError(
                    "PATH_OUTSIDE_ROOTS",
                    f"Invalid allowed_roots entry: {entry!r}",
                )
            cand = Path(entry).expanduser().resolve(strict=False)
            if not any(cand == root or root in cand.parents for root in trusted_roots):
                raise cc.ChaosSecurityError(
                    "PATH_OUTSIDE_ROOTS",
                    f"Requested allowed_root outside trusted roots: {entry!r}",
                )
            narrowed.append(str(cand))
        return narrowed

    def _build_verified_github_broker_lease(
        self,
        step: dict[str, Any],
    ) -> tuple[dict[str, Any] | None, Any]:
        """Convert active verified envelope/RPC lease into a fail-closed GitHubHostBroker lease + verifier."""
        if not bool(getattr(self, "_batch_preauthorized", False)):
            return None, None
        active = getattr(self, "_active_lease", None)
        if active is None:
            return None, None
        now_ms = int(round(time.time() * 1000))
        if isinstance(active, cc.CampaignApprovalLease):
            if active.expires_at_ms < now_ms or active.max_approval_budget != 1:
                return None, None
            if active.target_slot and active.target_slot != "desktop":
                return None, None
            from github_broker import DEFAULT_ALLOWED_GITHUB_TARGETS

            raw_active_repos = getattr(active, "allowed_repos", None)
            if raw_active_repos is None:
                # Envelope/RPC bound this step via steps_sha256; pin destination slug and bound cross-repo peers to defaults.
                o = str(step.get("owner") or "").strip()
                r = str(step.get("repo") or "").strip()
                allowed_repos = [f"{o}/{r}"] if (o and r) else []
                allowed_peer_repos = list(DEFAULT_ALLOWED_GITHUB_TARGETS)
            elif not isinstance(raw_active_repos, (list, tuple)):
                return None, None
            else:
                if not all(isinstance(x, str) for x in raw_active_repos):
                    return None, None
                allowed_repos = list(raw_active_repos)
                allowed_peer_repos = list(raw_active_repos)
            raw_ops = step.get("operations")
            if raw_ops is None:
                expected_max_ops = 0
            elif isinstance(raw_ops, (list, tuple)):
                expected_max_ops = len(raw_ops)
            else:
                return None, None
            expected_steps_sha256 = str(active.steps_sha256)
            expected_sig = f"verified-envelope:{active.campaign_id}:{expected_steps_sha256}"
            expected_allowed_repos = tuple(allowed_repos)
            expected_allowed_peer_repos = tuple(allowed_peer_repos)
            expected_expires_at_ms = int(active.expires_at_ms)
            lease_dict: dict[str, Any] = {
                "signature_b64": expected_sig,
                "steps_sha256": expected_steps_sha256,
                "max_approval_budget": int(active.max_approval_budget),
                "expires_at_ms": expected_expires_at_ms,
                "allowed_repos": list(allowed_repos),
                "allowed_peer_repos": list(allowed_peer_repos),
                "max_operations": expected_max_ops,
            }

            def _verify_live(candidate: dict[str, Any]) -> bool:
                cand_repos = candidate.get("allowed_repos")
                cand_peers = candidate.get("allowed_peer_repos")
                cand_budget = candidate.get("max_approval_budget")
                cand_exp = candidate.get("expires_at_ms")
                cand_max_ops = candidate.get("max_operations")
                return (
                    getattr(self, "_active_lease", None) is active
                    and int(round(time.time() * 1000)) <= expected_expires_at_ms
                    and candidate.get("signature_b64") == expected_sig
                    and candidate.get("steps_sha256") == expected_steps_sha256
                    and type(cand_budget) is int
                    and cand_budget == 1
                    and type(cand_exp) is int
                    and cand_exp == expected_expires_at_ms
                    and type(cand_max_ops) is int
                    and cand_max_ops == expected_max_ops
                    and isinstance(cand_repos, (list, tuple))
                    and tuple(cand_repos) == expected_allowed_repos
                    and isinstance(cand_peers, (list, tuple))
                    and tuple(cand_peers) == expected_allowed_peer_repos
                )

            return lease_dict, _verify_live
        return None, None

    def _execute_live_desktop_cmd(self, cmd: str, step: dict[str, Any]) -> dict[str, Any] | None:
        if cmd == "github.repo_metadata":
            from github_broker import GitHubBrokerError, GitHubHostBroker

            raw_include = step.get("include")
            if raw_include is None:
                include_val: tuple[str, ...] = ("repo",)
            elif isinstance(raw_include, (list, tuple)) and all(isinstance(x, str) for x in raw_include):
                include_val = tuple(raw_include)
            else:
                raise cc.ChaosSecurityError("GITHUB_BROKER_INVALID_ARG", "include must be a list/tuple of strings")

            raw_per_page = step.get("per_page", 30)
            if isinstance(raw_per_page, bool) or not isinstance(raw_per_page, int):
                raise cc.ChaosSecurityError("GITHUB_BROKER_INVALID_ARG", "per_page must be a non-bool integer")

            raw_issue_num = step.get("issue_number")
            if raw_issue_num is not None and (isinstance(raw_issue_num, bool) or not isinstance(raw_issue_num, int)):
                raise cc.ChaosSecurityError("GITHUB_BROKER_INVALID_ARG", "issue_number must be a non-bool integer")

            broker = GitHubHostBroker(token_cache=_get_shared_github_token_cache())
            try:
                return broker.repo_metadata(
                    owner=str(step.get("owner") or ""),
                    repo=str(step.get("repo") or ""),
                    include=include_val,
                    state=str(step.get("state") or "open"),
                    per_page=raw_per_page,
                    issue_number=raw_issue_num,
                )
            except GitHubBrokerError as exc:
                raise cc.ChaosSecurityError(exc.code, str(exc)) from exc
            finally:
                broker.close()
        if cmd == "github.issue_batch":
            from github_broker import GitHubBrokerError, GitHubHostBroker

            verified_lease, live_verifier = self._build_verified_github_broker_lease(step)
            broker = GitHubHostBroker(
                lease_verifier=live_verifier,
                token_cache=_get_shared_github_token_cache(),
            )
            try:
                return broker.issue_batch(
                    owner=str(step.get("owner") or ""),
                    repo=str(step.get("repo") or ""),
                    operations=step.get("operations") or [],
                    lease=verified_lease,
                    dry_run=bool(step.get("dry_run", False)),
                )
            except GitHubBrokerError as exc:
                raise cc.ChaosSecurityError(exc.code, str(exc)) from exc
            finally:
                broker.close()
        if cmd == "desktop.gpu_readiness":
            from gpu_readiness import gpu_readiness, probe_ffmpeg_hw_encoders, size_local_model

            telemetry = step.get("telemetry") if isinstance(step.get("telemetry"), dict) else None
            ready = gpu_readiness(telemetry=telemetry)
            if step.get("include_ffmpeg_probe"):
                ready["ffmpeg_hw"] = probe_ffmpeg_hw_encoders()
            if step.get("weights_mib") is not None:
                ready["sizer"] = size_local_model(
                    weights_mib=int(step.get("weights_mib") or 0),
                    kv_cache_mib=int(step.get("kv_cache_mib") or 0),
                    threads=int(step.get("threads") or 7),
                    telemetry=telemetry,
                )
            return ready
        if cmd == "desktop.capture_look":
            from capture_evidence import capture_look

            allowed = self._resolve_capture_allowed_roots(step)
            return capture_look(
                str(step.get("input_path") or ""),
                allowed_roots=allowed,
                tiles=str(step.get("tiles") or "3x2"),
                width=int(step.get("width") or 1280),
                no_timecode=bool(step.get("no_timecode", False)),
                step_timeout_s=float(step.get("step_timeout_s") or 15.0),
                extra_params=step,
            )
        if cmd == "desktop.capture_trim":
            from capture_evidence import capture_trim

            allowed = self._resolve_capture_allowed_roots(step)
            return capture_trim(
                str(step.get("input_path") or ""),
                str(step.get("output_path") or ""),
                start_s=float(step.get("start_s") or 0.0),
                end_s=float(step["end_s"]) if step.get("end_s") is not None else None,
                duration_s=float(step["duration_s"]) if step.get("duration_s") is not None else None,
                allowed_roots=allowed,
                mode=str(step.get("mode") or "lossless"),
                overwrite=bool(step.get("overwrite", False)),
                prefer_hw=bool(step.get("prefer_hw", True)),
                pixel_transfer=str(step.get("pixel_transfer") or "sdr_8bit"),
                step_timeout_s=float(step.get("step_timeout_s") or 30.0),
                extra_params=step,
            )
        if cmd == "desktop.observe":
            from capture_driver import CaptureDriver
            from guide_hud import GuideHudController

            hud = GuideHudController(enable_tk=False)
            hud.hide_around_capture()
            try:
                driver = CaptureDriver(
                    hud_window_ids=list(hud.hud_window_ids),
                    matched_hud_ids=list(hud.hud_window_ids) if hud.hidden_for_capture else [],
                )
                captured = driver.capture()
            finally:
                hud.restore_after_capture()
            captured["cmd"] = cmd
            captured["phase0_readonly"] = True
            need_tree = bool(
                step.get("since_tree_sha256")
                or step.get("max_inline_bytes")
                or (isinstance(step.get("scene_revision"), int) and not isinstance(step.get("scene_revision"), bool))
            )
            if need_tree:
                from core.observation_delta import (
                    DEFAULT_MAX_INLINE_BYTES,
                    DEFAULT_SHOWN_REGISTRY,
                    encode_observation_delta,
                )

                tree = self.ui_adapter.ui_tree(int(step.get("max_nodes", 80)))
                if tree.get("ok") is True:
                    obs_nodes = [
                        n for n in list(tree.get("nodes") or [])
                        if not (isinstance(n, dict) and self.blocked_apps and is_blocked_desktop_app(n, self.blocked_apps))
                    ]
                    raw_excl = step.get("exclude_packages")
                    if isinstance(raw_excl, (list, tuple, set)):
                        excl_low = {str(x).lower() for x in raw_excl if isinstance(x, str)}
                        obs_nodes = [
                            n for n in obs_nodes
                            if not (isinstance(n, dict) and str(n.get("package") or "").lower() in excl_low)
                        ]
                    if isinstance(step.get("scene_revision"), int) and not isinstance(step.get("scene_revision"), bool):
                        obs_shown = [
                            str(n.get("ref") or n.get("node_id") or n.get("id") or f"@n{i + 1}")
                            for i, n in enumerate(obs_nodes)
                            if isinstance(n, dict)
                        ]
                        DEFAULT_SHOWN_REGISTRY.record_shown("desktop", step["scene_revision"], obs_shown)
                    if step.get("since_tree_sha256") or step.get("max_inline_bytes"):
                        delta = encode_observation_delta(
                            scrub_sensitive_telemetry(obs_nodes),
                            since_tree_sha256=str(step.get("since_tree_sha256") or "") or None,
                            window_id=str(step.get("window_id") or ""),
                            max_inline_bytes=int(step.get("max_inline_bytes") or DEFAULT_MAX_INLINE_BYTES),
                        )
                        captured["observation_delta"] = scrub_sensitive_telemetry(delta)
                        captured["tree_sha256"] = delta["tree_sha256"]
            return captured
        if cmd == "desktop.reconcile_fingerprint":
            from core.timeout_reconcile import fingerprint_desktop, reconcile_after_timeout

            pre = step.get("pre") if isinstance(step.get("pre"), dict) else {}
            live_fp = step.get("live") if isinstance(step.get("live"), dict) else pre
            return reconcile_after_timeout(
                surface="desktop",
                pre=fingerprint_desktop(pre),
                live=fingerprint_desktop(live_fp),
                mutating=False,
            )
        if cmd == "codegraph.explore":
            from core.codegraph_serve import CodeGraphRegistry

            registry = CodeGraphRegistry(step.get("registry_path"))
            return registry.explore(str(step.get("query") or ""), repo_id=str(step.get("repo_id") or ""))
        if cmd == "desktop.capture_status":
            from obs_capture_bridge import ObsCaptureBridge

            bridge = ObsCaptureBridge(url=str(step.get("url") or "ws://127.0.0.1:4455"))
            try:
                return bridge.capture_status(free_bytes=step.get("free_bytes"))
            except Exception as exc:
                return {"ok": False, "error_code": getattr(exc, "code", "OBS_UNAVAILABLE"), "error": str(exc)}
        if cmd in {"desktop.capture_start", "desktop.capture_mark", "desktop.capture_stop"}:
            from obs_capture_bridge import ObsCaptureBridge

            bridge = getattr(self, "_obs_bridge", None)
            if bridge is None:
                bridge = ObsCaptureBridge(url=str(step.get("url") or "ws://127.0.0.1:4455"))
                self._obs_bridge = bridge
            try:
                if cmd == "desktop.capture_start":
                    return bridge.capture_start()
                if cmd == "desktop.capture_mark":
                    return bridge.capture_mark(str(step.get("label") or ""))
            except Exception as exc:
                return {"ok": False, "error_code": getattr(exc, "code", "OBS_RPC_UNAVAILABLE"), "error": str(exc)}
            mkv = step.get("mkv_path") or "capture.mkv"
            edl = step.get("edl_path") or "edl.json"
            try:
                return bridge.capture_stop(mkv_path=mkv, edl_path=edl)
            except Exception as exc:
                return {"ok": False, "error_code": getattr(exc, "code", "OBS_UNAVAILABLE"), "error": str(exc)}
            finally:
                if bridge.recording:
                    try:
                        bridge.capture_stop(mkv_path=mkv, edl_path=edl)
                    except Exception:
                        bridge.recording = False
        if cmd == "desktop.nle_batch":
            from nle_batch_runner import run_nle_batch

            telemetry = step.get("telemetry") if isinstance(step.get("telemetry"), dict) else None
            if telemetry is None:
                from gpu_readiness import gpu_readiness

                ready = gpu_readiness()
                if ready.get("gpu_temp_c") is None or int(ready.get("vram_used_mib") or 0) <= 0:
                    return {
                        "ok": False,
                        "error_code": "NLE_TELEMETRY_UNKNOWN",
                        "spawned": False,
                    }
                telemetry = {
                    "gpu_temp_c": ready["gpu_temp_c"],
                    "vram_used_mib": ready["vram_used_mib"],
                }
            return run_nle_batch(
                binary=str(step.get("binary") or ""),
                args=list(step.get("args") or []),
                workspace_root=str(step.get("workspace_root") or os.getcwd()),
                input_path=str(step.get("input_path") or ""),
                output_path=str(step.get("output_path") or ""),
                telemetry=telemetry,
                execute=False,
            )
        if cmd == "desktop.act":
            return {
                "ok": False,
                "error_code": "UNLEASED_MUTATION_FORBIDDEN",
                "error": "desktop.act requires CampaignApprovalLease",
            }
        if cmd == "overlay.annotate":
            if getattr(self, "_live_reviewing", False):
                return {"ok": False, "error_code": "REVIEWING_OVERLAY_BLOCKED"}
            return {"ok": True, "cmd": cmd, "label": str(step.get("label") or ""), "focus_stolen": False}
        if cmd in ("terminal.launch_headed", "terminal.send", "terminal.capture", "terminal.state", "terminal.close"):
            launcher = getattr(self, "_headed_terminal_launcher", None)
            if launcher is None:
                from core.headed_terminal_launcher import HeadedTerminalLauncher

                launcher = HeadedTerminalLauncher(
                    epoch_guard=getattr(self, "epoch_guard", None),
                    allowed_workspace_roots=getattr(self, "allowed_workspace_roots", ()),
                )
                self._headed_terminal_launcher = launcher
            return launcher.dispatch(cmd, step)
        if cmd in (
            "mirror.start",
            "mirror.stop",
            "mirror.status",
            "mirror.frame",
            "mirror.input",
            "stream.start",
            "stream.stop",
            "stream.status",
            "stream.frame",
            "stream.input",
        ):
            mirror_handler = getattr(self, "_mirror_dispatch_fn", None)
            if callable(mirror_handler):
                return mirror_handler(cmd, step)
            return self._default_mirror_dispatch(cmd, step)
        return None

    def _default_mirror_dispatch(
        self,
        cmd: str,
        step: dict[str, Any],
        *,
        _verified_envelope: bool = False,
    ) -> dict[str, Any]:
        """Fallback in-process desktop mirror/stream dispatch wired via cross_os_media_input_bridge + input_takeover."""
        import importlib.util as _ilu

        ctrl = getattr(self, "_desktop_mirror_ctrl", None)
        if ctrl is None:
            agent_dir = Path(__file__).resolve().parent
            bridge_p = agent_dir / "cross_os_media_input_bridge.py"
            spec = _ilu.spec_from_file_location("chaos_cross_os_media_bridge", bridge_p)
            assert spec and spec.loader
            bridge_mod = _ilu.module_from_spec(spec)
            sys.modules[spec.name] = bridge_mod
            spec.loader.exec_module(bridge_mod)

            epoch_guard = getattr(self, "epoch_guard", None)
            if epoch_guard is None:
                epoch_guard = cc.GenerationEpochGuard()
                self.epoch_guard = epoch_guard

            def _on_takeover(_new_epoch: int, _reason: str) -> None:
                epoch_guard.bump_takeover()

            arbiter = bridge_mod.SyntheticInputTakeoverArbiter(
                generation_epoch=int(epoch_guard.current()),
                on_takeover=_on_takeover,
            )
            cursor_cache = bridge_mod.OutOfBandCursorCache()
            ctrl = {
                "bridge": bridge_mod,
                "arbiter": arbiter,
                "cursor_cache": cursor_cache,
                "epoch_guard": epoch_guard,
                "active": False,
                "active_writer": None,
                "viewers": set(),
                "fps": 0,
                "pipeline": None,
                "monitors": [
                    bridge_mod.MonitorDescriptor(
                        display_id="display-0",
                        name="Primary",
                        origin_x=0,
                        origin_y=0,
                        width=1920,
                        height=1080,
                        is_primary=True,
                    )
                ],
            }
            self._desktop_mirror_ctrl = ctrl

        bridge_mod = ctrl["bridge"]
        arbiter = ctrl["arbiter"]
        epoch_guard = ctrl["epoch_guard"]
        action = cmd.split(".", 1)[1]

        if action == "start":
            plat = (getattr(self, "platform_name", "") or "linux").strip().lower()
            if plat not in ("linux", "macos", "windows"):
                plat = "linux"
            session_type = "wayland" if plat == "linux" else ("aqua" if plat == "macos" else "win32_user")
            encoders = (
                ("vaapi_h264_ll", "openh264_bsd_sw")
                if plat == "linux"
                else (("videotoolbox_h264_realtime", "openh264_bsd_sw") if plat == "macos" else ("mf_h264_ll", "openh264_bsd_sw"))
            )
            env = bridge_mod.DesktopHostEnvironment(
                os_name=plat,
                session_type=session_type,
                available_encoders=encoders,
                has_screen_permission=True,
                has_input_permission=True,
                wayland_restore_token_sealed=True,
            )
            pipeline = bridge_mod.negotiate_desktop_pipeline(env)
            raw_viewer = step.get("viewer_device_id") if step.get("viewer_device_id") is not None else step.get("src_device_id")
            viewer = raw_viewer.strip() if isinstance(raw_viewer, str) else ""
            if not viewer:
                return {
                    "ok": False,
                    "cmd": cmd,
                    "error_code": "INVALID_VIEWER_ID",
                    "error": "Non-empty viewer_device_id required",
                }
            raw_req_ctrl = step.get("request_control", True)
            if not isinstance(raw_req_ctrl, bool):
                return {"ok": False, "cmd": cmd, "error_code": "INVALID_PARAM", "error": "request_control must be bool"}
            req_ctrl = raw_req_ctrl
            raw_fps = step.get("requested_fps", 30)
            if raw_fps is None:
                req_fps = 30
            elif isinstance(raw_fps, bool) or not isinstance(raw_fps, int) or raw_fps not in (0, 30, 60, 90, 120):
                return {
                    "ok": False,
                    "cmd": cmd,
                    "error_code": "ERR_UNSUPPORTED_FPS",
                    "error": f"requested_fps must be an integer in (0, 30, 60, 90, 120), got {raw_fps!r}",
                }
            else:
                req_fps = raw_fps
            if req_ctrl:
                has_preauth = (
                    _verified_envelope is True
                    or isinstance(getattr(self, "_active_lease", None), (cc.BatchApprovalLease, cc.CampaignApprovalLease))
                    or getattr(self, "_batch_preauthorized", False) is True
                )
                if not has_preauth:
                    return {
                        "ok": False,
                        "cmd": cmd,
                        "error_code": "UNLEASED_MUTATION_FORBIDDEN",
                        "error": "mirror.start with request_control=True requires verified ChaosEnvelope v3 + CampaignApprovalLease",
                    }
            if req_ctrl and ctrl["active_writer"] is not None and ctrl["active_writer"] != viewer:
                return {
                    "ok": False,
                    "cmd": cmd,
                    "error_code": "ERR_CONTROL_LOCK_HELD",
                    "error": f"Control lock held by {ctrl['active_writer']}",
                }
            ctrl["viewers"].add(viewer)
            if req_ctrl:
                ctrl["active_writer"] = viewer
                arbiter.generation_epoch = int(epoch_guard.current())
                arbiter.remote_control_active = True
            ctrl["active"] = req_fps > 0
            ctrl["fps"] = req_fps
            ctrl["pipeline"] = pipeline
            return {
                "ok": True,
                "cmd": cmd,
                "state": "STREAMING_ZERO_BFRAME" if req_fps > 0 else "IDLE_LINK_REST",
                "target_fps": ctrl["fps"],
                "active_writer_device_id": ctrl["active_writer"],
                "generation_epoch": int(epoch_guard.current()),
                "pipeline": pipeline,
            }

        if action == "stop":
            viewer = str(step.get("viewer_device_id") or "")
            if viewer:
                ctrl["viewers"].discard(viewer)
                if ctrl["active_writer"] == viewer:
                    ctrl["active_writer"] = None
            else:
                ctrl["viewers"].clear()
                ctrl["active_writer"] = None
            if not ctrl["viewers"]:
                ctrl["active"] = False
                ctrl["fps"] = 0
            return {
                "ok": True,
                "cmd": cmd,
                "state": "IDLE_LINK_REST" if not ctrl["active"] else "STREAMING_ZERO_BFRAME",
                "target_fps": ctrl["fps"],
                "active_writer_device_id": ctrl["active_writer"],
                "generation_epoch": int(epoch_guard.current()),
            }

        if action == "status":
            return {
                "ok": True,
                "cmd": cmd,
                "state": "STREAMING_ZERO_BFRAME" if ctrl["active"] else "IDLE_LINK_REST",
                "target_fps": ctrl["fps"] if ctrl["active"] else 0,
                "viewers_count": len(ctrl["viewers"]),
                "active_writer_device_id": ctrl["active_writer"],
                "generation_epoch": int(epoch_guard.current()),
                "pipeline": ctrl["pipeline"],
            }

        if action == "frame":
            if not ctrl["active"] or not ctrl["viewers"]:
                return {
                    "ok": True,
                    "cmd": cmd,
                    "state": "IDLE_LINK_REST",
                    "target_fps": 0,
                    "generation_epoch": int(epoch_guard.current()),
                }
            return {
                "ok": True,
                "cmd": cmd,
                "state": "STREAMING_ZERO_BFRAME",
                "target_fps": ctrl["fps"],
                "display_id": str(step.get("display_id") or "display-0"),
                "generation_epoch": int(epoch_guard.current()),
                "hud_excluded": True,
            }

        if action == "input":
            raw_sender = step.get("sender_device_id") if step.get("sender_device_id") is not None else step.get("src_device_id")
            sender = raw_sender.strip() if isinstance(raw_sender, str) else ""
            if not sender:
                return {
                    "ok": False,
                    "cmd": cmd,
                    "error_code": "ERR_NOT_ACTIVE_CONTROL_WRITER",
                    "error": "Non-empty sender_device_id required",
                }
            ev_epoch = step.get("generation_epoch")
            if isinstance(ev_epoch, bool) or not isinstance(ev_epoch, int) or ev_epoch != int(epoch_guard.current()):
                return {
                    "ok": False,
                    "cmd": cmd,
                    "error_code": "USER_TAKEOVER_EPOCH_REVOKED",
                    "error": "Input requires strict-int generation_epoch matching active epoch",
                }
            if ctrl["active_writer"] is None or sender != ctrl["active_writer"]:
                return {
                    "ok": False,
                    "cmd": cmd,
                    "error_code": "ERR_NOT_ACTIVE_CONTROL_WRITER",
                    "error": f"{sender!r} does not hold active control lock",
                }
            if not arbiter.remote_control_active:
                return {
                    "ok": False,
                    "cmd": cmd,
                    "error_code": "USER_TAKEOVER_EPOCH_REVOKED",
                    "error": "Remote control revoked by physical takeover",
                }
            try:
                disp = str(step.get("display_id") or "display-0")
                nx = float(step.get("norm_x", 0.5))
                ny = float(step.get("norm_y", 0.5))
                px, py = bridge_mod.map_normalized_pointer_to_desktop(
                    ctrl["monitors"], display_id=disp, norm_x=nx, norm_y=ny
                )
                tagged = arbiter.build_injected_event(
                    {"action": str(step.get("action") or "move"), "px": px, "py": py, "display_id": disp},
                    expected_epoch=int(epoch_guard.current()),
                )
                return {
                    "ok": True,
                    "cmd": cmd,
                    "accepted": True,
                    "px": px,
                    "py": py,
                    "generation_epoch": int(epoch_guard.current()),
                    "event_id": tagged["event_id"],
                }
            except Exception as exc:
                return {
                    "ok": False,
                    "cmd": cmd,
                    "error_code": str(getattr(exc, "code", "MIRROR_INPUT_ERROR")),
                    "error": str(exc),
                }
        return {"ok": False, "cmd": cmd, "error_code": "UNKNOWN_MIRROR_CMD"}

    def execute_verified_envelope_v3(
        self,
        envelope_v3: dict[str, Any],
        *,
        owner_pub_spki_b64: str,
        e2ee_key: bytes | str,
        expected_owner_hash: str,
        replay_cache: Any,
        revoked_spkis: set[str] | None = None,
        now_ms: int | None = None,
    ) -> dict[str, Any]:
        task_dict, lease = cc.open_and_verify_envelope_v3_with_lease(
            envelope_v3,
            owner_pub_spki_b64=owner_pub_spki_b64,
            e2ee_key=e2ee_key,
            expected_owner_hash=expected_owner_hash,
            replay_cache=replay_cache,
            expected_target_nickname=self.nickname,
            expected_target_slot="desktop",
            expected_device_spki_sha256=self.device_spki_sha256,
            revoked_spkis=revoked_spkis,
            now_ms=now_ms,
        )
        from core.campaign_runner import enforce_upfront_lease_admission

        enforce_upfront_lease_admission(task_dict)
        prev_active_lease = self._active_lease
        self._active_lease = lease
        try:
            return self._execute_verified_envelope_v3_body(task_dict, lease, envelope_v3, now_ms=now_ms)
        finally:
            self._active_lease = prev_active_lease

    def _execute_verified_envelope_v3_body(
        self,
        task_dict: dict[str, Any],
        lease: Any,
        envelope_v3: dict[str, Any],
        *,
        now_ms: int | None = None,
    ) -> dict[str, Any]:
        env_phase = str(envelope_v3.get("phase") or "").strip().upper()
        keep_browser_open = bool(task_dict.get("keep_browser_open", False)) or (
            task_dict.get("stop_bg_on_complete") is False
        )
        stop_bg = bool(
            task_dict.get(
                "stop_bg_on_complete",
                isinstance(lease, cc.CampaignApprovalLease)
                or env_phase == "INVESTIGATE"
                or ("item_groups" in task_dict)
                or ("waves" in task_dict),
            )
        )
        stop_bg_step: dict[str, Any] = {"cmd": "stop_bg", "keep_browser_open": True} if keep_browser_open else {"cmd": "stop_bg"}
        if env_phase == "INVESTIGATE":
            cc.validate_phase0_investigate_steps(task_dict, slot="desktop")
            steps = task_dict.get("steps") if isinstance(task_dict.get("steps"), list) else (
                [task_dict] if "cmd" in task_dict else []
            )
            results: list[dict[str, Any]] = []
            teardown_stop_bg_verified = False
            prev_leased = self._batch_preauthorized
            prev_epoch = self._batch_start_epoch
            self._batch_preauthorized = False
            self._batch_start_epoch = self._current_takeover_epoch()
            try:
                for step in steps:
                    self.epoch_guard.validate_step(step)
                    results.append(self.execute_step(step))
            finally:
                self._batch_preauthorized = prev_leased
                self._batch_start_epoch = prev_epoch
                if stop_bg or keep_browser_open:
                    stop_res = self.execute_step(stop_bg_step)
                    teardown_stop_bg_verified = isinstance(stop_res, dict) and stop_res.get("ok") is not False
            all_ok = all(not isinstance(r, dict) or r.get("ok") is not False for r in results)
            return {
                "ok": all_ok,
                "status": "completed" if all_ok else "error",
                "phase": "INVESTIGATE",
                "approvals_before_execution": 0,
                "approvals_during_execution": 0,
                "approvals_after_execution": 0,
                "teardown_stop_bg_verified": teardown_stop_bg_verified,
                "hitl_prompts_triggered": 0,
                "steps_executed": len(results),
                "results": results,
                "unexpected_findings": [],
            }

        if lease is None or not lease.preauthorized:
            raise cc.UnleasedMutationError("UNLEASED_MUTATION_FORBIDDEN: missing preauthorized lease")
        if isinstance(lease, cc.CampaignApprovalLease):
            self.budget_guard.lock_from_lease(lease)

        if isinstance(task_dict.get("item_groups"), list):
            teardown_stop_bg_verified = False
            prev_leased = self._batch_preauthorized
            prev_epoch = self._batch_start_epoch
            self._batch_preauthorized = True
            self._batch_start_epoch = self._current_takeover_epoch()
            try:
                executed_actions, unexpected_findings, aborted = execute_item_groups_with_deferral(
                    task_dict["item_groups"],
                    step_executor=lambda step, _w, _s: self.execute_step(step),
                    wave_index=lease.wave_index if isinstance(lease, cc.CampaignApprovalLease) else 0,
                    now_ms=now_ms,
                    slot="desktop",
                    epoch_guard=self.epoch_guard,
                )
            finally:
                self._batch_preauthorized = prev_leased
                self._batch_start_epoch = prev_epoch
                stop_res = self.execute_step(stop_bg_step)
                teardown_stop_bg_verified = isinstance(stop_res, dict) and stop_res.get("ok") is not False
            return {
                "ok": not aborted,
                "status": "COMPLETED_WITH_SKIPS" if unexpected_findings else "COMPLETED",
                "task_id": lease.task_id,
                "target_nickname": lease.target_nickname,
                "target_slot": lease.target_slot,
                "approvals_before_execution": 1,
                "approvals_during_execution": 0,
                "approvals_after_execution": 0,
                "hitl_prompts_triggered": 0,
                "teardown_stop_bg_verified": teardown_stop_bg_verified,
                "steps_executed": len(executed_actions),
                "executed_actions": executed_actions,
                "unexpected_findings": unexpected_findings,
            }

        if isinstance(task_dict.get("waves"), list):
            if not isinstance(lease, cc.CampaignApprovalLease):
                raise cc.UnleasedMutationError("UNLEASED_MUTATION_FORBIDDEN: waves[] requires CampaignApprovalLease")
            plan_for_runner = dict(task_dict)
            if plan_for_runner.get("approved_items") is None:
                plan_for_runner["approved_items"] = task_dict["waves"] or []
            if not isinstance(plan_for_runner.get("policy_rules"), list):
                cmds: list[str] = []

                def _collect(node: Any) -> None:
                    if isinstance(node, dict):
                        if isinstance(node.get("cmd"), str):
                            cmds.append(str(node["cmd"]))
                        for key in ("steps", "item_groups", "waves", "items", "recovery_nav", "scroll_steps"):
                            _collect(node.get(key))
                    elif isinstance(node, list):
                        for item in node:
                            _collect(item)

                _collect(plan_for_runner)
                plan_for_runner["policy_rules"] = [{
                    "effect": "permit",
                    "actions": sorted(set(cmds)) or ["*"],
                    "principals": ["agent", "*"],
                    "surfaces": ["*"],
                }]
            expected_plan_digest = cc.compute_plan_digest_sha256(plan_for_runner["approved_items"])
            if not cc._safe_digest_eq(lease.plan_digest_sha256, expected_plan_digest):
                # Align with CampaignApprovalLease sealed directly over task_dict["waves"]
                raise cc.ChaosSecurityError("PLAN_DIGEST_MISMATCH", "waves[] plan_digest_sha256 mismatch")
            runner = CampaignRunner(budget_guard=self.budget_guard)
            teardown_stop_bg_verified = False
            prev_leased = self._batch_preauthorized
            prev_epoch = self._batch_start_epoch
            self._batch_preauthorized = True
            self._batch_start_epoch = self._current_takeover_epoch()
            try:
                rep = runner.run_preapproved_campaign(
                    plan_for_runner,
                    lease,
                    step_executor=lambda step, _w, _s: self.execute_step(step),
                    stop_bg_fn=lambda: None,
                    now_ms=now_ms,
                    epoch_guard=self.epoch_guard,
                )
            finally:
                self._batch_preauthorized = prev_leased
                self._batch_start_epoch = prev_epoch
                stop_res = self.execute_step(stop_bg_step)
                teardown_stop_bg_verified = isinstance(stop_res, dict) and stop_res.get("ok") is not False
            return {
                "ok": bool(rep["ok"]),
                "status": rep["status"],
                "task_id": lease.task_id,
                "target_nickname": lease.target_nickname,
                "target_slot": lease.target_slot,
                "approvals_before_execution": rep["approvals_before_execution"],
                "approvals_during_execution": 0,
                "approvals_after_execution": 0,
                "hitl_prompts_triggered": 0,
                "teardown_stop_bg_verified": teardown_stop_bg_verified,
                "steps_executed": len(rep["executed_actions"]),
                "executed_actions": rep["executed_actions"],
                "unexpected_findings": rep["unexpected_findings"],
            }

        steps = task_dict.get("steps") if isinstance(task_dict.get("steps"), list) else (
            [{"cmd": task_dict["cmd"], **{k: v for k, v in task_dict.items() if k not in ("cmd", "task_id", "stop_bg_on_complete")}}]
            if "cmd" in task_dict
            else []
        )
        results = []
        unexpected_findings: list[dict[str, Any]] = []
        all_ok = True
        ts_ms = int(now_ms if now_ms is not None else round(time.time() * 1000))
        teardown_stop_bg_verified = False
        prev_leased = self._batch_preauthorized
        prev_epoch = self._batch_start_epoch
        self._batch_preauthorized = True
        self._batch_start_epoch = self._current_takeover_epoch()
        try:
            for idx, step in enumerate(steps):
                self.epoch_guard.validate_step(step)
                lease.authorize_step(idx, step, now_ms=now_ms)
                res = self.execute_step(step)
                res_dict = res if isinstance(res, dict) else {"ok": True, "result": res}
                results.append(res_dict)
                if res_dict.get("error_code") == "USER_TAKEOVER_EPOCH_REVOKED":
                    unexpected_findings.append({
                        "step_index": idx,
                        "cmd": str(step.get("cmd") or ""),
                        "reason": "USER_TAKEOVER_EPOCH_REVOKED",
                        "action": "ABORTED_BY_USER_TAKEOVER",
                        "timestamp_ms": ts_ms,
                    })
                    all_ok = False
                    break
                if res_dict.get("transport_uncertain"):
                    if cc.resolve_step_retry_policy(step, transport_uncertain=True) == cc.UNKNOWN_NO_RETRY:
                        unexpected_findings.append({
                            "step_index": idx,
                            "cmd": str(step.get("cmd") or ""),
                            "reason": cc.UNKNOWN_NO_RETRY,
                            "action": "SKIPPED_LEFT_UNTOUCHED",
                            "timestamp_ms": ts_ms,
                        })
                        all_ok = False
                        break
                if res_dict.get("ok") is False:
                    if str(step.get("on_fail") or "").strip().lower() == "skip_and_record":
                        excerpt = scrub_sensitive_telemetry(
                            str(res_dict.get("error") or res_dict.get("stderr") or res_dict.get("stdout") or "unknown")
                        )[:512]
                        unexpected_findings.append({
                            "step_index": idx,
                            "cmd": str(step.get("cmd") or ""),
                            "reason": f"STEP_FAILED:{excerpt}",
                            "action": "SKIPPED_LEFT_UNTOUCHED",
                            "timestamp_ms": ts_ms,
                        })
                        continue
                    all_ok = False
        finally:
            self._batch_preauthorized = prev_leased
            self._batch_start_epoch = prev_epoch
            if stop_bg or keep_browser_open:
                stop_res = self.execute_step(stop_bg_step)
                teardown_stop_bg_verified = isinstance(stop_res, dict) and stop_res.get("ok") is not False
        status = "error" if not all_ok else ("COMPLETED_WITH_SKIPS" if unexpected_findings else "completed")
        return {
            "ok": all_ok,
            "status": status,
            "task_id": lease.task_id,
            "target_nickname": lease.target_nickname,
            "target_slot": lease.target_slot,
            "batch_preauthorized": True,
            "approvals_before_execution": 1,
            "approvals_during_execution": 0,
            "approvals_after_execution": 0,
            "hitl_prompts_triggered": 0,
            "teardown_stop_bg_verified": teardown_stop_bg_verified,
            "steps_sha256": lease.steps_sha256,
            "steps_executed": len(results),
            "results": results,
            "unexpected_findings": unexpected_findings,
        }

    def reap_if_idle(self, idle_timeout_s: float = 90.0, now_monotonic: float | None = None) -> bool:
        curr = now_monotonic if now_monotonic is not None else time.monotonic()
        last_browser = self.browser.last_activity_monotonic or self.last_activity_monotonic
        if self.browser.active and (curr - last_browser) >= idle_timeout_s:
            self.browser.close_session()
            return True
        return False
