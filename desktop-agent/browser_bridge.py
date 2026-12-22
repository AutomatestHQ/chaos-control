#!/usr/bin/env python3
"""
browser_bridge.py - Local browser bridge hardening (#127 / CC-W3).

- Profile lockfile PID liveness via os.kill(pid, 0) instead of blind retries.
- Bearer auth headers on both CDP `/json/version` discovery and the WebSocket upgrade.
- Host/Origin loopback validation (DNS-rebinding defence) via core.transport_guards.

Pure Python stdlib, zero `input()`.
"""

from __future__ import annotations

import base64
import json
import os
import sys
import urllib.request
from pathlib import Path
from typing import Any, Callable
from urllib.parse import urlsplit

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from core.transport_guards import validate_loopback_request  # noqa: E402

PROFILE_LOCKED = "PROFILE_LOCKED"
CDP_AUTH_REQUIRED = "CDP_AUTH_REQUIRED"
NON_LOOPBACK_REFUSED = "NON_LOOPBACK_REFUSED"
LOCKFILE_NAMES = ("SingletonLock", "lockfile")
_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1", "[::1]"})


class BrowserBridgeError(RuntimeError):
    def __init__(self, error_code: str, detail: str = "") -> None:
        super().__init__(f"{error_code}: {detail}" if detail else error_code)
        self.error_code = error_code


def read_lockfile_pid(path: str | os.PathLike[str]) -> int | None:
    """Chromium SingletonLock is a symlink `host-<pid>`; other locks hold the pid as text."""
    p = Path(path)
    try:
        raw = os.readlink(p) if p.is_symlink() else p.read_text(encoding="utf-8", errors="replace")[:64]
    except OSError:
        return None
    tail = str(raw).strip().rsplit("-", 1)[-1]
    return int(tail) if tail.isdigit() and int(tail) > 0 else None


def pid_alive(pid: int, kill: Callable[[int, int], None] = os.kill) -> bool:
    try:
        kill(int(pid), 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True  # exists, owned by another user
    return True


def check_profile_lock(profile_dir: str | os.PathLike[str], kill: Callable[[int, int], None] = os.kill) -> dict[str, Any]:
    for name in LOCKFILE_NAMES:
        lock = Path(profile_dir) / name
        if not (lock.exists() or lock.is_symlink()):
            continue
        pid = read_lockfile_pid(lock)
        if pid is not None and pid_alive(pid, kill):
            return {"locked": True, "stale": False, "pid": pid, "lockfile": name, "error_code": PROFILE_LOCKED}
        return {"locked": False, "stale": True, "pid": pid, "lockfile": name, "retry": False}
    return {"locked": False, "stale": False, "pid": None, "lockfile": None, "retry": False}


def cdp_auth_headers(token: str) -> dict[str, str]:
    tok = str(token or "")
    if not tok or any(c in tok for c in "\r\n\x00 "):
        raise BrowserBridgeError(CDP_AUTH_REQUIRED, "bearer token missing or malformed")
    return {"Authorization": f"Bearer {tok}"}


def _require_loopback_url(url: str) -> None:
    host = (urlsplit(url).hostname or "").lower()
    if host not in _LOOPBACK_HOSTS:
        raise BrowserBridgeError(NON_LOOPBACK_REFUSED, host or "<empty>")


def build_version_request(host: str, port: int, token: str) -> urllib.request.Request:
    url = f"http://{host}:{int(port)}/json/version"
    _require_loopback_url(url)
    return urllib.request.Request(url, headers={**cdp_auth_headers(token), "Accept": "application/json"})


def websocket_upgrade_headers(ws_url: str, token: str, *, key: bytes | None = None) -> dict[str, str]:
    _require_loopback_url(ws_url)
    parts = urlsplit(ws_url)
    return {
        **cdp_auth_headers(token),
        "Host": parts.netloc,
        "Upgrade": "websocket",
        "Connection": "Upgrade",
        "Sec-WebSocket-Version": "13",
        "Sec-WebSocket-Key": base64.b64encode(key if key is not None else os.urandom(16)).decode("ascii"),
    }


def discover_cdp(
    host: str,
    port: int,
    token: str,
    *,
    opener: Callable[..., Any] = urllib.request.urlopen,
    timeout: float = 5.0,
) -> dict[str, Any]:
    req = build_version_request(host, port, token)
    with opener(req, timeout=timeout) as resp:
        data = json.loads(resp.read(65536).decode("utf-8"))
    ws_url = str(data.get("webSocketDebuggerUrl") or "")
    return {
        "browser": data.get("Browser"),
        "ws_url": ws_url,
        "ws_headers": websocket_upgrade_headers(ws_url, token),
    }


def guard_bridge_request(headers: dict[str, str]) -> bool:
    """True only when Host and Origin are loopback (blocks DNS rebinding)."""
    lowered = {str(k).lower(): v for k, v in (headers or {}).items()}
    return bool(validate_loopback_request(str(lowered.get("host") or ""), lowered.get("origin")))


FORBIDDEN_CDP_METHODS: frozenset[str] = frozenset({
    "Runtime.enable",
    "Runtime.evaluate",
    "Runtime.callFunctionOn",
    "Runtime.runIfWaitingForDebugger",
    "Runtime.compileScript",
    "Runtime.runScript",
    "Runtime.addBinding",
    "DOM.setAttributeValue",
    "DOM.setOuterHTML",
    "DOM.removeNode",
    "DOM.setNodeValue",
    "DOM.setNodeName",
    "DOM.setAttributesAsText",
    "DOM.setFileInputFiles",
    "DOM.moveTo",
    "DOM.copyTo",
    "DOM.focus",
    "Page.addScriptToEvaluateOnNewDocument",
    "Page.addScriptToLoadOnNewDocument",
    "Page.setDocumentContent",
    "Debugger.evaluateOnCallFrame",
    "Debugger.setScriptSource",
})
_FORBIDDEN_CDP_METHODS_LOWER: frozenset[str] = frozenset(m.lower() for m in FORBIDDEN_CDP_METHODS)


def validate_cdp_som_commands(commands: list[dict[str, Any]] | tuple[dict[str, Any], ...]) -> None:
    """Fail closed if screenshot-SoM flow tries to enable Runtime or mutate the DOM."""
    for cmd in commands:
        method = str((cmd or {}).get("method") or "").strip()
        if method.lower() in _FORBIDDEN_CDP_METHODS_LOWER:
            raise BrowserBridgeError("CDP_DOM_MUTATION_FORBIDDEN", f"forbidden CDP method: {method}")


_SOM_PALETTE: tuple[tuple[int, int, int], ...] = (
    (255, 64, 64),
    (64, 200, 255),
    (64, 255, 128),
    (255, 200, 32),
    (200, 96, 255),
)


def paint_som_overlay_pixels(
    pixels: bytes | bytearray,
    *,
    width: int,
    height: int,
    boxes: list[dict[str, Any]],
    channels: int = 3,
    thickness: int = 2,
) -> tuple[bytes, list[str]]:
    """Paint SoM bounding boxes directly onto a screenshot buffer copy (zero Runtime.enable / zero DOM mutation)."""
    if (
        isinstance(width, bool)
        or isinstance(height, bool)
        or isinstance(channels, bool)
        or isinstance(thickness, bool)
        or channels not in (3, 4)
        or width <= 0
        or height <= 0
    ):
        raise BrowserBridgeError("INVALID_FRAME_GEOMETRY", "invalid width/height/channels")
    expected = width * height * channels
    if len(pixels) != expected:
        raise BrowserBridgeError("INVALID_FRAME_GEOMETRY", f"expected {expected} bytes, got {len(pixels)}")
    buf = bytearray(pixels)
    stride = width * channels
    req_thick = max(1, min(8, int(thickness)))
    shown_ids: list[str] = []

    for idx, box in enumerate(boxes):
        if not isinstance(box, dict):
            continue
        raw_rect = box.get("bounds")
        if not (isinstance(raw_rect, (list, tuple)) and len(raw_rect) == 4):
            continue
        if any(isinstance(v, bool) for v in raw_rect):
            continue
        rx0, ry0, rx1, ry1 = (int(raw_rect[0]), int(raw_rect[1]), int(raw_rect[2]), int(raw_rect[3]))
        if rx1 <= rx0 or ry1 <= ry0 or rx1 <= 0 or ry1 <= 0 or rx0 >= width or ry0 >= height:
            continue
        x0 = max(0, rx0)
        y0 = max(0, ry0)
        x1 = min(width, rx1)
        y1 = min(height, ry1)
        box_w = x1 - x0
        box_h = y1 - y0
        if box_w <= 0 or box_h <= 0:
            continue
        thick = max(1, min(req_thick, box_w, box_h))
        r, g, b = _SOM_PALETTE[idx % len(_SOM_PALETTE)]
        px = bytes((r, g, b, 255)) if channels == 4 else bytes((r, g, b))
        for t in range(thick):
            yt = y0 + t
            yb = y1 - 1 - t
            if yt < y1 and yb >= y0:
                for x in range(x0, x1):
                    st = yt * stride + x * channels
                    sb = yb * stride + x * channels
                    buf[st : st + channels] = px
                    buf[sb : sb + channels] = px
            xl = x0 + t
            xr = x1 - 1 - t
            if xl < x1 and xr >= x0:
                for y in range(y0, y1):
                    sl = y * stride + xl * channels
                    sr = y * stride + xr * channels
                    buf[sl : sl + channels] = px
                    buf[sr : sr + channels] = px
        eid = str(box.get("element_id") or box.get("ref") or f"@s{idx + 1}")
        shown_ids.append(eid)
    return bytes(buf), shown_ids
