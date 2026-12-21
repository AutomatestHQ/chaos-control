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
