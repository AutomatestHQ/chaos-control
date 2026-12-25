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
import errno
import ipaddress
import json
import os
import re
import socket
import stat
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
DEVTOOLS_ACTIVE_PORT_MISSING = "DEVTOOLS_ACTIVE_PORT_MISSING"
DEVTOOLS_ACTIVE_PORT_INVALID = "DEVTOOLS_ACTIVE_PORT_INVALID"
DEVTOOLS_PORT_STALE = "DEVTOOLS_PORT_STALE"
CDP_ATTACH_CONSENT_REQUIRED = "CDP_ATTACH_CONSENT_REQUIRED"
LOCKFILE_NAMES = ("SingletonLock", "lockfile")
_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1", "[::1]"})
_DEVTOOLS_WS_PATH_RE = re.compile(r"^/devtools/browser/[A-Za-z0-9._-]{8,128}$")
_DEVTOOLS_WS_REDACT_RE = re.compile(
    r"(?i)(wss?://(?:127\.0\.0\.1|localhost|\[::1\]|::1):\d+/devtools/browser/)[A-Za-z0-9._-]+"
)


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


def redact_devtools_ws_url(text: str) -> str:
    """Redact bearer DevToolsActivePort capability UUIDs from logs, errors, and telemetry."""
    return _DEVTOOLS_WS_REDACT_RE.sub(r"\1[REDACTED]", str(text or ""))


def cdp_auth_headers(token: str) -> dict[str, str]:
    tok = str(token or "")
    if not tok or any(c in tok for c in "\r\n\x00 "):
        raise BrowserBridgeError(CDP_AUTH_REQUIRED, "bearer token missing or malformed")
    return {"Authorization": f"Bearer {tok}"}


def optional_cdp_auth_headers(token: str | None = None, *, require_auth: bool = False) -> dict[str, str]:
    tok = str(token or "")
    if not tok:
        if require_auth:
            raise BrowserBridgeError(CDP_AUTH_REQUIRED, "bearer token missing or malformed")
        return {}
    return cdp_auth_headers(tok)


def _require_loopback_url(url: str) -> None:
    raw = str(url or "")
    if not raw or any(ord(ch) < 0x20 or ord(ch) == 0x7F or ch.isspace() for ch in raw):
        raise BrowserBridgeError(NON_LOOPBACK_REFUSED, "malformed url")
    try:
        parts = urlsplit(raw)
    except ValueError as exc:
        raise BrowserBridgeError(NON_LOOPBACK_REFUSED, "malformed url") from exc
    if (parts.scheme or "").lower() not in {"http", "https", "ws", "wss"}:
        raise BrowserBridgeError(NON_LOOPBACK_REFUSED, "disallowed scheme")
    if parts.username is not None or parts.password is not None or "@" in (parts.netloc or ""):
        raise BrowserBridgeError(NON_LOOPBACK_REFUSED, "userinfo forbidden")
    if "%" in (parts.netloc or ""):
        raise BrowserBridgeError(NON_LOOPBACK_REFUSED, "zone id forbidden")
    try:
        port = parts.port
    except ValueError as exc:
        raise BrowserBridgeError(NON_LOOPBACK_REFUSED, "invalid port") from exc
    if port is not None and not (1 <= int(port) <= 65535):
        raise BrowserBridgeError(NON_LOOPBACK_REFUSED, "port out of range")
    host = (parts.hostname or "").lower()
    if host not in _LOOPBACK_HOSTS:
        raise BrowserBridgeError(NON_LOOPBACK_REFUSED, host or "<empty>")
    if host == "localhost":
        try:
            infos = socket.getaddrinfo("localhost", None, type=socket.SOCK_STREAM)
        except OSError as exc:
            raise BrowserBridgeError(NON_LOOPBACK_REFUSED, "localhost resolution failed") from exc
        if not infos:
            raise BrowserBridgeError(NON_LOOPBACK_REFUSED, "localhost empty resolution")
        for info in infos:
            sockaddr = info[4]
            addr = str(sockaddr[0]) if sockaddr else ""
            if not addr or "%" in addr:
                raise BrowserBridgeError(NON_LOOPBACK_REFUSED, "localhost invalid address")
            try:
                ip = ipaddress.ip_address(addr)
            except ValueError as exc:
                raise BrowserBridgeError(NON_LOOPBACK_REFUSED, addr) from exc
            if (isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None) or not ip.is_loopback:
                raise BrowserBridgeError(NON_LOOPBACK_REFUSED, f"localhost resolved non-loopback: {addr}")
    else:
        bare = host[1:-1] if (host.startswith("[") and host.endswith("]")) else host
        try:
            ip = ipaddress.ip_address(bare)
        except ValueError as exc:
            raise BrowserBridgeError(NON_LOOPBACK_REFUSED, host) from exc
        if (isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None) or not ip.is_loopback:
            raise BrowserBridgeError(NON_LOOPBACK_REFUSED, host)


def build_version_request(
    host: str,
    port: int,
    token: str = "",
    *,
    require_auth: bool = True,
) -> urllib.request.Request:
    url = f"http://{host}:{int(port)}/json/version"
    _require_loopback_url(url)
    auth = optional_cdp_auth_headers(token, require_auth=require_auth)
    return urllib.request.Request(url, headers={**auth, "Accept": "application/json"})


def websocket_upgrade_headers(
    ws_url: str,
    token: str = "",
    *,
    key: bytes | None = None,
    require_auth: bool = True,
) -> dict[str, str]:
    _require_loopback_url(ws_url)
    parts = urlsplit(ws_url)
    auth = optional_cdp_auth_headers(token, require_auth=require_auth)
    return {
        **auth,
        "Host": parts.netloc,
        "Upgrade": "websocket",
        "Connection": "Upgrade",
        "Sec-WebSocket-Version": "13",
        "Sec-WebSocket-Key": base64.b64encode(key if key is not None else os.urandom(16)).decode("ascii"),
    }


def discover_cdp(
    host: str,
    port: int,
    token: str = "",
    *,
    opener: Callable[..., Any] = urllib.request.urlopen,
    timeout: float = 5.0,
    require_auth: bool = True,
) -> dict[str, Any]:
    req = build_version_request(host, port, token, require_auth=require_auth)
    with opener(req, timeout=timeout) as resp:
        data = json.loads(resp.read(65536).decode("utf-8"))
    ws_url = str(data.get("webSocketDebuggerUrl") or "")
    return {
        "browser": data.get("Browser"),
        "ws_url": ws_url,
        "ws_url_redacted": redact_devtools_ws_url(ws_url),
        "ws_headers": websocket_upgrade_headers(ws_url, token, require_auth=require_auth),
    }


def default_user_data_dirs(
    browser_channel: str = "auto",
    *,
    platform: str | None = None,
    home: Path | None = None,
    env: dict[str, str] | None = None,
) -> list[tuple[str, Path]]:
    """Return canonical Chromium-family user-data directories in deterministic channel order."""
    plat = (platform or sys.platform).lower()
    home_dir = Path(home) if home is not None else Path.home()
    environ = env if env is not None else dict(os.environ)
    candidates: list[tuple[str, Path]] = []
    if plat.startswith("darwin"):
        base = home_dir / "Library" / "Application Support"
        candidates = [
            ("chrome", base / "Google" / "Chrome"),
            ("chromium", base / "Chromium"),
            ("edge", base / "Microsoft Edge"),
            ("brave", base / "BraveSoftware" / "Brave-Browser"),
        ]
    elif plat.startswith("win"):
        local_app = Path(environ.get("LOCALAPPDATA") or (home_dir / "AppData" / "Local"))
        candidates = [
            ("chrome", local_app / "Google" / "Chrome" / "User Data"),
            ("chromium", local_app / "Chromium" / "User Data"),
            ("edge", local_app / "Microsoft" / "Edge" / "User Data"),
            ("brave", local_app / "BraveSoftware" / "Brave-Browser" / "User Data"),
        ]
    else:
        cfg = Path(environ.get("XDG_CONFIG_HOME") or (home_dir / ".config"))
        candidates = [
            ("chrome", cfg / "google-chrome"),
            ("chromium", cfg / "chromium"),
            ("edge", cfg / "microsoft-edge"),
            ("brave", cfg / "BraveSoftware" / "Brave-Browser"),
        ]
    wanted = (browser_channel or "auto").strip().lower()
    if wanted in ("", "auto"):
        return candidates
    return [(ch, p) for ch, p in candidates if ch == wanted]


def read_devtools_active_port_file(
    user_data_dir: str | os.PathLike[str],
    *,
    expected_uid: int | None = None,
) -> dict[str, Any]:
    """Safely parse Chrome 136+/144+ `<user_data_dir>/DevToolsActivePort` (`O_NOFOLLOW`, `<= 256` B)."""
    raw_dir = str(user_data_dir or "")
    if not raw_dir or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw_dir):
        raise BrowserBridgeError(DEVTOOLS_ACTIVE_PORT_INVALID, "user_data_dir invalid")
    root = Path(raw_dir)
    if ".." in root.parts:
        raise BrowserBridgeError(DEVTOOLS_ACTIVE_PORT_INVALID, "user_data_dir traversal refused")
    if root.is_symlink() or any(parent.is_symlink() for parent in root.parents):
        raise BrowserBridgeError(DEVTOOLS_ACTIVE_PORT_INVALID, "user_data_dir symlink component refused")
    target = root / "DevToolsActivePort"
    o_nofollow = getattr(os, "O_NOFOLLOW", 0)
    o_nonblock = getattr(os, "O_NONBLOCK", 0)
    o_cloexec = getattr(os, "O_CLOEXEC", 0)
    o_directory = getattr(os, "O_DIRECTORY", 0)
    flags = os.O_RDONLY | o_nonblock | o_nofollow | o_cloexec
    fd = -1
    dfd = -1
    uid_check = os.geteuid() if (expected_uid is None and hasattr(os, "geteuid")) else expected_uid
    dir_st = None
    try:
        if os.name == "posix" and os.open in os.supports_dir_fd and o_directory:
            try:
                dfd = os.open(root, os.O_RDONLY | o_directory | o_nofollow | o_cloexec)
            except FileNotFoundError as exc:
                raise BrowserBridgeError(DEVTOOLS_ACTIVE_PORT_MISSING, "user_data_dir absent") from exc
            except OSError as exc:
                if exc.errno in (getattr(errno, "ELOOP", 40), getattr(errno, "ENOTDIR", 20)):
                    raise BrowserBridgeError(DEVTOOLS_ACTIVE_PORT_INVALID, "user_data_dir symlink or non-dir refused") from exc
                raise BrowserBridgeError(DEVTOOLS_ACTIVE_PORT_MISSING, f"user_data_dir unreadable ({exc.errno})") from exc
            dir_st = os.fstat(dfd)
            if not stat.S_ISDIR(dir_st.st_mode):
                raise BrowserBridgeError(DEVTOOLS_ACTIVE_PORT_INVALID, "user_data_dir must be a directory")
            if uid_check is not None and hasattr(dir_st, "st_uid") and dir_st.st_uid != uid_check:
                raise BrowserBridgeError(DEVTOOLS_ACTIVE_PORT_INVALID, "user_data_dir owner UID mismatch")
            if (stat.S_IMODE(dir_st.st_mode) & 0o022) != 0:
                raise BrowserBridgeError(DEVTOOLS_ACTIVE_PORT_INVALID, "user_data_dir must not be group/world writable")
            try:
                fd = os.open("DevToolsActivePort", flags, dir_fd=dfd)
            except FileNotFoundError as exc:
                raise BrowserBridgeError(DEVTOOLS_ACTIVE_PORT_MISSING, "DevToolsActivePort absent") from exc
            except OSError as exc:
                if exc.errno == getattr(errno, "ELOOP", 40):
                    raise BrowserBridgeError(DEVTOOLS_ACTIVE_PORT_INVALID, "DevToolsActivePort symlink refused") from exc
                raise BrowserBridgeError(DEVTOOLS_ACTIVE_PORT_MISSING, f"DevToolsActivePort unreadable ({exc.errno})") from exc
        else:
            if o_nofollow == 0 and target.is_symlink():
                raise BrowserBridgeError(DEVTOOLS_ACTIVE_PORT_INVALID, "DevToolsActivePort symlink refused")
            try:
                dir_st = os.lstat(root)
            except FileNotFoundError as exc:
                raise BrowserBridgeError(DEVTOOLS_ACTIVE_PORT_MISSING, "user_data_dir absent") from exc
            try:
                fd = os.open(target, flags)
            except FileNotFoundError as exc:
                raise BrowserBridgeError(DEVTOOLS_ACTIVE_PORT_MISSING, "DevToolsActivePort absent") from exc
            except OSError as exc:
                if exc.errno == getattr(errno, "ELOOP", 40):
                    raise BrowserBridgeError(DEVTOOLS_ACTIVE_PORT_INVALID, "DevToolsActivePort symlink refused") from exc
                raise BrowserBridgeError(DEVTOOLS_ACTIVE_PORT_MISSING, f"DevToolsActivePort unreadable ({exc.errno})") from exc
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise BrowserBridgeError(DEVTOOLS_ACTIVE_PORT_INVALID, "DevToolsActivePort must be a regular file")
        if os.name != "nt":
            file_mode = stat.S_IMODE(st.st_mode)
            dir_mode = stat.S_IMODE(dir_st.st_mode) if dir_st is not None else 0o777
            if (file_mode & 0o022) != 0:
                raise BrowserBridgeError(DEVTOOLS_ACTIVE_PORT_INVALID, "DevToolsActivePort must not be group/world writable")
            if (file_mode & 0o077) != 0 and (dir_mode & 0o077) != 0:
                raise BrowserBridgeError(
                    DEVTOOLS_ACTIVE_PORT_INVALID,
                    "DevToolsActivePort or user_data_dir must restrict group/other access (0600/0700)",
                )
        if st.st_size <= 0 or st.st_size > 256:
            raise BrowserBridgeError(DEVTOOLS_ACTIVE_PORT_INVALID, "DevToolsActivePort size out of bounds")
        if uid_check is not None and hasattr(st, "st_uid") and st.st_uid != uid_check:
            raise BrowserBridgeError(DEVTOOLS_ACTIVE_PORT_INVALID, "DevToolsActivePort owner UID mismatch")
        raw_bytes = os.read(fd, 257)
        if len(raw_bytes) == 0 or len(raw_bytes) > 256 or b"\x00" in raw_bytes:
            raise BrowserBridgeError(DEVTOOLS_ACTIVE_PORT_INVALID, "DevToolsActivePort size or NUL invalid")
        raw = raw_bytes.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise BrowserBridgeError(DEVTOOLS_ACTIVE_PORT_INVALID, "DevToolsActivePort invalid UTF-8") from exc
    finally:
        if fd >= 0:
            os.close(fd)
        if dfd >= 0:
            os.close(dfd)
    if any((ord(ch) < 0x20 and ch not in ("\r", "\n")) or ord(ch) == 0x7F for ch in raw):
        raise BrowserBridgeError(DEVTOOLS_ACTIVE_PORT_INVALID, "DevToolsActivePort contains control characters")
    lines = [ln.strip() for ln in raw.splitlines() if ln.strip()]
    if len(lines) != 2 or not lines[0].isascii() or not lines[0].isdigit():
        raise BrowserBridgeError(DEVTOOLS_ACTIVE_PORT_INVALID, "DevToolsActivePort malformed lines")
    port = int(lines[0])
    ws_path = lines[1]
    if ".." in ws_path or not (1024 <= port <= 65535) or not _DEVTOOLS_WS_PATH_RE.fullmatch(ws_path):
        raise BrowserBridgeError(DEVTOOLS_ACTIVE_PORT_INVALID, "DevToolsActivePort port or ws_path invalid")
    ws_url = f"ws://127.0.0.1:{port}{ws_path}"
    _require_loopback_url(ws_url)
    return {
        "port": port,
        "ws_path": ws_path,
        "ws_url": ws_url,
        "ws_url_redacted": redact_devtools_ws_url(ws_url),
    }


def _default_loopback_tcp_probe(host: str, port: int, timeout_s: float) -> bool:
    if host not in _LOOPBACK_HOSTS:
        return False
    try:
        with socket.create_connection((host, int(port)), timeout=max(0.05, float(timeout_s))):
            return True
    except OSError:
        return False


def classify_cdp_attach_error(
    error_text: str = "",
    *,
    port_open: bool = True,
    timed_out: bool = False,
) -> str:
    """Classify Chrome 136+/144+ attach failure into missing, stale, or local consent required."""
    low = str(error_text or "").lower()
    if any(tok in low for tok in ("enoent", "file not found", "devtoolsactiveport absent")):
        return DEVTOOLS_ACTIVE_PORT_MISSING
    if not port_open or any(tok in low for tok in ("econnrefused", "connection refused", "lock inactive")):
        return DEVTOOLS_PORT_STALE
    if timed_out or any(
        tok in low
        for tok in (
            "timeout",
            "timed out",
            "consent",
            "allow remote debugging",
            "rejected",
            "403",
            "401",
            "websocket upgrade",
            "handshake",
        )
    ):
        return CDP_ATTACH_CONSENT_REQUIRED
    return DEVTOOLS_PORT_STALE


def probe_cdp_handshake_consent(
    ws_url: str,
    *,
    timeout_s: float = 1.0,
    tcp_probe: Callable[[str, int, float], bool] | None = None,
    handshake_fn: Callable[[str, float], dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Bounded Chrome 136+/144+ handshake check distinguishing stale port vs awaiting user consent."""
    _require_loopback_url(ws_url)
    parts = urlsplit(ws_url)
    host = parts.hostname or "127.0.0.1"
    port = int(parts.port or 9222)
    probe_fn = tcp_probe or _default_loopback_tcp_probe
    if not probe_fn(host, port, min(0.5, max(0.05, float(timeout_s)))):
        return {
            "ok": False,
            "error_code": DEVTOOLS_PORT_STALE,
            "ws_url_redacted": redact_devtools_ws_url(ws_url),
        }
    if handshake_fn is not None:
        try:
            res = handshake_fn(ws_url, float(timeout_s))
            if isinstance(res, dict) and res.get("ok"):
                return {
                    "ok": True,
                    "ws_url_redacted": redact_devtools_ws_url(ws_url),
                }
            code = classify_cdp_attach_error(
                str((res or {}).get("error") or ""),
                port_open=True,
                timed_out=bool((res or {}).get("timed_out")),
            )
            return {
                "ok": False,
                "error_code": code,
                "ws_url_redacted": redact_devtools_ws_url(ws_url),
            }
        except TimeoutError:
            return {
                "ok": False,
                "error_code": CDP_ATTACH_CONSENT_REQUIRED,
                "ws_url_redacted": redact_devtools_ws_url(ws_url),
            }
        except Exception as exc:
            code = classify_cdp_attach_error(redact_devtools_ws_url(str(exc)), port_open=True)
            return {
                "ok": False,
                "error_code": code,
                "ws_url_redacted": redact_devtools_ws_url(ws_url),
            }
    return {
        "ok": True,
        "ws_url_redacted": redact_devtools_ws_url(ws_url),
    }


def discover_devtools_active_port(
    browser_channel: str = "auto",
    *,
    user_data_dir: str | os.PathLike[str] | None = None,
    tcp_probe: Callable[[str, int, float], bool] | None = None,
    kill: Callable[[int, int], None] = os.kill,
    probe_timeout_s: float = 0.5,
    expected_uid: int | None = None,
) -> dict[str, Any]:
    """Discover a live signed-in Chrome 136+/144+ DevToolsActivePort WebSocket endpoint on 127.0.0.1."""
    probe_fn = tcp_probe or _default_loopback_tcp_probe
    if user_data_dir is not None:
        search_roots = [(str(browser_channel or "custom").lower(), Path(user_data_dir))]
    else:
        search_roots = default_user_data_dirs(browser_channel)
    last_err: BrowserBridgeError | None = None
    for ch, root in search_roots:
        try:
            parsed = read_devtools_active_port_file(root, expected_uid=expected_uid)
        except BrowserBridgeError as exc:
            if exc.error_code != DEVTOOLS_ACTIVE_PORT_MISSING or last_err is None:
                last_err = exc
            continue
        lock = check_profile_lock(root, kill=kill)
        if not lock.get("locked"):
            last_err = BrowserBridgeError(DEVTOOLS_PORT_STALE, f"{ch} profile lock inactive")
            continue
        if not probe_fn("127.0.0.1", parsed["port"], probe_timeout_s):
            last_err = BrowserBridgeError(DEVTOOLS_PORT_STALE, f"{ch} loopback port {parsed['port']} unreachable")
            continue
        return {
            "ok": True,
            "channel": ch,
            "port": parsed["port"],
            "pid": lock.get("pid"),
            "ws_url": parsed["ws_url"],
            "ws_url_redacted": parsed["ws_url_redacted"],
        }
    if last_err is not None:
        raise last_err
    raise BrowserBridgeError(DEVTOOLS_ACTIVE_PORT_MISSING, "No live DevToolsActivePort found")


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
