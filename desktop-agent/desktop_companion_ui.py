#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""
desktop_companion_ui.py - Cross-OS Localhost-Only Desktop Companion GUI App (#346 Wave 6).

Pure-stdlib Python HTTP + RFC6455 WebSocket server with zero JRE and zero PySide6
dependencies. Derives all visual & motion tokens directly from Caliber Design System
v2.1 (`caliber_desktop_kit.py`).

Security invariants:
- Binds strictly to 127.0.0.1 (ephemeral port 0 by default; fails closed otherwise).
- Per-launch 32-byte CSPRNG bootstrap token passed ONLY in URL fragment (#token=...).
- Constant-time, single-use token exchange -> HttpOnly; SameSite=Strict session cookie.
- Exact Host validation (blocks DNS rebinding with HTTP 403 HOST_FORBIDDEN).
- Exact Origin validation on mutating HTTP & WS upgrade (blocks CSWSH with HTTP 403 ORIGIN_FORBIDDEN).
- Strict X-Chaos-CSRF: 1 required on all POST endpoints.
- Strict CSP with zero 'unsafe-inline' (external /app.css and /app.js).
- Zero input() calls (Single-Approval Law), zero PII or secrets in logs/URLs.
"""

from __future__ import annotations

import argparse
import base64
import collections
import hashlib
import hmac
import http.cookies
import http.server
import importlib.util
import json
import os
import re
import resource
import secrets
import shutil
import signal
import socket
import struct
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import webbrowser
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

REPO_ROOT = Path(__file__).resolve().parents[1]
DESKTOP_AGENT_DIR = Path(__file__).resolve().parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))
if str(DESKTOP_AGENT_DIR) not in sys.path:
    sys.path.insert(0, str(DESKTOP_AGENT_DIR))

import caliber_desktop_kit as caliber_kit  # noqa: E402
from core.multi_transport_failover import (  # noqa: E402
    format_transport_banner,
    scrub_transport_detail,
)
from core.safe_fs import atomic_write_regular_file, read_regular_file  # noqa: E402
from core.version import APP_VERSION  # noqa: E402

APP_DISPLAY_NAME = "Chaos Control"
DESKTOP_ENTRY_FILENAME = "chaos-control-companion.desktop"
SESSION_COOKIE_NAME = "cc_session"
CSRF_HEADER_NAME = "X-Chaos-CSRF"
CSRF_HEADER_VALUE = "1"
WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

MAX_BODY_BYTES = 1 * 1024 * 1024
MAX_FRAME_BUFFER = 64
MAX_IMAGE_BYTES = 6 * 1024 * 1024
MAX_WS_CLIENT_PAYLOAD = 64 * 1024
MAX_WS_TEXT_LEN = 1024
MAX_WS_CLIENTS = 16
WS_SEND_TIMEOUT_SECONDS = 1.0
MAX_SESSIONS = 16
SESSION_TTL_SECONDS = 8 * 60 * 60

_ALLOWED_IMAGE_MIMES = frozenset({"image/png", "image/jpeg", "image/webp"})
_DEVICE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")
_ALLOWED_INPUT_KINDS = frozenset({
    "pointer_move",
    "pointer_down",
    "pointer_up",
    "pointer_click",
    "pointer_drag",
    "scroll",
    "key_down",
    "key_up",
    "key_text",
    "hotkey",
    "android_nav",
    "monitor_switch",
})
_ALLOWED_BUTTONS = frozenset({"left", "right", "middle", "none"})
_ALLOWED_ANDROID_NAV = frozenset({"back", "home", "recents"})
_LOOPBACK_BIND_HOST = "127.0.0.1"
_ALLOWED_REQUEST_HOSTNAMES = frozenset({"127.0.0.1", "localhost"})
_LOOPBACK_HOSTNAMES = frozenset({"127.0.0.1", "localhost", "::1"})
_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")


def _has_control_or_bidi(text: str) -> bool:
    for ch in text:
        cp = ord(ch)
        if cp < 0x20 or cp == 0x7F or (0x80 <= cp <= 0x9F):
            return True
        if cp in (0x061C, 0x200E, 0x200F, 0x2028, 0x2029):
            return True
        if 0x202A <= cp <= 0x202E or 0x2066 <= cp <= 0x2069:
            return True
    return False


def _validate_loopback_host(host: str) -> str:
    clean = str(host or "").strip()
    if clean != _LOOPBACK_BIND_HOST:
        raise ValueError("LOOPBACK_BIND_REQUIRED")
    return clean


def _validate_relay_url(relay_url: str) -> str:
    clean = str(relay_url or "").strip()
    if not clean:
        return ""
    if _has_control_or_bidi(clean) or any(ch.isspace() for ch in clean):
        raise ValueError("RELAY_URL_INVALID")
    parsed = urllib.parse.urlsplit(clean)
    if parsed.scheme.lower() not in ("http", "https"):
        raise ValueError("RELAY_URL_SCHEME_INVALID")
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise ValueError("RELAY_URL_USERINFO_FORBIDDEN")
    if parsed.query or parsed.fragment or "?" in clean or "#" in clean:
        raise ValueError("RELAY_URL_QUERY_FORBIDDEN")
    if not parsed.hostname:
        raise ValueError("RELAY_URL_HOST_MISSING")
    if parsed.scheme.lower() == "http" and parsed.hostname.lower() not in _LOOPBACK_HOSTNAMES:
        raise ValueError("INSECURE_RELAY_URL_NON_LOOPBACK")
    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError("RELAY_URL_PORT_INVALID") from exc
    if port is not None and not (1 <= port <= 65535):
        raise ValueError("RELAY_URL_PORT_INVALID")
    return clean.rstrip("/")


def _redact_relay_url(relay_url: str) -> str:
    if not relay_url:
        return ""
    try:
        parsed = urllib.parse.urlsplit(relay_url)
        if not parsed.hostname:
            return ""
        host = f"[{parsed.hostname}]" if ":" in parsed.hostname else parsed.hostname
        if parsed.port is not None:
            return f"{parsed.scheme.lower()}://{host}:{parsed.port}"
        return f"{parsed.scheme.lower()}://{host}"
    except ValueError:
        return ""


def _validate_device_id(device_id: Any) -> str:
    if not isinstance(device_id, str):
        raise ValueError("DEVICE_ID_INVALID")
    clean = device_id.strip()
    if not _DEVICE_ID_RE.fullmatch(clean):
        raise ValueError("DEVICE_ID_INVALID")
    return clean


def _validate_nickname(nickname: Any) -> str:
    if not isinstance(nickname, str):
        raise ValueError("NICKNAME_INVALID")
    clean = nickname.strip()
    if not clean or len(clean) > 64 or _has_control_or_bidi(clean):
        raise ValueError("NICKNAME_INVALID")
    return clean


def _sanitize_device_dict(raw: dict[str, Any]) -> dict[str, Any]:
    dev_id = str(raw.get("device_id") or raw.get("id") or "").strip()[:128]
    if not _DEVICE_ID_RE.fullmatch(dev_id):
        dev_id = hashlib.sha256(dev_id.encode("utf-8", "replace")).hexdigest()[:16]
    nickname = str(raw.get("nickname") or raw.get("label") or dev_id).strip()[:64]
    if _has_control_or_bidi(nickname):
        nickname = dev_id[:64]
    platform = str(raw.get("platform") or "linux").strip().lower()[:24]
    transport = str(raw.get("transport") or "WSS").strip().upper()[:12]
    if transport not in ("WSS", "WS", "HTTPS", "HTTP", "LAN", "USB"):
        transport = "WSS"
    displays_raw = raw.get("displays", 1)
    if isinstance(displays_raw, list):
        display_count = max(1, min(16, len(displays_raw)))
    elif isinstance(displays_raw, int) and not isinstance(displays_raw, bool):
        display_count = max(1, min(16, displays_raw))
    else:
        display_count = 1
    out: dict[str, Any] = {
        "device_id": dev_id,
        "nickname": nickname,
        "platform": platform,
        "transport": transport,
        "online": bool(raw.get("online", False)),
        "display_count": display_count,
        "capabilities": [
            str(c)[:32]
            for c in list(raw.get("capabilities") or ())[:16]
            if isinstance(c, str) and not _has_control_or_bidi(c)
        ],
    }
    for ts_key in ("last_seen_ms", "offline_since_ms"):
        raw_ts = raw.get(ts_key)
        if isinstance(raw_ts, (int, float)) and not isinstance(raw_ts, bool) and 0 < raw_ts < 1e15:
            out[ts_key] = int(raw_ts)
    return out


def _detect_rss_mib() -> float:
    statm = Path("/proc/self/statm")
    if statm.is_file():
        try:
            parts = statm.read_text(encoding="ascii").split()
            if len(parts) >= 2:
                rss_pages = int(parts[1])
                page_size = os.sysconf("SC_PAGE_SIZE")
                return round((rss_pages * page_size) / (1024.0 * 1024.0), 2)
        except (OSError, ValueError):
            pass
    try:
        rss = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        divisor = 1024.0 * 1024.0 if sys.platform == "darwin" else 1024.0
        return round(rss / divisor, 2)
    except OSError:
        return 0.0


def _detect_crypto_backend() -> str:
    try:
        if importlib.util.find_spec("cryptography") is not None:
            return "cryptography"
    except (ImportError, ValueError):
        pass
    return "stdlib-fallback"


def _detect_x11_readiness() -> dict[str, Any]:
    display = bool(os.environ.get("DISPLAY", "").strip())
    wayland = bool(os.environ.get("WAYLAND_DISPLAY", "").strip())
    has_xdotool = shutil.which("xdotool") is not None
    has_xrandr = shutil.which("xrandr") is not None
    return {
        "ready": display and (has_xdotool or has_xrandr),
        "display_present": display,
        "wayland_present": wayland,
        "xdotool": has_xdotool,
        "xrandr": has_xrandr,
    }


def _validate_image_magic(mime: str, raw: bytes) -> bool:
    if mime == "image/png":
        return len(raw) >= 8 and raw.startswith(b"\x89PNG\r\n\x1a\n")
    if mime == "image/jpeg":
        return len(raw) >= 3 and raw.startswith(b"\xff\xd8\xff")
    if mime == "image/webp":
        return len(raw) >= 12 and raw[:4] == b"RIFF" and raw[8:12] == b"WEBP"
    return False


def _parse_flag_secure(value: Any) -> bool:
    """Strictly parse FLAG_SECURE / redaction booleans (avoid Python bool('false') == True DoS)."""
    if value is None:
        return False
    if isinstance(value, bool):
        return value
    if isinstance(value, int):
        if value in (0, 1):
            return bool(value)
        raise ValueError("FRAME_FLAG_SECURE_INVALID")
    if isinstance(value, str):
        norm = value.strip().lower()
        if norm in ("", "false", "0", "no"):
            return False
        return True
    raise ValueError("FRAME_FLAG_SECURE_INVALID")


def validate_stream_frame(frame: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(frame, dict):
        raise ValueError("FRAME_INVALID")
    mime = str(frame.get("mime") or "image/png").strip().lower()
    if mime not in _ALLOWED_IMAGE_MIMES:
        raise ValueError("FRAME_MIME_INVALID")

    is_flag_secure = any(
        _parse_flag_secure(frame.get(key))
        for key in ("flag_secure", "secure_redacted", "redacted")
    )

    width = frame.get("width", 0)
    height = frame.get("height", 0)
    if isinstance(width, bool) or not isinstance(width, int) or not (0 <= width <= 16384):
        raise ValueError("FRAME_DIMENSION_INVALID")
    if isinstance(height, bool) or not isinstance(height, int) or not (0 <= height <= 16384):
        raise ValueError("FRAME_DIMENSION_INVALID")

    seq = frame.get("seq", 0)
    if isinstance(seq, bool) or not isinstance(seq, int) or seq < 0:
        seq = 0
    ts_ms = frame.get("ts_ms")
    if isinstance(ts_ms, bool) or not isinstance(ts_ms, (int, float)):
        ts_ms = int(time.time() * 1000)
    latency_ms = frame.get("latency_ms", 0)
    if isinstance(latency_ms, bool) or not isinstance(latency_ms, (int, float)) or latency_ms < 0:
        latency_ms = 0
    device_id = ""
    if frame.get("device_id"):
        device_id = _validate_device_id(frame.get("device_id"))

    if is_flag_secure:
        return {
            "type": "stream.frame",
            "device_id": device_id,
            "mime": mime,
            "data_b64": "",
            "width": width,
            "height": height,
            "seq": seq,
            "ts_ms": int(ts_ms),
            "latency_ms": round(float(latency_ms), 2),
            "fps": 0.0,
            "hud_excluded": True,
            "flag_secure": True,
            "redacted": True,
        }

    b64_data = frame.get("data_b64")
    if not isinstance(b64_data, str) or not b64_data.strip():
        raise ValueError("FRAME_DATA_MISSING")
    clean_b64 = "".join(b64_data.split())
    try:
        raw_bytes = base64.b64decode(clean_b64, validate=True)
    except (ValueError, base64.binascii.Error) as exc:
        raise ValueError("FRAME_BASE64_INVALID") from exc
    if not raw_bytes or len(raw_bytes) > MAX_IMAGE_BYTES:
        raise ValueError("FRAME_SIZE_INVALID")
    if not _validate_image_magic(mime, raw_bytes):
        raise ValueError("FRAME_MAGIC_INVALID")

    fps = frame.get("fps", 0.0)
    if isinstance(fps, bool) or not isinstance(fps, (int, float)) or fps < 0:
        fps = 0.0

    return {
        "type": "stream.frame",
        "device_id": device_id,
        "mime": mime,
        "data_b64": clean_b64,
        "width": width,
        "height": height,
        "seq": seq,
        "ts_ms": int(ts_ms),
        "latency_ms": round(float(latency_ms), 2),
        "fps": round(float(fps), 2),
        "hud_excluded": bool(frame.get("hud_excluded", True)),
        "flag_secure": False,
        "redacted": False,
    }


def _clamp_unit_coord(value: Any, default: float = 0.0) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return default
    f = float(value)
    if f != f:
        return default
    return max(0.0, min(1.0, round(f, 5)))


def validate_stream_input(payload: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(payload, dict):
        raise ValueError("INPUT_INVALID")
    kind = str(payload.get("kind") or payload.get("action_kind") or "").strip().lower()
    if kind not in _ALLOWED_INPUT_KINDS:
        raise ValueError("INPUT_KIND_INVALID")
    event: dict[str, Any] = {
        "type": "stream.input",
        "kind": kind,
        "ts_ms": int(time.time() * 1000),
    }
    if payload.get("device_id"):
        event["device_id"] = _validate_device_id(payload.get("device_id"))

    if kind in ("pointer_move", "pointer_down", "pointer_up", "pointer_click", "pointer_drag", "scroll"):
        event["x"] = _clamp_unit_coord(payload.get("x", 0.0))
        event["y"] = _clamp_unit_coord(payload.get("y", 0.0))
        button = str(payload.get("button") or "left").strip().lower()
        event["button"] = button if button in _ALLOWED_BUTTONS else "left"
        if kind == "scroll":
            dx = payload.get("delta_x", 0.0)
            dy = payload.get("delta_y", 0.0)
            event["delta_x"] = max(-2000.0, min(2000.0, float(dx) if isinstance(dx, (int, float)) and not isinstance(dx, bool) else 0.0))
            event["delta_y"] = max(-2000.0, min(2000.0, float(dy) if isinstance(dy, (int, float)) and not isinstance(dy, bool) else 0.0))

    if kind in ("key_down", "key_up", "hotkey"):
        key = str(payload.get("key") or "")[:64]
        if not key or _has_control_or_bidi(key):
            raise ValueError("INPUT_KEY_INVALID")
        event["key"] = key
        mods = payload.get("modifiers")
        if not isinstance(mods, dict):
            mods = {}
        event["modifiers"] = {
            "ctrl": bool(mods.get("ctrl", payload.get("ctrl", False))),
            "alt": bool(mods.get("alt", payload.get("alt", False))),
            "shift": bool(mods.get("shift", payload.get("shift", False))),
            "meta": bool(mods.get("meta", payload.get("meta", False))),
        }

    if kind == "key_text":
        text = str(payload.get("text") or "")
        if not text or len(text) > MAX_WS_TEXT_LEN or "\x00" in text:
            raise ValueError("INPUT_TEXT_INVALID")
        event["text"] = text

    if kind == "android_nav":
        nav = str(payload.get("nav") or payload.get("action") or "").strip().lower()
        if nav not in _ALLOWED_ANDROID_NAV:
            raise ValueError("ANDROID_NAV_INVALID")
        event["nav"] = nav

    if kind == "monitor_switch":
        idx = payload.get("display_index", 0)
        if isinstance(idx, bool) or not isinstance(idx, int) or not (0 <= idx <= 15):
            raise ValueError("DISPLAY_INDEX_INVALID")
        event["display_index"] = idx

    return event


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> Any:
        raise urllib.error.HTTPError(req.full_url, code, "REDIRECT_BLOCKED", headers, fp)


def _clean_secret_value(raw: str) -> str:
    val = str(raw or "").strip()
    if not val:
        return ""
    if _has_control_or_bidi(val) or "\r" in val or "\n" in val or "\x00" in val:
        raise ValueError("RELAY_SECRET_INVALID")
    return val


def _resolve_relay_secret(explicit: str, secrets_dir: Path | None) -> str:
    if explicit:
        return _clean_secret_value(explicit)
    for env_name in ("CHAOS_RELAY_SECRET", "CHAOS_CONTROL_SECRET"):
        env_val = os.environ.get(env_name, "").strip()
        if env_val:
            return _clean_secret_value(env_val)
    if secrets_dir is None:
        return ""
    for fname in ("relay_secret.txt", "relay_hmac_secret.hex"):
        path = secrets_dir / fname
        try:
            raw = read_regular_file(path, limit=8192, missing_ok=True)
        except (OSError, ValueError):
            raw = None
        if raw:
            try:
                return _clean_secret_value(raw.decode("utf-8"))
            except (UnicodeDecodeError, ValueError):
                return ""
    cfg_path = secrets_dir / "desktop_relay_config.json"
    try:
        raw_cfg = read_regular_file(cfg_path, limit=65536, missing_ok=True)
    except (OSError, ValueError):
        raw_cfg = None
    if raw_cfg:
        try:
            cfg = json.loads(raw_cfg.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            cfg = None
        if isinstance(cfg, dict):
            for key in ("relay_secret", "relay_secret_hex"):
                val = cfg.get(key)
                if isinstance(val, str) and val.strip():
                    try:
                        return _clean_secret_value(val)
                    except ValueError:
                        return ""
    return ""


def _unsupported_backend_response() -> dict[str, Any]:
    return {
        "ok": False,
        "error_code": "UNSUPPORTED_BACKEND",
        "error": "Stream control requires stream_handler or peer_stream_cert + stream_pop_signer",
    }


class CompanionBackend:
    """Backend adapter for device fleet, stream lifecycle, input forwarding, and doctor telemetry."""

    def __init__(
        self,
        *,
        relay_url: str = "",
        secrets_dir: str | Path | None = None,
        relay_secret: str = "",
        stream_handler: Any = None,
        device_id: str = "",
        peer_stream_cert: dict[str, Any] | None = None,
        stream_pop_signer: Callable[[str, str, int], dict[str, Any]] | None = None,
        transport_mode: str = "",
        transport_banner: str = "",
    ) -> None:
        self.relay_url = _validate_relay_url(relay_url)
        self.secrets_dir = Path(secrets_dir) if secrets_dir else None
        self._relay_secret = _resolve_relay_secret(relay_secret, self.secrets_dir)
        self._stream_handler = stream_handler
        self.device_id = _validate_device_id(device_id) if device_id else ""
        self._peer_stream_cert = dict(peer_stream_cert) if isinstance(peer_stream_cert, dict) else None
        self._stream_pop_signer = stream_pop_signer
        self._transport_mode = str(transport_mode or "").strip().lower()[:24]
        self._transport_banner = scrub_transport_detail(transport_banner) if transport_banner else ""
        self._lock = threading.Lock()
        self._devices: dict[str, dict[str, Any]] = {}
        self._active_device_id: str | None = None
        self._streaming = False
        self._session_epoch = 0
        self._relay_version = "standalone"
        self._opener = urllib.request.build_opener(_NoRedirectHandler)

    def _has_relay_stream_auth(self) -> bool:
        return bool(
            self.relay_url
            and self.device_id
            and isinstance(self._peer_stream_cert, dict)
            and callable(self._stream_pop_signer)
        )

    def _build_signed_stream_request(
        self,
        cmd: str,
        *,
        host_device_id: str,
        generation_epoch: int,
        extra: dict[str, Any] | None = None,
    ) -> tuple[dict[str, Any], dict[str, str]]:
        assert self._stream_pop_signer is not None
        assert self._peer_stream_cert is not None
        pop = self._stream_pop_signer(cmd, host_device_id, generation_epoch)
        if not isinstance(pop, dict):
            raise RuntimeError("STREAM_POP_SIGNER_INVALID")
        payload: dict[str, Any] = dict(extra) if extra else {}
        payload.update({
            "src_device_id": self.device_id,
            "host_device_id": host_device_id,
            "dst_device_id": host_device_id,
            "generation_epoch": generation_epoch,
            "peer_stream_cert": dict(self._peer_stream_cert),
            "stream_pop": pop,
        })
        return payload, {"X-Chaos-Device-Id": self.device_id}

    def _device_slot(self, device_id: str) -> str:
        with self._lock:
            dev = self._devices.get(device_id)
        plat = str((dev or {}).get("platform") or "").strip().lower()
        if plat in ("android", "ios", "mobile"):
            return "mobile"
        return "desktop"

    def _relay_request(
        self,
        method: str,
        path: str,
        body: dict[str, Any] | None = None,
        *,
        extra_headers: dict[str, str] | None = None,
    ) -> dict[str, Any]:
        if not self.relay_url:
            raise RuntimeError("RELAY_NOT_CONFIGURED")
        url = f"{self.relay_url}{path}"
        data = json.dumps(body).encode("utf-8") if body is not None else None
        headers = {"Accept": "application/json"}
        if self._relay_secret:
            headers["Authorization"] = f"Bearer {self._relay_secret}"
        if extra_headers:
            for k, v in extra_headers.items():
                clean_k = str(k).strip()
                clean_v = str(v).strip()
                if not clean_k or _has_control_or_bidi(clean_k) or _has_control_or_bidi(clean_v):
                    raise ValueError("RELAY_HEADER_INVALID")
                headers[clean_k] = clean_v
        if data is not None:
            headers["Content-Type"] = "application/json"
        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        with self._opener.open(req, timeout=8.0) as resp:
            raw = resp.read(MAX_BODY_BYTES + 1)
            if len(raw) > MAX_BODY_BYTES:
                raise RuntimeError("RELAY_RESPONSE_TOO_LARGE")
            parsed = json.loads(raw.decode("utf-8"))
            if not isinstance(parsed, dict):
                raise RuntimeError("RELAY_RESPONSE_INVALID")
            return parsed

    def list_devices(self) -> list[dict[str, Any]]:
        if self.relay_url:
            data = self._relay_request("GET", "/devices")
            raw_list = data.get("devices")
            if isinstance(raw_list, list):
                cleaned = [_sanitize_device_dict(d) for d in raw_list if isinstance(d, dict)]
                with self._lock:
                    self._devices = {d["device_id"]: d for d in cleaned}
                return cleaned
            return []
        with self._lock:
            return [dict(d) for d in self._devices.values()]

    def pair_device(
        self,
        *,
        device_id: str,
        nickname: str,
        platform: str = "linux",
        pairing_code: str = "",
        spki_sha256: str = "",
        enrollment_lease: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        clean_id = _validate_device_id(device_id)
        clean_nick = _validate_nickname(nickname)
        clean_plat = str(platform or "linux").strip().lower()[:24]
        if pairing_code and _has_control_or_bidi(pairing_code):
            raise ValueError("PAIRING_CODE_INVALID")
        if self.relay_url:
            clean_spki = str(spki_sha256 or "").strip().lower()
            if (
                not _SHA256_HEX_RE.fullmatch(clean_spki)
                or not isinstance(enrollment_lease, dict)
                or not enrollment_lease
            ):
                return {
                    "ok": False,
                    "error_code": "PAIRING_CREDENTIALS_REQUIRED",
                    "http_status": 400,
                    "error": "Relay /devices/pair requires 64-hex spki_sha256 and signed enrollment_lease",
                }
            resp = self._relay_request(
                "POST",
                "/devices/pair",
                {
                    "device_id": clean_id,
                    "nickname": clean_nick,
                    "platform": clean_plat,
                    "spki_sha256": clean_spki,
                    "enrollment_lease": enrollment_lease,
                },
            )
            dev = _sanitize_device_dict(resp.get("device") or {"device_id": clean_id, "nickname": clean_nick, "platform": clean_plat, "online": True})
        else:
            dev = _sanitize_device_dict({
                "device_id": clean_id,
                "nickname": clean_nick,
                "platform": clean_plat,
                "transport": "WSS",
                "online": True,
                "display_count": 1,
            })
        with self._lock:
            self._devices[dev["device_id"]] = dev
        return {"ok": True, "device": dev}

    def rename_device(self, device_id: str, nickname: str) -> dict[str, Any]:
        clean_id = _validate_device_id(device_id)
        clean_nick = _validate_nickname(nickname)
        if self.relay_url:
            self._relay_request("POST", "/devices/rename", {"device_id": clean_id, "nickname": clean_nick})
        with self._lock:
            dev = self._devices.get(clean_id)
            if dev is None:
                return {"ok": False, "error_code": "DEVICE_NOT_FOUND"}
            dev["nickname"] = clean_nick
            updated = dict(dev)
        return {"ok": True, "device": updated}

    def disconnect_device(self, device_id: str, *, slot: str = "") -> dict[str, Any]:
        clean_id = _validate_device_id(device_id)
        target_slot = slot.strip().lower() if slot else self._device_slot(clean_id)
        if target_slot not in ("desktop", "mobile"):
            target_slot = "desktop"
        if self.relay_url:
            self._relay_request(
                "POST",
                "/devices/disconnect",
                {"slot": target_slot, "device_id": clean_id, "action": "disconnect"},
            )
        with self._lock:
            dev = self._devices.get(clean_id)
            if dev is None:
                return {"ok": False, "error_code": "DEVICE_NOT_FOUND"}
            dev["online"] = False
            if self._active_device_id == clean_id:
                self._streaming = False
                self._active_device_id = None
            updated = dict(dev)
        return {"ok": True, "device": updated}

    def reconnect_device(self, device_id: str, *, slot: str = "") -> dict[str, Any]:
        clean_id = _validate_device_id(device_id)
        target_slot = slot.strip().lower() if slot else self._device_slot(clean_id)
        if target_slot not in ("desktop", "mobile"):
            target_slot = "desktop"
        if self.relay_url:
            self._relay_request(
                "POST",
                "/devices/disconnect",
                {"slot": target_slot, "device_id": clean_id, "action": "reconnect"},
            )
        with self._lock:
            dev = self._devices.get(clean_id)
            if dev is None:
                return {"ok": False, "error_code": "DEVICE_NOT_FOUND"}
            dev["online"] = True
            updated = dict(dev)
        return {"ok": True, "device": updated}

    def start_stream(self, device_id: str, *, display_index: int = 0) -> dict[str, Any]:
        clean_id = _validate_device_id(device_id)
        if isinstance(display_index, bool) or not isinstance(display_index, int) or not (0 <= display_index <= 15):
            raise ValueError("DISPLAY_INDEX_INVALID")
        if self._stream_handler is not None:
            res = self._stream_handler.start_stream(clean_id, display_index=display_index)
            if not isinstance(res, dict):
                raise RuntimeError("STREAM_HANDLER_RESPONSE_INVALID")
        elif self._has_relay_stream_auth():
            with self._lock:
                next_epoch = self._session_epoch + 1
            payload, hdrs = self._build_signed_stream_request(
                "stream.start",
                host_device_id=clean_id,
                generation_epoch=max(1, next_epoch),
                extra={"display_index": display_index, "request_control": True},
            )
            res = self._relay_request("POST", "/stream/start", payload, extra_headers=hdrs)
        else:
            return _unsupported_backend_response()
        if res.get("ok"):
            with self._lock:
                self._active_device_id = clean_id
                self._streaming = True
                self._session_epoch += 1
                epoch = self._session_epoch
            out = dict(res)
            out.setdefault("device_id", clean_id)
            out.setdefault("display_index", display_index)
            out.setdefault("session_epoch", epoch)
            out.setdefault("streaming", True)
            return out
        return res

    def stop_stream(self) -> dict[str, Any]:
        with self._lock:
            prev_device = self._active_device_id
            epoch = self._session_epoch
        if self._stream_handler is not None:
            res = self._stream_handler.stop_stream()
            if not isinstance(res, dict):
                raise RuntimeError("STREAM_HANDLER_RESPONSE_INVALID")
        elif self._has_relay_stream_auth():
            host_id = prev_device or self.device_id
            payload, hdrs = self._build_signed_stream_request(
                "stream.stop",
                host_device_id=host_id,
                generation_epoch=max(1, epoch),
            )
            res = self._relay_request("POST", "/stream/stop", payload, extra_headers=hdrs)
        else:
            return _unsupported_backend_response()
        if res.get("ok"):
            with self._lock:
                self._streaming = False
                self._active_device_id = None
            out = dict(res)
            out.setdefault("device_id", prev_device)
            out.setdefault("session_epoch", epoch)
            out.setdefault("streaming", False)
            return out
        return res

    def send_input(self, event: dict[str, Any]) -> dict[str, Any]:
        if self._stream_handler is not None:
            res = self._stream_handler.send_input(event)
            if not isinstance(res, dict):
                raise RuntimeError("STREAM_HANDLER_RESPONSE_INVALID")
            return res
        if self._has_relay_stream_auth():
            with self._lock:
                active_dev = self._active_device_id
                epoch = self._session_epoch
            raw_target = str(event.get("device_id") or "").strip()
            host_id = _validate_device_id(raw_target) if raw_target else (active_dev or self.device_id)
            payload, hdrs = self._build_signed_stream_request(
                "stream.input",
                host_device_id=host_id,
                generation_epoch=max(1, epoch),
                extra=event,
            )
            return self._relay_request("POST", "/stream/input", payload, extra_headers=hdrs)
        return _unsupported_backend_response()

    def get_doctor(self) -> dict[str, Any]:
        with self._lock:
            relay_version = self._relay_version
            transport_mode = self._transport_mode
            transport_banner = self._transport_banner
        if self.relay_url:
            try:
                health = self._relay_request("GET", "/health")
                relay_version = str(health.get("relay_version") or health.get("version") or relay_version)[:32]
                raw_mode = str(health.get("transport") or transport_mode or "relay").strip().lower()
                if raw_mode not in ("relay", "tunnel", "lan"):
                    raw_mode = "relay"
                transport_mode = raw_mode
                raw_banner = str(health.get("transport_banner") or "").strip()
                transport_banner = (
                    scrub_transport_detail(raw_banner)
                    if raw_banner
                    else format_transport_banner(active_kind=raw_mode, connected=True)
                )
                with self._lock:
                    self._relay_version = relay_version
                    self._transport_mode = transport_mode
                    self._transport_banner = transport_banner
            except Exception:
                relay_version = "unreachable"
                transport_mode = transport_mode or "offline"
                transport_banner = transport_banner or format_transport_banner(
                    failed_kind="relay",
                    error_kind="unreachable",
                )
        else:
            transport_mode = transport_mode or "standalone"
            transport_banner = transport_banner or "Standalone · Local"
        with self._lock:
            epoch = self._session_epoch
            active_dev = self._active_device_id
            streaming = self._streaming
        surface_spec = caliber_kit.build_tray_surface_spec("dark", os_theme="dark")
        surface_errs = caliber_kit.validate_desktop_surface(surface_spec)
        return {
            "ok": True,
            "app_version": APP_VERSION,
            "caliber_version": caliber_kit.CALIBER_VERSION,
            "caliber_data_geometry": caliber_kit.DATA_GEOMETRY,
            "caliber_surface_valid": len(surface_errs) == 0,
            "caliber_production_tuner_enabled": caliber_kit.PRODUCTION_TUNER_ENABLED,
            "daemon_rss_mib": _detect_rss_mib(),
            "crypto_backend": _detect_crypto_backend(),
            "x11": _detect_x11_readiness(),
            "relay_version": relay_version,
            "relay_url": _redact_relay_url(self.relay_url),
            "transport_mode": transport_mode,
            "transport_banner": scrub_transport_detail(transport_banner),
            "secrets_dir_configured": self.secrets_dir is not None,
            "active_session_epoch": epoch,
            "active_device_id": active_dev,
            "streaming": streaming,
        }


def _ws_encode_frame(payload: bytes, *, opcode: int = 0x1) -> bytes:
    length = len(payload)
    first = 0x80 | (opcode & 0x0F)
    if length < 126:
        header = struct.pack("!BB", first, length)
    elif length < 65536:
        header = struct.pack("!BBH", first, 126, length)
    else:
        header = struct.pack("!BBQ", first, 127, length)
    return header + payload


def _recv_exact(sock: socket.socket, count: int) -> bytes:
    chunks: list[bytes] = []
    remaining = count
    while remaining > 0:
        data = sock.recv(remaining)
        if not data:
            raise ConnectionError("WS_EOF")
        chunks.append(data)
        remaining -= len(data)
    return b"".join(chunks)


def _ws_read_frame(sock: socket.socket, *, max_payload: int = MAX_WS_CLIENT_PAYLOAD) -> tuple[int, bytes]:
    b0, b1 = _recv_exact(sock, 2)
    opcode = b0 & 0x0F
    fin = bool(b0 & 0x80)
    masked = bool(b1 & 0x80)
    length = b1 & 0x7F
    if not masked:
        raise ValueError("WS_CLIENT_FRAME_UNMASKED")
    if length == 126:
        (length,) = struct.unpack("!H", _recv_exact(sock, 2))
    elif length == 127:
        (length,) = struct.unpack("!Q", _recv_exact(sock, 8))
    if length > max_payload:
        raise ValueError("WS_FRAME_TOO_LARGE")
    mask_key = _recv_exact(sock, 4)
    raw = bytearray(_recv_exact(sock, length))
    for i in range(length):
        raw[i] ^= mask_key[i & 3]
    if not fin and opcode not in (0x0, 0x1, 0x2):
        raise ValueError("WS_FRAGMENTED_CONTROL")
    return opcode, bytes(raw)


@dataclass
class _WsClient:
    sock: socket.socket
    lock: threading.Lock = field(default_factory=threading.Lock)
    closed: bool = False
    last_frame_gen: int = 0

    def _send_frame_locked(self, frame: bytes) -> bool:
        if self.closed:
            return False
        prev_timeout: float | None = None
        try:
            prev_timeout = self.sock.gettimeout()
            self.sock.settimeout(WS_SEND_TIMEOUT_SECONDS)
            self.sock.sendall(frame)
            return True
        except OSError:
            self.closed = True
            try:
                self.sock.close()
            except OSError:
                pass
            return False
        finally:
            if not self.closed:
                try:
                    self.sock.settimeout(prev_timeout)
                except OSError:
                    pass

    def send_json(
        self,
        doc: dict[str, Any],
        *,
        frame_gen: int | None = None,
        min_frame_gen: int | None = None,
        min_gen_supplier: Any = None,
    ) -> bool:
        encoded = json.dumps(doc, separators=(",", ":")).encode("utf-8")
        frame = _ws_encode_frame(encoded, opcode=0x1)
        with self.lock:
            if min_frame_gen is not None and min_frame_gen > self.last_frame_gen:
                self.last_frame_gen = min_frame_gen
            if frame_gen is not None:
                if min_gen_supplier is not None:
                    floor_gen = int(min_gen_supplier())
                    if floor_gen > self.last_frame_gen:
                        self.last_frame_gen = floor_gen
                if frame_gen <= self.last_frame_gen:
                    return True
                self.last_frame_gen = frame_gen
            return self._send_frame_locked(frame)

    def send_pong(self, payload: bytes) -> bool:
        frame = _ws_encode_frame(payload[:125], opcode=0xA)
        with self.lock:
            return self._send_frame_locked(frame)

    def close(self) -> None:
        with self.lock:
            if self.closed:
                return
            self.closed = True
            try:
                self.sock.settimeout(WS_SEND_TIMEOUT_SECONDS)
                self.sock.sendall(_ws_encode_frame(struct.pack("!H", 1000), opcode=0x8))
            except OSError:
                pass
            try:
                self.sock.close()
            except OSError:
                pass


def render_html() -> str:
    return """<!DOCTYPE html>
<html lang="en" data-theme="dark" data-geometry="caliber-v1">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Chaos Control</title>
  <link rel="stylesheet" href="/app.css">
</head>
<body>
  <div class="app-shell">
    <header class="topbar" role="banner">
      <div class="brand-lockup">
        <span class="brand-badge" aria-hidden="true">CC</span>
        <div class="brand-text">
          <h1 class="brand-title">Chaos Control</h1>
          <span class="brand-subtitle">Local Companion</span>
        </div>
      </div>
      <div class="topbar-actions">
        <span id="conn-pill" class="calm-pill" role="status">Connecting</span>
        <button id="theme-toggle" type="button" class="btn btn-secondary" aria-label="Toggle color theme">Theme: Dark</button>
      </div>
    </header>

    <div id="auth-banner" class="toast-banner hidden" role="alert">
      <span id="auth-banner-text" class="toast-banner-text"></span>
      <button id="auth-banner-close" type="button" class="btn btn-secondary btn-close-overlay" aria-label="Close notification">✕</button>
    </div>

    <main class="workspace" role="main">
      <aside class="fleet-rail card-surface" aria-label="Connected fleet devices">
        <div class="section-head">
          <h2>Fleet Devices</h2>
          <button id="refresh-devices-btn" type="button" class="btn btn-secondary btn-sm">Refresh</button>
        </div>
        <div id="device-list" class="device-list" role="list">
          <p class="empty-note">Waiting for authenticated session.</p>
        </div>

        <details class="disclosure-panel">
          <summary>Pair Device</summary>
          <form id="pair-form" class="pair-form" autocomplete="off">
            <label for="pair-device-id">Device ID</label>
            <input id="pair-device-id" name="device_id" type="text" placeholder="dev-linux-workstation" required>
            <label for="pair-nickname">Nickname</label>
            <input id="pair-nickname" name="nickname" type="text" placeholder="Workstation" required>
            <label for="pair-platform">Platform</label>
            <select id="pair-platform" name="platform">
              <option value="linux">Linux</option>
              <option value="android">Android</option>
              <option value="windows">Windows</option>
              <option value="macos">macOS</option>
              <option value="ios">iOS</option>
            </select>
            <label for="pair-code">Pairing Code (optional)</label>
            <input id="pair-code" name="pairing_code" type="text" placeholder="Optional code">
            <button type="submit" class="btn btn-primary">Pair Device</button>
          </form>
        </details>
        <details id="advanced-disclosure" class="disclosure-panel">
          <summary id="advanced-summary">Advanced ▸</summary>
          <div class="sealed-fields" aria-label="Sealed read-only configuration">
            <label for="adv-relay-sealed">Relay Endpoint (Sealed)</label>
            <input id="adv-relay-sealed" type="text" value="Sealed in local vault" readonly>
            <label for="adv-spki-sealed">Device SPKI Pin (Masked)</label>
            <input id="adv-spki-sealed" type="text" value="sha256:sealed" readonly>
            <label for="adv-approval-law">Approval Law (Read-Only)</label>
            <input id="adv-approval-law" type="text" value="MAX_APPROVALS = 1 (zero mid-run popups)" readonly>
          </div>
        </details>
      </aside>

      <section class="viewer-column">
        <div class="viewer-card card-surface">
          <div class="section-head viewer-head">
            <div class="viewer-title-group">
              <h2 id="viewer-title">Remote Viewer</h2>
              <span id="hud-badge" class="calm-pill">HUD Excluded</span>
            </div>
            <div class="viewer-metrics tabular">
              <span id="metric-fps">0.0 FPS</span>
              <span id="metric-latency">0 ms</span>
              <span id="metric-frames">0 frames</span>
            </div>
          </div>

          <div class="canvas-stage" id="canvas-stage">
            <canvas id="remote-canvas" width="960" height="540" tabindex="0" aria-label="Remote device display canvas"></canvas>
            <div id="canvas-empty" class="canvas-empty">Select a fleet device and choose View &amp; Remote Control.</div>
          </div>

          <div class="control-bar" role="toolbar" aria-label="Remote navigation and session controls">
            <button id="nav-back" type="button" class="btn btn-secondary">Back</button>
            <button id="nav-home" type="button" class="btn btn-secondary">Home</button>
            <button id="nav-recents" type="button" class="btn btn-secondary">Recents</button>
            <button id="nav-monitor" type="button" class="btn btn-secondary">Switch Monitor</button>
            <button id="stop-control-btn" type="button" class="btn btn-primary split-end">Stop &amp; Release Control</button>
          </div>
        </div>

        <section class="doctor-card card-surface" aria-label="Connection Doctor">
          <div class="section-head">
            <h2>Connection Doctor</h2>
            <div class="section-actions">
              <button id="open-diagnostics-sheet-btn" type="button" class="btn btn-secondary btn-sm">Details</button>
              <button id="refresh-doctor-btn" type="button" class="btn btn-secondary btn-sm">Run Check</button>
            </div>
          </div>
          <div id="doctor-grid" class="doctor-grid tabular">
            <div class="metric-tile"><span class="metric-label">RSS Memory</span><span id="doc-rss" class="metric-value">-- MiB</span></div>
            <div class="metric-tile"><span class="metric-label">Crypto Backend</span><span id="doc-crypto" class="metric-value">--</span></div>
            <div class="metric-tile"><span class="metric-label">X11 Ready</span><span id="doc-x11" class="metric-value">--</span></div>
            <div class="metric-tile"><span class="metric-label">Relay Version</span><span id="doc-relay" class="metric-value">--</span></div>
            <div class="metric-tile"><span class="metric-label">Transport</span><span id="doc-transport" class="metric-value">--</span></div>
            <div class="metric-tile"><span class="metric-label">Session Epoch</span><span id="doc-epoch" class="metric-value">0</span></div>
            <div class="metric-tile"><span class="metric-label">Live FPS</span><span id="doc-fps" class="metric-value">0.0</span></div>
          </div>
        </section>
      </section>
    </main>
  </div>

  <div id="diagnostics-modal" class="modal-scrim hidden" role="dialog" aria-modal="true" aria-labelledby="diagnostics-modal-title">
    <div class="modal-sheet card-surface">
      <div class="modal-header">
        <h2 id="diagnostics-modal-title">Companion Diagnostics</h2>
        <button id="diagnostics-modal-close" type="button" class="btn btn-secondary btn-close-overlay" aria-label="Close diagnostics dialog">✕</button>
      </div>
      <div id="diagnostics-modal-body" class="modal-body tabular">
        <p class="empty-note">Sealed local companion diagnostics (Caliber v2.1, MAX_APPROVALS = 1).</p>
      </div>
    </div>
  </div>
  <script src="/app.js" defer></script>
</body>
</html>
"""


def render_css() -> str:
    dark = caliber_kit.DARK_TOKENS
    light = caliber_kit.LIGHT_TOKENS
    fitts = caliber_kit.DESKTOP_FITTS_MIN_PX
    pulse_ms = caliber_kit.resolve_motion_duration_ms("ConfirmPulse")
    morph_ms = caliber_kit.resolve_motion_duration_ms("SharedElementMorph")
    swap_ms = caliber_kit.resolve_motion_duration_ms("OpticalIconSwap")
    reveal_ms = caliber_kit.resolve_motion_duration_ms("MaskedDirectionalReveal")
    scrim_ms = caliber_kit.resolve_motion_duration_ms("StagedFocusScrim")
    freq_zero_ms = caliber_kit.resolve_motion_duration_ms("FrequencyZeroGate", high_frequency=True)
    body_weight = caliber_kit.BODY_FONT_WEIGHT
    display_lh = caliber_kit.DISPLAY_LINE_HEIGHT_RATIO
    text_align = caliber_kit.TEXT_ALIGN_PROSE
    tabular = caliber_kit.FONT_VARIANT_NUMERIC
    split_token = caliber_kit.DESTRUCTIVE_SPLIT_TOKEN
    btn_spec = caliber_kit.build_desktop_component_spec("CaliberActionButton", "default", theme="dark")
    card_spec = caliber_kit.build_desktop_component_spec("CaliberCardSurface", "default", theme="dark")
    pill_spec = caliber_kit.build_desktop_component_spec("CaliberCalmPill", "default", theme="dark")
    disclosure_spec = caliber_kit.build_desktop_component_spec("CaliberDisclosurePanel", "default", theme="dark")
    metric_spec = caliber_kit.build_desktop_component_spec("CaliberMetricTile", "default", theme="dark")
    toast_spec = caliber_kit.build_desktop_component_spec("CaliberToastBanner", "default", theme="dark")
    caliber_kit.assert_sc1411_border_contrast("dark")
    caliber_kit.assert_sc1411_border_contrast("light")
    surface_errs = caliber_kit.validate_desktop_surface(
        caliber_kit.build_tray_surface_spec("dark", os_theme="dark")
    )
    if surface_errs:
        raise RuntimeError("Caliber desktop surface invalid: " + "; ".join(surface_errs))
    close_min = caliber_kit.CLOSE_BUTTON_MIN_TOUCH_PX
    dot_px = caliber_kit.STATUS_DOT_SIZE_PX
    return f"""/* Caliber Design System v{caliber_kit.CALIBER_VERSION} stylesheet generated from caliber_desktop_kit.py */
:root,
[data-theme="dark"] {{
  --bg-l0: {dark["bg_l0_page"]};
  --bg-l1: {dark["bg_l1_card"]};
  --bg-l2: {dark["bg_l2_elevated"]};
  --border: {dark["border"]};
  --hairline: {dark["hairline"]};
  --text-primary: {dark["text_primary"]};
  --text-secondary: {dark["text_secondary"]};
  --primary-cta: {dark["primary_cta"]};
  --on-primary: {dark["on_primary_cta"]};
  --focus-ring: {dark["focus_ring"]};
  --pill-ok-bg: {dark["pill_ok_bg"]};
  --pill-ok-fg: {dark["pill_ok_fg"]};
  --pill-warn-bg: {dark["pill_warn_bg"]};
  --pill-warn-fg: {dark["pill_warn_fg"]};
  --pill-err-bg: {dark["pill_err_bg"]};
  --pill-err-fg: {dark["pill_err_fg"]};
  --scrim-bg: rgba(15, 23, 42, 0.60);
  --motion-pulse: {pulse_ms}ms;
  --motion-morph: {morph_ms}ms;
  --motion-swap: {swap_ms}ms;
  --motion-reveal: {reveal_ms}ms;
  --motion-scrim: {scrim_ms}ms;
  --motion-zero: {freq_zero_ms}ms;
  --body-weight: {body_weight};
  --display-lh: {display_lh};
}}

[data-theme="light"] {{
  --bg-l0: {light["bg_l0_page"]};
  --bg-l1: {light["bg_l1_card"]};
  --bg-l2: {light["bg_l2_elevated"]};
  --border: {light["border"]};
  --hairline: {light["hairline"]};
  --text-primary: {light["text_primary"]};
  --text-secondary: {light["text_secondary"]};
  --primary-cta: {light["primary_cta"]};
  --on-primary: {light["on_primary_cta"]};
  --focus-ring: {light["focus_ring"]};
  --pill-ok-bg: {light["pill_ok_bg"]};
  --pill-ok-fg: {light["pill_ok_fg"]};
  --pill-warn-bg: {light["pill_warn_bg"]};
  --pill-warn-fg: {light["pill_warn_fg"]};
  --pill-err-bg: {light["pill_err_bg"]};
  --pill-err-fg: {light["pill_err_fg"]};
  --scrim-bg: rgba(15, 23, 42, 0.40);
}}

*,
*::before,
*::after {{
  box-sizing: border-box;
}}

html,
body {{
  margin: 0;
  padding: 0;
  min-height: 100svh;
  overflow-x: clip;
  background-color: var(--bg-l0);
  color: var(--text-primary);
  font-family: ui-sans-serif, system-ui, -apple-system, "Segoe UI", Roboto, sans-serif;
  font-weight: var(--body-weight);
  line-height: 1.4;
  text-align: {text_align};
}}

.tabular {{
  font-variant-numeric: {tabular};
}}

.app-shell {{
  min-height: 100svh;
  display: flex;
  flex-direction: column;
  padding: 12px;
  padding-inline: 12px;
  gap: 12px;
  max-width: 1440px;
  margin-inline: auto;
  overflow-x: clip;
}}

.topbar {{
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  padding: 12px 16px;
  padding-inline: 16px;
  background-color: var(--bg-l1);
  border: 1px solid var(--border);
  border-radius: 16px;
  min-width: 0;
}}

.brand-lockup {{
  display: flex;
  align-items: center;
  gap: 10px;
  min-width: 0;
}}

.brand-text {{
  min-width: 0;
}}

.brand-badge {{
  display: inline-flex;
  align-items: center;
  justify-content: center;
  width: {fitts}px;
  height: {fitts}px;
  flex-shrink: 0;
  border-radius: 10px;
  background-color: var(--bg-l2);
  border: 1px solid var(--border);
  color: var(--text-primary);
  font-weight: 700;
  font-size: 13px;
  line-height: 0;
  transition: transform var(--motion-swap) ease;
}}

.brand-title {{
  margin: 0;
  font-size: 18px;
  line-height: var(--display-lh);
}}

.brand-subtitle {{
  font-size: 12px;
  color: var(--text-secondary);
}}

.topbar-actions {{
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px;
  min-width: 0;
}}

.workspace {{
  display: grid;
  grid-template-columns: minmax(260px, 320px) minmax(0, 1fr);
  gap: 12px;
  flex: 1;
  min-width: 0;
}}

.card-surface {{
  background-color: var(--bg-l1);
  border: {card_spec.border_width_px}px solid var(--border);
  border-radius: {card_spec.outer_radius_px}px;
  padding: {card_spec.padding_px}px;
  min-width: 0;
}}

.section-head {{
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  margin-bottom: 12px;
  min-width: 0;
}}

.section-head h2 {{
  margin: 0;
  font-size: 15px;
  line-height: 1.2;
}}

.fleet-rail {{
  display: flex;
  flex-direction: column;
  gap: 12px;
  min-width: 0;
}}

.device-list {{
  display: flex;
  flex-direction: column;
  gap: 10px;
  min-width: 0;
  transition-duration: var(--motion-zero);
}}

.device-card {{
  background-color: var(--bg-l2);
  border: 1px solid var(--border);
  border-radius: 14px;
  padding: 10px;
  display: flex;
  flex-direction: column;
  gap: 8px;
  min-width: 0;
}}

.device-card-head {{
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
}}

.device-name {{
  font-weight: 600;
  font-size: 14px;
  overflow-wrap: anywhere;
}}

.device-meta {{
  font-size: 12px;
  color: var(--text-secondary);
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
}}

.device-actions {{
  display: flex;
  flex-wrap: wrap;
  gap: 6px;
  align-items: center;
}}

.rename-row {{
  display: flex;
  gap: 6px;
  align-items: center;
}}

.rename-row input {{
  flex: 1;
  min-width: 0;
  min-height: {fitts}px;
  padding: 4px 8px;
  border-radius: 8px;
  border: 1px solid var(--border);
  background-color: var(--bg-l0);
  color: var(--text-primary);
  font-size: 13px;
}}

.calm-pill {{
  display: inline-flex;
  align-items: center;
  gap: 6px;
  padding: 4px {pill_spec.padding_px + 2}px;
  border-radius: 999px;
  font-size: 12.5px;
  font-weight: 600;
  border: {pill_spec.border_width_px}px solid var(--border);
  background-color: var(--pill-ok-bg);
  color: var(--pill-ok-fg);
  opacity: {pill_spec.opacity};
  transition-duration: var(--motion-zero);
}}

.calm-pill::before {{
  content: "";
  display: inline-block;
  width: {dot_px}px;
  height: {dot_px}px;
  border-radius: 50%;
  background-color: currentColor;
  flex-shrink: 0;
}}

.calm-pill.warn {{
  background-color: var(--pill-warn-bg);
  color: var(--pill-warn-fg);
}}

.calm-pill.err {{
  background-color: var(--pill-err-bg);
  color: var(--pill-err-fg);
}}

.btn {{
  display: inline-flex;
  align-items: center;
  justify-content: center;
  min-height: {btn_spec.min_hit_target_px}px;
  padding: 0 14px;
  padding-inline: 14px;
  border-radius: 10px;
  font-size: 13px;
  font-weight: 600;
  cursor: pointer;
  border: {btn_spec.border_width_px}px solid var(--border);
  background-color: var(--bg-l2);
  color: var(--text-primary);
  transition: transform var(--motion-pulse) ease, background-color var(--motion-morph) ease, border-color var(--motion-morph) ease, opacity var(--motion-swap) ease;
}}

.btn-sm {{
  padding: 0 10px;
  padding-inline: 10px;
  font-size: 12px;
}}

.btn-primary {{
  background-color: var(--primary-cta);
  color: var(--on-primary);
  border-color: var(--primary-cta);
}}

.btn-secondary {{
  background-color: var(--bg-l2);
  color: var(--text-primary);
  border-color: var(--border);
}}

.btn:disabled {{
  opacity: 0.52;
  cursor: not-allowed;
}}

.btn:active,
.btn[data-caliber-phase="pressing"] {{
  transform: scale(0.98);
}}

.btn[data-caliber-phase="pending"] {{
  opacity: 0.72;
  cursor: progress;
}}

.btn[data-caliber-phase="settled"] {{
  opacity: 1;
  border-color: var(--pill-ok-fg);
}}

.btn[data-caliber-phase="error"] {{
  opacity: 1;
  border-color: var(--pill-err-fg);
}}

.btn:focus-visible,
input:focus-visible,
select:focus-visible,
summary:focus-visible,
canvas:focus-visible {{
  outline: 2px solid var(--focus-ring);
  outline-offset: 2px;
}}

.split-end {{
  {split_token};
}}

.viewer-column {{
  display: flex;
  flex-direction: column;
  gap: 12px;
  min-width: 0;
}}

.viewer-title-group {{
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px;
}}

.viewer-metrics {{
  display: flex;
  flex-wrap: wrap;
  gap: 10px;
  font-size: 12px;
  color: var(--text-secondary);
}}

.canvas-stage {{
  position: relative;
  width: 100%;
  min-height: 260px;
  background-color: var(--bg-l0);
  border: 1px solid var(--border);
  border-radius: 14px;
  overflow: hidden;
  display: flex;
  align-items: center;
  justify-content: center;
}}

#remote-canvas {{
  display: block;
  width: 100%;
  height: auto;
  max-height: 62svh;
  object-fit: contain;
  background-color: var(--bg-l0);
  touch-action: none;
}}

.canvas-empty {{
  position: absolute;
  inset: 0;
  inset-inline: 0;
  display: flex;
  align-items: center;
  justify-content: center;
  padding: 16px;
  padding-inline: 16px;
  text-align: center;
  font-size: 13px;
  color: var(--text-secondary);
  pointer-events: none;
}}

.control-bar {{
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px;
  margin-top: 12px;
}}

.disclosure-panel {{
  background-color: var(--bg-l2);
  border: {disclosure_spec.border_width_px}px solid var(--border);
  border-radius: {disclosure_spec.outer_radius_px}px;
  padding: {disclosure_spec.padding_px}px;
  transition: opacity var(--motion-reveal) ease;
}}

.disclosure-panel summary {{
  cursor: pointer;
  font-weight: 600;
  font-size: 13px;
  min-height: {fitts}px;
  display: flex;
  align-items: center;
}}

.pair-form {{
  display: flex;
  flex-direction: column;
  gap: 8px;
  margin-top: 8px;
}}

.pair-form label {{
  font-size: 12px;
  color: var(--text-secondary);
}}

.pair-form input,
.pair-form select {{
  min-height: {fitts}px;
  padding: 6px 10px;
  border-radius: 8px;
  border: 1px solid var(--border);
  background-color: var(--bg-l0);
  color: var(--text-primary);
  font-size: 13px;
}}

.doctor-grid {{
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(140px, 1fr));
  gap: 8px;
}}

.metric-tile {{
  background-color: var(--bg-l2);
  border: {metric_spec.border_width_px}px solid var(--border);
  border-radius: {metric_spec.outer_radius_px}px;
  padding: {metric_spec.padding_px}px;
  display: flex;
  flex-direction: column;
  gap: 4px;
  min-width: 0;
  transition-duration: var(--motion-zero);
}}

.metric-label {{
  font-size: 11px;
  color: var(--text-secondary);
}}

.metric-value {{
  font-size: 14px;
  font-weight: 600;
  color: var(--text-primary);
  overflow-wrap: anywhere;
}}

.toast-banner {{
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  background-color: var(--pill-err-bg);
  color: var(--pill-err-fg);
  border: {toast_spec.border_width_px}px solid var(--primary-cta);
  border-radius: {toast_spec.outer_radius_px}px;
  padding: {toast_spec.padding_px}px 14px;
  font-size: 12.5px;
  transition: opacity var(--motion-scrim) ease, background-color var(--motion-reveal) ease;
}}

.toast-banner-text {{
  flex: 1;
  min-width: 0;
}}

.btn-close-overlay {{
  min-width: {close_min}px;
  min-height: {close_min}px;
  width: {close_min}px;
  height: {close_min}px;
  padding: 0;
  flex-shrink: 0;
  font-size: 14px;
  line-height: 1;
}}

.section-actions {{
  display: flex;
  align-items: center;
  gap: 6px;
}}

.sealed-fields {{
  display: flex;
  flex-direction: column;
  gap: 6px;
  margin-top: 8px;
}}

.sealed-fields label {{
  font-size: 11px;
  color: var(--text-secondary);
}}

.sealed-fields input {{
  min-height: {fitts}px;
  padding: 6px 10px;
  border-radius: 8px;
  border: 1px solid var(--border);
  background-color: var(--bg-l0);
  color: var(--text-secondary);
  font-size: 12.5px;
}}

.modal-scrim {{
  position: fixed;
  inset: 0;
  background-color: var(--scrim-bg);
  display: flex;
  align-items: center;
  justify-content: center;
  padding: 16px;
  z-index: 100;
  transition: opacity var(--motion-scrim) ease;
}}

.modal-sheet {{
  width: min(520px, 100%);
  max-height: 80svh;
  overflow-y: auto;
  background-color: var(--bg-l1);
  border: 1px solid var(--border);
  border-radius: 16px;
  display: flex;
  flex-direction: column;
  gap: 12px;
}}

.modal-header {{
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
}}

.modal-header h2 {{
  margin: 0;
  font-size: 14px;
}}

.modal-body {{
  font-size: 12.5px;
  color: var(--text-secondary);
  display: flex;
  flex-direction: column;
  gap: 8px;
}}

.empty-note {{
  margin: 0;
  font-size: 13px;
  color: var(--text-secondary);
}}

@media (hover: hover) {{
  .btn-secondary:hover {{
    background-color: var(--bg-l1);
  }}
  .btn-primary:hover {{
    opacity: 0.92;
  }}
}}

@media (pointer: coarse) {{
  .btn,
  .disclosure-panel summary,
  .pair-form input,
  .pair-form select,
  .rename-row input,
  .sealed-fields input {{
    min-height: 48px;
  }}
}}

@media (max-width: 900px) {{
  .workspace {{
    grid-template-columns: minmax(0, 1fr);
  }}
  .split-end {{
    margin-inline-end: 0;
  }}
}}

@media (max-width: 420px) {{
  .app-shell {{
    padding: 8px;
    gap: 8px;
  }}
  .card-surface {{
    padding: 10px;
    border-radius: 14px;
  }}
  .topbar {{
    padding: 10px;
    border-radius: 12px;
  }}
  .doctor-grid {{
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }}
}}

@media (max-width: 375px) {{
  .topbar,
  .section-head,
  .control-bar,
  .device-actions,
  .rename-row {{
    max-width: 100%;
    min-width: 0;
  }}
  .btn {{
    max-width: 100%;
    white-space: normal;
    overflow-wrap: anywhere;
  }}
}}

@media (prefers-reduced-motion: reduce) {{
  *,
  *::before,
  *::after {{
    transition-duration: 0ms !important;
    animation-duration: 0ms !important;
    scroll-behavior: auto !important;
  }}
}}

.hidden {{
  display: none !important;
}}
"""


def render_js() -> str:
    return r"""(function () {
  "use strict";

  var state = {
    theme: "dark",
    ws: null,
    activeDeviceId: null,
    displayIndex: 0,
    frameCount: 0,
    frameGen: 0,
    lastFps: 0,
    pointerDown: false,
    lastDoctor: null,
    lastModalTrigger: null
  };

  function el(id) {
    return document.getElementById(id);
  }

  function showBanner(msg) {
    var b = el("auth-banner");
    var txt = el("auth-banner-text");
    if (!b) return;
    if (!msg) {
      if (txt) txt.textContent = "";
      b.classList.add("hidden");
      return;
    }
    if (txt) {
      txt.textContent = String(msg);
    } else {
      b.textContent = String(msg);
    }
    b.classList.remove("hidden");
  }

  function renderDiagnosticsModalBody() {
    var body = el("diagnostics-modal-body");
    if (!body) return;
    body.textContent = "";
    var d = state.lastDoctor || {};
    var rows = [
      ["Caliber Spec", "v" + String(d.caliber_version || "2.1") + " (" + String(d.caliber_data_geometry || "caliber-v1") + ")"],
      ["Approval Law", "MAX_APPROVALS = 1 (zero mid-run popups)"],
      ["Relay Version", String(d.relay_version || "standalone")],
      ["Transport", String(d.transport_banner || d.transport_mode || "standalone")],
      ["Crypto Backend", String(d.crypto_backend || "unknown")],
      ["RSS Memory", String(d.daemon_rss_mib || 0) + " MiB"],
      ["Session Epoch", String(d.active_session_epoch || 0)]
    ];
    rows.forEach(function (pair) {
      var row = document.createElement("div");
      row.className = "metric-tile";
      var lbl = document.createElement("span");
      lbl.className = "metric-label";
      lbl.textContent = pair[0];
      var val = document.createElement("span");
      val.className = "metric-value";
      val.textContent = pair[1];
      row.appendChild(lbl);
      row.appendChild(val);
      body.appendChild(row);
    });
  }

  function setDiagnosticsModalOpen(open) {
    var modal = el("diagnostics-modal");
    if (!modal) return;
    if (open) {
      state.lastModalTrigger = document.activeElement;
      renderDiagnosticsModalBody();
      modal.classList.remove("hidden");
      var closeBtn = el("diagnostics-modal-close");
      if (closeBtn) closeBtn.focus();
    } else {
      modal.classList.add("hidden");
      if (state.lastModalTrigger && typeof state.lastModalTrigger.focus === "function") {
        state.lastModalTrigger.focus();
      }
      state.lastModalTrigger = null;
    }
  }

  function setConnPill(label, cls) {
    var p = el("conn-pill");
    if (!p) return;
    p.textContent = label;
    p.className = "calm-pill" + (cls ? " " + cls : "");
  }

  function applyTheme(theme) {
    state.theme = theme === "light" ? "light" : "dark";
    document.documentElement.setAttribute("data-theme", state.theme);
    var btn = el("theme-toggle");
    if (btn) {
      btn.textContent = state.theme === "dark" ? "Theme: Dark" : "Theme: Light";
    }
    try {
      window.localStorage.setItem("cc_theme", state.theme);
    } catch (_err) {
      // ignore storage restrictions
    }
  }

  function extractBootstrapToken() {
    var hash = window.location.hash || "";
    if (!hash) return "";
    var raw = hash.charAt(0) === "#" ? hash.slice(1) : hash;
    var params = new URLSearchParams(raw);
    var tok = params.get("token") || "";
    try {
      window.history.replaceState(null, "", "/");
    } catch (_err) {
      window.location.hash = "";
    }
    return tok;
  }

  function apiFetch(path, method, body) {
    var opts = {
      method: method || "GET",
      credentials: "same-origin",
      headers: {
        "Accept": "application/json"
      }
    };
    if (method === "POST") {
      opts.headers["Content-Type"] = "application/json";
      opts.headers["X-Chaos-CSRF"] = "1";
      opts.body = JSON.stringify(body || {});
    }
    return fetch(path, opts).then(function (resp) {
      return resp.json().then(function (data) {
        return { status: resp.status, ok: resp.ok, data: data };
      });
    });
  }

  function sendInputEvent(ev) {
    if (state.activeDeviceId && !ev.device_id) {
      ev.device_id = state.activeDeviceId;
    }
    if (state.ws && state.ws.readyState === WebSocket.OPEN) {
      state.ws.send(JSON.stringify(Object.assign({ type: "stream.input" }, ev)));
      return;
    }
    apiFetch("/api/stream/input", "POST", ev).catch(function () {
      showBanner("Input forwarding failed.");
    });
  }

  function prefersReducedMotion() {
    return Boolean(
      window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches
    );
  }

  function formatOfflineAgo(dev) {
    if (!dev) return "Offline";
    if (dev.online) return "Online";
    var offMs = Number(dev.offline_since_ms);
    var lastMs = Number(dev.last_seen_ms);
    var ts = (Number.isFinite(offMs) && offMs > 0)
      ? offMs
      : ((Number.isFinite(lastMs) && lastMs > 0) ? lastMs : 0);
    if (ts <= 0) return "Offline";
    var diffMs = Math.max(0, Date.now() - ts);
    var mins = Math.floor(diffMs / 60000);
    if (mins < 1) return "Offline · <1m ago";
    if (mins < 60) return "Offline · " + String(mins) + "m ago";
    var hrs = Math.floor(mins / 60);
    if (hrs < 24) return "Offline · " + String(hrs) + "h ago";
    return "Offline · " + String(Math.floor(hrs / 24)) + "d ago";
  }

  function isActionResultFailed(result) {
    if (!result || typeof result !== "object") return false;
    if (result.ok === false) return true;
    if (result.data && typeof result.data === "object" && result.data.ok === false) return true;
    return false;
  }

  function caliberAsyncAction(btn, pendingLabel, settledLabel, taskFn) {
    if (!btn) {
      return Promise.resolve().then(taskFn).catch(function () {
        showBanner("Action failed. Please try again.");
      });
    }
    if (btn.hasAttribute("data-caliber-phase")) {
      return Promise.resolve();
    }
    var reduced = prefersReducedMotion();
    var rect = btn.getBoundingClientRect ? btn.getBoundingClientRect() : null;
    var origWidth = btn.style.minWidth;
    var origLabel = btn.textContent;
    var origDisabled = btn.disabled;
    if (rect && rect.width > 0) {
      btn.style.minWidth = Math.ceil(rect.width) + "px";
    }
    btn.setAttribute("data-caliber-phase", "pressing");
    btn.disabled = true;

    function finish(phaseName, phaseLabel) {
      if (!btn.isConnected) {
        return Promise.resolve();
      }
      btn.setAttribute("data-caliber-phase", phaseName);
      if (phaseLabel) btn.textContent = phaseLabel;
      var holdMs = reduced ? 0 : 180;
      return new Promise(function (resolve) {
        window.setTimeout(function () {
          if (btn.isConnected) {
            btn.removeAttribute("data-caliber-phase");
            btn.textContent = origLabel;
            btn.disabled = origDisabled;
            btn.style.minWidth = origWidth;
          }
          resolve();
        }, holdMs);
      });
    }

    var pressMs = reduced ? 0 : 40;
    return new Promise(function (resolve) {
      window.setTimeout(resolve, pressMs);
    }).then(function () {
      if (btn.isConnected) {
        btn.setAttribute("data-caliber-phase", "pending");
        if (pendingLabel) btn.textContent = pendingLabel;
      }
      return Promise.resolve().then(taskFn);
    }).then(function (result) {
      if (isActionResultFailed(result)) {
        var errCode = (result && result.data && result.data.error_code)
          ? String(result.data.error_code)
          : "error";
        showBanner("Action failed: " + errCode);
        return finish("error", "Failed").then(function () { return result; });
      }
      return finish("settled", settledLabel).then(function () { return result; });
    }, function () {
      showBanner("Action failed. Please try again.");
      return finish("error", "Failed");
    });
  }

  function clearCanvas(message) {
    state.frameGen += 1;
    var canvas = el("remote-canvas");
    if (canvas) {
      var ctx = canvas.getContext("2d");
      if (ctx) {
        ctx.clearRect(0, 0, canvas.width, canvas.height);
      }
    }
    var empty = el("canvas-empty");
    if (empty) {
      empty.textContent = message || "Select a fleet device and choose View & Remote Control.";
      empty.classList.remove("hidden");
    }
  }

  function renderDevices(devices) {
    var list = el("device-list");
    if (!list) return;
    list.textContent = "";
    if (!Array.isArray(devices) || devices.length === 0) {
      var p = document.createElement("p");
      p.className = "empty-note";
      p.textContent = "No devices paired yet. Use Pair Device below.";
      list.appendChild(p);
      return;
    }
    devices.forEach(function (dev) {
      var card = document.createElement("div");
      card.className = "device-card";
      card.setAttribute("role", "listitem");

      var head = document.createElement("div");
      head.className = "device-card-head";
      var name = document.createElement("span");
      name.className = "device-name";
      name.textContent = dev.nickname || dev.device_id;
      var pill = document.createElement("span");
      pill.className = dev.online ? "calm-pill tabular" : "calm-pill warn tabular";
      pill.textContent = formatOfflineAgo(dev);
      head.appendChild(name);
      head.appendChild(pill);
      card.appendChild(head);

      var meta = document.createElement("div");
      meta.className = "device-meta";
      var plat = document.createElement("span");
      plat.textContent = String(dev.platform || "linux").toUpperCase();
      var tr = document.createElement("span");
      tr.textContent = String(dev.transport || "WSS");
      meta.appendChild(plat);
      meta.appendChild(tr);
      card.appendChild(meta);

      var actions = document.createElement("div");
      actions.className = "device-actions";

      var viewBtn = document.createElement("button");
      viewBtn.type = "button";
      viewBtn.className = "btn btn-primary btn-sm";
      viewBtn.textContent = "View & Remote Control";
      viewBtn.addEventListener("click", function () {
        caliberAsyncAction(viewBtn, "Connecting...", "Live", function () {
          return startControl(dev.device_id, dev.nickname || dev.device_id);
        });
      });
      actions.appendChild(viewBtn);

      var renameRow = document.createElement("form");
      renameRow.className = "rename-row hidden";
      var renameInput = document.createElement("input");
      renameInput.type = "text";
      renameInput.value = dev.nickname || "";
      renameInput.setAttribute("aria-label", "New device nickname");
      var saveRenameBtn = document.createElement("button");
      saveRenameBtn.type = "submit";
      saveRenameBtn.className = "btn btn-secondary btn-sm";
      saveRenameBtn.textContent = "Save";
      renameRow.appendChild(renameInput);
      renameRow.appendChild(saveRenameBtn);
      renameRow.addEventListener("submit", function (ev) {
        ev.preventDefault();
        var nextName = renameInput.value.trim();
        if (!nextName) return;
        apiFetch("/api/devices/rename", "POST", { device_id: dev.device_id, nickname: nextName })
          .then(function () { loadDevices(); });
      });

      var renameBtn = document.createElement("button");
      renameBtn.type = "button";
      renameBtn.className = "btn btn-secondary btn-sm";
      renameBtn.textContent = "Rename";
      renameBtn.addEventListener("click", function () {
        renameRow.classList.toggle("hidden");
        if (!renameRow.classList.contains("hidden")) {
          renameInput.focus();
        }
      });
      actions.appendChild(renameBtn);

      var toggleBtn = document.createElement("button");
      toggleBtn.type = "button";
      toggleBtn.className = "btn btn-secondary btn-sm";
      toggleBtn.textContent = dev.online ? "Disconnect" : "Reconnect";
      toggleBtn.addEventListener("click", function () {
        var ep = dev.online ? "/api/devices/disconnect" : "/api/devices/reconnect";
        var pend = dev.online ? "Disconnecting..." : "Reconnecting...";
        var done = dev.online ? "Offline" : "Online";
        caliberAsyncAction(toggleBtn, pend, done, function () {
          return apiFetch(ep, "POST", { device_id: dev.device_id }).then(function (res) {
            if (!res.ok || !res.data || !res.data.ok) {
              return res;
            }
            return loadDevices().then(function () { return res; });
          });
        });
      });
      actions.appendChild(toggleBtn);

      card.appendChild(actions);
      card.appendChild(renameRow);
      list.appendChild(card);
    });
  }

  function loadDevices() {
    return apiFetch("/api/devices", "GET").then(function (res) {
      if (res.ok && res.data && res.data.ok) {
        renderDevices(res.data.devices || []);
      }
      return res;
    });
  }

  function loadDoctor() {
    return apiFetch("/api/doctor", "GET").then(function (res) {
      if (!res.ok || !res.data || !res.data.ok) return res;
      var d = res.data;
      state.lastDoctor = d;
      if (el("doc-rss")) el("doc-rss").textContent = String(d.daemon_rss_mib || 0) + " MiB";
      if (el("doc-crypto")) el("doc-crypto").textContent = String(d.crypto_backend || "unknown");
      if (el("doc-x11")) el("doc-x11").textContent = (d.x11 && d.x11.ready) ? "Ready" : "Unavailable";
      if (el("doc-relay")) el("doc-relay").textContent = String(d.relay_version || "standalone");
      if (el("doc-transport")) el("doc-transport").textContent = String(d.transport_banner || d.transport_mode || "standalone");
      if (d.transport_banner) {
        var b = String(d.transport_banner);
        var cls = b.indexOf("Connected") === 0 ? "" : (b.indexOf("Offline") === 0 ? "err" : "warn");
        setConnPill(b, cls);
      }
      if (el("doc-epoch")) el("doc-epoch").textContent = String(d.active_session_epoch || 0);
      if (el("doc-fps")) el("doc-fps").textContent = String(d.fps || state.lastFps || 0);
      return res;
    });
  }

  function startControl(deviceId, label) {
    state.activeDeviceId = deviceId;
    var title = el("viewer-title");
    if (title) title.textContent = "Remote Viewer: " + label;
    return apiFetch("/api/stream/start", "POST", { device_id: deviceId, display_index: state.displayIndex })
      .then(function (res) {
        if (!res.ok || !res.data || !res.data.ok) {
          return res;
        }
        return loadDoctor().then(function () { return res; });
      });
  }

  function stopControl() {
    state.activeDeviceId = null;
    var title = el("viewer-title");
    if (title) title.textContent = "Remote Viewer";
    clearCanvas("Select a fleet device and choose View & Remote Control.");
    return apiFetch("/api/stream/stop", "POST", {}).then(function (res) {
      if (state.ws && state.ws.readyState === WebSocket.OPEN) {
        state.ws.send(JSON.stringify({ type: "stream.stop" }));
      }
      if (!res.ok || !res.data || !res.data.ok) {
        return res;
      }
      return loadDoctor().then(function () { return res; });
    });
  }

  var ALLOWED_IMAGE_MIMES = {
    "image/png": true,
    "image/jpeg": true,
    "image/webp": true
  };

  function drawFrame(msg) {
    var canvas = el("remote-canvas");
    if (!canvas) return;
    if (msg && (msg.flag_secure || msg.redacted)) {
      clearCanvas("Protected screen (FLAG_SECURE) - display redacted");
      state.lastFps = 0;
      if (el("metric-fps")) el("metric-fps").textContent = "FLAG_SECURE · 0 FPS";
      if (el("metric-latency")) el("metric-latency").textContent = "0 ms";
      if (el("hud-badge")) el("hud-badge").textContent = "FLAG_SECURE · 0 FPS";
      return;
    }
    var ctx = canvas.getContext("2d");
    if (!ctx || !msg.data_b64) return;
    var mime = String(msg.mime || "image/png").trim().toLowerCase();
    if (!ALLOWED_IMAGE_MIMES[mime]) return;
    state.frameGen += 1;
    var gen = state.frameGen;
    var img = new Image();
    img.onload = function () {
      if (gen !== state.frameGen) return;
      if (img.naturalWidth > 0 && img.naturalHeight > 0) {
        canvas.width = img.naturalWidth;
        canvas.height = img.naturalHeight;
      }
      ctx.drawImage(img, 0, 0, canvas.width, canvas.height);
      var empty = el("canvas-empty");
      if (empty) empty.classList.add("hidden");
    };
    img.src = "data:" + mime + ";base64," + msg.data_b64;
    state.frameCount += 1;
    state.lastFps = Number(msg.fps || 0);
    if (el("metric-fps")) el("metric-fps").textContent = state.lastFps.toFixed(1) + " FPS";
    if (el("metric-latency")) el("metric-latency").textContent = String(Math.round(Number(msg.latency_ms || 0))) + " ms";
    if (el("metric-frames")) el("metric-frames").textContent = String(state.frameCount) + " frames";
    if (el("hud-badge")) {
      el("hud-badge").textContent = msg.hud_excluded === false ? "HUD Visible" : "HUD Excluded";
    }
  }

  function connectWebSocket() {
    var wsUrl = "ws://" + window.location.host + "/ws/companion";
    var ws = new WebSocket(wsUrl);
    state.ws = ws;
    ws.onopen = function () {
      setConnPill("Connected", "");
      showBanner("");
    };
    ws.onmessage = function (event) {
      var msg;
      try {
        msg = JSON.parse(event.data);
      } catch (_err) {
        return;
      }
      if (msg.type === "stream.frame") {
        drawFrame(msg);
      } else if (msg.type === "fleet.update") {
        renderDevices(msg.devices || []);
      } else if (msg.type === "doctor.update") {
        loadDoctor();
      }
    };
    ws.onclose = function () {
      clearCanvas("Disconnected. Reconnect to resume live view.");
      setConnPill("Disconnected", "warn");
    };
    ws.onerror = function () {
      setConnPill("Error", "err");
    };
  }

  function canvasCoords(canvas, ev) {
    var rect = canvas.getBoundingClientRect();
    var boxW = Math.max(1, rect.width);
    var boxH = Math.max(1, rect.height);
    var cw = canvas.width > 0 ? canvas.width : boxW;
    var ch = canvas.height > 0 ? canvas.height : boxH;
    var boxRatio = boxW / boxH;
    var contentRatio = cw / ch;
    var drawW = boxW;
    var drawH = boxH;
    var offsetX = 0;
    var offsetY = 0;
    if (contentRatio > boxRatio) {
      drawH = boxW / contentRatio;
      offsetY = (boxH - drawH) / 2;
    } else if (contentRatio < boxRatio) {
      drawW = boxH * contentRatio;
      offsetX = (boxW - drawW) / 2;
    }
    return {
      x: Math.max(0, Math.min(1, (ev.clientX - rect.left - offsetX) / Math.max(1, drawW))),
      y: Math.max(0, Math.min(1, (ev.clientY - rect.top - offsetY) / Math.max(1, drawH)))
    };
  }

  function buttonName(btn) {
    if (btn === 2) return "right";
    if (btn === 1) return "middle";
    return "left";
  }

  function bindCanvasInputs() {
    var canvas = el("remote-canvas");
    if (!canvas) return;
    canvas.addEventListener("pointermove", function (ev) {
      var pos = canvasCoords(canvas, ev);
      sendInputEvent({
        kind: state.pointerDown ? "pointer_drag" : "pointer_move",
        x: pos.x,
        y: pos.y,
        button: state.pointerDown ? buttonName(ev.button) : "none"
      });
    });
    canvas.addEventListener("pointerdown", function (ev) {
      canvas.focus();
      state.pointerDown = true;
      var pos = canvasCoords(canvas, ev);
      sendInputEvent({
        kind: "pointer_down",
        x: pos.x,
        y: pos.y,
        button: buttonName(ev.button)
      });
    });
    canvas.addEventListener("pointerup", function (ev) {
      state.pointerDown = false;
      var pos = canvasCoords(canvas, ev);
      sendInputEvent({
        kind: "pointer_up",
        x: pos.x,
        y: pos.y,
        button: buttonName(ev.button)
      });
    });
    canvas.addEventListener("contextmenu", function (ev) {
      ev.preventDefault();
    });
    canvas.addEventListener("wheel", function (ev) {
      ev.preventDefault();
      var pos = canvasCoords(canvas, ev);
      sendInputEvent({
        kind: "scroll",
        x: pos.x,
        y: pos.y,
        delta_x: ev.deltaX,
        delta_y: ev.deltaY
      });
    }, { passive: false });
    canvas.addEventListener("keydown", function (ev) {
      if (ev.key === "Tab") return;
      ev.preventDefault();
      sendInputEvent({
        kind: (ev.ctrlKey || ev.altKey || ev.metaKey) ? "hotkey" : "key_down",
        key: ev.key,
        modifiers: {
          ctrl: ev.ctrlKey,
          alt: ev.altKey,
          shift: ev.shiftKey,
          meta: ev.metaKey
        }
      });
    });
    canvas.addEventListener("keyup", function (ev) {
      sendInputEvent({
        kind: "key_up",
        key: ev.key,
        modifiers: {
          ctrl: ev.ctrlKey,
          alt: ev.altKey,
          shift: ev.shiftKey,
          meta: ev.metaKey
        }
      });
    });
  }

  function bindUiControls() {
    var savedTheme = "dark";
    try {
      savedTheme = window.localStorage.getItem("cc_theme") || "dark";
    } catch (_err) {
      savedTheme = "dark";
    }
    applyTheme(savedTheme);

    var themeBtn = el("theme-toggle");
    if (themeBtn) {
      themeBtn.addEventListener("click", function () {
        applyTheme(state.theme === "dark" ? "light" : "dark");
      });
    }
    var refreshDevicesBtn = el("refresh-devices-btn");
    if (refreshDevicesBtn) {
      refreshDevicesBtn.addEventListener("click", function () {
        caliberAsyncAction(refreshDevicesBtn, "Refreshing...", "Updated", loadDevices);
      });
    }
    var refreshDoctorBtn = el("refresh-doctor-btn");
    if (refreshDoctorBtn) {
      refreshDoctorBtn.addEventListener("click", function () {
        caliberAsyncAction(refreshDoctorBtn, "Checking...", "Checked", loadDoctor);
      });
    }
    if (el("auth-banner-close")) {
      el("auth-banner-close").addEventListener("click", function () {
        showBanner("");
      });
    }
    if (el("open-diagnostics-sheet-btn")) {
      el("open-diagnostics-sheet-btn").addEventListener("click", function () {
        setDiagnosticsModalOpen(true);
      });
    }
    if (el("diagnostics-modal-close")) {
      el("diagnostics-modal-close").addEventListener("click", function () {
        setDiagnosticsModalOpen(false);
      });
    }
    var diagModal = el("diagnostics-modal");
    if (diagModal) {
      diagModal.addEventListener("click", function (ev) {
        if (ev.target === diagModal) {
          setDiagnosticsModalOpen(false);
        }
      });
    }
    document.addEventListener("keydown", function (ev) {
      var modal = el("diagnostics-modal");
      if (!modal || modal.classList.contains("hidden")) return;
      if (ev.key === "Escape") {
        setDiagnosticsModalOpen(false);
        return;
      }
      if (ev.key === "Tab") {
        var focusables = modal.querySelectorAll("button, [href], input, select, textarea, [tabindex]:not([tabindex='-1'])");
        if (focusables.length > 0) {
          var first = focusables[0];
          var last = focusables[focusables.length - 1];
          if (!modal.contains(document.activeElement)) {
            ev.preventDefault();
            (ev.shiftKey ? last : first).focus();
          } else if (ev.shiftKey && document.activeElement === first) {
            ev.preventDefault();
            last.focus();
          } else if (!ev.shiftKey && document.activeElement === last) {
            ev.preventDefault();
            first.focus();
          }
        }
      }
    });
    var advDetails = el("advanced-disclosure");
    var advSummary = el("advanced-summary");
    if (advDetails && advSummary) {
      advDetails.addEventListener("toggle", function () {
        advSummary.textContent = advDetails.open ? "Advanced ▾" : "Advanced ▸";
      });
    }
    if (el("nav-back")) {
      el("nav-back").addEventListener("click", function () {
        sendInputEvent({ kind: "android_nav", nav: "back" });
      });
    }
    if (el("nav-home")) {
      el("nav-home").addEventListener("click", function () {
        sendInputEvent({ kind: "android_nav", nav: "home" });
      });
    }
    if (el("nav-recents")) {
      el("nav-recents").addEventListener("click", function () {
        sendInputEvent({ kind: "android_nav", nav: "recents" });
      });
    }
    if (el("nav-monitor")) {
      el("nav-monitor").addEventListener("click", function () {
        state.displayIndex = (state.displayIndex + 1) % 4;
        sendInputEvent({ kind: "monitor_switch", display_index: state.displayIndex });
      });
    }
    var stopCtrlBtn = el("stop-control-btn");
    if (stopCtrlBtn) {
      stopCtrlBtn.addEventListener("click", function () {
        caliberAsyncAction(stopCtrlBtn, "Stopping...", "Released", stopControl);
      });
    }
    var pairForm = el("pair-form");
    if (pairForm) {
      pairForm.addEventListener("submit", function (ev) {
        ev.preventDefault();
        apiFetch("/api/devices/pair", "POST", {
          device_id: el("pair-device-id").value.trim(),
          nickname: el("pair-nickname").value.trim(),
          platform: el("pair-platform").value,
          pairing_code: el("pair-code").value.trim()
        }).then(function (res) {
          if (res.ok && res.data && res.data.ok) {
            pairForm.reset();
            showBanner("");
            loadDevices();
          } else {
            showBanner("Pair failed: " + (res.data && res.data.error_code ? res.data.error_code : "error"));
          }
        });
      });
    }
  }

  function bootstrap() {
    bindUiControls();
    bindCanvasInputs();
    var token = extractBootstrapToken();
    var ready = token
      ? apiFetch("/api/auth/session", "POST", { token: token })
      : apiFetch("/api/devices", "GET");

    ready.then(function (res) {
      if (!res.ok) {
        setConnPill("Locked", "err");
        showBanner("Authentication required. Launch from the Chaos Control desktop app.");
        return;
      }
      connectWebSocket();
      loadDevices();
      loadDoctor();
    }).catch(function () {
      setConnPill("Offline", "err");
      showBanner("Unable to reach local companion server.");
    });
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", bootstrap);
  } else {
    bootstrap();
  }
})();
"""


def _desktop_quote(token: str) -> str:
    clean = str(token or "")
    if not clean or _has_control_or_bidi(clean):
        raise ValueError("DESKTOP_ENTRY_TOKEN_INVALID")
    if any(ch in clean for ch in ('"', "\\", "`", "$", "%")):
        escaped = clean.replace("\\", "\\\\").replace('"', '\\"').replace("`", "\\`").replace("$", "\\$").replace("%", "%%")
        return f'"{escaped}"'
    if any(ch.isspace() for ch in clean):
        return f'"{clean}"'
    return clean


def render_desktop_entry(python_exe: str | Path, script_path: str | Path, icon_path: str | Path = "") -> str:
    py_tok = _desktop_quote(str(python_exe))
    script_tok = _desktop_quote(str(script_path))
    lines = [
        "[Desktop Entry]",
        "Type=Application",
        "Version=1.0",
        f"Name={APP_DISPLAY_NAME}",
        "GenericName=Remote Companion",
        "Comment=Chaos Control local desktop companion for fleet view and remote control",
        f"Exec={py_tok} {script_tok}",
        "Terminal=false",
        "Categories=Utility;Network;",
        "StartupNotify=true",
    ]
    icon_str = str(icon_path or "").strip()
    if icon_str:
        if _has_control_or_bidi(icon_str):
            raise ValueError("DESKTOP_ENTRY_ICON_INVALID")
        lines.append(f"Icon={icon_str}")
    return "\n".join(lines) + "\n"


def install_desktop_entry(
    home_dir: str | Path | None = None,
    *,
    python_exe: str | Path | None = None,
    script_path: str | Path | None = None,
    icon_path: str | Path = "",
) -> Path:
    home = Path(home_dir).expanduser().resolve() if home_dir is not None else Path.home().expanduser().resolve()
    target = home / ".local" / "share" / "applications" / DESKTOP_ENTRY_FILENAME
    py_exe = python_exe if python_exe is not None else (sys.executable or "python3")
    script = script_path if script_path is not None else Path(__file__).resolve()
    content = render_desktop_entry(py_exe, script, icon_path=icon_path)
    atomic_write_regular_file(target, content.encode("utf-8"), mode=0o644, parent_mode=0o755)
    return target


def _validate_launch_url(url: str) -> str:
    clean = str(url or "").strip()
    parsed = urllib.parse.urlsplit(clean)
    if parsed.scheme.lower() != "http":
        raise ValueError("LAUNCH_URL_SCHEME_INVALID")
    if parsed.hostname not in _ALLOWED_REQUEST_HOSTNAMES:
        raise ValueError("LAUNCH_URL_HOST_FORBIDDEN")
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise ValueError("LAUNCH_URL_USERINFO_FORBIDDEN")
    if parsed.query:
        raise ValueError("LAUNCH_URL_QUERY_FORBIDDEN")
    if _has_control_or_bidi(clean):
        raise ValueError("LAUNCH_URL_INVALID")
    return clean


def launch_app_window(url: str) -> dict[str, Any]:
    safe_url = _validate_launch_url(url)
    browsers = (
        "chromium",
        "chromium-browser",
        "google-chrome",
        "google-chrome-stable",
        "microsoft-edge",
        "brave-browser",
    )
    for binary in browsers:
        resolved = shutil.which(binary)
        if resolved:
            try:
                subprocess.Popen(
                    [resolved, f"--app={safe_url}"],
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    start_new_session=True,
                )
                return {"ok": True, "mode": "app_window", "browser": binary}
            except OSError:
                continue
    opened = bool(webbrowser.open(safe_url, new=1))
    return {"ok": opened, "mode": "webbrowser"}


def _make_handler_class(app: DesktopCompanionServer) -> type[http.server.BaseHTTPRequestHandler]:
    class CompanionHTTPHandler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        server_version = "ChaosCompanion"
        sys_version = ""

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            # Zero secret/PII logging on stdout/stderr.
            return

        def _base_headers(self) -> list[tuple[str, str]]:
            return [
                ("X-Content-Type-Options", "nosniff"),
                ("X-Frame-Options", "DENY"),
                ("Referrer-Policy", "no-referrer"),
                ("Cache-Control", "no-store"),
            ]

        def _csp_header(self) -> str:
            port = app.port
            return (
                "default-src 'self'; "
                f"connect-src 'self' ws://127.0.0.1:{port} ws://localhost:{port}; "
                "img-src 'self' data: blob:; "
                "script-src 'self'; "
                "style-src 'self'; "
                "frame-ancestors 'none'; "
                "base-uri 'none'"
            )

        def _send_bytes(
            self,
            status: int,
            body: bytes,
            content_type: str,
            *,
            extra_headers: list[tuple[str, str]] | None = None,
            include_csp: bool = False,
        ) -> None:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            for k, v in self._base_headers():
                self.send_header(k, v)
            if include_csp:
                self.send_header("Content-Security-Policy", self._csp_header())
            for k, v in (extra_headers or ()):
                self.send_header(k, v)
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)
            self.close_connection = True

        def _send_json(
            self,
            status: int,
            payload: dict[str, Any],
            *,
            extra_headers: list[tuple[str, str]] | None = None,
        ) -> None:
            raw = json.dumps(payload, separators=(",", ":")).encode("utf-8")
            self._send_bytes(
                status,
                raw,
                "application/json; charset=utf-8",
                extra_headers=extra_headers,
            )

        def _single_header(self, name: str) -> tuple[bool, str | None]:
            vals = self.headers.get_all(name)
            if not vals:
                return True, None
            if len(vals) != 1:
                return False, None
            return True, vals[0]

        def _check_host(self) -> bool:
            ok, raw_host = self._single_header("Host")
            if not ok or raw_host is None:
                self._send_json(403, {"ok": False, "error_code": "HOST_FORBIDDEN"})
                return False
            if not app.is_allowed_host(raw_host):
                self._send_json(403, {"ok": False, "error_code": "HOST_FORBIDDEN"})
                return False
            return True

        def _check_origin(self) -> bool:
            ok, raw_origin = self._single_header("Origin")
            if not ok or raw_origin is None:
                self._send_json(403, {"ok": False, "error_code": "ORIGIN_FORBIDDEN"})
                return False
            if not app.is_allowed_origin(raw_origin):
                self._send_json(403, {"ok": False, "error_code": "ORIGIN_FORBIDDEN"})
                return False
            return True

        def _check_csrf(self) -> bool:
            ok, val = self._single_header(CSRF_HEADER_NAME)
            if not ok or val is None or not hmac.compare_digest(val.strip(), CSRF_HEADER_VALUE):
                self._send_json(403, {"ok": False, "error_code": "CSRF_FORBIDDEN"})
                return False
            return True

        def _session_cookie_value(self) -> str | None:
            ok, raw_cookie = self._single_header("Cookie")
            if not ok or not raw_cookie or len(raw_cookie) > 4096:
                return None
            jar = http.cookies.SimpleCookie()
            try:
                jar.load(raw_cookie)
            except http.cookies.CookieError:
                return None
            morsel = jar.get(SESSION_COOKIE_NAME)
            if morsel is None:
                return None
            return morsel.value

        def _require_auth(self) -> bool:
            sid = self._session_cookie_value()
            if not app.is_valid_session(sid):
                self._send_json(401, {"ok": False, "error_code": "UNAUTHORIZED"})
                return False
            return True

        def _read_json_body(self) -> tuple[bool, dict[str, Any]]:
            te_ok, te_val = self._single_header("Transfer-Encoding")
            if not te_ok or te_val is not None:
                self._send_json(400, {"ok": False, "error_code": "TRANSFER_ENCODING_FORBIDDEN"})
                return False, {}
            cl_ok, cl_val = self._single_header("Content-Length")
            if not cl_ok or cl_val is None:
                self._send_json(411, {"ok": False, "error_code": "CONTENT_LENGTH_REQUIRED"})
                return False, {}
            try:
                length = int(cl_val.strip())
            except ValueError:
                self._send_json(400, {"ok": False, "error_code": "CONTENT_LENGTH_INVALID"})
                return False, {}
            if length < 0 or length > MAX_BODY_BYTES:
                self._send_json(413, {"ok": False, "error_code": "BODY_TOO_LARGE"})
                return False, {}
            raw = self.rfile.read(length) if length > 0 else b"{}"
            if len(raw) != length and length > 0:
                self._send_json(400, {"ok": False, "error_code": "BODY_TRUNCATED"})
                return False, {}
            try:
                parsed = json.loads(raw.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                self._send_json(400, {"ok": False, "error_code": "JSON_INVALID"})
                return False, {}
            if not isinstance(parsed, dict):
                self._send_json(400, {"ok": False, "error_code": "JSON_OBJECT_REQUIRED"})
                return False, {}
            return True, parsed

        def _handle_ws_upgrade(self) -> None:
            if not self._check_origin():
                return
            sid = self._session_cookie_value()
            if not app.is_valid_session(sid):
                self._send_json(401, {"ok": False, "error_code": "UNAUTHORIZED"})
                return

            up_ok, up_val = self._single_header("Upgrade")
            key_ok, ws_key = self._single_header("Sec-WebSocket-Key")
            ver_ok, ws_ver = self._single_header("Sec-WebSocket-Version")
            if (
                not up_ok or not up_val or up_val.strip().lower() != "websocket"
                or not key_ok or not ws_key or not ws_key.strip()
                or not ver_ok or not ws_ver or ws_ver.strip() != "13"
            ):
                self._send_json(400, {"ok": False, "error_code": "WS_UPGRADE_INVALID"})
                return

            client = app.reserve_ws_client(self.connection)
            if client is None:
                self._send_json(503, {"ok": False, "error_code": "WS_CLIENT_LIMIT_REACHED"})
                return

            accept = base64.b64encode(
                hashlib.sha1((ws_key.strip() + WS_GUID).encode("ascii")).digest()
            ).decode("ascii")
            response = (
                "HTTP/1.1 101 Switching Protocols\r\n"
                "Upgrade: websocket\r\n"
                "Connection: Upgrade\r\n"
                f"Sec-WebSocket-Accept: {accept}\r\n"
                "X-Content-Type-Options: nosniff\r\n"
                "\r\n"
            ).encode("ascii")
            try:
                self.connection.settimeout(WS_SEND_TIMEOUT_SECONDS)
                self.connection.sendall(response)
            except OSError:
                app.release_ws_client(client)
                self.close_connection = True
                return
            self.close_connection = True
            app.serve_ws_client(self.connection, client=client)

        def do_GET(self) -> None:  # noqa: N802
            if not self._check_host():
                return
            parsed = urllib.parse.urlsplit(self.path)
            path = parsed.path

            if path == "/ws/companion":
                self._handle_ws_upgrade()
                return
            if path == "/":
                self._send_bytes(
                    200,
                    render_html().encode("utf-8"),
                    "text/html; charset=utf-8",
                    include_csp=True,
                )
                return
            if path == "/app.css":
                self._send_bytes(200, render_css().encode("utf-8"), "text/css; charset=utf-8")
                return
            if path == "/app.js":
                self._send_bytes(200, render_js().encode("utf-8"), "application/javascript; charset=utf-8")
                return
            if path == "/favicon.ico":
                self._send_bytes(204, b"", "image/x-icon")
                return
            if path == "/api/devices":
                if not self._require_auth():
                    return
                try:
                    devices = app.backend.list_devices()
                except Exception:
                    self._send_json(502, {"ok": False, "error_code": "RELAY_UNAVAILABLE"})
                    return
                self._send_json(200, {
                    "ok": True,
                    "devices": devices,
                    "active_device_id": app.active_device_id,
                    "streaming": app.streaming,
                })
                return
            if path == "/api/doctor":
                if not self._require_auth():
                    return
                self._send_json(200, app.get_doctor_snapshot())
                return
            self._send_json(404, {"ok": False, "error_code": "NOT_FOUND"})

        def do_POST(self) -> None:  # noqa: N802
            if not self._check_host():
                return
            if not self._check_origin():
                return
            if not self._check_csrf():
                return
            parsed = urllib.parse.urlsplit(self.path)
            path = parsed.path

            ok, body = self._read_json_body()
            if not ok:
                return

            if path == "/api/auth/session":
                raw_token = body.get("token")
                if not isinstance(raw_token, str):
                    self._send_json(401, {"ok": False, "error_code": "TOKEN_INVALID"})
                    return
                sid = app.exchange_bootstrap_token(raw_token)
                if sid is None:
                    self._send_json(401, {"ok": False, "error_code": "TOKEN_INVALID"})
                    return
                cookie_val = f"{SESSION_COOKIE_NAME}={sid}; HttpOnly; SameSite=Strict; Path=/"
                self._send_json(
                    200,
                    {"ok": True, "ws_path": "/ws/companion"},
                    extra_headers=[("Set-Cookie", cookie_val)],
                )
                return

            if not self._require_auth():
                return

            def _stream_status(res: dict[str, Any]) -> int:
                if res.get("ok"):
                    return 200
                if res.get("error_code") == "UNSUPPORTED_BACKEND":
                    return 501
                return 400

            try:
                if path == "/api/devices/pair":
                    raw_lease = body.get("enrollment_lease")
                    res = app.backend.pair_device(
                        device_id=str(body.get("device_id") or ""),
                        nickname=str(body.get("nickname") or ""),
                        platform=str(body.get("platform") or "linux"),
                        pairing_code=str(body.get("pairing_code") or ""),
                        spki_sha256=str(body.get("spki_sha256") or ""),
                        enrollment_lease=raw_lease if isinstance(raw_lease, dict) else None,
                    )
                    app.broadcast_fleet()
                    err_status = int(res.get("http_status") or 400) if not res.get("ok") else 200
                    self._send_json(err_status, res)
                    return
                if path == "/api/devices/rename":
                    res = app.backend.rename_device(
                        str(body.get("device_id") or ""),
                        str(body.get("nickname") or ""),
                    )
                    app.broadcast_fleet()
                    self._send_json(200 if res.get("ok") else 404, res)
                    return
                if path == "/api/devices/disconnect":
                    res = app.backend.disconnect_device(str(body.get("device_id") or ""))
                    app.broadcast_fleet()
                    self._send_json(200 if res.get("ok") else 404, res)
                    return
                if path == "/api/devices/reconnect":
                    res = app.backend.reconnect_device(str(body.get("device_id") or ""))
                    app.broadcast_fleet()
                    self._send_json(200 if res.get("ok") else 404, res)
                    return
                if path == "/api/stream/start":
                    dev_id = str(body.get("device_id") or "")
                    disp_idx = body.get("display_index", 0)
                    res = app.start_stream(dev_id, display_index=disp_idx)
                    self._send_json(_stream_status(res), res)
                    return
                if path == "/api/stream/stop":
                    res = app.stop_stream()
                    self._send_json(_stream_status(res), res)
                    return
                if path == "/api/stream/input":
                    event = validate_stream_input(body)
                    res = app.backend.send_input(event)
                    self._send_json(_stream_status(res), res)
                    return
            except ValueError as exc:
                self._send_json(400, {"ok": False, "error_code": str(exc)})
                return
            except Exception:
                self._send_json(502, {"ok": False, "error_code": "BACKEND_ERROR"})
                return

            self._send_json(404, {"ok": False, "error_code": "NOT_FOUND"})

        def do_PUT(self) -> None:  # noqa: N802
            if not self._check_host() or not self._check_origin():
                return
            self._send_json(405, {"ok": False, "error_code": "METHOD_NOT_ALLOWED"})

        def do_DELETE(self) -> None:  # noqa: N802
            if not self._check_host() or not self._check_origin():
                return
            self._send_json(405, {"ok": False, "error_code": "METHOD_NOT_ALLOWED"})

    return CompanionHTTPHandler


class _LoopbackHTTPServer(http.server.ThreadingHTTPServer):
    allow_reuse_address = False
    daemon_threads = True


class DesktopCompanionServer:
    """Hardened localhost-only HTTP + RFC6455 WebSocket desktop companion server."""

    def __init__(
        self,
        *,
        host: str = _LOOPBACK_BIND_HOST,
        port: int = 0,
        backend: CompanionBackend | None = None,
        relay_url: str = "",
        secrets_dir: str | Path | None = None,
        relay_secret: str = "",
    ) -> None:
        self.host = _validate_loopback_host(host)
        if isinstance(port, bool) or not isinstance(port, int) or not (0 <= port <= 65535):
            raise ValueError("PORT_INVALID")
        self._requested_port = port
        self.backend = (
            backend
            if backend is not None
            else CompanionBackend(relay_url=relay_url, secrets_dir=secrets_dir, relay_secret=relay_secret)
        )
        self._bootstrap_token = secrets.token_urlsafe(32)
        self._bootstrap_consumed = False
        self._auth_lock = threading.Lock()
        self._sessions: dict[str, float] = {}
        self._ws_lock = threading.Lock()
        self._ws_clients: list[_WsClient] = []
        self._frame_lock = threading.Lock()
        self._frames: collections.deque[dict[str, Any]] = collections.deque(maxlen=MAX_FRAME_BUFFER)
        self._frame_count = 0
        self._frame_gen = 0
        self._min_accepted_frame_gen = 0
        self._last_cached_frame_gen = 0
        self._last_fps = 0.0
        self._last_frame_ts = 0.0
        self._active_device_id: str | None = None
        self._streaming = False
        self._httpd: _LoopbackHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self.port = 0

    @property
    def active_device_id(self) -> str | None:
        return self._active_device_id

    @property
    def streaming(self) -> bool:
        return self._streaming

    @property
    def launch_url(self) -> str:
        if self.port <= 0:
            raise RuntimeError("SERVER_NOT_STARTED")
        return f"http://{self.host}:{self.port}/#token={self._bootstrap_token}"

    @property
    def base_url(self) -> str:
        if self.port <= 0:
            raise RuntimeError("SERVER_NOT_STARTED")
        return f"http://{self.host}:{self.port}"

    def is_allowed_host(self, raw_host: str) -> bool:
        host = str(raw_host or "").strip().lower()
        return host in (f"127.0.0.1:{self.port}", f"localhost:{self.port}")

    def is_allowed_origin(self, raw_origin: str) -> bool:
        origin = str(raw_origin or "").strip().lower()
        return origin in (f"http://127.0.0.1:{self.port}", f"http://localhost:{self.port}")

    def _prune_auth_maps(self, now: float) -> None:
        expired_s = [k for k, exp in self._sessions.items() if exp <= now]
        for k in expired_s:
            self._sessions.pop(k, None)

    def exchange_bootstrap_token(self, presented_token: str) -> str | None:
        with self._auth_lock:
            now = time.monotonic()
            self._prune_auth_maps(now)
            if self._bootstrap_consumed:
                return None
            if not hmac.compare_digest(
                presented_token.encode("utf-8"),
                self._bootstrap_token.encode("utf-8"),
            ):
                return None
            self._bootstrap_consumed = True
            if len(self._sessions) >= MAX_SESSIONS:
                oldest = min(self._sessions, key=self._sessions.get)  # type: ignore[arg-type]
                self._sessions.pop(oldest, None)
            sid = secrets.token_urlsafe(32)
            self._sessions[sid] = now + SESSION_TTL_SECONDS
            return sid

    def is_valid_session(self, sid: str | None) -> bool:
        if not sid:
            return False
        with self._auth_lock:
            now = time.monotonic()
            self._prune_auth_maps(now)
            for stored in self._sessions:
                if hmac.compare_digest(sid.encode("utf-8"), stored.encode("utf-8")):
                    return True
            return False

    def start(self, *, requested_port: int | None = None) -> int:
        if self._httpd is not None:
            return self.port
        bind_port = self._requested_port if requested_port is None else requested_port
        handler_cls = _make_handler_class(self)
        httpd = _LoopbackHTTPServer((self.host, bind_port), handler_cls)
        self._httpd = httpd
        self.port = int(httpd.server_address[1])
        thread = threading.Thread(target=httpd.serve_forever, name="cc-companion-http", daemon=True)
        self._thread = thread
        thread.start()
        return self.port

    def stop(self) -> None:
        with self._ws_lock:
            clients = list(self._ws_clients)
            self._ws_clients.clear()
        for client in clients:
            client.close()
        httpd = self._httpd
        self._httpd = None
        if httpd is not None:
            httpd.shutdown()
            httpd.server_close()
        if self._thread is not None:
            self._thread.join(timeout=3.0)
            self._thread = None

    def start_stream(self, device_id: str, *, display_index: int = 0) -> dict[str, Any]:
        res = self.backend.start_stream(device_id, display_index=display_index)
        if res.get("ok"):
            clean_id = _validate_device_id(device_id)
            prev_id = self._active_device_id
            self._active_device_id = clean_id
            self._streaming = True
            status_min_gen: int | None = None
            if prev_id != clean_id:
                with self._frame_lock:
                    self._frames.clear()
                    self._frame_gen += 1
                    status_min_gen = self._frame_gen
                    self._min_accepted_frame_gen = status_min_gen
                    self._last_cached_frame_gen = 0
                    self._last_fps = 0.0
            self.broadcast_event({"type": "stream.status", **res}, min_frame_gen=status_min_gen)
        return res

    def stop_stream(self) -> dict[str, Any]:
        res = self.backend.stop_stream()
        if res.get("ok"):
            self._active_device_id = None
            self._streaming = False
            with self._frame_lock:
                self._frames.clear()
                self._frame_gen += 1
                status_min_gen = self._frame_gen
                self._min_accepted_frame_gen = status_min_gen
                self._last_cached_frame_gen = 0
                self._last_fps = 0.0
            self.broadcast_event({"type": "stream.status", **res}, min_frame_gen=status_min_gen)
        return res

    def push_frame(self, frame: dict[str, Any]) -> int:
        clean = validate_stream_frame(frame)
        now = time.monotonic()
        with self._frame_lock:
            self._frame_count += 1
            self._frame_gen += 1
            gen = self._frame_gen
            if clean["seq"] == 0:
                clean["seq"] = self._frame_count
            if clean["flag_secure"]:
                clean["fps"] = 0.0
                self._frames.clear()
            elif clean["fps"] <= 0.0 and self._last_frame_ts > 0.0:
                dt = max(1e-3, now - self._last_frame_ts)
                clean["fps"] = round(min(120.0, 1.0 / dt), 2)
            self._last_frame_ts = now
            self._last_fps = float(clean["fps"])
            self._frames.append(clean)
            self._last_cached_frame_gen = gen
        return self.broadcast_event(clean, frame_gen=gen)

    def broadcast_fleet(self) -> int:
        try:
            devices = self.backend.list_devices()
        except Exception:
            return 0
        return self.broadcast_event({"type": "fleet.update", "devices": devices})

    def _get_min_accepted_frame_gen(self) -> int:
        with self._frame_lock:
            return self._min_accepted_frame_gen

    def broadcast_event(
        self,
        doc: dict[str, Any],
        *,
        frame_gen: int | None = None,
        min_frame_gen: int | None = None,
    ) -> int:
        with self._ws_lock:
            clients = list(self._ws_clients)
        sent = 0
        dead: list[_WsClient] = []
        supplier = self._get_min_accepted_frame_gen if frame_gen is not None else None
        for client in clients:
            if client.send_json(
                doc,
                frame_gen=frame_gen,
                min_frame_gen=min_frame_gen,
                min_gen_supplier=supplier,
            ):
                sent += 1
            else:
                dead.append(client)
        if dead:
            with self._ws_lock:
                for c in dead:
                    if c in self._ws_clients:
                        self._ws_clients.remove(c)
        return sent

    def get_doctor_snapshot(self) -> dict[str, Any]:
        doc = self.backend.get_doctor()
        with self._frame_lock:
            frame_count = self._frame_count
            fps = self._last_fps
        with self._ws_lock:
            ws_clients = len(self._ws_clients)
        doc.update({
            "fps": round(fps, 2),
            "frame_count": frame_count,
            "ws_clients": ws_clients,
            "hud_excluded": True,
        })
        return doc

    def reserve_ws_client(self, sock: socket.socket) -> _WsClient | None:
        client = _WsClient(sock, last_frame_gen=self._get_min_accepted_frame_gen())
        with self._ws_lock:
            if len(self._ws_clients) >= MAX_WS_CLIENTS:
                return None
            self._ws_clients.append(client)
        return client

    def release_ws_client(self, client: _WsClient) -> None:
        with self._ws_lock:
            if client in self._ws_clients:
                self._ws_clients.remove(client)
        client.close()

    def serve_ws_client(self, sock: socket.socket, *, client: _WsClient | None = None) -> None:
        if client is None:
            client = self.reserve_ws_client(sock)
            if client is None:
                try:
                    sock.close()
                except OSError:
                    pass
                return
        sock.settimeout(60.0)
        try:
            with self._frame_lock:
                recent = list(self._frames)[-1:] if self._frames else []
                recent_gen = self._last_cached_frame_gen if recent else 0
                current_gen = self._frame_gen
            if not recent and current_gen > 0:
                with client.lock:
                    if current_gen > client.last_frame_gen:
                        client.last_frame_gen = current_gen
            for frame in recent:
                if not client.send_json(
                    frame,
                    frame_gen=recent_gen,
                    min_gen_supplier=self._get_min_accepted_frame_gen,
                ):
                    return
            while True:
                try:
                    opcode, payload = _ws_read_frame(sock, max_payload=MAX_WS_CLIENT_PAYLOAD)
                except socket.timeout:
                    continue
                if opcode == 0x8:
                    break
                if opcode == 0x9:
                    if not client.send_pong(payload):
                        break
                    continue
                if opcode == 0xA:
                    continue
                if opcode != 0x1:
                    continue
                try:
                    msg = json.loads(payload.decode("utf-8"))
                except (UnicodeDecodeError, json.JSONDecodeError):
                    if not client.send_json({"type": "error", "error_code": "WS_JSON_INVALID"}):
                        break
                    continue
                if not isinstance(msg, dict):
                    if not client.send_json({"type": "error", "error_code": "WS_OBJECT_REQUIRED"}):
                        break
                    continue
                mtype = str(msg.get("type") or "").strip().lower()
                if mtype == "ping":
                    client.send_json({"type": "pong", "ts_ms": int(time.time() * 1000)})
                elif mtype == "stream.input":
                    try:
                        event = validate_stream_input(msg)
                        res = self.backend.send_input(event)
                        client.send_json({
                            "type": "stream.input.ack",
                            "ok": bool(res.get("ok", False)),
                            "kind": event["kind"],
                            **({"error_code": res["error_code"]} if not res.get("ok") and res.get("error_code") else {}),
                        })
                    except ValueError as exc:
                        client.send_json({"type": "stream.input.ack", "ok": False, "error_code": str(exc)})
                elif mtype == "stream.start":
                    try:
                        raw_idx = msg.get("display_index", 0)
                        if isinstance(raw_idx, bool) or not isinstance(raw_idx, int):
                            raw_idx = 0
                        res = self.start_stream(str(msg.get("device_id") or ""), display_index=raw_idx)
                        if not res.get("ok"):
                            client.send_json({"type": "stream.status", **res})
                    except (ValueError, TypeError) as exc:
                        client.send_json({"type": "stream.status", "ok": False, "error_code": str(exc)})
                elif mtype == "stream.stop":
                    res = self.stop_stream()
                    if not res.get("ok"):
                        client.send_json({"type": "stream.status", **res})
                else:
                    client.send_json({"type": "error", "error_code": "WS_MESSAGE_UNKNOWN"})
        except (ConnectionError, OSError, ValueError):
            pass
        finally:
            self.release_ws_client(client)


def _build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Chaos Control localhost-only desktop companion UI.")
    parser.add_argument("--relay-url", default="", help="Optional ChaosControl relay HTTP/HTTPS base URL.")
    parser.add_argument("--secrets-dir", default="", help="Optional path to ChaosControl secrets directory.")
    parser.add_argument("--host", default=_LOOPBACK_BIND_HOST, help="Bind host (strictly 127.0.0.1 only).")
    parser.add_argument("--port", type=int, default=0, help="Bind port (0 for ephemeral).")
    parser.add_argument("--no-browser", action="store_true", help="Do not auto-open the desktop app window.")
    parser.add_argument("--install-desktop-entry", action="store_true", help="Install XDG .desktop entry and exit.")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = _build_arg_parser()
    args = parser.parse_args(argv)
    if args.install_desktop_entry:
        entry_path = install_desktop_entry()
        print(f"Installed desktop entry: {entry_path}")
        return 0

    server = DesktopCompanionServer(
        host=args.host,
        port=args.port,
        relay_url=args.relay_url,
        secrets_dir=args.secrets_dir or None,
    )
    server.start(requested_port=args.port)
    # Never print launch_url or bootstrap token to stdout/stderr.
    print(f"Chaos Control companion listening on {server.base_url}")
    if not args.no_browser:
        launch_app_window(server.launch_url)

    stop_event = threading.Event()

    def _handle_stop(_signum: int, _frame: Any) -> None:
        stop_event.set()

    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            signal.signal(sig, _handle_stop)
        except (OSError, ValueError):
            pass

    try:
        while not stop_event.wait(0.5):
            pass
    except KeyboardInterrupt:
        pass
    finally:
        server.stop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
