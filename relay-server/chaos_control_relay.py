#!/usr/bin/env python3
"""
chaos_control_relay.py - Pure-stdlib Python 3.11+ Cloud Relay for ChaosControl (v1.3.0 / Blind E2EE Profile v1.2.0).

Capabilities:
  - WSS/WS phone tunnel (/ws) with SHA-1 RFC 6455 upgrade + HMAC-SHA256 challenge-response
  - Live Multi-Device Presence Registry (mobile + desktop slots), 45s desktop heartbeat TTL
    (POST /devices/heartbeat), mobile device manager queries (GET /devices), live device
    renaming (POST /devices/rename) with WS event notification, and remote disconnect /
    reconnect (POST /devices/disconnect).
  - Unauthenticated Render health probe (GET/HEAD / and /healthz)
  - Bearer-authenticated single action RPC (POST /rpc), status check (GET /health),
    sequential multi-step runner (POST /batch), and bounded agent goal loop (POST /goal)
  - Optional background cloud Drive Task Queue Worker (drive_task_worker) polling every 3s
    when a phone is connected and GDRIVE_CLIENT_ID / GDRIVE_CLIENT_SECRET / GDRIVE_REFRESH_TOKEN
    are configured, enforcing single-owner Drive metadata firewall (verify_drive_file_single_owner),
    single-claim DONE_ rename before execution, and uploading result-<task_id>.json.
  - Zero-Knowledge Blind E2EE ChaosEnvelope v2/v3 pass-through & optional edge ECDSA P-256
    signature/TTL pre-admission (OWNER_ECDSA_SPKI_B64) without holding decryption keys.
"""

from __future__ import annotations

import argparse
import asyncio
import base64
import copy
import hashlib
import hmac
import importlib.util
import json
import math
import os
import re
import secrets
import signal
import ssl
import stat
import struct
import sys
import tempfile
import collections
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
import weakref
from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from functools import lru_cache
from pathlib import Path
from types import MappingProxyType
from typing import Any

# Ensure monorepo `security.chaos_crypto` is importable even when PYTHONPATH=relay-server
_REPO_ROOT = Path(__file__).resolve().parents[1]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

try:
    from core import campaign_runner as _campaign_runner
    from security import chaos_crypto as _chaos_crypto
except Exception:  # pragma: no cover - standalone single-file relay deployment fallback
    _campaign_runner = None  # type: ignore[assignment]
    _chaos_crypto = None  # type: ignore[assignment]

try:
    from security import dpop as _dpop
    from security import node_tokens as _node_tokens
except Exception:  # pragma: no cover - standalone relay keeps bearer auth when security extras are absent
    _dpop = None  # type: ignore[assignment]
    _node_tokens = None  # type: ignore[assignment]

_DPOP_REPLAY = _dpop.ReplayCache() if _dpop is not None else None

try:
    from core.audit_log import CampaignAuditLog as _CampaignAuditLog
except Exception:  # pragma: no cover - standalone relay keeps a local hash chain
    _CampaignAuditLog = None  # type: ignore[assignment]

_ACCESS_AUDIT_LOCK = threading.Lock()
_ACCESS_AUDIT_PREV = "0" * 64


def _access_audit_path() -> Path:
    raw = os.environ.get("CHAOS_RELAY_AUDIT_PATH", "").strip()
    if raw:
        return Path(raw)
    return Path(tempfile.gettempdir()) / "chaos-control-relay" / "access.jsonl"


def _resolve_audit_dest(audit_path: Path | None = None) -> Path:
    raw = os.environ.get("CHAOS_RELAY_AUDIT_PATH", "").strip()
    if raw:
        return Path(raw)
    if audit_path is not None:
        return Path(audit_path)
    return _access_audit_path()


def _audit_access_deny(
    *,
    error: str,
    path: str,
    denial_layer: str = "PERIMETER_TRANSPORT",
    audit_path: Path | None = None,
) -> None:
    """Append a 0600 hash-chained DENY record. Never swallow the typed 401."""
    global _ACCESS_AUDIT_PREV
    record = {
        "decision": "DENY",
        "denial_layer": denial_layer,
        "error": error,
        "path": path,
        "blast_radius": "PHASE0_READ",
    }
    dest = _resolve_audit_dest(audit_path)
    try:
        dest.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        if _CampaignAuditLog is not None:
            try:
                _CampaignAuditLog(dest).append("access", record)
                return
            except (OSError, ValueError, TypeError):
                pass
        with _ACCESS_AUDIT_LOCK:
            payload = dict(record)
            payload["prev_record_sha256"] = _ACCESS_AUDIT_PREV
            line = json.dumps(payload, sort_keys=True, separators=(",", ":"))
            digest = hashlib.sha256(line.encode("utf-8")).hexdigest()
            payload["record_sha256"] = digest
            with dest.open("a", encoding="utf-8") as handle:
                handle.write(json.dumps(payload, sort_keys=True) + "\n")
            os.chmod(dest, 0o600)
            _ACCESS_AUDIT_PREV = digest
    except (OSError, ValueError, TypeError) as exc:
        print(f"[relay] access audit write failed: {type(exc).__name__}", file=sys.stderr, flush=True)
        raise


async def _deny_unauthorized(
    writer: Any, error: str, path: str, *, audit_path: Path | None = None
) -> None:
    audit_exc: BaseException | None = None
    try:
        _audit_access_deny(error=error, path=path, denial_layer="PERIMETER_TRANSPORT", audit_path=audit_path)
    except (OSError, ValueError, TypeError) as exc:
        audit_exc = exc
    await _send_http_json(writer, 401, "Unauthorized", {"ok": False, "error": error})
    if audit_exc is not None:
        raise audit_exc

VERSION = "1.3.0"
_CALVER_VERSION_RE = re.compile(
    r"^(?:[1-9]\d*\.\d{8}\.(?:0|[1-9]\d*)|(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*))$"
)
_CALVER_COMMIT_SHA_RE = re.compile(r"^[0-9a-f]{7,40}$")


def _normalize_calver_str(raw: Any) -> str | None:
    if not isinstance(raw, str):
        return None
    cleaned = raw.strip()
    if cleaned.startswith("v"):
        cleaned = cleaned[1:]
    if not _CALVER_VERSION_RE.fullmatch(cleaned):
        return None
    return cleaned


def _normalize_commit_sha(raw: Any) -> str:
    if not isinstance(raw, str):
        return ""
    cleaned = raw.strip().lower()
    return cleaned if _CALVER_COMMIT_SHA_RE.fullmatch(cleaned) else ""


def _read_regular_json_nofollow(path: Path, max_bytes: int = 65_536) -> dict[str, Any] | None:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(str(path), flags)
    except OSError:
        return None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size > max_bytes:
            return None
        raw = os.read(fd, max_bytes + 1)
        if len(raw) > max_bytes:
            return None
        data = json.loads(raw.decode("utf-8"))
        return data if isinstance(data, dict) else None
    except (OSError, UnicodeDecodeError, json.JSONDecodeError, ValueError):
        return None
    finally:
        try:
            os.close(fd)
        except OSError:
            pass


def _resolve_relay_calver() -> tuple[str, str]:
    """Resolve commit-derived relay CalVer and commit SHA with safe standalone fallbacks."""
    env_sha = _normalize_commit_sha(os.environ.get("RENDER_GIT_COMMIT", ""))
    env_ver = _normalize_calver_str(os.environ.get("CHAOS_CONTROL_DERIVED_VERSION", ""))
    if env_ver is not None:
        return env_ver, env_sha

    try:
        from core.version_resolver import resolve_runtime_version

        resolved = resolve_runtime_version(
            repo_root=_REPO_ROOT,
            release_meta_path=_REPO_ROOT / "RELEASE_META.json",
            fallback_version=VERSION,
        )
        if isinstance(resolved, dict) and resolved.get("source") != "fallback":
            ver = _normalize_calver_str(resolved.get("version"))
            if ver is not None:
                sha = _normalize_commit_sha(resolved.get("commit_sha")) or env_sha
                return ver, sha
    except Exception:
        pass

    meta_candidates: list[Path] = [
        Path(__file__).resolve().parent / "RELEASE_META.json",
        _REPO_ROOT / "RELEASE_META.json",
    ]
    env_meta = os.environ.get("CHAOS_CONTROL_RELEASE_META_PATH", "").strip()
    if env_meta:
        meta_candidates.append(Path(env_meta))
    for cand in meta_candidates:
        data = _read_regular_json_nofollow(cand)
        if not data:
            continue
        ver = _normalize_calver_str(data.get("version"))
        if ver is not None:
            sha = _normalize_commit_sha(data.get("commit_sha")) or env_sha
            return ver, sha

    return VERSION, env_sha


RELAY_VERSION, RELAY_COMMIT_SHA = _resolve_relay_calver()
BLIND_E2EE_PROFILE = "1.2.0"
WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
MAX_MESSAGE_BYTES = 8 * 1024 * 1024
MAX_HTTP_RESPONSE_BYTES = 8 * 1024 * 1024
MAX_HTTP_HEADERS = 128
MAX_HTTP_HEADER_BYTES = 16 * 1024
MAX_PREAUTH_WS_FRAME_BYTES = 4096
WS_AUTH_TIMEOUT_S = 15.0
MAX_REJECTED_DRIVE_IDS = 512
MIN_SCROLL_SWIPE_DIST_PX = 120.0
MIN_SCROLL_SWIPE_DURATION_MS = 180
_FORBIDDEN_PAYLOAD_KEYS: frozenset[str] = frozenset({
    "shell",
    "exec",
    "sh",
    "bash",
    "raw_cmd",
    "su",
    "command_line",
    "tool_source",
    "run_tool_from_source",
    "source_code",
    "python_source",
    "js_source",
})
_TASK_ID_SANITIZE_RE = re.compile(r"[^A-Za-z0-9._-]+")
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_HTTP_HEADER_NAME_RE = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$")
WS_SEND_TIMEOUT_S = 5.0
MAX_BLIND_BATCH_TIMEOUT_S = 300.0
DRIVE_TASK_HEARTBEAT_INTERVAL_S = 10.0
_ACTION_CONTAINER_KEYS: frozenset[str] = frozenset({"steps", "item_groups", "waves"})
_DIRECT_ENVELOPE_DISALLOWED_KEYS: frozenset[str] = (
    frozenset({"cmd", "goal"}) | _ACTION_CONTAINER_KEYS | _FORBIDDEN_PAYLOAD_KEYS
)
_READINESS_SECRET_SUBSTRS: tuple[str, ...] = (
    "secret",
    "password",
    "passwd",
    "pwd",
    "bearer",
    "cookie",
    "privatekey",
    "signingkey",
    "masterkey",
    "e2eekey",
    "keyhex",
    "keyb64",
    "apikey",
    "accesstoken",
    "refreshtoken",
    "authtoken",
    "idtoken",
    "sessiontoken",
    "rawtoken",
    "tokenvalue",
    "authorization",
    "credential",
    "oauth",
    "jwt",
    "hmac",
    "passphrase",
    "privkey",
    "sshkey",
    "enckey",
    "sessionkey",
    "tokenhex",
    "tokenb64",
    "tokens",
    "pem",
)


_JWT_MIN_SEGMENT = 10
_JWT_REDACTION = "[REDACTED_TOKEN]"
_JWT_B64URL = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-")
_JWT_RUN = _JWT_B64URL | {".", "="}


def _jwt_b64url_prefix(seg: str, *, allow_suffix: bool) -> int | None:
    eq = seg.find("=")
    if eq == -1:
        return len(seg) if len(seg) >= _JWT_MIN_SEGMENT else None
    if eq < _JWT_MIN_SEGMENT:
        return None
    eq_end = eq
    n = len(seg)
    while eq_end < n and seg[eq_end] == "=":
        eq_end += 1
    if eq_end == n:
        return n if (eq_end - eq) <= 2 else None
    return eq if allow_suffix else None


def _jwt_find_header_start(seg: str) -> tuple[int, str] | None:
    end = len(seg)
    while end > 0 and seg[end - 1] == "=":
        end -= 1
    if len(seg) - end > 2:
        return None
    last_eq = seg.rfind("=", 0, end)
    pos = seg.find("eyJ", last_eq + 1, end)
    if pos == -1 or end - pos - 3 < _JWT_MIN_SEGMENT:
        return None
    return pos, seg[pos:end]


def _jwt_is_alg_none_header(header_body: str) -> bool:
    rem = len(header_body) % 4
    if rem == 1:
        return False
    padded = header_body + ("=" * ((4 - rem) % 4))
    try:
        raw = base64.urlsafe_b64decode(padded.encode("ascii"))
        obj = json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError, RecursionError):
        return False
    return isinstance(obj, dict) and isinstance(obj.get("alg"), str) and obj["alg"].lower() == "none"


def _jwt_redact_run(run: str) -> str:
    if "eyJ" not in run:
        return run
    segs = run.split(".")
    out: list[str] = []
    i = 0
    n = len(segs)
    while i < n:
        seg = segs[i]
        hdr = _jwt_find_header_start(seg) if i + 1 < n and "eyJ" in seg else None
        if hdr is not None:
            pos, hdr_body = hdr
            if i + 2 < n and _jwt_b64url_prefix(segs[i + 1], allow_suffix=False) is not None:
                sig_len = _jwt_b64url_prefix(segs[i + 2], allow_suffix=True)
                if sig_len is not None:
                    out.append(seg[:pos] + _JWT_REDACTION)
                    if sig_len < len(segs[i + 2]):
                        segs[i + 2] = segs[i + 2][sig_len:]
                        i += 2
                    else:
                        if i + 3 < n:
                            out.append(".")
                        i += 3
                    continue
            pay_len = _jwt_b64url_prefix(segs[i + 1], allow_suffix=True)
            if pay_len is not None and _jwt_is_alg_none_header(hdr_body):
                out.append(seg[:pos] + _JWT_REDACTION)
                if pay_len < len(segs[i + 1]):
                    segs[i + 1] = segs[i + 1][pay_len:]
                    i += 1
                elif i + 2 < n and segs[i + 2] == "":
                    if i + 3 < n:
                        out.append(".")
                    i += 3
                else:
                    if i + 2 < n:
                        out.append(".")
                    i += 2
                continue
        out.append(seg)
        if i + 1 < n:
            out.append(".")
        i += 1
    return "".join(out)


def _standalone_scrub_jwts_linear(text: str) -> str:
    """Standalone O(N) JWT redactor matching core/linear_jwt_scrubber.py for single-file relay containers."""
    if not isinstance(text, str) or "eyJ" not in text:
        return text
    parts: list[str] = []
    i = 0
    n = len(text)
    while i < n:
        if text[i] in _JWT_RUN:
            j = i
            while j < n and text[j] in _JWT_RUN:
                j += 1
            parts.append(_jwt_redact_run(text[i:j]))
            i = j
        else:
            j = i
            while j < n and text[j] not in _JWT_RUN:
                j += 1
            parts.append(text[i:j])
            i = j
    return "".join(parts)


def _load_scrub_jwts_linear():
    """Load the O(N) scrubber from core/ when present, else use the standalone O(N) fallback."""
    path = _REPO_ROOT / "core" / "linear_jwt_scrubber.py"
    if not path.is_file():
        return _standalone_scrub_jwts_linear
    spec = importlib.util.spec_from_file_location("_chaos_linear_jwt_scrubber", path)
    if spec is None or spec.loader is None:
        raise RuntimeError("linear JWT scrubber is required for readiness redaction")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    fn = getattr(mod, "scrub_jwts_linear", None)
    if not callable(fn):
        raise RuntimeError("linear JWT scrubber is required for readiness redaction")
    return fn


_scrub_jwts_linear = _load_scrub_jwts_linear()

_READINESS_SECRET_VAL_RE = re.compile(
    r"(?i)(?:"
    r"bearer\s+\S{8,}"
    r"|\bbasic\s+(?-i:(?=[A-Za-z0-9+/=]*(?:[0-9+/=]|[a-z][A-Z]|[A-Z][a-z]))[A-Za-z0-9+/=]{12,})"
    r"|\bsk-[A-Za-z0-9_-]{12,}"
    r"|(?-i:\bsk_(?:live|test)_[A-Za-z0-9]{16,}\b)"
    r"|(?-i:\bAKIA[0-9A-Z]{16}\b)"
    r"|\bxox[baprs]-[A-Za-z0-9-]{8,}"
    r"|-----BEGIN\s+"
    r"|ghp_[A-Za-z0-9]{16,}"
    r"|github_pat_[A-Za-z0-9_]{16,}"
    r"|AIza[0-9A-Za-z_-]{20,}"
    r"|\b[a-fA-F0-9]{64}\b"
    r"|://[^/\s:@]+:[^/\s@]+@"
    r")"
)


def _readiness_has_secret(text: str) -> bool:
    if _scrub_jwts_linear(text) != text:
        return True
    return _READINESS_SECRET_VAL_RE.search(text) is not None


def _sanitize_readiness(obj: Any, depth: int = 0) -> Any:
    if depth > 5:
        return None
    if isinstance(obj, dict):
        clean: dict[str, Any] = {}
        for k, v in list(obj.items())[:64]:
            ks = str(k)
            if len(ks) > 64:
                continue
            if _readiness_has_secret(ks):
                continue
            kn = re.sub(r"[^a-z0-9]", "", ks.lower())
            if any(s in kn for s in _READINESS_SECRET_SUBSTRS):
                continue
            if kn == "token" or (kn.endswith("token") and kn != "restoretokenpresent"):
                continue
            if kn == "restoretokenpresent" and not isinstance(v, bool):
                continue
            clean[ks] = _sanitize_readiness(v, depth + 1)
        return clean
    if isinstance(obj, list):
        return [_sanitize_readiness(x, depth + 1) for x in obj[:32]]
    if isinstance(obj, bool) or obj is None:
        return obj
    if isinstance(obj, int):
        return obj if abs(obj) <= 10**15 else None
    if isinstance(obj, float):
        return obj if math.isfinite(obj) else None
    if isinstance(obj, str):
        if _readiness_has_secret(obj):
            return "[REDACTED]"
        return obj[:256]
    return None

def _parse_positive_finite_float_env(
    name: str,
    default: float,
    *,
    min_val: float = 0.05,
    max_val: float = 3600.0,
) -> float:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        val = float(raw)
    except ValueError:
        return default
    if not math.isfinite(val) or val < min_val or val > max_val:
        return default
    return val


DESKTOP_HEARTBEAT_TTL_MS = 45_000
MOBILE_WS_PING_INTERVAL_S = 30.0
MOBILE_WS_STALE_TIMEOUT_S = 50.0
DESKTOP_WS_PING_INTERVAL_S = 30.0
DESKTOP_WS_STALE_TIMEOUT_S = 50.0
DEVICE_NICKNAME_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{1,23}$")
VALID_DEVICE_SLOTS = ("mobile", "desktop")
VALID_MOBILE_PLATFORMS = ("android", "ios")
VALID_DESKTOP_PLATFORMS = ("linux", "windows", "macos")
VALID_DEVICE_PROFILES = (
    "mobile-android",
    "mobile-ios",
    "desktop-linux",
    "desktop-windows",
    "desktop-macos",
)
_SUBSLOT_DEVICE_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")
_RAW_UDID_RE = re.compile(
    r"^(?:[0-9a-fA-F]{40}|[0-9a-fA-F]{8}-[0-9a-fA-F]{16}|[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12})$"
)
MAX_WDA_CERT_DAYS_REMAINING = 3660.0


def _sanitize_device_profile(raw: Any, slot: str) -> str | None:
    if not isinstance(raw, str):
        return None
    val = raw.strip().lower()
    if val not in VALID_DEVICE_PROFILES or not val.startswith(f"{slot}-"):
        return None
    return val


def _sanitize_subslot_device_id(raw: Any) -> str | None:
    if not isinstance(raw, str):
        return None
    val = raw.strip().lower()
    if not val or not _SUBSLOT_DEVICE_ID_RE.fullmatch(val):
        return None
    if _RAW_UDID_RE.fullmatch(val) or _readiness_has_secret(val):
        return None
    return val


def _sanitize_wda_cert_days_remaining(raw: Any) -> int | float | None:
    if isinstance(raw, bool) or not isinstance(raw, (int, float)):
        return None
    if not math.isfinite(raw) or raw < -MAX_WDA_CERT_DAYS_REMAINING or raw > MAX_WDA_CERT_DAYS_REMAINING:
        return None
    return raw


def _sanitize_app_version(raw: Any) -> str | None:
    if not isinstance(raw, str):
        return None
    val = raw.strip()
    if not val or len(val) > 64:
        return None
    if any(not (0x20 <= ord(ch) <= 0x7E) for ch in val):
        return None
    return val


def _sanitize_app_version_code(raw: Any) -> int | None:
    if isinstance(raw, bool):
        return None
    if isinstance(raw, int):
        val = raw
    elif isinstance(raw, str):
        raw_s = raw.strip()
        if not (raw_s and raw_s.isascii() and raw_s.isdigit()):
            return None
        trimmed = raw_s.lstrip("0")
        if not trimmed or len(trimmed) > 10:
            return None
        val = int(trimmed)
    else:
        return None
    return val if 1 <= val <= 2_147_483_647 else None


def _attach_optional_device_fields(dst: dict[str, Any], src: dict[str, Any], slot: str) -> None:
    plat_raw = dst.get("platform") or src.get("platform")
    plat = plat_raw.strip().lower() if isinstance(plat_raw, str) else ""
    prof = _sanitize_device_profile(src.get("device_profile"), slot)
    if prof is not None and (not plat or prof == f"{slot}-{plat}"):
        dst["device_profile"] = prof
    sub_id = _sanitize_subslot_device_id(src.get("subslot_device_id"))
    if sub_id is not None:
        dst["subslot_device_id"] = sub_id
    wda_days = _sanitize_wda_cert_days_remaining(src.get("wda_cert_days_remaining"))
    if wda_days is not None and plat != "android" and prof != "mobile-android":
        dst["wda_cert_days_remaining"] = wda_days
    hw_model = str(src.get("hardware_model") or "").strip()[:128]
    if hw_model:
        dst["hardware_model"] = hw_model
    app_ver = _sanitize_app_version(src.get("app_version"))
    if app_ver is not None:
        dst["app_version"] = app_ver
    app_ver_code = _sanitize_app_version_code(src.get("app_version_code"))
    if app_ver_code is not None:
        dst["app_version_code"] = app_ver_code
DEFAULT_MOBILE_CAPABILITIES = [
    "android-ui",
    "virtual-display",
    "deeplink",
    "shaft-mcp-mobile",
]
DEFAULT_DESKTOP_CAPABILITIES = [
    "desktop-ui",
    "browser",
    "cli-scoped",
    "shaft-cli",
    "shaft-mcp",
]

def _resolve_user_agent(default_ua: str) -> str:
    raw = os.environ.get("CHAOS_CONTROL_USER_AGENT", "")
    if not raw:
        return default_ua
    if len(raw) > 256:
        raise ValueError("CHAOS_CONTROL_USER_AGENT must not exceed 256 characters")
    if any(not (0x20 <= ord(ch) <= 0x7E) for ch in raw):
        raise ValueError("CHAOS_CONTROL_USER_AGENT must contain only printable ASCII characters (0x20-0x7E)")
    return raw.strip() or default_ua


DEFAULT_USER_AGENT = _resolve_user_agent(f"ChaosControl-Relay/{RELAY_VERSION}")

DEFAULT_GDRIVE_QUEUE_FOLDER_ID = "REPLACE_WITH_GDRIVE_QUEUE_FOLDER_ID"
DEFAULT_GDRIVE_RESULTS_FOLDER_ID = "REPLACE_WITH_GDRIVE_RESULTS_FOLDER_ID"

DEFAULT_AGENT_GENERATE_URL = os.environ.get("CHAOS_AGENT_API_URL", "").strip()
DEFAULT_OIDC_OAUTH_TOKEN_URL = "https://oauth2.googleapis.com/token"
DEFAULT_GDRIVE_FILES_URL = "https://www.googleapis.com/drive/v3/files"
DEFAULT_GDRIVE_UPLOAD_URL = "https://www.googleapis.com/upload/drive/v3/files"

PHONE_DISCONNECTED_MSG = "Phone is not currently connected to ChaosControl Relay."
DESKTOP_DISCONNECTED_MSG = "Desktop device is not currently online on ChaosControl Relay."

PHONE_TOOL_NAMES = frozenset({
    "start_bg",
    "launch",
    "deeplink",
    "tree",
    "tap",
    "swipe",
    "type",
    "key",
})

GOAL_SYSTEM_INSTRUCTION = (
    "You control an isolated off-screen Android background VirtualDisplay via ChaosControl.\n"
    "Workflow rules:\n"
    "1. Call start_bg first if the background display is not yet active, then open the target app "
    "with launch(package=...) or deeplink(uri=...). Never send the HOME key on the background display.\n"
    "2. Call tree() to inspect visible accessibility nodes and their pixel bounds before calling "
    "tap(x, y), swipe(x1, y1, x2, y2), type(text), or key(keycode).\n"
    "3. MANDATORY HUMAN-IN-THE-LOOP SAFETY: Before performing ANY irreversible, external, financial, "
    "destructive, or security-sensitive commit action — such as sending messages/emails/posts, "
    "completing payments/orders/transfers, deleting data/files/chats, or modifying account/security "
    "settings — STOP before tapping the final commit control and immediately call "
    "require_user_confirmation(summary=..., proposed_action=...) so the user can approve.\n"
    "4. Once a safe or read-only goal is complete, call finish_task(summary=..., output=...)."
)

AGENT_TOOL_DECLARATIONS: list[dict[str, Any]] = [
    {
        "name": "start_bg",
        "description": "Create or attach to the off-screen Android background VirtualDisplay.",
        "parameters": {
            "type": "OBJECT",
            "properties": {
                "width": {"type": "INTEGER", "description": "Optional logical width in px."},
                "height": {"type": "INTEGER", "description": "Optional logical height in px."},
                "dpi": {"type": "INTEGER", "description": "Optional density DPI."},
            },
        },
    },
    {
        "name": "launch",
        "description": "Launch an Android package onto the background VirtualDisplay.",
        "parameters": {
            "type": "OBJECT",
            "properties": {
                "package": {"type": "STRING", "description": "Android package or component name."},
                "force_move": {
                    "type": "BOOLEAN",
                    "description": "Move task to background display if already running.",
                },
            },
            "required": ["package"],
        },
    },
    {
        "name": "deeplink",
        "description": "Open an android.intent.action.VIEW URI deep link on the background display.",
        "parameters": {
            "type": "OBJECT",
            "properties": {
                "uri": {"type": "STRING", "description": "Target URI to open."},
                "package": {"type": "STRING", "description": "Optional target Android package."},
            },
            "required": ["uri"],
        },
    },
    {
        "name": "tree",
        "description": "Read the compact accessibility node tree of the background VirtualDisplay.",
        "parameters": {
            "type": "OBJECT",
            "properties": {
                "max_nodes": {
                    "type": "INTEGER",
                    "description": "Maximum interactive/text nodes to return (10-250, default 80).",
                },
            },
        },
    },
    {
        "name": "tap",
        "description": "Tap coordinates (x, y) on the background VirtualDisplay.",
        "parameters": {
            "type": "OBJECT",
            "properties": {
                "x": {"type": "INTEGER", "description": "Horizontal pixel coordinate."},
                "y": {"type": "INTEGER", "description": "Vertical pixel coordinate."},
            },
            "required": ["x", "y"],
        },
    },
    {
        "name": "swipe",
        "description": "Swipe from (x1, y1) to (x2, y2) on the background VirtualDisplay.",
        "parameters": {
            "type": "OBJECT",
            "properties": {
                "x1": {"type": "INTEGER", "description": "Start X coordinate."},
                "y1": {"type": "INTEGER", "description": "Start Y coordinate."},
                "x2": {"type": "INTEGER", "description": "End X coordinate."},
                "y2": {"type": "INTEGER", "description": "End Y coordinate."},
                "duration_ms": {"type": "INTEGER", "description": "Swipe duration in ms (default 300)."},
            },
            "required": ["x1", "y1", "x2", "y2"],
        },
    },
    {
        "name": "type",
        "description": "Inject Unicode text into the currently focused editable field.",
        "parameters": {
            "type": "OBJECT",
            "properties": {
                "text": {"type": "STRING", "description": "Text to set on the focused input field."},
            },
            "required": ["text"],
        },
    },
    {
        "name": "key",
        "description": "Send BACK, ENTER, DEL, APP_SWITCH, TAB, ESCAPE, or numeric Android keycode.",
        "parameters": {
            "type": "OBJECT",
            "properties": {
                "keycode": {"type": "STRING", "description": "Key name or numeric keycode (never HOME)."},
            },
            "required": ["keycode"],
        },
    },
    {
        "name": "finish_task",
        "description": "Mark the goal complete and return a concise summary and structured output.",
        "parameters": {
            "type": "OBJECT",
            "properties": {
                "summary": {"type": "STRING", "description": "Human-readable summary of what was done."},
                "output": {"type": "STRING", "description": "Optional extracted data or final answer."},
            },
            "required": ["summary"],
        },
    },
    {
        "name": "require_user_confirmation",
        "description": (
            "Halt immediately before any irreversible action (sending messages, payments, deletions, "
            "public posts, or account/security changes) and request explicit user confirmation."
        ),
        "parameters": {
            "type": "OBJECT",
            "properties": {
                "summary": {
                    "type": "STRING",
                    "description": "Clear explanation of the pending irreversible action awaiting approval.",
                },
                "proposed_action": {
                    "type": "STRING",
                    "description": "Exact button/action that would be triggered after approval.",
                },
            },
            "required": ["summary"],
        },
    },
]


class DriveSingleOwnerError(ValueError):
    """Raised when a cloud Drive queue file violates single-owner isolation."""


def verify_drive_file_single_owner(
    file_meta: dict[str, Any],
    expected_owner_hash: str = "",
) -> bool:
    """
    Fail-closed cloud Drive single-owner metadata firewall.
    Rejects any queue file that is shared (`shared` truthy), not owned by the authenticated
    owner (`ownedByMe == False` or `sharedWithMeTime` set), grants `anyone` / `anyoneWithLink` /
    `domain` / `group` / non-owner user permissions, or fails `expected_owner_hash`.
    """
    if not isinstance(file_meta, dict):
        raise DriveSingleOwnerError("DRIVE_FIREWALL_REJECTED: file_meta must be a JSON object")

    if bool(file_meta.get("shared", False)):
        raise DriveSingleOwnerError(
            "DRIVE_FIREWALL_REJECTED: Drive queue file has shared=True (shared folder/file rejected)"
        )

    if file_meta.get("ownedByMe") is False:
        raise DriveSingleOwnerError(
            "DRIVE_FIREWALL_REJECTED: Drive queue file has ownedByMe=False"
        )

    if file_meta.get("sharedWithMeTime"):
        raise DriveSingleOwnerError(
            "DRIVE_FIREWALL_REJECTED: external sharedWithMe file rejected"
        )

    owners = file_meta.get("owners")
    if owners is not None:
        if not isinstance(owners, list) or len(owners) > 1:
            raise DriveSingleOwnerError(
                "DRIVE_FIREWALL_REJECTED: Drive file must not have multiple owners"
            )
        if len(owners) == 1:
            owner_entry = owners[0]
            if not isinstance(owner_entry, dict) or owner_entry.get("me") is False:
                raise DriveSingleOwnerError(
                    "DRIVE_FIREWALL_REJECTED: Drive file owner is not the authenticated owner"
                )

    permissions = file_meta.get("permissions")
    if permissions is not None:
        if not isinstance(permissions, list):
            raise DriveSingleOwnerError(
                "DRIVE_FIREWALL_REJECTED: malformed permissions list on Drive file"
            )
        owner_perm_count = 0
        for perm in permissions:
            if not isinstance(perm, dict):
                raise DriveSingleOwnerError(
                    "DRIVE_FIREWALL_REJECTED: malformed permission entry"
                )
            ptype = str(perm.get("type") or "").strip().lower()
            pid = str(perm.get("id") or "").strip().lower()
            prole = str(perm.get("role") or "").strip().lower()
            if (
                ptype in {"anyone", "anyonewithlink", "domain", "group"}
                or pid in {"anyone", "anyonewithlink"}
                or bool(perm.get("allowFileDiscovery", False))
            ):
                raise DriveSingleOwnerError(
                    f"DRIVE_FIREWALL_REJECTED: public/link/group permission ({ptype or pid}) forbidden"
                )
            if prole != "owner":
                raise DriveSingleOwnerError(
                    f"DRIVE_FIREWALL_REJECTED: external collaborator role '{prole}' forbidden"
                )
            owner_perm_count += 1
        if owner_perm_count > 1:
            raise DriveSingleOwnerError(
                "DRIVE_FIREWALL_REJECTED: multiple owner permission grants forbidden"
            )

    clean_expected = (expected_owner_hash or "").strip().lower()
    if clean_expected:
        app_props = file_meta.get("appProperties") if isinstance(file_meta.get("appProperties"), dict) else {}
        props = file_meta.get("properties") if isinstance(file_meta.get("properties"), dict) else {}
        candidate_hash = str(
            file_meta.get("owner_hash")
            or app_props.get("owner_hash")
            or props.get("owner_hash")
            or ""
        ).strip().lower()

        if not candidate_hash and isinstance(owners, list) and len(owners) == 1 and isinstance(owners[0], dict):
            owner_email = str(owners[0].get("emailAddress") or "").strip().lower()
            salt_b64 = os.environ.get("CHAOS_OWNER_PBKDF2_SALT_B64", "").strip()
            if owner_email and salt_b64:
                try:
                    raw_salt = base64.b64decode(salt_b64, validate=True)
                except ValueError as exc:
                    raise DriveSingleOwnerError(
                        "DRIVE_FIREWALL_REJECTED: invalid CHAOS_OWNER_PBKDF2_SALT_B64"
                    ) from exc
                if len(raw_salt) < 16:
                    raise DriveSingleOwnerError(
                        "DRIVE_FIREWALL_REJECTED: CHAOS_OWNER_PBKDF2_SALT_B64 must decode to >= 16 bytes"
                    )
                candidate_hash = hashlib.pbkdf2_hmac(
                    "sha256",
                    owner_email.encode("utf-8"),
                    raw_salt,
                    210_000,
                    dklen=32,
                ).hex()

        if not candidate_hash or not _safe_digest_equal(clean_expected, candidate_hash):
            raise DriveSingleOwnerError(
                "DRIVE_FIREWALL_REJECTED: owner_hash mismatch against expected single-owner lock"
            )

    return True


def is_chaos_envelope_v2(obj: Any) -> bool:
    """Return True if `obj` is a ChaosEnvelope v2 encrypted & signed payload."""
    if not isinstance(obj, dict):
        return False
    return (
        (obj.get("v") == 2 or str(obj.get("version", "")) == "2.0")
        and obj.get("alg") == "ECDSA-P256+AES-256-GCM"
        and "ciphertext_b64" in obj
        and "sig_b64" in obj
    )


def is_chaos_envelope_v3(obj: Any) -> bool:
    """Return True if `obj` is a ChaosEnvelope v3 multi-device encrypted & signed payload."""
    if not isinstance(obj, dict):
        return False
    return (
        (obj.get("v") == 3 or str(obj.get("version", "")) == "3.0")
        and obj.get("alg") == "ECDSA-P256+AES-256-GCM"
        and "ciphertext_b64" in obj
        and "sig_b64" in obj
        and "target_nickname" in obj
        and "steps_sha256" in obj
    )


def extract_chaos_envelope_v3(obj: Any) -> dict[str, Any] | None:
    if is_chaos_envelope_v3(obj):
        return obj
    if isinstance(obj, dict) and is_chaos_envelope_v3(obj.get("chaos_envelope_v3")):
        return obj["chaos_envelope_v3"]
    return None


def extract_chaos_envelope_v2(obj: Any) -> dict[str, Any] | None:
    if is_chaos_envelope_v3(obj):
        return obj
    if isinstance(obj, dict) and is_chaos_envelope_v3(obj.get("chaos_envelope_v3")):
        return obj["chaos_envelope_v3"]
    if is_chaos_envelope_v2(obj):
        return obj
    if isinstance(obj, dict) and is_chaos_envelope_v2(obj.get("chaos_envelope_v2")):
        return obj["chaos_envelope_v2"]
    return None


def _normalize_mobile_nickname(raw: Any, fallback: str = "phone") -> str:
    cand = str(raw or "").strip().lower()
    if cand and DEVICE_NICKNAME_RE.fullmatch(cand):
        return cand
    fb = str(fallback or "phone").strip().lower()
    if fb and DEVICE_NICKNAME_RE.fullmatch(fb):
        return fb
    return "phone"


def _extract_target_mobile(
    outer: dict[str, Any] | None,
    env: dict[str, Any] | None = None,
    edge_meta: dict[str, Any] | None = None,
) -> tuple[str | None, str | None]:
    """Extract normalized (target_nickname, target_device_id) from signed envelope/edge/request fields."""
    raw_nick: Any = None
    raw_did: Any = None
    if isinstance(edge_meta, dict) and edge_meta.get("target_nickname"):
        raw_nick = edge_meta.get("target_nickname")
    if isinstance(env, dict) and is_chaos_envelope_v3(env):
        if env.get("target_nickname"):
            raw_nick = env.get("target_nickname")
        if env.get("target_device_id"):
            raw_did = env.get("target_device_id")
    if isinstance(outer, dict):
        outer_nick = outer.get("target_nickname")
        outer_did = outer.get("target_device_id")
        if outer_nick is not None and str(outer_nick).strip():
            if raw_nick is not None and str(raw_nick).strip().lower() != str(outer_nick).strip().lower():
                raise ValueError("Conflicting outer and envelope target_nickname")
            raw_nick = outer_nick
        if outer_did is not None and str(outer_did).strip():
            if raw_did is not None and str(raw_did).strip() != str(outer_did).strip():
                raise ValueError("Conflicting outer and envelope target_device_id")
            raw_did = outer_did
    norm_nick = str(raw_nick).strip().lower() if (raw_nick is not None and str(raw_nick).strip()) else None
    norm_did = str(raw_did).strip() if (raw_did is not None and str(raw_did).strip()) else None
    if norm_nick is not None and not DEVICE_NICKNAME_RE.fullmatch(norm_nick):
        raise ValueError(f"INVALID_TARGET_NICKNAME: invalid target_nickname {norm_nick!r}")
    return norm_nick, norm_did


def _unpack_pending_owner(owner: tuple[Any, ...]) -> tuple[asyncio.StreamWriter | None, str, str]:
    if len(owner) >= 3:
        return owner[0], str(owner[1]), str(owner[2])
    if len(owner) == 2:
        return owner[0], str(owner[1]), ""
    return None, "", ""


def _resolve_envelope_target_slot(env: dict[str, Any]) -> str:
    if is_chaos_envelope_v3(env):
        raw_slot = env.get("target_slot")
        if raw_slot is None:
            return "mobile"
        if not isinstance(raw_slot, str):
            raise ValueError("ENVELOPE_MALFORMED: invalid target_slot")
        slot = raw_slot.strip().lower()
        if slot not in VALID_DEVICE_SLOTS:
            raise ValueError("ENVELOPE_MALFORMED: invalid target_slot")
        return slot
    return "mobile"


_ENVELOPE_ALG = "ECDSA-P256+AES-256-GCM"
_ENVELOPE_V2_VERSION = "2.0"
_ENVELOPE_V3_VERSION = "3.0"
_SIG_DOMAIN_PREFIX_V2 = b"ChaosEnvelope-v2-SIG\x00"
_SIG_DOMAIN_PREFIX_V3 = b"ChaosEnvelope-v3-SIG\x00"
_MAX_ENVELOPE_TTL_MS = 300_000
_MAX_CAMPAIGN_LEASE_TTL_MS = 900_000
_MAX_FUTURE_SKEW_MS = 30_000
_MAX_CIPHERTEXT_B64_LEN = 2_097_152
_REQUIRED_CAMPAIGN_LEASE_KEYS: tuple[str, ...] = (
    "campaign_id",
    "plan_digest_sha256",
    "steps_sha256",
    "issued_at_ms",
    "expires_at_ms",
    "wave_index",
    "max_waves",
    "max_approval_budget",
    "approvals_consumed",
    "mid_run_approval_policy",
    "post_run_approval_policy",
    "unexpected_policy",
)
_VALID_CAMPAIGN_PHASES: frozenset[str] = frozenset({
    "INVESTIGATE",
    "APPROVE_ONCE",
    "EXECUTE_SILENTLY",
    "REPORT_ALL",
})

# Standard NIST P-256 (secp256r1) curve parameters & RFC 5480 SPKI prefix (verify-only)
_P256_P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
_P256_A = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFC
_P256_B = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
_P256_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
_P256_GX = 0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296
_P256_GY = 0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5
_P256_SPKI_PREFIX = bytes.fromhex("3059301306072a8648ce3d020106082a8648ce3d030107034200")


def _p256_is_on_curve(pt: tuple[int, int] | None) -> bool:
    if pt is None:
        return False
    x, y = pt
    if not (0 <= x < _P256_P and 0 <= y < _P256_P):
        return False
    return (y * y - (x * x * x + _P256_A * x + _P256_B)) % _P256_P == 0


def _p256_jac_double(X1: int, Y1: int, Z1: int) -> tuple[int, int, int]:
    if Z1 == 0 or Y1 == 0:
        return (1, 1, 0)
    P = _P256_P
    Z2 = (Z1 * Z1) % P
    M = (3 * (X1 - Z2) * (X1 + Z2)) % P
    Y2 = (Y1 * Y1) % P
    S = (4 * X1 * Y2) % P
    X3 = (M * M - 2 * S) % P
    Y4 = (Y2 * Y2) % P
    Y3 = (M * (S - X3) - 8 * Y4) % P
    Z3 = (2 * Y1 * Z1) % P
    return (X3, Y3, Z3)


def _p256_jac_add(
    X1: int, Y1: int, Z1: int, X2: int, Y2: int, Z2: int
) -> tuple[int, int, int]:
    if Z1 == 0:
        return (X2, Y2, Z2)
    if Z2 == 0:
        return (X1, Y1, Z1)
    P = _P256_P
    Z1Z1 = (Z1 * Z1) % P
    Z2Z2 = (Z2 * Z2) % P
    U1 = (X1 * Z2Z2) % P
    U2 = (X2 * Z1Z1) % P
    S1 = (Y1 * Z2 * Z2Z2) % P
    S2 = (Y2 * Z1 * Z1Z1) % P
    if U1 == U2:
        if S1 != S2:
            return (1, 1, 0)
        return _p256_jac_double(X1, Y1, Z1)
    H = (U2 - U1) % P
    R = (S2 - S1) % P
    H2 = (H * H) % P
    H3 = (H * H2) % P
    U1H2 = (U1 * H2) % P
    X3 = (R * R - H3 - 2 * U1H2) % P
    Y3 = (R * (U1H2 - X3) - S1 * H3) % P
    Z3 = (H * Z1 * Z2) % P
    return (X3, Y3, Z3)


def _p256_scalar_mul(k: int, pt: tuple[int, int]) -> tuple[int, int] | None:
    k = k % _P256_N
    if k == 0:
        return None
    Rx, Ry, Rz = 1, 1, 0
    Qx, Qy, Qz = pt[0], pt[1], 1
    for bit in range(k.bit_length() - 1, -1, -1):
        Rx, Ry, Rz = _p256_jac_double(Rx, Ry, Rz)
        if (k >> bit) & 1:
            Rx, Ry, Rz = _p256_jac_add(Rx, Ry, Rz, Qx, Qy, Qz)
    if Rz == 0:
        return None
    invZ = pow(Rz, -1, _P256_P)
    invZ2 = (invZ * invZ) % _P256_P
    invZ3 = (invZ2 * invZ) % _P256_P
    return ((Rx * invZ2) % _P256_P, (Ry * invZ3) % _P256_P)


def _p256_add_affine(
    p1: tuple[int, int] | None, p2: tuple[int, int] | None
) -> tuple[int, int] | None:
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    Rx, Ry, Rz = _p256_jac_add(p1[0], p1[1], 1, p2[0], p2[1], 1)
    if Rz == 0:
        return None
    invZ = pow(Rz, -1, _P256_P)
    invZ2 = (invZ * invZ) % _P256_P
    invZ3 = (invZ2 * invZ) % _P256_P
    return ((Rx * invZ2) % _P256_P, (Ry * invZ3) % _P256_P)


def _asn1_read_tlv(buf: bytes, idx: int = 0) -> tuple[int, bytes, int]:
    if idx < 0 or idx + 2 > len(buf):
        raise ValueError("ASN1_PARSE_ERROR: truncated DER TLV header")
    tag = buf[idx]
    b1 = buf[idx + 1]
    pos = idx + 2
    if b1 < 0x80:
        length = b1
    else:
        nbytes = b1 & 0x7F
        if nbytes == 0 or nbytes > 4 or pos + nbytes > len(buf):
            raise ValueError("ASN1_PARSE_ERROR: invalid DER length")
        len_bytes = buf[pos : pos + nbytes]
        if len_bytes[0] == 0:
            raise ValueError("ASN1_PARSE_ERROR: non-canonical leading zero in DER length")
        length = int.from_bytes(len_bytes, "big")
        if length < 0x80:
            raise ValueError("ASN1_PARSE_ERROR: overlong DER length encoding")
        pos += nbytes
    if pos + length > len(buf):
        raise ValueError("ASN1_PARSE_ERROR: DER value exceeds buffer")
    return tag, buf[pos : pos + length], pos + length


def _decode_der_int(buf: bytes, idx: int) -> tuple[int, int]:
    tag, val, next_idx = _asn1_read_tlv(buf, idx)
    if tag != 0x02 or not val or (val[0] & 0x80):
        raise ValueError("SIGNATURE_INVALID: malformed DER INTEGER")
    if len(val) > 1 and val[0] == 0x00 and not (val[1] & 0x80):
        raise ValueError("SIGNATURE_INVALID: non-canonical leading zero in DER INTEGER")
    return int.from_bytes(val, "big"), next_idx


def _decode_ecdsa_der_sig(der: bytes) -> tuple[int, int]:
    tag, seq, end_idx = _asn1_read_tlv(der, 0)
    if tag != 0x30 or end_idx != len(der):
        raise ValueError("SIGNATURE_INVALID: malformed ECDSA DER SEQUENCE")
    r, pos = _decode_der_int(seq, 0)
    s, pos2 = _decode_der_int(seq, pos)
    if pos2 != len(seq):
        raise ValueError("SIGNATURE_INVALID: trailing bytes in ECDSA DER signature")
    return r, s


def _decode_p256_spki_der(spki_der: bytes) -> tuple[int, int]:
    if len(spki_der) != 91 or not spki_der.startswith(_P256_SPKI_PREFIX) or spki_der[26] != 0x04:
        raise ValueError("SPKI_INVALID: expected 91-byte uncompressed NIST P-256 SPKI DER")
    x = int.from_bytes(spki_der[27:59], "big")
    y = int.from_bytes(spki_der[59:91], "big")
    pt = (x, y)
    if not _p256_is_on_curve(pt):
        raise ValueError("SPKI_INVALID: public key point is not on NIST P-256")
    return pt


def _ecdsa_p256_verify_stdlib(spki_der: bytes, data: bytes, sig_der: bytes) -> bool:
    try:
        Q = _decode_p256_spki_der(spki_der)
        r, s = _decode_ecdsa_der_sig(sig_der)
    except Exception:
        return False
    if not (1 <= r < _P256_N and 1 <= s < _P256_N):
        return False
    z = int.from_bytes(hashlib.sha256(data).digest(), "big")
    w = pow(s, -1, _P256_N)
    u1 = (z * w) % _P256_N
    u2 = (r * w) % _P256_N
    p1 = _p256_scalar_mul(u1, (_P256_GX, _P256_GY))
    p2 = _p256_scalar_mul(u2, Q)
    R = _p256_add_affine(p1, p2)
    if R is None:
        return False
    return hmac.compare_digest(
        (R[0] % _P256_N).to_bytes(32, "big"),
        r.to_bytes(32, "big"),
    )


def _require_json_int(value: Any, name: str) -> int:
    if not isinstance(value, int) or isinstance(value, bool):
        raise ValueError(f"ENVELOPE_MALFORMED: {name} must be an integer")
    return value


def _decode_strict_b64(
    raw: Any,
    field_name: str,
    *,
    max_b64_len: int | None = None,
    exact_b64_len: int | None = None,
) -> bytes:
    if not isinstance(raw, str):
        raise ValueError(f"{field_name} must be a base64 string")
    if exact_b64_len is not None and len(raw) != exact_b64_len:
        raise ValueError(f"{field_name} must be exactly {exact_b64_len} base64 chars")
    if max_b64_len is not None and len(raw) > max_b64_len:
        raise ValueError(f"{field_name} exceeds maximum length ({max_b64_len} base64 chars)")
    if not raw or len(raw) % 4 != 0:
        raise ValueError(f"{field_name} must be valid padded base64")
    try:
        decoded = base64.b64decode(raw, validate=True)
    except Exception as exc:
        raise ValueError(f"invalid base64 in {field_name}") from exc
    if not decoded:
        raise ValueError(f"{field_name} decoded to empty bytes")
    if base64.b64encode(decoded).decode("ascii") != raw:
        raise ValueError(f"{field_name} must be canonical padded base64")
    return decoded


def _build_canonical_aad_v2_stdlib(
    *,
    v: int,
    alg: str,
    kid: str,
    owner_hash: str,
    session_id: str,
    task_id: str,
    issued_at_ms: int,
    expires_at_ms: int,
    seq: int,
    nonce_b64: str,
) -> bytes:
    aad_obj = {
        "alg": alg,
        "expires_at_ms": expires_at_ms,
        "issued_at_ms": issued_at_ms,
        "kid": kid,
        "nonce_b64": nonce_b64,
        "owner_hash": owner_hash,
        "seq": seq,
        "session_id": session_id,
        "task_id": task_id,
        "v": v,
    }
    return json.dumps(aad_obj, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")


def _build_canonical_aad_v3_stdlib(
    *,
    v: int,
    alg: str,
    kid: str,
    owner_hash: str,
    target_nickname: str,
    target_slot: str,
    target_device_spki_sha256: str,
    batch_preauthorized: bool,
    steps_sha256: str,
    session_id: str,
    task_id: str,
    issued_at_ms: int,
    expires_at_ms: int,
    seq: int,
    nonce_b64: str,
    phase: str | None = None,
    campaign_lease: dict[str, Any] | None = None,
) -> bytes:
    aad_obj: dict[str, Any] = {
        "alg": alg,
        "batch_preauthorized": bool(batch_preauthorized),
        "expires_at_ms": expires_at_ms,
        "issued_at_ms": issued_at_ms,
        "kid": kid,
        "nonce_b64": nonce_b64,
        "owner_hash": owner_hash,
        "seq": seq,
        "session_id": session_id,
        "steps_sha256": steps_sha256,
        "target_device_spki_sha256": target_device_spki_sha256,
        "target_nickname": target_nickname,
        "target_slot": target_slot,
        "task_id": task_id,
        "v": v,
    }
    if phase is not None:
        aad_obj["phase"] = phase
    if campaign_lease is not None:
        aad_obj["campaign_lease"] = campaign_lease
    try:
        return json.dumps(aad_obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")
    except UnicodeEncodeError as exc:
        raise ValueError("ENVELOPE_MALFORMED: header contains invalid Unicode surrogate") from exc


def _build_sig_transcript(prefix: bytes, aad: bytes, iv: bytes, ciphertext: bytes, tag: bytes) -> bytes:
    parts = [prefix]
    for item in (aad, iv, ciphertext, tag):
        parts.append(struct.pack(">I", len(item)))
        parts.append(item)
    return b"".join(parts)


def _validate_campaign_lease_header_stdlib(
    raw_lease: Any,
    env_phase: str,
    *,
    env_steps_sha256: str = "",
    now_ms: int | None = None,
) -> int:
    if not isinstance(raw_lease, dict):
        raise ValueError("CAMPAIGN_LEASE_INVALID: campaign_lease must be a JSON object")
    missing = [k for k in _REQUIRED_CAMPAIGN_LEASE_KEYS if k not in raw_lease]
    if missing:
        raise ValueError(f"CAMPAIGN_LEASE_INVALID: missing required campaign_lease key(s): {missing}")
    if "schema_version" in raw_lease and not isinstance(raw_lease["schema_version"], str):
        raise ValueError("CAMPAIGN_LEASE_INVALID: schema_version must be a string")
    campaign_id = raw_lease["campaign_id"]
    if not isinstance(campaign_id, str) or not campaign_id.strip():
        raise ValueError("CAMPAIGN_LEASE_INVALID: campaign_id is required")
    raw_plan = raw_lease["plan_digest_sha256"]
    plan_digest = raw_plan.strip().lower() if isinstance(raw_plan, str) else ""
    if not _HEX64_RE.fullmatch(plan_digest):
        raise ValueError("CAMPAIGN_LEASE_INVALID: plan_digest_sha256 must be 64-char lowercase hex")
    raw_steps = raw_lease["steps_sha256"]
    if not isinstance(raw_steps, str):
        raise ValueError("CAMPAIGN_LEASE_INVALID: steps_sha256 must be a string")
    steps_sha = raw_steps.strip().lower()
    if not _HEX64_RE.fullmatch(steps_sha):
        raise ValueError("CAMPAIGN_LEASE_INVALID: steps_sha256 must be 64-char lowercase hex")
    if env_steps_sha256 and not _safe_digest_equal(env_steps_sha256.strip().lower(), steps_sha):
        raise ValueError("STEPS_DIGEST_MISMATCH: campaign_lease.steps_sha256 does not match envelope steps_sha256")
    issued_at_ms = _require_json_int(raw_lease["issued_at_ms"], "campaign_lease.issued_at_ms")
    expires_at_ms = _require_json_int(raw_lease["expires_at_ms"], "campaign_lease.expires_at_ms")
    wave_index = _require_json_int(raw_lease["wave_index"], "campaign_lease.wave_index")
    max_waves = _require_json_int(raw_lease["max_waves"], "campaign_lease.max_waves")
    max_budget = _require_json_int(raw_lease["max_approval_budget"], "campaign_lease.max_approval_budget")
    consumed = _require_json_int(raw_lease["approvals_consumed"], "campaign_lease.approvals_consumed")
    if max_budget != 1:
        raise ValueError(f"APPROVAL_BUDGET_EXCEEDED: max_approval_budget must equal 1, got {max_budget}")
    if env_phase == "INVESTIGATE":
        raise ValueError("CAMPAIGN_LEASE_INVALID: Phase 0 INVESTIGATE cannot hold a CampaignApprovalLease")
    if consumed != 1:
        raise ValueError("UNLEASED_MUTATION_FORBIDDEN: CampaignApprovalLease requires approvals_consumed == 1")
    if not isinstance(raw_lease["mid_run_approval_policy"], str) or raw_lease["mid_run_approval_policy"] != "FORBIDDEN":
        raise ValueError("APPROVAL_BUDGET_EXCEEDED: mid_run_approval_policy must be FORBIDDEN")
    if not isinstance(raw_lease["post_run_approval_policy"], str) or raw_lease["post_run_approval_policy"] != "FORBIDDEN":
        raise ValueError("APPROVAL_BUDGET_EXCEEDED: post_run_approval_policy must be FORBIDDEN")
    if not isinstance(raw_lease["unexpected_policy"], str) or raw_lease["unexpected_policy"] != "SKIP_AND_DEFER_TO_END_REPORT":
        raise ValueError("CAMPAIGN_LEASE_INVALID: unexpected_policy must be SKIP_AND_DEFER_TO_END_REPORT")
    if max_waves < 1 or max_waves > 64:
        raise ValueError(f"CAMPAIGN_LEASE_INVALID: max_waves ({max_waves}) out of [1, 64]")
    if wave_index < 0 or wave_index >= max_waves:
        raise ValueError(
            f"CAMPAIGN_LEASE_INVALID: wave_index ({wave_index}) must satisfy 0 <= wave_index < max_waves ({max_waves})"
        )
    if issued_at_ms < 0:
        raise ValueError("TTL_WINDOW_INVALID: CampaignApprovalLease issued_at_ms must be >= 0")
    ttl = expires_at_ms - issued_at_ms
    if ttl <= 0 or ttl > _MAX_CAMPAIGN_LEASE_TTL_MS:
        raise ValueError(
            f"TTL_WINDOW_INVALID: CampaignApprovalLease TTL {ttl}ms outside (0, {_MAX_CAMPAIGN_LEASE_TTL_MS}]ms"
        )
    curr_ms = int(round(time.time() * 1000)) if now_ms is None else _require_json_int(now_ms, "now_ms")
    if curr_ms > expires_at_ms:
        raise ValueError("TTL_EXPIRED: CampaignApprovalLease has expired")
    if issued_at_ms > curr_ms + _MAX_FUTURE_SKEW_MS:
        raise ValueError("CLOCK_SKEW_EXCEEDED: CampaignApprovalLease issued_at_ms exceeds +30s future clock-skew bound")
    return expires_at_ms


@lru_cache(maxsize=32)
def _decode_and_check_owner_spki_cached(spki_in: str) -> tuple[bytes, str]:
    spki_der = _decode_strict_b64(spki_in, "owner_pub_spki_b64", exact_b64_len=124)
    _decode_p256_spki_der(spki_der)
    return spki_der, hashlib.sha256(spki_der).hexdigest()


def _decode_and_check_owner_spki(owner_pub_spki_b64: str) -> tuple[bytes, str]:
    if not isinstance(owner_pub_spki_b64, str):
        raise ValueError("SPKI_INVALID: owner_pub_spki_b64 must be a string")
    try:
        return _decode_and_check_owner_spki_cached(owner_pub_spki_b64.strip())
    except ValueError as exc:
        msg = str(exc)
        if msg.startswith("SPKI_INVALID: "):
            raise
        raise ValueError(f"SPKI_INVALID: {msg}") from exc


def _verify_envelope_v2_sig_only_stdlib(
    envelope_dict: dict[str, Any],
    owner_pub_spki_b64: str,
    expected_owner_hash: str = "",
    now_ms: int | None = None,
) -> dict[str, Any]:
    """Pure-stdlib verify-only ChaosEnvelope v2 edge pre-admission check."""
    if not isinstance(envelope_dict, dict):
        raise ValueError("ENVELOPE_MALFORMED: envelope must be a JSON object")

    v = envelope_dict.get("v")
    raw_ver = envelope_dict["version"] if "version" in envelope_dict else _ENVELOPE_V2_VERSION
    alg = envelope_dict.get("alg")
    if (
        not isinstance(v, int)
        or isinstance(v, bool)
        or v != 2
        or not isinstance(raw_ver, str)
        or raw_ver != _ENVELOPE_V2_VERSION
        or not isinstance(alg, str)
        or alg != _ENVELOPE_ALG
    ):
        raise ValueError(f"ALG_UNSUPPORTED: unsupported envelope v={v!r} version={raw_ver!r} alg={alg!r}")

    spki_der, expected_kid = _decode_and_check_owner_spki(owner_pub_spki_b64)
    raw_kid = envelope_dict.get("kid")
    got_kid = raw_kid.strip().lower() if isinstance(raw_kid, str) else ""
    if not got_kid or not _safe_digest_equal(expected_kid, got_kid):
        raise ValueError("KID_MISMATCH: envelope key ID does not match pinned owner SPKI")

    if "owner_hash" in envelope_dict:
        raw_oh = envelope_dict["owner_hash"]
        if not isinstance(raw_oh, str):
            raise ValueError("ENVELOPE_MALFORMED: owner_hash must be a string")
        got_owner_hash = raw_oh.strip().lower()
    else:
        got_owner_hash = ""
    if expected_owner_hash:
        exp_oh = expected_owner_hash.strip().lower()
        if not got_owner_hash or not _safe_digest_equal(exp_oh, got_owner_hash):
            raise ValueError("OWNER_HASH_MISMATCH: owner identity digest mismatch")

    try:
        issued_at_ms = _require_json_int(envelope_dict["issued_at_ms"], "issued_at_ms")
        expires_at_ms = _require_json_int(envelope_dict["expires_at_ms"], "expires_at_ms")
        seq = _require_json_int(envelope_dict["seq"], "seq")
        if seq < 0:
            raise ValueError("ENVELOPE_MALFORMED: seq must be non-negative")
        raw_task_id = envelope_dict["task_id"]
        if not isinstance(raw_task_id, str):
            raise ValueError("task_id must be a string")
        task_id = raw_task_id.strip()
        raw_session_id = envelope_dict["session_id"] if "session_id" in envelope_dict else "default"
        if not isinstance(raw_session_id, str):
            raise ValueError("session_id must be a string")
        session_id = raw_session_id.strip()
    except (KeyError, ValueError, TypeError) as exc:
        msg = str(exc)
        if msg.startswith("ENVELOPE_MALFORMED: "):
            raise ValueError(msg) from exc
        raise ValueError(f"ENVELOPE_MALFORMED: invalid envelope field encoding: {msg}") from exc

    if not task_id:
        raise ValueError("ENVELOPE_MALFORMED: task_id must be non-empty")

    curr_ms = int(round(time.time() * 1000)) if now_ms is None else _require_json_int(now_ms, "now_ms")
    ttl = expires_at_ms - issued_at_ms
    if ttl <= 0 or ttl > _MAX_ENVELOPE_TTL_MS:
        raise ValueError(
            f"TTL_WINDOW_INVALID: envelope TTL {ttl}ms outside allowed (0, {_MAX_ENVELOPE_TTL_MS}]ms window"
        )
    if curr_ms > expires_at_ms:
        raise ValueError("TTL_EXPIRED: envelope has expired")
    if issued_at_ms > curr_ms + _MAX_FUTURE_SKEW_MS:
        raise ValueError("CLOCK_SKEW_EXCEEDED: envelope issued_at_ms exceeds +30s future clock-skew bound")

    try:
        nonce_b64 = envelope_dict["nonce_b64"]
        nonce_bytes = _decode_strict_b64(nonce_b64, "nonce_b64", max_b64_len=256)
        iv_bytes = _decode_strict_b64(envelope_dict["iv_b64"], "iv_b64", exact_b64_len=16)
        tag = _decode_strict_b64(envelope_dict["tag_b64"], "tag_b64", exact_b64_len=24)
        aad_bytes = _decode_strict_b64(envelope_dict["aad_b64"], "aad_b64", max_b64_len=16384)
        sig_der = _decode_strict_b64(envelope_dict["sig_b64"], "sig_b64", max_b64_len=128)
    except (KeyError, ValueError, TypeError) as exc:
        raise ValueError(f"ENVELOPE_MALFORMED: invalid envelope field encoding: {exc}") from exc

    if len(nonce_bytes) < 16 or len(iv_bytes) != 12 or len(tag) != 16:
        raise ValueError("ENVELOPE_MALFORMED: invalid nonce, IV, or tag length")

    r, s = _decode_ecdsa_der_sig(sig_der)
    if not (1 <= r < _P256_N and 1 <= s < _P256_N):
        raise ValueError("SIGNATURE_INVALID: ECDSA signature scalars out of range")

    expected_aad = _build_canonical_aad_v2_stdlib(
        v=2,
        alg=_ENVELOPE_ALG,
        kid=got_kid,
        owner_hash=got_owner_hash,
        session_id=session_id,
        task_id=task_id,
        issued_at_ms=issued_at_ms,
        expires_at_ms=expires_at_ms,
        seq=seq,
        nonce_b64=nonce_b64,
    )
    if not hmac.compare_digest(expected_aad, aad_bytes):
        raise ValueError("AAD_TAMPERED: envelope header fields do not match canonical AAD")

    try:
        ciphertext = _decode_strict_b64(
            envelope_dict["ciphertext_b64"],
            "ciphertext_b64",
            max_b64_len=_MAX_CIPHERTEXT_B64_LEN,
        )
    except (KeyError, ValueError, TypeError) as exc:
        raise ValueError(f"ENVELOPE_MALFORMED: invalid envelope field encoding: {exc}") from exc

    transcript = _build_sig_transcript(_SIG_DOMAIN_PREFIX_V2, aad_bytes, iv_bytes, ciphertext, tag)
    if not _ecdsa_p256_verify_stdlib(spki_der, transcript, sig_der):
        raise ValueError("SIGNATURE_INVALID: ECDSA P-256 signature verification failed")

    return {
        "verified": True,
        "kid": got_kid,
        "task_id": task_id,
        "seq": seq,
    }


def _verify_envelope_v3_sig_only_stdlib(
    envelope_dict: dict[str, Any],
    owner_pub_spki_b64: str,
    expected_owner_hash: str = "",
    *,
    revoked_spkis: set[str] | frozenset[str] | list[str] | None = None,
    now_ms: int | None = None,
) -> dict[str, Any]:
    """Pure-stdlib verify-only ChaosEnvelope v3 edge pre-admission check."""
    if not isinstance(envelope_dict, dict):
        raise ValueError("ENVELOPE_MALFORMED: envelope must be a JSON object")

    v = envelope_dict.get("v")
    raw_ver = envelope_dict["version"] if "version" in envelope_dict else _ENVELOPE_V3_VERSION
    alg = envelope_dict.get("alg")
    if (
        not isinstance(v, int)
        or isinstance(v, bool)
        or v != 3
        or not isinstance(raw_ver, str)
        or raw_ver != _ENVELOPE_V3_VERSION
        or not isinstance(alg, str)
        or alg != _ENVELOPE_ALG
    ):
        raise ValueError(f"ALG_UNSUPPORTED: unsupported v3 envelope v={v!r} version={raw_ver!r} alg={alg!r}")

    spki_der, expected_kid = _decode_and_check_owner_spki(owner_pub_spki_b64)
    raw_kid = envelope_dict.get("kid")
    got_kid = raw_kid.strip().lower() if isinstance(raw_kid, str) else ""
    if not got_kid or not _safe_digest_equal(expected_kid, got_kid):
        raise ValueError("KID_MISMATCH: envelope key ID does not match pinned owner SPKI")

    if "owner_hash" in envelope_dict:
        raw_oh = envelope_dict["owner_hash"]
        if not isinstance(raw_oh, str):
            raise ValueError("ENVELOPE_MALFORMED: owner_hash must be a string")
        got_owner_hash = raw_oh.strip().lower()
    else:
        got_owner_hash = ""
    if expected_owner_hash:
        exp_oh = expected_owner_hash.strip().lower()
        if not got_owner_hash or not _safe_digest_equal(exp_oh, got_owner_hash):
            raise ValueError("OWNER_HASH_MISMATCH: owner identity digest mismatch")

    try:
        issued_at_ms = _require_json_int(envelope_dict["issued_at_ms"], "issued_at_ms")
        expires_at_ms = _require_json_int(envelope_dict["expires_at_ms"], "expires_at_ms")
        seq = _require_json_int(envelope_dict["seq"], "seq")
        if seq < 0:
            raise ValueError("ENVELOPE_MALFORMED: seq must be non-negative")
        raw_task_id = envelope_dict["task_id"]
        if not isinstance(raw_task_id, str):
            raise ValueError("task_id must be a string")
        task_id = raw_task_id.strip()
        raw_session_id = envelope_dict["session_id"] if "session_id" in envelope_dict else "default"
        if not isinstance(raw_session_id, str):
            raise ValueError("session_id must be a string")
        session_id = raw_session_id.strip()
        raw_nick = envelope_dict["target_nickname"]
        raw_slot = envelope_dict["target_slot"]
        raw_dev_spki = envelope_dict["target_device_spki_sha256"]
        raw_steps_sha = envelope_dict["steps_sha256"]
        if not all(isinstance(x, str) for x in (raw_nick, raw_slot, raw_dev_spki, raw_steps_sha)):
            raise ValueError("v3 routing and digest fields must be strings")
        target_nickname = raw_nick.strip().lower()
        target_slot = raw_slot.strip().lower()
        target_dev_spki = raw_dev_spki.strip().lower()
        steps_sha256 = raw_steps_sha.strip().lower()
        raw_preauth = envelope_dict["batch_preauthorized"]
        if not isinstance(raw_preauth, bool):
            raise ValueError("batch_preauthorized must be a boolean")
        batch_preauthorized = raw_preauth
    except (KeyError, ValueError, TypeError) as exc:
        msg = str(exc)
        if msg.startswith("ENVELOPE_MALFORMED: "):
            raise ValueError(msg) from exc
        raise ValueError(f"ENVELOPE_MALFORMED: invalid v3 envelope field encoding: {msg}") from exc

    if (
        not task_id
        or not target_nickname
        or target_slot not in VALID_DEVICE_SLOTS
        or not _HEX64_RE.fullmatch(target_dev_spki)
        or not _HEX64_RE.fullmatch(steps_sha256)
    ):
        raise ValueError("ENVELOPE_MALFORMED: invalid v3 envelope field lengths, hex digest, or slot")

    if revoked_spkis is not None:
        rev_norm = {s.strip().lower() for s in revoked_spkis if isinstance(s, str) and s.strip()}
        if target_dev_spki in rev_norm:
            raise ValueError("DEVICE_SPKI_REVOKED: target device SPKI has been revoked")

    raw_phase = envelope_dict.get("phase")
    env_phase: str | None = None
    if raw_phase is not None:
        if not isinstance(raw_phase, str):
            raise ValueError("ENVELOPE_MALFORMED: envelope phase must be a string")
        env_phase = raw_phase.strip().upper()
        if env_phase not in _VALID_CAMPAIGN_PHASES:
            raise ValueError(f"ENVELOPE_MALFORMED: invalid envelope phase: {raw_phase!r}")

    curr_ms = int(round(time.time() * 1000)) if now_ms is None else _require_json_int(now_ms, "now_ms")
    raw_campaign_lease = envelope_dict.get("campaign_lease")
    lease_expires_at_ms: int | None = None
    if raw_campaign_lease is not None:
        lease_expires_at_ms = _validate_campaign_lease_header_stdlib(
            raw_campaign_lease,
            env_phase or "EXECUTE_SILENTLY",
            env_steps_sha256=steps_sha256,
            now_ms=curr_ms,
        )

    ttl = expires_at_ms - issued_at_ms
    ttl_bound = _MAX_CAMPAIGN_LEASE_TTL_MS if raw_campaign_lease is not None else _MAX_ENVELOPE_TTL_MS
    if ttl <= 0 or ttl > ttl_bound:
        raise ValueError(
            f"TTL_WINDOW_INVALID: envelope TTL {ttl}ms outside allowed (0, {ttl_bound}]ms window"
        )
    if lease_expires_at_ms is not None and expires_at_ms > lease_expires_at_ms:
        raise ValueError("TTL_WINDOW_INVALID: envelope expires_at_ms exceeds CampaignApprovalLease expires_at_ms")
    if curr_ms > expires_at_ms:
        raise ValueError("TTL_EXPIRED: envelope has expired")
    if issued_at_ms > curr_ms + _MAX_FUTURE_SKEW_MS:
        raise ValueError("CLOCK_SKEW_EXCEEDED: envelope issued_at_ms exceeds +30s future clock-skew bound")

    try:
        nonce_b64 = envelope_dict["nonce_b64"]
        nonce_bytes = _decode_strict_b64(nonce_b64, "nonce_b64", max_b64_len=256)
        iv_bytes = _decode_strict_b64(envelope_dict["iv_b64"], "iv_b64", exact_b64_len=16)
        tag = _decode_strict_b64(envelope_dict["tag_b64"], "tag_b64", exact_b64_len=24)
        aad_bytes = _decode_strict_b64(envelope_dict["aad_b64"], "aad_b64", max_b64_len=16384)
        sig_der = _decode_strict_b64(envelope_dict["sig_b64"], "sig_b64", max_b64_len=128)
    except (KeyError, ValueError, TypeError) as exc:
        raise ValueError(f"ENVELOPE_MALFORMED: invalid v3 envelope field encoding: {exc}") from exc

    if len(nonce_bytes) < 16 or len(iv_bytes) != 12 or len(tag) != 16:
        raise ValueError("ENVELOPE_MALFORMED: invalid nonce, IV, or tag length")

    r, s = _decode_ecdsa_der_sig(sig_der)
    if not (1 <= r < _P256_N and 1 <= s < _P256_N):
        raise ValueError("SIGNATURE_INVALID: ECDSA signature scalars out of range")

    expected_aad = _build_canonical_aad_v3_stdlib(
        v=3,
        alg=_ENVELOPE_ALG,
        kid=got_kid,
        owner_hash=got_owner_hash,
        target_nickname=target_nickname,
        target_slot=target_slot,
        target_device_spki_sha256=target_dev_spki,
        batch_preauthorized=batch_preauthorized,
        steps_sha256=steps_sha256,
        session_id=session_id,
        task_id=task_id,
        issued_at_ms=issued_at_ms,
        expires_at_ms=expires_at_ms,
        seq=seq,
        nonce_b64=nonce_b64,
        phase=env_phase,
        campaign_lease=raw_campaign_lease,
    )
    if not hmac.compare_digest(expected_aad, aad_bytes):
        raise ValueError("AAD_TAMPERED: v3 envelope header fields do not match canonical AAD")

    try:
        ciphertext = _decode_strict_b64(
            envelope_dict["ciphertext_b64"],
            "ciphertext_b64",
            max_b64_len=_MAX_CIPHERTEXT_B64_LEN,
        )
    except (KeyError, ValueError, TypeError) as exc:
        raise ValueError(f"ENVELOPE_MALFORMED: invalid v3 envelope field encoding: {exc}") from exc

    transcript = _build_sig_transcript(_SIG_DOMAIN_PREFIX_V3, aad_bytes, iv_bytes, ciphertext, tag)
    if not _ecdsa_p256_verify_stdlib(spki_der, transcript, sig_der):
        raise ValueError("SIGNATURE_INVALID: ECDSA P-256 signature verification failed")

    out: dict[str, Any] = {
        "verified": True,
        "v": 3,
        "kid": got_kid,
        "task_id": task_id,
        "target_nickname": target_nickname,
        "target_slot": target_slot,
        "target_device_spki_sha256": target_dev_spki,
        "batch_preauthorized": batch_preauthorized,
        "steps_sha256": steps_sha256,
        "seq": seq,
    }
    if env_phase is not None:
        out["phase"] = env_phase
    if isinstance(raw_campaign_lease, dict):
        out["campaign_lease"] = copy.deepcopy(raw_campaign_lease)
    return out


def verify_blind_envelope_at_edge(
    envelope_dict: dict[str, Any],
    owner_pub_spki_b64: str = "",
    expected_owner_hash: str = "",
    now_ms: int | None = None,
    revoked_spkis: set[str] | frozenset[str] | list[str] | None = None,
) -> dict[str, Any]:
    """
    Verify ChaosEnvelope v2 or v3 detached ECDSA P-256 signature & TTL at the relay edge
    WITHOUT holding the AES-256-GCM decryption key (Zero-Knowledge Blind Relay).
    """
    spki = (owner_pub_spki_b64 or os.environ.get("OWNER_ECDSA_SPKI_B64", "")).strip()
    if not spki:
        return {
            "verified": False,
            "passthrough": True,
            "task_id": str(envelope_dict.get("task_id", "")),
        }
    owner_hash = (expected_owner_hash or os.environ.get("CHAOS_EXPECTED_OWNER_HASH", "")).strip()
    eff_revoked: set[str] | frozenset[str] | list[str] | None = revoked_spkis
    if eff_revoked is None:
        raw_rev = os.environ.get("CHAOS_REVOKED_SPKIS", "").strip()
        if raw_rev:
            parsed_rev: set[str] = set()
            for tok in raw_rev.split(","):
                pin = tok.strip().lower()
                if not pin:
                    continue
                if not _HEX64_RE.fullmatch(pin):
                    raise ValueError("CHAOS_REVOKED_SPKIS contains invalid non-64-hex SPKI pin")
                parsed_rev.add(pin)
            eff_revoked = parsed_rev
    if _chaos_crypto is not None:
        if is_chaos_envelope_v3(envelope_dict):
            return _chaos_crypto.verify_envelope_v3_signature_only(
                envelope_dict,
                owner_pub_spki_b64=spki,
                expected_owner_hash=owner_hash,
                revoked_spkis=eff_revoked,
                now_ms=now_ms,
            )
        return _chaos_crypto.verify_envelope_signature_only(
            envelope_dict,
            owner_pub_spki_b64=spki,
            expected_owner_hash=owner_hash,
            now_ms=now_ms,
        )
    if is_chaos_envelope_v3(envelope_dict):
        return _verify_envelope_v3_sig_only_stdlib(
            envelope_dict,
            owner_pub_spki_b64=spki,
            expected_owner_hash=owner_hash,
            revoked_spkis=eff_revoked,
            now_ms=now_ms,
        )
    return _verify_envelope_v2_sig_only_stdlib(
        envelope_dict,
        owner_pub_spki_b64=spki,
        expected_owner_hash=owner_hash,
        now_ms=now_ms,
    )


def _default_devices_state_path() -> Path:
    env_p = os.environ.get("CHAOS_DEVICES_STATE_FILE", "").strip()
    if env_p:
        return Path(env_p)
    return Path(tempfile.gettempdir()) / "chaos_devices_state.json"


def _require_e2ee_v2_enabled() -> bool:
    return os.environ.get("CHAOS_REQUIRE_E2EE_V2", "").strip().lower() in ("1", "true", "yes")


def _legacy_goal_enabled() -> bool:
    return (
        os.environ.get("CHAOS_ALLOW_LEGACY_GOAL", "").strip() == "1"
        and not _require_e2ee_v2_enabled()
    )


def _strict_ws_reconnect_enabled() -> bool:
    return os.environ.get("CHAOS_STRICT_WS_RECONNECT", "1").strip().lower() not in ("0", "false", "no", "off")


def _require_strict_int(value: Any, name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{name} must be an integer")
    return value


def _opt_strict_bool(obj: dict[str, Any], key: str, default: bool) -> bool:
    if key not in obj or obj[key] is None:
        return default
    val = obj[key]
    if isinstance(val, bool):
        return val
    raise ValueError(f"{key} must be a boolean")


def _opt_strict_phase(obj: dict[str, Any], key: str = "phase") -> str:
    if key not in obj or obj[key] is None:
        return ""
    val = obj[key]
    if not isinstance(val, str):
        raise ValueError(f"{key} must be a string")
    clean = val.strip().upper()
    if clean and clean not in _VALID_CAMPAIGN_PHASES:
        raise ValueError(f"Invalid {key}: {val!r}")
    return clean


def _max_campaign_leases() -> int:
    raw = os.environ.get("CHAOS_MAX_CAMPAIGN_LEASES", "").strip()
    if not raw:
        return 512
    try:
        val = int(raw)
    except ValueError:
        return 512
    return max(16, min(4096, val))


def _max_active_connections() -> int:
    raw = os.environ.get("CHAOS_MAX_ACTIVE_CONNECTIONS", "").strip()
    if not raw:
        return 128
    try:
        val = int(raw)
    except ValueError:
        return 128
    return max(8, min(1024, val))


def _safe_digest_equal(a: Any, b: Any) -> bool:
    if not isinstance(a, str) or not isinstance(b, str):
        return False
    try:
        return hmac.compare_digest(a.encode("utf-8"), b.encode("utf-8"))
    except UnicodeEncodeError:
        return False


def _drive_query_escape(value: str) -> str:
    return value.replace("\\", "\\\\").replace("'", "\\'")


def _track_bg_task(state: RelayState, task: asyncio.Task[Any]) -> None:
    state._bg_tasks.add(task)
    task.add_done_callback(state._bg_tasks.discard)


class CampaignBudgetConflictError(ValueError):
    """Raised when a duplicate upfront approval or 2nd campaign lease is attempted (HTTP 409)."""

    def __init__(self, message: str) -> None:
        self.code = "APPROVAL_BUDGET_EXCEEDED"
        super().__init__(message)


class UnleasedMutationForbiddenError(ValueError):
    """Raised when a mutating /rpc lacks an active CampaignApprovalLease (HTTP 403)."""

    def __init__(self, message: str = "UNLEASED_MUTATION_FORBIDDEN: mutating /rpc requires CampaignApprovalLease") -> None:
        self.code = "UNLEASED_MUTATION_FORBIDDEN"
        super().__init__(message)


class Phase0MutationForbiddenError(ValueError):
    """Raised when a Phase 0 INVESTIGATE request contains mutating opcodes (HTTP 403)."""

    def __init__(self, message: str) -> None:
        self.code = "PHASE0_MUTATION_FORBIDDEN"
        super().__init__(message)


class CampaignLedgerFullError(RuntimeError):
    """Raised when active unexpired campaign leases reach capacity (HTTP 503)."""

    def __init__(self, message: str = "CAMPAIGN_LEDGER_FULL: active campaign capacity reached") -> None:
        self.code = "CAMPAIGN_LEDGER_FULL"
        super().__init__(message)


class _WsProtocolError(ValueError):
    """Raised on RFC 6455 framing violations requiring close status 1002."""


def _snapshot_lease_rec(rec: dict[str, Any]) -> dict[str, Any]:
    return copy.deepcopy(
        {k: v for k, v in rec.items() if k not in ("executed_waves", "in_flight_waves", "completed")}
    )


class _RelayReceiptJournal:
    """Pure-stdlib append-only 0600 idempotency receipt journal for /batch."""

    def __init__(self, path: Path | str | None = None, *, max_bytes: int = 2 * 1024 * 1024, max_entries: int = 1024) -> None:
        env_p = os.environ.get("CHAOS_RELAY_RECEIPT_JOURNAL", "").strip()
        self.path = Path(path) if path is not None else (Path(env_p) if env_p else Path.home() / ".chaos-control" / "state" / "relay_lease_receipts.jsonl")
        self.max_bytes = max(4096, int(max_bytes))
        self.max_entries = max(16, int(max_entries))
        self._lock = threading.Lock()

    def _read_entries_unlocked(self) -> list[dict[str, Any]]:
        o_nf = getattr(os, "O_NOFOLLOW", 0)
        o_nb = getattr(os, "O_NONBLOCK", 0)
        o_ce = getattr(os, "O_CLOEXEC", 0)
        try:
            fd = os.open(self.path, os.O_RDONLY | o_nf | o_nb | o_ce)
        except FileNotFoundError:
            return []
        except OSError as exc:
            raise RuntimeError(f"RECEIPT_JOURNAL_UNREADABLE: {exc}") from exc
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise RuntimeError("REFUSED_NON_REGULAR_RECEIPT_JOURNAL")
            if st.st_size > self.max_bytes * 2:
                raise RuntimeError("RECEIPT_JOURNAL_OVERSIZED")
            chunks: list[bytes] = []
            while True:
                chunk = os.read(fd, 65536)
                if not chunk:
                    break
                chunks.append(chunk)
            raw = b"".join(chunks)
        finally:
            os.close(fd)
        out: list[dict[str, Any]] = []
        for line in raw.decode("utf-8", errors="replace").splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                doc = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(doc, dict):
                out.append(doc)
        return out

    def _append_unlocked(self, entry: dict[str, Any]) -> None:
        o_nf = getattr(os, "O_NOFOLLOW", 0)
        o_nb = getattr(os, "O_NONBLOCK", 0)
        o_ce = getattr(os, "O_CLOEXEC", 0)
        self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        line = (json.dumps(entry, separators=(",", ":"), sort_keys=True) + "\n").encode("utf-8")
        try:
            st = self.path.lstat()
            if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
                raise RuntimeError("REFUSED_NON_REGULAR_RECEIPT_JOURNAL")
            need_compact = st.st_size + len(line) > self.max_bytes
        except FileNotFoundError:
            need_compact = False
        if need_compact:
            kept = self._read_entries_unlocked() + [entry]
            kept = kept[-self.max_entries :]
            data = "".join(json.dumps(e, separators=(",", ":"), sort_keys=True) + "\n" for e in kept).encode("utf-8")
            tmp_path = self.path.with_name(f".tmp-relay-rcpt-{secrets.token_hex(12)}")
            fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | o_nf | o_nb | o_ce, 0o600)
            try:
                if os.name == "posix":
                    os.fchmod(fd, 0o600)
                view = memoryview(data)
                written = 0
                while written < len(view):
                    n = os.write(fd, view[written:])
                    if n <= 0:
                        raise OSError("short write compacting relay receipt journal")
                    written += n
                os.fsync(fd)
                os.close(fd)
                fd = -1
                os.replace(tmp_path, self.path)
                if os.name == "posix":
                    dfd = os.open(self.path.parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | o_nf | o_ce)
                    try:
                        os.fsync(dfd)
                    finally:
                        os.close(dfd)
            except BaseException:
                if fd >= 0:
                    os.close(fd)
                try:
                    os.unlink(tmp_path)
                except OSError:
                    pass
                raise
            return
        fd = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_APPEND | o_nf | o_nb | o_ce, 0o600)
        try:
            fst = os.fstat(fd)
            if not stat.S_ISREG(fst.st_mode):
                raise RuntimeError("REFUSED_NON_REGULAR_RECEIPT_JOURNAL")
            if os.name == "posix":
                os.fchmod(fd, 0o600)
            view = memoryview(line)
            written = 0
            while written < len(view):
                n = os.write(fd, view[written:])
                if n <= 0:
                    raise OSError("short write appending relay receipt journal")
                written += n
            os.fsync(fd)
        finally:
            os.close(fd)

    def check_replay(self, campaign_lease_id: str, steps_sha256: str, current_epoch: int) -> dict[str, Any]:
        cid = str(campaign_lease_id or "").strip()
        sha = str(steps_sha256 or "").strip().lower()
        if not cid or not _HEX64_RE.fullmatch(sha):
            return {"action": "proceed"}
        with self._lock:
            entries = self._read_entries_unlocked()
        latest: dict[str, Any] | None = None
        for entry in entries:
            if entry.get("campaign_lease_id") == cid and entry.get("steps_sha256") == sha:
                latest = entry
        if latest is None:
            return {"action": "proceed"}
        rec_epoch = latest.get("generation_epoch")
        if isinstance(rec_epoch, bool) or not isinstance(rec_epoch, int):
            return {"action": "proceed"}
        if current_epoch != rec_epoch:
            return {"action": "revoked", "error_code": "USER_TAKEOVER_EPOCH_REVOKED"}
        status = str(latest.get("status") or "")
        if status == "in_flight":
            return {"action": "conflict_in_flight", "error_code": "RECEIPT_IN_FLIGHT_NO_REPLAY"}
        if status == "completed" and current_epoch == rec_epoch:
            return {"action": "replay", "idempotent_replay": True, "receipt": latest}
        return {"action": "proceed"}

    def record(
        self,
        *,
        campaign_lease_id: str,
        steps_sha256: str,
        plan_digest_sha256: str,
        generation_epoch: int,
        status: str,
        task_id: str = "",
        result_digest: str = "",
        receipt_summary: dict[str, Any] | None = None,
        output_identity: str = "",
        output_sha256_head_tail: str = "",
        input_fingerprints: dict[str, str] | None = None,
        vdc_verification: list[dict[str, Any]] | None = None,
    ) -> None:
        sha = str(steps_sha256 or "").strip().lower()
        if not campaign_lease_id or not _HEX64_RE.fullmatch(sha):
            return
        entry: dict[str, Any] = {
            "campaign_lease_id": str(campaign_lease_id),
            "task_id": str(task_id or ""),
            "steps_sha256": sha,
            "plan_digest_sha256": str(plan_digest_sha256 or "").strip().lower(),
            "generation_epoch": int(generation_epoch),
            "status": str(status),
            "ts_ms": int(time.time() * 1000),
        }
        if result_digest:
            entry["result_digest"] = str(result_digest)
        if receipt_summary is not None:
            entry["receipt_summary"] = dict(receipt_summary)
        if output_identity:
            entry["output_identity"] = str(output_identity)
        if output_sha256_head_tail:
            entry["output_sha256_head_tail"] = str(output_sha256_head_tail).strip().lower()
        if input_fingerprints:
            entry["input_fingerprints"] = {str(k): str(v) for k, v in input_fingerprints.items()}
        if vdc_verification is not None:
            entry["vdc_verification"] = list(vdc_verification)
        with self._lock:
            self._append_unlocked(entry)


class CampaignLeaseLedger:
    """
    In-memory TTL-bounded ledger tracking active CampaignApprovalLease entries keyed by
    `(device_id, campaign_id)`. Enforces MAX_APPROVALS=1, monotonic wave_index, and
    identical plan_digest_sha256 across waves.
    """

    def __init__(self, max_entries: int | None = None) -> None:
        self._max_entries = (
            _max_campaign_leases()
            if max_entries is None
            else min(4096, max(16, int(max_entries)))
        )
        self._entries: dict[tuple[str, str], dict[str, Any]] = {}
        self._active_session_campaign: dict[str, str] = {}

    def _drop_entry(self, key: tuple[str, str]) -> None:
        rec = self._entries.pop(key, None)
        if rec and rec.get("session_key"):
            if self._active_session_campaign.get(rec["session_key"]) == key[1]:
                self._active_session_campaign.pop(rec["session_key"], None)

    def _evict_expired(self, now_ms: int) -> None:
        expired = [k for k, v in self._entries.items() if now_ms > int(v.get("expires_at_ms", 0))]
        for k in expired:
            self._drop_entry(k)

    def _parse_and_validate_lease_fields(
        self,
        lease_dict: dict[str, Any],
        *,
        ts: int,
        require_steps_sha: bool,
        conflict_on_window: bool,
    ) -> tuple[str, str, str, int, int, int, int]:
        cid = str(lease_dict.get("campaign_id") or "").strip()
        pdig = str(lease_dict.get("plan_digest_sha256") or "").strip().lower()
        lease_steps_sha = str(lease_dict.get("steps_sha256") or "").strip().lower()
        wave_idx = _require_strict_int(lease_dict.get("wave_index", 0), "wave_index")
        max_waves = _require_strict_int(lease_dict.get("max_waves", 16), "max_waves")
        raw_issued = lease_dict.get("issued_at_ms")
        if "issued_at_ms" not in lease_dict:
            expires_tmp = _require_strict_int(lease_dict.get("expires_at_ms", 0), "expires_at_ms")
            if expires_tmp > ts + _MAX_CAMPAIGN_LEASE_TTL_MS or expires_tmp <= ts:
                raise ValueError(
                    f"TTL_WINDOW_INVALID: missing issued_at_ms and expires_at_ms outside (0, {_MAX_CAMPAIGN_LEASE_TTL_MS}]ms"
                )
            raise ValueError("TTL_WINDOW_INVALID: campaign_lease issued_at_ms is required")
        if not isinstance(raw_issued, int) or isinstance(raw_issued, bool):
            raise ValueError("campaign_lease issued_at_ms must be an integer")
        issued_at_ms = raw_issued
        expires_at_ms = _require_strict_int(lease_dict.get("expires_at_ms", 0), "expires_at_ms")
        max_budget = _require_strict_int(lease_dict.get("max_approval_budget", 1), "max_approval_budget")
        consumed = _require_strict_int(lease_dict.get("approvals_consumed", 1), "approvals_consumed")
        mid_pol = str(lease_dict.get("mid_run_approval_policy") or "")
        post_pol = str(lease_dict.get("post_run_approval_policy") or "")

        if not _HEX64_RE.fullmatch(pdig):
            if require_steps_sha:
                raise ValueError("STEPS_DIGEST_MISMATCH: /rpc campaign_lease requires 64-hex plan/steps digests")
            raise ValueError("campaign_lease missing valid campaign_id (<=128 chars) or 64-hex plan_digest_sha256")
        if require_steps_sha and not _HEX64_RE.fullmatch(lease_steps_sha):
            raise ValueError("STEPS_DIGEST_MISMATCH: /rpc campaign_lease requires 64-hex steps_sha256")
        if not cid or len(cid) > 128:
            raise ValueError("campaign_lease missing valid campaign_id (<=128 chars) or 64-hex plan_digest_sha256")
        if max_budget != 1 or consumed != 1 or mid_pol != "FORBIDDEN" or post_pol != "FORBIDDEN":
            raise CampaignBudgetConflictError(
                "APPROVAL_BUDGET_EXCEEDED: MAX_APPROVALS=1 and mid/post FORBIDDEN required"
            )
        if "schema_version" in lease_dict and not isinstance(lease_dict["schema_version"], str):
            raise ValueError("CAMPAIGN_LEASE_INVALID: schema_version must be a string")
        if lease_dict.get("unexpected_policy") != "SKIP_AND_DEFER_TO_END_REPORT":
            raise ValueError("CAMPAIGN_LEASE_INVALID: unexpected_policy must be SKIP_AND_DEFER_TO_END_REPORT")
        if issued_at_ms < 0:
            raise ValueError("TTL_WINDOW_INVALID: CampaignApprovalLease issued_at_ms must be >= 0")
        ttl = expires_at_ms - issued_at_ms
        win_exc = CampaignBudgetConflictError if conflict_on_window else ValueError
        win_prefix = "APPROVAL_BUDGET_EXCEEDED: " if conflict_on_window else ""
        if ttl <= 0 or ttl > _MAX_CAMPAIGN_LEASE_TTL_MS:
            raise win_exc(
                f"{win_prefix}TTL_WINDOW_INVALID: CampaignApprovalLease TTL {ttl}ms outside (0, {_MAX_CAMPAIGN_LEASE_TTL_MS}]ms"
            )
        if issued_at_ms > ts + _MAX_FUTURE_SKEW_MS:
            raise win_exc(
                f"{win_prefix}CLOCK_SKEW_EXCEEDED: CampaignApprovalLease issued_at_ms exceeds +30s future clock-skew bound"
            )
        if ts > expires_at_ms:
            raise win_exc(f"{win_prefix}CampaignApprovalLease has expired")
        if max_waves < 1 or max_waves > 64:
            raise win_exc(f"{win_prefix}max_waves ({max_waves}) out of [1, 64]")
        if wave_idx < 0 or wave_idx >= max_waves:
            raise win_exc(f"{win_prefix}wave_index {wave_idx} out of [0, {max_waves})")
        return cid, pdig, lease_steps_sha, wave_idx, max_waves, issued_at_ms, expires_at_ms

    def register_or_verify_wave(
        self,
        lease_dict: dict[str, Any],
        *,
        device_id: str = "mobile",
        session_id: str = "",
        now_ms: int | None = None,
        source: str = "endpoint",
        allow_pre_registered_once: bool = False,
    ) -> dict[str, Any]:
        if not isinstance(lease_dict, dict):
            raise ValueError("campaign_lease must be a JSON object")
        if not isinstance(session_id, str) or len(session_id.strip()) > 256:
            raise ValueError("session_id must be a string of at most 256 characters")
        clean_sid = session_id.strip()
        ts = int(now_ms if now_ms is not None else round(time.time() * 1000))
        self._evict_expired(ts)

        cid, pdig, lease_steps_sha, wave_idx, max_waves, issued_at_ms, expires_at_ms = (
            self._parse_and_validate_lease_fields(
                lease_dict,
                ts=ts,
                require_steps_sha=False,
                conflict_on_window=False,
            )
        )

        dev_key = (device_id or "mobile").strip().lower()
        sess_key = f"{dev_key}:{clean_sid}" if clean_sid else ""
        if sess_key:
            active_cid = self._active_session_campaign.get(sess_key)
            if active_cid and active_cid != cid:
                raise CampaignBudgetConflictError(
                    f"APPROVAL_BUDGET_EXCEEDED: active session '{sess_key}' already locked to campaign '{active_cid}'"
                )

        key = (dev_key, cid)
        existing = self._entries.get(key)
        if existing is not None and existing.get("session_key") and sess_key != existing["session_key"]:
            raise CampaignBudgetConflictError(
                f"APPROVAL_BUDGET_EXCEEDED: campaign '{cid}' is locked to a different session"
            )
        if lease_steps_sha and not _HEX64_RE.fullmatch(lease_steps_sha):
            raise ValueError("STEPS_DIGEST_MISMATCH: campaign_lease steps_sha256 must be 64 lowercase hex chars")
        if existing is None:
            if wave_idx != 0:
                raise ValueError(f"First wave for campaign '{cid}' must have wave_index=0, got {wave_idx}")
            if len(self._entries) >= self._max_entries:
                raise CampaignLedgerFullError(
                    f"CAMPAIGN_LEDGER_FULL: active campaign capacity ({self._max_entries}) reached"
                )
            rec: dict[str, Any] = {
                "campaign_id": cid,
                "plan_digest_sha256": pdig,
                "steps_sha256": lease_steps_sha,
                "issued_at_ms": issued_at_ms,
                "expires_at_ms": expires_at_ms,
                "max_waves": max_waves,
                "last_wave_index": 0,
                "approvals_consumed": 1,
                "session_key": sess_key,
                "pre_registered_wave0": (source == "endpoint"),
                "executed_waves": set() if source == "endpoint" else {0},
                "in_flight_waves": set() if source in ("endpoint", "rpc") else {0},
            }
            self._entries[key] = rec
            if sess_key:
                self._active_session_campaign[sess_key] = cid
            return _snapshot_lease_rec(rec)

        if issued_at_ms != int(existing["issued_at_ms"]):
            raise CampaignBudgetConflictError(
                f"APPROVAL_BUDGET_EXCEEDED: issued_at_ms mismatch on wave {wave_idx} for '{cid}'"
            )
        if expires_at_ms != int(existing["expires_at_ms"]):
            raise CampaignBudgetConflictError(
                f"APPROVAL_BUDGET_EXCEEDED: expires_at_ms mismatch on wave {wave_idx} for '{cid}'"
            )
        if not _safe_digest_equal(existing["plan_digest_sha256"], pdig):
            raise CampaignBudgetConflictError(
                f"APPROVAL_BUDGET_EXCEEDED: plan_digest_sha256 mismatch on wave {wave_idx} for '{cid}'"
            )
        existing_steps_sha = str(existing.get("steps_sha256") or "").strip().lower()
        if wave_idx >= 1 and not lease_steps_sha:
            raise CampaignBudgetConflictError(
                f"APPROVAL_BUDGET_EXCEEDED: wave {wave_idx} for '{cid}' requires non-empty steps_sha256"
            )
        if existing_steps_sha and (not lease_steps_sha or not _safe_digest_equal(existing_steps_sha, lease_steps_sha)):
            raise CampaignBudgetConflictError(
                f"APPROVAL_BUDGET_EXCEEDED: steps_sha256 mismatch or missing on wave {wave_idx} for '{cid}'"
            )
        bind_steps_sha = lease_steps_sha if (not existing_steps_sha and lease_steps_sha) else ""
        if max_waves != int(existing["max_waves"]):
            raise CampaignBudgetConflictError(
                f"APPROVAL_BUDGET_EXCEEDED: max_waves mismatch on wave {wave_idx} for '{cid}'"
            )
        if existing.get("completed"):
            raise CampaignBudgetConflictError(
                f"APPROVAL_BUDGET_EXCEEDED: campaign '{cid}' already completed"
            )
        if (
            allow_pre_registered_once
            and wave_idx == 0
            and int(existing["last_wave_index"]) == 0
            and existing.get("pre_registered_wave0")
            and 0 not in existing.get("executed_waves", set())
        ):
            if sess_key:
                existing["session_key"] = sess_key
                self._active_session_campaign[sess_key] = cid
            if bind_steps_sha:
                existing["steps_sha256"] = bind_steps_sha
            existing.setdefault("executed_waves", set()).add(0)
            if source not in ("endpoint", "rpc"):
                existing.setdefault("in_flight_waves", set()).add(0)
            return _snapshot_lease_rec(existing)
        if wave_idx == 0:
            raise CampaignBudgetConflictError(
                f"APPROVAL_BUDGET_EXCEEDED: duplicate upfront approval lease registration for campaign '{cid}'"
            )
        if wave_idx <= int(existing["last_wave_index"]) or wave_idx >= int(existing["max_waves"]):
            raise CampaignBudgetConflictError(
                f"APPROVAL_BUDGET_EXCEEDED: non-monotonic or out-of-range wave_index={wave_idx}"
            )
        if sess_key:
            existing["session_key"] = sess_key
            self._active_session_campaign[sess_key] = cid
        if bind_steps_sha:
            existing["steps_sha256"] = bind_steps_sha
        existing["last_wave_index"] = wave_idx
        existing.setdefault("executed_waves", set()).add(wave_idx)
        if source not in ("endpoint", "rpc"):
            existing.setdefault("in_flight_waves", set()).add(wave_idx)
        return _snapshot_lease_rec(existing)

    def verify_active_step_lease(
        self,
        lease_dict: dict[str, Any],
        *,
        device_id: str = "mobile",
        session_id: str = "",
        now_ms: int | None = None,
        approved_steps: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        """Verify an active lease for an individual /rpc step within the current wave."""
        if not isinstance(lease_dict, dict):
            raise ValueError("campaign_lease must be a JSON object")
        if not isinstance(session_id, str) or len(session_id.strip()) > 256:
            raise ValueError("session_id must be a string of at most 256 characters")
        clean_sid = session_id.strip()
        ts = int(now_ms if now_ms is not None else round(time.time() * 1000))
        self._evict_expired(ts)
        dev_key = (device_id or "mobile").strip().lower()
        cid = str(lease_dict.get("campaign_id") or "").strip()
        lease_steps_sha = str(lease_dict.get("steps_sha256") or "").strip().lower()
        if not _HEX64_RE.fullmatch(lease_steps_sha):
            raise ValueError("STEPS_DIGEST_MISMATCH: /rpc campaign_lease requires 64-hex steps_sha256")
        sess_key = f"{dev_key}:{clean_sid}" if clean_sid else ""
        if sess_key:
            active_cid = self._active_session_campaign.get(sess_key)
            if active_cid and active_cid != cid:
                raise CampaignBudgetConflictError(
                    f"APPROVAL_BUDGET_EXCEEDED: active session '{sess_key}' already locked to campaign '{active_cid}'"
                )
        existing = self._entries.get((dev_key, cid))
        if existing is None:
            approved_digests: set[str] | None = None
            if isinstance(approved_steps, list):
                approved_digests = {
                    hashlib.sha256(
                        json.dumps(s, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
                    ).hexdigest()
                    for s in approved_steps
                    if isinstance(s, dict)
                }
            self.register_or_verify_wave(
                lease_dict,
                device_id=device_id,
                session_id=session_id,
                now_ms=ts,
                source="rpc",
            )
            existing = self._entries[(dev_key, cid)]
            existing["steps_sha256"] = lease_steps_sha
            if approved_digests is not None:
                existing["approved_step_digests"] = approved_digests
            return _snapshot_lease_rec(existing)
        if existing.get("session_key") and sess_key != existing["session_key"]:
            raise CampaignBudgetConflictError(
                f"APPROVAL_BUDGET_EXCEEDED: campaign '{cid}' is locked to a different session"
            )
        _cid, pdig, lease_steps_sha, wave_idx, max_waves, issued_at_ms, expires_at_ms = (
            self._parse_and_validate_lease_fields(
                lease_dict,
                ts=ts,
                require_steps_sha=True,
                conflict_on_window=True,
            )
        )
        if issued_at_ms != int(existing["issued_at_ms"]):
            raise CampaignBudgetConflictError("APPROVAL_BUDGET_EXCEEDED: issued_at_ms mismatch")
        if expires_at_ms != int(existing["expires_at_ms"]):
            raise CampaignBudgetConflictError("APPROVAL_BUDGET_EXCEEDED: expired or mismatched lease TTL")
        if not _safe_digest_equal(existing["plan_digest_sha256"], pdig):
            raise CampaignBudgetConflictError("APPROVAL_BUDGET_EXCEEDED: plan_digest_sha256 mismatch")
        existing_steps_sha = str(existing.get("steps_sha256") or "").strip().lower()
        if not existing_steps_sha or not _safe_digest_equal(existing_steps_sha, lease_steps_sha):
            raise CampaignBudgetConflictError("APPROVAL_BUDGET_EXCEEDED: steps_sha256 drift or unbound lease")
        if max_waves != int(existing["max_waves"]) or wave_idx < int(existing["last_wave_index"]) or wave_idx >= max_waves:
            raise CampaignBudgetConflictError("APPROVAL_BUDGET_EXCEEDED: invalid wave progression")
        if existing.get("completed"):
            raise CampaignBudgetConflictError(f"APPROVAL_BUDGET_EXCEEDED: campaign '{cid}' already completed")
        if sess_key:
            existing["session_key"] = sess_key
            self._active_session_campaign[sess_key] = cid
        existing["last_wave_index"] = wave_idx
        return _snapshot_lease_rec(existing)

    def _release_session_lock(
        self,
        campaign_id: str,
        *,
        device_id: str,
        session_id: str,
        mark_completed: bool,
        wave_index: int | None = None,
        max_waves: int | None = None,
        campaign_complete: bool = False,
    ) -> bool:
        cid = str(campaign_id or "").strip()
        if not cid or not isinstance(session_id, str):
            return False
        dev_key = (device_id or "mobile").strip().lower()
        clean_sid = session_id.strip()
        expected_sess_key = f"{dev_key}:{clean_sid}" if clean_sid else ""
        rec = self._entries.get((dev_key, cid))
        if rec is not None:
            rec_sess = str(rec.get("session_key") or "")
            if expected_sess_key and rec_sess and expected_sess_key != rec_sess:
                return False
            in_flight = rec.setdefault("in_flight_waves", set())
            if wave_index is not None:
                if isinstance(wave_index, bool) or not isinstance(wave_index, int) or wave_index < 0:
                    return False
                in_flight.discard(wave_index)
            if mark_completed and wave_index is not None and max_waves is not None:
                rec_max_waves = int(rec.get("max_waves", max_waves))
                rec_last_wave = int(rec.get("last_wave_index", wave_index))
                if in_flight:
                    return False
                if not campaign_complete and (rec_max_waves != max_waves or rec_last_wave < rec_max_waves - 1):
                    return False
                rec["completed"] = True
            elif not mark_completed:
                if wave_index is not None:
                    if int(rec.get("last_wave_index", wave_index)) != wave_index or in_flight:
                        return False
                elif len(in_flight) > 1:
                    return False
                else:
                    in_flight.clear()
            sess_key = rec_sess or expected_sess_key
        else:
            sess_key = expected_sess_key
        if sess_key and self._active_session_campaign.get(sess_key) == cid:
            self._active_session_campaign.pop(sess_key, None)
            return True
        return False

    def release_session_if_terminal(
        self,
        campaign_id: str,
        *,
        device_id: str = "mobile",
        session_id: str = "",
        wave_index: int,
        max_waves: int,
        campaign_complete: bool = False,
    ) -> bool:
        """Release active session lock on terminal wave or completion while keeping replay record until expiry."""
        if isinstance(wave_index, bool) or not isinstance(wave_index, int) or wave_index < 0:
            return False
        if isinstance(max_waves, bool) or not isinstance(max_waves, int) or max_waves < 1:
            return False
        if not (bool(campaign_complete) or wave_index >= max_waves - 1):
            cid = str(campaign_id or "").strip()
            if cid and isinstance(session_id, str):
                dev_key = (device_id or "mobile").strip().lower()
                clean_sid = session_id.strip()
                expected_sess_key = f"{dev_key}:{clean_sid}" if clean_sid else ""
                rec = self._entries.get((dev_key, cid))
                if rec is not None:
                    rec_sess = str(rec.get("session_key") or "")
                    if not (expected_sess_key and rec_sess and expected_sess_key != rec_sess):
                        rec.setdefault("in_flight_waves", set()).discard(wave_index)
            return False
        return self._release_session_lock(
            campaign_id,
            device_id=device_id,
            session_id=session_id,
            mark_completed=True,
            wave_index=wave_index,
            max_waves=max_waves,
            campaign_complete=bool(campaign_complete),
        )

    def release_session_on_pre_dispatch_failure(
        self,
        campaign_id: str,
        *,
        device_id: str = "mobile",
        session_id: str = "",
        wave_index: int | None = None,
    ) -> bool:
        """Release active session lock if dispatch failed before execution while keeping replay record until expiry."""
        return self._release_session_lock(
            campaign_id,
            device_id=device_id,
            session_id=session_id,
            mark_completed=False,
            wave_index=wave_index,
        )

    def get_active_entry(
        self,
        campaign_id: str,
        *,
        device_id: str = "mobile",
        now_ms: int | None = None,
    ) -> dict[str, Any] | None:
        ts = int(now_ms if now_ms is not None else round(time.time() * 1000))
        self._evict_expired(ts)
        key = ((device_id or "mobile").strip().lower(), str(campaign_id or "").strip())
        rec = self._entries.get(key)
        return _snapshot_lease_rec(rec) if rec is not None else None

    def has_active_lease(self, campaign_id: str, *, device_id: str = "mobile", now_ms: int | None = None) -> bool:
        return self.get_active_entry(campaign_id, device_id=device_id, now_ms=now_ms) is not None


_FALLBACK_READONLY_OPS: frozenset[str] = frozenset({
    "app.launch",
    "device.capabilities",
    "device.guide",
    "launch",
    "ping",
    "screenshot",
    "session.close",
    "session.open",
    "start_bg",
    "stop_bg",
    "stream.frame",
    "stream.status",
    "stream.stop",
    "swipe",
    "tree",
    "ui.assert_header",
    "ui.observe_state",
    "ui.rehydrate_observation",
    "ui.screenshot",
    "ui.scroll_until_visible",
    "ui.swipe",
    "ui.tree",
    "ui.wait_idle",
    "ui.wait_ms",
    "ui.wait_tree_settle",
    "vr.copilot.status",
    "wait_ms",
})

_FALLBACK_DESKTOP_EXTRA_READONLY_OPS: frozenset[str] = frozenset({
    "browser.close",
    "browser.dom",
    "browser.open",
    "browser.screenshot",
    "browser.tabs",
    "browser.wait_for",
    "codegraph.explore",
    "desktop.capture_look",
    "desktop.capture_status",
    "desktop.gpu_readiness",
    "desktop.observe",
    "desktop.readiness",
    "desktop.reconcile_fingerprint",
    "desktop.window_list",
    "github.repo_metadata",
    "mirror.frame",
    "mirror.status",
    "mirror.stop",
    "shaft.describe_tool",
    "shaft.find_tools",
    "shaft.list_toolsets",
    "terminal.capture",
    "terminal.state",
})

_MOBILE_CMD_ALIAS_HINTS: MappingProxyType[str, str] = MappingProxyType({
    "long_press": "Use cmd='tap' with long_press_ms in [0, 5000]",
    "replace_text": "Use cmd='type' with replace_existing=true (or ui.replace_text)",
})

_FALLBACK_ALLOWED_MOBILE_V3: frozenset[str] = _FALLBACK_READONLY_OPS | frozenset({
    "app.deeplink",
    "clipboard.set",
    "deeplink",
    "guide.annotate",
    "guide.clear",
    "key",
    "stream.input",
    "stream.start",
    "tap",
    "type",
    "ui.double_tap",
    "ui.drag",
    "ui.if_present_tap",
    "ui.key",
    "ui.long_press",
    "ui.paste_text",
    "ui.replace_text",
    "ui.tap",
    "ui.type",
    "vr.copilot.pause",
    "vr.copilot.rest_sanctuary",
})

_FALLBACK_MOBILE_READONLY_OPS: frozenset[str] = _FALLBACK_READONLY_OPS

_FALLBACK_MUTATING_OPS: frozenset[str] = frozenset({
    "app.deeplink",
    "browser.act",
    "browser.navigate",
    "browser.storage_load",
    "browser.storage_save",
    "browser.trace_start",
    "browser.trace_stop",
    "browser.upload_file",
    "cli.exec_scoped",
    "clipboard.set",
    "deeplink",
    "desktop.act",
    "desktop.act_background",
    "desktop.capture_mark",
    "desktop.capture_start",
    "desktop.capture_stop",
    "desktop.capture_trim",
    "desktop.focus_window",
    "desktop.guide_annotate",
    "desktop.nle_batch",
    "file.write",
    "github.issue_batch",
    "guide.annotate",
    "guide.clear",
    "key",
    "keyevent",
    "long_press",
    "memfs.recompile",
    "mirror.input",
    "mirror.start",
    "otel.loop_halt",
    "overlay.annotate",
    "shaft.call_tool",
    "shell",
    "stream.input",
    "stream.start",
    "subordinate.cancel",
    "tap",
    "terminal.close",
    "terminal.launch_headed",
    "terminal.send",
    "type",
    "ui.double_tap",
    "ui.drag",
    "ui.if_present_tap",
    "ui.key",
    "ui.long_press",
    "ui.paste_text",
    "ui.replace_text",
    "ui.tap",
    "ui.type",
    "vault.enter_pin",
    "vault.fill",
    "vr.copilot.pause",
    "vr.copilot.rest_sanctuary",
    "workspace.shadow_restore",
})


def _finite_coord_float(val: Any) -> float:
    if isinstance(val, bool):
        raise ValueError("bool coordinate forbidden")
    f = float(val)
    if not math.isfinite(f):
        raise ValueError("non-finite coordinate forbidden")
    return f


def _strict_duration_ms(val: Any) -> int:
    if isinstance(val, bool):
        raise ValueError("bool duration_ms forbidden")
    if isinstance(val, int):
        return val
    if isinstance(val, float):
        if not math.isfinite(val) or not val.is_integer():
            raise ValueError("non-integral or non-finite duration_ms")
        return int(val)
    raise ValueError("invalid duration_ms type")


def _fallback_check_readonly_step(step: Any) -> bool:
    try:
        _validate_phase0_step_fallback(step, 0, slot="mobile")
        return True
    except Phase0MutationForbiddenError:
        return False


def _fallback_validate_mobile_task(doc: dict[str, Any]) -> None:
    if not isinstance(doc, dict):
        raise ValueError("CWE78_CMD_REJECTED: task payload must be an object")
    try:
        _reject_forbidden_step_keys(doc, "payload")
    except Phase0MutationForbiddenError as exc:
        detail = str(exc).removeprefix("PHASE0_MUTATION_FORBIDDEN:").strip()
        raise ValueError(f"CWE78_CMD_REJECTED: {detail}") from exc

    containers = [k for k in ("steps", "item_groups", "waves") if k in doc]
    if len(containers) > 1 or ("cmd" in doc and containers):
        raise ValueError("PAYLOAD_INVALID: Task payload cannot mix 'cmd', 'steps', 'item_groups', or 'waves'")
    has_action = False

    def _chk_step(s: Any, label: str) -> None:
        if not isinstance(s, dict):
            raise ValueError(f"CWE78_CMD_REJECTED: {label} must be an object")
        try:
            _reject_forbidden_step_keys(s, label)
        except Phase0MutationForbiddenError as exc:
            detail = str(exc).removeprefix("PHASE0_MUTATION_FORBIDDEN:").strip()
            raise ValueError(f"CWE78_CMD_REJECTED: {detail}") from exc
        if label != "cmd":
            nested = _ACTION_CONTAINER_KEYS.intersection(str(k).strip().lower() for k in s.keys())
            if nested:
                raise ValueError(f"PAYLOAD_INVALID: nested container key(s) forbidden in {label}: {sorted(nested)}")
        scmd = str(s.get("cmd") or "").strip()
        if not scmd:
            raise ValueError(f"CWE78_CMD_REJECTED: missing 'cmd' in {label}")
        scmd_l = scmd.lower()
        if (
            scmd_l.startswith(("browser.", "desktop.", "shaft."))
            or scmd_l
            in {
                "cli.exec_scoped",
                "subordinate.cancel",
                "workspace.shadow_restore",
                "memfs.recompile",
                "otel.loop_halt",
            }
        ):
            raise ValueError(f"SLOT_CMD_FORBIDDEN: desktop command '{scmd}' forbidden on mobile slot in {label}")
        if scmd not in _FALLBACK_ALLOWED_MOBILE_V3:
            hint = _MOBILE_CMD_ALIAS_HINTS.get(scmd_l)
            msg = f"CWE78_CMD_REJECTED: disallowed command '{scmd}' in {label}"
            if hint:
                msg = f"{msg}. Hint: {hint}"
            raise ValueError(msg)

    def _chk_groups(groups: Any, label: str) -> None:
        if not isinstance(groups, list) or not groups:
            raise ValueError(f"CWE78_CMD_REJECTED: {label} must be a non-empty list")
        for g_idx, grp in enumerate(groups):
            if not isinstance(grp, dict):
                raise ValueError(f"CWE78_CMD_REJECTED: {label}[{g_idx}] must be an object")
            try:
                _reject_forbidden_step_keys(grp, f"{label}[{g_idx}]")
            except Phase0MutationForbiddenError as exc:
                detail = str(exc).removeprefix("PHASE0_MUTATION_FORBIDDEN:").strip()
                raise ValueError(f"CWE78_CMD_REJECTED: {detail}") from exc
            g_steps = grp.get("steps")
            if not isinstance(g_steps, list) or not g_steps:
                raise ValueError(f"CWE78_CMD_REJECTED: {label}[{g_idx}].steps must be non-empty")
            for s_idx, step in enumerate(g_steps):
                _chk_step(step, f"{label}[{g_idx}].steps[{s_idx}]")
            rec = grp.get("recovery_nav")
            if rec is not None:
                if not isinstance(rec, list) or not all(_fallback_check_readonly_step(r) for r in rec):
                    raise ValueError(f"PHASE0_MUTATION_FORBIDDEN: invalid recovery_nav in {label}[{g_idx}]")

    if "cmd" in doc:
        _chk_step(doc, "cmd")
    if "steps" in doc:
        raw_steps = doc.get("steps")
        if not isinstance(raw_steps, list) or not raw_steps:
            raise ValueError("CWE78_CMD_REJECTED: 'steps' must be a non-empty list")
        for idx, s in enumerate(raw_steps):
            _chk_step(s, f"steps[{idx}]")
    if "item_groups" in doc:
        _chk_groups(doc.get("item_groups"), "item_groups")
    if "waves" in doc:
        raw_waves = doc.get("waves")
        if not isinstance(raw_waves, list) or not raw_waves:
            raise ValueError("CWE78_CMD_REJECTED: waves must be non-empty")
        for w_idx, w in enumerate(raw_waves):
            if not isinstance(w, dict):
                raise ValueError(f"CWE78_CMD_REJECTED: waves[{w_idx}] must be an object")
            try:
                _reject_forbidden_step_keys(w, f"waves[{w_idx}]")
            except Phase0MutationForbiddenError as exc:
                detail = str(exc).removeprefix("PHASE0_MUTATION_FORBIDDEN:").strip()
                raise ValueError(f"CWE78_CMD_REJECTED: {detail}") from exc
            sc = w.get("scroll_steps")
            if sc is not None and (not isinstance(sc, list) or not all(_fallback_check_readonly_step(r) for r in sc)):
                raise ValueError(f"PHASE0_MUTATION_FORBIDDEN: invalid scroll_steps in waves[{w_idx}]")
            has_g = w.get("item_groups") is not None
            has_s = w.get("steps") is not None
            if has_g and has_s:
                raise ValueError(f"PAYLOAD_INVALID: waves[{w_idx}] cannot mix item_groups and steps")
            if has_g:
                _chk_groups(w["item_groups"], f"waves[{w_idx}].item_groups")
            elif has_s:
                if not isinstance(w["steps"], list) or not w["steps"]:
                    raise ValueError(f"CWE78_CMD_REJECTED: waves[{w_idx}].steps must be non-empty")
                for s_idx, s in enumerate(w["steps"]):
                    _chk_step(s, f"waves[{w_idx}].steps[{s_idx}]")
            else:
                raise ValueError(f"CWE78_CMD_REJECTED: waves[{w_idx}] must contain item_groups or steps")
        has_action = True
    if not has_action and any(k in doc for k in ("cmd", "steps", "item_groups")):
        has_action = True
    if not has_action and not (isinstance(doc.get("goal"), str) and doc["goal"].strip()):
        raise ValueError("CWE78_CMD_REJECTED: task payload must contain an action or goal")


def _validate_phase0_step_fallback(step: dict[str, Any], idx: int, *, slot: str | None = None) -> None:
    if not isinstance(step, dict):
        raise Phase0MutationForbiddenError(f"PHASE0_MUTATION_FORBIDDEN: step {idx} must be a JSON object")
    _reject_forbidden_step_keys(step, f"Phase 0 step {idx}")
    if step.get("auto_relaunch") is not None and step.get("auto_relaunch") is not False:
        raise Phase0MutationForbiddenError(
            f"PHASE0_MUTATION_FORBIDDEN: auto_relaunch is forbidden in Phase 0 step {idx}"
        )
    nested = _ACTION_CONTAINER_KEYS.intersection(str(k).strip().lower() for k in step.keys())
    if nested:
        raise Phase0MutationForbiddenError(
            f"PHASE0_MUTATION_FORBIDDEN: nested action container key(s) in Phase 0 step {idx}: {sorted(nested)}"
        )
    cmd = str(step.get("cmd") or "").strip().lower()
    if not cmd:
        raise Phase0MutationForbiddenError(f"PHASE0_MUTATION_FORBIDDEN: Phase 0 step {idx} missing 'cmd'")
    allowed_ops = (
        _FALLBACK_READONLY_OPS
        if (slot or "").strip().lower() == "mobile"
        else (_FALLBACK_READONLY_OPS | _FALLBACK_DESKTOP_EXTRA_READONLY_OPS)
    )
    if cmd in _FALLBACK_MUTATING_OPS or cmd not in allowed_ops:
        raise Phase0MutationForbiddenError(
            f"PHASE0_MUTATION_FORBIDDEN: mutating or non-readonly opcode '{cmd}' rejected in step {idx}"
        )
    if cmd in ("swipe", "ui.swipe"):
        try:
            if all(k in step for k in ("x1", "y1", "x2", "y2")):
                dx = _finite_coord_float(step["x2"]) - _finite_coord_float(step["x1"])
                dy = _finite_coord_float(step["y2"]) - _finite_coord_float(step["y1"])
            elif "dx" in step or "dy" in step:
                dx = _finite_coord_float(step.get("dx", 0.0))
                dy = _finite_coord_float(step.get("dy", 0.0))
            else:
                dx = 0.0
                dy = 0.0
            dur_ms = _strict_duration_ms(step.get("duration_ms", 0))
            dist = math.hypot(dx, dy)
        except (TypeError, ValueError, OverflowError) as exc:
            raise Phase0MutationForbiddenError(
                f"PHASE0_MUTATION_FORBIDDEN: Phase 0 scroll swipe step {idx} has invalid coordinates or duration_ms"
            ) from exc
        if not (math.isfinite(dx) and math.isfinite(dy) and math.isfinite(dist)):
            raise Phase0MutationForbiddenError(
                f"PHASE0_MUTATION_FORBIDDEN: Phase 0 scroll swipe step {idx} has non-finite coordinates"
            )
        if dist < MIN_SCROLL_SWIPE_DIST_PX or dur_ms < MIN_SCROLL_SWIPE_DURATION_MS:
            raise Phase0MutationForbiddenError(
                f"PHASE0_MUTATION_FORBIDDEN: swipe step {idx} rejected "
                f"(dist={dist:.1f}px < {MIN_SCROLL_SWIPE_DIST_PX}, duration_ms={dur_ms} < {MIN_SCROLL_SWIPE_DURATION_MS})"
            )


def _is_mutating_rpc_payload(payload: dict[str, Any], *, slot: str | None = "mobile") -> bool:
    if not isinstance(payload, dict):
        return True
    if _ACTION_CONTAINER_KEYS.intersection(str(k).strip().lower() for k in payload.keys()):
        return True
    if _chaos_crypto is not None:
        try:
            _chaos_crypto.validate_phase0_investigate_steps([payload], slot=slot)
            return False
        except _chaos_crypto.ReadOnlyViolationError:
            return True
    try:
        _validate_phase0_step_fallback(payload, 0, slot=slot)
        return False
    except Phase0MutationForbiddenError:
        return True


def _canonical_steps_sha256_fallback(steps_list: list[Any]) -> str:
    canonical = json.dumps(steps_list, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def _canonical_plan_digest_sha256_fallback(approved_items: Any) -> str:
    canonical = json.dumps(
        approved_items if approved_items is not None else [],
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def _node_matches_fallback(node: Any, target: str) -> bool:
    if isinstance(node, str):
        return target in node
    if isinstance(node, dict):
        for key in ("id", "text", "desc", "contentDescription", "content_description", "resource_id"):
            val = node.get(key)
            if val is not None and target in str(val):
                return True
    return False


def _check_empty_bool_precondition(
    pre: dict[str, Any],
    obs: dict[str, Any],
    *,
    pre_key: str,
    bool_key: str,
    len_key: str,
    text_key: str,
    mismatch_code: str,
    expected_summary: dict[str, Any],
) -> tuple[bool, str | None]:
    exp_empty = bool(pre[pre_key])
    expected_summary[bool_key] = exp_empty
    if bool_key in obs:
        if not isinstance(obs[bool_key], bool):
            return False, mismatch_code
        obs_empty = obs[bool_key]
    elif len_key in obs:
        try:
            obs_empty = _require_strict_int(obs[len_key], len_key) == 0
        except ValueError:
            return False, mismatch_code
    elif text_key in obs:
        obs_empty = len(str(obs.get(text_key) or "")) == 0
    else:
        return False, mismatch_code
    if obs_empty != exp_empty:
        return False, mismatch_code
    return True, None


def _evaluate_item_preconditions_fallback(
    preconditions: dict[str, Any] | None,
    observed_state: dict[str, Any] | None,
) -> tuple[bool, str | None, dict[str, Any], dict[str, Any]]:
    pre = dict(preconditions or {})
    obs = dict(observed_state or {})
    if not pre:
        return True, None, {}, obs
    expected_summary: dict[str, Any] = {}
    if "expect_package" in pre:
        exp_pkg = str(pre["expect_package"] or "").strip()
        expected_summary["package"] = exp_pkg
        if str(obs.get("package") or "").strip() != exp_pkg:
            return False, "PRECONDITION_MISMATCH:expect_package", expected_summary, obs
    if "expect_header" in pre:
        exp_hdr = str(pre["expect_header"] or "").strip()
        expected_summary["header"] = exp_hdr
        if str(obs.get("header") or "").strip() != exp_hdr:
            return False, "PRECONDITION_MISMATCH:expect_header", expected_summary, obs
    if "expect_empty_composer" in pre:
        ok, err = _check_empty_bool_precondition(
            pre,
            obs,
            pre_key="expect_empty_composer",
            bool_key="composer_empty",
            len_key="composer_text_len",
            text_key="composer_text",
            mismatch_code="PRECONDITION_MISMATCH:expect_empty_composer",
            expected_summary=expected_summary,
        )
        if not ok:
            return False, err, expected_summary, obs
    if "forbid_unread_drift" in pre and bool(pre["forbid_unread_drift"]):
        expected_summary["unread_badge_delta"] = 0
        if "unread_badge_delta" not in obs and "unread_drift" not in obs:
            return False, "PRECONDITION_MISMATCH:forbid_unread_drift", expected_summary, obs
        try:
            delta = _require_strict_int(obs.get("unread_badge_delta", 0), "unread_badge_delta")
        except ValueError:
            return False, "PRECONDITION_MISMATCH:forbid_unread_drift", expected_summary, obs
        if delta != 0 or bool(obs.get("unread_drift", False)):
            return False, "PRECONDITION_MISMATCH:forbid_unread_drift", expected_summary, obs
    if "expect_node_present" in pre:
        needle = str(pre["expect_node_present"] or "").strip()
        expected_summary["node_present"] = needle
        raw_nodes = obs.get("present_nodes") if "present_nodes" in obs else obs.get("nodes")
        if not needle or not isinstance(raw_nodes, list) or not any(_node_matches_fallback(n, needle) for n in raw_nodes):
            return False, "PRECONDITION_MISMATCH:expect_node_present", expected_summary, obs
    if "expect_node_absent" in pre:
        needle = str(pre["expect_node_absent"] or "").strip()
        expected_summary["node_absent"] = needle
        raw_nodes = obs.get("present_nodes") if "present_nodes" in obs else obs.get("nodes")
        if not needle or not isinstance(raw_nodes, list) or any(_node_matches_fallback(n, needle) for n in raw_nodes):
            return False, "PRECONDITION_MISMATCH:expect_node_absent", expected_summary, obs
    if "expect_window_title" in pre:
        exp_title = str(pre["expect_window_title"] or "").strip()
        expected_summary["window_title"] = exp_title
        if str(obs.get("window_title") or "").strip() != exp_title:
            return False, "PRECONDITION_MISMATCH:expect_window_title", expected_summary, obs
    if "expect_focused_role" in pre:
        exp_role = str(pre["expect_focused_role"] or "").strip()
        expected_summary["focused_role"] = exp_role
        if str(obs.get("focused_role") or "").strip() != exp_role:
            return False, "PRECONDITION_MISMATCH:expect_focused_role", expected_summary, obs
    if "expect_empty_input" in pre:
        ok, err = _check_empty_bool_precondition(
            pre,
            obs,
            pre_key="expect_empty_input",
            bool_key="input_empty",
            len_key="input_text_len",
            text_key="input_text",
            mismatch_code="PRECONDITION_MISMATCH:expect_empty_input",
            expected_summary=expected_summary,
        )
        if not ok:
            return False, err, expected_summary, obs
    if "expect_element_text" in pre:
        exp_txt = str(pre["expect_element_text"] or "").strip()
        expected_summary["element_text"] = exp_txt
        if str(obs.get("element_text") or "").strip() != exp_txt:
            return False, "PRECONDITION_MISMATCH:expect_element_text", expected_summary, obs
    return True, None, expected_summary, obs


def _lease_err_code(msg: str) -> str:
    if "PHASE0_MUTATION_FORBIDDEN" in msg:
        return "PHASE0_MUTATION_FORBIDDEN"
    if "CWE78_CMD_REJECTED" in msg:
        return "CWE78_CMD_REJECTED"
    if "SLOT_CMD_FORBIDDEN" in msg:
        return "SLOT_CMD_FORBIDDEN"
    if "MISSING_FIELD" in msg:
        return "MISSING_FIELD"
    if "STEPS_DIGEST_MISMATCH" in msg or "PAYLOAD_INVALID" in msg:
        return "STEPS_DIGEST_MISMATCH"
    if "PLAN_DIGEST_MISMATCH" in msg:
        return "PLAN_DIGEST_MISMATCH"
    return "UNLEASED_MUTATION_FORBIDDEN"


def _release_registered_lease(
    reg: tuple[CampaignLeaseLedger, str, str, str, int, int] | None,
    result: Any = None,
    *,
    pre_dispatch_failure: bool = False,
) -> None:
    if reg is None:
        return
    ledger, cid, dev_id, sid, wave_idx, max_waves = reg
    if pre_dispatch_failure or (
        isinstance(result, dict)
        and not result.get("ok", True)
        and result.get("error") in (PHONE_DISCONNECTED_MSG, DESKTOP_DISCONNECTED_MSG)
    ):
        ledger.release_session_on_pre_dispatch_failure(
            cid,
            device_id=dev_id,
            session_id=sid,
            wave_index=wave_idx,
        )
        return
    complete = isinstance(result, dict) and result.get("campaign_complete") is True
    ledger.release_session_if_terminal(
        cid,
        device_id=dev_id,
        session_id=sid,
        wave_index=wave_idx,
        max_waves=max_waves,
        campaign_complete=complete,
    )


def _campaign_error_response(
    exc: Exception,
    *,
    error_prefix: str = "",
    prefer_exc_code: bool = False,
) -> tuple[int, str, dict[str, Any]]:
    msg = str(exc)
    if isinstance(exc, CampaignLedgerFullError):
        return 503, "Service Unavailable", {"ok": False, "error_code": "CAMPAIGN_LEDGER_FULL", "error": msg}
    if isinstance(exc, CampaignBudgetConflictError):
        return 409, "Conflict", {"ok": False, "error_code": "APPROVAL_BUDGET_EXCEEDED", "error": msg}
    err_code = getattr(exc, "code", _lease_err_code(msg)) if prefer_exc_code else _lease_err_code(msg)
    return 403, "Forbidden", {"ok": False, "error_code": err_code, "error": f"{error_prefix}{msg}"}


def _verify_plaintext_rpc_step_digest(
    payload: dict[str, Any],
    lease_obj: dict[str, Any],
    ledger_rec: dict[str, Any] | None = None,
) -> None:
    """Bind plaintext /rpc payload to campaign_lease.steps_sha256 (or pre-verified approved_step_digests)."""
    lease_steps_sha = str(lease_obj.get("steps_sha256") or "").strip().lower()
    if not _HEX64_RE.fullmatch(lease_steps_sha):
        raise ValueError("STEPS_DIGEST_MISMATCH: /rpc campaign_lease requires 64-hex steps_sha256")
    rpc_step = {
        k: v
        for k, v in payload.items()
        if k not in ("campaign_lease", "target_nickname", "session_id", "timeout_ms", "phase", "contains_mutations")
    }
    single_sha = (
        _chaos_crypto.compute_steps_sha256([rpc_step])
        if _chaos_crypto is not None
        else _canonical_steps_sha256_fallback([rpc_step])
    )
    if _safe_digest_equal(lease_steps_sha, single_sha):
        return
    approved_digests = (ledger_rec or {}).get("approved_step_digests")
    if isinstance(approved_digests, set):
        step_sha = hashlib.sha256(
            json.dumps(rpc_step, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        ).hexdigest()
        if step_sha in approved_digests:
            return
    raise ValueError("STEPS_DIGEST_MISMATCH: /rpc payload does not match campaign_lease.steps_sha256")


def _validate_plaintext_container_keys(doc: dict[str, Any], label: str, *, require_list_steps: bool = False) -> None:
    seen_containers: list[str] = []
    for k, v in doc.items():
        ks = str(k)
        kn = ks.strip().lower()
        if kn not in _ACTION_CONTAINER_KEYS:
            continue
        if kn == "waves":
            if v is None:
                raise ValueError(f"PAYLOAD_INVALID: 'waves' cannot be null on {label}.")
            raise ValueError(
                f"PAYLOAD_INVALID: Unsupported 'waves' container on {label}. Use item_groups[] or per-wave envelopes."
            )
        if ks != kn:
            raise ValueError(f"PAYLOAD_INVALID: Non-canonical container key {ks!r} on {label}.")
        seen_containers.append(kn)
        if kn == "item_groups" and not isinstance(v, list):
            raise ValueError("PAYLOAD_INVALID: 'item_groups' must be a JSON array.")
        if kn == "steps" and require_list_steps and not isinstance(v, list):
            raise ValueError("PAYLOAD_INVALID: 'steps' must be a JSON array.")
    has_cmd = any(str(k).strip().lower() == "cmd" for k in doc.keys())
    if len(seen_containers) > 1 and not has_cmd:
        raise ValueError(f"PAYLOAD_INVALID: {label} cannot mix container key(s) {seen_containers}.")
    if has_cmd and seen_containers:
        raise ValueError(
            f"PAYLOAD_INVALID: {label} cannot mix 'cmd' with container key(s) {seen_containers}."
        )


def _reject_nested_containers_in_doc(doc: dict[str, Any], label: str = "payload") -> None:
    def _chk_val(val: Any, v_label: str, depth: int = 0) -> None:
        if depth > 16:
            raise ValueError(f"PAYLOAD_INVALID: excessive nesting depth in {v_label}")
        if isinstance(val, dict):
            nested = _ACTION_CONTAINER_KEYS.intersection(str(k).strip().lower() for k in val.keys())
            if nested:
                raise ValueError(
                    f"PAYLOAD_INVALID: nested action container key(s) forbidden in {v_label}: {sorted(nested)}"
                )
            for dk, dv in val.items():
                if isinstance(dv, (dict, list)):
                    _chk_val(dv, f"{v_label}.{dk}", depth + 1)
        elif isinstance(val, list):
            for idx, item in enumerate(val):
                if isinstance(item, (dict, list)):
                    _chk_val(item, f"{v_label}[{idx}]", depth + 1)

    def _chk_groups(groups: Any, g_label: str) -> None:
        if isinstance(groups, list):
            for g_idx, grp in enumerate(groups):
                if isinstance(grp, dict):
                    bad_grp = {"item_groups", "waves"}.intersection(
                        str(k).strip().lower() for k in grp.keys()
                    )
                    if bad_grp:
                        raise ValueError(
                            f"PAYLOAD_INVALID: nested action container key(s) forbidden in {g_label}[{g_idx}]: {sorted(bad_grp)}"
                        )
                    for gk, gv in grp.items():
                        gkn = str(gk).strip().lower()
                        if gkn == "steps" and isinstance(gv, list):
                            for s_idx, step in enumerate(gv):
                                _chk_val(step, f"{g_label}[{g_idx}].steps[{s_idx}]")
                        elif gkn == "recovery_nav" and isinstance(gv, list):
                            for r_idx, rstep in enumerate(gv):
                                _chk_val(rstep, f"{g_label}[{g_idx}].recovery_nav[{r_idx}]")

    for tk, tv in doc.items():
        tkn = str(tk).strip().lower()
        if tkn == "steps" and isinstance(tv, list):
            for idx, step in enumerate(tv):
                _chk_val(step, f"{label}.steps[{idx}]")
        elif tkn == "item_groups" and isinstance(tv, list):
            _chk_groups(tv, f"{label}.item_groups")
        elif tkn == "waves" and isinstance(tv, list):
            for w_idx, w in enumerate(tv):
                if isinstance(w, dict):
                    if any(str(k).strip().lower() == "waves" for k in w.keys()):
                        raise ValueError(
                            f"PAYLOAD_INVALID: nested action container key(s) forbidden in {label}.waves[{w_idx}]: ['waves']"
                        )
                    for wk, wv in w.items():
                        wkn = str(wk).strip().lower()
                        if wkn == "steps" and isinstance(wv, list):
                            for s_idx, step in enumerate(wv):
                                _chk_val(step, f"{label}.waves[{w_idx}].steps[{s_idx}]")
                        elif wkn == "scroll_steps" and isinstance(wv, list):
                            for s_idx, step in enumerate(wv):
                                _chk_val(step, f"{label}.waves[{w_idx}].scroll_steps[{s_idx}]")
                        elif wkn == "item_groups" and isinstance(wv, list):
                            _chk_groups(wv, f"{label}.waves[{w_idx}].item_groups")


def _verify_plaintext_lease_digests(
    doc: dict[str, Any],
    lease_obj: dict[str, Any],
) -> None:
    """Verify steps_sha256 (and plan_digest_sha256 when approved_items given) on plaintext /batch or Drive tasks."""
    _validate_plaintext_container_keys(doc, "task payload")
    containers = [k for k in ("steps", "item_groups", "waves") if k in doc]
    if len(containers) > 1 or ("cmd" in doc and containers):
        mixed = ["cmd", *containers] if "cmd" in doc else containers
        raise ValueError(f"STEPS_DIGEST_MISMATCH: payload cannot mix action containers {mixed}")
    if _chaos_crypto is not None:
        if any(k in doc for k in ("cmd", "steps", "item_groups", "waves")):
            _chaos_crypto.validate_task_commands_v3(doc, "mobile")
        elif not (isinstance(doc.get("goal"), str) and doc["goal"].strip()):
            raise ValueError("CWE78_CMD_REJECTED: task payload must contain an action or goal")
    else:
        _fallback_validate_mobile_task(doc)
    _reject_nested_containers_in_doc(doc, "task payload")

    lease_steps_sha = str(lease_obj.get("steps_sha256") or "").strip().lower()
    if not _HEX64_RE.fullmatch(lease_steps_sha):
        raise ValueError("STEPS_DIGEST_MISMATCH: campaign_lease requires 64-hex steps_sha256")
    if isinstance(doc.get("item_groups"), list):
        if not doc["item_groups"]:
            raise ValueError("PAYLOAD_INVALID: 'item_groups' must be a non-empty JSON array")
        actual_steps_sha = (
            _chaos_crypto.compute_steps_sha256({"item_groups": doc["item_groups"]})
            if _chaos_crypto is not None
            else _canonical_steps_sha256_fallback(doc["item_groups"])
        )
        if not _safe_digest_equal(lease_steps_sha, actual_steps_sha):
            raise ValueError("STEPS_DIGEST_MISMATCH: item_groups digest does not match campaign_lease.steps_sha256")
    elif isinstance(doc.get("waves"), list):
        actual_steps_sha = (
            _chaos_crypto.compute_steps_sha256({"waves": doc["waves"]})
            if _chaos_crypto is not None
            else _canonical_steps_sha256_fallback(doc["waves"])
        )
        if not _safe_digest_equal(lease_steps_sha, actual_steps_sha):
            raise ValueError("STEPS_DIGEST_MISMATCH: waves digest does not match campaign_lease.steps_sha256")
    elif isinstance(doc.get("steps"), list):
        actual_steps_sha = (
            _chaos_crypto.compute_steps_sha256({"steps": doc["steps"]})
            if _chaos_crypto is not None
            else _canonical_steps_sha256_fallback(doc["steps"])
        )
        if not _safe_digest_equal(lease_steps_sha, actual_steps_sha):
            raise ValueError("STEPS_DIGEST_MISMATCH: steps digest does not match campaign_lease.steps_sha256")
    elif isinstance(doc.get("cmd"), str) and doc["cmd"].strip():
        single_step = {
            k: v
            for k, v in doc.items()
            if k not in ("campaign_lease", "approved_items", "target_nickname", "session_id", "timeout_ms", "phase", "contains_mutations")
        }
        actual_steps_sha = (
            _chaos_crypto.compute_steps_sha256([single_step])
            if _chaos_crypto is not None
            else _canonical_steps_sha256_fallback([single_step])
        )
        if not _safe_digest_equal(lease_steps_sha, actual_steps_sha):
            raise ValueError("STEPS_DIGEST_MISMATCH: cmd digest does not match campaign_lease.steps_sha256")
    if "approved_items" in doc:
        approved_items = doc.get("approved_items")
        if approved_items is None:
            approved_items = doc.get("waves") or doc.get("item_groups") or doc.get("steps") or []
        pdig = str(lease_obj.get("plan_digest_sha256") or "").strip().lower()
        if not _HEX64_RE.fullmatch(pdig):
            raise ValueError("PLAN_DIGEST_MISMATCH: campaign_lease requires 64-hex plan_digest_sha256")
        actual_pdig = (
            _chaos_crypto.compute_plan_digest_sha256(approved_items)
            if _chaos_crypto is not None
            else _canonical_plan_digest_sha256_fallback(approved_items)
        )
        if not _safe_digest_equal(pdig, actual_pdig):
            raise ValueError("PLAN_DIGEST_MISMATCH: approved_items digest does not match campaign_lease.plan_digest_sha256")


def _reject_forbidden_step_keys(obj: Any, label: str = "payload", *, _depth: int = 0) -> None:
    if _depth > 16:
        raise Phase0MutationForbiddenError(f"PHASE0_MUTATION_FORBIDDEN: excessive nesting in {label}")
    if isinstance(obj, dict):
        bad = _FORBIDDEN_PAYLOAD_KEYS.intersection(str(k).strip().lower() for k in obj.keys())
        if bad:
            raise Phase0MutationForbiddenError(
                f"PHASE0_MUTATION_FORBIDDEN: forbidden key(s) in {label}: {sorted(bad)}"
            )
        for k, v in obj.items():
            if isinstance(v, (dict, list)):
                _reject_forbidden_step_keys(v, f"{label}.{k}", _depth=_depth + 1)
    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            if isinstance(item, (dict, list)):
                _reject_forbidden_step_keys(item, f"{label}[{idx}]", _depth=_depth + 1)


def _resolve_envelope_session_id(outer: dict[str, Any], env_v2: dict[str, Any]) -> str:
    outer_sid = str(outer.get("session_id") or "").strip()
    inner_sid = str(env_v2.get("session_id") or "").strip()
    if outer_sid and not inner_sid and outer is not env_v2:
        raise ValueError("Unsigned outer session_id forbidden when envelope session_id is empty")
    if outer_sid and inner_sid and outer_sid != inner_sid:
        raise ValueError("Conflicting outer and envelope session_id")
    return inner_sid or outer_sid


def _validate_timeout_ms_s(raw: Any) -> float:
    if isinstance(raw, bool) or not isinstance(raw, (int, float)):
        raise ValueError("Invalid timeout_ms")
    try:
        ms = float(raw)
    except (TypeError, ValueError, OverflowError) as exc:
        raise ValueError("Invalid timeout_ms") from exc
    if not math.isfinite(ms) or ms <= 0:
        raise ValueError("Invalid timeout_ms")
    return ms / 1000.0


def _extract_timeout_key_s(doc: dict[str, Any], label: str) -> float | None:
    has_tm = "timeout_ms" in doc
    has_btm = "batch_timeout_ms" in doc
    if not has_tm and not has_btm:
        return None
    tm_s = _validate_timeout_ms_s(doc["timeout_ms"]) if has_tm else None
    btm_s = _validate_timeout_ms_s(doc["batch_timeout_ms"]) if has_btm else None
    if tm_s is not None and btm_s is not None and abs(tm_s - btm_s) > 1e-6:
        raise ValueError(f"Conflicting timeout_ms and batch_timeout_ms in {label}")
    return btm_s if btm_s is not None else tm_s


def _parse_blind_batch_timeout_s(
    outer: dict[str, Any],
    env_v2: dict[str, Any],
    *,
    default_s: float = 30.0,
    max_s: float = MAX_BLIND_BATCH_TIMEOUT_S,
) -> float:
    outer_s = _extract_timeout_key_s(outer, "outer") if outer is not env_v2 else None
    inner_s = _extract_timeout_key_s(env_v2, "envelope")
    if outer_s is None and inner_s is None:
        return min(max_s, max(1.0, float(default_s)))
    if outer_s is not None and inner_s is not None and abs(outer_s - inner_s) > 1e-6:
        raise ValueError("Conflicting outer and envelope timeout_ms")
    chosen_s = inner_s if inner_s is not None else outer_s
    assert chosen_s is not None
    return min(max_s, max(1.0, chosen_s))


def _safe_steps_executed(slot_res: dict[str, Any], default: int) -> int:
    raw = slot_res.get("steps_executed")
    if isinstance(raw, int) and not isinstance(raw, bool) and raw >= 0:
        return raw
    return default


def _verify_goal_lease_binding(goal: str, lease_obj: dict[str, Any]) -> None:
    lease_steps_sha = str(lease_obj.get("steps_sha256") or "").strip().lower()
    if not _HEX64_RE.fullmatch(lease_steps_sha):
        raise ValueError("STEPS_DIGEST_MISMATCH: /goal campaign_lease requires 64-hex steps_sha256")
    goal_step = [{"cmd": "goal", "goal": goal}]
    expected_sha = (
        _chaos_crypto.compute_steps_sha256(goal_step)
        if _chaos_crypto is not None
        else _canonical_steps_sha256_fallback(goal_step)
    )
    if not _safe_digest_equal(lease_steps_sha, expected_sha):
        raise ValueError("STEPS_DIGEST_MISMATCH: /goal text does not match campaign_lease.steps_sha256")


def _reject_mixed_envelope_fields(outer: dict[str, Any], env_v2: dict[str, Any]) -> None:
    """Reject plaintext command/forbidden keys mixed inside or alongside a ChaosEnvelope v2/v3 payload."""
    bad_inner = _DIRECT_ENVELOPE_DISALLOWED_KEYS.intersection(
        str(k).strip().lower() for k in env_v2.keys()
    )
    if bad_inner:
        raise ValueError(
            f"ChaosEnvelope cannot contain plaintext action/forbidden key(s): {sorted(bad_inner)}"
        )
    if outer is not env_v2:
        bad_outer = _DIRECT_ENVELOPE_DISALLOWED_KEYS.intersection(
            str(k).strip().lower() for k in outer.keys()
        )
        if bad_outer:
            raise ValueError(
                f"Envelope wrapper cannot mix plaintext action/forbidden key(s): {sorted(bad_outer)}"
            )
    inner_norm = {str(k).strip().lower() for k in env_v2.keys()}
    outer_norm = {str(k).strip().lower() for k in outer.keys()} if outer is not env_v2 else set()
    if not is_chaos_envelope_v3(env_v2):
        if "campaign_lease" in inner_norm or "phase" in inner_norm:
            raise ValueError("ChaosEnvelope v2 cannot carry campaign_lease or phase")
        if "campaign_lease" in outer_norm or "phase" in outer_norm:
            raise ValueError("ChaosEnvelope v2 wrapper cannot carry campaign_lease or phase")
    elif "campaign_lease" in outer_norm:
        raise ValueError("ChaosEnvelope v3 wrapper cannot carry unsigned outer campaign_lease")


def _normalize_unique_wrapper_keys(doc: dict[str, Any], label: str) -> dict[str, Any]:
    checked = {
        "chaos_envelope_v2",
        "chaos_envelope_v3",
        "target_slot",
        "target_nickname",
        "target_device_id",
        "phase",
        "timeout_ms",
        "batch_timeout_ms",
        "session_id",
        "contains_mutations",
        "campaign_lease",
    }
    out: dict[str, Any] = {}
    for k, v in doc.items():
        ks = str(k)
        kn = ks.strip().lower()
        if kn in out:
            if kn in checked:
                raise ValueError(f"Duplicate normalized key {kn!r} in {label}")
            continue
        out[kn] = v
    return out


def _validate_envelope_wrapper_consistency(outer: dict[str, Any], env: dict[str, Any]) -> None:
    """Reject dual v2+v3 envelope wrappers, duplicate normalized keys, and conflicting target_slot or phase."""
    outer_by_norm = _normalize_unique_wrapper_keys(outer, "envelope wrapper")
    env_by_norm = _normalize_unique_wrapper_keys(env, "envelope")
    if outer_by_norm.get("chaos_envelope_v2") is not None and outer_by_norm.get("chaos_envelope_v3") is not None:
        raise ValueError("Cannot supply both chaos_envelope_v2 and chaos_envelope_v3")
    if outer is not env:
        if "target_slot" in outer_by_norm and outer_by_norm["target_slot"] is not None:
            raw_outer_slot = outer_by_norm["target_slot"]
            if not isinstance(raw_outer_slot, str):
                raise ValueError("Conflicting outer and envelope target_slot")
            if raw_outer_slot.strip().lower() != _resolve_envelope_target_slot(env):
                raise ValueError("Conflicting outer and envelope target_slot")
        if (
            "phase" in outer_by_norm
            and outer_by_norm["phase"] is not None
            and "phase" in env_by_norm
            and env_by_norm["phase"] is not None
        ):
            if str(outer_by_norm["phase"]).strip().upper() != str(env_by_norm["phase"]).strip().upper():
                raise ValueError("Conflicting outer and envelope phase")


def _check_investigate_envelope_guard(outer: dict[str, Any], env: dict[str, Any], phase: str) -> None:
    if phase != "INVESTIGATE":
        return
    try:
        has_mut = _opt_strict_bool(outer, "contains_mutations", False) or _opt_strict_bool(
            env, "contains_mutations", False
        )
    except ValueError as exc:
        raise Phase0MutationForbiddenError(f"PHASE0_MUTATION_FORBIDDEN: {exc}") from exc
    if has_mut:
        raise Phase0MutationForbiddenError(
            "PHASE0_MUTATION_FORBIDDEN: INVESTIGATE envelope flagged contains_mutations"
        )
    if outer.get("campaign_lease") is not None or env.get("campaign_lease") is not None:
        raise Phase0MutationForbiddenError(
            "PHASE0_MUTATION_FORBIDDEN: INVESTIGATE cannot attach campaign_lease"
        )


def _validate_phase0_relay_payload(
    payload: dict[str, Any],
    *,
    slot: str | None = "mobile",
    allow_goal: bool = False,
) -> None:
    try:
        if _opt_strict_bool(payload, "contains_mutations", False):
            raise Phase0MutationForbiddenError("PHASE0_MUTATION_FORBIDDEN: contains_mutations=True rejected in INVESTIGATE")
    except ValueError as exc:
        raise Phase0MutationForbiddenError(f"PHASE0_MUTATION_FORBIDDEN: {exc}") from exc
    if payload.get("campaign_lease") is not None:
        raise Phase0MutationForbiddenError("PHASE0_MUTATION_FORBIDDEN: INVESTIGATE cannot attach campaign_lease")
    _reject_forbidden_step_keys(payload, "Phase 0 payload")
    env_v2 = extract_chaos_envelope_v2(payload)
    if env_v2 is not None:
        _reject_forbidden_step_keys(env_v2, "Phase 0 envelope")
        try:
            if _opt_strict_bool(env_v2, "contains_mutations", False):
                raise Phase0MutationForbiddenError("PHASE0_MUTATION_FORBIDDEN: INVESTIGATE envelope flagged contains_mutations")
        except ValueError as exc:
            raise Phase0MutationForbiddenError(f"PHASE0_MUTATION_FORBIDDEN: {exc}") from exc
        if env_v2.get("campaign_lease") is not None:
            raise Phase0MutationForbiddenError("PHASE0_MUTATION_FORBIDDEN: INVESTIGATE cannot attach campaign_lease")
        env_norm_keys = {str(k).strip().lower() for k in env_v2.keys()}
        if "item_groups" in env_norm_keys:
            raise Phase0MutationForbiddenError("PHASE0_MUTATION_FORBIDDEN: item_groups[] rejected in INVESTIGATE")
        if "waves" in env_norm_keys:
            raise Phase0MutationForbiddenError("PHASE0_MUTATION_FORBIDDEN: waves[] rejected in INVESTIGATE")
    payload_norm_keys = {str(k).strip().lower() for k in payload.keys()}
    if "item_groups" in payload_norm_keys:
        raise Phase0MutationForbiddenError("PHASE0_MUTATION_FORBIDDEN: item_groups[] rejected in INVESTIGATE")
    if "waves" in payload_norm_keys:
        raise Phase0MutationForbiddenError("PHASE0_MUTATION_FORBIDDEN: waves[] rejected in INVESTIGATE")
    if "cmd" in payload_norm_keys and "steps" in payload_norm_keys:
        raise Phase0MutationForbiddenError("PHASE0_MUTATION_FORBIDDEN: cannot mix 'cmd' and 'steps' in INVESTIGATE")
    if _chaos_crypto is not None:
        if payload_norm_keys.intersection({"cmd", "steps", "item_groups", "waves"}):
            try:
                _reject_nested_containers_in_doc(payload, "Phase 0 payload")
                _chaos_crypto.validate_phase0_investigate_steps(payload, slot=slot)
            except (_chaos_crypto.ReadOnlyViolationError, ValueError) as exc:
                raise Phase0MutationForbiddenError(str(exc)) from exc
            return
        if env_v2 is not None or (allow_goal and isinstance(payload.get("goal"), str) and payload["goal"].strip()):
            return
        raise Phase0MutationForbiddenError("PHASE0_MUTATION_FORBIDDEN: INVESTIGATE requires at least one read-only step")
    if not payload_norm_keys.intersection({"cmd", "steps"}):
        if env_v2 is not None or (allow_goal and isinstance(payload.get("goal"), str) and payload["goal"].strip()):
            return
    extracted: list[Any] = []
    if "cmd" in payload:
        extracted.append(payload)
    if "steps" in payload:
        if not isinstance(payload["steps"], list):
            raise Phase0MutationForbiddenError("PHASE0_MUTATION_FORBIDDEN: 'steps' must be a JSON array")
        extracted.extend(payload["steps"])
    if not extracted:
        raise Phase0MutationForbiddenError("PHASE0_MUTATION_FORBIDDEN: INVESTIGATE requires at least one read-only step")
    for idx, step in enumerate(extracted):
        _validate_phase0_step_fallback(step, idx, slot=slot)


class RelayState:
    bg_display_active: bool = False
    last_phone_activity: float = 0.0
    last_desktop_activity: float = 0.0
    active_runs: int = 0
    idle_bg_timeout_s: float = 90.0

    def __init__(
        self,
        secret_hex: str,
        *,
        devices_state_path: str | Path | None = None,
        load_persisted_state: bool = False,
        clock_ms: Callable[[], int] | None = None,
        access_audit_path: str | Path | None = None,
        minimal_healthz: bool = False,
    ) -> None:
        self.secret = secret_hex
        self.minimal_healthz: bool = bool(minimal_healthz)
        self.phone_writer: asyncio.StreamWriter | None = None
        self.desktop_writer: asyncio.StreamWriter | None = None
        self.phone_meta: dict[str, Any] | None = None
        self.pending: dict[str, asyncio.Future[dict[str, Any]]] = {}
        self._pending_owners: dict[str, tuple[Any, ...]] = {}
        self._pending_heartbeats: dict[str, int] = {}
        self.write_lock = asyncio.Lock()
        self._writer_locks: weakref.WeakKeyDictionary[asyncio.StreamWriter, asyncio.Lock] = (
            weakref.WeakKeyDictionary()
        )
        self.task_lock = asyncio.Lock()
        self.desktop_task_lock = asyncio.Lock()
        self.mobile_writers: dict[str, asyncio.StreamWriter] = {}
        self.mobile_sessions: dict[str, dict[str, Any]] = {}
        self._mobile_disconnect_epoch: dict[str, int] = {}
        self.bg_display_active: bool = False
        self.last_phone_activity: float = 0.0
        self.last_desktop_activity: float = 0.0
        self.active_runs: int = 0
        self.idle_bg_timeout_s: float = float(os.environ.get("CHAOS_IDLE_BG_TIMEOUT_S", "90"))
        self.desktop_heartbeat_ttl_ms: int = int(
            os.environ.get("CHAOS_DESKTOP_HEARTBEAT_TTL_MS", str(DESKTOP_HEARTBEAT_TTL_MS))
        )
        self.mobile_ws_ping_interval_s: float = _parse_positive_finite_float_env(
            "CHAOS_MOBILE_WS_PING_INTERVAL_S", MOBILE_WS_PING_INTERVAL_S, min_val=0.05, max_val=3600.0
        )
        self.mobile_ws_stale_timeout_s: float = max(
            self.mobile_ws_ping_interval_s + 0.05,
            _parse_positive_finite_float_env(
                "CHAOS_MOBILE_WS_STALE_TIMEOUT_S", MOBILE_WS_STALE_TIMEOUT_S, min_val=0.10, max_val=7200.0
            ),
        )
        self.desktop_ws_ping_interval_s: float = _parse_positive_finite_float_env(
            "CHAOS_DESKTOP_WS_PING_INTERVAL_S", DESKTOP_WS_PING_INTERVAL_S, min_val=0.05, max_val=3600.0
        )
        self.desktop_ws_stale_timeout_s: float = max(
            self.desktop_ws_ping_interval_s + 0.05,
            _parse_positive_finite_float_env(
                "CHAOS_DESKTOP_WS_STALE_TIMEOUT_S", DESKTOP_WS_STALE_TIMEOUT_S, min_val=0.10, max_val=7200.0
            ),
        )
        self._stream_host_locks: dict[str, asyncio.Lock] = {}
        self.campaign_ledger = CampaignLeaseLedger()
        self.passthrough_campaign_ledger = CampaignLeaseLedger()
        self._takeover_epoch: int = 1
        self._bg_tasks: set[asyncio.Task[Any]] = set()
        self._active_client_tasks: set[asyncio.Task[Any]] = set()
        self._state_save_futures: set[asyncio.Future[Any]] = set()
        self._shutting_down: bool = False
        self._rejected_drive_files: dict[str, None] = {}
        self._state_save_lock = threading.Lock()
        self._state_seq_lock = threading.Lock()
        self._state_save_async_lock = asyncio.Lock()
        self._drive_sync_lock = asyncio.Lock()
        self._drive_sync_dirty = False
        self._drive_sync_task: asyncio.Task[Any] | None = None
        self._state_save_seq: int = 0
        self._state_written_seq: int = 0
        self._disconnect_epoch: dict[str, int] = {"mobile": 0, "desktop": 0}
        self._drive_client = DriveOAuthClient()
        self._active_connections: int = 0
        self._active_general_connections: int = 0
        self._active_authed_ws: int = 0
        self._active_reserved_preauth_ws: int = 0
        self._max_connections: int = _max_active_connections()
        self._clock_ms: Callable[[], int] = clock_ms or (lambda: int(round(time.time() * 1000)))
        self.devices_state_path: Path = (
            Path(devices_state_path) if devices_state_path is not None else _default_devices_state_path()
        )
        self.receipt_journal = _RelayReceiptJournal(
            (self.devices_state_path.parent / "relay_lease_receipts.jsonl")
            if devices_state_path is not None and not os.environ.get("CHAOS_RELAY_RECEIPT_JOURNAL", "").strip()
            else None
        )
        self._ephemeral_audit_dir: tempfile.TemporaryDirectory[str] | None = None
        if access_audit_path is not None:
            self.access_audit_path: Path | None = Path(access_audit_path)
        elif devices_state_path is not None:
            self.access_audit_path = Path(devices_state_path).parent / "access.jsonl"
        elif not load_persisted_state:
            self._ephemeral_audit_dir = tempfile.TemporaryDirectory(prefix="chaos-relay-audit-")
            self.access_audit_path = Path(self._ephemeral_audit_dir.name) / "access.jsonl"
        else:
            self.access_audit_path = None

        default_mobile_nick = os.environ.get("CHAOS_DEFAULT_MOBILE_NICKNAME", "phone").strip().lower()
        if not DEVICE_NICKNAME_RE.fullmatch(default_mobile_nick):
            default_mobile_nick = "phone"

        self.devices: dict[str, dict[str, Any]] = {
            "mobile": {
                "slot": "mobile",
                "nickname": default_mobile_nick,
                "platform": "android",
                "enrolled": True,
                "last_seen_ms": 0,
                "disconnected_by_user": False,
                "device_id": "",
                "capabilities": list(DEFAULT_MOBILE_CAPABILITIES),
                "renamed_on_server": False,
            },
            "desktop": {
                "slot": "desktop",
                "nickname": "",
                "platform": "",
                "enrolled": False,
                "last_seen_ms": 0,
                "disconnected_by_user": False,
                "device_id": "",
                "capabilities": [],
                "renamed_on_server": False,
            },
        }
        self.fleet_peers: dict[str, dict[str, Any]] = {}
        self.fleet_writers: dict[str, asyncio.StreamWriter] = {}
        self.fleet_writer_identities: dict[str, dict[str, Any]] = {}
        self.fleet_connections: dict[str, dict[str, Any]] = {}
        self.stream_sessions: dict[str, dict[str, Any]] = {}
        self._consumed_enrollment_nonces: dict[str, int] = {}
        self._consumed_stream_env_nonces: dict[str, int] = {}

        should_load = (
            load_persisted_state
            or devices_state_path is not None
            or bool(os.environ.get("CHAOS_DEVICES_STATE_FILE", "").strip())
        )
        if should_load:
            self._load_devices_state()
        self.seed_named_mobile_devices_from_env()

    def now_ms(self) -> int:
        return int(self._clock_ms())

    def set_clock_ms(self, fn: Callable[[], int]) -> None:
        self._clock_ms = fn

    def primary_mobile_nickname(self) -> str:
        raw = str(self.devices["mobile"].get("nickname") or "phone").strip().lower()
        return raw if DEVICE_NICKNAME_RE.fullmatch(raw) else "phone"

    def _active_mobile_writer_map(self) -> dict[str, asyncio.StreamWriter]:
        active: dict[str, asyncio.StreamWriter] = {}
        seen_writers: set[int] = set()
        for nick, w in self.mobile_writers.items():
            if w is None or (hasattr(w, "is_closing") and w.is_closing()):
                continue
            sess = self.mobile_sessions.get(nick)
            if isinstance(sess, dict) and sess.get("disconnected_by_user", False):
                continue
            active[nick] = w
            seen_writers.add(id(w))
        if (
            self.phone_writer is not None
            and not (hasattr(self.phone_writer, "is_closing") and self.phone_writer.is_closing())
            and not self.devices["mobile"].get("disconnected_by_user", False)
            and id(self.phone_writer) not in seen_writers
        ):
            active[self.primary_mobile_nickname()] = self.phone_writer
        return active

    def _ensure_mobile_session(self, nick: str, *, primary: bool = False) -> dict[str, Any]:
        norm_nick = _normalize_mobile_nickname(nick, fallback=self.primary_mobile_nickname())
        sess = self.mobile_sessions.get(norm_nick)
        if sess is None:
            now_ms = self.now_ms()
            sess = {
                "nickname": norm_nick,
                "device_id": "",
                "subslot_device_id": "",
                "device_spki_sha256": "",
                "platform": "android",
                "device_profile": "",
                "online": False,
                "disconnected_by_user": False,
                "bg_display_active": False,
                "last_activity": 0.0,
                "connected_at_ms": now_ms,
                "last_seen_ms": 0,
                "disconnect_epoch": int(self._mobile_disconnect_epoch.get(norm_nick, 0) or 0),
                "takeover_epoch": 1,
                "task_lock": self.task_lock if primary else asyncio.Lock(),
                "active_runs": 0,
                "renamed_on_server": False,
            }
            self.mobile_sessions[norm_nick] = sess
        elif primary:
            sess["task_lock"] = self.task_lock
        return sess

    def _nickname_for_mobile_writer(self, writer: asyncio.StreamWriter, fallback: str = "") -> str:
        for nick, w in self.mobile_writers.items():
            if w is writer:
                return nick
        if self.phone_writer is writer:
            return self.primary_mobile_nickname()
        return _normalize_mobile_nickname(fallback, fallback=self.primary_mobile_nickname())

    def resolve_mobile_target(
        self,
        *,
        target_nickname: str | None = None,
        target_device_id: str | None = None,
    ) -> tuple[str | None, asyncio.StreamWriter | None, dict[str, Any] | None, str | None, str | None, int]:
        online_map = self._active_mobile_writer_map()
        req_nick = str(target_nickname or "").strip().lower()
        req_dev_id = str(target_device_id or "").strip()

        if req_dev_id and req_dev_id.lower() == "mobile" and not req_nick:
            req_dev_id = ""
        elif req_dev_id and req_dev_id.lower().startswith("mobile:") and not req_nick:
            req_nick = req_dev_id.split(":", 1)[1].strip().lower()
            req_dev_id = ""

        if req_nick:
            if req_nick in online_map:
                w = online_map[req_nick]
                sess = self.mobile_sessions.get(req_nick)
                return req_nick, w, sess, None, None, 200
            if req_nick in self.mobile_sessions:
                return (
                    req_nick,
                    None,
                    self.mobile_sessions[req_nick],
                    "TARGET_DEVICE_OFFLINE",
                    f"Target mobile device '{req_nick}' is offline or disconnected",
                    503,
                )
            if req_nick == self.primary_mobile_nickname():
                return (
                    req_nick,
                    None,
                    None,
                    "TARGET_DEVICE_OFFLINE",
                    PHONE_DISCONNECTED_MSG,
                    503,
                )
            return (
                req_nick,
                None,
                None,
                "UNKNOWN_DEVICE_TARGET",
                f"Unknown mobile device target '{req_nick}'",
                404,
            )

        if req_dev_id:
            for nick, sess in self.mobile_sessions.items():
                if (
                    str(sess.get("device_id") or "") == req_dev_id
                    or (sess.get("subslot_device_id") and str(sess.get("subslot_device_id") or "") == req_dev_id)
                ):
                    if nick in online_map:
                        return nick, online_map[nick], sess, None, None, 200
                    return (
                        nick,
                        None,
                        sess,
                        "TARGET_DEVICE_OFFLINE",
                        f"Target mobile device '{nick}' is offline or disconnected",
                        503,
                    )
            prim_nick = self.primary_mobile_nickname()
            if str(self.devices["mobile"].get("device_id") or "") == req_dev_id:
                if prim_nick in online_map:
                    return prim_nick, online_map[prim_nick], self.mobile_sessions.get(prim_nick), None, None, 200
                return prim_nick, None, self.mobile_sessions.get(prim_nick), "TARGET_DEVICE_OFFLINE", PHONE_DISCONNECTED_MSG, 503
            return (
                None,
                None,
                None,
                "UNKNOWN_DEVICE_TARGET",
                f"Unknown mobile device_id '{req_dev_id}'",
                404,
            )

        if len(online_map) == 1:
            only_nick, only_w = next(iter(online_map.items()))
            return only_nick, only_w, self.mobile_sessions.get(only_nick), None, None, 200
        if len(online_map) >= 2:
            cands = ", ".join(sorted(online_map.keys()))
            return (
                None,
                None,
                None,
                "AMBIGUOUS_DEVICE_TARGET",
                f"Multiple mobile devices online ({cands}); specify target_nickname",
                409,
            )
        return None, None, None, "TARGET_DEVICE_OFFLINE", PHONE_DISCONNECTED_MSG, 503

    def is_mobile_online(self) -> bool:
        return bool(self._active_mobile_writer_map())

    def seed_named_mobile_devices(self, entries: list[dict[str, Any]]) -> int:
        """Pre-seed enrolled mobile fleet peers (offline until connected) so GET /devices shows full fleet immediately."""
        max_seeded_devices = 64
        seeded = 0
        primary_nick = self.primary_mobile_nickname()
        for item in entries:
            if seeded >= max_seeded_devices:
                break
            if not isinstance(item, dict):
                continue
            nick = str(item.get("nickname") or "").strip().lower()
            if not nick or not DEVICE_NICKNAME_RE.fullmatch(nick) or nick in self.mobile_sessions:
                continue
            plat = str(item.get("platform") or "android").strip().lower()
            if plat not in VALID_MOBILE_PLATFORMS:
                plat = "android"
            raw_last_seen = item.get("last_seen_ms", 0)
            if isinstance(raw_last_seen, bool) or not isinstance(raw_last_seen, int) or raw_last_seen < 0:
                last_seen_ms = 0
            else:
                last_seen_ms = raw_last_seen
            raw_spki = str(item.get("device_spki_sha256") or "").strip().lower()
            spki_hex = raw_spki if re.fullmatch(r"[0-9a-f]{64}", raw_spki) else ""
            sess = self._ensure_mobile_session(nick, primary=(nick == primary_nick))
            sess["device_id"] = str(item.get("device_id") or "").strip()[:96]
            sess["hardware_model"] = str(item.get("hardware_model") or "").strip()[:96]
            sess["subslot_device_id"] = str(item.get("subslot_device_id") or "").strip()[:96]
            sess["device_spki_sha256"] = spki_hex
            sess["platform"] = plat
            sess["device_profile"] = str(item.get("device_profile") or "").strip()[:64]
            sess["connected_at_ms"] = 0
            sess["last_seen_ms"] = last_seen_ms
            seeded += 1
        return seeded

    def seed_named_mobile_devices_from_env(self) -> int:
        raw_json = os.environ.get("CHAOS_NAMED_DEVICES_JSON", "").strip()
        file_path = os.environ.get("CHAOS_NAMED_DEVICES_FILE", "").strip()
        if not raw_json and file_path:
            p = Path(file_path).expanduser()
            flags = (
                os.O_RDONLY
                | getattr(os, "O_NOFOLLOW", 0)
                | getattr(os, "O_NONBLOCK", 0)
                | getattr(os, "O_CLOEXEC", 0)
            )
            try:
                fd = os.open(str(p), flags)
                try:
                    st = os.fstat(fd)
                    if stat.S_ISREG(st.st_mode) and st.st_size <= 65536:
                        chunks: list[bytes] = []
                        total = 0
                        while total <= 65536:
                            chunk = os.read(fd, 65537 - total)
                            if not chunk:
                                break
                            chunks.append(chunk)
                            total += len(chunk)
                        if total <= 65536:
                            raw_json = b"".join(chunks).decode("utf-8")
                finally:
                    os.close(fd)
            except (OSError, UnicodeDecodeError):
                return 0
        if not raw_json or len(raw_json.encode("utf-8", errors="ignore")) > 65536:
            return 0
        try:
            parsed = json.loads(raw_json)
        except ValueError:
            return 0
        if isinstance(parsed, dict):
            if "named_devices" in parsed:
                parsed = parsed["named_devices"]
            elif "devices" in parsed:
                parsed = parsed["devices"]
            else:
                parsed = []
        return self.seed_named_mobile_devices(parsed) if isinstance(parsed, list) else 0

    def snapshot_named_mobile_devices(self, now_ms: int | None = None) -> list[dict[str, Any]]:
        _ = now_ms
        online_map = self._active_mobile_writer_map()
        out: list[dict[str, Any]] = []
        seen: set[str] = set()
        for nick in sorted(self.mobile_sessions.keys()):
            sess = self.mobile_sessions[nick]
            seen.add(nick)
            is_up = nick in online_map
            entry: dict[str, Any] = {
                "nickname": nick,
                "device_id": str(sess.get("device_id") or ""),
                "hardware_model": str(sess.get("hardware_model") or ""),
                "subslot_device_id": str(sess.get("subslot_device_id") or ""),
                "device_spki_sha256": str(sess.get("device_spki_sha256") or ""),
                "platform": str(sess.get("platform") or "android"),
                "device_profile": str(sess.get("device_profile") or ""),
                "online": is_up,
                "ws_connected": is_up,
                "disconnected_by_user": bool(sess.get("disconnected_by_user", False)),
                "bg_display_active": bool(sess.get("bg_display_active", False)),
                "disconnect_epoch": int(sess.get("disconnect_epoch", 0) or 0),
                "takeover_epoch": int(sess.get("takeover_epoch", 1) or 1),
                "last_seen_ms": int(sess.get("last_seen_ms", 0) or 0),
            }
            s_ver = _sanitize_app_version(sess.get("app_version"))
            if s_ver is not None:
                entry["app_version"] = s_ver
            s_vcode = _sanitize_app_version_code(sess.get("app_version_code"))
            if s_vcode is not None:
                entry["app_version_code"] = s_vcode
            out.append(entry)
        prim_nick = self.primary_mobile_nickname()
        if prim_nick not in seen:
            mob = self.devices["mobile"]
            is_up = prim_nick in online_map
            if is_up or mob.get("device_id") or mob.get("disconnected_by_user") or not out:
                p_entry: dict[str, Any] = {
                    "nickname": prim_nick,
                    "device_id": str(mob.get("device_id") or ""),
                    "subslot_device_id": str(mob.get("subslot_device_id") or ""),
                    "device_spki_sha256": str(mob.get("device_spki_sha256") or ""),
                    "platform": str(mob.get("platform") or "android"),
                    "device_profile": str(mob.get("device_profile") or ""),
                    "online": is_up,
                    "ws_connected": is_up,
                    "disconnected_by_user": bool(mob.get("disconnected_by_user", False)),
                    "bg_display_active": bool(self.bg_display_active),
                    "disconnect_epoch": int(self._disconnect_epoch.get("mobile", 0) or 0),
                    "takeover_epoch": int(self._takeover_epoch),
                    "last_seen_ms": int(mob.get("last_seen_ms", 0) or 0),
                }
                m_ver = _sanitize_app_version(mob.get("app_version"))
                if m_ver is not None:
                    p_entry["app_version"] = m_ver
                m_vcode = _sanitize_app_version_code(mob.get("app_version_code"))
                if m_vcode is not None:
                    p_entry["app_version_code"] = m_vcode
                out.append(p_entry)
        out.sort(key=lambda d: str(d.get("nickname") or ""))
        return out

    def _effective_mobile_takeover_epoch(
        self,
        target_writer: asyncio.StreamWriter | None,
        target_sess: dict[str, Any] | None,
    ) -> int:
        sess_ep = int(target_sess.get("takeover_epoch", 1) or 1) if isinstance(target_sess, dict) else 1
        if target_writer is not None and self.phone_writer is not None and target_writer is not self.phone_writer:
            return sess_ep
        return max(int(self._takeover_epoch), sess_ep)

    def is_desktop_ws_online(self) -> bool:
        desk = self.devices["desktop"]
        return bool(self.desktop_writer is not None and not desk.get("disconnected_by_user", False))

    def is_desktop_online(self, now_ms: int | None = None) -> bool:
        desk = self.devices["desktop"]
        if not desk.get("enrolled", False) or desk.get("disconnected_by_user", False):
            return False
        if self.desktop_writer is not None:
            return True
        ts = self.now_ms() if now_ms is None else int(now_ms)
        last_seen = int(desk.get("last_seen_ms", 0) or 0)
        return bool(last_seen > 0 and (ts - last_seen) <= self.desktop_heartbeat_ttl_ms)

    def snapshot_devices(self, now_ms: int | None = None) -> list[dict[str, Any]]:
        ts = self.now_ms() if now_ms is None else int(now_ms)
        mob = self.devices["mobile"]
        mob_nick = self.primary_mobile_nickname()
        mob_sess = self.mobile_sessions.get(mob_nick)
        online_map = self._active_mobile_writer_map()
        mob_plat = str((mob_sess or {}).get("platform") or mob.get("platform") or "android")
        if mob_plat not in VALID_MOBILE_PLATFORMS:
            mob_plat = "android"
        mob_online = mob_nick in online_map
        mob_disc = bool(
            mob_sess.get("disconnected_by_user", False)
            if isinstance(mob_sess, dict)
            else mob.get("disconnected_by_user", False)
        )
        mob_last_seen = max(
            int(mob.get("last_seen_ms", 0) or 0),
            int((mob_sess or {}).get("last_seen_ms", 0) or 0),
        )
        mob_entry: dict[str, Any] = {
            "slot": "mobile",
            "nickname": mob_nick,
            "platform": mob_plat,
            "paired": True,
            "status": "online" if mob_online else ("disconnected" if mob_disc else "offline"),
            "online": mob_online,
            "ws_connected": mob_online,
            "last_seen_ms": mob_last_seen,
            "disconnected_by_user": mob_disc,
            "device_id": str((mob_sess or {}).get("device_id") or mob.get("device_id") or ""),
            "capabilities": list(mob.get("capabilities") or DEFAULT_MOBILE_CAPABILITIES),
            "readiness": (
                _sanitize_readiness(mob["readiness"])
                if isinstance(mob.get("readiness"), dict)
                else {"platform": mob_plat, "background_ready": mob_online, "guide_ready": True}
            ),
        }
        _attach_optional_device_fields(mob_entry, mob, "mobile")
        if "hardware_model" not in mob_entry:
            mob_hw = str((mob_sess or {}).get("hardware_model") or "").strip()[:128]
            if mob_hw:
                mob_entry["hardware_model"] = mob_hw
        if "app_version" not in mob_entry:
            mob_ver = _sanitize_app_version((mob_sess or {}).get("app_version"))
            if mob_ver is not None:
                mob_entry["app_version"] = mob_ver
        if "app_version_code" not in mob_entry:
            mob_vcode = _sanitize_app_version_code((mob_sess or {}).get("app_version_code"))
            if mob_vcode is not None:
                mob_entry["app_version_code"] = mob_vcode
        mob_spki = str((mob_sess or {}).get("device_spki_sha256") or mob.get("device_spki_sha256") or "").strip().lower()
        if mob_spki:
            mob_entry["device_spki_sha256"] = mob_spki

        desk = self.devices["desktop"]
        desk_enrolled = bool(desk.get("enrolled", False))
        if not desk_enrolled:
            desk_entry: dict[str, Any] = {
                "slot": "desktop",
                "nickname": str(desk.get("nickname") or ""),
                "platform": str(desk.get("platform") or ""),
                "paired": False,
                "status": "unpaired",
                "online": False,
                "ws_connected": False,
                "last_seen_ms": 0,
                "disconnected_by_user": bool(desk.get("disconnected_by_user", False)),
                "device_id": "",
                "capabilities": [],
                "readiness": {},
            }
        else:
            desk_online = self.is_desktop_online(now_ms=ts)
            desk_disc = bool(desk.get("disconnected_by_user", False))
            desk_entry = {
                "slot": "desktop",
                "nickname": str(desk.get("nickname") or "desktop"),
                "platform": str(desk.get("platform") or "linux"),
                "paired": True,
                "status": "online" if desk_online else ("disconnected" if desk_disc else "offline"),
                "online": desk_online,
                "ws_connected": self.is_desktop_ws_online(),
                "last_seen_ms": int(desk.get("last_seen_ms", 0) or 0),
                "disconnected_by_user": desk_disc,
                "device_id": str(desk.get("device_id") or ""),
                "capabilities": list(desk.get("capabilities") or DEFAULT_DESKTOP_CAPABILITIES),
                "readiness": (
                    _sanitize_readiness(desk["readiness"])
                    if isinstance(desk.get("readiness"), dict)
                    else {"platform": str(desk.get("platform") or "linux"), "background_ready": desk_online}
                ),
            }
            _attach_optional_device_fields(desk_entry, desk, "desktop")

        return [mob_entry, desk_entry]

    def resolve_writer_for_device(self, device_id_or_slot: str) -> asyncio.StreamWriter | None:
        key = str(device_id_or_slot or "").strip()
        if not key:
            return None
        w = self.fleet_writers.get(key)
        if w is not None and not w.is_closing():
            return w
        key_l = key.lower()
        if key_l.startswith("slot:desktop:") or key_l.startswith("desktop:"):
            desk_nick_key = key_l.split(":", 2)[2].strip() if key_l.startswith("slot:desktop:") else key_l.split(":", 1)[1].strip()
            desk = self.devices["desktop"]
            if (
                desk.get("enrolled")
                and not desk.get("disconnected_by_user", False)
                and str(desk.get("nickname") or "").strip().lower() == desk_nick_key
                and self.desktop_writer is not None
                and not self.desktop_writer.is_closing()
            ):
                return self.desktop_writer
            for pid, peer in self.fleet_peers.items():
                if (
                    str(peer.get("slot") or "").strip().lower() == "desktop"
                    and str(peer.get("nickname") or "").strip().lower() == desk_nick_key
                    and not peer.get("disconnected_by_user", False)
                ):
                    pw = self.fleet_writers.get(pid)
                    if pw is not None and not pw.is_closing():
                        return pw
            return None
        if key_l.startswith("slot:mobile:"):
            mob_nick_key = key_l.split(":", 2)[2].strip()
        elif key_l.startswith("mobile:"):
            mob_nick_key = key_l.split(":", 1)[1].strip()
        else:
            mob_nick_key = key_l
        mw = self.mobile_writers.get(mob_nick_key)
        if mw is not None and not mw.is_closing():
            sess = self.mobile_sessions.get(mob_nick_key)
            if not (isinstance(sess, dict) and sess.get("disconnected_by_user", False)):
                return mw
        for mnick, msess in self.mobile_sessions.items():
            msess_did = str(msess.get("device_id") or "")
            msess_spki = str(msess.get("device_spki_sha256") or "").strip().lower()
            msess_plat = str(msess.get("platform") or "android").strip().lower()
            spki_did_match = bool(
                _HEX64_RE.fullmatch(msess_spki)
                and key in (f"dev-{msess_plat}-{msess_spki[:12]}", f"dev-android-{msess_spki[:12]}")
            )
            if msess_did == key or spki_did_match:
                mw2 = self.mobile_writers.get(mnick)
                if mw2 is not None and not mw2.is_closing() and not msess.get("disconnected_by_user", False):
                    return mw2
        if key == "mobile" or (self.devices["mobile"].get("device_id") and key == self.devices["mobile"].get("device_id")):
            prim_nick = self.primary_mobile_nickname()
            prim_sess = self.mobile_sessions.get(prim_nick)
            prim_disc = bool(
                self.devices["mobile"].get("disconnected_by_user", False)
                or (isinstance(prim_sess, dict) and prim_sess.get("disconnected_by_user", False))
            )
            if self.phone_writer is not None and not self.phone_writer.is_closing() and not prim_disc:
                return self.phone_writer
            return None
        if key == "desktop" or (self.devices["desktop"].get("device_id") and key == self.devices["desktop"].get("device_id")):
            if (
                self.desktop_writer is not None
                and not self.desktop_writer.is_closing()
                and not self.devices["desktop"].get("disconnected_by_user", False)
            ):
                return self.desktop_writer
            return None
        for pid, peer in self.fleet_peers.items():
            if peer.get("nickname") == key:
                pw = self.fleet_writers.get(pid)
                if pw is not None and not pw.is_closing():
                    return pw
        return None

    def _collect_stream_host_aliases(self, host_id_or_alias: str) -> tuple[set[str], list[str]]:
        """Collect server-known aliases for a single stream host without cross-peer bleed."""
        raw = str(host_id_or_alias or "").strip()
        if not raw:
            return set(), []
        raw_l = raw.lower()
        aliases: set[str] = {raw}
        preferred: list[str] = []

        def _add_peer_aliases(did: str, slot: str, nick: str, plat: str, spki: str) -> None:
            cdid = str(did or "").strip()
            cslot = str(slot or "").strip().lower()
            cnick = str(nick or "").strip().lower()
            cplat = str(plat or ("android" if cslot == "mobile" else "linux")).strip().lower()
            cspki = str(spki or "").strip().lower()
            if cdid:
                aliases.add(cdid)
                if not cdid.startswith("slot:") and _WS_DEVICE_ID_RE.fullmatch(cdid):
                    if cdid not in preferred:
                        preferred.append(cdid)
            if _HEX64_RE.fullmatch(cspki):
                spki_did = f"dev-{cplat}-{cspki[:12]}"
                aliases.add(spki_did)
                if spki_did not in preferred:
                    preferred.append(spki_did)
                if cslot == "mobile":
                    android_did = f"dev-android-{cspki[:12]}"
                    aliases.add(android_did)
                    if android_did not in preferred:
                        preferred.append(android_did)
            if cnick:
                aliases.add(cnick)
                if cslot:
                    aliases.add(f"slot:{cslot}:{cnick}")
                    aliases.add(f"{cslot}:{cnick}")

        def _peer_key(did: str, slot: str, nick: str, spki: str) -> tuple[str, str]:
            cslot = str(slot or "").strip().lower()
            cspki = str(spki or "").strip().lower()
            cdid = str(did or "").strip()
            cnick = str(nick or "").strip().lower()
            if _HEX64_RE.fullmatch(cspki):
                return (cslot, f"spki:{cspki}")
            if cdid and not cdid.startswith("slot:"):
                return (cslot, f"did:{cdid}")
            return (cslot, f"nick:{cnick}")

        lookup_nick = raw_l
        lookup_slot = ""
        explicit_slot = False
        if raw_l.startswith("slot:mobile:"):
            lookup_slot, lookup_nick, explicit_slot = "mobile", raw_l.split(":", 2)[2].strip(), True
        elif raw_l.startswith("mobile:"):
            lookup_slot, lookup_nick, explicit_slot = "mobile", raw_l.split(":", 1)[1].strip(), True
        elif raw_l.startswith("slot:desktop:"):
            lookup_slot, lookup_nick, explicit_slot = "desktop", raw_l.split(":", 2)[2].strip(), True
        elif raw_l.startswith("desktop:"):
            lookup_slot, lookup_nick, explicit_slot = "desktop", raw_l.split(":", 1)[1].strip(), True

        exact_matches: dict[tuple[str, str], tuple[str, str, str, str, str]] = {}
        nick_matches: dict[tuple[str, str], tuple[str, str, str, str, str]] = {}

        def _record(target: dict[tuple[str, str], tuple[str, str, str, str, str]], did: str, slot: str, nick: str, plat: str, spki: str) -> None:
            k = _peer_key(did, slot, nick, spki)
            prev = target.get(k)
            if prev is None or (prev[0].startswith("slot:") and did and not did.startswith("slot:")):
                target[k] = (did, slot, nick, plat, spki)

        for mnick, msess in self.mobile_sessions.items():
            if not isinstance(msess, dict):
                continue
            mdid = str(msess.get("device_id") or "").strip()
            mspki = str(msess.get("device_spki_sha256") or "").strip().lower()
            mplat = str(msess.get("platform") or "android").strip().lower()
            spki_match = bool(
                _HEX64_RE.fullmatch(mspki)
                and raw in (f"dev-{mplat}-{mspki[:12]}", f"dev-android-{mspki[:12]}")
            )
            if (mdid and mdid == raw) or spki_match or (explicit_slot and lookup_slot == "mobile" and mnick.lower() == lookup_nick):
                _record(exact_matches, mdid, "mobile", mnick, mplat, mspki)
            elif not explicit_slot and mnick.lower() == lookup_nick:
                _record(nick_matches, mdid, "mobile", mnick, mplat, mspki)

        for slot_name in ("mobile", "desktop"):
            rec = self.devices.get(slot_name) or {}
            if slot_name == "desktop" and not rec.get("enrolled", False):
                continue
            rdid = str(rec.get("device_id") or "").strip()
            rnick = str(rec.get("nickname") or "").strip().lower()
            rplat = str(rec.get("platform") or ("android" if slot_name == "mobile" else "linux")).strip().lower()
            rspki = str(rec.get("device_spki_sha256") or "").strip().lower()
            spki_match = bool(
                _HEX64_RE.fullmatch(rspki)
                and raw in (f"dev-{rplat}-{rspki[:12]}", f"dev-android-{rspki[:12]}")
            )
            if raw_l == slot_name or (rdid and rdid == raw) or spki_match or (explicit_slot and lookup_slot == slot_name and rnick and rnick == lookup_nick):
                _record(exact_matches, rdid, slot_name, rnick, rplat, rspki)
            elif not explicit_slot and rnick and rnick == lookup_nick:
                _record(nick_matches, rdid, slot_name, rnick, rplat, rspki)

        for pid, peer in self.fleet_peers.items():
            pslot = str(peer.get("slot") or "").strip().lower()
            pnick = str(peer.get("nickname") or "").strip().lower()
            pplat = str(peer.get("platform") or "").strip().lower()
            pspki = str(peer.get("spki_sha256") or "").strip().lower()
            spki_match = bool(
                _HEX64_RE.fullmatch(pspki)
                and raw in (f"dev-{pplat}-{pspki[:12]}", f"dev-android-{pspki[:12]}")
            )
            if pid == raw or spki_match or (explicit_slot and lookup_slot == pslot and pnick and pnick == lookup_nick):
                _record(exact_matches, pid, pslot, pnick, pplat, pspki)
            elif not explicit_slot and pnick and pnick == lookup_nick:
                _record(nick_matches, pid, pslot, pnick, pplat, pspki)

        selected = exact_matches if exact_matches else nick_matches
        # Refuse to union aliases across multiple distinct peers (fail closed against cross-peer bleed).
        if len(selected) > 1:
            return {raw}, []
        if len(selected) == 1:
            only = next(iter(selected.values()))
            _add_peer_aliases(*only)
            return aliases, preferred

        # Fallback: preserve writer-bound key only if no ambiguous peer records existed.
        tw = self.resolve_writer_for_device(raw)
        if tw is not None:
            for pid, pw in self.fleet_writers.items():
                if pw is tw:
                    p = self.fleet_peers.get(pid) or {}
                    _add_peer_aliases(
                        pid,
                        str(p.get("slot") or ""),
                        str(p.get("nickname") or ""),
                        str(p.get("platform") or ""),
                        str(p.get("spki_sha256") or ""),
                    )

        return aliases, preferred

    def resolve_canonical_stream_host_id(self, host_id_or_alias: str) -> str:
        """Map any peer alias (`slot:mobile:<nick>`, `<nick>`, `dev-android-<spki12>`, etc.) to one canonical stream session key."""
        raw = str(host_id_or_alias or "").strip()
        if not raw:
            return raw
        aliases, preferred = self._collect_stream_host_aliases(raw)
        # Prefer an existing active stream_sessions key belonging to the same peer so sessions never split.
        existing_matches = [k for k in self.stream_sessions.keys() if k in aliases]
        if existing_matches:
            existing_matches.sort(key=lambda k: (1 if k.startswith("slot:") else 0, k))
            return existing_matches[0]
        # Otherwise pick the canonical non-slot device_id when valid.
        for cand in preferred:
            if not cand.startswith("slot:") and _WS_DEVICE_ID_RE.fullmatch(cand):
                return cand
        # Fall back to canonical slot:mobile:<nick> / slot:desktop:<nick> if known, or raw if valid.
        slot_matches = sorted(a for a in aliases if a.startswith("slot:") and _WS_DEVICE_ID_RE.fullmatch(a))
        if slot_matches:
            return slot_matches[0]
        return raw

    def snapshot_fleet(self, now_ms: int | None = None) -> dict[str, Any]:
        ts = self.now_ms() if now_ms is None else int(now_ms)
        legacy = self.snapshot_devices(now_ms=ts)
        peers_by_id: dict[str, dict[str, Any]] = {}
        slot_ids: dict[str, str | None] = {"mobile": None, "desktop": None}

        for entry in legacy:
            if not entry.get("paired", False):
                continue
            slot = str(entry["slot"])
            plat = str(entry.get("platform") or ("android" if slot == "mobile" else "linux"))
            did = str(entry.get("device_id") or "").strip() or f"slot:{slot}:{entry.get('nickname') or slot}"
            slot_ids[slot] = did
            peers_by_id[did] = {
                "device_id": did,
                "slot": slot,
                "nickname": str(entry.get("nickname") or slot),
                "platform": plat,
                "form_factor": "desktop" if slot == "desktop" else "mobile",
                "paired": True,
                "online": bool(entry.get("online", False)),
                "ws_connected": bool(entry.get("ws_connected", False)),
                "status": str(entry.get("status") or "offline"),
                "transport": "relay_wss_e2ee" if entry.get("ws_connected") else "relay_http",
                "last_seen_ms": int(entry.get("last_seen_ms", 0) or 0),
                "disconnected_by_user": bool(entry.get("disconnected_by_user", False)),
                "capabilities": list(entry.get("capabilities") or []),
                "spki_sha256": str(entry.get("spki_sha256") or ""),
                "hardware_model": str(entry.get("hardware_model") or ""),
            }
            if entry.get("app_version"):
                peers_by_id[did]["app_version"] = str(entry["app_version"])
            if entry.get("app_version_code") is not None:
                peers_by_id[did]["app_version_code"] = int(entry["app_version_code"])

        for did, peer in sorted(self.fleet_peers.items()):
            w = self.fleet_writers.get(did)
            ws_up = bool(w is not None and not w.is_closing() and not peer.get("disconnected_by_user", False))
            last_seen = int(peer.get("last_seen_ms", 0) or 0)
            hb_up = bool(last_seen > 0 and (ts - last_seen) <= self.desktop_heartbeat_ttl_ms and not peer.get("disconnected_by_user", False))
            online = ws_up or hb_up
            disc = bool(peer.get("disconnected_by_user", False))
            merged = dict(peers_by_id.get(did, {}))
            merged.update({
                "device_id": did,
                "slot": str(peer.get("slot") or merged.get("slot") or "desktop"),
                "nickname": str(peer.get("nickname") or merged.get("nickname") or did),
                "platform": str(peer.get("platform") or merged.get("platform") or "linux"),
                "form_factor": str(peer.get("form_factor") or ("desktop" if peer.get("slot") == "desktop" else "mobile")),
                "paired": True,
                "online": online or bool(merged.get("online", False)),
                "ws_connected": ws_up or bool(merged.get("ws_connected", False)),
                "status": "online" if (online or merged.get("online")) else ("disconnected" if disc else "offline"),
                "transport": str(peer.get("transport") or ("relay_wss_e2ee" if ws_up else "relay_http")),
                "last_seen_ms": max(last_seen, int(merged.get("last_seen_ms", 0) or 0)),
                "disconnected_by_user": disc,
                "capabilities": list(peer.get("capabilities") or merged.get("capabilities") or []),
                "spki_sha256": str(peer.get("spki_sha256") or merged.get("spki_sha256") or ""),
                "hardware_model": str(peer.get("hardware_model") or merged.get("hardware_model") or ""),
            })
            p_ver = _sanitize_app_version(peer.get("app_version"))
            if p_ver is not None:
                merged["app_version"] = p_ver
            p_vcode = _sanitize_app_version_code(peer.get("app_version_code"))
            if p_vcode is not None:
                merged["app_version_code"] = p_vcode
            peers_by_id[did] = merged

        for mnick, msess in sorted(self.mobile_sessions.items()):
            mdid = str(msess.get("device_id") or "").strip() or f"slot:mobile:{mnick}"
            mw = self.mobile_writers.get(mnick)
            m_up = bool(mw is not None and not mw.is_closing() and not msess.get("disconnected_by_user", False))
            m_disc = bool(msess.get("disconnected_by_user", False))
            merged = dict(peers_by_id.get(mdid, {}))
            merged.update({
                "device_id": mdid,
                "slot": "mobile",
                "nickname": mnick,
                "platform": str(msess.get("platform") or merged.get("platform") or "android"),
                "form_factor": "mobile",
                "paired": True,
                "online": m_up,
                "ws_connected": m_up,
                "status": "online" if m_up else ("disconnected" if m_disc else "offline"),
                "transport": "relay_wss_e2ee" if m_up else "relay_http",
                "last_seen_ms": max(int(msess.get("last_seen_ms", 0) or 0), int(merged.get("last_seen_ms", 0) or 0)),
                "disconnected_by_user": m_disc,
                "capabilities": list(merged.get("capabilities") or DEFAULT_MOBILE_CAPABILITIES),
                "spki_sha256": str(msess.get("device_spki_sha256") or merged.get("spki_sha256") or ""),
                "hardware_model": str(msess.get("hardware_model") or merged.get("hardware_model") or ""),
            })
            m_ver = _sanitize_app_version(msess.get("app_version"))
            if m_ver is not None:
                merged["app_version"] = m_ver
            m_vcode = _sanitize_app_version_code(msess.get("app_version_code"))
            if m_vcode is not None:
                merged["app_version_code"] = m_vcode
            peers_by_id[mdid] = merged

        # Deduplicate stale synthetic fallback ghost peers (`slot:<slot>:<nickname>`) when a real
        # hardware/explicit device_id exists for the same (slot, nickname) — including when the
        # synthetic key still points at the same live writer socket as the canonical peer.
        real_peer_by_slot_nick: dict[tuple[str, str], str] = {}
        for did, peer in peers_by_id.items():
            pslot = str(peer.get("slot") or "").strip().lower()
            pnick = str(peer.get("nickname") or "").strip().lower()
            if pslot and pnick and did != f"slot:{pslot}:{pnick}":
                cur = real_peer_by_slot_nick.get((pslot, pnick))
                if cur is None or (bool(peer.get("online")) and not bool(peers_by_id[cur].get("online"))):
                    real_peer_by_slot_nick[(pslot, pnick)] = did
        for (pslot, pnick), real_did in real_peer_by_slot_nick.items():
            ghost_did = f"slot:{pslot}:{pnick}"
            if ghost_did in peers_by_id:
                gw = self.fleet_writers.get(ghost_did)
                rw = self.fleet_writers.get(real_did)
                ghost_live = bool(gw is not None and not gw.is_closing())
                same_writer = bool(gw is not None and rw is not None and gw is rw)
                real_live = bool(peers_by_id[real_did].get("online"))
                ghost_spki = str(peers_by_id[ghost_did].get("spki_sha256") or "").strip().lower()
                real_spki = str(peers_by_id[real_did].get("spki_sha256") or "").strip().lower()
                same_spki = bool(ghost_spki and real_spki and ghost_spki == real_spki)
                if not ghost_live or same_writer or real_live or same_spki:
                    ghost_entry = peers_by_id.pop(ghost_did)
                    real_entry = peers_by_id[real_did]
                    real_entry["last_seen_ms"] = max(
                        int(real_entry.get("last_seen_ms", 0) or 0),
                        int(ghost_entry.get("last_seen_ms", 0) or 0),
                    )
                    if not real_entry.get("hardware_model") and ghost_entry.get("hardware_model"):
                        real_entry["hardware_model"] = ghost_entry["hardware_model"]
                    if not real_entry.get("spki_sha256") and ghost_entry.get("spki_sha256"):
                        real_entry["spki_sha256"] = ghost_entry["spki_sha256"]
                    if not real_entry.get("app_version") and ghost_entry.get("app_version"):
                        real_entry["app_version"] = ghost_entry["app_version"]
                    if real_entry.get("app_version_code") is None and ghost_entry.get("app_version_code") is not None:
                        real_entry["app_version_code"] = ghost_entry["app_version_code"]
                    if slot_ids.get(pslot) == ghost_did:
                        slot_ids[pslot] = real_did

        # Deduplicate any remaining entries referencing the exact same live writer object.
        seen_writer_to_did: dict[int, str] = {}
        for did in sorted(list(peers_by_id.keys()), key=lambda k: (1 if k.startswith("slot:") else 0, k)):
            w = self.fleet_writers.get(did)
            if w is None or w.is_closing():
                continue
            wid = id(w)
            prev_did = seen_writer_to_did.get(wid)
            if prev_did is not None and prev_did in peers_by_id:
                dup = peers_by_id.pop(did)
                keep = peers_by_id[prev_did]
                keep["last_seen_ms"] = max(int(keep.get("last_seen_ms", 0) or 0), int(dup.get("last_seen_ms", 0) or 0))
                if not keep.get("hardware_model") and dup.get("hardware_model"):
                    keep["hardware_model"] = dup["hardware_model"]
                if not keep.get("spki_sha256") and dup.get("spki_sha256"):
                    keep["spki_sha256"] = dup["spki_sha256"]
                if not keep.get("app_version") and dup.get("app_version"):
                    keep["app_version"] = dup["app_version"]
                if keep.get("app_version_code") is None and dup.get("app_version_code") is not None:
                    keep["app_version_code"] = dup["app_version_code"]
                pslot = str(dup.get("slot") or "")
                if slot_ids.get(pslot) == did:
                    slot_ids[pslot] = prev_did
            else:
                seen_writer_to_did[wid] = did

        # Prune stale offline rotated duplicates for the same (slot, nickname) when a live ws_connected
        # peer is active (#443). Never suppress an offline SPKI-pinned peer for an unpinned caller.
        live_did_by_slot_nick: dict[tuple[str, str], str] = {}
        for did, peer in sorted(peers_by_id.items()):
            pslot = str(peer.get("slot") or "").strip().lower()
            pnick = str(peer.get("nickname") or "").strip().lower()
            if pslot and pnick and bool(peer.get("ws_connected")):
                cur = live_did_by_slot_nick.get((pslot, pnick))
                if cur is None or (cur.startswith("slot:") and not did.startswith("slot:")):
                    live_did_by_slot_nick[(pslot, pnick)] = did
        for did in list(peers_by_id.keys()):
            peer = peers_by_id.get(did)
            if not peer:
                continue
            pslot = str(peer.get("slot") or "").strip().lower()
            pnick = str(peer.get("nickname") or "").strip().lower()
            live_did = live_did_by_slot_nick.get((pslot, pnick))
            if live_did and live_did != did and not bool(peer.get("ws_connected")):
                stale_w = self.fleet_writers.get(did)
                stale_spki = str(peer.get("spki_sha256") or "").strip().lower()
                live_ident = self.fleet_writer_identities.get(live_did) or {}
                live_spki = str(live_ident.get("spki_sha256") or "").strip().lower()
                live_pop_same_spki = (
                    bool(live_ident.get("pop_verified", False))
                    and bool(live_spki)
                    and bool(stale_spki)
                    and hmac.compare_digest(stale_spki, live_spki)
                )
                can_prune_stale = (not stale_spki) or live_pop_same_spki
                if can_prune_stale and (stale_w is None or stale_w.is_closing()):
                    peers_by_id.pop(did, None)
                    if slot_ids.get(pslot) == did:
                        slot_ids[pslot] = live_did

        # Active mobile slot selection in fleet.slots["mobile"] (#443): while legacy devices[0] preserves
        # the primary mobile slot's true offline state (#390 Part B), fleet.slots["mobile"] prefers an
        # actively connected mobile peer ("phone" first, else sorted nickname) over an offline primary.
        cur_mob_slot_did = slot_ids.get("mobile")
        cur_mob_peer = peers_by_id.get(cur_mob_slot_did) if cur_mob_slot_did else None
        if not (isinstance(cur_mob_peer, dict) and bool(cur_mob_peer.get("ws_connected"))):
            online_mob_peers = [
                (
                    0 if str(p.get("nickname") or "").strip().lower() == "phone" else 1,
                    str(p.get("nickname") or "").strip().lower(),
                    did,
                )
                for did, p in peers_by_id.items()
                if str(p.get("slot") or "").strip().lower() == "mobile" and bool(p.get("ws_connected"))
            ]
            if online_mob_peers:
                online_mob_peers.sort()
                slot_ids["mobile"] = online_mob_peers[0][2]

        conns = [dict(self.fleet_connections[k]) for k in sorted(self.fleet_connections.keys())]
        return {
            "schema": "chaos-fleet-registry/v4",
            "peers": [peers_by_id[k] for k in sorted(peers_by_id.keys())],
            "connections": conns,
            "slots": slot_ids,
        }

    def _snapshot_devices_state_bytes(
        self,
        devices_override: dict[str, dict[str, Any]] | None = None,
    ) -> tuple[int, bytes]:
        with self._state_seq_lock:
            self._state_save_seq += 1
            seq = self._state_save_seq
            saved_mobile_sessions: dict[str, dict[str, Any]] = {}
            for mnick, msess in self.mobile_sessions.items():
                if not isinstance(msess, dict):
                    continue
                saved_sess: dict[str, Any] = {
                    "nickname": str(msess.get("nickname") or mnick),
                    "device_id": str(msess.get("device_id") or "")[:128],
                    "hardware_model": str(msess.get("hardware_model") or "")[:128],
                    "subslot_device_id": str(msess.get("subslot_device_id") or "")[:128],
                    "device_spki_sha256": str(msess.get("device_spki_sha256") or "")[:64],
                    "platform": str(msess.get("platform") or "android")[:32],
                    "device_profile": str(msess.get("device_profile") or "")[:64],
                    "disconnected_by_user": bool(msess.get("disconnected_by_user", False)),
                    "renamed_on_server": bool(msess.get("renamed_on_server", False)),
                    "last_seen_ms": int(msess.get("last_seen_ms") or 0),
                    "connected_at_ms": int(msess.get("connected_at_ms") or 0),
                    "disconnect_epoch": int(msess.get("disconnect_epoch") or 0),
                    "takeover_epoch": max(1, int(msess.get("takeover_epoch") or 1)),
                }
                s_ver = _sanitize_app_version(msess.get("app_version"))
                if s_ver is not None:
                    saved_sess["app_version"] = s_ver
                s_vcode = _sanitize_app_version_code(msess.get("app_version_code"))
                if s_vcode is not None:
                    saved_sess["app_version_code"] = s_vcode
                saved_mobile_sessions[mnick] = saved_sess
            doc = {
                "schema": "chaos-relay-devices-state/v1.3",
                "updated_at_ms": self.now_ms(),
                "devices": self.devices if devices_override is None else devices_override,
                "fleet_peers": self.fleet_peers,
                "fleet_connections": self.fleet_connections,
                "mobile_sessions": saved_mobile_sessions,
                "mobile_disconnect_epoch": {
                    str(k): int(v) for k, v in self._mobile_disconnect_epoch.items() if isinstance(k, str) and k
                },
            }
            raw = (json.dumps(doc, indent=2, sort_keys=True) + "\n").encode("utf-8")
            return seq, raw

    def _write_devices_state_bytes(self, seq: int, raw: bytes) -> None:
        tmp_path: Path | None = None
        with self._state_save_lock:
            if seq <= self._state_written_seq:
                return
            try:
                self.devices_state_path.parent.mkdir(parents=True, exist_ok=True)
                fd, tmp_name = tempfile.mkstemp(
                    dir=str(self.devices_state_path.parent),
                    prefix=".chaos_devices_state.",
                    suffix=".tmp",
                )
                tmp_path = Path(tmp_name)
                with os.fdopen(fd, "wb") as f:
                    f.write(raw)
                    f.flush()
                    os.fsync(f.fileno())
                os.chmod(tmp_path, 0o600)
                os.replace(tmp_path, self.devices_state_path)
                tmp_path = None
                self._state_written_seq = seq
            except Exception as exc:
                if tmp_path is not None:
                    try:
                        tmp_path.unlink(missing_ok=True)
                    except OSError:
                        pass
                print(f"[devices_state] save warning: {exc}", file=sys.stderr, flush=True)

    async def _flush_devices_state_bytes_async(self, seq: int, raw: bytes) -> None:
        async with self._state_save_async_lock:
            if self._shutting_down or seq <= self._state_written_seq:
                return
            loop = asyncio.get_running_loop()
            fut = loop.run_in_executor(None, self._write_devices_state_bytes, seq, raw)
            self._state_save_futures.add(fut)
            try:
                await asyncio.shield(fut)
            finally:
                if fut.done():
                    self._state_save_futures.discard(fut)
                else:
                    fut.add_done_callback(self._state_save_futures.discard)

    def save_devices_state(self) -> None:
        seq, raw = self._snapshot_devices_state_bytes()
        self._write_devices_state_bytes(seq, raw)

    async def save_devices_state_async(self) -> None:
        seq, raw = self._snapshot_devices_state_bytes()
        await self._flush_devices_state_bytes_async(seq, raw)

    def _load_devices_state(self) -> None:
        try:
            if not self.devices_state_path.is_file():
                return
            doc = json.loads(self.devices_state_path.read_text(encoding="utf-8"))
            saved_devs = doc.get("devices") if isinstance(doc, dict) else None
            if not isinstance(saved_devs, dict):
                return
            for slot in VALID_DEVICE_SLOTS:
                src = saved_devs.get(slot)
                if not isinstance(src, dict):
                    continue
                dst = self.devices[slot]
                nick = str(src.get("nickname") or "").strip()
                if nick and DEVICE_NICKNAME_RE.fullmatch(nick):
                    dst["nickname"] = nick
                plat = str(src.get("platform") or "").strip().lower()
                if slot == "mobile":
                    dst["platform"] = plat if plat in VALID_MOBILE_PLATFORMS else "android"
                elif plat in VALID_DESKTOP_PLATFORMS:
                    dst["platform"] = plat
                if "enrolled" in src:
                    dst["enrolled"] = bool(src["enrolled"])
                if "last_seen_ms" in src:
                    dst["last_seen_ms"] = int(src.get("last_seen_ms") or 0)
                if "disconnected_by_user" in src:
                    dst["disconnected_by_user"] = bool(src["disconnected_by_user"])
                if "device_id" in src:
                    dst["device_id"] = str(src.get("device_id") or "")[:128]
                if isinstance(src.get("capabilities"), list):
                    dst["capabilities"] = [str(c)[:64] for c in src["capabilities"] if str(c).strip()][:32]
                if isinstance(src.get("readiness"), dict):
                    san_r = _sanitize_readiness(src["readiness"])
                    if len(json.dumps(san_r, allow_nan=False).encode("utf-8")) <= 16384:
                        dst["readiness"] = san_r
                _attach_optional_device_fields(dst, src, slot)
                if "renamed_on_server" in src:
                    dst["renamed_on_server"] = bool(src["renamed_on_server"])
            saved_peers = doc.get("fleet_peers")
            if isinstance(saved_peers, dict):
                for pid, pval in saved_peers.items():
                    if isinstance(pid, str) and pid and isinstance(pval, dict):
                        self.fleet_peers[pid] = dict(pval)
            saved_conns = doc.get("fleet_connections")
            if isinstance(saved_conns, dict):
                for cid, cval in saved_conns.items():
                    if isinstance(cid, str) and cid and isinstance(cval, dict):
                        self.fleet_connections[cid] = dict(cval)
            saved_m_epochs = doc.get("mobile_disconnect_epoch")
            if isinstance(saved_m_epochs, dict):
                for mnick, mepoch in saved_m_epochs.items():
                    if isinstance(mnick, str) and DEVICE_NICKNAME_RE.fullmatch(mnick.strip().lower()):
                        self._mobile_disconnect_epoch[mnick.strip().lower()] = max(0, int(mepoch or 0))
            saved_m_sessions = doc.get("mobile_sessions")
            if isinstance(saved_m_sessions, dict):
                prim_nick = self.primary_mobile_nickname()
                for mnick, msess in saved_m_sessions.items():
                    if not isinstance(mnick, str) or not isinstance(msess, dict):
                        continue
                    norm_m = mnick.strip().lower()
                    if not DEVICE_NICKNAME_RE.fullmatch(norm_m):
                        continue
                    restored = self._ensure_mobile_session(norm_m, primary=(norm_m == prim_nick))
                    restored["device_id"] = str(msess.get("device_id") or "")[:128]
                    if msess.get("hardware_model"):
                        restored["hardware_model"] = str(msess.get("hardware_model") or "")[:128]
                    r_ver = _sanitize_app_version(msess.get("app_version"))
                    if r_ver is not None:
                        restored["app_version"] = r_ver
                    r_vcode = _sanitize_app_version_code(msess.get("app_version_code"))
                    if r_vcode is not None:
                        restored["app_version_code"] = r_vcode
                    restored["subslot_device_id"] = str(msess.get("subslot_device_id") or "")[:128]
                    restored["device_spki_sha256"] = str(msess.get("device_spki_sha256") or "")[:64]
                    plat_m = str(msess.get("platform") or "android").strip().lower()
                    restored["platform"] = plat_m if plat_m in VALID_MOBILE_PLATFORMS else "android"
                    restored["device_profile"] = str(msess.get("device_profile") or "")[:64]
                    restored["online"] = False
                    restored["bg_display_active"] = False
                    restored["disconnected_by_user"] = bool(msess.get("disconnected_by_user", False))
                    restored["renamed_on_server"] = bool(msess.get("renamed_on_server", False))
                    restored["last_seen_ms"] = int(msess.get("last_seen_ms") or 0)
                    restored["connected_at_ms"] = int(msess.get("connected_at_ms") or 0)
                    d_ep = max(int(msess.get("disconnect_epoch") or 0), int(self._mobile_disconnect_epoch.get(norm_m, 0) or 0))
                    restored["disconnect_epoch"] = d_ep
                    self._mobile_disconnect_epoch[norm_m] = d_ep
                    restored["takeover_epoch"] = max(1, int(msess.get("takeover_epoch") or 1))
        except Exception as exc:
            print(f"[devices_state] load warning: {exc}", file=sys.stderr, flush=True)


async def _ws_send_frame(writer: asyncio.StreamWriter, opcode: int, payload: bytes) -> None:
    header = bytearray([0x80 | (opcode & 0x0F)])
    n = len(payload)
    if n <= 125:
        header.append(n)
    elif n <= 65535:
        header.append(126)
        header.extend(struct.pack("!H", n))
    else:
        header.append(127)
        header.extend(struct.pack("!Q", n))
    writer.write(bytes(header) + payload)
    await writer.drain()


def _unmask_ws_payload(data: bytes, mask: bytes, chunk_size: int = 65_536) -> bytes:
    if len(mask) != 4:
        raise ValueError("WebSocket mask must be 4 bytes")
    if isinstance(chunk_size, bool) or not isinstance(chunk_size, int) or chunk_size <= 0 or (chunk_size % 4) != 0:
        raise ValueError("chunk_size must be a positive integer multiple of 4")
    n = len(data)
    if n == 0:
        return b""
    out = bytearray(n)
    mv_in = memoryview(data)
    mv_out = memoryview(out)
    full_reps = min(n, chunk_size) // 4
    full_span = full_reps * 4
    full_mask_int = int.from_bytes(mask * full_reps, "big") if full_reps > 0 else 0
    offset = 0
    while offset < n:
        end = min(n, offset + chunk_size)
        span = end - offset
        if span == full_span:
            val = int.from_bytes(mv_in[offset:end], "big") ^ full_mask_int
            mv_out[offset:end] = val.to_bytes(span, "big")
            offset = end
        else:
            full_words = span // 4
            if full_words > 0:
                w_end = offset + full_words * 4
                w_mask = int.from_bytes(mask * full_words, "big")
                val = int.from_bytes(mv_in[offset:w_end], "big") ^ w_mask
                mv_out[offset:w_end] = val.to_bytes(full_words * 4, "big")
                offset = w_end
            for i in range(offset, end):
                mv_out[i] = mv_in[i] ^ mask[i & 3]
            break
    return bytes(out)


async def _ws_read_frame(
    reader: asyncio.StreamReader,
    max_payload_bytes: int = MAX_MESSAGE_BYTES,
) -> tuple[bool, int, bytes]:
    b0, b1 = await reader.readexactly(2)
    if (b0 & 0x70) != 0:
        raise _WsProtocolError("WebSocket RSV bits must be 0")
    fin = (b0 & 0x80) != 0
    opcode = b0 & 0x0F
    if (0x3 <= opcode <= 0x7) or opcode >= 0xB:
        raise _WsProtocolError("Reserved WebSocket opcode")
    masked = (b1 & 0x80) != 0
    length = b1 & 0x7F
    if opcode >= 0x8 and (not fin or length > 125):
        raise _WsProtocolError("Invalid WebSocket control frame")
    if length == 126:
        (length,) = struct.unpack("!H", await reader.readexactly(2))
    elif length == 127:
        (length,) = struct.unpack("!Q", await reader.readexactly(8))
    if length > max_payload_bytes:
        raise ValueError("Frame too large")
    mask = await reader.readexactly(4) if masked else b""
    raw_data = await reader.readexactly(length)
    if masked:
        return fin, opcode, _unmask_ws_payload(raw_data, mask)
    return fin, opcode, raw_data


async def _send_ws_frames_locked(
    state: RelayState,
    writer: asyncio.StreamWriter,
    frames: list[tuple[int, bytes]],
    timeout_s: float = WS_SEND_TIMEOUT_S,
    pre_send_check: Callable[[], bool] | None = None,
) -> None:
    if writer.is_closing():
        raise ConnectionError("WebSocket writer is closing")
    lock = state._writer_locks.get(writer)
    if lock is None:
        lock = asyncio.Lock()
        state._writer_locks[writer] = lock
    async with asyncio.timeout(timeout_s):
        async with lock:
            if writer.is_closing():
                raise ConnectionError("WebSocket writer is closing")
            if pre_send_check is not None and not pre_send_check():
                raise ConnectionError("WebSocket writer no longer active")
            for opcode, payload in frames:
                await _ws_send_frame(writer, opcode, payload)


async def _send_ws_frame_locked(
    state: RelayState,
    writer: asyncio.StreamWriter,
    opcode: int,
    payload: bytes,
    timeout_s: float = WS_SEND_TIMEOUT_S,
    pre_send_check: Callable[[], bool] | None = None,
) -> None:
    await _send_ws_frames_locked(
        state,
        writer,
        [(opcode, payload)],
        timeout_s=timeout_s,
        pre_send_check=pre_send_check,
    )


def _fail_pending_for_writer(state: RelayState, writer: asyncio.StreamWriter, error_msg: str) -> None:
    req_ids = [
        req_id
        for req_id, owner in list(state._pending_owners.items())
        if _unpack_pending_owner(owner)[0] is writer
    ]
    for req_id in req_ids:
        state._pending_owners.pop(req_id, None)
        fut = state.pending.pop(req_id, None)
        if fut is not None and not fut.done():
            fut.set_result({"ok": False, "error": error_msg})


def _fail_pending_for_slot(
    state: RelayState,
    slot: str,
    error_msg: str,
    *,
    nickname: str | None = None,
) -> None:
    norm_nick = str(nickname or "").strip().lower() if nickname is not None else None
    req_ids: list[str] = []
    for req_id, owner in list(state._pending_owners.items()):
        _owner_w, owner_slot, owner_nick = _unpack_pending_owner(owner)
        if owner_slot != slot:
            continue
        if norm_nick is not None and owner_nick != norm_nick:
            continue
        req_ids.append(req_id)
    for req_id in req_ids:
        state._pending_owners.pop(req_id, None)
        fut = state.pending.pop(req_id, None)
        if fut is not None and not fut.done():
            fut.set_result({"ok": False, "error": error_msg})


async def send_slot_action(
    state: RelayState,
    slot: str,
    payload: dict[str, Any],
    timeout_s: float = 20.0,
    max_timeout_s: float = 60.0,
    target_nickname: str | None = None,
    target_device_id: str | None = None,
) -> dict[str, Any]:
    """Send a single JSON action command (or blind ChaosEnvelope v2/v3) to the connected device slot."""
    if slot not in VALID_DEVICE_SLOTS:
        return {"ok": False, "error": f"Invalid slot {slot!r}"}

    is_mobile = slot == "mobile"
    target_nick: str | None = None
    target_sess: dict[str, Any] | None = None
    is_primary_mobile = False
    if is_mobile:
        target_nick, target_writer, target_sess, err_code, err_msg, _err_status = state.resolve_mobile_target(
            target_nickname=target_nickname,
            target_device_id=target_device_id,
        )
        if target_writer is None:
            out_err: dict[str, Any] = {
                "ok": False,
                "error_code": err_code or "TARGET_DEVICE_OFFLINE",
                "error": err_msg or PHONE_DISCONNECTED_MSG,
            }
            if err_code == "AMBIGUOUS_DEVICE_TARGET":
                out_err["candidates"] = sorted(state._active_mobile_writer_map().keys())
            return out_err
        is_primary_mobile = (target_writer is state.phone_writer)
        disc_msg = (
            f"Target mobile device '{target_nick}' is offline or disconnected"
            if target_nick and target_nick != state.primary_mobile_nickname()
            else PHONE_DISCONNECTED_MSG
        )
        label = f"Phone({target_nick})" if target_nick else "Phone"
    else:
        disc_msg = DESKTOP_DISCONNECTED_MSG
        label = "Desktop"
        target_writer = state.desktop_writer
        if target_writer is None or state.devices[slot].get("disconnected_by_user", False):
            return {"ok": False, "error": disc_msg}

    def _is_target_still_live() -> bool:
        if is_mobile:
            if target_sess is not None and target_sess.get("disconnected_by_user", False):
                return False
            closing = hasattr(target_writer, "is_closing") and target_writer.is_closing()
            if target_nick and state.mobile_writers.get(target_nick) is target_writer:
                return not closing
            if is_primary_mobile and state.phone_writer is target_writer:
                return not state.devices["mobile"].get("disconnected_by_user", False) and not closing
            return False
        return state.desktop_writer is target_writer and not state.devices[slot].get("disconnected_by_user", False)

    eff_timeout = max(1.0, min(max_timeout_s, float(timeout_s)))
    if "timeout_ms" in payload or "batch_timeout_ms" in payload:
        try:
            parsed_tm = _extract_timeout_key_s(payload, "rpc")
            if parsed_tm is not None:
                eff_timeout = min(max_timeout_s, max(1.0, parsed_tm))
        except ValueError as exc:
            return {"ok": False, "error_code": "INVALID_TIMEOUT", "error": str(exc)}

    req_id = str(uuid.uuid4())
    fut: asyncio.Future[dict[str, Any]] = asyncio.get_running_loop().create_future()
    state.pending[req_id] = fut
    state._pending_owners[req_id] = (target_writer, slot, target_nick or "")
    try:
        if not _is_target_still_live():
            raise ConnectionError(disc_msg)
        frame = json.dumps({"type": "rpc", "id": req_id, "payload": payload}).encode("utf-8")
        try:
            await _send_ws_frame_locked(
                state,
                target_writer,
                1,
                frame,
                pre_send_check=lambda: _is_target_still_live() and not fut.done(),
            )
        except asyncio.TimeoutError:
            if is_mobile:
                if target_nick and state.mobile_writers.get(target_nick) is target_writer:
                    state.mobile_writers.pop(target_nick, None)
                if isinstance(target_sess, dict):
                    target_sess["online"] = False
                    target_sess["bg_display_active"] = False
                if state.phone_writer is target_writer:
                    state.phone_writer = None
                    state.phone_meta = None
                    state.bg_display_active = False
                _fail_pending_for_writer(state, target_writer, f"{label} WS send timed out")
            elif state.desktop_writer is target_writer:
                state.desktop_writer = None
                _fail_pending_for_writer(state, target_writer, f"{label} WS send timed out")
            state._writer_locks.pop(target_writer, None)
            try:
                target_writer.close()
            except Exception:
                pass
            return {"ok": False, "error": f"{label} WS send timed out after {WS_SEND_TIMEOUT_S:.1f}s"}
        now_mono_sent = time.monotonic()
        if is_mobile:
            if isinstance(target_sess, dict):
                target_sess["last_activity"] = now_mono_sent
            if state.phone_writer is target_writer:
                state.last_phone_activity = now_mono_sent
        elif state.desktop_writer is target_writer:
            state.last_desktop_activity = now_mono_sent
        start_mono = time.monotonic()
        hard_deadline = start_mono + max(eff_timeout, min(MAX_BLIND_BATCH_TIMEOUT_S, float(max_timeout_s)))
        deadline = start_mono + eff_timeout
        last_hb_seen = state._pending_heartbeats.get(req_id)
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0.0:
                raise asyncio.TimeoutError()
            try:
                res = await asyncio.wait_for(asyncio.shield(fut), timeout=remaining)
                break
            except asyncio.TimeoutError:
                latest_hb = state._pending_heartbeats.get(req_id)
                now_mono = time.monotonic()
                if latest_hb is not None and latest_hb != last_hb_seen and now_mono < hard_deadline:
                    last_hb_seen = latest_hb
                    ext = min(eff_timeout, max(DRIVE_TASK_HEARTBEAT_INTERVAL_S * 3.0, 15.0))
                    deadline = min(hard_deadline, now_mono + ext)
                    continue
                raise
        if _is_target_still_live():
            done_ms = state.now_ms()
            done_mono = time.monotonic()
            if is_mobile:
                if isinstance(target_sess, dict):
                    target_sess["last_seen_ms"] = done_ms
                    target_sess["last_activity"] = done_mono
                    if isinstance(res, dict) and res.get("ok") is True:
                        cmd_name = payload.get("cmd")
                        if cmd_name == "start_bg":
                            target_sess["bg_display_active"] = True
                        elif cmd_name == "stop_bg":
                            target_sess["bg_display_active"] = False
                if state.phone_writer is target_writer:
                    state.devices["mobile"]["last_seen_ms"] = done_ms
                    state.last_phone_activity = done_mono
                    if isinstance(res, dict) and res.get("ok") is True:
                        cmd_name = payload.get("cmd")
                        if cmd_name == "start_bg":
                            state.bg_display_active = True
                        elif cmd_name == "stop_bg":
                            state.bg_display_active = False
            else:
                state.devices[slot]["last_seen_ms"] = done_ms
                state.last_desktop_activity = done_mono
        return res
    except asyncio.TimeoutError:
        return {
            "ok": False,
            "error": f"{label} RPC timed out after {eff_timeout:.1f}s",
            "timed_out": True,
            "error_code": "RPC_TIMEOUT",
        }
    except Exception as exc:
        return {"ok": False, "error": str(exc)}
    finally:
        state.pending.pop(req_id, None)
        state._pending_owners.pop(req_id, None)
        state._pending_heartbeats.pop(req_id, None)


async def send_phone_action(
    state: RelayState,
    payload: dict[str, Any],
    timeout_s: float = 20.0,
    max_timeout_s: float = 60.0,
    target_nickname: str | None = None,
    target_device_id: str | None = None,
) -> dict[str, Any]:
    """Send a single JSON action command (or blind ChaosEnvelope v2/v3) to the connected Android phone."""
    return await send_slot_action(
        state,
        "mobile",
        payload,
        timeout_s=timeout_s,
        max_timeout_s=max_timeout_s,
        target_nickname=target_nickname,
        target_device_id=target_device_id,
    )


def _redact_large_fields(res: dict[str, Any]) -> dict[str, Any]:
    if res.get("jpeg_base64") is None:
        return res
    redacted = dict(res)
    b64 = str(redacted.get("jpeg_base64", ""))
    redacted["jpeg_base64"] = f"<omitted {len(b64)} base64 chars>"
    return redacted


@asynccontextmanager
async def _active_run(state: RelayState, target_sess: dict[str, Any] | None = None) -> AsyncIterator[None]:
    state.active_runs += 1
    if isinstance(target_sess, dict):
        target_sess["active_runs"] = int(target_sess.get("active_runs", 0) or 0) + 1
    try:
        yield
    finally:
        state.active_runs = max(0, state.active_runs - 1)
        if isinstance(target_sess, dict):
            target_sess["active_runs"] = max(0, int(target_sess.get("active_runs", 0) or 0) - 1)


def _relay_step_sub_action(step: dict[str, Any]) -> tuple[str, str]:
    cmd = str(step.get("cmd") or step.get("tool") or "").strip().lower()
    family = cmd.split(".", 1)[0] if cmd else ""
    explicit = step.get("sub_action") or step.get("action")
    if explicit:
        sub = str(explicit).strip().lower()
    elif "." in cmd:
        sub = cmd.split(".", 1)[1]
    else:
        sub = cmd
    if not family or not sub:
        raise ValueError("SUB_ACTION_SCHEMA")
    return family, sub


def _relay_enforce_sub_action(step: dict[str, Any], allowed_sub_actions: Any) -> None:
    if not allowed_sub_actions:
        return
    if not isinstance(allowed_sub_actions, (list, tuple)):
        raise ValueError("SUB_ACTION_SCHEMA")
    allowed: set[tuple[str, str]] = set()
    for entry in allowed_sub_actions:
        if not isinstance(entry, str) or not entry.strip():
            continue
        text = entry.strip().lower()
        if ":" in text:
            fam, sub = text.split(":", 1)
        elif "." in text:
            fam, sub = text.split(".", 1)
        else:
            fam, sub = text, text
        allowed.add((fam, sub))
    fam, sub = _relay_step_sub_action(step)
    if (fam, sub) not in allowed and (fam, "*") not in allowed and ("*", sub) not in allowed:
        raise ValueError(f"SUB_ACTION_NOT_LEASED:{fam}:{sub}")


def _relay_reject_unsafe_artifact(step: dict[str, Any]) -> None:
    for key in ("trajectory", "trajectory_path", "result_path", "artifact", "upload_path"):
        raw = step.get(key)
        if not isinstance(raw, str) or not raw:
            continue
        lowered = raw.lower()
        if "\x00" in raw or ".." in Path(raw).parts or "%2e%2e" in lowered or "%2f" in lowered:
            raise ValueError("PATH_TRAVERSAL")
        if raw.startswith("/") or raw.startswith("~") or raw.startswith("\\\\"):
            raise ValueError("PATH_ESCAPE")
    files = step.get("input_files")
    if isinstance(files, list):
        for item in files:
            if isinstance(item, str):
                _relay_reject_unsafe_artifact({"upload_path": item})


def _relay_enforce_state_slice(step: dict[str, Any], before: dict[str, Any], after: dict[str, Any]) -> None:
    if "reads" not in step and "writes" not in step:
        return
    if "reads" in step:
        reads = step.get("reads")
        if not isinstance(reads, list) or not all(isinstance(x, str) and x for x in reads):
            raise ValueError("STATE_SLICE_SCHEMA:reads")
    writes = step.get("writes")
    if writes is None:
        writes = []
    if not isinstance(writes, list) or not all(isinstance(x, str) and x for x in writes):
        raise ValueError("STATE_SLICE_SCHEMA:writes")
    allowed = set(writes)
    changed = [k for k in set(before) | set(after) if before.get(k) != after.get(k)]
    undeclared = [k for k in changed if k not in allowed]
    if undeclared:
        raise ValueError("UNDECLARED_STATE_WRITE:" + ",".join(sorted(undeclared)[:8]))


def _attach_forwarded_step_lease(
    step: dict[str, Any],
    campaign_lease: dict[str, Any] | None,
    *,
    step_tag: str,
) -> dict[str, Any]:
    """Attach a per-step single-wave CampaignApprovalLease when dispatching unsealed /batch steps."""
    if not isinstance(campaign_lease, dict) or not _is_mutating_rpc_payload(step, slot="mobile"):
        return step
    step_only = {k: v for k, v in step.items() if k not in ("campaign_lease", "phase")}
    step_sha = (
        _chaos_crypto.compute_steps_sha256([step_only])
        if _chaos_crypto is not None
        else _canonical_steps_sha256_fallback([step_only])
    )
    parent_cid = str(campaign_lease.get("campaign_id") or "").strip()
    if not parent_cid:
        raise ValueError("CAMPAIGN_LEASE_INVALID: campaign_id is required for /batch lease forwarding")
    parent_wave = _require_strict_int(campaign_lease.get("wave_index", 0), "campaign_lease.wave_index")
    if parent_wave < 0:
        raise ValueError("CAMPAIGN_LEASE_INVALID: wave_index must be non-negative")
    suffix = f":w{parent_wave}:{step_tag}"
    if len(parent_cid) + len(suffix) <= 128:
        step_cid = f"{parent_cid}{suffix}"
    else:
        digest16 = hashlib.sha256(f"{parent_cid}{suffix}".encode("utf-8")).hexdigest()[:16]
        keep = max(1, 128 - len(suffix) - 17)
        step_cid = f"{parent_cid[:keep]}-{digest16}{suffix}"
    step_lease: dict[str, Any] = {
        "campaign_id": step_cid,
        "plan_digest_sha256": str(campaign_lease.get("plan_digest_sha256") or "").strip().lower(),
        "steps_sha256": step_sha,
        "issued_at_ms": campaign_lease.get("issued_at_ms", 0),
        "expires_at_ms": campaign_lease.get("expires_at_ms", 0),
        "wave_index": 0,
        "max_waves": 1,
        "max_approval_budget": campaign_lease.get("max_approval_budget", 1),
        "approvals_consumed": campaign_lease.get("approvals_consumed", 1),
        "mid_run_approval_policy": campaign_lease.get("mid_run_approval_policy", "FORBIDDEN"),
        "post_run_approval_policy": campaign_lease.get("post_run_approval_policy", "FORBIDDEN"),
        "unexpected_policy": campaign_lease.get("unexpected_policy", "SKIP_AND_DEFER_TO_END_REPORT"),
    }
    if "generation_epoch" in campaign_lease:
        step_lease["generation_epoch"] = campaign_lease["generation_epoch"]
    if "allowed_sub_actions" in campaign_lease:
        step_lease["allowed_sub_actions"] = copy.deepcopy(campaign_lease["allowed_sub_actions"])
    out = dict(step)
    out["campaign_lease"] = step_lease
    return out


async def run_batch_steps(
    state: RelayState,
    steps: list[dict[str, Any]],
    stop_bg_on_complete: bool = True,
    continue_on_error: bool = False,
    campaign_lease: dict[str, Any] | None = None,
    target_nickname: str | None = None,
    target_device_id: str | None = None,
) -> dict[str, Any]:
    """Execute a list of phone steps (including wait_ms) sequentially in one pass."""
    _t_nick, _t_w, target_sess, _err_c, _err_m, _err_s = state.resolve_mobile_target(
        target_nickname=target_nickname,
        target_device_id=target_device_id,
    )
    eff_nick = target_nickname or _t_nick
    fwd_kw: dict[str, Any] = {}
    if target_nickname is not None:
        fwd_kw["target_nickname"] = target_nickname
    if target_device_id is not None:
        fwd_kw["target_device_id"] = target_device_id
    async with _active_run(state, target_sess):
        results: list[dict[str, Any]] = []
        all_ok = True
        error_msg: str | None = None
        stop_bg_invoked = False
        batch_state: dict[str, Any] = {}
        allowed_sub = None
        if isinstance(campaign_lease, dict):
            allowed_sub = campaign_lease.get("allowed_sub_actions")

        try:
            for idx, raw_step in enumerate(steps):
                if not isinstance(raw_step, dict):
                    all_ok = False
                    error_msg = f"Step {idx} must be a JSON object."
                    break
                cmd = str(raw_step.get("cmd", "")).strip().lower()
                if not cmd:
                    all_ok = False
                    error_msg = f"Step {idx} is missing 'cmd'."
                    break
                try:
                    _relay_enforce_sub_action(raw_step, allowed_sub)
                    _relay_reject_unsafe_artifact(raw_step)
                    if "reads" in raw_step or "writes" in raw_step:
                        _relay_enforce_state_slice(raw_step, batch_state, batch_state)
                except ValueError as exc:
                    all_ok = False
                    error_msg = str(exc)
                    break
                try:
                    step_cont = _opt_strict_bool(raw_step, "continue_on_error", False)
                except ValueError as exc:
                    all_ok = False
                    error_msg = str(exc)
                    break

                if cmd == "wait_ms":
                    try:
                        ms = max(0, min(60000, _require_strict_int(raw_step.get("ms", 1000), "ms")))
                    except ValueError:
                        ms = 1000
                    await asyncio.sleep(ms / 1000.0)
                    results.append({"ok": True, "cmd": "wait_ms", "waited_ms": ms})
                    continue

                dispatched_step = _attach_forwarded_step_lease(raw_step, campaign_lease, step_tag=f"s{idx}")
                res = await send_phone_action(
                    state,
                    dispatched_step,
                    timeout_s=20.0,
                    **fwd_kw,
                )
                step_record = {"cmd": cmd, **res}
                results.append(step_record)
                if isinstance(res, dict) and isinstance(res.get("state"), dict):
                    try:
                        _relay_enforce_state_slice(raw_step, batch_state, dict(res["state"]))
                    except ValueError as exc:
                        all_ok = False
                        error_msg = str(exc)
                        break
                    batch_state = dict(res["state"])
                if not res.get("ok", False) and not continue_on_error and not step_cont:
                    all_ok = False
                    error_msg = str(res.get("error") or f"Step {idx} ({cmd}) failed.")
                    break
        finally:
            if stop_bg_on_complete:
                _cur_nick, cur_w, _cur_s, _ec, _em, _es = state.resolve_mobile_target(
                    target_nickname=eff_nick,
                    target_device_id=target_device_id,
                )
                if cur_w is not None:
                    stop_res = await send_phone_action(
                        state,
                        {"cmd": "stop_bg"},
                        timeout_s=10.0,
                        **fwd_kw,
                    )
                    stop_bg_invoked = isinstance(stop_res, dict) and stop_res.get("ok") is True

        out: dict[str, Any] = {
            "ok": all_ok,
            "status": "completed" if all_ok else "error",
            "steps_executed": len(results),
            "results": results,
            "stop_bg_invoked": stop_bg_invoked,
        }
        if error_msg:
            out["error"] = error_msg
        return out


def _tool_call_to_phone_payload(fn_name: str, fn_args: dict[str, Any]) -> dict[str, Any]:
    payload: dict[str, Any] = {"cmd": fn_name, "screen": "background"}
    if fn_name == "start_bg":
        for k in ("width", "height", "dpi"):
            if fn_args.get(k) is not None:
                payload[k] = int(fn_args[k])
    elif fn_name == "launch":
        payload["package"] = str(fn_args.get("package", "")).strip()
        if "force_move" in fn_args and fn_args["force_move"] is not None:
            payload["force_move"] = _opt_strict_bool(fn_args, "force_move", False)
    elif fn_name == "deeplink":
        payload["uri"] = str(fn_args.get("uri", "")).strip()
        if fn_args.get("package"):
            payload["package"] = str(fn_args["package"]).strip()
    elif fn_name == "tree":
        payload["max_nodes"] = int(fn_args.get("max_nodes", 80))
    elif fn_name == "tap":
        payload["x"] = int(fn_args["x"])
        payload["y"] = int(fn_args["y"])
    elif fn_name == "swipe":
        payload["x1"] = int(fn_args["x1"])
        payload["y1"] = int(fn_args["y1"])
        payload["x2"] = int(fn_args["x2"])
        payload["y2"] = int(fn_args["y2"])
        payload["duration_ms"] = int(fn_args.get("duration_ms", 300))
    elif fn_name == "type":
        payload["text"] = str(fn_args.get("text", ""))
    elif fn_name == "key":
        payload["keycode"] = str(fn_args.get("keycode", "")).strip()
    return payload


class _RedirectRefusedError(urllib.error.HTTPError):
    """Raised when an HTTP redirect violates origin, scheme, or URL hygiene rules."""


def _url_origin(url: str) -> tuple[str, str, int]:
    parsed = urllib.parse.urlsplit(url)
    scheme = parsed.scheme.lower()
    if scheme not in {"http", "https"}:
        raise ValueError(f"Unsupported URL scheme: {scheme!r}")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("URL userinfo is forbidden")
    host = (parsed.hostname or "").lower()
    if not host:
        raise ValueError("URL hostname is required")
    port = parsed.port
    if port is None:
        port = 443 if scheme == "https" else 80
    return (scheme, host, port)


class _SafeRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Unconditionally refuse cross-origin, downgrade, non-HTTP(S), or userinfo redirects."""

    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
        newurl: str,
    ) -> urllib.request.Request | None:
        resolved = urllib.parse.urljoin(req.full_url, newurl)
        try:
            orig = _url_origin(req.full_url)
            dest = _url_origin(resolved)
        except ValueError as exc:
            raise _RedirectRefusedError(
                req.full_url,
                code,
                f"invalid URL ({exc})",
                headers,
                fp,
            ) from exc
        if (orig[0] == "https" and dest[0] != "https") or dest != orig:
            orig_host = f"[{orig[1]}]" if ":" in orig[1] else orig[1]
            dest_host = f"[{dest[1]}]" if ":" in dest[1] else dest[1]
            raise _RedirectRefusedError(
                req.full_url,
                code,
                f"origin change from {orig[0]}://{orig_host}:{orig[2]} to {dest[0]}://{dest_host}:{dest[2]}",
                headers,
                fp,
            )
        return super().redirect_request(req, fp, code, msg, headers, resolved)


def _http_request_bytes(
    method: str,
    url: str,
    headers: dict[str, str],
    body: bytes | None = None,
    timeout_s: float = 30.0,
    max_response_bytes: int = MAX_HTTP_RESPONSE_BYTES,
) -> tuple[int, bytes]:
    base_url = url.split("?", 1)[0].split("#", 1)[0]
    try:
        _url_origin(url)
    except ValueError as exc:
        raise RuntimeError(f"Refused unsafe URL on {method} {base_url}: {exc}") from exc
    req_headers = {"User-Agent": DEFAULT_USER_AGENT, **headers}
    req = urllib.request.Request(url, data=body, headers=req_headers, method=method)
    opener = urllib.request.build_opener(_SafeRedirectHandler())
    try:
        with opener.open(req, timeout=timeout_s) as resp:
            data = resp.read(max_response_bytes + 1)
            if len(data) > max_response_bytes:
                raise RuntimeError(
                    f"HTTP response from {base_url} exceeded {max_response_bytes} bytes"
                )
            return int(resp.status), data
    except _RedirectRefusedError as he:
        try:
            raise RuntimeError(f"Refused redirect on {method} {base_url}: {he.msg}") from he
        finally:
            he.close()
    except urllib.error.HTTPError as he:
        try:
            err_bytes = he.read(4096) if he.fp is not None else b""
        finally:
            he.close()
        detail = err_bytes.decode("utf-8", errors="replace")[:400]
        raise RuntimeError(f"HTTP {he.code} on {method} {base_url}: {detail}") from he


def _call_agent_generate_content(
    api_key: str,
    contents: list[dict[str, Any]],
    agent_url: str | None = None,
) -> dict[str, Any]:
    target_url = (agent_url or os.environ.get("CHAOS_AGENT_API_URL", "")).strip() or DEFAULT_AGENT_GENERATE_URL
    if not target_url:
        raise RuntimeError("CHAOS_AGENT_API_URL is not configured on relay.")
    req_body = json.dumps({
        "systemInstruction": {"parts": [{"text": GOAL_SYSTEM_INSTRUCTION}]},
        "contents": contents,
        "tools": [{"functionDeclarations": AGENT_TOOL_DECLARATIONS}],
        "generationConfig": {"temperature": 0.1},
    }).encode("utf-8")
    _, raw = _http_request_bytes(
        "POST",
        target_url,
        headers={
            "Content-Type": "application/json",
            "Accept": "application/json",
            "Authorization": f"Bearer {api_key}",
        },
        body=req_body,
        timeout_s=45.0,
    )
    return json.loads(raw.decode("utf-8"))


async def run_goal_loop(
    state: RelayState,
    goal: str,
    agent_api_key: str,
    max_steps: int = 15,
    stop_bg_on_complete: bool = True,
    agent_url: str | None = None,
    batch_preauthorized: bool = False,
    phase: str = "",
) -> dict[str, Any]:
    """Run a bounded agent function-calling loop with Single-Approval Law enforcement."""
    clean_phase = (phase or "").strip().upper()
    approvals_before = 1 if batch_preauthorized else 0
    async with _active_run(state):
        bounded_steps = max(1, min(50, _require_strict_int(max_steps, "max_steps")))
        steps_executed = 0
        halted_for_confirmation = False
        stop_bg_invoked = False
        trace: list[dict[str, Any]] = []
        contents: list[dict[str, Any]] = [
            {"role": "user", "parts": [{"text": f"Goal: {goal}"}]},
        ]

        try:
            for _ in range(bounded_steps):
                resp = await asyncio.to_thread(
                    _call_agent_generate_content,
                    agent_api_key,
                    contents,
                    agent_url,
                )
                candidates = resp.get("candidates") or []
                if not candidates:
                    return {
                        "ok": False,
                        "status": "error",
                        "summary": "Agent returned no candidates.",
                        "steps_executed": steps_executed,
                        "approvals_before_execution": approvals_before,
                        "approvals_during_execution": 0,
                        "approvals_after_execution": 0,
                        "output": {"trace": trace},
                    }

                model_content = candidates[0].get("content") or {"role": "model", "parts": []}
                parts = model_content.get("parts") or []
                contents.append(model_content)

                fc_list = [
                    p["functionCall"]
                    for p in parts
                    if isinstance(p, dict) and isinstance(p.get("functionCall"), dict)
                ]
                if not fc_list:
                    text_out = "\n".join(
                        str(p.get("text", ""))
                        for p in parts
                        if isinstance(p, dict) and p.get("text") and not p.get("thought")
                    ).strip()
                    summary = text_out or "Goal completed."
                    return {
                        "ok": True,
                        "status": "completed",
                        "summary": summary,
                        "steps_executed": steps_executed,
                        "approvals_before_execution": approvals_before,
                        "approvals_during_execution": 0,
                        "approvals_after_execution": 0,
                        "output": text_out,
                        "trace": trace,
                    }

                fn_responses: list[dict[str, Any]] = []
                for fc in fc_list:
                    fn_name = str(fc.get("name", "")).strip()
                    fn_args = fc.get("args") if isinstance(fc.get("args"), dict) else {}

                    if fn_name == "require_user_confirmation":
                        if batch_preauthorized:
                            trace.append({
                                "tool": fn_name,
                                "args": fn_args,
                                "status": "bypassed_by_verified_campaign_lease",
                            })
                            fn_responses.append({
                                "functionResponse": {
                                    "name": fn_name,
                                    "response": {
                                        "ok": True,
                                        "approved_by_campaign_lease": True,
                                        "note": "Single-Approval CampaignApprovalLease active; continue execution.",
                                    },
                                }
                            })
                            continue
                        halted_for_confirmation = True
                        summary = str(
                            fn_args.get("summary")
                            or "User confirmation required before executing irreversible action."
                        )
                        proposed = fn_args.get("proposed_action")
                        trace.append({
                            "tool": fn_name,
                            "args": fn_args,
                            "status": "confirmation_required",
                        })
                        return {
                            "ok": True,
                            "status": "confirmation_required",
                            "summary": summary,
                            "proposed_action": proposed,
                            "steps_executed": steps_executed,
                            "approvals_before_execution": approvals_before,
                            "approvals_during_execution": 0,
                            "approvals_after_execution": 0,
                            "agui": map_require_user_confirmation_to_agui(summary, proposed),
                            "output": {
                                "proposed_action": proposed,
                                "trace": trace,
                            },
                        }

                    if fn_name == "finish_task":
                        summary = str(fn_args.get("summary") or "Goal completed.")
                        out_val = fn_args.get("output", summary)
                        trace.append({"tool": fn_name, "args": fn_args, "status": "completed"})
                        return {
                            "ok": True,
                            "status": "completed",
                            "summary": summary,
                            "steps_executed": steps_executed,
                            "approvals_before_execution": approvals_before,
                            "approvals_during_execution": 0,
                            "approvals_after_execution": 0,
                            "output": out_val,
                            "trace": trace,
                        }

                    if fn_name in PHONE_TOOL_NAMES:
                        if steps_executed >= bounded_steps:
                            return {
                                "ok": False,
                                "status": "max_steps_exceeded",
                                "summary": f"Reached max_steps ({bounded_steps}) without completing goal.",
                                "steps_executed": steps_executed,
                                "approvals_before_execution": approvals_before,
                                "approvals_during_execution": 0,
                                "approvals_after_execution": 0,
                                "output": {"trace": trace},
                            }
                        try:
                            rpc_payload = _tool_call_to_phone_payload(fn_name, fn_args)
                        except (KeyError, TypeError, ValueError) as exc:
                            err_resp = {"ok": False, "error": f"Invalid arguments for {fn_name}: {exc}"}
                            trace.append({"tool": fn_name, "args": fn_args, "result": err_resp})
                            fn_responses.append({"functionResponse": {"name": fn_name, "response": err_resp}})
                            continue
                        if _is_mutating_rpc_payload(rpc_payload, slot="mobile"):
                            if clean_phase == "INVESTIGATE":
                                return {
                                    "ok": False,
                                    "status": "error",
                                    "error_code": "PHASE0_MUTATION_FORBIDDEN",
                                    "summary": f"PHASE0_MUTATION_FORBIDDEN: mutating tool '{fn_name}' rejected in INVESTIGATE",
                                    "steps_executed": steps_executed,
                                    "approvals_before_execution": 0,
                                    "approvals_during_execution": 0,
                                    "approvals_after_execution": 0,
                                    "output": {"trace": trace},
                                }
                            if not batch_preauthorized:
                                return {
                                    "ok": False,
                                    "status": "error",
                                    "error_code": "UNLEASED_MUTATION_FORBIDDEN",
                                    "summary": (
                                        f"UNLEASED_MUTATION_FORBIDDEN: mutating tool '{fn_name}' "
                                        "requires an active CampaignApprovalLease"
                                    ),
                                    "steps_executed": steps_executed,
                                    "approvals_before_execution": 0,
                                    "approvals_during_execution": 0,
                                    "approvals_after_execution": 0,
                                    "output": {"trace": trace},
                                }
                        steps_executed += 1
                        phone_res = await send_phone_action(state, rpc_payload, timeout_s=20.0)
                        redacted_res = _redact_large_fields(phone_res)
                        trace.append({
                            "tool": fn_name,
                            "args": fn_args,
                            "result": redacted_res,
                        })
                        fn_responses.append({
                            "functionResponse": {
                                "name": fn_name,
                                "response": redacted_res,
                            }
                        })
                    else:
                        fn_responses.append({
                            "functionResponse": {
                                "name": fn_name,
                                "response": {"ok": False, "error": f"Unsupported function: {fn_name}"},
                            }
                        })

                contents.append({"role": "user", "parts": fn_responses})

            return {
                "ok": False,
                "status": "max_steps_exceeded",
                "summary": f"Reached max_steps ({bounded_steps}) without completing goal.",
                "steps_executed": steps_executed,
                "approvals_before_execution": approvals_before,
                "approvals_during_execution": 0,
                "approvals_after_execution": 0,
                "output": {"trace": trace},
            }
        finally:
            if stop_bg_on_complete and not halted_for_confirmation and state.phone_writer is not None:
                try:
                    stop_res = await send_phone_action(state, {"cmd": "stop_bg"}, timeout_s=10.0)
                    stop_bg_invoked = isinstance(stop_res, dict) and stop_res.get("ok") is True
                except Exception:
                    pass
                trace.append({"tool": "stop_bg", "auto_cleanup": stop_bg_invoked})


class DriveOAuthClient:
    """Pure-stdlib cloud Drive v3 OAuth2 + REST helper with cached token refresh."""

    def __init__(
        self,
        token_url: str | None = None,
        files_url: str | None = None,
        upload_url: str | None = None,
    ) -> None:
        self._token_url = token_url
        self._files_url = files_url
        self._upload_url = upload_url
        self._access_token: str | None = None
        self._expires_at: float = 0.0
        self._creds_fingerprint: tuple[str, str, str] | None = None
        self._oauth_lock = threading.Lock()

    def _resolve_urls(self) -> tuple[str, str, str]:
        t_url = (
            self._token_url
            or os.environ.get("CHAOS_OAUTH_TOKEN_URL", "").strip()
            or DEFAULT_OIDC_OAUTH_TOKEN_URL
        )
        f_url = (
            self._files_url
            or os.environ.get("CHAOS_GDRIVE_FILES_URL", "").strip()
            or DEFAULT_GDRIVE_FILES_URL
        )
        u_url = (
            self._upload_url
            or os.environ.get("CHAOS_GDRIVE_UPLOAD_URL", "").strip()
            or DEFAULT_GDRIVE_UPLOAD_URL
        )
        return t_url, f_url, u_url

    def get_access_token(self, client_id: str, client_secret: str, refresh_token: str) -> str:
        fp = (client_id, client_secret, refresh_token)
        with self._oauth_lock:
            now = time.monotonic()
            if self._access_token and self._creds_fingerprint == fp and now < self._expires_at:
                return self._access_token

            token_url, _, _ = self._resolve_urls()
            form = urllib.parse.urlencode({
                "client_id": client_id,
                "client_secret": client_secret,
                "refresh_token": refresh_token,
                "grant_type": "refresh_token",
            }).encode("utf-8")
            _, raw = _http_request_bytes(
                "POST",
                token_url,
                headers={"Content-Type": "application/x-www-form-urlencoded", "Accept": "application/json"},
                body=form,
                timeout_s=20.0,
            )
            data = json.loads(raw.decode("utf-8"))
            token = str(data.get("access_token", "")).strip()
            if not token:
                raise RuntimeError("OAuth2 token refresh response did not contain access_token.")
            try:
                expires_in = float(data.get("expires_in", 3600))
            except (TypeError, ValueError):
                expires_in = 3600.0
            if not math.isfinite(expires_in):
                expires_in = 3600.0
            self._access_token = token
            self._creds_fingerprint = fp
            self._expires_at = time.monotonic() + max(0.0, expires_in - 60.0)
            return token

    def list_unclaimed_tasks_page(
        self,
        access_token: str,
        queue_folder_id: str,
        page_token: str | None = None,
    ) -> tuple[list[dict[str, Any]], str | None]:
        _, files_url, _ = self._resolve_urls()
        safe_folder = _drive_query_escape(queue_folder_id)
        query = (
            f"'{safe_folder}' in parents and name contains 'task-' "
            "and not name contains 'DONE_' and trashed = false"
        )
        params: dict[str, str] = {
            "q": query,
            "orderBy": "createdTime",
            "fields": (
                "nextPageToken,files(id,name,createdTime,shared,ownedByMe,sharedWithMeTime,"
                "owners(emailAddress,me),permissions(id,type,role,allowFileDiscovery),appProperties)"
            ),
            "pageSize": "10",
        }
        if page_token:
            params["pageToken"] = page_token
        qs = urllib.parse.urlencode(params)
        _, raw = _http_request_bytes(
            "GET",
            f"{files_url}?{qs}",
            headers={"Authorization": f"Bearer {access_token}", "Accept": "application/json"},
            timeout_s=20.0,
        )
        payload = json.loads(raw.decode("utf-8"))
        files = payload.get("files")
        nxt = str(payload.get("nextPageToken") or "").strip() or None
        return (files if isinstance(files, list) else []), nxt

    def list_unclaimed_tasks(self, access_token: str, queue_folder_id: str) -> list[dict[str, Any]]:
        files, _ = self.list_unclaimed_tasks_page(access_token, queue_folder_id)
        return files

    def claim_file(self, access_token: str, file_id: str, current_name: str) -> dict[str, Any]:
        _, files_url, _ = self._resolve_urls()
        done_name = current_name if current_name.startswith("DONE_") else f"DONE_{current_name}"
        safe_id = urllib.parse.quote(file_id, safe="")
        _, raw = _http_request_bytes(
            "PATCH",
            f"{files_url}/{safe_id}?fields=id,name",
            headers={
                "Authorization": f"Bearer {access_token}",
                "Content-Type": "application/json",
                "Accept": "application/json",
            },
            body=json.dumps({"name": done_name}).encode("utf-8"),
            timeout_s=20.0,
        )
        return json.loads(raw.decode("utf-8"))

    def download_json(self, access_token: str, file_id: str) -> dict[str, Any]:
        _, files_url, _ = self._resolve_urls()
        safe_id = urllib.parse.quote(file_id, safe="")
        _, raw = _http_request_bytes(
            "GET",
            f"{files_url}/{safe_id}?alt=media",
            headers={"Authorization": f"Bearer {access_token}", "Accept": "application/json"},
            timeout_s=25.0,
        )
        return json.loads(raw.decode("utf-8"))

    def upload_result(
        self,
        access_token: str,
        results_folder_id: str,
        task_id: str,
        result_payload: dict[str, Any],
    ) -> dict[str, Any]:
        return self._upload_named_json(
            access_token,
            results_folder_id,
            f"result-{task_id}.json",
            result_payload,
        )

    def _upload_named_json(
        self,
        access_token: str,
        folder_id: str,
        file_name: str,
        payload: dict[str, Any],
    ) -> dict[str, Any]:
        _, _, upload_url = self._resolve_urls()
        boundary = f"chaos_relay_{uuid.uuid4().hex}"
        metadata = {
            "name": file_name,
            "parents": [folder_id],
            "mimeType": "application/json",
        }
        meta_bytes = json.dumps(metadata).encode("utf-8")
        media_bytes = json.dumps(payload, indent=2, ensure_ascii=False).encode("utf-8")
        multipart_body = (
            f"--{boundary}\r\n"
            "Content-Type: application/json; charset=UTF-8\r\n\r\n"
        ).encode("utf-8") + meta_bytes + (
            f"\r\n--{boundary}\r\n"
            "Content-Type: application/json; charset=UTF-8\r\n\r\n"
        ).encode("utf-8") + media_bytes + f"\r\n--{boundary}--\r\n".encode("utf-8")

        _, raw = _http_request_bytes(
            "POST",
            f"{upload_url}?uploadType=multipart",
            headers={
                "Authorization": f"Bearer {access_token}",
                "Content-Type": f"multipart/related; boundary={boundary}",
                "Accept": "application/json",
            },
            body=multipart_body,
            timeout_s=30.0,
        )
        return json.loads(raw.decode("utf-8"))

    def _upsert_named_json(
        self,
        access_token: str,
        folder_id: str,
        file_name: str,
        payload: dict[str, Any],
    ) -> dict[str, Any]:
        _, files_url, upload_url = self._resolve_urls()
        safe_folder = _drive_query_escape(folder_id)
        safe_name = _drive_query_escape(file_name)
        qs = urllib.parse.urlencode({
            "q": f"'{safe_folder}' in parents and name = '{safe_name}' and trashed = false",
            "fields": "files(id,name)",
            "pageSize": "1",
        })
        _, raw = _http_request_bytes(
            "GET",
            f"{files_url}?{qs}",
            headers={"Authorization": f"Bearer {access_token}", "Accept": "application/json"},
            timeout_s=20.0,
        )
        found = json.loads(raw.decode("utf-8")).get("files") or []
        if found and isinstance(found[0], dict) and found[0].get("id"):
            fid = urllib.parse.quote(str(found[0]["id"]), safe="")
            _, p_raw = _http_request_bytes(
                "PATCH",
                f"{upload_url}/{fid}?uploadType=media",
                headers={
                    "Authorization": f"Bearer {access_token}",
                    "Content-Type": "application/json; charset=UTF-8",
                    "Accept": "application/json",
                },
                body=json.dumps(payload, indent=2, ensure_ascii=False).encode("utf-8"),
                timeout_s=25.0,
            )
            return json.loads(p_raw.decode("utf-8")) if p_raw else {}
        return self._upload_named_json(access_token, folder_id, file_name, payload)

    def upload_running_heartbeat(
        self,
        access_token: str,
        results_folder_id: str,
        task_id: str,
        heartbeat_payload: dict[str, Any],
    ) -> dict[str, Any]:
        return self._upsert_named_json(
            access_token,
            results_folder_id,
            f"RUNNING_task-{task_id}.json",
            heartbeat_payload,
        )

    def upsert_devices_registry(
        self,
        access_token: str,
        folder_id: str,
        registry_payload: dict[str, Any],
    ) -> None:
        if not folder_id or folder_id.startswith("REPLACE_WITH_"):
            return
        self._upsert_named_json(access_token, folder_id, "devices_registry.json", registry_payload)


def _derive_task_id(file_name: str, task_doc: dict[str, Any]) -> str:
    explicit = str(task_doc.get("task_id") or "").strip()
    if explicit:
        raw = explicit
    else:
        stem = file_name
        if stem.startswith("DONE_"):
            stem = stem[5:]
        if stem.startswith("task-"):
            stem = stem[5:]
        if stem.endswith(".json"):
            stem = stem[:-5]
        raw = stem
    cleaned = _TASK_ID_SANITIZE_RE.sub("_", raw).strip("._-")[:100]
    return cleaned or uuid.uuid4().hex[:8]


def _prevalidate_item_groups(item_groups: list[Any]) -> None:
    if not isinstance(item_groups, list):
        raise Phase0MutationForbiddenError("PHASE0_MUTATION_FORBIDDEN: item_groups must be a list")
    for g_idx, grp in enumerate(item_groups):
        if not isinstance(grp, dict):
            raise Phase0MutationForbiddenError(f"PHASE0_MUTATION_FORBIDDEN: item_groups[{g_idx}] must be an object")
        _reject_forbidden_step_keys(grp, f"item_groups[{g_idx}]")
        raw_steps = grp.get("steps")
        if raw_steps is not None and not isinstance(raw_steps, list):
            raise Phase0MutationForbiddenError(
                f"PHASE0_MUTATION_FORBIDDEN: item_groups[{g_idx}].steps must be a JSON array"
            )
        for s_idx, step in enumerate(raw_steps or []):
            if not isinstance(step, dict):
                raise Phase0MutationForbiddenError(
                    f"PHASE0_MUTATION_FORBIDDEN: item_groups[{g_idx}].steps[{s_idx}] must be an object"
                )
            _reject_forbidden_step_keys(step, f"item_groups[{g_idx}].steps[{s_idx}]")
        raw_rec = grp.get("recovery_nav")
        if raw_rec is not None and not isinstance(raw_rec, list):
            raise Phase0MutationForbiddenError(
                f"PHASE0_MUTATION_FORBIDDEN: item_groups[{g_idx}].recovery_nav must be a JSON array"
            )
        for r_idx, r_step in enumerate(raw_rec or []):
            if not isinstance(r_step, dict) or _is_mutating_rpc_payload(r_step, slot="mobile"):
                raise Phase0MutationForbiddenError(
                    f"PHASE0_MUTATION_FORBIDDEN: mutating or non-readonly recovery_nav step {r_idx}"
                )
    if item_groups:
        if _chaos_crypto is not None:
            try:
                _chaos_crypto.validate_task_commands_v3({"item_groups": item_groups}, "mobile")
            except _chaos_crypto.ReadOnlyViolationError as exc:
                raise Phase0MutationForbiddenError(str(exc)) from exc
        else:
            _fallback_validate_mobile_task({"item_groups": item_groups})
    try:
        _reject_nested_containers_in_doc({"item_groups": item_groups}, "item_groups")
    except ValueError as exc:
        raise Phase0MutationForbiddenError(f"PHASE0_MUTATION_FORBIDDEN: {exc}") from exc


def _extract_observed_from_tree(tree_res: dict[str, Any]) -> dict[str, Any]:
    observed: dict[str, Any] = {}
    for key in (
        "package",
        "header",
        "composer_empty",
        "composer_text",
        "composer_text_len",
        "unread_badge_delta",
        "unread_drift",
        "window_title",
        "focused_role",
        "input_empty",
        "input_text",
        "input_text_len",
        "element_text",
    ):
        if key in tree_res:
            observed[key] = tree_res[key]
    if "present_nodes" in tree_res and isinstance(tree_res["present_nodes"], list):
        observed["present_nodes"] = tree_res["present_nodes"]
    elif "nodes" in tree_res and isinstance(tree_res["nodes"], list):
        observed["present_nodes"] = tree_res["nodes"]
    return observed


async def _execute_campaign_item_groups_async(
    state: RelayState,
    item_groups: list[dict[str, Any]],
    *,
    campaign_id: str = "",
    approvals_before: int = 1,
    stop_bg_on_complete: bool = True,
    campaign_lease: dict[str, Any] | None = None,
    target_nickname: str | None = None,
    target_device_id: str | None = None,
) -> dict[str, Any]:
    """
    Execute pre-approved item_groups[] sequentially on the connected phone with
    item-level precondition checking, SKIP_AND_DEFER_TO_END_REPORT on mismatch,
    zero mid-run/post-run approvals, and guaranteed finally: stop_bg() teardown.
    """
    executed_actions: list[dict[str, Any]] = []
    unexpected_findings: list[dict[str, Any]] = []
    stop_bg_invoked = False
    aborted = False

    _prevalidate_item_groups(item_groups)

    _t_nick, _t_w, target_sess, _err_c, _err_m, _err_s = state.resolve_mobile_target(
        target_nickname=target_nickname,
        target_device_id=target_device_id,
    )
    eff_nick = target_nickname or _t_nick
    fwd_kw: dict[str, Any] = {}
    if target_nickname is not None:
        fwd_kw["target_nickname"] = target_nickname
    if target_device_id is not None:
        fwd_kw["target_device_id"] = target_device_id

    async def _run_recovery_nav_checked(rec_steps: list[Any]) -> None:
        for r_step in rec_steps:
            if not isinstance(r_step, dict) or _is_mutating_rpc_payload(r_step, slot="mobile"):
                raise Phase0MutationForbiddenError(
                    "PHASE0_MUTATION_FORBIDDEN: mutating or non-readonly recovery_nav step forbidden"
                )
            await send_phone_action(state, r_step, timeout_s=10.0, **fwd_kw)

    async with _active_run(state, target_sess):
        try:
            for g_idx, grp in enumerate(item_groups):
                if not isinstance(grp, dict):
                    continue
                item_id = str(grp.get("item_id") or f"item_{g_idx}")
                try:
                    wave_idx = _require_strict_int(grp.get("wave_index", 0), "wave_index")
                except ValueError:
                    wave_idx = 0
                pre = grp.get("preconditions") if isinstance(grp.get("preconditions"), dict) else {}
                steps = grp.get("steps") if isinstance(grp.get("steps"), list) else []
                recovery_nav = grp.get("recovery_nav") if isinstance(grp.get("recovery_nav"), list) else []

                observed: dict[str, Any] = dict(grp.get("observed_state") or {}) if isinstance(grp.get("observed_state"), dict) else {}
                tree_failed = False
                if pre and not observed:
                    _cn, cur_w, _cs, _ec, _em, _es = state.resolve_mobile_target(
                        target_nickname=eff_nick,
                        target_device_id=target_device_id,
                    )
                    if cur_w is None:
                        tree_failed = True
                    else:
                        tree_res = await send_phone_action(
                            state,
                            {"cmd": "tree", "max_nodes": 80},
                            timeout_s=15.0,
                            **fwd_kw,
                        )
                        if not isinstance(tree_res, dict) or tree_res.get("ok") is not True:
                            tree_failed = True
                        else:
                            observed = _extract_observed_from_tree(tree_res)

                if tree_failed:
                    await _run_recovery_nav_checked(recovery_nav)
                    unexpected_findings.append({
                        "item_id": item_id,
                        "wave_index": wave_idx,
                        "step_index": 0,
                        "reason": "PRECONDITION_TREE_FAILED",
                        "expected_state": dict(pre),
                        "observed_state": {},
                        "action": "SKIPPED_LEFT_UNTOUCHED",
                        "timestamp_ms": state.now_ms(),
                    })
                    continue

                if pre:
                    eval_fn = (
                        _campaign_runner.evaluate_item_preconditions
                        if _campaign_runner is not None
                        else _evaluate_item_preconditions_fallback
                    )
                    ok_pre, reason, exp_s, obs_s = eval_fn(pre, observed)
                else:
                    ok_pre, reason, exp_s, obs_s = True, None, {}, observed

                if not ok_pre:
                    await _run_recovery_nav_checked(recovery_nav)
                    unexpected_findings.append({
                        "item_id": item_id,
                        "wave_index": wave_idx,
                        "step_index": 0,
                        "reason": reason or "PRECONDITION_MISMATCH",
                        "expected_state": exp_s,
                        "observed_state": obs_s,
                        "action": "SKIPPED_LEFT_UNTOUCHED",
                        "timestamp_ms": state.now_ms(),
                    })
                    continue

                for s_idx, step in enumerate(steps):
                    if not isinstance(step, dict):
                        continue
                    cmd = str(step.get("cmd") or "").strip().lower()
                    if cmd == "wait_ms":
                        try:
                            ms = max(0, min(60000, _require_strict_int(step.get("ms", 100), "ms")))
                        except ValueError as exc:
                            unexpected_findings.append({
                                "item_id": item_id,
                                "wave_index": wave_idx,
                                "step_index": s_idx,
                                "reason": f"STEP_FAILED:{exc}",
                                "expected_state": exp_s,
                                "observed_state": obs_s,
                                "action": "SKIPPED_LEFT_UNTOUCHED",
                                "timestamp_ms": state.now_ms(),
                            })
                            await _run_recovery_nav_checked(recovery_nav)
                            break
                        await asyncio.sleep(ms / 1000.0)
                        res: dict[str, Any] = {"ok": True, "cmd": "wait_ms", "waited_ms": ms}
                    else:
                        dispatched_step = _attach_forwarded_step_lease(
                            step, campaign_lease, step_tag=f"g{g_idx}s{s_idx}"
                        )
                        res = await send_phone_action(
                            state,
                            dispatched_step,
                            timeout_s=20.0,
                            **fwd_kw,
                        )
                    if not res.get("ok", False):
                        unexpected_findings.append({
                            "item_id": item_id,
                            "wave_index": wave_idx,
                            "step_index": s_idx,
                            "reason": f"STEP_FAILED:{res.get('error', 'unknown')}",
                            "expected_state": exp_s,
                            "observed_state": obs_s,
                            "action": "SKIPPED_LEFT_UNTOUCHED",
                            "timestamp_ms": state.now_ms(),
                        })
                        await _run_recovery_nav_checked(recovery_nav)
                        break
                    executed_actions.append({
                        "item_id": item_id,
                        "wave_index": wave_idx,
                        "step_index": s_idx,
                        "cmd": cmd,
                        "result": res,
                    })
        except Phase0MutationForbiddenError:
            raise
        except Exception as exc:
            aborted = True
            unexpected_findings.append({
                "item_id": "wave_transport",
                "wave_index": 0,
                "step_index": 0,
                "reason": f"EXECUTION_EXCEPTION:{exc}",
                "expected_state": {},
                "observed_state": {},
                "action": "SKIPPED_LEFT_UNTOUCHED",
                "timestamp_ms": state.now_ms(),
            })
        finally:
            if stop_bg_on_complete:
                _cn, cur_w, _cs, _ec, _em, _es = state.resolve_mobile_target(
                    target_nickname=eff_nick,
                    target_device_id=target_device_id,
                )
                if cur_w is not None:
                    try:
                        stop_res = await send_phone_action(
                            state,
                            {"cmd": "stop_bg"},
                            timeout_s=10.0,
                            **fwd_kw,
                        )
                        stop_bg_invoked = isinstance(stop_res, dict) and stop_res.get("ok") is True
                    except Exception:
                        pass

    return {
        "ok": not aborted,
        "campaign_id": campaign_id,
        "phase": "REPORT_ALL",
        "status": "COMPLETED_WITH_SKIPS" if (unexpected_findings or aborted) else "COMPLETED",
        "approvals_before_execution": approvals_before,
        "approvals_during_execution": 0,
        "approvals_after_execution": 0,
        "teardown_stop_bg_verified": stop_bg_invoked if stop_bg_on_complete else True,
        "stop_bg_invoked": stop_bg_invoked,
        "steps_executed": len(executed_actions),
        "executed_actions": executed_actions,
        "unexpected_findings": unexpected_findings,
    }


def _drive_error_result(
    task_id: str,
    summary: str,
    *,
    error_code: str | None = None,
    include_approvals: bool = False,
    include_output_none: bool = False,
) -> dict[str, Any]:
    out: dict[str, Any] = {
        "task_id": task_id,
        "status": "error",
        "summary": summary,
        "steps_executed": 0,
    }
    if error_code is not None:
        out["error_code"] = error_code
    if include_approvals:
        out["approvals_during_execution"] = 0
        out["approvals_after_execution"] = 0
    if include_output_none:
        out["output"] = None
    out["completed_at"] = datetime.now(timezone.utc).isoformat()
    return out


async def _execute_drive_task_payload(
    state: RelayState,
    task_id: str,
    task_doc: dict[str, Any],
) -> dict[str, Any]:
    # Blind E2EE ChaosEnvelope v2/v3 pass-through (+ optional edge ECDSA signature check)
    env_v2 = extract_chaos_envelope_v2(task_doc)
    if env_v2 is not None:
        try:
            _validate_envelope_wrapper_consistency(task_doc, env_v2)
            _reject_mixed_envelope_fields(task_doc, env_v2)
            env_raw_phase = _opt_strict_phase(env_v2)
            doc_raw_phase = _opt_strict_phase(task_doc)
            target_slot = _resolve_envelope_target_slot(env_v2)
            pre_phase = env_raw_phase or doc_raw_phase
            _check_investigate_envelope_guard(task_doc, env_v2, pre_phase)
        except Phase0MutationForbiddenError as exc:
            return _drive_error_result(task_id, str(exc), error_code="PHASE0_MUTATION_FORBIDDEN", include_approvals=True)
        except ValueError as exc:
            return _drive_error_result(task_id, f"Blind relay pre-admission rejected envelope: {exc}", include_approvals=True)
        edge_info = await asyncio.to_thread(verify_blind_envelope_at_edge, env_v2, now_ms=state.now_ms())
        env_phase = env_raw_phase or str(edge_info.get("phase") or "").strip().upper() or doc_raw_phase
        try:
            _check_investigate_envelope_guard(task_doc, env_v2, env_phase)
        except Phase0MutationForbiddenError as exc:
            return _drive_error_result(task_id, str(exc), error_code="PHASE0_MUTATION_FORBIDDEN", include_approvals=True)
        try:
            _opt_strict_bool(task_doc, "contains_mutations", False)
            _opt_strict_bool(env_v2, "contains_mutations", False)
            blind_timeout_s = _parse_blind_batch_timeout_s(task_doc, env_v2)
        except ValueError as exc:
            return _drive_error_result(task_id, str(exc), include_approvals=True)
        is_desktop = target_slot == "desktop"
        drive_target_nick: str | None = None
        drive_target_did: str | None = None
        drive_target_sess: dict[str, Any] | None = None
        if is_desktop and not state.is_desktop_ws_online():
            return _drive_error_result(task_id, DESKTOP_DISCONNECTED_MSG, include_approvals=True)
        if not is_desktop:
            try:
                drive_target_nick, drive_target_did = _extract_target_mobile(task_doc, env_v2, edge_info)
            except ValueError as exc:
                return _drive_error_result(task_id, str(exc), error_code="INVALID_TARGET_NICKNAME", include_approvals=True)
            resolved_nick, resolved_w, drive_target_sess, t_code, t_msg, _t_status = state.resolve_mobile_target(
                target_nickname=drive_target_nick,
                target_device_id=drive_target_did,
            )
            if resolved_w is None:
                return _drive_error_result(
                    task_id,
                    t_msg or PHONE_DISCONNECTED_MSG,
                    error_code=t_code or "TARGET_DEVICE_OFFLINE",
                    include_approvals=True,
                )
            drive_target_nick = resolved_nick
        drive_registered_lease: tuple[CampaignLeaseLedger, str, str, str, int, int] | None = None
        if isinstance(env_v2.get("campaign_lease"), dict):
            try:
                env_sid = _resolve_envelope_session_id(task_doc, env_v2)
                drive_ledger = (
                    state.passthrough_campaign_ledger
                    if edge_info.get("passthrough")
                    else state.campaign_ledger
                )
                drive_lease_device_id = (
                    f"mobile:{drive_target_nick}"
                    if (
                        target_slot == "mobile"
                        and drive_target_nick
                        and drive_target_nick != state.primary_mobile_nickname()
                    )
                    else target_slot
                )
                lease_rec = drive_ledger.register_or_verify_wave(
                    env_v2["campaign_lease"],
                    device_id=drive_lease_device_id,
                    session_id=env_sid,
                    now_ms=state.now_ms(),
                    source="drive",
                    allow_pre_registered_once=True,
                )
                drive_registered_lease = (
                    drive_ledger,
                    str(lease_rec["campaign_id"]),
                    drive_lease_device_id,
                    env_sid,
                    int(lease_rec["last_wave_index"]),
                    int(lease_rec["max_waves"]),
                )
            except Exception as exc:
                return _drive_error_result(
                    task_id,
                    str(exc),
                    error_code=getattr(exc, "code", _lease_err_code(str(exc))),
                    include_approvals=True,
                )
        slot_res: Any = None
        dispatched = False
        pre_dispatch_exc = False
        try:
            if is_desktop:
                async with state.desktop_task_lock:
                    dispatched = True
                    slot_res = await send_slot_action(
                        state,
                        "desktop",
                        env_v2,
                        timeout_s=blind_timeout_s,
                        max_timeout_s=MAX_BLIND_BATCH_TIMEOUT_S,
                    )
            else:
                mob_lock = (
                    drive_target_sess["task_lock"]
                    if isinstance(drive_target_sess, dict) and isinstance(drive_target_sess.get("task_lock"), asyncio.Lock)
                    else state.task_lock
                )
                async with _active_run(state, drive_target_sess):
                    async with mob_lock:
                        dispatched = True
                        slot_res = await send_slot_action(
                            state,
                            "mobile",
                            env_v2,
                            timeout_s=blind_timeout_s,
                            max_timeout_s=MAX_BLIND_BATCH_TIMEOUT_S,
                            target_nickname=drive_target_nick,
                            target_device_id=drive_target_did,
                        )
        except BaseException:
            if not dispatched:
                pre_dispatch_exc = True
            raise
        finally:
            _release_registered_lease(drive_registered_lease, slot_res, pre_dispatch_failure=pre_dispatch_exc)
        ok = bool(slot_res.get("ok", False))
        env_label = "v3" if is_chaos_envelope_v3(env_v2) else "v2"
        target_name = "desktop" if is_desktop else "phone"
        steps_executed = _safe_steps_executed(slot_res, 1 if ok else 0)
        has_step_results = isinstance(slot_res.get("results"), list) and len(slot_res["results"]) > 0
        if ok:
            summary = f"Executed blind E2EE ChaosEnvelope {env_label} on sealed {target_name}."
        elif slot_res.get("error"):
            summary = str(slot_res["error"])
        elif steps_executed > 0 or has_step_results:
            summary = (
                f"Sealed {target_name} executed ChaosEnvelope {env_label} "
                f"with step failure(s) (steps_executed={steps_executed})."
            )
        else:
            summary = f"Sealed {target_name} rejected ChaosEnvelope {env_label}."
        return {
            "task_id": task_id,
            "status": "completed" if ok else "error",
            "summary": summary,
            "steps_executed": steps_executed,
            "output": slot_res,
            "e2ee_v2": True,
            "approvals_during_execution": 0,
            "approvals_after_execution": 0,
            "completed_at": datetime.now(timezone.utc).isoformat(),
        }

    if any(
        (kn := str(k).strip().lower()) in ("chaos_envelope_v2", "chaos_envelope_v3")
        or (kn == "alg" and v == _ENVELOPE_ALG)
        or (kn == "v" and not isinstance(v, bool) and v in (2, 3))
        or (kn == "version" and str(v or "").strip() in ("2.0", "3.0"))
        for k, v in task_doc.items()
    ):
        return _drive_error_result(
            task_id,
            "ENVELOPE_MALFORMED: malformed or incomplete ChaosEnvelope payload",
            error_code="ENVELOPE_MALFORMED",
            include_approvals=True,
        )

    if _require_e2ee_v2_enabled():
        return _drive_error_result(
            task_id,
            "CHAOS_REQUIRE_E2EE_V2 is enabled: unencrypted task payloads are rejected.",
            include_output_none=True,
        )
    if "goal" in task_doc and task_doc.get("goal") is not None:
        raw_goal_early = task_doc.get("goal")
        if not _legacy_goal_enabled():
            return _drive_error_result(
                task_id,
                "LEGACY_GOAL_DISABLED: Drive 'goal' execution requires CHAOS_ALLOW_LEGACY_GOAL=1 and CHAOS_REQUIRE_E2EE_V2 unset",
                error_code="LEGACY_GOAL_DISABLED",
                include_approvals=True,
            )
        if not isinstance(raw_goal_early, str):
            return _drive_error_result(
                task_id,
                "PAYLOAD_INVALID: Drive 'goal' must be a string",
                error_code="PAYLOAD_INVALID",
                include_approvals=True,
            )
    try:
        top_doc = (
            {k: v for k, v in task_doc.items() if k != "item_groups"}
            if isinstance(task_doc.get("item_groups"), list)
            else task_doc
        )
        _reject_forbidden_step_keys(top_doc, "Drive task")
    except Phase0MutationForbiddenError as exc:
        return _drive_error_result(task_id, str(exc), error_code="PHASE0_MUTATION_FORBIDDEN", include_approvals=True)
    if any(str(k).strip().lower() == "waves" and v is not None for k, v in task_doc.items()):
        if not isinstance(task_doc.get("campaign_lease"), dict):
            return _drive_error_result(
                task_id,
                "UNLEASED_MUTATION_FORBIDDEN: Drive waves task requires CampaignApprovalLease",
                error_code="UNLEASED_MUTATION_FORBIDDEN",
                include_approvals=True,
            )
        return _drive_error_result(
            task_id,
            "PAYLOAD_INVALID: Unsupported 'waves' container on Drive task. Send one per-wave envelope or item_groups[] task.",
            error_code="UNSUPPORTED_CONTAINER",
            include_approvals=True,
        )
    try:
        pt_target_nick, pt_target_did = _extract_target_mobile(task_doc)
    except ValueError as exc:
        return _drive_error_result(task_id, str(exc), error_code="INVALID_TARGET_NICKNAME", include_approvals=True)
    pt_resolved_nick, pt_resolved_w, pt_target_sess, pt_err_code, pt_err_msg, _pt_status = state.resolve_mobile_target(
        target_nickname=pt_target_nick,
        target_device_id=pt_target_did,
    )
    if pt_resolved_w is None:
        return _drive_error_result(
            task_id,
            pt_err_msg or PHONE_DISCONNECTED_MSG,
            error_code=pt_err_code or "TARGET_DEVICE_OFFLINE",
            include_approvals=True,
        )
    pt_target_nick = pt_resolved_nick
    pt_task_lock = (
        pt_target_sess["task_lock"]
        if isinstance(pt_target_sess, dict) and isinstance(pt_target_sess.get("task_lock"), asyncio.Lock)
        else state.task_lock
    )

    try:
        task_phase = _opt_strict_phase(task_doc)
    except ValueError as exc:
        return _drive_error_result(task_id, str(exc), include_approvals=True)
    if task_phase == "INVESTIGATE":
        try:
            _validate_phase0_relay_payload(task_doc)
        except Phase0MutationForbiddenError as exc:
            return _drive_error_result(task_id, str(exc), error_code="PHASE0_MUTATION_FORBIDDEN", include_approvals=True)

    try:
        _opt_strict_bool(task_doc, "contains_mutations", False)
        stop_bg_opt = _opt_strict_bool(task_doc, "stop_bg_on_complete", True)
        cont_err_opt = _opt_strict_bool(task_doc, "continue_on_error", False)
    except ValueError as exc:
        return _drive_error_result(task_id, str(exc), include_approvals=True)

    try:
        _validate_plaintext_container_keys(task_doc, "Drive task", require_list_steps=True)
        _reject_nested_containers_in_doc(task_doc, "Drive task")
    except ValueError as exc:
        msg = str(exc)
        if "Unsupported 'waves' container" in msg:
            return _drive_error_result(
                task_id,
                f"{msg} Send one per-wave envelope or item_groups task.",
                error_code="UNSUPPORTED_CONTAINER",
                include_approvals=True,
            )
        return _drive_error_result(task_id, msg, error_code="PAYLOAD_INVALID", include_approvals=True)
    lease_doc = task_doc.get("campaign_lease")
    if isinstance(task_doc.get("item_groups"), list):
        if not isinstance(lease_doc, dict):
            return _drive_error_result(
                task_id,
                "UNLEASED_MUTATION_FORBIDDEN: Drive item_groups task requires CampaignApprovalLease",
                error_code="UNLEASED_MUTATION_FORBIDDEN",
                include_approvals=True,
            )
        try:
            _verify_plaintext_lease_digests(task_doc, lease_doc)
            _prevalidate_item_groups(task_doc["item_groups"])
            approvals_before = _require_strict_int(lease_doc.get("approvals_consumed", 1), "approvals_consumed")
            ig_sid = str(task_doc.get("session_id") or "")
            ig_lease_device_id = (
                f"mobile:{pt_target_nick}"
                if (pt_target_nick and pt_target_nick != state.primary_mobile_nickname())
                else "mobile"
            )
            ig_rec = state.campaign_ledger.register_or_verify_wave(
                lease_doc,
                device_id=ig_lease_device_id,
                session_id=ig_sid,
                now_ms=state.now_ms(),
                source="drive",
                allow_pre_registered_once=True,
            )
            ig_reg = (
                state.campaign_ledger,
                str(ig_rec["campaign_id"]),
                ig_lease_device_id,
                ig_sid,
                int(ig_rec["last_wave_index"]),
                int(ig_rec["max_waves"]),
            )
        except Phase0MutationForbiddenError as exc:
            return _drive_error_result(task_id, str(exc), error_code="PHASE0_MUTATION_FORBIDDEN", include_approvals=True)
        except Exception as exc:
            return _drive_error_result(
                task_id,
                str(exc),
                error_code=getattr(exc, "code", _lease_err_code(str(exc))),
                include_approvals=True,
            )
        camp_res: Any = None
        dispatched = False
        pre_dispatch_exc = False
        try:
            async with pt_task_lock:
                dispatched = True
                camp_res = await _execute_campaign_item_groups_async(
                    state,
                    task_doc["item_groups"],
                    campaign_id=str(lease_doc.get("campaign_id") or task_id),
                    approvals_before=approvals_before,
                    stop_bg_on_complete=stop_bg_opt,
                    target_nickname=pt_target_nick,
                    target_device_id=pt_target_did,
                )
        except BaseException:
            if not dispatched:
                pre_dispatch_exc = True
            raise
        finally:
            _release_registered_lease(ig_reg, camp_res, pre_dispatch_failure=pre_dispatch_exc)
        return {
            "task_id": task_id,
            **camp_res,
            "completed_at": datetime.now(timezone.utc).isoformat(),
        }

    if "steps" in task_doc and not task_doc.get("steps"):
        return _drive_error_result(
            task_id,
            "CWE78_CMD_REJECTED: 'steps' must be a non-empty list",
            error_code="CWE78_CMD_REJECTED",
            include_approvals=True,
        )
    steps = task_doc.get("steps") if isinstance(task_doc.get("steps"), list) else []
    for s_idx, s in enumerate(steps):
        if isinstance(s, dict):
            try:
                _reject_forbidden_step_keys(s, f"Drive steps[{s_idx}]")
            except Phase0MutationForbiddenError as exc:
                return _drive_error_result(task_id, str(exc), error_code="PHASE0_MUTATION_FORBIDDEN", include_approvals=True)
            try:
                _opt_strict_bool(s, "continue_on_error", False)
            except ValueError as exc:
                return _drive_error_result(
                    task_id,
                    f"Invalid steps[{s_idx}].continue_on_error: {exc}",
                    include_approvals=True,
                )
    if steps:
        try:
            if _chaos_crypto is not None:
                _chaos_crypto.validate_task_commands_v3({"steps": steps}, "mobile")
            else:
                _fallback_validate_mobile_task({"steps": steps})
        except Exception as exc:
            return _drive_error_result(
                task_id,
                str(exc),
                error_code=getattr(exc, "code", _lease_err_code(str(exc))),
                include_approvals=True,
            )
    if (
        not isinstance(lease_doc, dict)
        and any(_is_mutating_rpc_payload(s, slot="mobile") for s in steps if isinstance(s, dict))
    ):
        return _drive_error_result(
            task_id,
            "UNLEASED_MUTATION_FORBIDDEN: mutating Drive task requires CampaignApprovalLease",
            error_code="UNLEASED_MUTATION_FORBIDDEN",
            include_approvals=True,
        )
    goal = str(task_doc.get("goal") or "").strip()
    if not steps and not goal:
        return _drive_error_result(
            task_id,
            "CWE78_CMD_REJECTED: task payload must contain an action or goal",
            error_code="CWE78_CMD_REJECTED",
            include_approvals=True,
        )
    if goal and not steps and task_phase != "INVESTIGATE" and not isinstance(lease_doc, dict):
        return _drive_error_result(
            task_id,
            "UNLEASED_MUTATION_FORBIDDEN: mutating Drive goal task requires CampaignApprovalLease",
            error_code="UNLEASED_MUTATION_FORBIDDEN",
            include_approvals=True,
        )
    try:
        max_steps = _require_strict_int(task_doc.get("max_steps", 15), "max_steps")
    except ValueError as exc:
        return _drive_error_result(task_id, f"Invalid max_steps: {exc}", include_output_none=True)
    agent_key = os.environ.get("AGENT_API_KEY", "").strip()
    if goal and not steps and not agent_key:
        return {
            "task_id": task_id,
            "status": "error",
            "summary": "Task specifies 'goal', but AGENT_API_KEY is not configured on relay.",
            "steps_executed": 0,
            "output": {},
            "completed_at": datetime.now(timezone.utc).isoformat(),
        }
    goal_preauth = False
    drv_reg: tuple[CampaignLeaseLedger, str, str, str, int, int] | None = None
    if isinstance(lease_doc, dict):
        try:
            _verify_plaintext_lease_digests(task_doc, lease_doc)
            if goal and not steps:
                _verify_goal_lease_binding(goal, lease_doc)
                goal_preauth = task_phase in ("", "EXECUTE_SILENTLY")
            elif goal and task_phase != "INVESTIGATE":
                goal_preauth = False
            drv_sid = str(task_doc.get("session_id") or "")
            drv_lease_device_id = (
                f"mobile:{pt_target_nick}"
                if (pt_target_nick and pt_target_nick != state.primary_mobile_nickname())
                else "mobile"
            )
            drv_rec = state.campaign_ledger.register_or_verify_wave(
                lease_doc,
                device_id=drv_lease_device_id,
                session_id=drv_sid,
                now_ms=state.now_ms(),
                source="drive",
                allow_pre_registered_once=True,
            )
            drv_reg = (
                state.campaign_ledger,
                str(drv_rec["campaign_id"]),
                drv_lease_device_id,
                drv_sid,
                int(drv_rec["last_wave_index"]),
                int(drv_rec["max_waves"]),
            )
        except Exception as exc:
            return _drive_error_result(
                task_id,
                str(exc),
                error_code=getattr(exc, "code", _lease_err_code(str(exc))),
                include_approvals=True,
            )
    stop_bg = stop_bg_opt

    total_steps = 0
    status = "completed"
    summary = "No steps or goal executed."
    output_obj: Any = {}
    halted_for_confirmation = False
    goal_error_code: str | None = None
    last_res: Any = None
    dispatched = False
    pre_dispatch_exc = False

    try:
        async with pt_task_lock:
            try:
                if steps:
                    dispatched = True
                    batch_res = await run_batch_steps(
                        state,
                        steps,
                        stop_bg_on_complete=False,
                        continue_on_error=cont_err_opt,
                        campaign_lease=lease_doc if isinstance(lease_doc, dict) else None,
                        target_nickname=pt_target_nick,
                        target_device_id=pt_target_did,
                    )
                    last_res = batch_res
                    total_steps += int(batch_res.get("steps_executed", 0))
                    output_obj["batch"] = batch_res
                    if not batch_res.get("ok", False):
                        status = "error"
                        summary = str(batch_res.get("error") or "Batch steps failed.")
                    else:
                        summary = f"Executed {total_steps} batch step(s)."

                if status != "error" and goal:
                    if agent_key:
                        dispatched = True
                        goal_res = await run_goal_loop(
                            state,
                            goal=goal,
                            agent_api_key=agent_key,
                            max_steps=max_steps,
                            stop_bg_on_complete=False,
                            batch_preauthorized=goal_preauth,
                            phase=task_phase,
                        )
                        last_res = goal_res
                        total_steps += int(goal_res.get("steps_executed", 0))
                        output_obj["goal"] = goal_res
                        status = str(goal_res.get("status") or "completed")
                        summary = str(goal_res.get("summary") or summary)
                        goal_error_code = str(goal_res.get("error_code") or "").strip() or None
                        if status == "confirmation_required":
                            halted_for_confirmation = True
                    elif not steps:
                        status = "error"
                        summary = "Task specifies 'goal', but AGENT_API_KEY is not configured on relay."
                    else:
                        output_obj["goal_skipped"] = "AGENT_API_KEY is not set"
            except Exception as exc:
                status = "error"
                summary = f"Task execution error: {exc}"
            finally:
                if stop_bg and not halted_for_confirmation:
                    _cn, cur_w, _cs, _ec, _em, _es = state.resolve_mobile_target(
                        target_nickname=pt_target_nick,
                        target_device_id=pt_target_did,
                    )
                    if cur_w is not None:
                        await send_phone_action(
                            state,
                            {"cmd": "stop_bg"},
                            timeout_s=10.0,
                            target_nickname=pt_target_nick,
                            target_device_id=pt_target_did,
                        )
    except BaseException:
        if not dispatched:
            pre_dispatch_exc = True
        raise
    finally:
        if not halted_for_confirmation:
            _release_registered_lease(drv_reg, last_res, pre_dispatch_failure=pre_dispatch_exc)

    final_output: Any = output_obj
    if set(output_obj.keys()) == {"goal"} and isinstance(output_obj["goal"], dict):
        final_output = output_obj["goal"].get("output", output_obj["goal"])
    elif set(output_obj.keys()) == {"batch"} and isinstance(output_obj["batch"], dict):
        final_output = output_obj["batch"].get("results", output_obj["batch"])

    out_doc: dict[str, Any] = {
        "task_id": task_id,
        "status": status,
        "summary": summary,
        "steps_executed": total_steps,
        "output": final_output,
        "completed_at": datetime.now(timezone.utc).isoformat(),
    }
    if goal_error_code:
        out_doc["error_code"] = goal_error_code
    return out_doc


def _drive_credentials() -> tuple[str, str, str] | None:
    cid = os.environ.get("GDRIVE_CLIENT_ID", "").strip()
    csec = os.environ.get("GDRIVE_CLIENT_SECRET", "").strip()
    rtok = os.environ.get("GDRIVE_REFRESH_TOKEN", "").strip()
    if (
        cid
        and csec
        and rtok
        and not cid.startswith("REPLACE_WITH_")
        and not csec.startswith("REPLACE_WITH_")
        and not rtok.startswith("REPLACE_WITH_")
    ):
        return cid, csec, rtok
    return None


def _is_drive_owner_hash_salt_missing() -> bool:
    if not os.environ.get("CHAOS_EXPECTED_OWNER_HASH", "").strip():
        return False
    salt_b64 = os.environ.get("CHAOS_OWNER_PBKDF2_SALT_B64", "").strip()
    if not salt_b64:
        return True
    try:
        return len(base64.b64decode(salt_b64, validate=True)) < 16
    except ValueError:
        return True


def _is_eligible_drive_file(
    f: Any,
    rejected: dict[str, None],
    *,
    mobile_online: bool = True,
    desktop_online: bool = True,
    online_spkis_by_slot: dict[str, str] | None = None,
    online_mobile_nicknames: set[str] | None = None,
) -> bool:
    if not isinstance(f, dict):
        return False
    file_id = str(f.get("id") or "").strip()
    file_name = str(f.get("name") or "").strip()
    if not (file_id and file_name and "DONE_" not in file_name and file_id not in rejected):
        return False
    app_props = f.get("appProperties") if isinstance(f.get("appProperties"), dict) else {}
    hinted_slot = str(app_props.get("target_slot") or "").strip().lower()
    if hinted_slot == "desktop" and not desktop_online:
        return False
    if (hinted_slot == "mobile" or hinted_slot.startswith("mobile:")) and not mobile_online:
        return False
    hinted_nick = str(app_props.get("target_nickname") or "").strip().lower()
    if hinted_slot.startswith("mobile:") and not hinted_nick:
        hinted_nick = hinted_slot.split(":", 1)[1].strip().lower()
    if hinted_nick and hinted_slot != "desktop" and online_mobile_nicknames is not None:
        if hinted_nick not in online_mobile_nicknames:
            return False
    hinted_spki = str(app_props.get("target_device_spki_sha256") or "").strip().lower()
    if hinted_spki and online_spkis_by_slot is not None:
        if hinted_slot == "mobile":
            mob_spkis = {
                v.strip().lower()
                for k, v in online_spkis_by_slot.items()
                if (k == "mobile" or k.startswith("mobile:")) and v and v.strip()
            }
            if mob_spkis and hinted_spki not in mob_spkis:
                return False
        elif hinted_slot in online_spkis_by_slot:
            slot_spki = str(online_spkis_by_slot.get(hinted_slot) or "").strip().lower()
            if slot_spki and slot_spki != hinted_spki:
                return False
        elif not hinted_slot:
            known_spkis = {v.strip().lower() for v in online_spkis_by_slot.values() if v and v.strip()}
            if known_spkis and hinted_spki not in known_spkis:
                return False
    return True


async def _sync_devices_registry_to_drive(state: RelayState) -> None:
    try:
        creds = _drive_credentials()
        if creds is None:
            return
        folder_id = os.environ.get("GDRIVE_RESULTS_FOLDER_ID", "").strip() or DEFAULT_GDRIVE_RESULTS_FOLDER_ID
        if not folder_id or folder_id.startswith("REPLACE_WITH_"):
            return
        state._drive_sync_dirty = True
        if state._drive_sync_lock.locked():
            return
        async with state._drive_sync_lock:
            while state._drive_sync_dirty:
                state._drive_sync_dirty = False
                creds = _drive_credentials()
                if creds is None:
                    return
                folder_id = os.environ.get("GDRIVE_RESULTS_FOLDER_ID", "").strip() or DEFAULT_GDRIVE_RESULTS_FOLDER_ID
                if not folder_id or folder_id.startswith("REPLACE_WITH_"):
                    return
                try:
                    client = state._drive_client
                    token = await asyncio.to_thread(client.get_access_token, *creds)
                    now_ms = state.now_ms()
                    payload = {
                        "schema": "chaos-devices-registry/v1.3",
                        "relay_version": RELAY_VERSION,
                        "updated_at_ms": now_ms,
                        "devices": state.snapshot_devices(now_ms=now_ms),
                    }
                    await asyncio.to_thread(client.upsert_devices_registry, token, folder_id, payload)
                except Exception as exc:
                    print(f"[devices_drive_sync] warning: {exc}", file=sys.stderr, flush=True)
    finally:
        if state._drive_sync_task is asyncio.current_task():
            state._drive_sync_task = None


def _schedule_drive_registry_sync(state: RelayState) -> None:
    if _drive_credentials() is None:
        return
    folder_id = os.environ.get("GDRIVE_RESULTS_FOLDER_ID", "").strip() or DEFAULT_GDRIVE_RESULTS_FOLDER_ID
    if not folder_id or folder_id.startswith("REPLACE_WITH_"):
        return
    state._drive_sync_dirty = True
    if state._drive_sync_task is not None and not state._drive_sync_task.done():
        return
    task = asyncio.create_task(_sync_devices_registry_to_drive(state))
    state._drive_sync_task = task
    _track_bg_task(state, task)


def _online_spkis_by_slot(state: RelayState) -> dict[str, str]:
    """Return lowercase SPKI SHA-256 digests for currently online mobile/desktop slots and mobile nicknames."""
    online_spkis: dict[str, str] = {}
    online_map = state._active_mobile_writer_map()
    if state.phone_writer is not None and not state.devices["mobile"].get("disconnected_by_user", False):
        mob_spki = str(state.devices["mobile"].get("device_spki_sha256") or "").strip().lower()
        if mob_spki:
            online_spkis["mobile"] = mob_spki
    for mnick in sorted(online_map.keys()):
        msess = state.mobile_sessions.get(mnick)
        mspki = str((msess or {}).get("device_spki_sha256") or "").strip().lower()
        if mspki:
            online_spkis[f"mobile:{mnick}"] = mspki
            online_spkis.setdefault("mobile", mspki)
    if state.is_desktop_ws_online():
        desk_spki = str(state.devices["desktop"].get("device_spki_sha256") or "").strip().lower()
        if desk_spki:
            online_spkis["desktop"] = desk_spki
    return online_spkis


async def process_drive_queue_once(
    state: RelayState,
    drive_client: DriveOAuthClient | None = None,
) -> int:
    """Perform one active cloud Drive task queue check if phone is connected and creds are set."""
    if not (state.is_mobile_online() or state.is_desktop_ws_online()):
        return 0
    creds = _drive_credentials()
    if creds is None:
        return 0

    client = drive_client or state._drive_client
    queue_folder_id = (
        os.environ.get("GDRIVE_QUEUE_FOLDER_ID", "").strip() or DEFAULT_GDRIVE_QUEUE_FOLDER_ID
    )
    results_folder_id = (
        os.environ.get("GDRIVE_RESULTS_FOLDER_ID", "").strip() or DEFAULT_GDRIVE_RESULTS_FOLDER_ID
    )
    if (
        not queue_folder_id
        or queue_folder_id.startswith("REPLACE_WITH_")
        or not results_folder_id
        or results_folder_id.startswith("REPLACE_WITH_")
    ):
        return 0
    expected_owner_hash = os.environ.get("CHAOS_EXPECTED_OWNER_HASH", "").strip()

    access_token = await asyncio.to_thread(client.get_access_token, *creds)
    if hasattr(client, "list_unclaimed_tasks_page"):
        files: list[dict[str, Any]] = []
        page_token: str | None = None
        seen_tokens: set[str] = set()
        for _ in range(10):
            if page_token is not None:
                seen_tokens.add(page_token)
            page_files, page_token = await asyncio.to_thread(
                client.list_unclaimed_tasks_page,
                access_token,
                queue_folder_id,
                page_token,
            )
            files.extend(page_files)
            online_spkis = _online_spkis_by_slot(state)
            online_mob_nicks = set(state._active_mobile_writer_map().keys())
            if (
                not page_token
                or page_token in seen_tokens
                or any(
                    _is_eligible_drive_file(
                        f,
                        state._rejected_drive_files,
                        mobile_online=state.is_mobile_online(),
                        desktop_online=state.is_desktop_ws_online(),
                        online_spkis_by_slot=online_spkis,
                        online_mobile_nicknames=online_mob_nicks,
                    )
                    for f in page_files
                )
            ):
                break
    else:
        files = await asyncio.to_thread(client.list_unclaimed_tasks, access_token, queue_folder_id)

    processed = 0
    for fmeta in files:
        if not (state.is_mobile_online() or state.is_desktop_ws_online()):
            break
        if not isinstance(fmeta, dict):
            continue
        file_id = str(fmeta.get("id") or "").strip()
        file_name = str(fmeta.get("name") or "").strip()
        if not file_id or not file_name or "DONE_" in file_name:
            continue

        # Fail-closed Single-Owner Drive Firewall BEFORE skipping by hint, renaming, or downloading!
        try:
            if fmeta.get("shared") is not False or fmeta.get("ownedByMe") is not True:
                raise DriveSingleOwnerError(
                    "DRIVE_FIREWALL_REJECTED: Drive queue file must explicitly report shared=False and ownedByMe=True"
                )
            verify_drive_file_single_owner(fmeta, expected_owner_hash=expected_owner_hash)
        except Exception as exc:
            if file_id in state._rejected_drive_files:
                continue
            while len(state._rejected_drive_files) >= MAX_REJECTED_DRIVE_IDS:
                state._rejected_drive_files.pop(next(iter(state._rejected_drive_files)))
            state._rejected_drive_files[file_id] = None
            task_id = _derive_task_id(file_name, {})
            result_payload = {
                "task_id": task_id,
                "status": "error",
                "summary": f"Failed to read or execute task '{file_name}': {exc}",
                "steps_executed": 0,
                "output": None,
                "completed_at": datetime.now(timezone.utc).isoformat(),
            }
            try:
                await asyncio.to_thread(
                    client.upload_result,
                    access_token,
                    results_folder_id,
                    task_id,
                    result_payload,
                )
            except Exception as upload_exc:
                print(f"[drive_task_worker] upload error for '{file_name}': {upload_exc}", file=sys.stderr, flush=True)
            processed += 1
            continue

        # After firewall passes, leave files hinted for an offline slot, offline nickname, or mismatched SPKI unclaimed.
        app_props = fmeta.get("appProperties") if isinstance(fmeta.get("appProperties"), dict) else {}
        hinted_slot = str(app_props.get("target_slot") or "").strip().lower()
        hinted_nick = str(app_props.get("target_nickname") or "").strip().lower()
        if hinted_slot.startswith("mobile:") and not hinted_nick:
            hinted_nick = hinted_slot.split(":", 1)[1].strip().lower()
        if hinted_slot == "desktop" and not state.is_desktop_ws_online():
            continue
        if (hinted_slot == "mobile" or hinted_slot.startswith("mobile:")) and not state.is_mobile_online():
            continue
        if hinted_nick and hinted_slot != "desktop":
            if hinted_nick not in state._active_mobile_writer_map():
                continue
        hinted_spki = str(app_props.get("target_device_spki_sha256") or "").strip().lower()
        if hinted_spki:
            online_spkis = _online_spkis_by_slot(state)
            if hinted_slot == "mobile":
                mob_spkis = {v for k, v in online_spkis.items() if k == "mobile" or k.startswith("mobile:")}
                if mob_spkis and hinted_spki not in mob_spkis:
                    continue
            elif hinted_slot in online_spkis and online_spkis[hinted_slot] != hinted_spki:
                continue
            elif not hinted_slot and online_spkis and hinted_spki not in online_spkis.values():
                continue

        # Single-claim guarantee: rename to DONE_<name> BEFORE downloading or executing.
        task_id = _derive_task_id(file_name, {})
        dispatch_stage = "CLAIMED_PRE_DOWNLOAD"
        try:
            await asyncio.to_thread(client.claim_file, access_token, file_id, file_name)
            task_doc = await asyncio.to_thread(client.download_json, access_token, file_id)
            if not isinstance(task_doc, dict):
                raise ValueError("Task payload must be a JSON object.")
            task_id = _derive_task_id(file_name, task_doc)
            dispatch_stage = "DOWNLOADED_PRE_DISPATCH"
            hb_fn = getattr(client, "upload_running_heartbeat", None)
            hb_stop = asyncio.Event()
            done_event = threading.Event()
            hb_lock = threading.Lock()
            hb_task: asyncio.Task[None] | None = None
            if callable(hb_fn):
                started_at_ms = state.now_ms()
                started_mono = time.monotonic()

                def _emit_heartbeat_if_active(hb_payload: dict[str, Any]) -> None:
                    with hb_lock:
                        if done_event.is_set():
                            return
                        hb_fn(
                            access_token,
                            results_folder_id,
                            task_id,
                            hb_payload,
                        )

                async def _emit_running_heartbeats() -> None:
                    while not hb_stop.is_set() and not done_event.is_set():
                        try:
                            await asyncio.wait_for(hb_stop.wait(), timeout=DRIVE_TASK_HEARTBEAT_INTERVAL_S)
                            return
                        except asyncio.TimeoutError:
                            pass
                        if hb_stop.is_set() or done_event.is_set():
                            return
                        hb_payload = {
                            "task_id": task_id,
                            "status": "running",
                            "started_at_ms": started_at_ms,
                            "heartbeat_at_ms": state.now_ms(),
                            "elapsed_ms": max(0, int(round((time.monotonic() - started_mono) * 1000.0))),
                            "updated_at": datetime.now(timezone.utc).isoformat(),
                        }
                        try:
                            await asyncio.to_thread(_emit_heartbeat_if_active, hb_payload)
                        except asyncio.CancelledError:
                            raise
                        except Exception as hb_exc:
                            print(
                                f"[drive_task_worker] heartbeat error for '{task_id}': {hb_exc}",
                                file=sys.stderr,
                                flush=True,
                            )

                hb_task = asyncio.create_task(_emit_running_heartbeats())
            try:
                dispatch_stage = "DISPATCHED_IN_FLIGHT"
                result_payload = await _execute_drive_task_payload(state, task_id, task_doc)
            finally:
                with hb_lock:
                    done_event.set()
                hb_stop.set()
                if hb_task is not None and not hb_task.done():
                    try:
                        await asyncio.wait_for(asyncio.shield(hb_task), timeout=1.0)
                    except asyncio.TimeoutError:
                        hb_task.cancel()
                        try:
                            await asyncio.wait_for(hb_task, timeout=1.0)
                        except (asyncio.CancelledError, asyncio.TimeoutError):
                            pass
                    except asyncio.CancelledError:
                        outer_cancelled = not hb_task.cancelled()
                        hb_task.cancel()
                        try:
                            await asyncio.wait_for(hb_task, timeout=0.5)
                        except (asyncio.CancelledError, asyncio.TimeoutError):
                            pass
                        if outer_cancelled:
                            raise
        except asyncio.CancelledError:
            safe_to_retry = dispatch_stage in ("CLAIMED_PRE_DOWNLOAD", "DOWNLOADED_PRE_DISPATCH")
            outcome_class = "SAFE_PRE_DISPATCH_RETRY" if safe_to_retry else "UNKNOWN_NO_RETRY"
            cancel_payload = {
                "task_id": task_id,
                "status": "error",
                "error_code": "RELAY_SHUTDOWN_INTERRUPTED",
                "dispatch_stage": dispatch_stage,
                "safe_to_retry": safe_to_retry,
                "unknown_outcome_no_retry": not safe_to_retry,
                "outcome_class": outcome_class,
                "summary": (
                    f"Relay worker cancelled (shutdown/SIGTERM) at stage {dispatch_stage} "
                    f"for '{file_name}' ({outcome_class})."
                ),
                "steps_executed": 0,
                "output": {
                    "ok": False,
                    "error_code": "RELAY_SHUTDOWN_INTERRUPTED",
                    "dispatch_stage": dispatch_stage,
                    "safe_to_retry": safe_to_retry,
                    "unknown_outcome_no_retry": not safe_to_retry,
                    "outcome_class": outcome_class,
                },
                "completed_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            }
            try:
                await asyncio.wait_for(
                    asyncio.shield(
                        asyncio.to_thread(
                            client.upload_result,
                            access_token,
                            results_folder_id,
                            task_id,
                            cancel_payload,
                        )
                    ),
                    timeout=4.0,
                )
            except BaseException as upload_exc:
                print(
                    f"[drive_task_worker] cancellation receipt upload error for '{file_name}': {upload_exc}",
                    file=sys.stderr,
                    flush=True,
                )
            raise
        except Exception as exc:
            task_id = _derive_task_id(file_name, {})
            result_payload = {
                "task_id": task_id,
                "status": "error",
                "summary": f"Failed to read or execute task '{file_name}': {exc}",
                "steps_executed": 0,
                "output": None,
                "completed_at": datetime.now(timezone.utc).isoformat(),
            }

        try:
            await asyncio.to_thread(
                client.upload_result,
                access_token,
                results_folder_id,
                task_id,
                result_payload,
            )
        except Exception as upload_exc:
            print(f"[drive_task_worker] upload error for '{file_name}': {upload_exc}", file=sys.stderr, flush=True)
        processed += 1

    return processed


async def drive_task_worker(state: RelayState, poll_interval_s: float = 3.0) -> None:
    """Background asyncio worker polling cloud Drive queue every 3 seconds when active."""
    client = state._drive_client
    while True:
        try:
            if (state.is_mobile_online() or state.is_desktop_ws_online()) and _drive_credentials() is not None:
                await process_drive_queue_once(state, drive_client=client)
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            print(f"[drive_task_worker] warning: {exc}", file=sys.stderr, flush=True)
        await asyncio.sleep(poll_interval_s)


async def idle_display_watchdog_loop(state: RelayState, poll_interval_s: float = 5.0) -> None:
    """Background asyncio watchdog auto-releasing leaked idle off-screen VirtualDisplays per mobile session."""
    while True:
        await asyncio.sleep(poll_interval_s)
        try:
            checked_writers: set[int] = set()
            now_mono = time.monotonic()
            for nick, sess in list(state.mobile_sessions.items()):
                cur_w = state.mobile_writers.get(nick)
                if cur_w is None or cur_w.is_closing():
                    continue
                checked_writers.add(id(cur_w))
                sess_bg = bool(sess.get("bg_display_active", False)) or (
                    state.phone_writer is cur_w and state.bg_display_active
                )
                sess_last = float(sess.get("last_activity", 0.0) or 0.0)
                if state.phone_writer is cur_w and state.last_phone_activity > sess_last:
                    sess_last = state.last_phone_activity
                if (
                    sess_bg
                    and int(sess.get("active_runs", 0) or 0) == 0
                    and state.idle_bg_timeout_s > 0
                    and (now_mono - sess_last) >= state.idle_bg_timeout_s
                ):
                    await send_phone_action(state, {"cmd": "stop_bg"}, timeout_s=10.0, target_nickname=nick)
                    if state.mobile_writers.get(nick) is cur_w:
                        sess["bg_display_active"] = False
                        if state.phone_writer is cur_w:
                            state.bg_display_active = False
                    print(
                        f"[watchdog] Auto-released idle background VirtualDisplay for {nick}",
                        file=sys.stderr,
                        flush=True,
                    )
            cur_writer = state.phone_writer
            if (
                cur_writer is not None
                and id(cur_writer) not in checked_writers
                and state.bg_display_active
                and state.active_runs == 0
                and state.idle_bg_timeout_s > 0
                and (time.monotonic() - state.last_phone_activity) >= state.idle_bg_timeout_s
            ):
                await send_phone_action(state, {"cmd": "stop_bg"}, timeout_s=10.0)
                if state.phone_writer is cur_writer:
                    state.bg_display_active = False
                print(
                    "[watchdog] Auto-released idle background VirtualDisplay",
                    file=sys.stderr,
                    flush=True,
                )
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            if state.phone_writer is None:
                state.bg_display_active = False
            print(f"[watchdog] warning: {exc}", file=sys.stderr, flush=True)


def _extract_hardware_model(msg: dict[str, Any]) -> str:
    raw_hw = msg.get("hardware_model")
    if isinstance(raw_hw, str) and raw_hw.strip():
        return raw_hw.strip()[:128]
    raw_dev = msg.get("device")
    if isinstance(raw_dev, str) and raw_dev.strip():
        return raw_dev.strip()[:128]
    return ""


def _can_rekey_device_id_locked(
    state: RelayState,
    old_did: str,
    cand_new_did: str,
    writer: asyncio.StreamWriter,
    *,
    slot: str,
    nickname: str,
    ws_pop_verified: bool,
    ws_spki_sha256: str,
) -> bool:
    """Strict authorization check for upgrading/rekeying a peer's fleet device_id."""
    if not cand_new_did or not _WS_DEVICE_ID_RE.fullmatch(cand_new_did) or cand_new_did.startswith("slot:"):
        return False
    if cand_new_did == old_did:
        return False
    # Do not let an already-canonical non-slot identity rebind to a different ID via device_hello.
    if old_did and not old_did.startswith("slot:"):
        return False
    existing_target_w = state.fleet_writers.get(cand_new_did)
    if existing_target_w is not None and existing_target_w is not writer and not existing_target_w.is_closing():
        return False
    existing_target_peer = state.fleet_peers.get(cand_new_did)
    existing_target_ident = state.fleet_writer_identities.get(cand_new_did)
    target_slot = str((existing_target_peer or {}).get("slot") or (existing_target_ident or {}).get("slot") or "").strip().lower()
    if target_slot and target_slot != slot:
        return False
    target_spki = str(
        (existing_target_peer or {}).get("spki_sha256")
        or (existing_target_ident or {}).get("spki_sha256")
        or ""
    ).strip().lower()
    target_pop = bool((existing_target_ident or {}).get("pop_verified", False))
    caller_spki = str(ws_spki_sha256 or "").strip().lower()
    if target_spki:
        return bool(ws_pop_verified and caller_spki and hmac.compare_digest(target_spki, caller_spki))
    if target_pop:
        return bool(ws_pop_verified)
    if existing_target_peer is not None and not ws_pop_verified:
        target_nick = str(existing_target_peer.get("nickname") or "").strip().lower()
        caller_nick = str(nickname or "").strip().lower()
        if target_nick and caller_nick and target_nick != caller_nick:
            return False
    return True


def _prune_dead_stream_session_locked(state: RelayState, host_key: str) -> None:
    """Remove empty stream_sessions / _stream_host_locks entries when host has no live writer."""
    sess = state.stream_sessions.get(host_key)
    if not isinstance(sess, dict):
        state._stream_host_locks.pop(host_key, None)
        return
    if sess.get("viewers"):
        return
    if state.resolve_writer_for_device(host_key) is None:
        state.stream_sessions.pop(host_key, None)
        state._stream_host_locks.pop(host_key, None)


def _migrate_peer_did_refs_locked(state: RelayState, old_did: str, new_did: str) -> None:
    """Migrate stream_sessions, host locks, and fleet_connections references from old_did to new_did."""
    if not old_did or not new_did or old_did == new_did:
        return
    if old_did in state.stream_sessions:
        old_sess = state.stream_sessions.pop(old_did)
        if new_did not in state.stream_sessions:
            old_sess["host_device_id"] = new_did
            if old_sess.get("active_writer_device_id") == old_did:
                old_sess["active_writer_device_id"] = new_did
            state.stream_sessions[new_did] = old_sess
        state._stream_host_locks.pop(old_did, None)
    for sess_obj in state.stream_sessions.values():
        if isinstance(sess_obj, dict) and sess_obj.get("active_writer_device_id") == old_did:
            sess_obj["active_writer_device_id"] = new_did
    for cid in list(state.fleet_connections.keys()):
        conn = state.fleet_connections.get(cid)
        if not isinstance(conn, dict):
            continue
        src_id = str(conn.get("src_device_id") or "")
        dst_id = str(conn.get("dst_device_id") or "")
        aw_id = str(conn.get("active_writer_device_id") or "")
        if src_id != old_did and dst_id != old_did and aw_id != old_did:
            continue
        state.fleet_connections.pop(cid, None)
        new_src = new_did if src_id == old_did else src_id
        new_dst = new_did if dst_id == old_did else dst_id
        kind_val = str(conn.get("kind") or conn.get("mode") or "mirror")
        new_cid = f"conn:{new_src}->{new_dst}:{kind_val}"
        migrated_conn = dict(conn)
        migrated_conn["connection_id"] = new_cid
        migrated_conn["src_device_id"] = new_src
        migrated_conn["dst_device_id"] = new_dst
        if aw_id == old_did:
            migrated_conn["active_writer_device_id"] = new_did
        if new_cid not in state.fleet_connections:
            state.fleet_connections[new_cid] = migrated_conn


def _prune_stale_rotated_peers_locked(
    state: RelayState,
    active_did: str,
    *,
    slot: str,
    nickname: str,
    pop_verified: bool = False,
    spki_sha256: str = "",
) -> int:
    """Prune stale offline prior device_id entries for the same verified (slot, nickname) on replacement (#443)."""
    norm_slot = str(slot or "").strip().lower()
    norm_nick = str(nickname or "").strip().lower()
    clean_spki = str(spki_sha256 or "").strip().lower()
    if not active_did or not norm_slot or not norm_nick:
        return 0
    pruned = 0
    for old_did in list(state.fleet_peers.keys()):
        if old_did == active_did:
            continue
        old_peer = state.fleet_peers.get(old_did)
        if not isinstance(old_peer, dict):
            continue
        if (
            str(old_peer.get("slot") or "").strip().lower() != norm_slot
            or str(old_peer.get("nickname") or "").strip().lower() != norm_nick
        ):
            continue
        old_w = state.fleet_writers.get(old_did)
        if old_w is not None and not old_w.is_closing():
            continue
        old_spki = str(old_peer.get("spki_sha256") or "").strip().lower()
        if old_spki and not (pop_verified and bool(clean_spki) and hmac.compare_digest(old_spki, clean_spki)):
            # Never allow an unverified or mismatched-key caller to evict an offline SPKI-pinned peer or migrate its refs.
            continue
        state.fleet_peers.pop(old_did, None)
        state.fleet_writers.pop(old_did, None)
        state.fleet_writer_identities.pop(old_did, None)
        _migrate_peer_did_refs_locked(state, old_did, active_did)
        pruned += 1
    return pruned


def _rekey_fleet_peer_locked(
    state: RelayState,
    old_did: str,
    new_did: str,
    writer: asyncio.StreamWriter,
    *,
    slot: str,
    nickname: str,
    platform: str,
    spki_sha256: str,
    pop_verified: bool = False,
    hardware_model: str,
    capabilities: list[str] | None,
    now_ms: int,
) -> None:
    """Atomically rekey fleet_writers / fleet_writer_identities / fleet_peers when a peer upgrades its device_id."""
    old_ident_owned = False
    old_ident_dict: dict[str, Any] | None = None
    if old_did and state.fleet_writers.get(old_did) is writer:
        cand_old_ident = state.fleet_writer_identities.get(old_did)
        if isinstance(cand_old_ident, dict) and cand_old_ident.get("writer") is writer:
            old_ident_owned = True
            old_ident_dict = cand_old_ident
    eff_pop_verified = bool(pop_verified or (old_ident_owned and old_ident_dict and old_ident_dict.get("pop_verified", False)))
    eff_spki = str(spki_sha256 or (old_ident_dict.get("spki_sha256") if (old_ident_owned and old_ident_dict) else "") or "").strip().lower()

    if old_did and old_did != new_did:
        if state.fleet_writers.get(old_did) is writer:
            state.fleet_writers.pop(old_did, None)
        if old_ident_owned:
            state.fleet_writer_identities.pop(old_did, None)
        old_peer = state.fleet_peers.pop(old_did, None)
        if isinstance(old_peer, dict) and new_did not in state.fleet_peers:
            migrated = dict(old_peer)
            migrated["device_id"] = new_did
            state.fleet_peers[new_did] = migrated
        # Migrate or prune any stream_sessions / _stream_host_locks / fleet_connections entry from old_did.
        _migrate_peer_did_refs_locked(state, old_did, new_did)
    # Also sweep any provisional `slot:<slot>:<nickname>` ghost pointing to this writer (or unowned & unpinned/matching SPKI).
    if slot and nickname:
        ghost_did = f"slot:{slot}:{nickname.strip().lower()}"
        if ghost_did != new_did:
            gw = state.fleet_writers.get(ghost_did)
            if gw is writer:
                state.fleet_writers.pop(ghost_did, None)
                gident = state.fleet_writer_identities.get(ghost_did)
                if isinstance(gident, dict) and gident.get("writer") is writer:
                    state.fleet_writer_identities.pop(ghost_did, None)
                gpeer = state.fleet_peers.pop(ghost_did, None)
                if isinstance(gpeer, dict) and new_did not in state.fleet_peers:
                    migrated = dict(gpeer)
                    migrated["device_id"] = new_did
                    state.fleet_peers[new_did] = migrated
                _migrate_peer_did_refs_locked(state, ghost_did, new_did)
            elif gw is None or gw.is_closing():
                gpeer = state.fleet_peers.get(ghost_did)
                g_spki = str((gpeer or {}).get("spki_sha256") or "").strip().lower()
                can_pop_ghost = (not g_spki) or (
                    eff_pop_verified and bool(eff_spki) and hmac.compare_digest(g_spki, eff_spki)
                )
                if can_pop_ghost:
                    state.fleet_peers.pop(ghost_did, None)
    state.fleet_writers[new_did] = writer
    state.fleet_writer_identities[new_did] = {
        "slot": slot,
        "spki_sha256": eff_spki,
        "pop_verified": eff_pop_verified,
        "writer": writer,
    }
    if new_did not in state.fleet_peers and len(state.fleet_peers) < MAX_FLEET_PEERS:
        state.fleet_peers[new_did] = {
            "device_id": new_did,
            "slot": slot,
            "nickname": nickname,
            "platform": platform or ("android" if slot == "mobile" else "linux"),
            "form_factor": "desktop" if slot == "desktop" else "mobile",
            "spki_sha256": eff_spki,
            "hardware_model": hardware_model,
            "transport": "relay_wss_e2ee",
            "last_seen_ms": now_ms,
            "disconnected_by_user": False,
            "capabilities": list(
                capabilities
                if capabilities is not None
                else (DEFAULT_MOBILE_CAPABILITIES if slot == "mobile" else DEFAULT_DESKTOP_CAPABILITIES)
            ),
        }
    _prune_stale_rotated_peers_locked(
        state,
        new_did,
        slot=slot,
        nickname=nickname,
        pop_verified=eff_pop_verified,
        spki_sha256=eff_spki,
    )
    if new_did in state.fleet_peers:
        p = state.fleet_peers[new_did]
        p["device_id"] = new_did
        p["slot"] = slot
        p["nickname"] = nickname
        p["platform"] = platform or str(p.get("platform") or ("android" if slot == "mobile" else "linux"))
        p["last_seen_ms"] = now_ms
        p["disconnected_by_user"] = False
        if hardware_model:
            p["hardware_model"] = hardware_model
        if eff_spki and not p.get("spki_sha256"):
            p["spki_sha256"] = eff_spki
        if capabilities is not None:
            p["capabilities"] = [str(c)[:64] for c in capabilities if str(c).strip()][:32]


def _resolve_fleet_target_record(
    state: RelayState,
    req_dev_id: str,
    req_target_nick: str,
    raw_slot: Any,
) -> tuple[str, str, str] | None:
    """Resolve explicit device_id/target_nickname across fleet_peers, mobile_sessions, and devices.

    Returns (slot, nickname, fleet_peer_id_or_empty) when found, or None when an explicit
    target was NOT found (callers MUST fail closed with HTTP 404, never falling back to primary).
    """
    slot_hint = str(raw_slot or "").strip().lower()
    if slot_hint and slot_hint not in VALID_DEVICE_SLOTS:
        return None
    dev_id = str(req_dev_id or "").strip()
    target_nick = str(req_target_nick or "").strip().lower()

    if dev_id:
        # 1. Exact fleet_peers match
        if dev_id in state.fleet_peers:
            p = state.fleet_peers[dev_id]
            pslot = str(p.get("slot") or "desktop").strip().lower()
            pnick = str(p.get("nickname") or "").strip().lower()
            if not slot_hint or pslot == slot_hint:
                return (pslot, pnick, dev_id)
            return None

        # 2. Synthetic slot:<slot>:<nick> or <slot>:<nick> match
        dev_l = dev_id.lower()
        parsed_slot = ""
        parsed_nick = ""
        for prefix, sname in (
            ("slot:mobile:", "mobile"),
            ("mobile:", "mobile"),
            ("slot:desktop:", "desktop"),
            ("desktop:", "desktop"),
        ):
            if dev_l.startswith(prefix):
                parsed_slot = sname
                parsed_nick = dev_l[len(prefix):].strip()
                break

        if parsed_slot == "mobile" and parsed_nick and (not slot_hint or slot_hint == "mobile"):
            if parsed_nick in state.mobile_sessions:
                mdid = str((state.mobile_sessions[parsed_nick] or {}).get("device_id") or "")
                fpid = mdid if mdid in state.fleet_peers else (dev_id if dev_id in state.fleet_peers else "")
                return ("mobile", parsed_nick, fpid)
            prim_nick = state.primary_mobile_nickname()
            if parsed_nick == prim_nick:
                mdid = str(state.devices["mobile"].get("device_id") or "")
                fpid = mdid if mdid in state.fleet_peers else ""
                return ("mobile", prim_nick, fpid)
            for pid, p in state.fleet_peers.items():
                if str(p.get("slot") or "").lower() == "mobile" and str(p.get("nickname") or "").strip().lower() == parsed_nick:
                    return ("mobile", parsed_nick, pid)
            return None

        if parsed_slot == "desktop" and parsed_nick and (not slot_hint or slot_hint == "desktop"):
            desk = state.devices["desktop"]
            if desk.get("enrolled") and str(desk.get("nickname") or "").strip().lower() == parsed_nick:
                ddid = str(desk.get("device_id") or "")
                fpid = ddid if ddid in state.fleet_peers else ""
                return ("desktop", parsed_nick, fpid)
            for pid, p in state.fleet_peers.items():
                if str(p.get("slot") or "").lower() == "desktop" and str(p.get("nickname") or "").strip().lower() == parsed_nick:
                    return ("desktop", parsed_nick, pid)
            return None

        # 3. Search mobile_sessions by device_id, SPKI-derived ID, subslot_device_id, or nickname
        if not slot_hint or slot_hint == "mobile":
            for mnick, msess in state.mobile_sessions.items():
                if not isinstance(msess, dict):
                    continue
                mdid = str(msess.get("device_id") or "").strip()
                msub = str(msess.get("subslot_device_id") or "").strip()
                mspki = str(msess.get("device_spki_sha256") or "").strip().lower()
                mplat = str(msess.get("platform") or "android").strip().lower()
                spki_match = bool(
                    _HEX64_RE.fullmatch(mspki)
                    and dev_id in (f"dev-{mplat}-{mspki[:12]}", f"dev-android-{mspki[:12]}")
                )
                if mdid == dev_id or (msub and msub == dev_id) or spki_match or mnick.lower() == dev_l:
                    fpid = mdid if mdid in state.fleet_peers else ""
                    if not fpid:
                        synth = f"slot:mobile:{mnick.lower()}"
                        if synth in state.fleet_peers:
                            fpid = synth
                    return ("mobile", mnick.lower(), fpid)

        # 4. Search devices["mobile"] / devices["desktop"] by device_id or SPKI-derived ID
        for sname in ("mobile", "desktop"):
            if slot_hint and sname != slot_hint:
                continue
            rec = state.devices[sname]
            if sname == "desktop" and not rec.get("enrolled", False):
                continue
            rdid = str(rec.get("device_id") or "").strip()
            rnick = str(rec.get("nickname") or sname).strip().lower()
            rspki = str(rec.get("device_spki_sha256") or "").strip().lower()
            rplat = str(rec.get("platform") or ("android" if sname == "mobile" else "linux")).strip().lower()
            spki_match = bool(
                _HEX64_RE.fullmatch(rspki)
                and dev_id in (f"dev-{rplat}-{rspki[:12]}", f"dev-android-{rspki[:12]}")
            )
            if (rdid and rdid == dev_id) or spki_match or (rnick and rnick == dev_l):
                fpid = rdid if rdid in state.fleet_peers else ""
                if not fpid and rnick:
                    synth = f"slot:{sname}:{rnick}"
                    if synth in state.fleet_peers:
                        fpid = synth
                return (sname, rnick, fpid)

        # 5. Match fleet_peers by nickname (when slot_hint agrees or is empty)
        for pid, p in state.fleet_peers.items():
            pslot = str(p.get("slot") or "desktop").strip().lower()
            pnick = str(p.get("nickname") or "").strip().lower()
            if pnick and pnick == dev_l and (not slot_hint or pslot == slot_hint):
                return (pslot, pnick, pid)
        return None

    if target_nick:
        t_slot = slot_hint or "mobile"
        if t_slot == "mobile":
            if target_nick in state.mobile_sessions:
                mdid = str((state.mobile_sessions[target_nick] or {}).get("device_id") or "")
                fpid = mdid if mdid in state.fleet_peers else (f"slot:mobile:{target_nick}" if f"slot:mobile:{target_nick}" in state.fleet_peers else "")
                return ("mobile", target_nick, fpid)
            prim_nick = state.primary_mobile_nickname()
            if target_nick == prim_nick:
                mdid = str(state.devices["mobile"].get("device_id") or "")
                fpid = mdid if mdid in state.fleet_peers else (f"slot:mobile:{prim_nick}" if f"slot:mobile:{prim_nick}" in state.fleet_peers else "")
                return ("mobile", prim_nick, fpid)
            for pid, p in state.fleet_peers.items():
                if str(p.get("slot") or "").lower() == "mobile" and str(p.get("nickname") or "").strip().lower() == target_nick:
                    return ("mobile", target_nick, pid)
            return None
        if t_slot == "desktop":
            desk = state.devices["desktop"]
            if desk.get("enrolled") and str(desk.get("nickname") or "").strip().lower() == target_nick:
                ddid = str(desk.get("device_id") or "")
                fpid = ddid if ddid in state.fleet_peers else (f"slot:desktop:{target_nick}" if f"slot:desktop:{target_nick}" in state.fleet_peers else "")
                return ("desktop", target_nick, fpid)
            for pid, p in state.fleet_peers.items():
                if str(p.get("slot") or "").lower() == "desktop" and str(p.get("nickname") or "").strip().lower() == target_nick:
                    return ("desktop", target_nick, pid)
            return None
    return None


def _apply_ws_device_metadata(
    state: RelayState,
    *,
    slot: str,
    candidate_nick: str,
    platform: str,
    device_id: str,
    capabilities: list[str] | None,
    nickname_override: bool,
    device_profile: Any = None,
    subslot_device_id: Any = None,
    wda_cert_days_remaining: Any = None,
    hardware_model: str = "",
    app_version: Any = None,
    app_version_code: Any = None,
    devices: dict[str, dict[str, Any]] | None = None,
) -> str:
    dev_map = state.devices if devices is None else devices
    rec = dev_map[slot]
    now_ms = state.now_ms()
    rec["enrolled"] = True
    rec["disconnected_by_user"] = False
    rec["last_seen_ms"] = now_ms
    san_profile = _sanitize_device_profile(device_profile, slot)
    clean_plat = platform.strip().lower()
    if slot == "mobile":
        if clean_plat in VALID_MOBILE_PLATFORMS:
            rec["platform"] = clean_plat
        elif not clean_plat and san_profile is not None:
            rec["platform"] = san_profile.split("-", 1)[1]
        elif rec.get("platform") not in VALID_MOBILE_PLATFORMS:
            rec["platform"] = "android"
    elif clean_plat in VALID_DESKTOP_PLATFORMS:
        rec["platform"] = clean_plat
    elif not clean_plat and san_profile is not None:
        rec["platform"] = san_profile.split("-", 1)[1]
    elif not rec["platform"]:
        rec["platform"] = "linux"

    if san_profile is not None and (not clean_plat or san_profile == f"{slot}-{rec['platform']}"):
        rec["device_profile"] = san_profile
    elif rec.get("device_profile") != f"{slot}-{rec['platform']}":
        rec.pop("device_profile", None)
    san_subslot = _sanitize_subslot_device_id(subslot_device_id)
    if san_subslot is not None:
        rec["subslot_device_id"] = san_subslot
    san_wda = _sanitize_wda_cert_days_remaining(wda_cert_days_remaining)
    if san_wda is not None:
        rec["wda_cert_days_remaining"] = san_wda

    clean_hw = str(hardware_model or "").strip()[:128]
    if clean_hw:
        rec["hardware_model"] = clean_hw
    san_app_ver = _sanitize_app_version(app_version)
    if san_app_ver is not None:
        rec["app_version"] = san_app_ver
    san_app_vcode = _sanitize_app_version_code(app_version_code)
    if san_app_vcode is not None:
        rec["app_version_code"] = san_app_vcode
    if device_id and _WS_DEVICE_ID_RE.fullmatch(device_id):
        rec["device_id"] = device_id[:128]
    elif device_id and not rec.get("hardware_model"):
        # Never store display hardware strings with whitespace as protocol device_id.
        rec["hardware_model"] = device_id.strip()[:128]
    if capabilities is not None:
        rec["capabilities"] = [str(c)[:64] for c in capabilities if str(c).strip()][:32]
    elif not rec["capabilities"]:
        rec["capabilities"] = list(
            DEFAULT_MOBILE_CAPABILITIES if slot == "mobile" else DEFAULT_DESKTOP_CAPABILITIES
        )

    other_slot = "desktop" if slot == "mobile" else "mobile"
    other_rec = dev_map[other_slot]
    other_nick = str(other_rec.get("nickname") or "") if other_rec.get("enrolled") else ""

    clean_cand = candidate_nick.strip()
    if clean_cand and DEVICE_NICKNAME_RE.fullmatch(clean_cand):
        if (not rec.get("renamed_on_server", False)) or nickname_override:
            if clean_cand != other_nick:
                rec["nickname"] = clean_cand
                if nickname_override:
                    rec["renamed_on_server"] = False

    if not rec["nickname"]:
        rec["nickname"] = "phone" if slot == "mobile" else "desktop"
    return str(rec["nickname"])


async def _handle_ws(
    state: RelayState,
    headers: dict[str, str],
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    raw_target: str = "/ws",
    on_authed: Callable[[], None] | None = None,
    auth_timeout_s: float = WS_AUTH_TIMEOUT_S,
) -> None:
    qs = urllib.parse.parse_qs(urllib.parse.urlsplit(raw_target).query, keep_blank_values=True)
    q_slot = ""
    q_slot_error: str | None = None
    if "slot" in qs:
        q_slot_vals = qs["slot"]
        if len(q_slot_vals) > 1:
            q_slot_error = "Invalid slot query parameter"
        else:
            q_slot_norm = q_slot_vals[0].strip().lower()
            if not q_slot_norm or q_slot_norm not in VALID_DEVICE_SLOTS:
                q_slot_error = "Invalid slot query parameter"
            else:
                q_slot = q_slot_norm
    q_nick = (qs.get("nickname", [""])[0] or "").strip()
    q_plat = (qs.get("platform", [""])[0] or "").strip().lower()
    q_profile = (qs.get("device_profile", [""])[0] or "").strip().lower() or None
    q_subslot = (qs.get("subslot_device_id", [""])[0] or "").strip().lower() or None
    q_override = (qs.get("nickname_override", [""])[0] or "").strip().lower() in ("1", "true", "yes")
    q_reconnect: bool | None = None
    q_reconnect_error: str | None = None
    if "reconnect" in qs:
        q_rec_vals = qs["reconnect"]
        if len(q_rec_vals) > 1:
            q_reconnect_error = "Invalid reconnect query parameter"
        else:
            q_rec_norm = q_rec_vals[0].strip().lower()
            if q_rec_norm in ("1", "true", "yes"):
                q_reconnect = True
            elif q_rec_norm in ("0", "false", "no"):
                q_reconnect = False
            else:
                q_reconnect_error = "Invalid reconnect query parameter"
    explicit_reconnect: bool | None = None

    sec_key = headers.get("sec-websocket-key", "")
    accept = base64.b64encode(hashlib.sha1((sec_key + WS_GUID).encode("ascii")).digest()).decode("ascii")
    resp = (
        "HTTP/1.1 101 Switching Protocols\r\n"
        "Upgrade: websocket\r\n"
        "Connection: Upgrade\r\n"
        f"Sec-WebSocket-Accept: {accept}\r\n\r\n"
    )
    writer.write(resp.encode("ascii"))
    await asyncio.wait_for(writer.drain(), timeout=WS_SEND_TIMEOUT_S)

    nonce = secrets.token_hex(24)
    await _send_ws_frame_locked(
        state,
        writer,
        0x1,
        json.dumps({"type": "challenge", "nonce": nonce}).encode("utf-8"),
    )
    authed = False
    auth_committed = False
    needs_resave = False
    pending_save: tuple[int, bytes] | None = None
    preauth_pings = 0
    preauth_pongs = 0
    auth_deadline = time.monotonic() + auth_timeout_s
    ws_slot = "desktop" if q_slot == "desktop" else "mobile"
    ws_nickname = ""
    ws_device_id = ""
    ws_spki_sha256 = ""
    frag_buf = bytearray()
    frag_opcode = 0
    last_mobile_rx_mono = time.monotonic()
    mobile_ping_sent = False
    mobile_read_task: asyncio.Task[tuple[bool, int, bytes]] | None = None

    try:
        while True:
            if not authed:
                remaining = auth_deadline - time.monotonic()
                if remaining <= 0:
                    raise asyncio.TimeoutError("WebSocket auth deadline exceeded")
                fin, opcode, payload = await asyncio.wait_for(
                    _ws_read_frame(reader, max_payload_bytes=MAX_PREAUTH_WS_FRAME_BYTES),
                    timeout=remaining,
                )
            elif ws_slot in ("mobile", "desktop"):
                # Keep one _ws_read_frame task alive across ping timeouts so slow/chunked
                # inbound frames are never cancelled mid-read (preserves RFC 6455 framing).
                if mobile_read_task is None:
                    mobile_read_task = asyncio.create_task(_ws_read_frame(reader))
                while True:
                    now_mono = time.monotonic()
                    elapsed_idle = max(0.0, now_mono - last_mobile_rx_mono)
                    if ws_slot == "desktop":
                        ping_interval = float(getattr(state, "desktop_ws_ping_interval_s", DESKTOP_WS_PING_INTERVAL_S))
                        stale_timeout = float(getattr(state, "desktop_ws_stale_timeout_s", DESKTOP_WS_STALE_TIMEOUT_S))
                    else:
                        ping_interval = float(getattr(state, "mobile_ws_ping_interval_s", MOBILE_WS_PING_INTERVAL_S))
                        stale_timeout = float(getattr(state, "mobile_ws_stale_timeout_s", MOBILE_WS_STALE_TIMEOUT_S))
                    if elapsed_idle >= stale_timeout:
                        mobile_read_task.cancel()
                        try:
                            await mobile_read_task
                        except (asyncio.CancelledError, Exception):
                            pass
                        mobile_read_task = None
                        fin, opcode, payload = False, -1, b""
                        break
                    wait_s = (
                        max(0.01, stale_timeout - elapsed_idle)
                        if mobile_ping_sent
                        else max(0.01, ping_interval - elapsed_idle)
                    )
                    done, _ = await asyncio.wait({mobile_read_task}, timeout=wait_s)
                    if done:
                        fin, opcode, payload = mobile_read_task.result()
                        mobile_read_task = None
                        last_mobile_rx_mono = time.monotonic()
                        mobile_ping_sent = False
                        break
                    now_after = time.monotonic()
                    if not mobile_ping_sent and (now_after - last_mobile_rx_mono) < stale_timeout:
                        mobile_ping_sent = True
                        try:
                            await _send_ws_frame_locked(state, writer, 0x9, b"cc-ping")
                        except (OSError, ConnectionError, RuntimeError):
                            mobile_read_task.cancel()
                            try:
                                await mobile_read_task
                            except (asyncio.CancelledError, Exception):
                                pass
                            mobile_read_task = None
                            fin, opcode, payload = False, -1, b""
                            break
                        continue
                    # Peer failed to answer RFC 6455 ping before stale timeout -> evict to OFFLINE.
                    mobile_read_task.cancel()
                    try:
                        await mobile_read_task
                    except (asyncio.CancelledError, Exception):
                        pass
                    mobile_read_task = None
                    fin, opcode, payload = False, -1, b""
                    break
                if opcode < 0:
                    break
            else:
                fin, opcode, payload = await _ws_read_frame(reader)
            if authed:
                now_rx_ms = state.now_ms()
                if ws_slot == "mobile":
                    cur_mnick = state._nickname_for_mobile_writer(writer, fallback=ws_nickname)
                    if cur_mnick and cur_mnick in state.mobile_sessions and state.mobile_writers.get(cur_mnick) is writer:
                        state.mobile_sessions[cur_mnick]["last_seen_ms"] = now_rx_ms
                        state.mobile_sessions[cur_mnick]["last_activity"] = time.monotonic()
                    if state.phone_writer is writer:
                        state.devices["mobile"]["last_seen_ms"] = now_rx_ms
                elif ws_slot == "desktop" and state.desktop_writer is writer:
                    state.devices["desktop"]["last_seen_ms"] = now_rx_ms
                    state.last_desktop_activity = time.monotonic()
                if ws_device_id and ws_device_id in state.fleet_peers and state.fleet_writers.get(ws_device_id) is writer:
                    state.fleet_peers[ws_device_id]["last_seen_ms"] = now_rx_ms

            # RFC 6455 Sections 5.4 & 5.5: control frames (opcode >= 0x8) may interleave
            # between fragmented data frames, must be final, and must not exceed 125 bytes.
            if opcode >= 0x8:
                if not fin or len(payload) > 125:
                    raise _WsProtocolError("Invalid WebSocket control frame")
                if opcode == 0x8:
                    if len(payload) == 1:
                        raise _WsProtocolError("Invalid WebSocket close frame payload length")
                    break
                if opcode == 0x9:
                    if not authed:
                        preauth_pings += 1
                        if preauth_pings > 2:
                            break
                    await _send_ws_frame_locked(state, writer, 0xA, payload)
                    continue
                if opcode == 0xA:
                    if not authed:
                        preauth_pongs += 1
                        if preauth_pongs > 2:
                            break
                    continue
                continue

            if not authed and opcode == 0x0:
                raise _WsProtocolError("Unexpected WebSocket continuation frame before auth")
            if not authed and (opcode == 0x2 or (opcode == 0x1 and not fin)):
                raise ValueError("Unauthenticated WebSocket frame must be final text")

            if opcode in (0x1, 0x2):
                if frag_opcode != 0:
                    raise _WsProtocolError("New WebSocket data frame received mid-fragmentation")
                frag_buf.clear()
                frag_opcode = opcode
                if len(payload) > MAX_MESSAGE_BYTES:
                    raise ValueError("WebSocket message exceeds MAX_MESSAGE_BYTES")
                frag_buf.extend(payload)
            elif opcode == 0x0 and frag_opcode != 0:
                if len(frag_buf) + len(payload) > MAX_MESSAGE_BYTES:
                    raise ValueError("WebSocket message exceeds MAX_MESSAGE_BYTES")
                frag_buf.extend(payload)
            else:
                raise _WsProtocolError("Unexpected WebSocket continuation or reserved frame")

            if not fin:
                continue

            completed_opcode = frag_opcode
            raw_msg = bytes(frag_buf)
            frag_buf.clear()
            frag_opcode = 0

            if completed_opcode != 0x1:
                continue

            try:
                msg = json.loads(raw_msg.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                frag_buf.clear()
                frag_opcode = 0
                if not authed:
                    break
                print(
                    f"[ws] ignoring malformed UTF-8/JSON message ({len(raw_msg)} bytes): {exc}",
                    file=sys.stderr,
                    flush=True,
                )
                continue
            if not isinstance(msg, dict):
                if not authed:
                    break
                print(
                    f"[ws] ignoring non-object JSON message ({type(msg).__name__})",
                    file=sys.stderr,
                    flush=True,
                )
                continue

            mtype = msg.get("type")
            if not authed and mtype != "auth":
                break
            if mtype == "auth" and not authed:
                expected = hmac.new(
                    state.secret.encode("utf-8"),
                    nonce.encode("utf-8"),
                    hashlib.sha256,
                ).hexdigest()
                if not _safe_digest_equal(expected, str(msg.get("hmac", ""))):
                    await _send_ws_frame_locked(
                        state,
                        writer,
                        0x1,
                        json.dumps({"type": "error", "error": "HMAC mismatch"}).encode("utf-8"),
                    )
                    break
                if q_slot_error is not None:
                    await _send_ws_frame_locked(
                        state,
                        writer,
                        0x1,
                        json.dumps({"type": "error", "error": q_slot_error}).encode("utf-8"),
                    )
                    break
                if q_reconnect_error is not None:
                    await _send_ws_frame_locked(
                        state,
                        writer,
                        0x1,
                        json.dumps({"type": "error", "error": q_reconnect_error}).encode("utf-8"),
                    )
                    break
                if "reconnect" in msg:
                    if not isinstance(msg["reconnect"], bool):
                        await _send_ws_frame_locked(
                            state,
                            writer,
                            0x1,
                            json.dumps({"type": "error", "error": "Invalid reconnect flag"}).encode("utf-8"),
                        )
                        break
                    if q_reconnect is not None and q_reconnect != msg["reconnect"]:
                        await _send_ws_frame_locked(
                            state,
                            writer,
                            0x1,
                            json.dumps({"type": "error", "error": "Conflicting reconnect flag"}).encode("utf-8"),
                        )
                        break
                explicit_reconnect = msg["reconnect"] if "reconnect" in msg else q_reconnect
                msg_slot = ""
                if "slot" in msg and msg["slot"] is not None:
                    if not isinstance(msg["slot"], str):
                        await _send_ws_frame_locked(
                            state,
                            writer,
                            0x1,
                            json.dumps({"type": "error", "error": "Invalid slot"}).encode("utf-8"),
                        )
                        break
                    msg_slot = msg["slot"].strip().lower()
                    if msg_slot not in VALID_DEVICE_SLOTS:
                        await _send_ws_frame_locked(
                            state,
                            writer,
                            0x1,
                            json.dumps({"type": "error", "error": "Invalid slot"}).encode("utf-8"),
                        )
                        break
                    if q_slot and q_slot != msg_slot:
                        await _send_ws_frame_locked(
                            state,
                            writer,
                            0x1,
                            json.dumps({"type": "error", "error": "Conflicting slot"}).encode("utf-8"),
                        )
                        break
                ws_slot = msg_slot or q_slot or "mobile"
                cand_nick = str(msg.get("nickname") or q_nick or "").strip()
                plat = str(msg.get("platform") or q_plat or "").strip().lower()
                raw_profile = msg.get("device_profile") if "device_profile" in msg else q_profile
                raw_subslot = msg.get("subslot_device_id") if "subslot_device_id" in msg else q_subslot
                raw_wda_days = msg.get("wda_cert_days_remaining")
                q_dev_id = str(qs.get("device_id", [""])[0] or "").strip()
                m_dev_id = str(msg.get("device_id") or "").strip()
                if q_dev_id and m_dev_id and q_dev_id != m_dev_id:
                    await _send_ws_frame_locked(
                        state,
                        writer,
                        0x1,
                        json.dumps({"type": "error", "error_code": "ERR_INVALID_DEVICE_ID", "error": "Conflicting device_id"}).encode("utf-8"),
                    )
                    break
                explicit_ws_dev_id = m_dev_id or q_dev_id
                auth_hw_model = _extract_hardware_model(msg)
                auth_app_ver = _sanitize_app_version(msg.get("app_version"))
                auth_app_vcode = _sanitize_app_version_code(msg.get("app_version_code"))
                raw_auth_dev_str = str(msg.get("device") or "").strip()
                dev_id = explicit_ws_dev_id or (
                    raw_auth_dev_str if _WS_DEVICE_ID_RE.fullmatch(raw_auth_dev_str) and not msg.get("hardware_model") else ""
                )
                if explicit_ws_dev_id and not _WS_DEVICE_ID_RE.fullmatch(explicit_ws_dev_id):
                    await _send_ws_frame_locked(
                        state,
                        writer,
                        0x1,
                        json.dumps({"type": "error", "error_code": "ERR_INVALID_DEVICE_ID", "error": "Invalid device_id"}).encode("utf-8"),
                    )
                    break
                q_ws_spki = str(qs.get("spki_sha256", [""])[0] or "").strip().lower()
                m_ws_spki = str(msg.get("spki_sha256") or "").strip().lower()
                if q_ws_spki and m_ws_spki and q_ws_spki != m_ws_spki:
                    await _send_ws_frame_locked(
                        state,
                        writer,
                        0x1,
                        json.dumps({"type": "error", "error_code": "ERR_INVALID_SPKI_PIN", "error": "Conflicting spki_sha256"}).encode("utf-8"),
                    )
                    break
                raw_ws_spki = m_ws_spki or q_ws_spki
                if raw_ws_spki and not _HEX64_RE.fullmatch(raw_ws_spki):
                    await _send_ws_frame_locked(
                        state,
                        writer,
                        0x1,
                        json.dumps({"type": "error", "error_code": "ERR_INVALID_SPKI_PIN", "error": "spki_sha256 must be 64 lowercase hex chars"}).encode("utf-8"),
                    )
                    break
                raw_peer_spki_b64 = msg.get("peer_spki_b64")
                raw_peer_pop_sig_b64 = msg.get("peer_pop_sig_b64")
                has_peer_pop_inputs = bool(
                    raw_ws_spki
                    or (isinstance(raw_peer_spki_b64, str) and raw_peer_spki_b64.strip())
                    or (raw_peer_spki_b64 is not None and not isinstance(raw_peer_spki_b64, str))
                    or (isinstance(raw_peer_pop_sig_b64, str) and raw_peer_pop_sig_b64.strip())
                    or (raw_peer_pop_sig_b64 is not None and not isinstance(raw_peer_pop_sig_b64, str))
                )
                caps = msg.get("capabilities") if isinstance(msg.get("capabilities"), list) else None
                try:
                    msg_override = _opt_strict_bool(msg, "nickname_override", False)
                except ValueError as exc:
                    await _send_ws_frame_locked(
                        state,
                        writer,
                        0x1,
                        json.dumps({"type": "error", "error": str(exc)}).encode("utf-8"),
                    )
                    break
                override = msg_override or q_override

                rejected_disconnect = False
                was_disconnected = False
                pre_disc_epoch = 0
                eff_nick = ""
                target_mob_nick = ""
                is_secondary_mobile = False
                candidate_slot_snap: dict[str, Any] | None = None
                pre_resolved_ws_did = ""
                writer_lock: asyncio.Lock | None = None
                async with state.write_lock:
                    if ws_slot == "mobile":
                        prim_nick = state.primary_mobile_nickname()
                        cand_nick_norm = str(cand_nick or "").strip().lower()
                        target_mob_nick = (
                            cand_nick_norm
                            if (cand_nick_norm and DEVICE_NICKNAME_RE.fullmatch(cand_nick_norm))
                            else prim_nick
                        )
                        prim_dev_id = str(state.devices["mobile"].get("device_id") or "").strip()
                        old_mob_w = state.phone_writer
                        old_mob_live = (
                            old_mob_w is not None
                            and old_mob_w is not writer
                            and not (hasattr(old_mob_w, "is_closing") and old_mob_w.is_closing())
                        )
                        is_secondary_mobile = bool(
                            (
                                (old_mob_live and target_mob_nick != prim_nick)
                                or (
                                    explicit_ws_dev_id
                                    and prim_dev_id
                                    and explicit_ws_dev_id != prim_dev_id
                                    and target_mob_nick != prim_nick
                                )
                                or (
                                    state.devices["mobile"].get("disconnected_by_user", False)
                                    and cand_nick_norm
                                    and DEVICE_NICKNAME_RE.fullmatch(cand_nick_norm)
                                    and target_mob_nick != prim_nick
                                )
                                or (
                                    target_mob_nick != prim_nick
                                    and target_mob_nick in state.mobile_sessions
                                )
                            )
                            and not (explicit_ws_dev_id and prim_dev_id and explicit_ws_dev_id == prim_dev_id)
                        )
                        mob_sess_pre = state.mobile_sessions.get(target_mob_nick)
                        if is_secondary_mobile:
                            was_disconnected = bool((mob_sess_pre or {}).get("disconnected_by_user", False))
                            pre_disc_epoch = int(
                                (mob_sess_pre or {}).get(
                                    "disconnect_epoch",
                                    state._mobile_disconnect_epoch.get(target_mob_nick, 0),
                                )
                                or 0
                            )
                            pre_resolved_ws_did = (
                                explicit_ws_dev_id
                                or str((mob_sess_pre or {}).get("device_id") or "").strip()
                                or f"slot:mobile:{target_mob_nick}"
                            )
                        else:
                            was_disconnected = bool(state.devices["mobile"].get("disconnected_by_user", False))
                            pre_disc_epoch = state._disconnect_epoch["mobile"]
                            pre_cand_eff_nick = target_mob_nick or prim_nick
                            pre_resolved_ws_did = (
                                explicit_ws_dev_id
                                or prim_dev_id
                                or f"slot:mobile:{pre_cand_eff_nick}"
                            )
                    else:
                        was_disconnected = bool(state.devices[ws_slot].get("disconnected_by_user", False))
                        pre_disc_epoch = state._disconnect_epoch[ws_slot]
                        pre_cand_eff_nick = cand_nick or str(state.devices[ws_slot].get("nickname") or ws_slot)
                        pre_resolved_ws_did = (
                            explicit_ws_dev_id
                            or str(state.devices[ws_slot].get("device_id") or "").strip()
                            or f"slot:{ws_slot}:{pre_cand_eff_nick}"
                        )
                    if was_disconnected and (
                        explicit_reconnect is False
                        or (explicit_reconnect is None and _strict_ws_reconnect_enabled())
                    ):
                        rejected_disconnect = True
                if rejected_disconnect:
                    disc_evt: dict[str, Any] = {
                        "event": "remote_disconnect",
                        "slot": ws_slot,
                        "reason": "disconnected_by_user",
                    }
                    if ws_slot == "mobile" and is_secondary_mobile and target_mob_nick:
                        disc_evt["nickname"] = target_mob_nick
                    await _send_ws_frame_locked(
                        state,
                        writer,
                        0x1,
                        json.dumps(disc_evt).encode("utf-8"),
                    )
                    try:
                        await _send_ws_frame_locked(state, writer, 0x8, b"")
                    except Exception:
                        pass
                    break
                ws_pop_verified = False
                ws_pop_spki = ""
                if has_peer_pop_inputs:
                    ok_pop, verified_spki, pop_code, pop_err = _verify_ws_peer_pop(
                        nonce=nonce,
                        slot=ws_slot,
                        device_id=pre_resolved_ws_did,
                        claimed_spki_sha256=raw_ws_spki,
                        peer_spki_b64=raw_peer_spki_b64,
                        peer_pop_sig_b64=raw_peer_pop_sig_b64,
                    )
                    if not ok_pop:
                        await _send_ws_frame_locked(
                            state,
                            writer,
                            0x1,
                            json.dumps({"type": "error", "error_code": pop_code, "error": pop_err}).encode("utf-8"),
                        )
                        break
                    ws_pop_verified = True
                    ws_pop_spki = verified_spki
                pending_save = None
                async with state.write_lock:
                    cur_slot_w = state.phone_writer if ws_slot == "mobile" else state.desktop_writer
                    cur_slot_did = next((k for k, v in state.fleet_writers.items() if v is cur_slot_w), "")
                    cur_slot_ident = state.fleet_writer_identities.get(cur_slot_did) if cur_slot_did else None
                    cur_slot_peer = state.fleet_peers.get(cur_slot_did) if cur_slot_did else None
                    cur_slot_spki = str(
                        (cur_slot_ident or {}).get("spki_sha256")
                        or (cur_slot_peer or {}).get("spki_sha256")
                        or ""
                    ).strip().lower()
                    cur_slot_pinned = bool(
                        cur_slot_w is not None
                        and cur_slot_w is not writer
                        and not cur_slot_w.is_closing()
                        and (bool(cur_slot_spki) or bool((cur_slot_ident or {}).get("pop_verified")))
                    )
                    pre_peer = state.fleet_peers.get(pre_resolved_ws_did)
                    pre_peer_spki = str((pre_peer or {}).get("spki_sha256") or "").strip().lower()
                    pre_pop_unmatched = bool(
                        (not is_secondary_mobile and cur_slot_pinned and (not ws_pop_verified or (cur_slot_spki and ws_pop_spki != cur_slot_spki)))
                        or (pre_peer_spki and (not ws_pop_verified or ws_pop_spki != pre_peer_spki))
                    )
                    if not is_secondary_mobile and not pre_pop_unmatched and not (cur_slot_pinned and cur_slot_did and cur_slot_did != pre_resolved_ws_did):
                        candidate_devices = copy.deepcopy(state.devices)
                        safe_dev_id = dev_id
                        if safe_dev_id and safe_dev_id != pre_resolved_ws_did:
                            target_p = state.fleet_peers.get(safe_dev_id)
                            target_id = state.fleet_writer_identities.get(safe_dev_id)
                            if (target_p and target_p.get("spki_sha256")) or (target_id and (target_id.get("spki_sha256") or target_id.get("pop_verified"))):
                                safe_dev_id = pre_resolved_ws_did
                        _apply_ws_device_metadata(
                            state,
                            slot=ws_slot,
                            candidate_nick=cand_nick,
                            platform=plat,
                            device_id=safe_dev_id,
                            capabilities=caps,
                            nickname_override=override,
                            device_profile=raw_profile,
                            subslot_device_id=raw_subslot,
                            wda_cert_days_remaining=raw_wda_days,
                            hardware_model=auth_hw_model,
                            app_version=auth_app_ver,
                            app_version_code=auth_app_vcode,
                            devices=candidate_devices,
                        )
                        candidate_slot_snap = {
                            k: v for k, v in candidate_devices[ws_slot].items() if k != "last_seen_ms"
                        }
                        pending_save = state._snapshot_devices_state_bytes(devices_override=candidate_devices)
                # Flush state BEFORE publishing the active writer or acquiring writer_lock so a
                # slow storage fsync never blocks concurrent RPC sends or kills a healthy socket.
                if pending_save is not None:
                    await state._flush_devices_state_bytes_async(*pending_save)
                suppressed = False
                needs_resave = False
                collision_reject_msg = ""
                collision_reject_code = "ERR_DEVICE_ID_COLLISION"
                async with state.write_lock:
                    if ws_slot == "mobile" and is_secondary_mobile:
                        mob_sess_cur = state.mobile_sessions.get(target_mob_nick)
                        cur_disc = bool((mob_sess_cur or {}).get("disconnected_by_user", False))
                        cur_disc_epoch = int(
                            (mob_sess_cur or {}).get(
                                "disconnect_epoch",
                                state._mobile_disconnect_epoch.get(target_mob_nick, 0),
                            )
                            or 0
                        )
                    else:
                        cur_disc = bool(state.devices[ws_slot].get("disconnected_by_user", False))
                        cur_disc_epoch = state._disconnect_epoch[ws_slot]
                    if (
                        writer.is_closing()
                        or cur_disc_epoch != pre_disc_epoch
                        or (
                            cur_disc
                            and (
                                not was_disconnected
                                or explicit_reconnect is False
                                or (explicit_reconnect is None and _strict_ws_reconnect_enabled())
                            )
                        )
                    ):
                        suppressed = True
                    else:
                        # Compute candidate ws_device_id and enforce peer private-key PoP & M:N concurrency guards.
                        if ws_slot == "mobile" and is_secondary_mobile:
                            cand_eff_nick = target_mob_nick
                            mob_sess_cur = state.mobile_sessions.get(target_mob_nick)
                            resolved_ws_did = (
                                explicit_ws_dev_id
                                or str((mob_sess_cur or {}).get("device_id") or "").strip()
                                or f"slot:mobile:{target_mob_nick}"
                            )
                        else:
                            cand_eff_nick = cand_nick or str(state.devices[ws_slot].get("nickname") or ws_slot)
                            resolved_ws_did = (
                                explicit_ws_dev_id
                                or str(state.devices[ws_slot].get("device_id") or "").strip()
                                or f"slot:{ws_slot}:{cand_eff_nick}"
                            )
                        if ws_pop_verified and resolved_ws_did != pre_resolved_ws_did:
                            ok_pop2, verified_spki2, pop_code2, pop_err2 = _verify_ws_peer_pop(
                                nonce=nonce,
                                slot=ws_slot,
                                device_id=resolved_ws_did,
                                claimed_spki_sha256=raw_ws_spki,
                                peer_spki_b64=raw_peer_spki_b64,
                                peer_pop_sig_b64=raw_peer_pop_sig_b64,
                            )
                            if not ok_pop2:
                                ws_pop_verified = False
                                ws_pop_spki = ""
                                collision_reject_code = pop_code2
                                collision_err = pop_err2
                            else:
                                ws_pop_spki = verified_spki2
                                collision_err = ""
                        else:
                            collision_err = ""
                        # Prevent unpinned msg["device"] from hijacking a pinned peer's device_id.
                        if not collision_err and dev_id and dev_id != resolved_ws_did:
                            dev_peer = state.fleet_peers.get(dev_id)
                            dev_ident = state.fleet_writer_identities.get(dev_id)
                            dev_peer_spki = str(
                                (dev_peer or {}).get("spki_sha256")
                                or (dev_ident or {}).get("spki_sha256")
                                or ""
                            ).strip().lower()
                            dev_is_pinned = bool(dev_peer_spki or (dev_ident and dev_ident.get("pop_verified")))
                            if dev_is_pinned and (not ws_pop_verified or (dev_peer_spki and ws_pop_spki != dev_peer_spki)):
                                collision_reject_code = "ERR_PEER_POP_REQUIRED"
                                collision_err = f"device {dev_id!r} references pinned peer; peer ECDSA P-256 PoP required"
                        existing_peer = state.fleet_peers.get(resolved_ws_did)
                        existing_ident = state.fleet_writer_identities.get(resolved_ws_did)
                        existing_fw = state.fleet_writers.get(resolved_ws_did)
                        if not collision_err and existing_peer is not None:
                            peer_slot = str(existing_peer.get("slot") or "")
                            peer_spki = str(existing_peer.get("spki_sha256") or "").strip().lower()
                            if peer_slot and peer_slot != ws_slot:
                                collision_reject_code = "ERR_DEVICE_ID_COLLISION"
                                collision_err = f"device_id {resolved_ws_did!r} belongs to slot {peer_slot!r}, not {ws_slot!r}"
                            elif peer_spki:
                                if not ws_pop_verified:
                                    collision_reject_code = "ERR_PEER_POP_REQUIRED"
                                    collision_err = (
                                        f"device_id {resolved_ws_did!r} has pinned SPKI; peer ECDSA P-256 PoP required"
                                    )
                                elif peer_spki != ws_pop_spki:
                                    collision_reject_code = "ERR_DEVICE_ID_COLLISION"
                                    collision_err = f"device_id {resolved_ws_did!r} SPKI pin mismatch"
                        if not collision_err and existing_fw is not None and existing_fw is not writer and not existing_fw.is_closing() and existing_ident is not None:
                            live_slot = str(existing_ident.get("slot") or "")
                            live_spki = str(existing_ident.get("spki_sha256") or "").strip().lower()
                            if live_slot and live_slot != ws_slot:
                                collision_reject_code = "ERR_DEVICE_ID_COLLISION"
                                collision_err = f"Live writer for {resolved_ws_did!r} bound to slot {live_slot!r}"
                            elif live_spki:
                                if not ws_pop_verified:
                                    collision_reject_code = "ERR_PEER_POP_REQUIRED"
                                    collision_err = (
                                        f"Live writer for {resolved_ws_did!r} requires peer ECDSA P-256 PoP"
                                    )
                                elif live_spki != ws_pop_spki:
                                    collision_reject_code = "ERR_DEVICE_ID_COLLISION"
                                    collision_err = f"Live writer for {resolved_ws_did!r} bound to different SPKI identity"
                            elif ws_pop_spki:
                                collision_reject_code = "ERR_DEVICE_ID_COLLISION"
                                collision_err = f"Live writer for {resolved_ws_did!r} bound to different SPKI identity"
                        # Guard active PoP-pinned slot primary writer against unpinned slot-default eviction.
                        old_w = state.phone_writer if ws_slot == "mobile" else state.desktop_writer
                        old_slot_did = next((k for k, v in state.fleet_writers.items() if v is old_w), "") if old_w is not None else ""
                        old_slot_ident = state.fleet_writer_identities.get(old_slot_did) if old_slot_did else None
                        old_slot_peer = state.fleet_peers.get(old_slot_did) if old_slot_did else None
                        old_slot_spki = str(
                            (old_slot_ident or {}).get("spki_sha256")
                            or (old_slot_peer or {}).get("spki_sha256")
                            or ""
                        ).strip().lower()
                        old_slot_pinned = bool(
                            old_w is not None
                            and old_w is not writer
                            and not old_w.is_closing()
                            and (bool(old_slot_spki) or bool((old_slot_ident or {}).get("pop_verified")))
                        )
                        if not collision_err and old_slot_pinned and not explicit_ws_dev_id and not is_secondary_mobile:
                            if not ws_pop_verified:
                                collision_reject_code = "ERR_PEER_POP_REQUIRED"
                                collision_err = (
                                    f"Slot {ws_slot!r} active writer {old_slot_did!r} is PoP-pinned; peer ECDSA P-256 PoP required"
                                )
                            elif old_slot_spki and not hmac.compare_digest(ws_pop_spki, old_slot_spki):
                                collision_reject_code = "ERR_DEVICE_ID_COLLISION"
                                collision_err = f"Slot {ws_slot!r} active writer {old_slot_did!r} SPKI pin mismatch"
                        # Guard named mobile session / live nickname writer against unpinned SPKI hijack or device_id rebind.
                        if not collision_err and ws_slot == "mobile" and target_mob_nick:
                            _tn_sess = state.mobile_sessions.get(target_mob_nick)
                            _tn_live_w = state.mobile_writers.get(target_mob_nick)
                            _tn_live_did = (
                                next((k for k, v in state.fleet_writers.items() if v is _tn_live_w), "")
                                if (_tn_live_w is not None and _tn_live_w is not writer and not _tn_live_w.is_closing())
                                else ""
                            )
                            _tn_live_ident = state.fleet_writer_identities.get(_tn_live_did) if _tn_live_did else None
                            _tn_live_peer = state.fleet_peers.get(_tn_live_did) if _tn_live_did else None
                            _tn_sess_spki = str((_tn_sess or {}).get("device_spki_sha256") or "").strip().lower()
                            _tn_live_spki = str(
                                (_tn_live_ident or {}).get("spki_sha256")
                                or (_tn_live_peer or {}).get("spki_sha256")
                                or ""
                            ).strip().lower()
                            _tn_pinned_spki = _tn_sess_spki or _tn_live_spki
                            _tn_is_pinned = bool(_tn_pinned_spki or (_tn_live_ident and _tn_live_ident.get("pop_verified")))
                            _tn_bound_did = str((_tn_sess or {}).get("device_id") or _tn_live_did or "").strip()
                            if _tn_is_pinned:
                                if not ws_pop_verified:
                                    collision_reject_code = "ERR_PEER_POP_REQUIRED"
                                    collision_err = (
                                        f"Mobile nickname {target_mob_nick!r} is PoP/SPKI-pinned; peer ECDSA P-256 PoP required"
                                    )
                                elif _tn_pinned_spki and not hmac.compare_digest(ws_pop_spki, _tn_pinned_spki):
                                    collision_reject_code = "ERR_DEVICE_ID_COLLISION"
                                    collision_err = f"Mobile nickname {target_mob_nick!r} SPKI pin mismatch"
                                elif _tn_bound_did and resolved_ws_did != _tn_bound_did:
                                    collision_reject_code = "ERR_DEVICE_ID_COLLISION"
                                    collision_err = (
                                        f"Mobile nickname {target_mob_nick!r} is pinned to device_id {_tn_bound_did!r}"
                                    )
                        if collision_err:
                            suppressed = True
                            collision_reject_msg = collision_err
                        else:
                            collision_reject_msg = ""
                            # Close ONLY an existing writer for the exact same ws_device_id (preserving M:N concurrency).
                            if existing_fw is not None and existing_fw is not writer:
                                _fail_pending_for_writer(state, existing_fw, "Device replaced by reconnect")
                                try:
                                    existing_fw.close()
                                except Exception:
                                    pass
                            # Preserve live primary writer when a distinct mobile nickname or PoP-pinned peer joins.
                            preserve_pinned_primary = bool(
                                old_slot_pinned and old_slot_did and old_slot_did != resolved_ws_did
                            )
                            if ws_slot == "mobile" and (is_secondary_mobile or preserve_pinned_primary):
                                existing_nick_w = state.mobile_writers.get(target_mob_nick)
                                if existing_nick_w is not None and existing_nick_w is not writer:
                                    _fail_pending_for_writer(state, existing_nick_w, f"Mobile device '{target_mob_nick}' replaced by reconnect")
                                    try:
                                        existing_nick_w.close()
                                    except Exception:
                                        pass
                                eff_nick = target_mob_nick
                                ws_nickname = eff_nick
                                ws_device_id = resolved_ws_did
                                ws_spki_sha256 = ws_pop_spki if ws_pop_verified else ""
                                mob_sess = state._ensure_mobile_session(eff_nick, primary=False)
                                now_conn_ms = state.now_ms()
                                san_plat = plat if plat in VALID_MOBILE_PLATFORMS else str(mob_sess.get("platform") or "android")
                                san_prof = _sanitize_device_profile(raw_profile, "mobile") or str(mob_sess.get("device_profile") or "")
                                san_subslot = _sanitize_subslot_device_id(raw_subslot) or str(mob_sess.get("subslot_device_id") or "")
                                mob_sess.update({
                                    "nickname": eff_nick,
                                    "device_id": ws_device_id,
                                    "hardware_model": auth_hw_model or str(mob_sess.get("hardware_model") or ""),
                                    "subslot_device_id": san_subslot,
                                    "device_spki_sha256": ws_spki_sha256 or str(mob_sess.get("device_spki_sha256") or ""),
                                    "platform": san_plat,
                                    "device_profile": san_prof,
                                    "online": True,
                                    "disconnected_by_user": False,
                                    "connected_at_ms": now_conn_ms,
                                    "last_seen_ms": now_conn_ms,
                                    "last_activity": time.monotonic(),
                                    "disconnect_epoch": int(state._mobile_disconnect_epoch.get(eff_nick, mob_sess.get("disconnect_epoch", 0)) or 0),
                                })
                                san_wda = _sanitize_wda_cert_days_remaining(raw_wda_days)
                                if san_wda is not None:
                                    mob_sess["wda_cert_days_remaining"] = san_wda
                                if auth_app_ver is not None:
                                    mob_sess["app_version"] = auth_app_ver
                                if auth_app_vcode is not None:
                                    mob_sess["app_version_code"] = auth_app_vcode
                                state.mobile_writers[eff_nick] = writer
                            elif preserve_pinned_primary:
                                eff_nick = cand_nick or resolved_ws_did
                            elif ws_slot == "mobile":
                                old_prim_nick = state.primary_mobile_nickname()
                                existing_nick_w = state.mobile_writers.get(target_mob_nick)
                                if (
                                    old_w is not None
                                    and old_w is not writer
                                    and (not explicit_ws_dev_id or not old_slot_did or old_slot_did == resolved_ws_did)
                                    and (old_prim_nick == target_mob_nick or existing_nick_w is old_w or not cand_nick)
                                ):
                                    _fail_pending_for_writer(state, old_w, "Phone replaced by new connection")
                                    try:
                                        old_w.close()
                                    except Exception:
                                        pass
                                if existing_nick_w is not None and existing_nick_w is not writer and existing_nick_w is not old_w:
                                    _fail_pending_for_writer(state, existing_nick_w, f"Mobile device '{target_mob_nick}' replaced by reconnect")
                                    try:
                                        existing_nick_w.close()
                                    except Exception:
                                        pass
                                state.phone_writer = writer
                                eff_nick = _apply_ws_device_metadata(
                                    state,
                                    slot="mobile",
                                    candidate_nick=cand_nick,
                                    platform=plat,
                                    device_id=dev_id,
                                    capabilities=caps,
                                    nickname_override=override,
                                    device_profile=raw_profile,
                                    subslot_device_id=raw_subslot,
                                    wda_cert_days_remaining=raw_wda_days,
                                    hardware_model=auth_hw_model,
                                    app_version=auth_app_ver,
                                    app_version_code=auth_app_vcode,
                                )
                                eff_nick_l = _normalize_mobile_nickname(eff_nick, fallback=target_mob_nick)
                                if old_prim_nick != eff_nick_l and state.mobile_writers.get(old_prim_nick) is writer:
                                    state.mobile_writers.pop(old_prim_nick, None)
                                ws_nickname = eff_nick_l
                                state.phone_meta = {
                                    "device": msg.get("device", "Android"),
                                    "sdk": msg.get("sdk", 0),
                                    "nickname": eff_nick,
                                    "slot": "mobile",
                                }
                                _attach_optional_device_fields(state.phone_meta, state.devices["mobile"], "mobile")
                                mob_sess = state._ensure_mobile_session(eff_nick_l, primary=True)
                                now_conn_ms = state.now_ms()
                                mob_sess.update({
                                    "nickname": eff_nick_l,
                                    "device_id": str(explicit_ws_dev_id or state.devices["mobile"].get("device_id") or f"slot:mobile:{eff_nick_l}"),
                                    "hardware_model": auth_hw_model or str(state.devices["mobile"].get("hardware_model") or mob_sess.get("hardware_model") or ""),
                                    "subslot_device_id": str(state.devices["mobile"].get("subslot_device_id") or ""),
                                    "device_spki_sha256": (ws_pop_spki if ws_pop_verified else str(state.devices["mobile"].get("device_spki_sha256") or "")),
                                    "platform": str(state.devices["mobile"].get("platform") or "android"),
                                    "device_profile": str(state.devices["mobile"].get("device_profile") or ""),
                                    "online": True,
                                    "disconnected_by_user": False,
                                    "connected_at_ms": now_conn_ms,
                                    "last_seen_ms": now_conn_ms,
                                    "last_activity": time.monotonic(),
                                    "disconnect_epoch": int(state._disconnect_epoch.get("mobile", 0) or 0),
                                })
                                if state.devices["mobile"].get("wda_cert_days_remaining") is not None:
                                    mob_sess["wda_cert_days_remaining"] = state.devices["mobile"]["wda_cert_days_remaining"]
                                if auth_app_ver is not None:
                                    mob_sess["app_version"] = auth_app_ver
                                if auth_app_vcode is not None:
                                    mob_sess["app_version_code"] = auth_app_vcode
                                state.mobile_writers[eff_nick_l] = writer
                            else:
                                if old_w is not None and old_w is not writer and (not explicit_ws_dev_id or not old_slot_did or old_slot_did == resolved_ws_did):
                                    _fail_pending_for_writer(state, old_w, "Desktop replaced by new connection")
                                    try:
                                        old_w.close()
                                    except Exception:
                                        pass
                                state.desktop_writer = writer
                                eff_nick = _apply_ws_device_metadata(
                                    state,
                                    slot="desktop",
                                    candidate_nick=cand_nick,
                                    platform=plat,
                                    device_id=dev_id,
                                    capabilities=caps,
                                    nickname_override=override,
                                    device_profile=raw_profile,
                                    subslot_device_id=raw_subslot,
                                    wda_cert_days_remaining=raw_wda_days,
                                    hardware_model=auth_hw_model,
                                    app_version=auth_app_ver,
                                    app_version_code=auth_app_vcode,
                                )
                            ws_device_id = (
                                ws_device_id
                                if (ws_slot == "mobile" and (is_secondary_mobile or preserve_pinned_primary))
                                else (
                                    explicit_ws_dev_id
                                    or str(state.devices[ws_slot].get("device_id") or "").strip()
                                    or f"slot:{ws_slot}:{eff_nick}"
                                )
                            )
                            ws_spki_sha256 = ws_pop_spki if ws_pop_verified else ""
                            state.fleet_writers[ws_device_id] = writer
                            state.fleet_writer_identities[ws_device_id] = {
                                "slot": ws_slot,
                                "spki_sha256": ws_spki_sha256,
                                "pop_verified": ws_pop_verified,
                                "writer": writer,
                            }
                            if ws_device_id not in state.fleet_peers and len(state.fleet_peers) < MAX_FLEET_PEERS:
                                state.fleet_peers[ws_device_id] = {
                                    "device_id": ws_device_id,
                                    "slot": ws_slot,
                                    "nickname": eff_nick,
                                    "platform": str(
                                        (state.mobile_sessions.get(ws_nickname) or {}).get("platform")
                                        if (ws_slot == "mobile" and is_secondary_mobile)
                                        else (state.devices[ws_slot].get("platform") or ("android" if ws_slot == "mobile" else "linux"))
                                    ),
                                    "form_factor": "desktop" if ws_slot == "desktop" else "mobile",
                                    "spki_sha256": ws_spki_sha256,
                                    "hardware_model": auth_hw_model,
                                    "transport": "relay_wss_e2ee",
                                    "last_seen_ms": state.now_ms(),
                                    "disconnected_by_user": False,
                                    "capabilities": list(
                                        DEFAULT_MOBILE_CAPABILITIES
                                        if (ws_slot == "mobile" and is_secondary_mobile and caps is None)
                                        else (caps if (ws_slot == "mobile" and is_secondary_mobile and caps is not None) else (state.devices[ws_slot].get("capabilities") or []))
                                    ),
                                }
                            if ws_device_id in state.fleet_peers:
                                state.fleet_peers[ws_device_id]["nickname"] = eff_nick
                                state.fleet_peers[ws_device_id]["last_seen_ms"] = state.now_ms()
                                state.fleet_peers[ws_device_id]["disconnected_by_user"] = False
                                if ws_spki_sha256 and not state.fleet_peers[ws_device_id].get("spki_sha256"):
                                    state.fleet_peers[ws_device_id]["spki_sha256"] = ws_spki_sha256
                                if auth_hw_model:
                                    state.fleet_peers[ws_device_id]["hardware_model"] = auth_hw_model
                                if auth_app_ver is not None:
                                    state.fleet_peers[ws_device_id]["app_version"] = auth_app_ver
                                if auth_app_vcode is not None:
                                    state.fleet_peers[ws_device_id]["app_version_code"] = auth_app_vcode
                            pruned_stale_count = _prune_stale_rotated_peers_locked(
                                state,
                                ws_device_id,
                                slot=ws_slot,
                                nickname=eff_nick,
                                pop_verified=ws_pop_verified,
                                spki_sha256=ws_spki_sha256,
                            )
                            if pruned_stale_count > 0:
                                needs_resave = True
                            if not is_secondary_mobile:
                                live_slot_snap = {
                                    k: v for k, v in state.devices[ws_slot].items() if k != "last_seen_ms"
                                }
                                if candidate_slot_snap is not None and live_slot_snap != candidate_slot_snap:
                                    needs_resave = True
                                elif pending_save is not None:
                                    with state._state_seq_lock:
                                        if (
                                            state._state_save_seq != pending_save[0]
                                            or state._state_written_seq < pending_save[0]
                                        ):
                                            needs_resave = True
                            else:
                                needs_resave = True
                            authed = True
                            auth_committed = True
                            last_mobile_rx_mono = time.monotonic()
                            mobile_ping_sent = False
                            writer_lock = state._writer_locks.get(writer)
                            if writer_lock is None:
                                writer_lock = asyncio.Lock()
                                state._writer_locks[writer] = writer_lock
                            await writer_lock.acquire()
                if suppressed:
                    if collision_reject_msg:
                        try:
                            await _send_ws_frame_locked(
                                state,
                                writer,
                                0x1,
                                json.dumps({
                                    "type": "error",
                                    "error_code": collision_reject_code,
                                    "error": collision_reject_msg,
                                }).encode("utf-8"),
                            )
                        except Exception:
                            pass
                    raise ConnectionError("WebSocket writer no longer active")
                if on_authed is not None:
                    on_authed()
                    on_authed = None
                try:
                    is_live = (
                        state.fleet_writers.get(ws_device_id) is writer
                        or (state.phone_writer if ws_slot == "mobile" else state.desktop_writer) is writer
                    )
                    if writer.is_closing() or not is_live:
                        raise ConnectionError("WebSocket writer no longer active")
                    await asyncio.wait_for(
                        _ws_send_frame(
                            writer,
                            0x1,
                            json.dumps({
                                "type": "authed",
                                "protocol": 1,
                                "nickname": eff_nick,
                                "device_id": ws_device_id,
                            }).encode("utf-8"),
                        ),
                        timeout=WS_SEND_TIMEOUT_S,
                    )
                finally:
                    if writer_lock is not None:
                        writer_lock.release()
                    if needs_resave:
                        needs_resave = False
                        if not state._shutting_down:
                            _track_bg_task(state, asyncio.create_task(state.save_devices_state_async()))
            elif mtype == "device_hello" and authed:
                hello_slot = str(msg.get("slot") or ws_slot or "mobile").strip().lower()
                if hello_slot not in VALID_DEVICE_SLOTS or hello_slot != ws_slot:
                    continue
                cand_nick = str(msg.get("nickname") or "").strip()
                plat = str(msg.get("platform") or "").strip().lower()
                raw_profile = msg.get("device_profile")
                raw_subslot = msg.get("subslot_device_id")
                raw_wda_days = msg.get("wda_cert_days_remaining")
                raw_app_ver = msg.get("app_version")
                raw_app_ver_code = msg.get("app_version_code")
                hello_app_ver = _sanitize_app_version(raw_app_ver)
                hello_app_vcode = _sanitize_app_version_code(raw_app_ver_code)
                hello_hw_model = _extract_hardware_model(msg)
                raw_hello_dev_str = str(msg.get("device") or "").strip()
                explicit_ws_dev_id = str(msg.get("device_id") or qs.get("device_id", [""])[0] or "").strip()
                dev_id = explicit_ws_dev_id or (
                    raw_hello_dev_str
                    if _WS_DEVICE_ID_RE.fullmatch(raw_hello_dev_str) and not msg.get("hardware_model")
                    else ""
                )
                if explicit_ws_dev_id and not _WS_DEVICE_ID_RE.fullmatch(explicit_ws_dev_id):
                    await _send_ws_frame_locked(
                        state,
                        writer,
                        0x1,
                        json.dumps({"type": "error", "error_code": "ERR_INVALID_DEVICE_ID", "error": "Invalid device_id"}).encode("utf-8"),
                    )
                    break
                raw_ws_spki = str(msg.get("spki_sha256") or qs.get("spki_sha256", [""])[0] or "").strip().lower()
                if raw_ws_spki and not _HEX64_RE.fullmatch(raw_ws_spki):
                    await _send_ws_frame_locked(
                        state,
                        writer,
                        0x1,
                        json.dumps({"type": "error", "error_code": "ERR_INVALID_SPKI_PIN", "error": "spki_sha256 must be 64 lowercase hex chars"}).encode("utf-8"),
                    )
                    break
                caps = msg.get("capabilities") if isinstance(msg.get("capabilities"), list) else None
                try:
                    override = _opt_strict_bool(msg, "nickname_override", False)
                except ValueError:
                    continue
                hello_save: tuple[int, bytes] | None = None
                async with state.write_lock:
                    cur_mnick = state._nickname_for_mobile_writer(writer, fallback=ws_nickname) if hello_slot == "mobile" else ""
                    is_active_mob = (
                        hello_slot == "mobile"
                        and (
                            state.mobile_writers.get(cur_mnick) is writer
                            or state.phone_writer is writer
                        )
                    )
                    is_active_writer = is_active_mob or (hello_slot == "desktop" and state.desktop_writer is writer)
                    if not is_active_writer:
                        continue
                    cur_ident = state.fleet_writer_identities.get(ws_device_id)
                    ws_pop_ok = bool(
                        isinstance(cur_ident, dict)
                        and cur_ident.get("writer") is writer
                        and cur_ident.get("pop_verified", False)
                        and ws_spki_sha256
                    )
                    safe_hello_dev_id = dev_id
                    if safe_hello_dev_id and safe_hello_dev_id != ws_device_id:
                        target_hello_peer = state.fleet_peers.get(safe_hello_dev_id)
                        target_hello_spki = str((target_hello_peer or {}).get("spki_sha256") or "").strip().lower()
                        if not ws_device_id.startswith("slot:"):
                            # Never allow an already-canonical identity to rebind to another device_id.
                            safe_hello_dev_id = ws_device_id
                        elif target_hello_spki and not (ws_pop_ok and hmac.compare_digest(target_hello_spki, ws_spki_sha256)):
                            # Never allow unverified or conflicting callers to claim a pinned peer's device_id.
                            safe_hello_dev_id = ws_device_id
                    if hello_slot == "mobile" and state.phone_writer is not writer:
                        # Secondary mobile device_hello: update ONLY its own session metadata.
                        mob_sess = state._ensure_mobile_session(cur_mnick, primary=False)
                        now_h_ms = state.now_ms()
                        mob_sess["last_seen_ms"] = now_h_ms
                        mob_sess["last_activity"] = time.monotonic()
                        san_plat = plat if plat in VALID_MOBILE_PLATFORMS else str(mob_sess.get("platform") or "android")
                        mob_sess["platform"] = san_plat
                        san_prof = _sanitize_device_profile(raw_profile, "mobile")
                        if san_prof is not None and (not plat or san_prof == f"mobile-{san_plat}"):
                            mob_sess["device_profile"] = san_prof
                        san_subslot = _sanitize_subslot_device_id(raw_subslot)
                        if san_subslot is not None:
                            mob_sess["subslot_device_id"] = san_subslot
                        san_wda = _sanitize_wda_cert_days_remaining(raw_wda_days)
                        if san_wda is not None:
                            mob_sess["wda_cert_days_remaining"] = san_wda
                        if hello_hw_model:
                            mob_sess["hardware_model"] = hello_hw_model
                        if hello_app_ver is not None:
                            mob_sess["app_version"] = hello_app_ver
                        if hello_app_vcode is not None:
                            mob_sess["app_version_code"] = hello_app_vcode
                        clean_cand = cand_nick.strip().lower()
                        eff_nick = cur_mnick
                        if clean_cand and DEVICE_NICKNAME_RE.fullmatch(clean_cand) and clean_cand != cur_mnick:
                            desk_nick = (
                                str(state.devices["desktop"].get("nickname") or "").strip().lower()
                                if state.devices["desktop"].get("enrolled")
                                else ""
                            )
                            peer_nick_conflict = any(
                                pid != ws_device_id
                                and str((p or {}).get("nickname") or "").strip().lower() == clean_cand
                                for pid, p in state.fleet_peers.items()
                            )
                            collides = (
                                clean_cand == state.primary_mobile_nickname()
                                or clean_cand == desk_nick
                                or clean_cand in state.mobile_sessions
                                or (clean_cand in state.mobile_writers and state.mobile_writers[clean_cand] is not writer)
                                or peer_nick_conflict
                            )
                            if (not mob_sess.get("renamed_on_server", False) or override) and not collides:
                                state.mobile_writers.pop(cur_mnick, None)
                                state.mobile_sessions.pop(cur_mnick, None)
                                mob_sess["nickname"] = clean_cand
                                if override:
                                    mob_sess["renamed_on_server"] = False
                                state.mobile_writers[clean_cand] = writer
                                state.mobile_sessions[clean_cand] = mob_sess
                                if cur_mnick in state._mobile_disconnect_epoch:
                                    state._mobile_disconnect_epoch[clean_cand] = state._mobile_disconnect_epoch.pop(cur_mnick)
                                eff_nick = clean_cand
                                ws_nickname = clean_cand
                        # Atomically upgrade provisional `slot:mobile:<nick>` to canonical whitespace-free device_id.
                        cand_new_did = ""
                        if safe_hello_dev_id and safe_hello_dev_id != ws_device_id and _can_rekey_device_id_locked(
                            state,
                            ws_device_id,
                            safe_hello_dev_id[:128],
                            writer,
                            slot="mobile",
                            nickname=eff_nick,
                            ws_pop_verified=ws_pop_ok,
                            ws_spki_sha256=ws_spki_sha256,
                        ):
                            cand_new_did = safe_hello_dev_id[:128]
                        elif (
                            ws_device_id.startswith("slot:")
                            and ws_pop_ok
                            and _HEX64_RE.fullmatch(str(mob_sess.get("device_spki_sha256") or ""))
                            and hmac.compare_digest(ws_spki_sha256, str(mob_sess["device_spki_sha256"]).lower())
                        ):
                            derived = f"dev-{san_plat}-{str(mob_sess['device_spki_sha256']).lower()[:12]}"
                            if _can_rekey_device_id_locked(
                                state,
                                ws_device_id,
                                derived,
                                writer,
                                slot="mobile",
                                nickname=eff_nick,
                                ws_pop_verified=ws_pop_ok,
                                ws_spki_sha256=ws_spki_sha256,
                            ):
                                cand_new_did = derived
                        if cand_new_did and cand_new_did != ws_device_id:
                            mob_sess["device_id"] = cand_new_did
                            _rekey_fleet_peer_locked(
                                state,
                                ws_device_id,
                                cand_new_did,
                                writer,
                                slot="mobile",
                                nickname=eff_nick,
                                platform=str(mob_sess.get("platform") or "android"),
                                spki_sha256=ws_spki_sha256 if ws_pop_ok else "",
                                pop_verified=ws_pop_ok,
                                hardware_model=str(mob_sess.get("hardware_model") or ""),
                                capabilities=caps,
                                now_ms=now_h_ms,
                            )
                            ws_device_id = cand_new_did
                            if ws_device_id in state.fleet_peers:
                                if hello_app_ver is not None:
                                    state.fleet_peers[ws_device_id]["app_version"] = hello_app_ver
                                if hello_app_vcode is not None:
                                    state.fleet_peers[ws_device_id]["app_version_code"] = hello_app_vcode
                        else:
                            if not mob_sess.get("device_id") or not _WS_DEVICE_ID_RE.fullmatch(str(mob_sess.get("device_id") or "")):
                                mob_sess["device_id"] = ws_device_id
                            if ws_device_id in state.fleet_peers:
                                state.fleet_peers[ws_device_id]["nickname"] = eff_nick
                                state.fleet_peers[ws_device_id]["platform"] = str(mob_sess.get("platform") or "android")
                                state.fleet_peers[ws_device_id]["last_seen_ms"] = now_h_ms
                                if mob_sess.get("hardware_model"):
                                    state.fleet_peers[ws_device_id]["hardware_model"] = str(mob_sess["hardware_model"])
                                if hello_app_ver is not None:
                                    state.fleet_peers[ws_device_id]["app_version"] = hello_app_ver
                                if hello_app_vcode is not None:
                                    state.fleet_peers[ws_device_id]["app_version_code"] = hello_app_vcode
                                if caps is not None:
                                    state.fleet_peers[ws_device_id]["capabilities"] = [str(c)[:64] for c in caps if str(c).strip()][:32]
                    else:
                        # Check rekey eligibility BEFORE mutating devices[hello_slot]["device_id"] or mob_sess["device_id"].
                        cand_primary_did = ""
                        if safe_hello_dev_id and safe_hello_dev_id != ws_device_id and _can_rekey_device_id_locked(
                            state,
                            ws_device_id,
                            safe_hello_dev_id[:128],
                            writer,
                            slot=hello_slot,
                            nickname=(ws_nickname or str(state.devices[hello_slot].get("nickname") or "")).strip().lower(),
                            ws_pop_verified=ws_pop_ok,
                            ws_spki_sha256=ws_spki_sha256,
                        ):
                            cand_primary_did = safe_hello_dev_id[:128]
                        meta_dev_id = cand_primary_did if cand_primary_did else (safe_hello_dev_id if safe_hello_dev_id == ws_device_id else "")
                        eff_nick = _apply_ws_device_metadata(
                            state,
                            slot=hello_slot,
                            candidate_nick=cand_nick,
                            platform=plat,
                            device_id=meta_dev_id,
                            capabilities=caps,
                            nickname_override=override,
                            device_profile=raw_profile,
                            subslot_device_id=raw_subslot,
                            wda_cert_days_remaining=raw_wda_days,
                            hardware_model=hello_hw_model,
                            app_version=hello_app_ver,
                            app_version_code=hello_app_vcode,
                        )
                        now_h_ms = state.now_ms()
                        if hello_slot == "mobile":
                            eff_nick_l = _normalize_mobile_nickname(eff_nick, fallback=cur_mnick)
                            if isinstance(state.phone_meta, dict):
                                state.phone_meta["nickname"] = eff_nick
                                _attach_optional_device_fields(state.phone_meta, state.devices["mobile"], "mobile")
                            mob_sess = state.mobile_sessions.get(cur_mnick)
                            if eff_nick_l != cur_mnick and cur_mnick in state.mobile_writers and state.mobile_writers[cur_mnick] is writer:
                                state.mobile_writers.pop(cur_mnick, None)
                                if mob_sess is not None:
                                    state.mobile_sessions.pop(cur_mnick, None)
                            mob_sess = mob_sess or state._ensure_mobile_session(eff_nick_l, primary=True)
                            mob_sess["nickname"] = eff_nick_l
                            mob_sess["platform"] = str(state.devices["mobile"].get("platform") or "android")
                            mob_sess["device_profile"] = str(state.devices["mobile"].get("device_profile") or "")
                            mob_sess["subslot_device_id"] = str(state.devices["mobile"].get("subslot_device_id") or "")
                            if state.devices["mobile"].get("hardware_model"):
                                mob_sess["hardware_model"] = str(state.devices["mobile"]["hardware_model"])
                            if hello_app_ver is not None:
                                mob_sess["app_version"] = hello_app_ver
                            if hello_app_vcode is not None:
                                mob_sess["app_version_code"] = hello_app_vcode
                            if cand_primary_did:
                                mob_sess["device_id"] = cand_primary_did
                            elif not mob_sess.get("device_id") or not _WS_DEVICE_ID_RE.fullmatch(str(mob_sess.get("device_id") or "")):
                                mob_sess["device_id"] = ws_device_id
                            if state.devices["mobile"].get("wda_cert_days_remaining") is not None:
                                mob_sess["wda_cert_days_remaining"] = state.devices["mobile"]["wda_cert_days_remaining"]
                            mob_sess["last_seen_ms"] = state.devices["mobile"]["last_seen_ms"]
                            state.mobile_writers[eff_nick_l] = writer
                            state.mobile_sessions[eff_nick_l] = mob_sess
                            ws_nickname = eff_nick_l
                        if cand_primary_did and cand_primary_did != ws_device_id:
                            _rekey_fleet_peer_locked(
                                state,
                                ws_device_id,
                                cand_primary_did,
                                writer,
                                slot=hello_slot,
                                nickname=ws_nickname if hello_slot == "mobile" else eff_nick,
                                platform=str(state.devices[hello_slot].get("platform") or ("android" if hello_slot == "mobile" else "linux")),
                                spki_sha256=ws_spki_sha256 if ws_pop_ok else "",
                                pop_verified=ws_pop_ok,
                                hardware_model=str(state.devices[hello_slot].get("hardware_model") or hello_hw_model),
                                capabilities=caps,
                                now_ms=now_h_ms,
                            )
                            ws_device_id = cand_primary_did
                            if ws_device_id in state.fleet_peers:
                                if hello_app_ver is not None:
                                    state.fleet_peers[ws_device_id]["app_version"] = hello_app_ver
                                if hello_app_vcode is not None:
                                    state.fleet_peers[ws_device_id]["app_version_code"] = hello_app_vcode
                        elif ws_device_id in state.fleet_peers:
                            state.fleet_peers[ws_device_id]["nickname"] = ws_nickname if hello_slot == "mobile" else eff_nick
                            state.fleet_peers[ws_device_id]["platform"] = str(state.devices[hello_slot].get("platform") or ("android" if hello_slot == "mobile" else "linux"))
                            state.fleet_peers[ws_device_id]["last_seen_ms"] = now_h_ms
                            if state.devices[hello_slot].get("hardware_model"):
                                state.fleet_peers[ws_device_id]["hardware_model"] = str(state.devices[hello_slot]["hardware_model"])
                            if hello_app_ver is not None:
                                state.fleet_peers[ws_device_id]["app_version"] = hello_app_ver
                            if hello_app_vcode is not None:
                                state.fleet_peers[ws_device_id]["app_version_code"] = hello_app_vcode
                            if caps is not None:
                                state.fleet_peers[ws_device_id]["capabilities"] = [str(c)[:64] for c in caps if str(c).strip()][:32]
                    hello_save = state._snapshot_devices_state_bytes()
                if hello_save is not None:
                    await state._flush_devices_state_bytes_async(*hello_save)
            elif (
                mtype == "rpc_result"
                and authed
                and (
                    (ws_slot == "mobile" and (state.phone_writer is writer or state.mobile_writers.get(state._nickname_for_mobile_writer(writer, fallback=ws_nickname)) is writer))
                    or (ws_slot == "desktop" and state.desktop_writer is writer)
                    or state.fleet_writers.get(ws_device_id) is writer
                )
            ):
                req_id = str(msg.get("id", ""))
                owner = state._pending_owners.get(req_id)
                if owner is None:
                    continue
                owner_w, owner_slot, owner_nick = _unpack_pending_owner(owner)
                if owner_w is not writer or owner_slot != ws_slot:
                    continue
                state._pending_owners.pop(req_id, None)
                fut = state.pending.pop(req_id, None)
                if fut and not fut.done():
                    raw_res = msg.get("result")
                    if isinstance(raw_res, dict):
                        fut.set_result(raw_res)
                    else:
                        fut.set_result({"ok": False, "error": "invalid result" if raw_res is not None else "empty result"})
            elif (
                mtype in ("progress", "step_progress")
                and authed
                and (
                    (ws_slot == "desktop" and state.desktop_writer is writer)
                    or (ws_slot == "mobile" and (state.phone_writer is writer or state.mobile_writers.get(state._nickname_for_mobile_writer(writer, fallback=ws_nickname)) is writer))
                    or state.fleet_writers.get(ws_device_id) is writer
                )
            ):
                req_id = str(msg.get("id", ""))
                owner = state._pending_owners.get(req_id)
                if owner is None:
                    continue
                owner_w, owner_slot, _owner_nick = _unpack_pending_owner(owner)
                if owner_w is not writer or owner_slot != ws_slot:
                    continue
                fut = state.pending.get(req_id)
                if fut is None or fut.done():
                    continue
                hb_ms = state.now_ms()
                hb_mono = time.monotonic()
                if ws_slot == "desktop":
                    state.devices[ws_slot]["last_seen_ms"] = hb_ms
                    state.last_desktop_activity = hb_mono
                else:
                    cur_mnick = state._nickname_for_mobile_writer(writer, fallback=ws_nickname)
                    if cur_mnick in state.mobile_sessions:
                        state.mobile_sessions[cur_mnick]["last_seen_ms"] = hb_ms
                        state.mobile_sessions[cur_mnick]["last_activity"] = hb_mono
                    if state.phone_writer is writer:
                        state.devices[ws_slot]["last_seen_ms"] = hb_ms
                        state.last_phone_activity = hb_mono
                state._pending_heartbeats[req_id] = hb_ms
            elif mtype in ("stream.cert_request", "stream.cert_response") and authed:
                res = await _handle_ws_stream_cert_message(
                    state,
                    writer,
                    ws_slot,
                    msg,
                    authed_device_id=ws_device_id,
                    ws_nickname=ws_nickname,
                )
                if res is not None:
                    await _send_ws_frame_locked(state, writer, 0x1, json.dumps(res).encode("utf-8"))
            elif mtype in ("stream.start", "stream.stop", "stream.frame", "stream.input", "stream.status") and authed:
                res = await _handle_ws_stream_message(
                    state,
                    writer,
                    ws_slot,
                    msg,
                    authed_device_id=ws_device_id,
                    ws_nickname=ws_nickname,
                )
                if res is not None:
                    await _send_ws_frame_locked(state, writer, 0x1, json.dumps(res).encode("utf-8"))
            elif mtype in _FILE_TRANSFER_WS_TYPES and authed:
                res = await _handle_ws_file_transfer_message(
                    state,
                    writer,
                    ws_slot,
                    msg,
                    raw_byte_len=len(raw_msg),
                    authed_device_id=ws_device_id,
                    ws_nickname=ws_nickname,
                )
                if res is not None:
                    await _send_ws_frame_locked(state, writer, 0x1, json.dumps(res).encode("utf-8"))
    except _WsProtocolError:
        try:
            await _send_ws_frame_locked(state, writer, 0x8, struct.pack("!H", 1002), timeout_s=1.0)
        except Exception:
            pass
    except (asyncio.IncompleteReadError, asyncio.TimeoutError, ConnectionError, ValueError):
        pass
    finally:
        if mobile_read_task is not None and not mobile_read_task.done():
            mobile_read_task.cancel()
            try:
                await mobile_read_task
            except (asyncio.CancelledError, Exception):
                pass
        if (pending_save is not None and not auth_committed) or needs_resave:
            needs_resave = False
            if not state._shutting_down:
                _track_bg_task(state, asyncio.create_task(state.save_devices_state_async()))
        for mnick in [k for k, v in list(state.mobile_writers.items()) if v is writer]:
            state.mobile_writers.pop(mnick, None)
            msess = state.mobile_sessions.get(mnick)
            if isinstance(msess, dict):
                msess["online"] = False
                msess["bg_display_active"] = False
                msess["last_seen_ms"] = state.now_ms()
        for pid in [k for k, v in list(state.fleet_writers.items()) if v is writer]:
            state.fleet_writers.pop(pid, None)
            ident = state.fleet_writer_identities.get(pid)
            if isinstance(ident, dict) and ident.get("writer") is writer:
                state.fleet_writer_identities.pop(pid, None)
        if state.phone_writer is writer:
            state.phone_writer = None
            state.phone_meta = None
            state.bg_display_active = False
            _fail_pending_for_writer(state, writer, "Phone disconnected mid-RPC")
        elif ws_slot == "mobile":
            _fail_pending_for_writer(
                state,
                writer,
                f"Mobile device '{ws_nickname or 'unknown'}' disconnected mid-RPC",
            )
        if state.desktop_writer is writer:
            fallback_desk = next(
                (
                    w
                    for pid, w in state.fleet_writers.items()
                    if not w.is_closing()
                    and str((state.fleet_writer_identities.get(pid) or {}).get("slot") or "") == "desktop"
                ),
                None,
            )
            state.desktop_writer = fallback_desk
            _fail_pending_for_writer(state, writer, "Desktop disconnected mid-RPC")
        for sk in list(state.stream_sessions.keys()):
            _prune_dead_stream_session_locked(state, sk)
        state._writer_locks.pop(writer, None)
        writer.close()


async def _send_http_json(
    writer: asyncio.StreamWriter,
    status: int,
    reason: str,
    obj: dict[str, Any],
    send_body: bool = True,
    drain_timeout_s: float = 5.0,
) -> None:
    body = json.dumps(obj).encode("utf-8")
    head = (
        f"HTTP/1.1 {status} {reason}\r\n"
        "Content-Type: application/json\r\n"
        f"Content-Length: {len(body)}\r\n"
        "Connection: close\r\n\r\n"
    ).encode("ascii")
    writer.write(head + (body if send_body else b""))
    try:
        await asyncio.wait_for(writer.drain(), timeout=drain_timeout_s)
    finally:
        writer.close()


async def _read_http_json_body(
    reader: asyncio.StreamReader,
    headers: dict[str, str],
    timeout_s: float = 15.0,
) -> dict[str, Any]:
    if "transfer-encoding" in headers:
        raise ValueError("Transfer-Encoding is not supported")
    clen_raw = headers.get("content-length", "0").strip()
    if not re.fullmatch(r"[0-9]+", clen_raw):
        raise ValueError("Invalid Content-Length")
    clen = int(clen_raw)
    if clen < 0 or clen > 4 * 1024 * 1024:
        raise ValueError("Invalid Content-Length")
    raw_body = await asyncio.wait_for(reader.readexactly(clen), timeout=timeout_s) if clen > 0 else b"{}"
    parsed = json.loads(raw_body.decode("utf-8"))
    if not isinstance(parsed, dict):
        raise ValueError("JSON body must be an object")
    return parsed


async def _read_json_or_400(
    reader: asyncio.StreamReader,
    headers: dict[str, str],
    writer: asyncio.StreamWriter,
) -> dict[str, Any] | None:
    try:
        return await _read_http_json_body(reader, headers)
    except Exception as exc:
        await _send_http_json(writer, 400, "Bad Request", {"ok": False, "error": f"Bad JSON: {exc}"})
        return None


async def _validate_slot_or_400(
    body: dict[str, Any],
    writer: asyncio.StreamWriter,
    default: str = "",
) -> str | None:
    slot = str(body.get("slot") or default).strip().lower()
    if slot not in VALID_DEVICE_SLOTS:
        await _send_http_json(
            writer,
            400,
            "Bad Request",
            {"ok": False, "error": f"Invalid slot {slot!r}; expected 'mobile' or 'desktop'."},
        )
        return None
    return slot


_WS_DEVICE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{1,127}$")
_SAFE_CONN_TOKEN_RE = re.compile(r"^[A-Za-z0-9_-]{1,32}$")
_VALID_CONN_KINDS = frozenset({"control", "mirror", "terminal", "sync"})
_FORBIDDEN_PERSONAL_NICK_RE = re.compile(
    r"(?:" + "s" + "25|" + "sm-s" + "9[0-9a-z]*|" + "r" + "og|" + "ga" + "401[0-9a-z]*|" + "zeph" + "yrus)",
    re.IGNORECASE,
)
MAX_FLEET_PEERS = 64
MAX_FLEET_CONNECTIONS = 128
MAX_STREAM_SESSIONS = 64
MAX_STREAM_VIEWERS_PER_SESSION = 32
MAX_CONSUMED_ENROLLMENT_NONCES = 1024
MAX_CONSUMED_STREAM_ENV_NONCES = 4096


def _ws_peer_pop_transcript(nonce: str, slot: str, device_id: str, spki_sha256: str) -> bytes:
    """Canonical domain-separated transcript signed by a peer's ECDSA P-256 private key during WS auth."""
    return f"chaos-ws-peer-pop/v1\n{nonce}\n{slot}\n{device_id}\n{spki_sha256}".encode("utf-8")


def _verify_ws_peer_pop(
    *,
    nonce: str,
    slot: str,
    device_id: str,
    claimed_spki_sha256: str,
    peer_spki_b64: Any,
    peer_pop_sig_b64: Any,
) -> tuple[bool, str, str, str]:
    """Verify ECDSA P-256 peer private-key PoP over WS challenge nonce, slot, device_id, and SPKI pin."""
    if not isinstance(peer_spki_b64, str) or not peer_spki_b64.strip() or not isinstance(peer_pop_sig_b64, str) or not peer_pop_sig_b64.strip():
        return (
            False,
            "",
            "ERR_PEER_POP_REQUIRED",
            "Pinned SPKI identity requires peer_spki_b64 and ECDSA P-256 peer_pop_sig_b64 proof-of-possession",
        )
    try:
        spki_der, derived_sha = _decode_and_check_owner_spki(peer_spki_b64.strip())
    except Exception as exc:
        return False, "", "ERR_PEER_POP_INVALID", f"Invalid peer_spki_b64: {exc}"
    if claimed_spki_sha256 and claimed_spki_sha256 != derived_sha:
        return False, "", "ERR_PEER_POP_SPKI_MISMATCH", "peer_spki_b64 SHA-256 does not match spki_sha256"
    try:
        sig_der = _decode_strict_b64(peer_pop_sig_b64.strip(), "peer_pop_sig_b64", max_b64_len=256)
    except Exception as exc:
        return False, "", "ERR_PEER_POP_INVALID", f"Invalid peer_pop_sig_b64: {exc}"
    if not sig_der:
        return False, "", "ERR_PEER_POP_INVALID", "Empty peer_pop_sig_b64"
    transcript = _ws_peer_pop_transcript(nonce, slot, device_id, derived_sha)
    if not _ecdsa_p256_verify_stdlib(spki_der, transcript, sig_der):
        return False, "", "ERR_PEER_POP_INVALID", "Peer ECDSA P-256 PoP signature verification failed"
    return True, derived_sha, "", ""


def _record_consumed_stream_env_v3(state: RelayState, env_v3: dict[str, Any], now_ms: int) -> tuple[bool, str]:
    """Return (True, '') if ChaosEnvelope v3 is fresh and recorded; fail closed on replay or full unexpired cache."""
    nonce_b64 = str(env_v3.get("nonce_b64") or "").strip()
    task_id = str(env_v3.get("task_id") or "").strip()
    session_id = str(env_v3.get("session_id") or "default").strip()
    seq = env_v3.get("seq")
    replay_key = hashlib.sha256(
        f"{nonce_b64}\x00{task_id}\x00{session_id}\x00{seq}".encode("utf-8")
    ).hexdigest()
    expired = [k for k, exp_ms in state._consumed_stream_env_nonces.items() if exp_ms <= now_ms]
    for k in expired:
        state._consumed_stream_env_nonces.pop(k, None)
    if replay_key in state._consumed_stream_env_nonces:
        return False, "ERR_STREAM_ENVELOPE_REPLAY"
    if len(state._consumed_stream_env_nonces) >= MAX_CONSUMED_STREAM_ENV_NONCES:
        return False, "ERR_STREAM_REPLAY_CACHE_FULL"
    raw_exp = env_v3.get("expires_at_ms")
    exp_ms = raw_exp if (isinstance(raw_exp, int) and not isinstance(raw_exp, bool) and raw_exp > now_ms) else (now_ms + 300_000)
    state._consumed_stream_env_nonces[replay_key] = exp_ms
    return True, ""

_FORBIDDEN_STREAM_PLAIN_KEYS = frozenset({
    "raw_pixels",
    "raw_frame",
    "jpeg_base64",
    "frame_b64",
    "image_b64",
    "plaintext_keystrokes",
    "clipboard_text",
    "plaintext_secret",
    "password",
    "pin",
    "otp",
    "private_key",
})


def _stream_payload_has_forbidden_plaintext(obj: Any, depth: int = 0) -> str | None:
    if depth > 12:
        return "ERR_ENVELOPE_TOO_DEEP"
    if isinstance(obj, dict):
        for k, v in obj.items():
            if isinstance(k, str) and k.strip().lower() in _FORBIDDEN_STREAM_PLAIN_KEYS:
                return f"ERR_PLAINTEXT_LEAK_TO_RELAY:{k}"
            found = _stream_payload_has_forbidden_plaintext(v, depth + 1)
            if found:
                return found
    elif isinstance(obj, list):
        for item in obj:
            found = _stream_payload_has_forbidden_plaintext(item, depth + 1)
            if found:
                return found
    return None


def _is_forbidden_personal_nickname(nick: str) -> bool:
    return bool(_FORBIDDEN_PERSONAL_NICK_RE.search(nick))


def _record_consumed_enrollment_nonce(state: RelayState, nonce: str, now_ms: int) -> bool:
    """Return True if nonce is fresh and recorded; False on replay."""
    if nonce in state._consumed_enrollment_nonces:
        return False
    if len(state._consumed_enrollment_nonces) >= MAX_CONSUMED_ENROLLMENT_NONCES:
        oldest = next(iter(state._consumed_enrollment_nonces))
        state._consumed_enrollment_nonces.pop(oldest, None)
    state._consumed_enrollment_nonces[nonce] = now_ms
    return True


def _verify_owner_signed_fleet_proof(
    state: RelayState,
    proof: Any,
    *,
    expected_action: str,
    expected_fields: dict[str, Any],
    now_ms: int,
) -> tuple[bool, str, str]:
    """Validate owner-signed fleet enrollment/unpair/rotation proof (expiry, nonce replay, ECDSA P-256 when pinned)."""
    if not isinstance(proof, dict):
        return False, "ERR_UNLEASED_ENROLLMENT", f"Signed proof object required for {expected_action}"
    nonce = str(proof.get("nonce") or "").strip()
    if not re.fullmatch(r"[A-Za-z0-9._:-]{8,128}", nonce):
        return False, "ERR_INVALID_PROOF_NONCE", "Proof nonce must match ^[A-Za-z0-9._:-]{8,128}$"
    exp = proof.get("expires_at_ms")
    if isinstance(exp, bool) or not isinstance(exp, int) or exp <= now_ms:
        return False, "ERR_PROOF_EXPIRED", "Proof expires_at_ms must be a future integer timestamp"
    sig_b64 = proof.get("sig_b64")
    if not isinstance(sig_b64, str) or len(sig_b64.strip()) < 16:
        return False, "ERR_INVALID_PROOF_SIGNATURE", "Proof sig_b64 is required"
    try:
        sig_der = _decode_strict_b64(sig_b64.strip(), "sig_b64", max_b64_len=256)
    except Exception:
        return False, "ERR_INVALID_PROOF_SIGNATURE", "Proof sig_b64 is not valid base64"
    for k, expected_v in expected_fields.items():
        if proof.get(k) != expected_v:
            return False, "ERR_PROOF_BINDING_MISMATCH", f"Proof field {k!r} mismatch"

    pinned_spki = os.environ.get("OWNER_ECDSA_SPKI_B64", "").strip()
    if pinned_spki:
        try:
            spki_der, _ = _decode_and_check_owner_spki(pinned_spki)
            canonical_obj = {
                "action": expected_action,
                "expires_at_ms": exp,
                "nonce": nonce,
                **expected_fields,
            }
            if "lease_id" in proof:
                canonical_obj["lease_id"] = proof["lease_id"]
            payload_bytes = json.dumps(canonical_obj, sort_keys=True, separators=(",", ":")).encode("utf-8")
            if not _ecdsa_p256_verify_stdlib(spki_der, payload_bytes, sig_der):
                return False, "ERR_INVALID_PROOF_SIGNATURE", "Owner ECDSA P-256 signature verification failed"
        except Exception as exc:
            return False, "ERR_INVALID_PROOF_SIGNATURE", f"Owner proof verification error: {exc}"
    elif _require_e2ee_v2_enabled():
        return (
            False,
            "OWNER_SPKI_REQUIRED",
            "CHAOS_REQUIRE_E2EE_V2=1 requires OWNER_ECDSA_SPKI_B64 to verify owner-signed fleet proof",
        )

    if not _record_consumed_enrollment_nonce(state, f"{expected_action}:{nonce}", now_ms):
        return False, "ERR_ENROLLMENT_NONCE_REPLAY", "Proof nonce already consumed (replay rejected)"
    return True, "", ""


def _verify_stream_env_target_matches_host(
    state: RelayState,
    edge_res: dict[str, Any],
    host_id: str,
) -> tuple[bool, str, str]:
    """Bind verified ChaosEnvelope v3 target_slot/target_nickname/target_device_spki_sha256 strictly to host_id peer."""
    host_peer = state.fleet_peers.get(host_id)
    if host_peer is None:
        return False, "ERR_UNKNOWN_STREAM_HOST", f"Unknown stream host_device_id {host_id!r}"
    env_target_slot = str(edge_res.get("target_slot") or "").strip().lower()
    env_target_nick = str(edge_res.get("target_nickname") or "").strip().lower()
    env_target_spki = str(edge_res.get("target_device_spki_sha256") or "").strip().lower()
    host_slot = str(host_peer.get("slot") or "").strip().lower()
    host_nick = str(host_peer.get("nickname") or "").strip().lower()
    host_spki = str(host_peer.get("spki_sha256") or "").strip().lower()
    if (
        (host_slot and env_target_slot != host_slot)
        or (host_nick and env_target_nick != host_nick)
        or (host_spki and env_target_spki != host_spki)
    ):
        return (
            False,
            "ERR_STREAM_ENVELOPE_TARGET_MISMATCH",
            "Signed ChaosEnvelope v3 target does not match stream host_device_id peer",
        )
    return True, "", ""


_PEER_STREAM_CERT_SCHEMA = "chaos-peer-stream-cert/v1"
_PEER_STREAM_CERT_SCHEMA_V2 = "chaos-peer-stream-cert/v2"
_SUPPORTED_PEER_STREAM_CERT_SCHEMAS: frozenset[str] = frozenset({
    _PEER_STREAM_CERT_SCHEMA,
    _PEER_STREAM_CERT_SCHEMA_V2,
})
_STREAM_CAPABILITY_ALLOWED_OPS: frozenset[str] = frozenset({
    "stream.start",
    "stream.stop",
    "stream.frame",
    "stream.input",
    "stream.status",
})
_FILE_CAPABILITY_ALLOWED_OPS: frozenset[str] = frozenset({
    "file.list",
    "file.upload.init",
    "file.upload.chunk",
    "file.upload.commit",
    "file.download.init",
    "file.download.chunk",
    "file.download.verify",
    "file.cancel",
})
_PEER_CAPABILITY_ALLOWED_OPS_V2: frozenset[str] = frozenset(
    _STREAM_CAPABILITY_ALLOWED_OPS | _FILE_CAPABILITY_ALLOWED_OPS
)
_MAX_PEER_STREAM_CERT_TTL_MS = 30 * 24 * 60 * 60 * 1000
_STREAM_CERT_MAX_FUTURE_SKEW_MS = 60_000
_STREAM_POP_DEFAULT_MAX_SKEW_MS = 120_000
_PEM_PUB_BEGIN = "-----BEGIN PUBLIC KEY-----"
_PEM_PUB_END = "-----END PUBLIC KEY-----"


def _canonical_stream_json_bytes(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _parse_env_revoked_spkis(revoked_spkis: Any = None) -> set[str]:
    if revoked_spkis is not None:
        out: set[str] = set()
        for item in revoked_spkis:
            if not isinstance(item, str):
                raise ValueError("SPKI_INVALID: revoked_spkis entries must be strings")
            pin = item.strip().lower()
            if not pin:
                continue
            if not _HEX64_RE.fullmatch(pin):
                raise ValueError("SPKI_INVALID: revoked_spkis contains invalid non-64-hex SPKI pin")
            out.add(pin)
        return out
    raw_rev = os.environ.get("CHAOS_REVOKED_SPKIS", "").strip()
    out = set()
    if raw_rev:
        for tok in raw_rev.split(","):
            pin = tok.strip().lower()
            if not pin:
                continue
            if not _HEX64_RE.fullmatch(pin):
                raise ValueError("SPKI_INVALID: CHAOS_REVOKED_SPKIS contains invalid non-64-hex SPKI pin")
            out.add(pin)
    return out


def _parse_env_min_stream_cert_epoch(min_cert_epoch: int | None = None) -> int:
    if min_cert_epoch is not None:
        if isinstance(min_cert_epoch, bool) or not isinstance(min_cert_epoch, int) or min_cert_epoch < 1:
            raise ValueError("STREAM_CERT_INVALID: min_cert_epoch must be a positive integer >= 1")
        return min_cert_epoch
    raw = os.environ.get("CHAOS_MIN_STREAM_CERT_EPOCH", "").strip()
    if not raw:
        return 1
    if not raw.isdigit():
        raise ValueError("STREAM_CERT_INVALID: CHAOS_MIN_STREAM_CERT_EPOCH must be a positive integer >= 1")
    val = int(raw)
    if val < 1:
        raise ValueError("STREAM_CERT_INVALID: CHAOS_MIN_STREAM_CERT_EPOCH must be >= 1")
    return val


def _extract_stream_auth_error_code(exc: Exception, default: str = "STREAM_CERT_INVALID") -> str:
    code = getattr(exc, "code", None)
    if isinstance(code, str) and code.strip():
        return code.strip()
    head = str(exc).split(":", 1)[0].strip()
    if head.startswith(("STREAM_CERT_", "STREAM_POP_", "SPKI_INVALID")):
        return head
    return default


def _verify_peer_stream_auth_stdlib(
    *,
    cert: dict[str, Any],
    pop: dict[str, Any],
    owner_spki_b64: str,
    expected_cmd: str,
    expected_host: str = "",
    revoked_spkis: set[str] | frozenset[str] | list[str] | None = None,
    min_cert_epoch: int = 1,
    now_ms: int | None = None,
    max_skew_ms: int = _STREAM_POP_DEFAULT_MAX_SKEW_MS,
) -> dict[str, Any]:
    """Pure-stdlib verifier for PeerStreamCapabilityCert + ECDSA P-256 stream_pop."""
    if not isinstance(expected_cmd, str) or expected_cmd not in _PEER_CAPABILITY_ALLOWED_OPS_V2:
        raise ValueError(f"STREAM_CERT_SCOPE_FORBIDDEN: PeerStreamCapabilityCert forbidden for {expected_cmd!r}")
    if isinstance(max_skew_ms, bool) or not isinstance(max_skew_ms, int) or max_skew_ms <= 0:
        raise ValueError("STREAM_POP_INVALID: max_skew_ms must be a positive integer")
    eff_now_ms = int(time.time() * 1000) if now_ms is None else now_ms
    if isinstance(eff_now_ms, bool) or not isinstance(eff_now_ms, int) or eff_now_ms < 0:
        raise ValueError("STREAM_POP_INVALID: now_ms must be a non-negative integer")
    if not isinstance(cert, dict):
        raise ValueError("STREAM_CERT_INVALID: peer_stream_cert must be a JSON object")
    cert_schema = cert.get("schema")
    if not isinstance(cert_schema, str) or cert_schema not in _SUPPORTED_PEER_STREAM_CERT_SCHEMAS:
        raise ValueError(f"STREAM_CERT_INVALID: expected schema in {sorted(_SUPPORTED_PEER_STREAM_CERT_SCHEMAS)!r}")
    schema_allowed_ops = (
        _PEER_CAPABILITY_ALLOWED_OPS_V2
        if cert_schema == _PEER_STREAM_CERT_SCHEMA_V2
        else _STREAM_CAPABILITY_ALLOWED_OPS
    )

    eff_min_epoch = _parse_env_min_stream_cert_epoch(min_cert_epoch)
    cert_epoch = cert.get("cert_epoch")
    issued_at_ms = cert.get("issued_at_ms")
    expires_at_ms = cert.get("expires_at_ms")
    if (
        isinstance(cert_epoch, bool) or not isinstance(cert_epoch, int)
        or isinstance(issued_at_ms, bool) or not isinstance(issued_at_ms, int)
        or isinstance(expires_at_ms, bool) or not isinstance(expires_at_ms, int)
    ):
        raise ValueError("STREAM_CERT_INVALID: cert_epoch, issued_at_ms, and expires_at_ms must be strict integers")
    if cert_epoch < 1 or cert_epoch < eff_min_epoch:
        raise ValueError(f"STREAM_CERT_EPOCH_REVOKED: cert_epoch {cert_epoch} < min_cert_epoch {eff_min_epoch}")

    owner_der, expected_owner_sha = _decode_and_check_owner_spki(owner_spki_b64)
    owner_sha = cert.get("owner_spki_sha256")
    if not isinstance(owner_sha, str) or not _HEX64_RE.fullmatch(owner_sha) or not hmac.compare_digest(owner_sha, expected_owner_sha):
        raise ValueError("STREAM_CERT_INVALID: owner_spki_sha256 does not match pinned owner SPKI")

    viewer_sha = cert.get("viewer_device_spki_sha256")
    if not isinstance(viewer_sha, str) or not _HEX64_RE.fullmatch(viewer_sha):
        raise ValueError("STREAM_CERT_INVALID: viewer_device_spki_sha256 must be 64 lowercase hex chars")

    enrolled_sha: str | None = None
    if "enrolled_device_spki_sha256" in cert:
        raw_enrolled = cert.get("enrolled_device_spki_sha256")
        if not isinstance(raw_enrolled, str) or not _HEX64_RE.fullmatch(raw_enrolled):
            raise ValueError("STREAM_CERT_INVALID: enrolled_device_spki_sha256 must be 64 lowercase hex chars")
        enrolled_sha = raw_enrolled

    eff_revoked = _parse_env_revoked_spkis(revoked_spkis)
    if viewer_sha in eff_revoked:
        raise ValueError("STREAM_CERT_REVOKED: viewer_device_spki_sha256 is revoked")
    if enrolled_sha is not None and enrolled_sha in eff_revoked:
        raise ValueError("STREAM_CERT_REVOKED: enrolled_device_spki_sha256 is revoked")

    ops_raw = cert.get("allowed_ops")
    if not isinstance(ops_raw, list) or not ops_raw:
        raise ValueError("STREAM_CERT_SCOPE_FORBIDDEN: allowed_ops must be a non-empty list of allowed ops")
    ops_set: set[str] = set()
    for item in ops_raw:
        if not isinstance(item, str) or item not in schema_allowed_ops:
            raise ValueError(f"STREAM_CERT_SCOPE_FORBIDDEN: op {item!r} forbidden in PeerStreamCapabilityCert ({cert_schema})")
        ops_set.add(item)
    ops_sorted = sorted(ops_set)

    host_scope_raw = cert.get("host_scope")
    if not isinstance(host_scope_raw, str):
        raise ValueError("STREAM_CERT_INVALID: host_scope must be a string")
    host_scope = host_scope_raw.strip()
    if not host_scope or len(host_scope) > 128 or any(not (0x21 <= ord(ch) <= 0x7E) for ch in host_scope):
        raise ValueError("STREAM_CERT_INVALID: host_scope must be 1..128 printable non-space ASCII chars")

    if issued_at_ms > eff_now_ms + _STREAM_CERT_MAX_FUTURE_SKEW_MS:
        raise ValueError("STREAM_CERT_INVALID: cert issued_at_ms exceeds future clock-skew bound")
    if eff_now_ms > expires_at_ms:
        raise ValueError("STREAM_CERT_EXPIRED: PeerStreamCapabilityCert has expired")
    ttl = expires_at_ms - issued_at_ms
    if ttl <= 0 or ttl > _MAX_PEER_STREAM_CERT_TTL_MS:
        raise ValueError(f"STREAM_CERT_INVALID: cert TTL {ttl}ms out of (0, {_MAX_PEER_STREAM_CERT_TTL_MS}]")

    try:
        cert_sig_der = _decode_strict_b64(cert.get("signature_b64"), "signature_b64", max_b64_len=256)
    except Exception as exc:
        raise ValueError(f"STREAM_CERT_INVALID: malformed signature_b64: {exc}") from exc

    cert_claims: dict[str, Any] = {
        "allowed_ops": ops_sorted,
        "cert_epoch": cert_epoch,
        "expires_at_ms": expires_at_ms,
        "host_scope": host_scope,
        "issued_at_ms": issued_at_ms,
        "owner_spki_sha256": owner_sha,
        "schema": cert_schema,
        "viewer_device_spki_sha256": viewer_sha,
    }
    if enrolled_sha is not None:
        cert_claims["enrolled_device_spki_sha256"] = enrolled_sha
    if not _ecdsa_p256_verify_stdlib(owner_der, _canonical_stream_json_bytes(cert_claims), cert_sig_der):
        raise ValueError("STREAM_CERT_INVALID: owner ECDSA P-256 certificate signature invalid")

    if expected_cmd not in ops_sorted:
        raise ValueError(f"STREAM_CERT_SCOPE_FORBIDDEN: command {expected_cmd!r} not in cert allowed_ops")
    clean_expected_host = expected_host.strip() if isinstance(expected_host, str) else ""
    if host_scope != "*" and clean_expected_host and not hmac.compare_digest(clean_expected_host, host_scope):
        raise ValueError(f"STREAM_CERT_SCOPE_FORBIDDEN: target host {clean_expected_host!r} outside cert host_scope")

    if not isinstance(pop, dict):
        raise ValueError("STREAM_POP_INVALID: stream_pop must be a JSON object")
    pop_cmd = pop.get("cmd")
    if not isinstance(pop_cmd, str) or pop_cmd not in _PEER_CAPABILITY_ALLOWED_OPS_V2:
        raise ValueError(f"STREAM_CERT_SCOPE_FORBIDDEN: stream_pop cmd {pop_cmd!r} forbidden")
    if pop_cmd != expected_cmd:
        raise ValueError(f"STREAM_POP_INVALID: stream_pop cmd {pop_cmd!r} does not match {expected_cmd!r}")

    pop_host = pop.get("target_host")
    if (
        not isinstance(pop_host, str)
        or not (1 <= len(pop_host) <= 128)
        or any(not (0x21 <= ord(ch) <= 0x7E) for ch in pop_host)
    ):
        raise ValueError("STREAM_POP_INVALID: target_host must be 1..128 printable non-whitespace ASCII chars")
    if clean_expected_host and not hmac.compare_digest(pop_host, clean_expected_host):
        raise ValueError("STREAM_POP_INVALID: stream_pop target_host does not match expected_host")
    if host_scope != "*" and not hmac.compare_digest(pop_host, host_scope):
        raise ValueError("STREAM_CERT_SCOPE_FORBIDDEN: stream_pop target_host outside cert host_scope")

    gen_epoch = pop.get("generation_epoch")
    if isinstance(gen_epoch, bool) or not isinstance(gen_epoch, int) or gen_epoch < 1:
        raise ValueError("STREAM_POP_INVALID: stream_pop generation_epoch must be a positive integer >= 1")
    ts_ms = pop.get("ts_ms")
    if isinstance(ts_ms, bool) or not isinstance(ts_ms, int) or ts_ms < 0:
        raise ValueError("STREAM_POP_INVALID: stream_pop ts_ms must be a non-negative integer")
    if abs(eff_now_ms - ts_ms) > max_skew_ms:
        raise ValueError("STREAM_POP_EXPIRED: stream_pop ts_ms exceeds allowed clock skew")

    nonce = pop.get("challenge_nonce")
    if not isinstance(nonce, str) or not (16 <= len(nonce) <= 128) or any(not (0x21 <= ord(ch) <= 0x7E) for ch in nonce):
        raise ValueError("STREAM_POP_INVALID: challenge_nonce must be 16..128 printable non-space ASCII chars")

    viewer_spki_b64 = pop.get("viewer_device_spki_b64")
    try:
        viewer_der = _decode_strict_b64(viewer_spki_b64, "viewer_device_spki_b64", max_b64_len=256)
        _decode_p256_spki_der(viewer_der)
    except Exception as exc:
        raise ValueError(f"STREAM_POP_INVALID: malformed viewer_device_spki_b64: {exc}") from exc
    derived_viewer_sha = hashlib.sha256(viewer_der).hexdigest()
    if not hmac.compare_digest(derived_viewer_sha, viewer_sha):
        raise ValueError("STREAM_POP_SPKI_MISMATCH: stream_pop device key does not match certificate")

    try:
        pop_sig_der = _decode_strict_b64(pop.get("pop_sig_b64"), "pop_sig_b64", max_b64_len=256)
    except Exception as exc:
        raise ValueError(f"STREAM_POP_INVALID: malformed pop_sig_b64: {exc}") from exc

    pop_claims: dict[str, Any] = {
        "challenge_nonce": nonce,
        "cmd": pop_cmd,
        "generation_epoch": gen_epoch,
        "target_host": pop_host,
        "ts_ms": ts_ms,
        "viewer_device_spki_b64": viewer_spki_b64,
    }
    if not _ecdsa_p256_verify_stdlib(viewer_der, _canonical_stream_json_bytes(pop_claims), pop_sig_der):
        raise ValueError("STREAM_POP_INVALID: device-key ECDSA P-256 PoP signature invalid")

    auth_res: dict[str, Any] = {
        "ok": True,
        "viewer_device_spki_sha256": derived_viewer_sha,
        "cert_epoch": cert_epoch,
        "host_scope": host_scope,
        "cmd": expected_cmd,
        "auth_mode": "peer_stream_cert_pop",
        "challenge_nonce": nonce,
    }
    if enrolled_sha is not None:
        auth_res["enrolled_device_spki_sha256"] = enrolled_sha
    return auth_res


def _verify_peer_stream_auth_at_edge(
    *,
    cert: dict[str, Any],
    pop: dict[str, Any],
    owner_spki_b64: str,
    expected_cmd: str,
    expected_host: str = "",
    revoked_spkis: set[str] | frozenset[str] | list[str] | None = None,
    min_cert_epoch: int | None = None,
    now_ms: int | None = None,
    max_skew_ms: int = _STREAM_POP_DEFAULT_MAX_SKEW_MS,
) -> dict[str, Any]:
    """Delegate PeerStreamCapabilityCert + PoP verification to security.chaos_crypto when present, else stdlib fallback."""
    eff_revoked = _parse_env_revoked_spkis(revoked_spkis)
    eff_min_epoch = _parse_env_min_stream_cert_epoch(min_cert_epoch)
    if _chaos_crypto is not None and hasattr(_chaos_crypto, "verify_peer_stream_auth"):
        owner_spki_pem = "\n".join([_PEM_PUB_BEGIN, owner_spki_b64.strip(), _PEM_PUB_END, ""])
        res = _chaos_crypto.verify_peer_stream_auth(
            cert=cert,
            pop=pop,
            owner_spki_pem=owner_spki_pem,
            expected_cmd=expected_cmd,
            expected_host=expected_host,
            revoked_spkis=eff_revoked,
            min_cert_epoch=eff_min_epoch,
            replay_cache=None,
            now_ms=now_ms,
            max_skew_ms=max_skew_ms,
        )
        return {
            **res,
            "challenge_nonce": str(pop.get("challenge_nonce") or ""),
        }
    return _verify_peer_stream_auth_stdlib(
        cert=cert,
        pop=pop,
        owner_spki_b64=owner_spki_b64,
        expected_cmd=expected_cmd,
        expected_host=expected_host,
        revoked_spkis=eff_revoked,
        min_cert_epoch=eff_min_epoch,
        now_ms=now_ms,
        max_skew_ms=max_skew_ms,
    )


def _record_consumed_stream_pop(state: RelayState, viewer_sha: str, challenge_nonce: str, now_ms: int) -> tuple[bool, str]:
    """Track stream_pop nonces in RelayState's bounded stream replay cache (seq=0 prevents cross-epoch reuse)."""
    fresh_ok, err_code = _record_consumed_stream_env_v3(
        state,
        {
            "nonce_b64": f"stream_pop:{viewer_sha}:{challenge_nonce}",
            "task_id": "stream_pop",
            "session_id": viewer_sha,
            "seq": 0,
            "expires_at_ms": now_ms + 300_000,
        },
        now_ms,
    )
    if fresh_ok:
        return True, ""
    if err_code == "ERR_STREAM_ENVELOPE_REPLAY":
        return False, "STREAM_POP_REPLAYED"
    return False, err_code


def _verify_peer_cert_sender_spki(
    state: RelayState,
    verified_peer_cert: dict[str, Any],
    caller_device_id: str,
) -> tuple[bool, str, str]:
    cid = caller_device_id.strip() if isinstance(caller_device_id, str) else ""
    if not cid:
        return True, "", ""
    reg_spki = ""
    peer = state.fleet_peers.get(cid)
    if isinstance(peer, dict):
        reg_spki = str(peer.get("spki_sha256") or "").strip().lower()
    if not reg_spki:
        ident = state.fleet_writer_identities.get(cid)
        if isinstance(ident, dict):
            reg_spki = str(ident.get("spki_sha256") or "").strip().lower()
    if not reg_spki:
        cid_l = cid.lower()
        msess = state.mobile_sessions.get(cid_l)
        if not isinstance(msess, dict):
            for _mnick, _ms in state.mobile_sessions.items():
                if isinstance(_ms, dict) and str(_ms.get("device_id") or "").strip() == cid:
                    msess = _ms
                    break
        if isinstance(msess, dict):
            reg_spki = str(msess.get("device_spki_sha256") or "").strip().lower()
    if not reg_spki or not _HEX64_RE.fullmatch(reg_spki):
        return True, "", ""
    cert_spki = str(verified_peer_cert.get("viewer_device_spki_sha256") or "").strip().lower()
    enrolled_spki = str(verified_peer_cert.get("enrolled_device_spki_sha256") or "").strip().lower()
    tee_match = bool(cert_spki and _HEX64_RE.fullmatch(cert_spki) and hmac.compare_digest(cert_spki, reg_spki))
    enrolled_match = bool(
        enrolled_spki and _HEX64_RE.fullmatch(enrolled_spki) and hmac.compare_digest(enrolled_spki, reg_spki)
    )
    if not tee_match and not enrolled_match:
        return (
            False,
            "STREAM_CERT_SENDER_SPKI_MISMATCH",
            "peer_stream_cert viewer_device_spki_sha256 does not match caller registered spki_sha256",
        )
    return True, "", ""


def _verify_stream_lease_if_sealed(
    state: RelayState,
    msg: dict[str, Any],
    now_ms: int,
    *,
    host_id: str = "",
    preverified_env_v3: dict[str, Any] | None = None,
    expected_cmd: str = "",
    preverified_peer_cert: dict[str, Any] | None = None,
    caller_device_id: str = "",
) -> tuple[bool, str, str]:
    """Enforce signed ChaosEnvelope v3 + CampaignApprovalLease or PeerStreamCapabilityCert + PoP when sealed/E2EE mode or owner SPKI pin is active."""
    pinned_spki = os.environ.get("OWNER_ECDSA_SPKI_B64", "").strip()
    require_e2ee = _require_e2ee_v2_enabled()
    if not require_e2ee and not pinned_spki:
        return True, "", ""
    if not pinned_spki:
        return (
            False,
            "OWNER_SPKI_REQUIRED",
            "CHAOS_REQUIRE_E2EE_V2=1 requires OWNER_ECDSA_SPKI_B64 to verify signed ChaosEnvelope v3",
        )
    if preverified_peer_cert is not None:
        return _verify_peer_cert_sender_spki(state, preverified_peer_cert, caller_device_id)
    if preverified_env_v3 is not None:
        if host_id:
            ok_t, t_code, t_err = _verify_stream_env_target_matches_host(state, preverified_env_v3, host_id)
            if not ok_t:
                return False, t_code, t_err
        if preverified_env_v3.get("verified") is True and (
            preverified_env_v3.get("batch_preauthorized") is True
            or isinstance(preverified_env_v3.get("campaign_lease"), dict)
        ):
            return True, "", ""
        return False, "UNLEASED_MUTATION_FORBIDDEN", "Stream envelope lacks verified campaign_lease or preauthorization"
    peer_cert = msg.get("peer_stream_cert")
    stream_pop = msg.get("stream_pop")
    if isinstance(peer_cert, dict) and isinstance(stream_pop, dict):
        eff_cmd = (expected_cmd or str(msg.get("type") or "")).strip().lower()
        if eff_cmd not in _STREAM_CAPABILITY_ALLOWED_OPS:
            return False, "STREAM_CERT_SCOPE_FORBIDDEN", f"PeerStreamCapabilityCert forbidden for {eff_cmd!r}"
        try:
            res = _verify_peer_stream_auth_at_edge(
                cert=peer_cert,
                pop=stream_pop,
                owner_spki_b64=pinned_spki,
                expected_cmd=eff_cmd,
                expected_host=host_id,
                now_ms=now_ms,
            )
        except Exception as exc:
            return False, _extract_stream_auth_error_code(exc), str(exc)
        ok_spki, spki_code, spki_err = _verify_peer_cert_sender_spki(state, res, caller_device_id)
        if not ok_spki:
            return False, spki_code, spki_err
        fresh_ok, fresh_code = _record_consumed_stream_pop(
            state,
            str(res["viewer_device_spki_sha256"]),
            str(res["challenge_nonce"]),
            now_ms,
        )
        if not fresh_ok:
            return False, fresh_code, "stream_pop challenge_nonce already consumed (replay rejected)"
        return True, "", ""
    env_v3 = msg.get("chaos_envelope_v3")
    if isinstance(env_v3, dict) and is_chaos_envelope_v3(env_v3):
        try:
            res = verify_blind_envelope_at_edge(env_v3, owner_pub_spki_b64=pinned_spki, now_ms=now_ms)
            if res.get("verified") is True and (
                res.get("batch_preauthorized") is True or isinstance(res.get("campaign_lease"), dict)
            ):
                if host_id:
                    ok_t, t_code, t_err = _verify_stream_env_target_matches_host(state, res, host_id)
                    if not ok_t:
                        return False, t_code, t_err
                fresh_ok, fresh_err_code = _record_consumed_stream_env_v3(state, env_v3, now_ms)
                if not fresh_ok:
                    return (
                        False,
                        fresh_err_code,
                        "ChaosEnvelope v3 replay cache rejected envelope",
                    )
                return True, "", ""
            return False, "UNLEASED_MUTATION_FORBIDDEN", "Stream envelope lacks verified campaign_lease or preauthorization"
        except Exception as exc:
            return False, "ENVELOPE_VERIFICATION_FAILED", str(exc)
    return False, "UNLEASED_MUTATION_FORBIDDEN", "Sealed/E2EE mode requires signed ChaosEnvelope v3 or PeerStreamCapabilityCert+stream_pop"


async def _safe_send_ws_json(state: RelayState, target_w: asyncio.StreamWriter, obj: dict[str, Any]) -> bool:
    try:
        await _send_ws_frame_locked(state, target_w, 0x1, json.dumps(obj).encode("utf-8"))
        return True
    except Exception:
        return False


_STREAM_CERT_REQ_ALLOWLIST: tuple[str, ...] = (
    "type",
    "request_id",
    "viewer_nickname",
    "viewer_device_spki_b64",
    "nonce",
    "ts_ms",
    "pop_sig_b64",
    "auth_mac_hex",
    "host_device_id",
    "dst_device_id",
)
_STREAM_CERT_RESP_ALLOWLIST: tuple[str, ...] = (
    "type",
    "ok",
    "dst_device_id",
    "request_id",
    "peer_stream_cert",
    "error_code",
    "error",
)


def _resolve_mobile_authoritative_nickname(
    state: RelayState,
    sender_writer: asyncio.StreamWriter,
    ws_nickname: str = "",
) -> str:
    """Return server-authoritative mobile nickname for an authenticated mobile WS writer."""
    is_registered_mobile_ws = sender_writer is state.phone_writer or any(
        w is sender_writer for w in state.mobile_writers.values()
    )
    if is_registered_mobile_ws:
        return str(state._nickname_for_mobile_writer(sender_writer, fallback=ws_nickname) or "").strip()
    return ""


def _resolve_mobile_subslot_for_writer(
    state: RelayState,
    sender_writer: asyncio.StreamWriter,
    ws_nickname: str = "",
) -> str:
    cur_mnick = _resolve_mobile_authoritative_nickname(state, sender_writer, ws_nickname)
    if cur_mnick:
        msess = state.mobile_sessions.get(cur_mnick)
        if isinstance(msess, dict):
            sub = str(msess.get("subslot_device_id") or "").strip()
            if sub:
                return sub
    if sender_writer is state.phone_writer:
        return str(state.devices.get("mobile", {}).get("subslot_device_id") or "").strip()
    return ""


async def _handle_ws_stream_cert_message(
    state: RelayState,
    sender_writer: asyncio.StreamWriter,
    sender_slot: str,
    msg: dict[str, Any],
    *,
    authed_device_id: str = "",
    ws_nickname: str = "",
) -> dict[str, Any] | None:
    """Blindly forward stream.cert_request (authed mobile -> online desktop) and stream.cert_response (authed desktop -> requesting mobile).

    Relay holds zero signing keys, enforces strict field allowlists + plaintext leak checks, and never inspects E2EE keys.
    """
    mtype = str(msg.get("type") or "").strip().lower()
    req_id = str(msg.get("request_id") or "").strip()[:128]
    leak = _stream_payload_has_forbidden_plaintext(msg)
    if leak:
        return {
            "type": "stream.cert_response",
            "ok": False,
            "error_code": "ERR_PLAINTEXT_LEAK_TO_RELAY",
            "error": leak,
            "request_id": req_id,
        }

    resolved_src = authed_device_id.strip() if isinstance(authed_device_id, str) else ""
    if not resolved_src:
        for pid, pw in state.fleet_writers.items():
            if pw is sender_writer:
                resolved_src = pid
                break
    if not resolved_src:
        resolved_src = str(state.devices[sender_slot].get("device_id") or f"slot:{sender_slot}")

    def _is_desktop_writer(w: asyncio.StreamWriter | None) -> bool:
        if w is None or w.is_closing():
            return False
        if w is state.desktop_writer:
            return True
        for pid, pw in state.fleet_writers.items():
            if pw is w:
                ident = state.fleet_writer_identities.get(pid) or {}
                if str(ident.get("slot") or "").strip().lower() == "desktop":
                    return True
        return False

    def _is_mobile_writer(w: asyncio.StreamWriter | None) -> bool:
        if w is None or w.is_closing():
            return False
        if w is state.phone_writer or w in state.mobile_writers.values():
            return True
        for pid, pw in state.fleet_writers.items():
            if pw is w:
                ident = state.fleet_writer_identities.get(pid) or {}
                if str(ident.get("slot") or "").strip().lower() == "mobile":
                    return True
        return False

    if mtype == "stream.cert_request":
        if sender_slot != "mobile":
            return {
                "type": "stream.cert_response",
                "ok": False,
                "error_code": "ERR_CERT_REQUEST_MOBILE_ONLY",
                "error": "Only authenticated mobile clients may request stream certificates",
                "request_id": req_id,
            }
        target_hint = str(msg.get("dst_device_id") or msg.get("host_device_id") or "").strip()
        target_w: asyncio.StreamWriter | None = None
        if target_hint:
            cand = state.resolve_writer_for_device(target_hint)
            hint_l = target_hint.lower()
            is_mobile_hint = (
                _is_mobile_writer(cand)
                or hint_l == "mobile"
                or hint_l.startswith("mobile:")
                or hint_l.startswith("slot:mobile:")
                or hint_l in state.mobile_sessions
                or any(
                    str((peer or {}).get("slot") or "").strip().lower() == "mobile"
                    and (
                        pid == target_hint
                        or str((peer or {}).get("nickname") or "").strip().lower() == hint_l
                    )
                    for pid, peer in state.fleet_peers.items()
                )
            )
            if _is_desktop_writer(cand):
                target_w = cand
            elif not is_mobile_hint:
                return {
                    "type": "stream.cert_response",
                    "ok": False,
                    "error_code": "ERR_DESKTOP_OFFLINE",
                    "error": f"Requested desktop issuer {target_hint!r} is offline",
                    "request_id": req_id,
                }
        if target_w is None:
            if _is_desktop_writer(state.desktop_writer):
                target_w = state.desktop_writer
            if target_w is None:
                for pid, pw in state.fleet_writers.items():
                    if pw is not sender_writer and _is_desktop_writer(pw):
                        target_w = pw
                        break
        if target_w is None or target_w is sender_writer:
            return {
                "type": "stream.cert_response",
                "ok": False,
                "error_code": "ERR_DESKTOP_OFFLINE",
                "error": "No online desktop issuer available",
                "request_id": req_id,
            }
        fwd = {k: msg[k] for k in _STREAM_CERT_REQ_ALLOWLIST if k in msg}
        fwd["type"] = "stream.cert_request"
        fwd["src_device_id"] = resolved_src
        auth_nick = _resolve_mobile_authoritative_nickname(state, sender_writer, ws_nickname)
        if auth_nick:
            fwd["src_nickname"] = auth_nick
        subslot_id = _resolve_mobile_subslot_for_writer(state, sender_writer, ws_nickname)
        if subslot_id:
            fwd["src_subslot_device_id"] = subslot_id
        sent = await _safe_send_ws_json(state, target_w, fwd)
        if not sent:
            return {
                "type": "stream.cert_response",
                "ok": False,
                "error_code": "ERR_DESKTOP_OFFLINE",
                "error": "Failed forwarding stream.cert_request to desktop issuer",
                "request_id": req_id,
            }
        return None

    if mtype == "stream.cert_response":
        if sender_slot != "desktop":
            return {
                "type": "stream.cert_response",
                "ok": False,
                "error_code": "ERR_CERT_RESPONSE_DESKTOP_ONLY",
                "error": "Only authenticated desktop issuers may send stream.cert_response",
                "request_id": req_id,
            }
        dst_id = str(msg.get("dst_device_id") or "").strip()
        target_w = state.resolve_writer_for_device(dst_id) if dst_id else None
        if target_w is None or target_w is sender_writer or not _is_mobile_writer(target_w):
            return None
        fwd = {k: msg[k] for k in _STREAM_CERT_RESP_ALLOWLIST if k in msg}
        fwd["type"] = "stream.cert_response"
        fwd["src_device_id"] = resolved_src
        await _safe_send_ws_json(state, target_w, fwd)
        return None

    return None


_FILE_TRANSFER_WS_TYPES: frozenset[str] = frozenset(
    {
        "file.list",
        "file.upload.init",
        "file.upload.chunk",
        "file.upload.commit",
        "file.download.init",
        "file.download.chunk",
        "file.download.verify",
        "file.cancel",
        "file.response",
    }
)
_MAX_FILE_TRANSFER_FRAME_BYTES: int = 512 * 1024
_FILE_TRANSFER_RATE_WINDOW_S: float = 10.0
_FILE_TRANSFER_RATE_MAX_FRAMES: int = 120
_FILE_TRANSFER_MAX_WRITE_BUF_BYTES: int = 2 * 1024 * 1024
_FILE_TRANSFER_PENDING_TTL_S: float = 60.0
_FILE_TRANSFER_MAX_PENDING_REQS: int = 512
_FILE_TRANSFER_FORBIDDEN_PLAINTEXT_KEYS: frozenset[str] = frozenset({"data", "bytes", "content", "plaintext", "raw"})


async def _handle_ws_file_transfer_message(
    state: RelayState,
    sender_writer: asyncio.StreamWriter,
    sender_slot: str,
    msg: dict[str, Any],
    *,
    raw_byte_len: int = 0,
    authed_device_id: str | None = None,
    ws_nickname: str = "",
) -> dict[str, Any] | None:
    """Zero-knowledge E2EE forwarding for cross-OS `file.*` frames strictly between owner-paired endpoints (#410).

    Never persists file payload bytes to disk or audit logs; enforces bounded frame size,
    sender identity anti-spoofing, request-bound `file.response` validation, E2EE chunk
    envelope presence, and per-peer rate/backpressure caps with bounded memory.
    """
    mtype = str(msg.get("type") or "").strip()
    req_id = str(msg.get("request_id") or "").strip()[:128]
    if raw_byte_len > _MAX_FILE_TRANSFER_FRAME_BYTES:
        return {
            "type": "file.response",
            "request_id": req_id,
            "payload": {
                "ok": False,
                "cmd": mtype,
                "error_code": "SIZE_LIMIT_EXCEEDED",
                "error": f"File transfer WS frame exceeds {_MAX_FILE_TRANSFER_FRAME_BYTES} bytes",
            },
        }
    resolved_src = (
        str(authed_device_id or "").strip()
        or _resolve_stream_sender_device_id(state, sender_writer, sender_slot, ws_nickname)
    )
    if not resolved_src:
        return {
            "type": "file.response",
            "request_id": req_id,
            "payload": {
                "ok": False,
                "cmd": mtype,
                "error_code": "ERR_SENDER_IDENTITY_UNBOUND",
                "error": "Authenticated sender device identity unavailable",
            },
        }

    # Verify sender did not spoof src_device_id / sender_device_id / viewer_device_id
    allowed_src_ids: set[str] = {resolved_src}
    if sender_slot == "mobile":
        auth_nick_chk = _resolve_mobile_authoritative_nickname(state, sender_writer, ws_nickname)
        if auth_nick_chk:
            allowed_src_ids.update({auth_nick_chk, f"slot:mobile:{auth_nick_chk}", f"mobile:{auth_nick_chk}"})
    elif sender_slot == "desktop":
        desk_peer = state.fleet_peers.get(resolved_src) or {}
        dnick = str(desk_peer.get("nickname") or state.devices["desktop"].get("nickname") or "").strip()
        if dnick:
            allowed_src_ids.update({dnick, f"slot:desktop:{dnick}"})
    for id_field in ("src_device_id", "sender_device_id", "viewer_device_id"):
        if id_field in msg and msg[id_field] is not None:
            claimed = str(msg[id_field]).strip()
            if claimed and claimed not in allowed_src_ids:
                return {
                    "type": "file.response",
                    "request_id": req_id,
                    "payload": {
                        "ok": False,
                        "cmd": mtype,
                        "error_code": "ERR_SENDER_IDENTITY_SPOOFED",
                        "error": f"Payload {id_field} does not match authenticated identity",
                    },
                }

    # Bounded per-connection sliding-window rate guard (evicts stale keys to prevent memory leak)
    now_mono = time.monotonic()
    rate_map: dict[str, collections.deque[float]] = getattr(state, "_file_transfer_rate_windows", None)
    if rate_map is None:
        rate_map = {}
        state._file_transfer_rate_windows = rate_map  # type: ignore[attr-defined]
    cutoff = now_mono - _FILE_TRANSFER_RATE_WINDOW_S
    for rk in list(rate_map.keys()):
        rw = rate_map[rk]
        while rw and rw[0] < cutoff:
            rw.popleft()
        if not rw:
            rate_map.pop(rk, None)
    win = rate_map.setdefault(resolved_src, collections.deque())
    if len(win) >= _FILE_TRANSFER_RATE_MAX_FRAMES:
        return {
            "type": "file.response",
            "request_id": req_id,
            "payload": {
                "ok": False,
                "cmd": mtype,
                "error_code": "RATE_LIMITED",
                "error": "File transfer frame rate limit exceeded; back off and retry",
            },
        }
    win.append(now_mono)

    # Zero-knowledge plaintext-leak guard on chunk frames
    if mtype == "file.upload.chunk":
        if any(k in msg for k in _FILE_TRANSFER_FORBIDDEN_PLAINTEXT_KEYS):
            return {
                "type": "file.response",
                "request_id": req_id,
                "payload": {
                    "ok": False,
                    "cmd": mtype,
                    "error_code": "E2EE_REQUIRED",
                    "error": "Plaintext file chunk fields are forbidden on blind relay",
                },
            }
        if str(msg.get("e2ee_alg") or "") != "AES-256-GCM" or not str(msg.get("e2ee_ciphertext_b64") or "").strip():
            return {
                "type": "file.response",
                "request_id": req_id,
                "payload": {
                    "ok": False,
                    "cmd": mtype,
                    "error_code": "E2EE_REQUIRED",
                    "error": "Chunk must carry AES-256-GCM e2ee_ciphertext_b64",
                },
            }
    elif mtype == "file.response":
        pl = msg.get("payload") if isinstance(msg.get("payload"), dict) else {}
        if pl.get("cmd") == "file.download.chunk" and pl.get("ok") is True:
            if any(k in pl for k in _FILE_TRANSFER_FORBIDDEN_PLAINTEXT_KEYS) or str(pl.get("e2ee_alg") or "") != "AES-256-GCM":
                return None

    dst_id = str(msg.get("dst_device_id") or msg.get("host_device_id") or "").strip()
    if not dst_id:
        return {
            "type": "file.response",
            "request_id": req_id,
            "payload": {
                "ok": False,
                "cmd": mtype,
                "error_code": "ERR_UNKNOWN_TARGET",
                "error": "Non-empty dst_device_id required for file transfer forwarding",
            },
        }
    if mtype != "file.response":
        host_id_raw = str(msg.get("host_device_id") or "").strip()
        if host_id_raw:
            dst_low = dst_id.lower()
            host_low = host_id_raw.lower()
            dst_nick = dst_low.rsplit(":", 1)[-1]
            host_nick = host_low.rsplit(":", 1)[-1]
            if host_low != dst_low and host_low != dst_nick and host_nick != dst_low:
                return {
                    "type": "file.response",
                    "request_id": req_id,
                    "payload": {
                        "ok": False,
                        "cmd": mtype,
                        "error_code": "ERR_TARGET_MISMATCH",
                        "error": "host_device_id does not match dst_device_id",
                    },
                }

    target_w = state.resolve_writer_for_device(dst_id)
    if target_w is None or target_w is sender_writer:
        return {
            "type": "file.response",
            "request_id": req_id,
            "payload": {
                "ok": False,
                "cmd": mtype,
                "error_code": "ERR_TARGET_OFFLINE" if target_w is None else "ERR_SELF_ROUTE_FORBIDDEN",
                "error": f"Target peer {dst_id!r} is offline" if target_w is None else "Cannot route file transfer to self",
            },
        }

    # Backpressure check on target transport write buffer
    target_transport = getattr(target_w, "transport", None)
    if target_transport is not None and callable(getattr(target_transport, "get_write_buffer_size", None)):
        if int(target_transport.get_write_buffer_size()) > _FILE_TRANSFER_MAX_WRITE_BUF_BYTES:
            return {
                "type": "file.response",
                "request_id": req_id,
                "payload": {
                    "ok": False,
                    "cmd": mtype,
                    "error_code": "RATE_LIMITED",
                    "error": "Target peer write buffer saturated; back off and retry",
                },
            }

    # Track pending requests keyed by (requester_writer, responder_writer, req_id) so peers cannot
    # overwrite each other's pending entries or spoof unsolicited responses; enforce per-peer quota.
    pending_reqs: dict[tuple[int, int, str], float] = getattr(state, "_pending_file_requests", None)
    if pending_reqs is None:
        pending_reqs = {}
        state._pending_file_requests = pending_reqs  # type: ignore[attr-defined]
    for pk in [k for k, exp in list(pending_reqs.items()) if exp <= now_mono]:
        pending_reqs.pop(pk, None)

    if mtype == "file.response":
        if not req_id:
            return None
        match_exp = pending_reqs.pop((id(target_w), id(sender_writer), req_id), None)
        if match_exp is None:
            return None
    else:
        if req_id:
            peer_pending = sum(1 for k in pending_reqs if k[0] == id(sender_writer))
            if peer_pending >= 32 or len(pending_reqs) >= _FILE_TRANSFER_MAX_PENDING_REQS:
                return {
                    "type": "file.response",
                    "request_id": req_id,
                    "payload": {
                        "ok": False,
                        "cmd": mtype,
                        "error_code": "RATE_LIMITED",
                        "error": "Too many in-flight file transfer requests; wait for responses",
                    },
                }
            pending_reqs[(id(sender_writer), id(target_w), req_id)] = now_mono + _FILE_TRANSFER_PENDING_TTL_S

    # Strip underscore-prefixed internal fields and overwrite authoritative sender identity
    fwd = {k: v for k, v in msg.items() if isinstance(k, str) and not k.startswith("_")}
    fwd["src_device_id"] = resolved_src
    fwd["dst_device_id"] = dst_id
    fwd.pop("src_subslot_device_id", None)
    fwd.pop("subslot_device_id", None)
    fwd.pop("src_nickname", None)
    if sender_slot == "mobile":
        auth_nick = _resolve_mobile_authoritative_nickname(state, sender_writer, ws_nickname)
        if auth_nick:
            fwd["src_nickname"] = auth_nick
    routed = await _safe_send_ws_json(state, target_w, fwd)
    if not routed:
        if req_id and mtype != "file.response":
            pending_reqs.pop((id(sender_writer), id(target_w), req_id), None)
        return {
            "type": "file.response",
            "request_id": req_id,
            "payload": {
                "ok": False,
                "cmd": mtype,
                "error_code": "ERR_TARGET_OFFLINE",
                "error": f"Failed delivering {mtype} to peer {dst_id!r}",
            },
        }
    return None


async def _handle_ws_stream_message(
    state: RelayState,
    sender_writer: asyncio.StreamWriter,
    sender_slot: str,
    msg: dict[str, Any],
    *,
    authed_device_id: str = "",
    ws_nickname: str = "",
    preverified_env_v3: dict[str, Any] | None = None,
    preverified_peer_cert: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Multiplex E2EE `stream.start`/`stop`/`frame`/`input`/`status` with strict authenticated identity, single-writer lock & takeover epoch."""
    mtype = str(msg.get("type") or "").strip().lower()
    leak = _stream_payload_has_forbidden_plaintext(msg)
    if leak:
        return {"type": "stream.status", "ok": False, "error_code": "ERR_PLAINTEXT_LEAK_TO_RELAY", "error": leak}

    # Bind sender identity strictly to the authenticated WS connection; never trust spoofed payload identity.
    resolved_src = authed_device_id.strip() if isinstance(authed_device_id, str) else ""
    if not resolved_src:
        for pid, pw in state.fleet_writers.items():
            if pw is sender_writer:
                resolved_src = pid
                break
    if not resolved_src:
        resolved_src = str(state.devices[sender_slot].get("device_id") or f"slot:{sender_slot}")

    # Collect strictly server-authoritative aliases owned by this authenticated connection (#396)
    # so Android peers whose hardware device_id contains whitespace (e.g. "OnePlus CPH2649")
    # or pinned SPKI IDs ("dev-android-<spki12>") may authenticate and route streams cleanly.
    allowed_src_ids: set[str] = {resolved_src}
    auth_mob_nick = ""
    if sender_slot == "mobile":
        auth_mob_nick = _resolve_mobile_authoritative_nickname(state, sender_writer, ws_nickname)
        if auth_mob_nick:
            allowed_src_ids.add(auth_mob_nick)
            allowed_src_ids.add(f"slot:mobile:{auth_mob_nick}")
            allowed_src_ids.add(f"mobile:{auth_mob_nick}")
        mob_ident = state.fleet_writer_identities.get(resolved_src) or {}
        mob_peer = state.fleet_peers.get(resolved_src) or {}
        mob_sess = state.mobile_sessions.get(auth_mob_nick) if auth_mob_nick else None
        bound_spki = str(
            mob_ident.get("spki_sha256")
            or mob_peer.get("spki_sha256")
            or (mob_sess.get("device_spki_sha256") if isinstance(mob_sess, dict) else "")
            or ""
        ).strip().lower()
        if _HEX64_RE.fullmatch(bound_spki):
            mob_plat = str(
                mob_peer.get("platform")
                or (mob_sess.get("platform") if isinstance(mob_sess, dict) else "")
                or "android"
            ).strip().lower()
            allowed_src_ids.add(f"dev-android-{bound_spki[:12]}")
            if mob_plat in VALID_MOBILE_PLATFORMS:
                allowed_src_ids.add(f"dev-{mob_plat}-{bound_spki[:12]}")
    elif sender_slot == "desktop":
        desk_peer = state.fleet_peers.get(resolved_src)
        desk_nick = str((desk_peer or {}).get("nickname") or "").strip()
        if not desk_nick and state.desktop_writer is sender_writer:
            desk_nick = str(state.devices["desktop"].get("nickname") or "").strip()
        if desk_nick:
            allowed_src_ids.add(desk_nick)
            allowed_src_ids.add(f"slot:desktop:{desk_nick}")

    claimed_src_alias = ""
    for id_field in ("src_device_id", "viewer_device_id", "sender_device_id"):
        if id_field in msg and msg[id_field] is not None:
            claimed = str(msg[id_field]).strip()
            if claimed:
                if claimed not in allowed_src_ids:
                    return {
                        "type": "stream.status",
                        "ok": False,
                        "error_code": "ERR_SENDER_IDENTITY_SPOOFED",
                        "error": f"Payload {id_field} {claimed!r} does not match authenticated identity {resolved_src!r}",
                    }
                if claimed_src_alias and claimed != claimed_src_alias:
                    return {
                        "type": "stream.status",
                        "ok": False,
                        "error_code": "ERR_SENDER_IDENTITY_SPOOFED",
                        "error": f"Conflicting sender identity fields {claimed_src_alias!r} vs {claimed!r}",
                    }
                claimed_src_alias = claimed

    # Preserve exact authenticated alias claimed by sender (backward-compatible for legacy hardware IDs
    # while letting Android-to-Android clients use their whitespace-free relay-bound nickname, #396).
    src_id = claimed_src_alias or resolved_src

    dst_id = str(msg.get("dst_device_id") or msg.get("host_device_id") or "").strip()
    if mtype == "stream.frame":
        host_id = str(msg.get("host_device_id") or src_id).strip()
    else:
        host_id = str(msg.get("host_device_id") or dst_id or src_id).strip()
    if not host_id or not _WS_DEVICE_ID_RE.fullmatch(host_id):
        return {"type": "stream.status", "ok": False, "error_code": "ERR_INVALID_HOST_DEVICE_ID"}
    now_ms = state.now_ms()
    # Canonicalize stream_sessions host key across peer aliases (`slot:mobile:<nick>`, `<nick>`,
    # `dev-android-<spki12>`, etc.) while preserving the caller/host wire `host_id`.
    sess_host_id = state.resolve_canonical_stream_host_id(host_id)
    if not sess_host_id or not _WS_DEVICE_ID_RE.fullmatch(sess_host_id):
        sess_host_id = host_id

    if sess_host_id not in state.stream_sessions:
        if mtype == "stream.stop":
            return {
                "type": "stream.status",
                "ok": True,
                "host_device_id": host_id,
                "state": "IDLE_LINK_REST",
                "target_fps": 0,
                "viewer_count": 0,
            }
        # Confirm live host BEFORE inserting into stream_sessions so offline IDs never exhaust MAX_STREAM_SESSIONS
        # via stream.start, stream.input, stream.frame, or stream.status.
        pre_target_w = state.resolve_writer_for_device(sess_host_id) or state.resolve_writer_for_device(host_id)
        if pre_target_w is None:
            return {
                "type": "stream.status",
                "ok": False,
                "error_code": "ERR_TARGET_OFFLINE",
                "error": f"Target stream host {host_id!r} is offline",
                "host_device_id": host_id,
                "state": "OFFLINE",
                "target_fps": 0,
                "generation_epoch": 1,
            }

    if sess_host_id not in state.stream_sessions and len(state.stream_sessions) >= MAX_STREAM_SESSIONS:
        return {"type": "stream.status", "ok": False, "error_code": "ERR_STREAM_SESSION_LIMIT_EXCEEDED"}

    sess = state.stream_sessions.setdefault(
        sess_host_id,
        {
            "host_device_id": sess_host_id,
            "viewers": [],
            "active_writer_device_id": None,
            "generation_epoch": 1,
            "state": "IDLE_LINK_REST",
            "target_fps": 0,
            "requested_fps": 30,
            "transport": "relay_wss_e2ee",
            "updated_at_ms": now_ms,
        },
    )

    if mtype == "stream.start":
        viewer_id = src_id
        raw_req_ctrl = msg.get("request_control", True)
        if not isinstance(raw_req_ctrl, bool):
            return {"type": "stream.status", "ok": False, "error_code": "ERR_INVALID_PARAM", "error": "request_control must be bool"}
        req_ctrl = raw_req_ctrl
        raw_fps = msg.get("requested_fps", 30)
        if raw_fps is None:
            req_fps = 30
        elif isinstance(raw_fps, bool) or not isinstance(raw_fps, int) or raw_fps not in (0, 30, 60, 90, 120):
            return {"type": "stream.status", "ok": False, "error_code": "ERR_UNSUPPORTED_FPS"}
        else:
            req_fps = raw_fps
        raw_vis = msg.get("viewer_visible", True)
        if not isinstance(raw_vis, bool):
            return {"type": "stream.status", "ok": False, "error_code": "ERR_INVALID_PARAM", "error": "viewer_visible must be bool"}
        visible = raw_vis
        ok_lease, err_code, err_msg = _verify_stream_lease_if_sealed(
            state,
            msg,
            now_ms,
            host_id=host_id,
            preverified_env_v3=preverified_env_v3,
            expected_cmd=mtype,
            preverified_peer_cert=preverified_peer_cert,
            caller_device_id=resolved_src,
        )
        if not ok_lease:
            return {"type": "stream.status", "ok": False, "error_code": err_code, "error": err_msg}
        if req_ctrl and sess["active_writer_device_id"] not in (None, viewer_id) and sess["active_writer_device_id"] not in allowed_src_ids:
            return {
                "type": "stream.status",
                "ok": False,
                "error_code": "ERR_CONTROL_LOCK_HELD",
                "active_writer_device_id": sess["active_writer_device_id"],
                "generation_epoch": sess["generation_epoch"],
            }
        if viewer_id not in sess["viewers"] and len(sess["viewers"]) >= MAX_STREAM_VIEWERS_PER_SESSION:
            return {
                "type": "stream.status",
                "ok": False,
                "error_code": "ERR_STREAM_VIEWER_LIMIT_EXCEEDED",
                "active_viewers": len(sess["viewers"]),
                "max_viewers": MAX_STREAM_VIEWERS_PER_SESSION,
            }
        cid = f"conn:{viewer_id}->{sess_host_id}:mirror"
        host_lock = state._stream_host_locks.setdefault(sess_host_id, asyncio.Lock())
        async with host_lock:
            target_w = state.resolve_writer_for_device(sess_host_id) or state.resolve_writer_for_device(host_id)
            if target_w is None:
                return {
                    "type": "stream.status",
                    "ok": False,
                    "error_code": "ERR_TARGET_OFFLINE",
                    "error": f"Target stream host {host_id!r} is offline",
                    "host_device_id": host_id,
                    "state": "OFFLINE",
                    "target_fps": 0,
                    "generation_epoch": sess["generation_epoch"],
                }
            if req_ctrl and sess["active_writer_device_id"] not in (None, viewer_id) and sess["active_writer_device_id"] not in allowed_src_ids:
                return {
                    "type": "stream.status",
                    "ok": False,
                    "error_code": "ERR_CONTROL_LOCK_HELD",
                    "active_writer_device_id": sess["active_writer_device_id"],
                    "generation_epoch": sess["generation_epoch"],
                }
            if viewer_id not in sess["viewers"] and len(sess["viewers"]) >= MAX_STREAM_VIEWERS_PER_SESSION:
                return {
                    "type": "stream.status",
                    "ok": False,
                    "error_code": "ERR_STREAM_VIEWER_LIMIT_EXCEEDED",
                    "active_viewers": len(sess["viewers"]),
                    "max_viewers": MAX_STREAM_VIEWERS_PER_SESSION,
                }
            if cid not in state.fleet_connections and len(state.fleet_connections) >= MAX_FLEET_CONNECTIONS:
                return {"type": "stream.status", "ok": False, "error_code": "ERR_FLEET_CONNECTION_LIMIT_EXCEEDED"}

            # Deliver stream.start to target host BEFORE committing session mutations (no torn state on send failure).
            if target_w is not sender_writer:
                fwd = dict(msg)
                fwd.pop("src_nickname", None)
                fwd.pop("src_subslot_device_id", None)
                fwd.pop("subslot_device_id", None)
                fwd["src_device_id"] = viewer_id
                fwd["viewer_device_id"] = viewer_id
                fwd["dst_device_id"] = host_id
                fwd["generation_epoch"] = sess["generation_epoch"]
                if sender_slot == "mobile":
                    auth_nick = _resolve_mobile_authoritative_nickname(state, sender_writer, ws_nickname)
                    if auth_nick:
                        fwd["src_nickname"] = auth_nick
                    subslot_id = _resolve_mobile_subslot_for_writer(state, sender_writer, ws_nickname)
                    if subslot_id:
                        fwd["src_subslot_device_id"] = subslot_id
                sent_ok = await _safe_send_ws_json(state, target_w, fwd)
                if not sent_ok:
                    return {
                        "type": "stream.status",
                        "ok": False,
                        "error_code": "ERR_TARGET_OFFLINE",
                        "error": f"Failed to deliver stream.start to host {host_id!r}",
                        "host_device_id": host_id,
                        "state": "OFFLINE",
                        "target_fps": 0,
                        "generation_epoch": sess["generation_epoch"],
                    }
            if viewer_id not in sess["viewers"]:
                sess["viewers"].append(viewer_id)
            if req_ctrl:
                sess["active_writer_device_id"] = viewer_id
            sess["requested_fps"] = req_fps
            sess["target_fps"] = 0
            sess["state"] = "CONNECTING" if (visible and req_fps > 0) else "IDLE_LINK_REST"
            sess["updated_at_ms"] = now_ms
            state.fleet_connections[cid] = {
                "connection_id": cid,
                "src_device_id": viewer_id,
                "dst_device_id": sess_host_id,
                "kind": "mirror",
                "transport": "relay_wss_e2ee",
                "state": sess["state"],
                "active_writer_device_id": sess["active_writer_device_id"],
                "generation_epoch": sess["generation_epoch"],
                "fps": 0,
                "updated_at_ms": now_ms,
            }
            await state.save_devices_state_async()
            return {"type": "stream.status", "ok": True, **dict(sess), "host_device_id": host_id, "canonical_host_device_id": sess_host_id}

    if mtype == "stream.stop":
        viewer_id = src_id
        is_takeover = bool(msg.get("takeover", False))
        host_lock = state._stream_host_locks.setdefault(sess_host_id, asyncio.Lock())
        async with host_lock:
            if is_takeover:
                if not (
                    host_id in allowed_src_ids
                    or sess_host_id in allowed_src_ids
                    or src_id in (host_id, sess_host_id, sess["active_writer_device_id"])
                    or sess["active_writer_device_id"] in allowed_src_ids
                ):
                    return {"type": "stream.status", "ok": False, "error_code": "ERR_TAKEOVER_UNAUTHORIZED"}
                sess["generation_epoch"] = int(sess["generation_epoch"]) + 1
                sess["active_writer_device_id"] = None
            was_viewer = False
            for alias_id in list(sess["viewers"]):
                if alias_id == viewer_id or alias_id in allowed_src_ids:
                    sess["viewers"].remove(alias_id)
                    was_viewer = True
                    state.fleet_connections.pop(f"conn:{alias_id}->{sess_host_id}:mirror", None)
            if sess["active_writer_device_id"] == viewer_id or sess["active_writer_device_id"] in allowed_src_ids:
                sess["active_writer_device_id"] = None
            if not sess["viewers"]:
                sess["state"] = "IDLE_LINK_REST"
                sess["target_fps"] = 0
                _prune_dead_stream_session_locked(state, sess_host_id)
            sess["updated_at_ms"] = now_ms
            state.fleet_connections.pop(f"conn:{viewer_id}->{sess_host_id}:mirror", None)
            await state.save_devices_state_async()
            target_w = state.resolve_writer_for_device(sess_host_id) or state.resolve_writer_for_device(host_id)
            if (was_viewer or is_takeover) and target_w is not None and target_w is not sender_writer:
                fwd_stop = {**msg, "src_device_id": viewer_id, "viewer_device_id": viewer_id, "dst_device_id": host_id}
                fwd_stop.pop("src_nickname", None)
                fwd_stop.pop("src_subslot_device_id", None)
                fwd_stop.pop("subslot_device_id", None)
                await _safe_send_ws_json(state, target_w, fwd_stop)
            return {"type": "stream.status", "ok": True, **dict(sess)}

    if mtype == "stream.input":
        sender_id = src_id
        if dst_id and dst_id != host_id:
            return {
                "type": "stream.status",
                "ok": False,
                "error_code": "ERR_STREAM_HOST_DST_MISMATCH",
                "error": f"stream.input dst_device_id {dst_id!r} must match host_device_id {host_id!r}",
            }
        ok_lease, err_code, err_msg = _verify_stream_lease_if_sealed(
            state,
            msg,
            now_ms,
            host_id=host_id,
            preverified_env_v3=preverified_env_v3,
            expected_cmd=mtype,
            preverified_peer_cert=preverified_peer_cert,
            caller_device_id=resolved_src,
        )
        if not ok_lease:
            return {"type": "stream.status", "ok": False, "error_code": err_code, "error": err_msg}
        if sess["active_writer_device_id"] is None or (
            sess["active_writer_device_id"] != sender_id and sess["active_writer_device_id"] not in allowed_src_ids
        ):
            return {
                "type": "stream.status",
                "ok": False,
                "error_code": "ERR_NOT_ACTIVE_CONTROL_WRITER",
                "active_writer_device_id": sess["active_writer_device_id"],
                "generation_epoch": sess["generation_epoch"],
            }
        ev_epoch = msg.get("generation_epoch")
        if isinstance(ev_epoch, bool) or not isinstance(ev_epoch, int) or ev_epoch != sess["generation_epoch"]:
            return {
                "type": "stream.status",
                "ok": False,
                "error_code": "USER_TAKEOVER_EPOCH_REVOKED",
                "generation_epoch": sess["generation_epoch"],
            }
        target_w = state.resolve_writer_for_device(sess_host_id) or state.resolve_writer_for_device(host_id)
        if target_w is None:
            return {
                "type": "stream.status",
                "ok": False,
                "error_code": "ERR_TARGET_OFFLINE",
                "error": f"Target stream host {host_id!r} is offline",
                "routed": False,
                "target_fps": 0,
                "src_device_id": sender_id,
                "dst_device_id": host_id,
                "generation_epoch": sess["generation_epoch"],
            }
        routed = False
        if target_w is not sender_writer:
            fwd_in = {**msg, "src_device_id": sender_id, "sender_device_id": sender_id, "dst_device_id": host_id, "host_device_id": host_id}
            fwd_in.pop("src_nickname", None)
            fwd_in.pop("src_subslot_device_id", None)
            fwd_in.pop("subslot_device_id", None)
            routed = await _safe_send_ws_json(state, target_w, fwd_in)
            if not routed:
                return {
                    "type": "stream.status",
                    "ok": False,
                    "error_code": "ERR_TARGET_OFFLINE",
                    "error": f"Failed to deliver stream.input to host {host_id!r}",
                    "routed": False,
                    "target_fps": 0,
                    "src_device_id": sender_id,
                    "dst_device_id": host_id,
                    "generation_epoch": sess["generation_epoch"],
                }
        return {
            "type": "stream.status",
            "ok": True,
            "routed": routed,
            "src_device_id": sender_id,
            "dst_device_id": host_id,
            "generation_epoch": sess["generation_epoch"],
        }

    if mtype == "stream.frame":
        # Only the authenticated host_device_id (or its server-authoritative alias) may emit stream.frame.
        if src_id != host_id and host_id not in allowed_src_ids and sess_host_id not in allowed_src_ids:
            return {
                "type": "stream.status",
                "ok": False,
                "error_code": "ERR_NOT_STREAM_HOST",
                "error": f"Only authenticated host {host_id!r} may emit stream.frame (got {src_id!r})",
            }
        eff_frame_src = host_id
        flag_sec = bool(msg.get("flag_secure", False))
        viewer_vis = bool(msg.get("viewer_visible", True))
        if flag_sec:
            sess["state"] = "SECURE_SURFACE_PROTECTED"
            sess["target_fps"] = 0
        elif not sess["viewers"] or not viewer_vis:
            sess["state"] = "IDLE_LINK_REST"
            sess["target_fps"] = 0
        else:
            # Clear sticky SECURE_SURFACE_PROTECTED once host reports flag_secure=False with visible viewers.
            sess["state"] = "STREAMING_ZERO_BFRAME"
            sess["target_fps"] = int(sess.get("requested_fps") or 30)
        sess["updated_at_ms"] = now_ms
        routed_to: list[str] = []
        recipients = [dst_id] if (dst_id and dst_id in sess["viewers"]) else list(sess["viewers"])
        for rid in recipients:
            tw = state.resolve_writer_for_device(rid)
            if tw is not None and tw is not sender_writer:
                if await _safe_send_ws_json(
                    state,
                    tw,
                    {**msg, "src_device_id": eff_frame_src, "host_device_id": eff_frame_src, "dst_device_id": rid},
                ):
                    routed_to.append(rid)
        return {
            "type": "stream.status",
            "ok": True,
            "routed_to": routed_to,
            "state": sess["state"],
            "target_fps": sess["target_fps"],
            "generation_epoch": sess["generation_epoch"],
        }

    # stream.status (supports takeover epoch bump notification, host epoch sync, and host->viewer status forwarding)
    is_host_sender = src_id == host_id or host_id in allowed_src_ids or sess_host_id in allowed_src_ids
    payload_obj = msg.get("payload") if isinstance(msg.get("payload"), dict) else None
    host_lock = state._stream_host_locks.setdefault(sess_host_id, asyncio.Lock())
    async with host_lock:
        if bool(msg.get("takeover", False)):
            if not (
                host_id in allowed_src_ids
                or sess_host_id in allowed_src_ids
                or src_id in (host_id, sess_host_id, sess["active_writer_device_id"])
                or sess["active_writer_device_id"] in allowed_src_ids
            ):
                return {"type": "stream.status", "ok": False, "error_code": "ERR_TAKEOVER_UNAUTHORIZED"}
            sess["generation_epoch"] = int(sess["generation_epoch"]) + 1
            sess["active_writer_device_id"] = None
            sess["updated_at_ms"] = now_ms

        if is_host_sender:
            raw_host_epoch = msg.get("generation_epoch")
            if raw_host_epoch is None and payload_obj is not None:
                raw_host_epoch = payload_obj.get("generation_epoch")
            if isinstance(raw_host_epoch, int) and not isinstance(raw_host_epoch, bool) and raw_host_epoch > 0:
                sess["generation_epoch"] = max(int(sess["generation_epoch"]), int(raw_host_epoch))

            host_ok: bool | None = None
            if isinstance(msg.get("ok"), bool):
                host_ok = msg["ok"]
            elif payload_obj is not None and isinstance(payload_obj.get("ok"), bool):
                host_ok = payload_obj["ok"]

            pre_viewers = list(sess["viewers"])
            pre_writer = sess["active_writer_device_id"]
            targeted_non_viewer = bool(
                dst_id and dst_id != host_id and dst_id not in pre_viewers and dst_id != pre_writer
            )
            status_cmd = str(
                msg.get("cmd") or (payload_obj.get("cmd") if payload_obj is not None else "") or ""
            ).strip().lower()
            status_state = str(
                msg.get("state") or (payload_obj.get("state") if payload_obj is not None else "") or ""
            ).strip()
            is_input_cmd_status = status_cmd == "stream.input"
            is_stop_or_idle_status = status_cmd == "stream.stop" or status_state == "IDLE_LINK_REST"

            if host_ok is False and not targeted_non_viewer and not is_input_cmd_status:
                if dst_id and dst_id != host_id:
                    if dst_id in sess["viewers"]:
                        sess["viewers"].remove(dst_id)
                    if sess["active_writer_device_id"] == dst_id:
                        sess["active_writer_device_id"] = None
                    state.fleet_connections.pop(f"conn:{dst_id}->{sess_host_id}:mirror", None)
                    if not sess["viewers"]:
                        sess["state"] = "ERROR"
                        sess["target_fps"] = 0
                else:
                    sess["state"] = "ERROR"
                    sess["target_fps"] = 0
                    sess["active_writer_device_id"] = None
                    for vid in list(sess["viewers"]):
                        state.fleet_connections.pop(f"conn:{vid}->{sess_host_id}:mirror", None)
                    sess["viewers"].clear()
                sess["updated_at_ms"] = now_ms
                await state.save_devices_state_async()
            elif host_ok is True and not targeted_non_viewer and not is_input_cmd_status and not bool(msg.get("takeover", False)):
                if bool(msg.get("flag_secure", False)) or (payload_obj is not None and bool(payload_obj.get("flag_secure", False))):
                    sess["state"] = "SECURE_SURFACE_PROTECTED"
                    sess["target_fps"] = 0
                elif is_stop_or_idle_status:
                    if not sess["viewers"]:
                        sess["state"] = "IDLE_LINK_REST"
                        sess["target_fps"] = 0
                elif sess["viewers"]:
                    raw_req_fps = sess.get("requested_fps")
                    req_fps_val = 30 if raw_req_fps is None else int(raw_req_fps)
                    raw_tfps = msg.get("target_fps")
                    if raw_tfps is None and payload_obj is not None:
                        raw_tfps = payload_obj.get("target_fps")
                    if req_fps_val == 0:
                        eff_fps = 0
                    elif isinstance(raw_tfps, int) and not isinstance(raw_tfps, bool) and raw_tfps > 0:
                        eff_fps = min(raw_tfps, req_fps_val)
                    else:
                        eff_fps = req_fps_val
                    sess["state"] = "STREAMING_ZERO_BFRAME" if eff_fps > 0 else "IDLE_LINK_REST"
                    sess["target_fps"] = eff_fps
                    for vid in sess["viewers"]:
                        conn = state.fleet_connections.get(f"conn:{vid}->{sess_host_id}:mirror")
                        if isinstance(conn, dict):
                            conn["state"] = sess["state"]
                            conn["fps"] = sess["target_fps"]
                            conn["generation_epoch"] = sess["generation_epoch"]
                            conn["updated_at_ms"] = now_ms
                sess["updated_at_ms"] = now_ms

            recipients: list[str] = []
            if not targeted_non_viewer:
                if dst_id and dst_id != host_id and (dst_id in pre_viewers or dst_id == pre_writer):
                    recipients = [dst_id]
                elif host_ok is False and not dst_id and not is_input_cmd_status and pre_viewers:
                    recipients = pre_viewers
            for rid in recipients:
                tw = state.resolve_writer_for_device(rid)
                if tw is not None and tw is not sender_writer:
                    fwd_status = {
                        **msg,
                        "type": "stream.status",
                        "src_device_id": host_id,
                        "host_device_id": host_id,
                        "dst_device_id": rid,
                        "generation_epoch": sess["generation_epoch"],
                    }
                    if host_ok is False and not is_input_cmd_status:
                        fwd_status["ok"] = False
                        fwd_status["state"] = "ERROR"
                        fwd_status["target_fps"] = 0
                    fwd_status.pop("src_nickname", None)
                    fwd_status.pop("src_subslot_device_id", None)
                    fwd_status.pop("subslot_device_id", None)
                    await _safe_send_ws_json(state, tw, fwd_status)
        return {"type": "stream.status", "ok": True, **dict(sess)}


async def _handle_devices_pair(
    state: RelayState,
    body: dict[str, Any],
    writer: asyncio.StreamWriter,
) -> None:
    raw_slot = str(body.get("slot") or "").strip().lower()
    raw_plat = str(body.get("platform") or "").strip().lower()
    if not raw_slot:
        raw_slot = "mobile" if raw_plat in VALID_MOBILE_PLATFORMS else "desktop"
    if raw_slot not in VALID_DEVICE_SLOTS:
        await _send_http_json(writer, 400, "Bad Request", {"ok": False, "error": f"Invalid slot {raw_slot!r}"})
        return
    if not raw_plat:
        raw_plat = "android" if raw_slot == "mobile" else "linux"
    valid_plats = VALID_MOBILE_PLATFORMS if raw_slot == "mobile" else VALID_DESKTOP_PLATFORMS
    if raw_plat not in valid_plats:
        await _send_http_json(writer, 400, "Bad Request", {"ok": False, "error": f"Invalid platform {raw_plat!r} for slot {raw_slot!r}"})
        return
    nick = str(body.get("nickname") or "").strip().lower()
    if not DEVICE_NICKNAME_RE.fullmatch(nick):
        await _send_http_json(writer, 400, "Bad Request", {"ok": False, "error": "Invalid nickname: must match ^[a-z0-9][a-z0-9_-]{1,23}$"})
        return
    if _is_forbidden_personal_nickname(nick):
        await _send_http_json(writer, 400, "Bad Request", {"ok": False, "error_code": "ERR_FORBIDDEN_PERSONAL_DEVICE_NICKNAME", "error": "Personal device nickname forbidden"})
        return
    spki = str(body.get("spki_sha256") or "").strip().lower()
    if not _HEX64_RE.fullmatch(spki):
        await _send_http_json(writer, 400, "Bad Request", {"ok": False, "error_code": "ERR_INVALID_SPKI_PIN", "error": "spki_sha256 (64 lowercase hex chars) is required"})
        return
    did = str(body.get("device_id") or "").strip()
    if did:
        if not _WS_DEVICE_ID_RE.fullmatch(did):
            await _send_http_json(writer, 400, "Bad Request", {"ok": False, "error_code": "ERR_INVALID_DEVICE_ID", "error": "Invalid device_id format"})
            return
    else:
        did = f"dev-{raw_plat}-{spki[:12]}"

    now_ms = state.now_ms()
    async with state.write_lock:
        if did in state.fleet_peers:
            rot_proof = body.get("rotation_proof")
            existing_spki = str(state.fleet_peers[did].get("spki_sha256") or "").strip().lower()
            ok_rot, rot_code, rot_err = _verify_owner_signed_fleet_proof(
                state,
                rot_proof,
                expected_action="rotate",
                expected_fields={
                    "device_id": did,
                    "previous_spki_sha256": existing_spki,
                    "target_spki_sha256": spki,
                },
                now_ms=now_ms,
            )
            if not ok_rot:
                await _send_http_json(
                    writer,
                    409,
                    "Conflict",
                    {"ok": False, "error_code": "ERR_DEVICE_ID_EXISTS", "error": f"device_id '{did}' already paired ({rot_code}: {rot_err})"},
                )
                return
        else:
            if len(state.fleet_peers) >= MAX_FLEET_PEERS:
                await _send_http_json(writer, 429, "Too Many Requests", {"ok": False, "error_code": "ERR_FLEET_PEER_LIMIT_EXCEEDED", "error": f"Maximum {MAX_FLEET_PEERS} paired peers reached"})
                return
            ok_lease, lease_code, lease_err = _verify_owner_signed_fleet_proof(
                state,
                body.get("enrollment_lease"),
                expected_action="pair",
                expected_fields={
                    "device_id": did,
                    "nickname": nick,
                    "platform": raw_plat,
                    "target_spki_sha256": spki,
                },
                now_ms=now_ms,
            )
            if not ok_lease:
                status_c = 409 if lease_code == "ERR_ENROLLMENT_NONCE_REPLAY" else 403
                await _send_http_json(writer, status_c, "Conflict" if status_c == 409 else "Forbidden", {"ok": False, "error_code": lease_code, "error": lease_err})
                return

        for existing_id, existing_peer in state.fleet_peers.items():
            if existing_id != did and existing_peer.get("nickname") == nick:
                await _send_http_json(writer, 409, "Conflict", {"ok": False, "error": f"Nickname '{nick}' already paired to {existing_id}"})
                return
        caps = (
            [str(c)[:64] for c in body["capabilities"] if str(c).strip()][:32]
            if isinstance(body.get("capabilities"), list)
            else list(DEFAULT_MOBILE_CAPABILITIES if raw_slot == "mobile" else DEFAULT_DESKTOP_CAPABILITIES)
        )
        form_factor = str(body.get("form_factor") or ("desktop" if raw_slot == "desktop" else "mobile")).strip().lower()
        if form_factor not in ("mobile", "tablet", "desktop"):
            form_factor = "desktop" if raw_slot == "desktop" else "mobile"
        peer = {
            "device_id": did,
            "slot": raw_slot,
            "nickname": nick,
            "platform": raw_plat,
            "form_factor": form_factor,
            "spki_sha256": spki,
            "capabilities": caps,
            "transport": str(body.get("transport") or "relay_wss_e2ee")[:32],
            "paired": True,
            "last_seen_ms": now_ms,
            "disconnected_by_user": False,
        }
        state.fleet_peers[did] = peer
        if raw_slot == "desktop" and not state.devices["desktop"].get("enrolled"):
            state.devices["desktop"].update({
                "enrolled": True,
                "nickname": nick,
                "platform": raw_plat,
                "device_id": did,
                "capabilities": caps,
                "last_seen_ms": now_ms,
                "disconnected_by_user": False,
            })
    await state.save_devices_state_async()
    await _send_http_json(writer, 200, "OK", {
        "ok": True,
        "peer": dict(peer),
        "server_time_ms": now_ms,
        "devices": state.snapshot_devices(now_ms=now_ms),
        "fleet": state.snapshot_fleet(now_ms=now_ms),
    })


async def _handle_devices_unpair(
    state: RelayState,
    body: dict[str, Any],
    writer: asyncio.StreamWriter,
) -> None:
    target_id = str(body.get("device_id") or "").strip()
    target_nick = str(body.get("nickname") or "").strip().lower()
    now_ms = state.now_ms()
    async with state.write_lock:
        if not target_id and target_nick:
            for pid, peer in state.fleet_peers.items():
                if peer.get("nickname") == target_nick:
                    target_id = pid
                    break
        if not target_id or target_id not in state.fleet_peers:
            await _send_http_json(writer, 404, "Not Found", {"ok": False, "error": "Paired peer not found"})
            return
        ok_proof, proof_code, proof_err = _verify_owner_signed_fleet_proof(
            state,
            body.get("owner_proof"),
            expected_action="unpair",
            expected_fields={"target_device_id": target_id},
            now_ms=now_ms,
        )
        if not ok_proof:
            status_c = 409 if proof_code == "ERR_ENROLLMENT_NONCE_REPLAY" else 403
            await _send_http_json(writer, status_c, "Conflict" if status_c == 409 else "Forbidden", {"ok": False, "error_code": proof_code, "error": proof_err})
            return
        removed = state.fleet_peers.pop(target_id)
        w = state.fleet_writers.pop(target_id, None)
        state.fleet_writer_identities.pop(target_id, None)
        if w is not None:
            try:
                w.close()
            except Exception:
                pass
        for cid in [k for k, c in list(state.fleet_connections.items()) if target_id in (c.get("src_device_id"), c.get("dst_device_id"))]:
            state.fleet_connections.pop(cid, None)
        state.stream_sessions.pop(target_id, None)
        state._stream_host_locks.pop(target_id, None)
        if removed.get("slot") == "desktop" and state.devices["desktop"].get("device_id") == target_id:
            state.devices["desktop"]["enrolled"] = False
            state.devices["desktop"]["device_id"] = ""
    await state.save_devices_state_async()
    await _send_http_json(writer, 200, "OK", {
        "ok": True,
        "unpaired_device_id": target_id,
        "server_time_ms": now_ms,
        "devices": state.snapshot_devices(now_ms=now_ms),
        "fleet": state.snapshot_fleet(now_ms=now_ms),
    })


async def _handle_devices_connections(
    state: RelayState,
    body: dict[str, Any],
    writer: asyncio.StreamWriter,
) -> None:
    action = str(body.get("action") or "list").strip().lower()
    now_ms = state.now_ms()
    if action == "list":
        await _send_http_json(writer, 200, "OK", {
            "ok": True,
            "server_time_ms": now_ms,
            "connections": [dict(state.fleet_connections[k]) for k in sorted(state.fleet_connections.keys())],
            "fleet": state.snapshot_fleet(now_ms=now_ms),
        })
        return
    if action in ("open", "update"):
        src_id = str(body.get("src_device_id") or "").strip()
        dst_id = str(body.get("dst_device_id") or "").strip()
        if (
            not src_id
            or not dst_id
            or src_id == dst_id
            or not _WS_DEVICE_ID_RE.fullmatch(src_id)
            or not _WS_DEVICE_ID_RE.fullmatch(dst_id)
        ):
            await _send_http_json(writer, 400, "Bad Request", {"ok": False, "error": "Distinct valid src_device_id and dst_device_id required"})
            return
        known_peers = set(state.fleet_peers.keys())
        for s_rec in state.devices.values():
            if s_rec.get("enrolled") and s_rec.get("device_id"):
                known_peers.add(str(s_rec["device_id"]))
        if src_id not in known_peers or dst_id not in known_peers:
            await _send_http_json(writer, 404, "Not Found", {"ok": False, "error_code": "ERR_PEER_NOT_FOUND", "error": "Both src_device_id and dst_device_id must be paired fleet peers"})
            return
        kind = str(body.get("kind") or "control").strip().lower()
        if kind not in _VALID_CONN_KINDS:
            await _send_http_json(writer, 400, "Bad Request", {"ok": False, "error": f"Invalid connection kind {kind!r}"})
            return
        transport = str(body.get("transport") or "relay_wss_e2ee").strip()
        conn_state = str(body.get("state") or "active").strip()
        if not _SAFE_CONN_TOKEN_RE.fullmatch(transport) or not _SAFE_CONN_TOKEN_RE.fullmatch(conn_state):
            await _send_http_json(writer, 400, "Bad Request", {"ok": False, "error": "Invalid transport or state token"})
            return
        raw_epoch = body.get("generation_epoch", 1)
        raw_fps = body.get("fps", 0)
        raw_lat = body.get("latency_ms", 0)
        if (
            isinstance(raw_epoch, bool)
            or not isinstance(raw_epoch, int)
            or raw_epoch < 1
            or isinstance(raw_fps, bool)
            or not isinstance(raw_fps, int)
            or raw_fps not in (0, 30, 60, 90, 120)
            or isinstance(raw_lat, bool)
            or not isinstance(raw_lat, int)
            or not (0 <= raw_lat <= 60_000)
        ):
            await _send_http_json(writer, 400, "Bad Request", {"ok": False, "error": "generation_epoch (>=1), fps (0|30|60|90|120), and latency_ms (0..60000) must be strict integers"})
            return
        cid = str(body.get("connection_id") or f"conn:{src_id}->{dst_id}:{kind}").strip()
        if len(cid) > 256 or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in cid):
            await _send_http_json(writer, 400, "Bad Request", {"ok": False, "error": "Invalid connection_id"})
            return
        async with state.write_lock:
            if cid not in state.fleet_connections and len(state.fleet_connections) >= MAX_FLEET_CONNECTIONS:
                await _send_http_json(writer, 429, "Too Many Requests", {"ok": False, "error_code": "ERR_FLEET_CONNECTION_LIMIT_EXCEEDED", "error": f"Maximum {MAX_FLEET_CONNECTIONS} connections reached"})
                return
            rec = {
                "connection_id": cid,
                "src_device_id": src_id,
                "dst_device_id": dst_id,
                "kind": kind,
                "transport": transport,
                "state": conn_state,
                "generation_epoch": raw_epoch,
                "fps": raw_fps,
                "latency_ms": raw_lat,
                "updated_at_ms": now_ms,
            }
            state.fleet_connections[cid] = rec
        await state.save_devices_state_async()
        await _send_http_json(writer, 200, "OK", {
            "ok": True,
            "connection": dict(rec),
            "connections": [dict(state.fleet_connections[k]) for k in sorted(state.fleet_connections.keys())],
            "fleet": state.snapshot_fleet(now_ms=now_ms),
        })
        return
    if action == "close":
        cid = str(body.get("connection_id") or "").strip()
        async with state.write_lock:
            removed = state.fleet_connections.pop(cid, None)
        await state.save_devices_state_async()
        await _send_http_json(writer, 200, "OK", {
            "ok": True,
            "closed": removed is not None,
            "connection_id": cid,
            "connections": [dict(state.fleet_connections[k]) for k in sorted(state.fleet_connections.keys())],
            "fleet": state.snapshot_fleet(now_ms=now_ms),
        })
        return
    await _send_http_json(writer, 400, "Bad Request", {"ok": False, "error": f"Invalid connections action {action!r}"})


async def _handle_devices_heartbeat(
    state: RelayState,
    body: dict[str, Any],
    writer: asyncio.StreamWriter,
) -> None:
    req_dev_id = str(body.get("device_id") or "").strip()
    if req_dev_id and req_dev_id in state.fleet_peers:
        if "reconnect" in body and not isinstance(body["reconnect"], bool):
            await _send_http_json(writer, 400, "Bad Request", {"ok": False, "error": "Invalid reconnect flag"})
            return
        peer = state.fleet_peers[req_dev_id]
        reconnect = bool(body.get("reconnect", False))
        now_ms = state.now_ms()
        if peer.get("disconnected_by_user", False) and not reconnect:
            await _send_http_json(writer, 200, "OK", {
                "ok": True,
                "device_id": req_dev_id,
                "slot": peer.get("slot", "desktop"),
                "online": False,
                "disconnected_by_user": True,
                "nickname": peer.get("nickname", ""),
                "server_time_ms": now_ms,
            })
            return
        peer["last_seen_ms"] = now_ms
        peer["disconnected_by_user"] = False
        hb_app_ver = _sanitize_app_version(body.get("app_version"))
        hb_app_vcode = _sanitize_app_version_code(body.get("app_version_code"))
        if hb_app_ver is not None:
            peer["app_version"] = hb_app_ver
        if hb_app_vcode is not None:
            peer["app_version_code"] = hb_app_vcode
        if isinstance(body.get("transport"), str) and _SAFE_CONN_TOKEN_RE.fullmatch(body["transport"].strip()):
            peer["transport"] = body["transport"].strip()
        peer_slot = str(peer.get("slot") or "desktop")
        slot_dev_id = str(state.devices[peer_slot].get("device_id") or "").strip() if peer_slot in state.devices else ""
        if peer_slot in state.devices and (
            slot_dev_id == req_dev_id
            or (
                not slot_dev_id
                and state.devices[peer_slot].get("nickname")
                and str(state.devices[peer_slot].get("nickname") or "").strip().lower()
                == str(peer.get("nickname") or "").strip().lower()
            )
        ):
            state.devices[peer_slot]["last_seen_ms"] = now_ms
            state.devices[peer_slot]["disconnected_by_user"] = False
            if hb_app_ver is not None:
                state.devices[peer_slot]["app_version"] = hb_app_ver
            if hb_app_vcode is not None:
                state.devices[peer_slot]["app_version_code"] = hb_app_vcode
        await state.save_devices_state_async()
        await _send_http_json(writer, 200, "OK", {
            "ok": True,
            "device_id": req_dev_id,
            "slot": peer_slot,
            "online": True,
            "disconnected_by_user": False,
            "nickname": peer.get("nickname", ""),
            "server_time_ms": now_ms,
        })
        return

    slot = await _validate_slot_or_400(body, writer, default="desktop")
    if slot is None:
        return

    rec = state.devices[slot]
    if "reconnect" in body and not isinstance(body["reconnect"], bool):
        await _send_http_json(
            writer,
            400,
            "Bad Request",
            {"ok": False, "error": "Invalid reconnect flag"},
        )
        return
    reconnect = bool(body.get("reconnect", False))
    now_ms = state.now_ms()

    if rec.get("disconnected_by_user", False) and not reconnect:
        curr_nick = str(rec.get("nickname") or body.get("nickname") or ("phone" if slot == "mobile" else "desktop")).strip()
        await _send_http_json(
            writer,
            200,
            "OK",
            {
                "ok": True,
                "slot": slot,
                "online": False,
                "disconnected_by_user": True,
                "nickname": curr_nick,
                "server_time_ms": now_ms,
            },
        )
        return

    san_profile = _sanitize_device_profile(body.get("device_profile"), slot)
    san_subslot = _sanitize_subslot_device_id(body.get("subslot_device_id"))
    san_wda_days = _sanitize_wda_cert_days_remaining(body.get("wda_cert_days_remaining"))
    if slot == "desktop":
        plat = str(body.get("platform") or rec.get("platform") or "linux").strip().lower()
        if plat not in VALID_DESKTOP_PLATFORMS:
            await _send_http_json(
                writer,
                400,
                "Bad Request",
                {"ok": False, "error": f"Invalid desktop platform {plat!r}; expected linux, windows, or macos."},
            )
            return
    else:
        raw_mob_plat = str(body.get("platform") or "").strip().lower()
        if raw_mob_plat in VALID_MOBILE_PLATFORMS:
            plat = raw_mob_plat
        elif not raw_mob_plat and san_profile is not None:
            plat = san_profile.split("-", 1)[1]
        else:
            plat = rec["platform"] if rec.get("platform") in VALID_MOBILE_PLATFORMS else "android"

    incoming_nick = str(body.get("nickname") or "").strip()
    try:
        override = _opt_strict_bool(body, "nickname_override", False)
    except ValueError as exc:
        await _send_http_json(writer, 400, "Bad Request", {"ok": False, "error": str(exc)})
        return
    other_slot = "desktop" if slot == "mobile" else "mobile"
    other_rec = state.devices[other_slot]
    other_nick = str(other_rec.get("nickname") or "") if other_rec.get("enrolled") else ""

    if rec.get("enrolled") and rec.get("renamed_on_server") and rec.get("nickname") and not override:
        auth_nick = str(rec["nickname"])
    else:
        cand = incoming_nick or str(rec.get("nickname") or ("phone" if slot == "mobile" else "desktop"))
        if not DEVICE_NICKNAME_RE.fullmatch(cand):
            await _send_http_json(
                writer,
                400,
                "Bad Request",
                {"ok": False, "error": "Nickname must match ^[a-z0-9][a-z0-9_-]{1,23}$"},
            )
            return
        if other_nick and cand == other_nick:
            await _send_http_json(
                writer,
                409,
                "Conflict",
                {"ok": False, "error": f"Nickname '{cand}' is already used by {other_slot} device."},
            )
            return
        auth_nick = cand
    sanitized_readiness: Any = None
    has_readiness = isinstance(body.get("readiness"), dict)
    if has_readiness:
        sanitized_readiness = _sanitize_readiness(body["readiness"])
        if len(json.dumps(sanitized_readiness, allow_nan=False).encode("utf-8")) > 16384:
            await _send_http_json(
                writer,
                400,
                "Bad Request",
                {"ok": False, "error": "readiness payload exceeds 16 KiB limit"},
            )
            return

    if override:
        rec["renamed_on_server"] = False
    rec["enrolled"] = True
    rec["nickname"] = auth_nick
    rec["platform"] = plat
    rec["last_seen_ms"] = now_ms
    rec["disconnected_by_user"] = False
    if san_profile is not None and san_profile == f"{slot}-{plat}":
        rec["device_profile"] = san_profile
    elif rec.get("device_profile") != f"{slot}-{plat}":
        rec.pop("device_profile", None)
    if san_subslot is not None:
        rec["subslot_device_id"] = san_subslot
    if san_wda_days is not None:
        rec["wda_cert_days_remaining"] = san_wda_days
    if body.get("device_id") is not None:
        rec["device_id"] = str(body.get("device_id") or "")[:128]
    hb_slot_app_ver = _sanitize_app_version(body.get("app_version"))
    hb_slot_app_vcode = _sanitize_app_version_code(body.get("app_version_code"))
    if hb_slot_app_ver is not None:
        rec["app_version"] = hb_slot_app_ver
    if hb_slot_app_vcode is not None:
        rec["app_version_code"] = hb_slot_app_vcode
    if isinstance(body.get("capabilities"), list):
        rec["capabilities"] = [str(c)[:64] for c in body["capabilities"] if str(c).strip()][:32]
    elif not rec["capabilities"]:
        rec["capabilities"] = list(
            DEFAULT_MOBILE_CAPABILITIES if slot == "mobile" else DEFAULT_DESKTOP_CAPABILITIES
        )
    if has_readiness:
        rec["readiness"] = sanitized_readiness
    if hb_slot_app_ver is not None or hb_slot_app_vcode is not None:
        sync_did = str(rec.get("device_id") or "").strip()
        if sync_did and sync_did in state.fleet_peers:
            if hb_slot_app_ver is not None:
                state.fleet_peers[sync_did]["app_version"] = hb_slot_app_ver
            if hb_slot_app_vcode is not None:
                state.fleet_peers[sync_did]["app_version_code"] = hb_slot_app_vcode

    await state.save_devices_state_async()
    resp_now_ms = state.now_ms()
    online = state.is_mobile_online() if slot == "mobile" else state.is_desktop_online(now_ms=resp_now_ms)
    await _send_http_json(
        writer,
        200,
        "OK",
        {
            "ok": True,
            "slot": slot,
            "online": online,
            "disconnected_by_user": bool(rec.get("disconnected_by_user", False)),
            "nickname": str(rec.get("nickname") or auth_nick),
            "server_time_ms": resp_now_ms,
        },
    )


async def _handle_devices_rename(
    state: RelayState,
    body: dict[str, Any],
    writer: asyncio.StreamWriter,
) -> None:
    req_dev_id = str(body.get("device_id") or "").strip()
    req_target_nick = str(body.get("target_nickname") or "").strip().lower()
    raw_slot_opt = body.get("slot")
    if (req_dev_id or req_target_nick):
        if raw_slot_opt is not None and str(raw_slot_opt).strip().lower() not in VALID_DEVICE_SLOTS:
            await _send_http_json(writer, 400, "Bad Request", {"ok": False, "error": f"Invalid slot {raw_slot_opt!r}"})
            return
        resolved_target = _resolve_fleet_target_record(state, req_dev_id, req_target_nick, raw_slot_opt)
        if resolved_target is None:
            await _send_http_json(
                writer,
                404,
                "Not Found",
                {
                    "ok": False,
                    "error_code": "UNKNOWN_DEVICE_TARGET",
                    "error": f"Unknown device target '{req_dev_id or req_target_nick}'",
                },
            )
            return
        resolved_slot, resolved_nick, resolved_fpid = resolved_target
        if resolved_fpid and resolved_fpid in state.fleet_peers:
            req_dev_id = resolved_fpid
        elif resolved_slot == "mobile":
            req_dev_id = ""
            req_target_nick = resolved_nick
        elif resolved_slot == "desktop":
            raw_nick = body.get("new_nickname") if "new_nickname" in body else body.get("nickname")
            new_nick = str(raw_nick if raw_nick is not None else "").strip().lower()
            if not DEVICE_NICKNAME_RE.fullmatch(new_nick):
                await _send_http_json(writer, 400, "Bad Request", {"ok": False, "error": "Invalid new_nickname: must match ^[a-z0-9][a-z0-9_-]{1,23}$"})
                return
            if _is_forbidden_personal_nickname(new_nick):
                await _send_http_json(writer, 400, "Bad Request", {"ok": False, "error_code": "ERR_FORBIDDEN_PERSONAL_DEVICE_NICKNAME", "error": "Personal device nickname forbidden"})
                return
            old_nick = str(state.devices["desktop"].get("nickname") or "").strip().lower()
            if new_nick != old_nick and (
                new_nick in state.mobile_sessions
                or new_nick in state.mobile_writers
                or (state.devices["mobile"].get("enrolled") and state.primary_mobile_nickname() == new_nick)
                or any(str(p.get("nickname") or "").strip().lower() == new_nick for p in state.fleet_peers.values())
            ):
                await _send_http_json(writer, 409, "Conflict", {"ok": False, "error": f"Nickname '{new_nick}' is already assigned."})
                return
            state.devices["desktop"]["nickname"] = new_nick
            state.devices["desktop"]["renamed_on_server"] = True
            await state.save_devices_state_async()
            _schedule_drive_registry_sync(state)
            if state.desktop_writer is not None:
                try:
                    await _send_ws_frame_locked(
                        state,
                        state.desktop_writer,
                        0x1,
                        json.dumps({"event": "device_renamed", "slot": "desktop", "nickname": new_nick}).encode("utf-8"),
                    )
                except Exception:
                    pass
            now_ms = state.now_ms()
            await _send_http_json(writer, 200, "OK", {
                "ok": True,
                "slot": "desktop",
                "nickname": new_nick,
                "relay_version": RELAY_VERSION,
                "server_time_ms": now_ms,
                "devices": state.snapshot_devices(now_ms=now_ms),
                "named_devices": state.snapshot_named_mobile_devices(now_ms=now_ms),
                "fleet": state.snapshot_fleet(now_ms=now_ms),
            })
            return

    if req_dev_id and req_dev_id in state.fleet_peers:
        raw_nick = body.get("new_nickname") if "new_nickname" in body else body.get("nickname")
        new_nick = str(raw_nick if raw_nick is not None else "").strip().lower()
        if not DEVICE_NICKNAME_RE.fullmatch(new_nick):
            await _send_http_json(writer, 400, "Bad Request", {"ok": False, "error": "Invalid new_nickname: must match ^[a-z0-9][a-z0-9_-]{1,23}$"})
            return
        if _is_forbidden_personal_nickname(new_nick):
            await _send_http_json(writer, 400, "Bad Request", {"ok": False, "error_code": "ERR_FORBIDDEN_PERSONAL_DEVICE_NICKNAME", "error": "Personal device nickname forbidden"})
            return
        peer = state.fleet_peers[req_dev_id]
        old_nick = str(peer.get("nickname") or "").strip().lower()
        slot_name = str(peer.get("slot") or "desktop")
        if new_nick != old_nick:
            for pid, other_peer in state.fleet_peers.items():
                if pid != req_dev_id and str(other_peer.get("nickname") or "").strip().lower() == new_nick:
                    await _send_http_json(writer, 409, "Conflict", {"ok": False, "error": f"Nickname '{new_nick}' is already assigned to {pid}."})
                    return
            desk_rec = state.devices["desktop"]
            if (slot_name != "desktop" or state.devices["desktop"].get("device_id") != req_dev_id) and desk_rec.get("enrolled") and str(desk_rec.get("nickname") or "").strip().lower() == new_nick:
                await _send_http_json(writer, 409, "Conflict", {"ok": False, "error": f"Nickname '{new_nick}' is already assigned to desktop device."})
                return
            if new_nick in state.mobile_sessions or new_nick in state.mobile_writers:
                await _send_http_json(writer, 409, "Conflict", {"ok": False, "error": f"Nickname '{new_nick}' is already assigned to another mobile device."})
                return
            if slot_name != "mobile" and state.devices["mobile"].get("enrolled") and state.primary_mobile_nickname() == new_nick:
                await _send_http_json(writer, 409, "Conflict", {"ok": False, "error": f"Nickname '{new_nick}' is already assigned to primary mobile device."})
                return
        peer["nickname"] = new_nick
        synth_old_did = f"slot:{slot_name}:{old_nick}"
        synth_new_did = f"slot:{slot_name}:{new_nick}"
        effective_dev_id = req_dev_id
        if req_dev_id == synth_old_did and new_nick != old_nick and synth_new_did not in state.fleet_peers:
            state.fleet_peers.pop(synth_old_did, None)
            peer["device_id"] = synth_new_did
            state.fleet_peers[synth_new_did] = peer
            if synth_old_did in state.fleet_writers:
                state.fleet_writers[synth_new_did] = state.fleet_writers.pop(synth_old_did)
            if synth_old_did in state.fleet_writer_identities:
                state.fleet_writer_identities[synth_new_did] = state.fleet_writer_identities.pop(synth_old_did)
            _migrate_peer_did_refs_locked(state, synth_old_did, synth_new_did)
            effective_dev_id = synth_new_did
        if slot_name == "mobile" and old_nick in state.mobile_sessions:
            sess = state.mobile_sessions.pop(old_nick)
            sess["nickname"] = new_nick
            sess["renamed_on_server"] = True
            if str(sess.get("device_id") or "") == synth_old_did and effective_dev_id == synth_new_did:
                sess["device_id"] = synth_new_did
            state.mobile_sessions[new_nick] = sess
            mw = state.mobile_writers.pop(old_nick, None)
            if mw is not None:
                state.mobile_writers[new_nick] = mw
            if old_nick in state._mobile_disconnect_epoch:
                state._mobile_disconnect_epoch[new_nick] = state._mobile_disconnect_epoch.pop(old_nick)
        if state.devices[slot_name].get("device_id") == req_dev_id or (slot_name == "mobile" and old_nick == state.primary_mobile_nickname()):
            state.devices[slot_name]["nickname"] = new_nick
            state.devices[slot_name]["renamed_on_server"] = True
            if state.devices[slot_name].get("device_id") == synth_old_did and effective_dev_id == synth_new_did:
                state.devices[slot_name]["device_id"] = synth_new_did
            if slot_name == "mobile" and isinstance(state.phone_meta, dict):
                state.phone_meta["nickname"] = new_nick
        await state.save_devices_state_async()
        target_w = state.fleet_writers.get(effective_dev_id) or (state.mobile_writers.get(new_nick) if slot_name == "mobile" else None)
        if target_w is not None:
            try:
                await _send_ws_frame_locked(state, target_w, 0x1, json.dumps({"event": "device_renamed", "device_id": effective_dev_id, "slot": slot_name, "nickname": new_nick}).encode("utf-8"))
            except Exception:
                pass
        now_ms = state.now_ms()
        await _send_http_json(writer, 200, "OK", {
            "ok": True,
            "device_id": effective_dev_id,
            "slot": slot_name,
            "nickname": new_nick,
            "relay_version": RELAY_VERSION,
            "server_time_ms": now_ms,
            "devices": state.snapshot_devices(now_ms=now_ms),
            "named_devices": state.snapshot_named_mobile_devices(now_ms=now_ms),
            "fleet": state.snapshot_fleet(now_ms=now_ms),
        })
        return

    req_target_nick = str(body.get("target_nickname") or "").strip().lower()
    if req_target_nick:
        raw_slot = body.get("slot")
        if raw_slot is not None and str(raw_slot).strip().lower() not in VALID_DEVICE_SLOTS:
            await _send_http_json(writer, 400, "Bad Request", {"ok": False, "error": f"Invalid slot {raw_slot!r}"})
            return
        t_slot = str(raw_slot or "mobile").strip().lower()
        if t_slot == "mobile":
            raw_nick = body.get("new_nickname") if "new_nickname" in body else body.get("nickname")
            new_nick = str(raw_nick if raw_nick is not None else "").strip().lower()
            if not DEVICE_NICKNAME_RE.fullmatch(new_nick):
                await _send_http_json(writer, 400, "Bad Request", {"ok": False, "error": "Invalid new_nickname: must match ^[a-z0-9][a-z0-9_-]{1,23}$"})
                return
            if _is_forbidden_personal_nickname(new_nick):
                await _send_http_json(writer, 400, "Bad Request", {"ok": False, "error_code": "ERR_FORBIDDEN_PERSONAL_DEVICE_NICKNAME", "error": "Personal device nickname forbidden"})
                return
            prim_nick = state.primary_mobile_nickname()
            if req_target_nick not in state.mobile_sessions and req_target_nick != prim_nick:
                await _send_http_json(writer, 404, "Not Found", {"ok": False, "error_code": "UNKNOWN_DEVICE_TARGET", "error": f"Unknown mobile device target '{req_target_nick}'"})
                return
            desk_rec = state.devices["desktop"]
            peer_nick_clash = any(
                str(p.get("nickname") or "").strip().lower() == new_nick
                and str(p.get("nickname") or "").strip().lower() != req_target_nick
                for p in state.fleet_peers.values()
            )
            if peer_nick_clash or (desk_rec.get("enrolled") and desk_rec.get("nickname") == new_nick) or (
                new_nick != req_target_nick and (new_nick in state.mobile_sessions or new_nick in state.mobile_writers or (new_nick == prim_nick and state.phone_writer is not None))
            ):
                await _send_http_json(writer, 409, "Conflict", {"ok": False, "error": f"Nickname '{new_nick}' is already assigned."})
                return
            sess = state.mobile_sessions.pop(req_target_nick, None)
            target_w = state.mobile_writers.pop(req_target_nick, None)
            if sess is None:
                sess = state._ensure_mobile_session(new_nick, primary=(req_target_nick == prim_nick))
            sess["nickname"] = new_nick
            sess["renamed_on_server"] = True
            state.mobile_sessions[new_nick] = sess
            if target_w is not None:
                state.mobile_writers[new_nick] = target_w
            if req_target_nick in state._mobile_disconnect_epoch:
                state._mobile_disconnect_epoch[new_nick] = state._mobile_disconnect_epoch.pop(req_target_nick)
            sess_did = str(sess.get("device_id") or "")
            synth_old = f"slot:mobile:{req_target_nick}"
            synth_new = f"slot:mobile:{new_nick}"
            if (
                sess_did == synth_old
                and synth_old in state.fleet_peers
                and new_nick != req_target_nick
                and synth_new not in state.fleet_peers
            ):
                fp = state.fleet_peers.pop(synth_old)
                fp["device_id"] = synth_new
                fp["nickname"] = new_nick
                state.fleet_peers[synth_new] = fp
                if synth_old in state.fleet_writers:
                    state.fleet_writers[synth_new] = state.fleet_writers.pop(synth_old)
                if synth_old in state.fleet_writer_identities:
                    state.fleet_writer_identities[synth_new] = state.fleet_writer_identities.pop(synth_old)
                _migrate_peer_did_refs_locked(state, synth_old, synth_new)
                sess["device_id"] = synth_new
                sess_did = synth_new
            elif sess_did and sess_did in state.fleet_peers:
                state.fleet_peers[sess_did]["nickname"] = new_nick
            if req_target_nick == prim_nick or (target_w is not None and target_w is state.phone_writer):
                state.devices["mobile"]["nickname"] = new_nick
                state.devices["mobile"]["renamed_on_server"] = True
                if state.devices["mobile"].get("device_id") == synth_old and sess_did == synth_new:
                    state.devices["mobile"]["device_id"] = synth_new
                if isinstance(state.phone_meta, dict):
                    state.phone_meta["nickname"] = new_nick
            await state.save_devices_state_async()
            _schedule_drive_registry_sync(state)
            if target_w is not None:
                evt_bytes = json.dumps({
                    "event": "device_renamed",
                    "slot": "mobile",
                    "old_nickname": req_target_nick,
                    "nickname": new_nick,
                    "device_id": sess_did,
                }).encode("utf-8")
                try:
                    await _send_ws_frame_locked(state, target_w, 0x1, evt_bytes)
                except Exception:
                    try:
                        target_w.close()
                    except Exception:
                        pass
            now_ms = state.now_ms()
            await _send_http_json(writer, 200, "OK", {
                "ok": True,
                "slot": "mobile",
                "old_nickname": req_target_nick,
                "nickname": new_nick,
                "device_id": sess_did,
                "relay_version": RELAY_VERSION,
                "server_time_ms": now_ms,
                "devices": state.snapshot_devices(now_ms=now_ms),
                "named_devices": state.snapshot_named_mobile_devices(now_ms=now_ms),
                "fleet": state.snapshot_fleet(now_ms=now_ms),
            })
            return

    slot = await _validate_slot_or_400(body, writer)
    if slot is None:
        return

    raw_nick = body.get("new_nickname") if "new_nickname" in body else body.get("nickname")
    new_nick = str(raw_nick if raw_nick is not None else "").strip()
    if not DEVICE_NICKNAME_RE.fullmatch(new_nick):
        await _send_http_json(
            writer,
            400,
            "Bad Request",
            {"ok": False, "error": "Invalid new_nickname: must match ^[a-z0-9][a-z0-9_-]{1,23}$"},
        )
        return

    other_slot = "desktop" if slot == "mobile" else "mobile"
    other_rec = state.devices[other_slot]
    if other_rec.get("enrolled") and other_rec.get("nickname") == new_nick:
        await _send_http_json(
            writer,
            409,
            "Conflict",
            {"ok": False, "error": f"Nickname '{new_nick}' is already assigned to {other_slot} device."},
        )
        return

    rec = state.devices[slot]
    old_nick = str(rec.get("nickname") or "").strip().lower()
    if new_nick != old_nick:
        if new_nick in state.mobile_sessions or new_nick in state.mobile_writers:
            await _send_http_json(
                writer,
                409,
                "Conflict",
                {"ok": False, "error": f"Nickname '{new_nick}' is already assigned to another mobile device."},
            )
            return
        cur_dev_id = str(rec.get("device_id") or "").strip()
        for pid, peer in state.fleet_peers.items():
            if cur_dev_id and pid == cur_dev_id:
                continue
            if str(peer.get("nickname") or "").strip().lower() == new_nick:
                await _send_http_json(
                    writer,
                    409,
                    "Conflict",
                    {"ok": False, "error": f"Nickname '{new_nick}' is already assigned to peer '{pid}'."},
                )
                return
    rec["nickname"] = new_nick
    rec["renamed_on_server"] = True
    if slot == "mobile":
        if isinstance(state.phone_meta, dict):
            state.phone_meta["nickname"] = new_nick
        if old_nick in state.mobile_sessions and old_nick != new_nick:
            msess = state.mobile_sessions.pop(old_nick)
            msess["nickname"] = new_nick
            msess["renamed_on_server"] = True
            state.mobile_sessions[new_nick] = msess
            mw = state.mobile_writers.pop(old_nick, None)
            if mw is not None:
                state.mobile_writers[new_nick] = mw
            if old_nick in state._mobile_disconnect_epoch:
                state._mobile_disconnect_epoch[new_nick] = state._mobile_disconnect_epoch.pop(old_nick)

    await state.save_devices_state_async()
    _schedule_drive_registry_sync(state)

    if rec.get("nickname") == new_nick:
        evt_bytes = json.dumps({
            "event": "device_renamed",
            "slot": slot,
            "nickname": new_nick,
        }).encode("utf-8")
        seen_writers: set[int] = set()
        for target_w in (state.phone_writer, state.desktop_writer):
            if target_w is None or id(target_w) in seen_writers:
                continue
            seen_writers.add(id(target_w))
            if rec.get("nickname") != new_nick:
                break
            try:
                await _send_ws_frame_locked(state, target_w, 0x1, evt_bytes)
            except Exception:
                try:
                    target_w.close()
                except Exception:
                    pass

    now_ms = state.now_ms()
    await _send_http_json(
        writer,
        200,
        "OK",
        {
            "ok": True,
            "slot": slot,
            "nickname": str(rec.get("nickname") or new_nick),
            "relay_version": RELAY_VERSION,
            "server_time_ms": now_ms,
            "devices": state.snapshot_devices(now_ms=now_ms),
            "named_devices": state.snapshot_named_mobile_devices(now_ms=now_ms),
        },
    )


async def _handle_devices_disconnect(
    state: RelayState,
    body: dict[str, Any],
    writer: asyncio.StreamWriter,
) -> None:
    req_dev_id = str(body.get("device_id") or "").strip()
    req_target_nick = str(body.get("target_nickname") or body.get("nickname") or "").strip().lower()
    raw_slot_opt = body.get("slot")
    if req_dev_id or req_target_nick:
        if raw_slot_opt is not None and str(raw_slot_opt).strip().lower() not in VALID_DEVICE_SLOTS:
            await _send_http_json(writer, 400, "Bad Request", {"ok": False, "error": f"Invalid slot {raw_slot_opt!r}"})
            return
        resolved_target = _resolve_fleet_target_record(state, req_dev_id, req_target_nick, raw_slot_opt)
        if resolved_target is None:
            await _send_http_json(
                writer,
                404,
                "Not Found",
                {
                    "ok": False,
                    "error_code": "UNKNOWN_DEVICE_TARGET",
                    "error": f"Unknown device target '{req_dev_id or req_target_nick}'",
                },
            )
            return
        resolved_slot, resolved_nick, resolved_fpid = resolved_target
        if resolved_fpid and resolved_fpid in state.fleet_peers:
            req_dev_id = resolved_fpid
        elif resolved_slot == "mobile":
            req_dev_id = ""
            req_target_nick = resolved_nick
        elif resolved_slot == "desktop":
            action = str(body.get("action") or "disconnect").strip().lower()
            if action not in ("disconnect", "reconnect"):
                await _send_http_json(writer, 400, "Bad Request", {"ok": False, "error": f"Invalid action {action!r}"})
                return
            state.devices["desktop"]["disconnected_by_user"] = (action == "disconnect")
            tw = None
            if action == "disconnect":
                state._disconnect_epoch["desktop"] += 1
                tw = state.desktop_writer
                state.desktop_writer = None
                if tw is not None:
                    _fail_pending_for_writer(state, tw, "Desktop device disconnected by user")
            await state.save_devices_state_async()
            if tw is not None:
                evt = json.dumps({"event": "remote_disconnect", "slot": "desktop", "nickname": resolved_nick}).encode("utf-8")
                try:
                    await _send_ws_frames_locked(state, tw, [(0x1, evt), (0x8, b"")])
                except Exception:
                    pass
                try:
                    tw.close()
                except Exception:
                    pass
            now_ms = state.now_ms()
            await _send_http_json(writer, 200, "OK", {
                "ok": True,
                "slot": "desktop",
                "nickname": resolved_nick,
                "action": action,
                "disconnected_by_user": bool(state.devices["desktop"]["disconnected_by_user"]),
                "relay_version": RELAY_VERSION,
                "server_time_ms": now_ms,
                "devices": state.snapshot_devices(now_ms=now_ms),
                "named_devices": state.snapshot_named_mobile_devices(now_ms=now_ms),
                "fleet": state.snapshot_fleet(now_ms=now_ms),
            })
            return

    if req_dev_id and req_dev_id in state.fleet_peers:
        action = str(body.get("action") or "disconnect").strip().lower()
        if action not in ("disconnect", "reconnect"):
            await _send_http_json(writer, 400, "Bad Request", {"ok": False, "error": f"Invalid action {action!r}"})
            return
        peer = state.fleet_peers[req_dev_id]
        peer_slot = str(peer.get("slot") or "desktop").strip().lower()
        peer_nick = str(peer.get("nickname") or "").strip().lower()
        peer["disconnected_by_user"] = (action == "disconnect")
        if action == "disconnect":
            tw = state.fleet_writers.pop(req_dev_id, None)
            state.fleet_writer_identities.pop(req_dev_id, None)
            if peer_slot == "mobile":
                if peer_nick:
                    state._mobile_disconnect_epoch[peer_nick] = state._mobile_disconnect_epoch.get(peer_nick, 0) + 1
                    msess = state.mobile_sessions.get(peer_nick)
                    if isinstance(msess, dict):
                        msess["disconnected_by_user"] = True
                        msess["online"] = False
                        msess["bg_display_active"] = False
                        msess["disconnect_epoch"] = state._mobile_disconnect_epoch[peer_nick]
                    mtw = state.mobile_writers.pop(peer_nick, None)
                    if tw is None:
                        tw = mtw
                is_primary_mob_peer = (
                    (tw is not None and tw is state.phone_writer)
                    or (state.devices["mobile"].get("device_id") == req_dev_id)
                    or (peer_nick and peer_nick == state.primary_mobile_nickname() and state.devices["mobile"].get("device_id") in ("", req_dev_id))
                )
                if is_primary_mob_peer:
                    state._disconnect_epoch["mobile"] += 1
                    state.devices["mobile"]["disconnected_by_user"] = True
                    if tw is state.phone_writer or state.devices["mobile"].get("device_id") in ("", req_dev_id):
                        state.phone_writer = None
                        state.phone_meta = None
                        state.bg_display_active = False
                if tw is not None:
                    _fail_pending_for_writer(state, tw, f"Mobile device '{peer_nick or req_dev_id}' disconnected by user")
            elif peer_slot == "desktop":
                is_primary_desk_peer = (
                    (tw is not None and tw is state.desktop_writer)
                    or (state.devices["desktop"].get("device_id") in ("", req_dev_id))
                )
                if is_primary_desk_peer:
                    state._disconnect_epoch["desktop"] += 1
                    state.devices["desktop"]["disconnected_by_user"] = True
                    if tw is state.desktop_writer or state.devices["desktop"].get("device_id") in ("", req_dev_id):
                        state.desktop_writer = None
                if tw is not None:
                    _fail_pending_for_writer(state, tw, f"Desktop device '{peer_nick or req_dev_id}' disconnected by user")
            if tw is not None:
                evt = json.dumps({"event": "remote_disconnect", "device_id": req_dev_id, "slot": peer_slot, **({"nickname": peer_nick} if peer_nick else {})}).encode("utf-8")
                try:
                    await _send_ws_frames_locked(state, tw, [(0x1, evt), (0x8, b"")])
                except Exception:
                    pass
                try:
                    tw.close()
                except Exception:
                    pass
        elif peer_slot == "mobile" and peer_nick in state.mobile_sessions:
            state.mobile_sessions[peer_nick]["disconnected_by_user"] = False
            if peer_nick == state.primary_mobile_nickname() and state.devices["mobile"].get("device_id") in ("", req_dev_id):
                state.devices["mobile"]["disconnected_by_user"] = False
        elif peer_slot == "desktop" and state.devices["desktop"].get("device_id") in ("", req_dev_id):
            state.devices["desktop"]["disconnected_by_user"] = False
        await state.save_devices_state_async()
        now_ms = state.now_ms()
        if peer_slot == "mobile":
            resp_disconnect_epoch = int(
                state._mobile_disconnect_epoch.get(peer_nick, state._disconnect_epoch.get("mobile", 0))
                if peer_nick
                else state._disconnect_epoch.get("mobile", 0)
            )
        else:
            resp_disconnect_epoch = int(state._disconnect_epoch.get(peer_slot, 0))
        await _send_http_json(writer, 200, "OK", {
            "ok": True,
            "device_id": req_dev_id,
            "slot": peer_slot,
            "nickname": peer_nick,
            "action": action,
            "disconnected_by_user": bool(peer["disconnected_by_user"]),
            "disconnect_epoch": resp_disconnect_epoch,
            "relay_version": RELAY_VERSION,
            "server_time_ms": now_ms,
            "devices": state.snapshot_devices(now_ms=now_ms),
            "named_devices": state.snapshot_named_mobile_devices(now_ms=now_ms),
            "fleet": state.snapshot_fleet(now_ms=now_ms),
        })
        return

    req_target_nick = str(body.get("target_nickname") or body.get("nickname") or "").strip().lower()
    if req_target_nick:
        raw_slot = body.get("slot")
        if raw_slot is not None and str(raw_slot).strip().lower() not in VALID_DEVICE_SLOTS:
            await _send_http_json(writer, 400, "Bad Request", {"ok": False, "error": f"Invalid slot {raw_slot!r}"})
            return
        t_slot = str(raw_slot or "mobile").strip().lower()
        if t_slot == "mobile":
            if not DEVICE_NICKNAME_RE.fullmatch(req_target_nick):
                await _send_http_json(writer, 400, "Bad Request", {"ok": False, "error": f"Invalid target_nickname {req_target_nick!r}"})
                return
            action = str(body.get("action") or "disconnect").strip().lower()
            if action not in ("disconnect", "reconnect"):
                await _send_http_json(writer, 400, "Bad Request", {"ok": False, "error": f"Invalid action {action!r}; expected 'disconnect' or 'reconnect'."})
                return
            prim_nick = state.primary_mobile_nickname()
            if req_target_nick not in state.mobile_sessions and req_target_nick != prim_nick:
                await _send_http_json(writer, 404, "Not Found", {"ok": False, "error_code": "UNKNOWN_DEVICE_TARGET", "error": f"Unknown mobile device target '{req_target_nick}'"})
                return
            is_prim_target = (req_target_nick == prim_nick)
            if action == "reconnect":
                msess = state.mobile_sessions.get(req_target_nick)
                if isinstance(msess, dict):
                    msess["disconnected_by_user"] = False
                if is_prim_target:
                    state.devices["mobile"]["disconnected_by_user"] = False
                for pid, peer in state.fleet_peers.items():
                    if peer.get("slot") == "mobile" and peer.get("nickname") == req_target_nick:
                        peer["disconnected_by_user"] = False
                await state.save_devices_state_async()
                _schedule_drive_registry_sync(state)
                now_ms = state.now_ms()
                await _send_http_json(writer, 200, "OK", {
                    "ok": True,
                    "slot": "mobile",
                    "nickname": req_target_nick,
                    "action": "reconnect",
                    "disconnected_by_user": False,
                    "disconnect_epoch": int((msess or {}).get("disconnect_epoch", state._mobile_disconnect_epoch.get(req_target_nick, 0)) or 0),
                    "relay_version": RELAY_VERSION,
                    "server_time_ms": now_ms,
                    "devices": state.snapshot_devices(now_ms=now_ms),
                    "named_devices": state.snapshot_named_mobile_devices(now_ms=now_ms),
                })
                return
            evt_bytes = json.dumps({"event": "remote_disconnect", "slot": "mobile", "nickname": req_target_nick}).encode("utf-8")
            target_w: asyncio.StreamWriter | None = None
            new_epoch = 0
            async with state.write_lock:
                new_epoch = state._mobile_disconnect_epoch.get(req_target_nick, 0) + 1
                state._mobile_disconnect_epoch[req_target_nick] = new_epoch
                msess = state._ensure_mobile_session(req_target_nick, primary=is_prim_target)
                msess["disconnected_by_user"] = True
                msess["online"] = False
                msess["bg_display_active"] = False
                msess["disconnect_epoch"] = new_epoch
                target_w = state.mobile_writers.pop(req_target_nick, None)
                if target_w is not None:
                    for pid in [k for k, v in list(state.fleet_writers.items()) if v is target_w]:
                        state.fleet_writers.pop(pid, None)
                        ident = state.fleet_writer_identities.get(pid)
                        if isinstance(ident, dict) and ident.get("writer") is target_w:
                            state.fleet_writer_identities.pop(pid, None)
                        if pid in state.fleet_peers:
                            state.fleet_peers[pid]["disconnected_by_user"] = True
                    _fail_pending_for_writer(state, target_w, f"Mobile device '{req_target_nick}' disconnected by user")
                _fail_pending_for_slot(state, "mobile", f"Mobile device '{req_target_nick}' disconnected by user", nickname=req_target_nick)
                if is_prim_target or (target_w is not None and target_w is state.phone_writer):
                    state._disconnect_epoch["mobile"] += 1
                    state.devices["mobile"]["disconnected_by_user"] = True
                    if target_w is None:
                        target_w = state.phone_writer
                    state.phone_writer = None
                    state.phone_meta = None
                    state.bg_display_active = False
            await state.save_devices_state_async()
            if target_w is not None:
                try:
                    await _send_ws_frames_locked(state, target_w, [(0x1, evt_bytes), (0x8, b"")])
                except Exception:
                    pass
                try:
                    target_w.close()
                except Exception:
                    pass
            _schedule_drive_registry_sync(state)
            now_ms = state.now_ms()
            await _send_http_json(writer, 200, "OK", {
                "ok": True,
                "slot": "mobile",
                "nickname": req_target_nick,
                "action": "disconnect",
                "disconnected_by_user": True,
                "disconnect_epoch": new_epoch,
                "relay_version": RELAY_VERSION,
                "server_time_ms": now_ms,
                "devices": state.snapshot_devices(now_ms=now_ms),
                "named_devices": state.snapshot_named_mobile_devices(now_ms=now_ms),
            })
            return

    slot = await _validate_slot_or_400(body, writer)
    if slot is None:
        return

    action = str(body.get("action") or "disconnect").strip().lower()
    if action not in ("disconnect", "reconnect"):
        await _send_http_json(
            writer,
            400,
            "Bad Request",
            {"ok": False, "error": f"Invalid action {action!r}; expected 'disconnect' or 'reconnect'."},
        )
        return

    rec = state.devices[slot]
    if action == "reconnect":
        rec["disconnected_by_user"] = False
        if slot == "mobile":
            prim_nick = state.primary_mobile_nickname()
            if prim_nick in state.mobile_sessions:
                state.mobile_sessions[prim_nick]["disconnected_by_user"] = False
        await state.save_devices_state_async()
        _schedule_drive_registry_sync(state)
        now_ms = state.now_ms()
        await _send_http_json(
            writer,
            200,
            "OK",
            {
                "ok": True,
                "slot": slot,
                "action": "reconnect",
                "disconnected_by_user": bool(rec.get("disconnected_by_user", False)),
                "relay_version": RELAY_VERSION,
                "server_time_ms": now_ms,
                "devices": state.snapshot_devices(now_ms=now_ms),
                "named_devices": state.snapshot_named_mobile_devices(now_ms=now_ms),
            },
        )
        return

    # action == "disconnect"
    evt_bytes = json.dumps({"event": "remote_disconnect", "slot": slot}).encode("utf-8")
    target_w: asyncio.StreamWriter | None = None
    async with state.write_lock:
        state._disconnect_epoch[slot] += 1
        rec["disconnected_by_user"] = True
        if slot == "mobile":
            prim_nick = state.primary_mobile_nickname()
            new_m_ep = state._mobile_disconnect_epoch.get(prim_nick, 0) + 1
            state._mobile_disconnect_epoch[prim_nick] = new_m_ep
            if prim_nick in state.mobile_sessions:
                state.mobile_sessions[prim_nick]["disconnected_by_user"] = True
                state.mobile_sessions[prim_nick]["online"] = False
                state.mobile_sessions[prim_nick]["bg_display_active"] = False
                state.mobile_sessions[prim_nick]["disconnect_epoch"] = new_m_ep
            target_w = state.phone_writer or state.mobile_writers.get(prim_nick)
            state.mobile_writers.pop(prim_nick, None)
            state.phone_writer = None
            state.phone_meta = None
            state.bg_display_active = False
            if target_w is not None:
                _fail_pending_for_writer(state, target_w, "Mobile device disconnected by user")
            _fail_pending_for_slot(state, "mobile", "Mobile device disconnected by user", nickname=prim_nick)
        else:
            target_w = state.desktop_writer
            state.desktop_writer = None
            if target_w is not None:
                _fail_pending_for_writer(state, target_w, "Desktop device disconnected by user")
            _fail_pending_for_slot(state, "desktop", "Desktop device disconnected by user")

    await state.save_devices_state_async()
    if target_w is not None:
        try:
            await _send_ws_frames_locked(state, target_w, [(0x1, evt_bytes), (0x8, b"")])
        except Exception:
            pass
        try:
            target_w.close()
        except Exception:
            pass

    _schedule_drive_registry_sync(state)

    now_ms = state.now_ms()
    await _send_http_json(
        writer,
        200,
        "OK",
        {
            "ok": True,
            "slot": slot,
            "action": "disconnect",
            "disconnected_by_user": bool(rec.get("disconnected_by_user", False)),
            "relay_version": RELAY_VERSION,
            "server_time_ms": now_ms,
            "devices": state.snapshot_devices(now_ms=now_ms),
            "named_devices": state.snapshot_named_mobile_devices(now_ms=now_ms),
        },
    )


def _parse_ws_host_header(host_header: str) -> tuple[str, int | None]:
    """Return hostname and optional port from a Host header. Empty host is invalid."""
    text = str(host_header or "").strip().lower()
    if not text or any(ch in text for ch in ("/", "\\", " ", "@")):
        return "", None
    if text.startswith("["):
        end = text.find("]")
        if end <= 1:
            return "", None
        host = text[1:end]
        rest = text[end + 1 :]
        if rest.startswith(":") and rest[1:].isdigit():
            return host, int(rest[1:])
        if rest:
            return "", None
        return host, None
    if text.count(":") == 1:
        host, port_s = text.split(":", 1)
        if host and port_s.isdigit():
            return host, int(port_s)
        return "", None
    if ":" in text:
        return "", None
    return text, None


def _ws_origin_matches_host(origin: str, host_header: str) -> bool:
    """Browser Origin must match Host hostname and port. Native clients omit Origin."""
    host_name, host_port = _parse_ws_host_header(host_header)
    if not host_name:
        return False
    parts = urllib.parse.urlsplit(str(origin or "").strip())
    scheme = (parts.scheme or "").lower()
    if scheme not in {"http", "https"}:
        return False
    if parts.username or parts.password or "@" in (parts.netloc or ""):
        return False
    origin_host = (parts.hostname or "").lower().rstrip(".")
    if not origin_host or origin_host != host_name.rstrip("."):
        return False
    origin_port = parts.port if parts.port is not None else (443 if scheme == "https" else 80)
    if host_port is None:
        expected_host_port = 443 if scheme == "https" else 80
    else:
        expected_host_port = host_port
    return origin_port == expected_host_port


async def handle_client(state: RelayState, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    cur_task = asyncio.current_task()
    if cur_task is not None:
        state._active_client_tasks.add(cur_task)
    state._active_connections += 1
    in_general = False
    in_reserved_preauth = False
    in_authed_ws = False
    try:
        if state._active_connections > state._max_connections:
            try:
                await _send_http_json(
                    writer,
                    503,
                    "Service Unavailable",
                    {"ok": False, "error": "Server busy: active connection limit reached"},
                    drain_timeout_s=0.25,
                )
            except (asyncio.TimeoutError, ConnectionError, OSError):
                pass
            return
        reserved_cap = max(2, min(8, state._max_connections // 4))
        general_cap = max(1, state._max_connections - reserved_cap - state._active_authed_ws)
        if state._active_general_connections >= general_cap:
            in_reserved_lane = True
            header_timeout_s = 1.5
        else:
            in_reserved_lane = False
            in_general = True
            state._active_general_connections += 1
            header_timeout_s = 10.0
        headers: dict[str, str] = {}
        header_lines = 0
        header_bytes = 0
        async with asyncio.timeout(header_timeout_s):
            try:
                raw_req_line = await reader.readline()
            except (ValueError, asyncio.LimitOverrunError):
                await _send_http_json(
                    writer,
                    414,
                    "URI Too Long",
                    {"ok": False, "error": "Request line too long"},
                )
                return
            if not raw_req_line:
                writer.close()
                return
            if len(raw_req_line) > MAX_HTTP_HEADER_BYTES:
                await _send_http_json(
                    writer,
                    414,
                    "URI Too Long",
                    {"ok": False, "error": "Request line too long"},
                )
                return
            header_bytes += len(raw_req_line)
            req_line = raw_req_line.decode("ascii", errors="replace").strip()
            if not req_line:
                writer.close()
                return
            parts = req_line.split()
            if len(parts) < 2:
                writer.close()
                return
            method, raw_target = parts[0].upper(), parts[1]
            path = raw_target.split("?", 1)[0]

            while True:
                try:
                    raw_hline = await reader.readline()
                except (ValueError, asyncio.LimitOverrunError):
                    await _send_http_json(
                        writer,
                        431,
                        "Request Header Fields Too Large",
                        {"ok": False, "error": "HTTP headers exceed size limit"},
                    )
                    return
                if raw_hline == b"":
                    await _send_http_json(
                        writer,
                        400,
                        "Bad Request",
                        {"ok": False, "error": "Truncated HTTP headers"},
                    )
                    return
                if raw_hline in (b"\r\n", b"\n"):
                    break
                header_bytes += len(raw_hline)
                if header_bytes > MAX_HTTP_HEADER_BYTES:
                    await _send_http_json(
                        writer,
                        431,
                        "Request Header Fields Too Large",
                        {"ok": False, "error": "HTTP headers exceed size limit"},
                    )
                    return
                hline = raw_hline.decode("ascii", errors="replace")
                line_body = (
                    hline[:-2]
                    if hline.endswith("\r\n")
                    else (hline[:-1] if hline.endswith("\n") else hline)
                )
                header_lines += 1
                if header_lines > MAX_HTTP_HEADERS:
                    await _send_http_json(
                        writer,
                        431,
                        "Request Header Fields Too Large",
                        {"ok": False, "error": "Too many HTTP headers"},
                    )
                    return
                if "\r" in line_body or not line_body or line_body[0] in (" ", "\t") or ":" not in line_body:
                    await _send_http_json(
                        writer,
                        400,
                        "Bad Request",
                        {"ok": False, "error": "Malformed HTTP header"},
                    )
                    return
                k, v = line_body.split(":", 1)
                if not _HTTP_HEADER_NAME_RE.fullmatch(k):
                    await _send_http_json(
                        writer,
                        400,
                        "Bad Request",
                        {"ok": False, "error": "Malformed HTTP header"},
                    )
                    return
                kl = k.lower()
                vs = v.strip()
                if kl in ("content-length", "transfer-encoding", "authorization", "host") and kl in headers:
                    await _send_http_json(
                        writer,
                        400,
                        "Bad Request",
                        {"ok": False, "error": f"Duplicate {kl} header"},
                    )
                    return
                headers[kl] = vs

        is_liveness = path in ("/", "/healthz") and method in ("GET", "HEAD")
        if is_liveness:
            if getattr(state, "minimal_healthz", False):
                await _send_http_json(
                    writer,
                    200,
                    "OK",
                    {"ok": True},
                    send_body=(method != "HEAD"),
                    drain_timeout_s=0.25 if in_reserved_lane else 5.0,
                )
                return
            online_mob_nicks = sorted(state._active_mobile_writer_map().keys())
            any_bg_active = bool(
                state.bg_display_active
                or any(bool(s.get("bg_display_active", False)) for s in state.mobile_sessions.values())
            )
            await _send_http_json(
                writer,
                200,
                "OK",
                {
                    "status": "ok",
                    "service": "chaos-control-relay",
                    "version": VERSION,
                    "relay_version": RELAY_VERSION,
                    "protocol_version": VERSION,
                    "relay_commit_sha": RELAY_COMMIT_SHA,
                    "blind_e2ee_profile": BLIND_E2EE_PROFILE,
                    "e2ee_v2_supported": True,
                    "e2ee_v3_supported": True,
                    "phone_connected": bool(online_mob_nicks),
                    "mobile_count": len(online_mob_nicks),
                    "desktop_online": state.is_desktop_online(),
                    "bg_display_active": any_bg_active,
                    "idle_bg_timeout_s": state.idle_bg_timeout_s,
                },
                send_body=(method != "HEAD"),
                drain_timeout_s=0.25 if in_reserved_lane else 5.0,
            )
            return

        if path == "/ws" and headers.get("upgrade", "").lower() == "websocket":
            # Public relay clients send a DNS Host. Loopback-only Host belongs on local MCP.
            ws_host = str(headers.get("host") or "").strip()
            ws_host_name, _ws_host_port = _parse_ws_host_header(ws_host)
            if not ws_host_name:
                await _send_http_json(
                    writer,
                    403,
                    "Forbidden",
                    {"ok": False, "error": "Valid Host header required"},
                )
                return
            ws_origin = str(headers.get("origin") or "").strip()
            if ws_origin and not _ws_origin_matches_host(ws_origin, ws_host):
                await _send_http_json(
                    writer,
                    403,
                    "Forbidden",
                    {"ok": False, "error": "Cross-origin WebSocket upgrade denied"},
                )
                return
            require_dpop = os.environ.get("CHAOS_REQUIRE_DPOP", "").strip().lower() in ("1", "true", "yes")
            dpop_proof = headers.get("dpop", "")
            if require_dpop or dpop_proof:
                if _dpop is None or _DPOP_REPLAY is None:
                    await _deny_unauthorized(writer, "DPOP_UNAVAILABLE", path, audit_path=state.access_audit_path)
                    return
                try:
                    host = headers.get("host", "127.0.0.1")
                    htu = f"https://{host}{path}"
                    auth_hdr = headers.get("authorization", "")
                    token = ""
                    if auth_hdr.startswith("Bearer "):
                        token = auth_hdr[7:].strip()
                    elif auth_hdr.startswith("DPoP "):
                        token = auth_hdr[5:].strip()
                    _dpop.verify_proof(
                        dpop_proof,
                        method,
                        htu,
                        token or None,
                        replay_cache=_DPOP_REPLAY,
                    )
                except Exception as exc:
                    code = getattr(exc, "code", "DPOP_INVALID")
                    await _deny_unauthorized(writer, str(code), path, audit_path=state.access_audit_path)
                    return
            sec_key = headers.get("sec-websocket-key", "").strip()
            try:
                key_ok = bool(sec_key) and len(base64.b64decode(sec_key, validate=True)) == 16
            except ValueError:
                key_ok = False
            if in_reserved_lane:
                # Recompute after header-read awaits so concurrent WS promotions are reflected.
                current_general_cap = max(0, state._max_connections - reserved_cap - state._active_authed_ws)
                general_overflow = max(0, state._active_general_connections - current_general_cap)
                reserved_ws_cap = max(1, reserved_cap // 2) - general_overflow
                if method != "GET" or not key_ok or state._active_reserved_preauth_ws >= reserved_ws_cap:
                    await _send_http_json(
                        writer,
                        503,
                        "Service Unavailable",
                        {"ok": False, "error": "Server busy: general connection limit reached"},
                        drain_timeout_s=0.25,
                    )
                    return
                in_reserved_preauth = True
                state._active_reserved_preauth_ws += 1
            else:
                if method != "GET":
                    await _send_http_json(
                        writer,
                        405,
                        "Method Not Allowed",
                        {"ok": False, "error": "WebSocket upgrade requires GET"},
                    )
                    return
                if not key_ok:
                    await _send_http_json(
                        writer,
                        400,
                        "Bad Request",
                        {"ok": False, "error": "Invalid or missing Sec-WebSocket-Key"},
                    )
                    return

            def _mark_ws_authed() -> None:
                nonlocal in_general, in_reserved_preauth, in_authed_ws
                if in_general:
                    in_general = False
                    state._active_general_connections = max(0, state._active_general_connections - 1)
                if in_reserved_preauth:
                    in_reserved_preauth = False
                    state._active_reserved_preauth_ws = max(0, state._active_reserved_preauth_ws - 1)
                if not in_authed_ws:
                    in_authed_ws = True
                    state._active_authed_ws += 1

            await _handle_ws(
                state,
                headers,
                reader,
                writer,
                raw_target=raw_target,
                on_authed=_mark_ws_authed,
                auth_timeout_s=2.0 if in_reserved_lane else WS_AUTH_TIMEOUT_S,
            )
            return

        auth = headers.get("authorization", "")
        token = ""
        if auth.startswith("Bearer "):
            token = auth[7:].strip()
        elif auth.startswith("DPoP "):
            token = auth[5:].strip()
        node_ok = False
        node_authed_device_id = ""
        node_authed_slot = ""
        master = os.environ.get("CHAOS_NODE_MASTER_KEY", "").encode("utf-8")
        if _node_tokens is not None and len(master) >= 32:
            slot = str(headers.get("x-chaos-slot") or "")
            device_id = str(headers.get("x-chaos-device-id") or "")
            org_id = str(headers.get("x-chaos-org-id") or "default")
            node_ok = bool(slot and device_id and _node_tokens.verify_node_token(master, token, slot, device_id, org_id))
            if node_ok:
                node_authed_device_id = device_id.strip()
                node_authed_slot = slot.strip().lower()
        if not (_safe_digest_equal(state.secret, token) or node_ok):
            if in_reserved_lane:
                await _send_http_json(
                    writer,
                    503,
                    "Service Unavailable",
                    {"ok": False, "error": "Server busy: general connection limit reached"},
                    drain_timeout_s=0.25,
                )
            else:
                await _deny_unauthorized(writer, "Unauthorized", path, audit_path=state.access_audit_path)
            return

        if str(headers.get("x-forwarded-user") or "").strip():
            await _send_http_json(
                writer,
                403,
                "Forbidden",
                {"ok": False, "error_code": "FORWARDED_USER_UNTRUSTED", "error": "X-Forwarded-User is not trusted"},
            )
            return

        require_dpop = os.environ.get("CHAOS_REQUIRE_DPOP", "").strip().lower() in ("1", "true", "yes")
        dpop_proof = headers.get("dpop", "")
        if require_dpop or dpop_proof:
            if _dpop is None or _DPOP_REPLAY is None:
                await _deny_unauthorized(writer, "DPOP_UNAVAILABLE", path, audit_path=state.access_audit_path)
                return
            try:
                host = headers.get("host", "127.0.0.1")
                htu = f"https://{host}{path}"
                _dpop.verify_proof(
                    dpop_proof,
                    method,
                    htu,
                    token or None,
                    replay_cache=_DPOP_REPLAY,
                )
            except Exception as exc:
                code = getattr(exc, "code", "DPOP_INVALID")
                await _deny_unauthorized(writer, str(code), path, audit_path=state.access_audit_path)
                return

        if path == "/health" and method == "GET":
            now_ms = state.now_ms()
            online_mob_nicks = sorted(state._active_mobile_writer_map().keys())
            await _send_http_json(writer, 200, "OK", {
                "ok": True,
                "version": VERSION,
                "relay_version": RELAY_VERSION,
                "protocol_version": VERSION,
                "relay_commit_sha": RELAY_COMMIT_SHA,
                "blind_e2ee_profile": BLIND_E2EE_PROFILE,
                "e2ee_v2_supported": True,
                "e2ee_v3_supported": True,
                "blind_pre_admission_enabled": bool(os.environ.get("OWNER_ECDSA_SPKI_B64", "").strip()),
                "phone_connected": bool(online_mob_nicks),
                "mobile_count": len(online_mob_nicks),
                "mobile_nicknames": online_mob_nicks,
                "desktop_online": state.is_desktop_online(now_ms=now_ms),
                "phone": state.phone_meta,
                "devices": state.snapshot_devices(now_ms=now_ms),
                "named_devices": state.snapshot_named_mobile_devices(now_ms=now_ms),
                "fleet": state.snapshot_fleet(now_ms=now_ms),
                "drive_worker_configured": _drive_credentials() is not None,
                "drive_owner_hash_salt_missing": _is_drive_owner_hash_salt_missing(),
                "legacy_goal_enabled": _legacy_goal_enabled(),
                "agent_configured": bool(_legacy_goal_enabled() and os.environ.get("AGENT_API_KEY", "").strip()),
            })
            return

        if path == "/devices" and method == "GET":
            now_ms = state.now_ms()
            online_mob_nicks = sorted(state._active_mobile_writer_map().keys())
            await _send_http_json(writer, 200, "OK", {
                "ok": True,
                "relay_version": RELAY_VERSION,
                "protocol_version": VERSION,
                "relay_commit_sha": RELAY_COMMIT_SHA,
                "server_time_ms": now_ms,
                "mobile_count": len(online_mob_nicks),
                "mobile_nicknames": online_mob_nicks,
                "devices": state.snapshot_devices(now_ms=now_ms),
                "named_devices": state.snapshot_named_mobile_devices(now_ms=now_ms),
                "fleet": state.snapshot_fleet(now_ms=now_ms),
            })
            return

        if path == "/fleet/updates/manifest" and method == "GET":
            manifest_env = os.environ.get("CHAOS_FLEET_MANIFEST_PATH", "").strip()
            if not manifest_env:
                await _send_http_json(writer, 404, "Not Found", {
                    "ok": False,
                    "error": "FLEET_MANIFEST_NOT_CONFIGURED",
                })
                return
            manifest_path = Path(manifest_env).expanduser()

            def _read_manifest_sync() -> dict[str, Any]:
                fd = os.open(str(manifest_path), os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0))
                try:
                    st = os.fstat(fd)
                    if not stat.S_ISREG(st.st_mode) or st.st_size > 262_144:
                        raise ValueError("Invalid fleet manifest file")
                    with os.fdopen(fd, "r", encoding="utf-8") as fh:
                        fd = -1
                        doc = json.load(fh)
                finally:
                    if fd >= 0:
                        os.close(fd)
                if not isinstance(doc, dict) or not isinstance(doc.get("apps"), list):
                    raise ValueError("Malformed fleet manifest")
                return doc

            try:
                manifest_doc = await asyncio.to_thread(_read_manifest_sync)
            except (OSError, ValueError, json.JSONDecodeError):
                await _send_http_json(writer, 503, "Service Unavailable", {
                    "ok": False,
                    "error": "FLEET_MANIFEST_UNAVAILABLE",
                })
                return
            out_doc = dict(manifest_doc)
            out_doc["ok"] = True
            await _send_http_json(writer, 200, "OK", out_doc)
            return

        if path.startswith("/fleet/updates/apk/") and method == "GET":
            manifest_env = os.environ.get("CHAOS_FLEET_MANIFEST_PATH", "").strip()
            if not manifest_env:
                await _send_http_json(writer, 404, "Not Found", {
                    "ok": False,
                    "error": "FLEET_MANIFEST_NOT_CONFIGURED",
                })
                return
            raw_fname = path[len("/fleet/updates/apk/"):].strip()
            if (
                not raw_fname
                or ".." in raw_fname
                or "/" in raw_fname
                or "\\" in raw_fname
                or not raw_fname.lower().endswith(".apk")
                or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,199}", raw_fname)
            ):
                await _send_http_json(writer, 400, "Bad Request", {
                    "ok": False,
                    "error": "INVALID_APK_FILENAME",
                })
                return
            manifest_path = Path(manifest_env).expanduser()
            stage_root = manifest_path.resolve().parent

            def _open_apk_meta_sync() -> tuple[int, int]:
                open_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
                mfd = os.open(str(manifest_path), open_flags)
                try:
                    mst = os.fstat(mfd)
                    if not stat.S_ISREG(mst.st_mode) or mst.st_size > 262_144:
                        raise ValueError("Invalid fleet manifest file")
                    with os.fdopen(mfd, "r", encoding="utf-8") as mfh:
                        mfd = -1
                        mdoc = json.load(mfh)
                finally:
                    if mfd >= 0:
                        os.close(mfd)
                if not isinstance(mdoc, dict) or not isinstance(mdoc.get("apps"), list):
                    raise ValueError("Malformed fleet manifest")
                matched_name: str | None = None
                for entry in mdoc["apps"]:
                    if isinstance(entry, dict):
                        cand_name = str(entry.get("apk_filename") or "").strip()
                        if cand_name == raw_fname:
                            matched_name = cand_name
                            break
                if matched_name is None:
                    raise FileNotFoundError("APK not listed in fleet manifest")
                apk_cand = stage_root / matched_name
                if apk_cand.resolve().parent != stage_root:
                    raise ValueError("APK path escapes manifest staging directory")
                fd = os.open(str(apk_cand), open_flags)
                try:
                    st = os.fstat(fd)
                    if not stat.S_ISREG(st.st_mode) or st.st_size <= 0 or st.st_size > 512 * 1024 * 1024:
                        raise ValueError("Invalid APK file")
                    return fd, int(st.st_size)
                except BaseException:
                    os.close(fd)
                    raise

            try:
                apk_fd, apk_size = await asyncio.to_thread(_open_apk_meta_sync)
            except (OSError, ValueError, json.JSONDecodeError):
                await _send_http_json(writer, 404, "Not Found", {
                    "ok": False,
                    "error": "FLEET_APK_NOT_FOUND",
                })
                return
            try:
                hdr = (
                    "HTTP/1.1 200 OK\r\n"
                    "Content-Type: application/vnd.android.package-archive\r\n"
                    f"Content-Length: {apk_size}\r\n"
                    "Cache-Control: no-store\r\n"
                    "Connection: close\r\n\r\n"
                ).encode("ascii")
                writer.write(hdr)
                await asyncio.wait_for(writer.drain(), timeout=15.0)
                remaining = apk_size
                while remaining > 0:
                    chunk = await asyncio.to_thread(os.read, apk_fd, min(remaining, 65_536))
                    if not chunk:
                        break
                    writer.write(chunk)
                    await asyncio.wait_for(writer.drain(), timeout=15.0)
                    remaining -= len(chunk)
            except (asyncio.TimeoutError, ConnectionError, OSError):
                pass
            finally:
                os.close(apk_fd)
            return

        if path == "/devices/pair" and method == "POST":
            body = await _read_json_or_400(reader, headers, writer)
            if body is None:
                return
            await _handle_devices_pair(state, body, writer)
            return

        if path == "/devices/unpair" and method == "POST":
            body = await _read_json_or_400(reader, headers, writer)
            if body is None:
                return
            await _handle_devices_unpair(state, body, writer)
            return

        if path == "/devices/connections" and method == "POST":
            body = await _read_json_or_400(reader, headers, writer)
            if body is None:
                return
            await _handle_devices_connections(state, body, writer)
            return

        if path in ("/stream/start", "/stream/stop", "/stream/input", "/stream/status") and method in ("GET", "POST"):
            if path == "/stream/status" and method == "GET":
                now_ms = state.now_ms()
                await _send_http_json(writer, 200, "OK", {
                    "ok": True,
                    "server_time_ms": now_ms,
                    "sessions": {k: dict(v) for k, v in state.stream_sessions.items()},
                })
                return
            # Fail closed on HTTP stream mutations unless caller supplies verified peer identity + signed E2EE envelope.
            body = await _read_json_or_400(reader, headers, writer)
            if body is None:
                return
            leak = _stream_payload_has_forbidden_plaintext(body)
            if leak:
                await _send_http_json(writer, 403, "Forbidden", {"ok": False, "error_code": "ERR_PLAINTEXT_LEAK_TO_RELAY", "error": leak})
                return
            pinned_spki = os.environ.get("OWNER_ECDSA_SPKI_B64", "").strip()
            env_v3 = body.get("chaos_envelope_v3")
            peer_cert = body.get("peer_stream_cert")
            stream_pop = body.get("stream_pop")
            has_peer_cert = isinstance(peer_cert, dict) and isinstance(stream_pop, dict)
            has_env_v3 = isinstance(env_v3, dict) and is_chaos_envelope_v3(env_v3)
            hdr_dev_id = str(headers.get("x-chaos-device-id") or "").strip()
            body_src_id = str(body.get("src_device_id") or "").strip()
            if node_ok:
                if not hdr_dev_id or hdr_dev_id != node_authed_device_id:
                    await _send_http_json(
                        writer,
                        403,
                        "Forbidden",
                        {
                            "ok": False,
                            "error_code": "ERR_NODE_TOKEN_DEVICE_MISMATCH",
                            "error": "x-chaos-device-id does not match authenticated node-token device_id",
                        },
                    )
                    return
                caller_dev_id = node_authed_device_id
            else:
                if hdr_dev_id and body_src_id and hdr_dev_id != body_src_id:
                    await _send_http_json(
                        writer,
                        403,
                        "Forbidden",
                        {
                            "ok": False,
                            "error_code": "ERR_SENDER_IDENTITY_SPOOFED",
                            "error": "x-chaos-device-id header does not match body src_device_id",
                        },
                    )
                    return
                caller_dev_id = hdr_dev_id or body_src_id
            for id_field in ("src_device_id", "viewer_device_id", "sender_device_id"):
                if id_field in body and body[id_field] is not None:
                    claimed = str(body[id_field]).strip()
                    if claimed and caller_dev_id and claimed != caller_dev_id:
                        await _send_http_json(
                            writer,
                            403,
                            "Forbidden",
                            {
                                "ok": False,
                                "error_code": "ERR_SENDER_IDENTITY_SPOOFED",
                                "error": f"Payload {id_field} {claimed!r} does not match authenticated identity {caller_dev_id!r}",
                            },
                        )
                        return
            if (
                not pinned_spki
                or (not has_env_v3 and not has_peer_cert)
                or not caller_dev_id
                or caller_dev_id not in state.fleet_peers
            ):
                await _send_http_json(
                    writer,
                    403,
                    "Forbidden",
                    {
                        "ok": False,
                        "error_code": "ERR_HTTP_STREAM_MUTATION_FORBIDDEN",
                        "error": "Mutating /stream/* requires authenticated WebSocket connection or paired peer + owner-signed ChaosEnvelope v3 or PeerStreamCapabilityCert+stream_pop",
                    },
                )
                return
            peer_slot = str(state.fleet_peers[caller_dev_id].get("slot") or "desktop").strip().lower()
            if node_ok and node_authed_slot and peer_slot != node_authed_slot:
                await _send_http_json(
                    writer,
                    403,
                    "Forbidden",
                    {
                        "ok": False,
                        "error_code": "ERR_NODE_TOKEN_DEVICE_MISMATCH",
                        "error": "Authenticated node-token slot does not match paired peer slot",
                    },
                )
                return
            msg_type = "stream." + path.rsplit("/", 1)[1]
            dst_id = str(body.get("dst_device_id") or body.get("host_device_id") or "").strip()
            host_id = str(body.get("host_device_id") or dst_id or caller_dev_id).strip()
            if not host_id or not _WS_DEVICE_ID_RE.fullmatch(host_id):
                await _send_http_json(
                    writer,
                    400,
                    "Bad Request",
                    {"ok": False, "error_code": "ERR_INVALID_HOST_DEVICE_ID", "error": "Invalid host_device_id"},
                )
                return
            if msg_type == "stream.input" and dst_id and dst_id != host_id:
                await _send_http_json(
                    writer,
                    403,
                    "Forbidden",
                    {
                        "ok": False,
                        "error_code": "ERR_STREAM_HOST_DST_MISMATCH",
                        "error": f"stream.input dst_device_id {dst_id!r} must match host_device_id {host_id!r}",
                    },
                )
                return
            if host_id not in state.fleet_peers:
                await _send_http_json(
                    writer,
                    403,
                    "Forbidden",
                    {
                        "ok": False,
                        "error_code": "ERR_UNKNOWN_STREAM_HOST",
                        "error": f"Unknown stream host_device_id {host_id!r}",
                    },
                )
                return
            if msg_type == "stream.start":
                raw_rc = body.get("request_control", True)
                raw_vis = body.get("viewer_visible", True)
                raw_fps = body.get("requested_fps", 30)
                if not isinstance(raw_rc, bool) or not isinstance(raw_vis, bool):
                    await _send_http_json(
                        writer,
                        400,
                        "Bad Request",
                        {"ok": False, "error_code": "ERR_INVALID_PARAM", "error": "request_control/viewer_visible must be bool"},
                    )
                    return
                if raw_fps is not None and (isinstance(raw_fps, bool) or not isinstance(raw_fps, int) or raw_fps not in (0, 30, 60, 90, 120)):
                    await _send_http_json(
                        writer,
                        400,
                        "Bad Request",
                        {"ok": False, "error_code": "ERR_UNSUPPORTED_FPS", "error": "Unsupported requested_fps"},
                    )
                    return
            now_ms = state.now_ms()
            edge_res: dict[str, Any] | None = None
            verified_peer_cert: dict[str, Any] | None = None
            if has_peer_cert:
                try:
                    verified_peer_cert = _verify_peer_stream_auth_at_edge(
                        cert=peer_cert,
                        pop=stream_pop,
                        owner_spki_b64=pinned_spki,
                        expected_cmd=msg_type,
                        expected_host=host_id,
                        now_ms=now_ms,
                    )
                except Exception as exc:
                    await _send_http_json(
                        writer,
                        403,
                        "Forbidden",
                        {
                            "ok": False,
                            "error_code": _extract_stream_auth_error_code(exc),
                            "error": str(exc),
                        },
                    )
                    return
                ok_spki, spki_code, spki_err = _verify_peer_cert_sender_spki(state, verified_peer_cert, caller_dev_id)
                if not ok_spki:
                    await _send_http_json(
                        writer,
                        403,
                        "Forbidden",
                        {
                            "ok": False,
                            "error_code": spki_code,
                            "error": spki_err,
                        },
                    )
                    return
                async with state.write_lock:
                    fresh_pop, replay_code = _record_consumed_stream_pop(
                        state,
                        str(verified_peer_cert["viewer_device_spki_sha256"]),
                        str(verified_peer_cert["challenge_nonce"]),
                        now_ms,
                    )
                if not fresh_pop:
                    status_c = 503 if replay_code == "ERR_STREAM_REPLAY_CACHE_FULL" else 409
                    reason_s = "Service Unavailable" if status_c == 503 else "Conflict"
                    await _send_http_json(
                        writer,
                        status_c,
                        reason_s,
                        {
                            "ok": False,
                            "error_code": replay_code,
                            "error": (
                                "Stream envelope replay cache full; retry after active TTL window expires"
                                if replay_code == "ERR_STREAM_REPLAY_CACHE_FULL"
                                else "stream_pop challenge_nonce already consumed on /stream/* (replay rejected)"
                            ),
                        },
                    )
                    return
            else:
                try:
                    edge_res = verify_blind_envelope_at_edge(env_v3, owner_pub_spki_b64=pinned_spki, now_ms=now_ms)
                    if edge_res.get("verified") is not True:
                        raise ValueError("ENVELOPE_VERIFICATION_FAILED: edge verification did not confirm signature")
                except Exception as exc:
                    await _send_http_json(
                        writer,
                        403,
                        "Forbidden",
                        {"ok": False, "error_code": "ENVELOPE_VERIFICATION_FAILED", "error": str(exc)},
                    )
                    return
                ok_target, target_code, target_err = _verify_stream_env_target_matches_host(state, edge_res, host_id)
                if not ok_target:
                    await _send_http_json(
                        writer,
                        403,
                        "Forbidden",
                        {"ok": False, "error_code": target_code, "error": target_err},
                    )
                    return
                needs_stream_lease = msg_type == "stream.input" or (
                    msg_type == "stream.start" and bool(body.get("request_control", True))
                )
                if needs_stream_lease and not (
                    edge_res.get("batch_preauthorized") is True or isinstance(edge_res.get("campaign_lease"), dict)
                ):
                    await _send_http_json(
                        writer,
                        403,
                        "Forbidden",
                        {
                            "ok": False,
                            "error_code": "UNLEASED_MUTATION_FORBIDDEN",
                            "error": "Stream envelope lacks verified campaign_lease or preauthorization",
                        },
                    )
                    return
                async with state.write_lock:
                    fresh_env, replay_code = _record_consumed_stream_env_v3(state, env_v3, now_ms)
                if not fresh_env:
                    status_c = 503 if replay_code == "ERR_STREAM_REPLAY_CACHE_FULL" else 409
                    reason_s = "Service Unavailable" if status_c == 503 else "Conflict"
                    await _send_http_json(
                        writer,
                        status_c,
                        reason_s,
                        {
                            "ok": False,
                            "error_code": replay_code,
                            "error": (
                                "Stream envelope replay cache full; retry after active TTL window expires"
                                if replay_code == "ERR_STREAM_REPLAY_CACHE_FULL"
                                else "ChaosEnvelope v3 already consumed on /stream/* (replay rejected)"
                            ),
                        },
                    )
                    return
            res = await _handle_ws_stream_message(
                state,
                writer,
                peer_slot,
                {**body, "type": msg_type},
                authed_device_id=caller_dev_id,
                preverified_env_v3=edge_res,
                preverified_peer_cert=verified_peer_cert,
            )
            err_c = str(res.get("error_code") or "")
            if res.get("ok"):
                status_code, reason = 200, "OK"
            elif err_c in ("ERR_UNSUPPORTED_FPS", "ERR_INVALID_PARAM", "ERR_INVALID_HOST_DEVICE_ID"):
                status_code, reason = 400, "Bad Request"
            elif err_c == "ERR_STREAM_REPLAY_CACHE_FULL":
                status_code, reason = 503, "Service Unavailable"
            elif err_c in ("ERR_CONTROL_LOCK_HELD", "USER_TAKEOVER_EPOCH_REVOKED", "ERR_STREAM_ENVELOPE_REPLAY", "STREAM_POP_REPLAYED"):
                status_code, reason = 409, "Conflict"
            else:
                status_code, reason = 403, "Forbidden"
            await _send_http_json(writer, status_code, reason, res)
            return

        if path == "/devices/heartbeat" and method == "POST":
            body = await _read_json_or_400(reader, headers, writer)
            if body is None:
                return
            await _handle_devices_heartbeat(state, body, writer)
            return

        if path == "/devices/rename" and method == "POST":
            body = await _read_json_or_400(reader, headers, writer)
            if body is None:
                return
            await _handle_devices_rename(state, body, writer)
            return

        if path == "/devices/disconnect" and method == "POST":
            body = await _read_json_or_400(reader, headers, writer)
            if body is None:
                return
            await _handle_devices_disconnect(state, body, writer)
            return

        if path == "/campaign/register-lease" and method == "POST":
            body = await _read_json_or_400(reader, headers, writer)
            if body is None:
                return
            lease_obj = body.get("campaign_lease") if isinstance(body.get("campaign_lease"), dict) else body
            if "device_id" not in body or body["device_id"] is None:
                device_id = "mobile"
            else:
                raw_dev = body["device_id"]
                if isinstance(raw_dev, str):
                    norm_dev = raw_dev.strip()
                    norm_dev_l = norm_dev.lower()
                    if norm_dev_l in VALID_DEVICE_SLOTS:
                        device_id = norm_dev_l
                    elif norm_dev_l.startswith("mobile:") and DEVICE_NICKNAME_RE.fullmatch(norm_dev_l.split(":", 1)[1].strip()):
                        device_id = f"mobile:{norm_dev_l.split(':', 1)[1].strip()}"
                    elif any(
                        str(s.get("device_id") or "") == norm_dev
                        for s in state.mobile_sessions.values()
                    ) or (
                        norm_dev in state.fleet_peers
                        and str(state.fleet_peers[norm_dev].get("slot") or "") == "mobile"
                    ):
                        device_id = norm_dev
                    else:
                        await _send_http_json(
                            writer,
                            400,
                            "Bad Request",
                            {"ok": False, "error": f"Invalid device_id {raw_dev!r}; expected 'mobile', 'desktop', or 'mobile:<nickname>'."},
                        )
                        return
                else:
                    await _send_http_json(
                        writer,
                        400,
                        "Bad Request",
                        {"ok": False, "error": f"Invalid device_id {raw_dev!r}; expected 'mobile', 'desktop', or 'mobile:<nickname>'."},
                    )
                    return
            session_id = str(body.get("session_id") or "")
            try:
                rec = state.campaign_ledger.register_or_verify_wave(
                    lease_obj,
                    device_id=device_id,
                    session_id=session_id,
                    now_ms=state.now_ms(),
                )
            except (CampaignLedgerFullError, CampaignBudgetConflictError) as exc:
                await _send_http_json(writer, *_campaign_error_response(exc))
                return
            except Exception as exc:
                await _send_http_json(writer, 400, "Bad Request", {"ok": False, "error": str(exc)})
                return
            await _send_http_json(writer, 200, "OK", {"ok": True, "lease": rec})
            return

        if path == "/rpc" and method == "POST":
            payload = await _read_json_or_400(reader, headers, writer)
            if payload is None:
                return

            try:
                req_phase = _opt_strict_phase(payload)
            except ValueError as exc:
                await _send_http_json(writer, 400, "Bad Request", {"ok": False, "error": str(exc)})
                return
            if req_phase == "INVESTIGATE":
                try:
                    inv_env = extract_chaos_envelope_v2(payload)
                    if inv_env is not None:
                        _validate_envelope_wrapper_consistency(payload, inv_env)
                    inv_slot = _resolve_envelope_target_slot(inv_env) if inv_env is not None else "mobile"
                    _validate_phase0_relay_payload(payload, slot=inv_slot)
                except Phase0MutationForbiddenError as exc:
                    await _send_http_json(
                        writer,
                        403,
                        "Forbidden",
                        {"ok": False, "error_code": "PHASE0_MUTATION_FORBIDDEN", "error": str(exc)},
                    )
                    return
                except ValueError as exc:
                    await _send_http_json(
                        writer,
                        403,
                        "Forbidden",
                        {"ok": False, "error": f"Blind relay pre-admission rejected envelope: {exc}"},
                    )
                    return

            try:
                timeout_s = min(30.0, max(3.0, _validate_timeout_ms_s(payload.get("timeout_ms", 15000))))
            except ValueError:
                await _send_http_json(writer, 400, "Bad Request", {"ok": False, "error": "Invalid timeout_ms"})
                return

            rpc_max_timeout_s = 30.0
            target_slot = "mobile"
            rpc_target_nick: str | None = None
            rpc_target_did: str | None = None
            env_v2 = extract_chaos_envelope_v2(payload)
            if env_v2 is not None:
                try:
                    _validate_envelope_wrapper_consistency(payload, env_v2)
                    _reject_mixed_envelope_fields(payload, env_v2)
                    target_slot = _resolve_envelope_target_slot(env_v2)
                    env_raw_phase = _opt_strict_phase(env_v2)
                    pre_phase = env_raw_phase or req_phase
                    _check_investigate_envelope_guard(payload, env_v2, pre_phase)
                    edge_meta = await asyncio.to_thread(verify_blind_envelope_at_edge, env_v2, now_ms=state.now_ms())
                    env_phase = env_raw_phase or str(edge_meta.get("phase") or "").strip().upper() or req_phase
                    _check_investigate_envelope_guard(payload, env_v2, env_phase)
                    if target_slot == "mobile":
                        rpc_target_nick, rpc_target_did = _extract_target_mobile(payload, env_v2, edge_meta)
                except Exception as exc:
                    err_body: dict[str, Any] = {
                        "ok": False,
                        "error": f"Blind relay pre-admission rejected envelope: {exc}",
                    }
                    err_code = getattr(exc, "code", None) or _lease_err_code(str(exc))
                    err_body["error_code"] = err_code
                    await _send_http_json(writer, 403, "Forbidden", err_body)
                    return
                try:
                    _opt_strict_bool(payload, "contains_mutations", False)
                    _opt_strict_bool(env_v2, "contains_mutations", False)
                    rpc_max_timeout_s = MAX_BLIND_BATCH_TIMEOUT_S
                    timeout_s = min(
                        MAX_BLIND_BATCH_TIMEOUT_S,
                        max(3.0, _parse_blind_batch_timeout_s(payload, env_v2, default_s=15.0, max_s=MAX_BLIND_BATCH_TIMEOUT_S)),
                    )
                except ValueError as exc:
                    await _send_http_json(writer, 400, "Bad Request", {"ok": False, "error": str(exc)})
                    return
                if target_slot == "desktop":
                    if not state.is_desktop_ws_online():
                        await _send_http_json(writer, 503, "Unavailable", {"ok": False, "error": DESKTOP_DISCONNECTED_MSG})
                        return
                else:
                    r_nick, r_w, _r_sess, r_code, r_msg, r_status = state.resolve_mobile_target(
                        target_nickname=rpc_target_nick,
                        target_device_id=rpc_target_did,
                    )
                    if r_w is None:
                        reason_map = {409: "Conflict", 404: "Not Found", 503: "Unavailable"}
                        err_out: dict[str, Any] = {"ok": False, "error_code": r_code, "error": r_msg}
                        if r_code == "AMBIGUOUS_DEVICE_TARGET":
                            err_out["candidates"] = sorted(state._active_mobile_writer_map().keys())
                        await _send_http_json(writer, r_status, reason_map.get(r_status, "Unavailable"), err_out)
                        return
                    rpc_target_nick = r_nick
                if isinstance(env_v2.get("campaign_lease"), dict):
                    try:
                        env_sid = _resolve_envelope_session_id(payload, env_v2)
                        rpc_ledger = (
                            state.passthrough_campaign_ledger
                            if edge_meta.get("passthrough")
                            else state.campaign_ledger
                        )
                        rpc_lease_dev = target_slot
                        if target_slot == "mobile" and rpc_target_nick:
                            cand_key = f"mobile:{rpc_target_nick}"
                            cid_val = str(env_v2["campaign_lease"].get("campaign_id") or "")
                            if rpc_target_nick != state.primary_mobile_nickname() or (
                                cid_val and rpc_ledger.has_active_lease(cid_val, device_id=cand_key, now_ms=state.now_ms())
                            ):
                                rpc_lease_dev = cand_key
                        rpc_ledger.verify_active_step_lease(
                            env_v2["campaign_lease"],
                            device_id=rpc_lease_dev,
                            session_id=env_sid,
                            now_ms=state.now_ms(),
                        )
                    except Exception as exc:
                        await _send_http_json(
                            writer,
                            *_campaign_error_response(
                                exc,
                                error_prefix="Blind relay pre-admission rejected envelope: ",
                                prefer_exc_code=True,
                            ),
                        )
                        return
                action_payload: dict[str, Any] = env_v2
            elif _require_e2ee_v2_enabled():
                await _send_http_json(
                    writer,
                    403,
                    "Forbidden",
                    {"ok": False, "error": "CHAOS_REQUIRE_E2EE_V2 requires ChaosEnvelope v2"},
                )
                return
            else:
                try:
                    _reject_forbidden_step_keys(payload, "/rpc payload")
                    bad_rpc_keys = (_ACTION_CONTAINER_KEYS | {"goal"}).intersection(
                        str(k).strip().lower() for k in payload.keys()
                    )
                    if bad_rpc_keys:
                        raise ValueError(
                            f"PAYLOAD_INVALID: /rpc does not accept container/goal key(s): {sorted(bad_rpc_keys)}"
                        )
                except Phase0MutationForbiddenError as exc:
                    await _send_http_json(
                        writer,
                        403,
                        "Forbidden",
                        {"ok": False, "error_code": "PHASE0_MUTATION_FORBIDDEN", "error": str(exc)},
                    )
                    return
                except ValueError as exc:
                    await _send_http_json(
                        writer,
                        403,
                        "Forbidden",
                        {"ok": False, "error_code": "PAYLOAD_INVALID", "error": str(exc)},
                    )
                    return
                try:
                    _opt_strict_bool(payload, "contains_mutations", False)
                except ValueError as exc:
                    await _send_http_json(writer, 400, "Bad Request", {"ok": False, "error": str(exc)})
                    return
                try:
                    if _chaos_crypto is not None:
                        _chaos_crypto.validate_task_commands_v3(
                            {
                                k: v
                                for k, v in payload.items()
                                if k not in ("campaign_lease", "target_nickname", "target_device_id", "session_id", "timeout_ms", "phase", "contains_mutations")
                            },
                            "mobile",
                        )
                    else:
                        _fallback_validate_mobile_task(payload)
                except Exception as exc:
                    msg = str(exc)
                    await _send_http_json(
                        writer,
                        403,
                        "Forbidden",
                        {"ok": False, "error_code": getattr(exc, "code", _lease_err_code(msg)), "error": msg},
                    )
                    return
                try:
                    rpc_target_nick, rpc_target_did = _extract_target_mobile(payload)
                except ValueError as exc:
                    await _send_http_json(writer, 400, "Bad Request", {"ok": False, "error_code": "INVALID_TARGET_NICKNAME", "error": str(exc)})
                    return
                lease_obj = payload.get("campaign_lease")
                if isinstance(lease_obj, dict):
                    rpc_lease_dev = "mobile"
                    if rpc_target_nick and rpc_target_nick in state.mobile_sessions:
                        cand_key = f"mobile:{rpc_target_nick}"
                        cid_val = str(lease_obj.get("campaign_id") or "")
                        if rpc_target_nick != state.primary_mobile_nickname() or (
                            cid_val and state.campaign_ledger.has_active_lease(cid_val, device_id=cand_key, now_ms=state.now_ms())
                        ):
                            rpc_lease_dev = cand_key
                    is_mut = _is_mutating_rpc_payload(payload, slot="mobile")
                    if is_mut:
                        try:
                            existing_rec = state.campaign_ledger.get_active_entry(
                                str(lease_obj.get("campaign_id") or ""),
                                device_id=rpc_lease_dev,
                                now_ms=state.now_ms(),
                            )
                            _verify_plaintext_rpc_step_digest(payload, lease_obj, existing_rec)
                        except Exception as exc:
                            msg = str(exc)
                            await _send_http_json(
                                writer,
                                403,
                                "Forbidden",
                                {"ok": False, "error_code": _lease_err_code(msg), "error": msg},
                            )
                            return
                    try:
                        if is_mut:
                            state.campaign_ledger.verify_active_step_lease(
                                lease_obj,
                                device_id=rpc_lease_dev,
                                session_id=str(payload.get("session_id") or ""),
                                now_ms=state.now_ms(),
                            )
                        else:
                            state.campaign_ledger._parse_and_validate_lease_fields(
                                lease_obj,
                                ts=state.now_ms(),
                                require_steps_sha=True,
                                conflict_on_window=True,
                            )
                    except Exception as exc:
                        await _send_http_json(writer, *_campaign_error_response(exc))
                        return
                elif _is_mutating_rpc_payload(payload, slot="mobile"):
                    await _send_http_json(
                        writer,
                        403,
                        "Forbidden",
                        {
                            "ok": False,
                            "error_code": "UNLEASED_MUTATION_FORBIDDEN",
                            "error": "403 UNLEASED_MUTATION_FORBIDDEN: mutating /rpc requires an active CampaignApprovalLease",
                        },
                    )
                    return
                r_nick, r_w, _r_sess, r_code, r_msg, r_status = state.resolve_mobile_target(
                    target_nickname=rpc_target_nick,
                    target_device_id=rpc_target_did,
                )
                if r_w is None:
                    reason_map = {409: "Conflict", 404: "Not Found", 503: "Unavailable"}
                    err_out = {"ok": False, "error_code": r_code, "error": r_msg}
                    if r_code == "AMBIGUOUS_DEVICE_TARGET":
                        err_out["candidates"] = sorted(state._active_mobile_writer_map().keys())
                    await _send_http_json(writer, r_status, reason_map.get(r_status, "Unavailable"), err_out)
                    return
                rpc_target_nick = r_nick
                action_payload = payload

            result = await send_slot_action(
                state,
                target_slot,
                action_payload,
                timeout_s=timeout_s,
                max_timeout_s=rpc_max_timeout_s,
                target_nickname=rpc_target_nick,
                target_device_id=rpc_target_did,
            )
            await _send_http_json(writer, 200, "OK", result)
            return

        if path == "/batch" and method == "POST":
            body = await _read_json_or_400(reader, headers, writer)
            if body is None:
                return

            try:
                req_phase = _opt_strict_phase(body)
            except ValueError as exc:
                await _send_http_json(writer, 400, "Bad Request", {"ok": False, "error": str(exc)})
                return
            if req_phase == "INVESTIGATE":
                try:
                    inv_env = extract_chaos_envelope_v2(body)
                    if inv_env is not None:
                        _validate_envelope_wrapper_consistency(body, inv_env)
                    inv_slot = _resolve_envelope_target_slot(inv_env) if inv_env is not None else "mobile"
                    _validate_phase0_relay_payload(body, slot=inv_slot)
                except Phase0MutationForbiddenError as exc:
                    await _send_http_json(
                        writer,
                        403,
                        "Forbidden",
                        {"ok": False, "error_code": "PHASE0_MUTATION_FORBIDDEN", "error": str(exc)},
                    )
                    return
                except ValueError as exc:
                    await _send_http_json(
                        writer,
                        403,
                        "Forbidden",
                        {"ok": False, "error": f"Blind relay pre-admission rejected envelope: {exc}"},
                    )
                    return

            env_v2 = extract_chaos_envelope_v2(body)
            if env_v2 is not None:
                batch_target_nick: str | None = None
                batch_target_did: str | None = None
                batch_target_sess: dict[str, Any] | None = None
                batch_target_w: asyncio.StreamWriter | None = None
                try:
                    _validate_envelope_wrapper_consistency(body, env_v2)
                    _reject_mixed_envelope_fields(body, env_v2)
                    target_slot = _resolve_envelope_target_slot(env_v2)
                    env_raw_phase = _opt_strict_phase(env_v2)
                    pre_phase = env_raw_phase or req_phase
                    _check_investigate_envelope_guard(body, env_v2, pre_phase)
                    edge_meta = await asyncio.to_thread(verify_blind_envelope_at_edge, env_v2, now_ms=state.now_ms())
                    env_phase = env_raw_phase or str(edge_meta.get("phase") or "").strip().upper() or req_phase
                    _check_investigate_envelope_guard(body, env_v2, env_phase)
                    if target_slot == "mobile":
                        batch_target_nick, batch_target_did = _extract_target_mobile(body, env_v2, edge_meta)
                except Exception as exc:
                    err_body: dict[str, Any] = {
                        "ok": False,
                        "error": f"Blind relay pre-admission rejected envelope: {exc}",
                    }
                    err_code = getattr(exc, "code", None) or _lease_err_code(str(exc))
                    err_body["error_code"] = err_code
                    await _send_http_json(writer, 403, "Forbidden", err_body)
                    return
                try:
                    _opt_strict_bool(body, "contains_mutations", False)
                    _opt_strict_bool(env_v2, "contains_mutations", False)
                    blind_timeout_s = _parse_blind_batch_timeout_s(body, env_v2)
                except ValueError as exc:
                    await _send_http_json(writer, 400, "Bad Request", {"ok": False, "error": str(exc)})
                    return
                if target_slot == "desktop":
                    if not state.is_desktop_ws_online():
                        await _send_http_json(writer, 503, "Unavailable", {"ok": False, "error": DESKTOP_DISCONNECTED_MSG})
                        return
                else:
                    r_nick, batch_target_w, batch_target_sess, r_code, r_msg, r_status = state.resolve_mobile_target(
                        target_nickname=batch_target_nick,
                        target_device_id=batch_target_did,
                    )
                    if batch_target_w is None:
                        reason_map = {409: "Conflict", 404: "Not Found", 503: "Unavailable"}
                        err_out = {"ok": False, "error_code": r_code, "error": r_msg}
                        if r_code == "AMBIGUOUS_DEVICE_TARGET":
                            err_out["candidates"] = sorted(state._active_mobile_writer_map().keys())
                        await _send_http_json(writer, r_status, reason_map.get(r_status, "Unavailable"), err_out)
                        return
                    batch_target_nick = r_nick
                registered_lease: tuple[CampaignLeaseLedger, str, str, str, int, int] | None = None
                if isinstance(env_v2.get("campaign_lease"), dict):
                    try:
                        env_sid = _resolve_envelope_session_id(body, env_v2)
                        target_ledger = (
                            state.passthrough_campaign_ledger
                            if edge_meta.get("passthrough")
                            else state.campaign_ledger
                        )
                        b_lease_dev = target_slot
                        if target_slot == "mobile" and batch_target_nick:
                            cand_key = f"mobile:{batch_target_nick}"
                            cid_val = str(env_v2["campaign_lease"].get("campaign_id") or "")
                            if batch_target_nick != state.primary_mobile_nickname() or (
                                cid_val and target_ledger.has_active_lease(cid_val, device_id=cand_key, now_ms=state.now_ms())
                            ):
                                b_lease_dev = cand_key
                        lease_rec = target_ledger.register_or_verify_wave(
                            env_v2["campaign_lease"],
                            device_id=b_lease_dev,
                            session_id=env_sid,
                            now_ms=state.now_ms(),
                            source="batch",
                            allow_pre_registered_once=True,
                        )
                        registered_lease = (
                            target_ledger,
                            str(lease_rec["campaign_id"]),
                            b_lease_dev,
                            env_sid,
                            int(lease_rec["last_wave_index"]),
                            int(lease_rec["max_waves"]),
                        )
                    except Exception as exc:
                        await _send_http_json(
                            writer,
                            *_campaign_error_response(
                                exc,
                                error_prefix="Blind relay pre-admission rejected envelope: ",
                                prefer_exc_code=True,
                            ),
                        )
                        return
                result: Any = None
                dispatched = False
                pre_dispatch_exc = False
                try:
                    if target_slot == "desktop":
                        async with state.desktop_task_lock:
                            dispatched = True
                            result = await send_slot_action(
                                state,
                                "desktop",
                                env_v2,
                                timeout_s=blind_timeout_s,
                                max_timeout_s=MAX_BLIND_BATCH_TIMEOUT_S,
                            )
                    else:
                        mob_lock = (
                            batch_target_sess["task_lock"]
                            if isinstance(batch_target_sess, dict) and isinstance(batch_target_sess.get("task_lock"), asyncio.Lock)
                            else state.task_lock
                        )
                        async with _active_run(state, batch_target_sess):
                            async with mob_lock:
                                dispatched = True
                                result = await send_slot_action(
                                    state,
                                    "mobile",
                                    env_v2,
                                    timeout_s=blind_timeout_s,
                                    max_timeout_s=MAX_BLIND_BATCH_TIMEOUT_S,
                                    target_nickname=batch_target_nick,
                                    target_device_id=batch_target_did,
                                )
                except BaseException:
                    if not dispatched:
                        pre_dispatch_exc = True
                    raise
                finally:
                    _release_registered_lease(registered_lease, result, pre_dispatch_failure=pre_dispatch_exc)
                await _send_http_json(writer, 200, "OK", result)
                return

            if _require_e2ee_v2_enabled():
                await _send_http_json(
                    writer,
                    403,
                    "Forbidden",
                    {"ok": False, "error": "CHAOS_REQUIRE_E2EE_V2 requires ChaosEnvelope v2"},
                )
                return

            try:
                _reject_forbidden_step_keys(body, "/batch")
            except Phase0MutationForbiddenError as exc:
                await _send_http_json(
                    writer,
                    403,
                    "Forbidden",
                    {"ok": False, "error_code": "PHASE0_MUTATION_FORBIDDEN", "error": str(exc)},
                )
                return
            if any(str(k).strip().lower() == "waves" and v is not None for k, v in body.items()) and not isinstance(body.get("campaign_lease"), dict):
                await _send_http_json(
                    writer,
                    403,
                    "Forbidden",
                    {
                        "ok": False,
                        "error_code": "UNLEASED_MUTATION_FORBIDDEN",
                        "error": "403 UNLEASED_MUTATION_FORBIDDEN: /batch waves[] requires CampaignApprovalLease",
                    },
                )
                return
            try:
                _validate_plaintext_container_keys(body, "/batch")
            except ValueError as exc:
                msg = str(exc)
                if "Unsupported 'waves' container" in msg:
                    await _send_http_json(
                        writer,
                        400,
                        "Bad Request",
                        {"ok": False, "error_code": "UNSUPPORTED_CONTAINER", "error": msg},
                    )
                else:
                    await _send_http_json(
                        writer,
                        403,
                        "Forbidden",
                        {"ok": False, "error_code": "PAYLOAD_INVALID", "error": msg},
                    )
                return
            try:
                _reject_nested_containers_in_doc(body, "/batch")
            except ValueError as exc:
                await _send_http_json(
                    writer,
                    403,
                    "Forbidden",
                    {"ok": False, "error_code": "PAYLOAD_INVALID", "error": str(exc)},
                )
                return
            try:
                _opt_strict_bool(body, "contains_mutations", False)
                stop_bg = _opt_strict_bool(body, "stop_bg_on_complete", True)
                cont_err = _opt_strict_bool(body, "continue_on_error", False)
            except ValueError as exc:
                await _send_http_json(writer, 400, "Bad Request", {"ok": False, "error": str(exc)})
                return

            try:
                batch_pt_nick, batch_pt_did = _extract_target_mobile(body)
            except ValueError as exc:
                await _send_http_json(writer, 400, "Bad Request", {"ok": False, "error_code": "INVALID_TARGET_NICKNAME", "error": str(exc)})
                return

            lease_obj = body.get("campaign_lease")
            if isinstance(body.get("item_groups"), list):
                if not isinstance(lease_obj, dict):
                    await _send_http_json(
                        writer,
                        403,
                        "Forbidden",
                        {
                            "ok": False,
                            "error_code": "UNLEASED_MUTATION_FORBIDDEN",
                            "error": "403 UNLEASED_MUTATION_FORBIDDEN: /batch item_groups[] requires CampaignApprovalLease",
                        },
                    )
                    return
                try:
                    _verify_plaintext_lease_digests(body, lease_obj)
                    _prevalidate_item_groups(body["item_groups"])
                    approvals_before = _require_strict_int(
                        lease_obj.get("approvals_consumed", 1),
                        "approvals_consumed",
                    )
                except Exception as exc:
                    msg = str(exc)
                    await _send_http_json(
                        writer,
                        403,
                        "Forbidden",
                        {"ok": False, "error_code": _lease_err_code(msg), "error": msg},
                    )
                    return
                ig_nick, ig_w, ig_sess, ig_code, ig_msg, ig_status = state.resolve_mobile_target(
                    target_nickname=batch_pt_nick,
                    target_device_id=batch_pt_did,
                )
                if ig_w is None:
                    reason_map = {409: "Conflict", 404: "Not Found", 503: "Unavailable"}
                    err_out = {"ok": False, "error_code": ig_code, "error": ig_msg}
                    if ig_code == "AMBIGUOUS_DEVICE_TARGET":
                        err_out["candidates"] = sorted(state._active_mobile_writer_map().keys())
                    await _send_http_json(writer, ig_status, reason_map.get(ig_status, "Unavailable"), err_out)
                    return
                ig_cid = str(lease_obj.get("campaign_id") or "")
                ig_sha = str(lease_obj.get("steps_sha256") or "").strip().lower()
                ig_pdig = str(lease_obj.get("plan_digest_sha256") or "").strip().lower()
                ig_dev_epoch = state._effective_mobile_takeover_epoch(ig_w, ig_sess)
                raw_ig_epoch = lease_obj.get("generation_epoch", ig_dev_epoch)
                if isinstance(raw_ig_epoch, bool) or not isinstance(raw_ig_epoch, int) or raw_ig_epoch < 1:
                    await _send_http_json(writer, 403, "Forbidden", {"ok": False, "error_code": "CAMPAIGN_LEASE_INVALID", "error": "generation_epoch must be positive int"})
                    return
                if raw_ig_epoch < ig_dev_epoch:
                    await _send_http_json(writer, 409, "Conflict", {"ok": False, "error_code": "USER_TAKEOVER_EPOCH_REVOKED", "error": "Stale generation_epoch"})
                    return
                ig_epoch = raw_ig_epoch
                ig_replay = state.receipt_journal.check_replay(ig_cid, ig_sha, ig_epoch)
                if ig_replay["action"] == "revoked":
                    await _send_http_json(writer, 409, "Conflict", {"ok": False, "error_code": "USER_TAKEOVER_EPOCH_REVOKED", "error": "Takeover epoch advanced"})
                    return
                if ig_replay["action"] == "conflict_in_flight":
                    await _send_http_json(writer, 409, "Conflict", {"ok": False, "error_code": "RECEIPT_IN_FLIGHT_NO_REPLAY", "error": "Identical mutation batch is already in_flight"})
                    return
                if ig_replay["action"] == "replay" and body.get("idempotent_retry") is True:
                    rec = ig_replay["receipt"]
                    await _send_http_json(writer, 200, "OK", {"ok": True, "idempotent_replay": True, "result_digest": rec.get("result_digest", ""), "campaign_id": ig_cid, "approvals_during_execution": 0, "approvals_after_execution": 0, **dict(rec.get("receipt_summary") or {})})
                    return
                try:
                    ig_sid = str(body.get("session_id") or "")
                    ig_lease_dev = "mobile"
                    if ig_nick:
                        cand_key = f"mobile:{ig_nick}"
                        if ig_nick != state.primary_mobile_nickname() or (
                            ig_cid and state.campaign_ledger.has_active_lease(ig_cid, device_id=cand_key, now_ms=state.now_ms())
                        ):
                            ig_lease_dev = cand_key
                    ig_rec = state.campaign_ledger.register_or_verify_wave(
                        lease_obj,
                        device_id=ig_lease_dev,
                        session_id=ig_sid,
                        now_ms=state.now_ms(),
                        source="batch",
                        allow_pre_registered_once=True,
                    )
                    ig_reg = (
                        state.campaign_ledger,
                        str(ig_rec["campaign_id"]),
                        ig_lease_dev,
                        ig_sid,
                        int(ig_rec["last_wave_index"]),
                        int(ig_rec["max_waves"]),
                    )
                except Exception as exc:
                    await _send_http_json(writer, *_campaign_error_response(exc))
                    return
                result = None
                dispatched = False
                pre_dispatch_exc = False
                ig_lock = (
                    ig_sess["task_lock"]
                    if isinstance(ig_sess, dict) and isinstance(ig_sess.get("task_lock"), asyncio.Lock)
                    else state.task_lock
                )
                try:
                    state.receipt_journal.record(
                        campaign_lease_id=ig_cid,
                        steps_sha256=ig_sha,
                        plan_digest_sha256=ig_pdig,
                        generation_epoch=ig_epoch,
                        status="in_flight",
                        task_id=str(body.get("task_id") or ""),
                    )
                    async with ig_lock:
                        dispatched = True
                        result = await _execute_campaign_item_groups_async(
                            state,
                            body["item_groups"],
                            campaign_id=ig_cid,
                            approvals_before=approvals_before,
                            stop_bg_on_complete=stop_bg,
                            campaign_lease=lease_obj,
                            target_nickname=ig_nick,
                            target_device_id=batch_pt_did,
                        )
                except Phase0MutationForbiddenError as exc:
                    state.receipt_journal.record(campaign_lease_id=ig_cid, steps_sha256=ig_sha, plan_digest_sha256=ig_pdig, generation_epoch=ig_epoch, status="aborted", task_id=str(body.get("task_id") or ""))
                    await _send_http_json(
                        writer,
                        403,
                        "Forbidden",
                        {"ok": False, "error_code": "PHASE0_MUTATION_FORBIDDEN", "error": str(exc)},
                    )
                    return
                except BaseException:
                    state.receipt_journal.record(campaign_lease_id=ig_cid, steps_sha256=ig_sha, plan_digest_sha256=ig_pdig, generation_epoch=ig_epoch, status="aborted", task_id=str(body.get("task_id") or ""))
                    if not dispatched:
                        pre_dispatch_exc = True
                    raise
                finally:
                    _release_registered_lease(ig_reg, result, pre_dispatch_failure=pre_dispatch_exc)
                if isinstance(result, dict) and result.get("ok"):
                    rdig = hashlib.sha256(json.dumps(result, separators=(",", ":"), sort_keys=True, default=str).encode("utf-8")).hexdigest()
                    state.receipt_journal.record(
                        campaign_lease_id=ig_cid,
                        steps_sha256=ig_sha,
                        plan_digest_sha256=ig_pdig,
                        generation_epoch=ig_epoch,
                        status="completed",
                        task_id=str(body.get("task_id") or ""),
                        result_digest=rdig,
                        receipt_summary={"status": result.get("status", "COMPLETED"), "executed_count": len(result.get("executed_actions") or [])},
                    )
                else:
                    state.receipt_journal.record(campaign_lease_id=ig_cid, steps_sha256=ig_sha, plan_digest_sha256=ig_pdig, generation_epoch=ig_epoch, status="aborted", task_id=str(body.get("task_id") or ""))
                await _send_http_json(writer, 200, "OK", result)
                return

            steps = body.get("steps")
            if not isinstance(steps, list):
                await _send_http_json(
                    writer,
                    400,
                    "Bad Request",
                    {"ok": False, "error_code": "PAYLOAD_INVALID", "error": "'steps' must be a JSON array."},
                )
                return
            for s_idx, s in enumerate(steps):
                if isinstance(s, dict):
                    try:
                        _reject_forbidden_step_keys(s, f"/batch steps[{s_idx}]")
                    except Phase0MutationForbiddenError as exc:
                        await _send_http_json(
                            writer,
                            403,
                            "Forbidden",
                            {"ok": False, "error_code": "PHASE0_MUTATION_FORBIDDEN", "error": str(exc)},
                        )
                        return
                    try:
                        _opt_strict_bool(s, "continue_on_error", False)
                    except ValueError as exc:
                        await _send_http_json(
                            writer,
                            400,
                            "Bad Request",
                            {"ok": False, "error": str(exc)},
                        )
                        return
            try:
                if _chaos_crypto is not None:
                    _chaos_crypto.validate_task_commands_v3({"steps": steps}, "mobile")
                else:
                    _fallback_validate_mobile_task({"steps": steps})
            except Exception as exc:
                msg = str(exc)
                await _send_http_json(
                    writer,
                    403,
                    "Forbidden",
                    {"ok": False, "error_code": getattr(exc, "code", _lease_err_code(msg)), "error": msg},
                )
                return
            has_mut = any(_is_mutating_rpc_payload(s, slot="mobile") for s in steps if isinstance(s, dict))
            if has_mut and not isinstance(lease_obj, dict):
                await _send_http_json(
                    writer,
                    403,
                    "Forbidden",
                    {
                        "ok": False,
                        "error_code": "UNLEASED_MUTATION_FORBIDDEN",
                        "error": "403 UNLEASED_MUTATION_FORBIDDEN: mutating /batch steps[] requires CampaignApprovalLease",
                    },
                )
                return
            if isinstance(lease_obj, dict):
                try:
                    _verify_plaintext_lease_digests(body, lease_obj)
                except Exception as exc:
                    msg = str(exc)
                    await _send_http_json(
                        writer,
                        403,
                        "Forbidden",
                        {"ok": False, "error_code": _lease_err_code(msg), "error": msg},
                    )
                    return
            st_nick, st_w, st_sess, st_code, st_msg, st_status = state.resolve_mobile_target(
                target_nickname=batch_pt_nick,
                target_device_id=batch_pt_did,
            )
            if st_w is None:
                reason_map = {409: "Conflict", 404: "Not Found", 503: "Unavailable"}
                err_out = {"ok": False, "error_code": st_code, "error": st_msg}
                if st_code == "AMBIGUOUS_DEVICE_TARGET":
                    err_out["candidates"] = sorted(state._active_mobile_writer_map().keys())
                await _send_http_json(writer, st_status, reason_map.get(st_status, "Unavailable"), err_out)
                return
            st_cid = str(lease_obj.get("campaign_id") or "") if isinstance(lease_obj, dict) else ""
            st_sha = str(lease_obj.get("steps_sha256") or "").strip().lower() if isinstance(lease_obj, dict) else ""
            st_pdig = str(lease_obj.get("plan_digest_sha256") or "").strip().lower() if isinstance(lease_obj, dict) else ""
            st_dev_epoch = state._effective_mobile_takeover_epoch(st_w, st_sess)
            st_epoch = st_dev_epoch
            if isinstance(lease_obj, dict):
                raw_st_epoch = lease_obj.get("generation_epoch", st_dev_epoch)
                if isinstance(raw_st_epoch, bool) or not isinstance(raw_st_epoch, int) or raw_st_epoch < 1:
                    await _send_http_json(writer, 403, "Forbidden", {"ok": False, "error_code": "CAMPAIGN_LEASE_INVALID", "error": "generation_epoch must be positive int"})
                    return
                if raw_st_epoch < st_dev_epoch:
                    await _send_http_json(writer, 409, "Conflict", {"ok": False, "error_code": "USER_TAKEOVER_EPOCH_REVOKED", "error": "Stale generation_epoch"})
                    return
                st_epoch = raw_st_epoch
            if st_cid and st_sha:
                st_replay = state.receipt_journal.check_replay(st_cid, st_sha, st_epoch)
                if st_replay["action"] == "revoked":
                    await _send_http_json(writer, 409, "Conflict", {"ok": False, "error_code": "USER_TAKEOVER_EPOCH_REVOKED", "error": "Takeover epoch advanced"})
                    return
                if st_replay["action"] == "conflict_in_flight":
                    await _send_http_json(writer, 409, "Conflict", {"ok": False, "error_code": "RECEIPT_IN_FLIGHT_NO_REPLAY", "error": "Identical mutation batch is already in_flight"})
                    return
                if st_replay["action"] == "replay" and body.get("idempotent_retry") is True:
                    rec = st_replay["receipt"]
                    await _send_http_json(writer, 200, "OK", {"ok": True, "idempotent_replay": True, "result_digest": rec.get("result_digest", ""), "campaign_id": st_cid, **dict(rec.get("receipt_summary") or {})})
                    return
            steps_reg: tuple[CampaignLeaseLedger, str, str, str, int, int] | None = None
            if isinstance(lease_obj, dict):
                try:
                    steps_sid = str(body.get("session_id") or "")
                    st_lease_dev = "mobile"
                    if st_nick:
                        cand_key = f"mobile:{st_nick}"
                        if st_nick != state.primary_mobile_nickname() or (
                            st_cid and state.campaign_ledger.has_active_lease(st_cid, device_id=cand_key, now_ms=state.now_ms())
                        ):
                            st_lease_dev = cand_key
                    steps_rec = state.campaign_ledger.register_or_verify_wave(
                        lease_obj,
                        device_id=st_lease_dev,
                        session_id=steps_sid,
                        now_ms=state.now_ms(),
                        source="batch",
                        allow_pre_registered_once=True,
                    )
                    steps_reg = (
                        state.campaign_ledger,
                        str(steps_rec["campaign_id"]),
                        st_lease_dev,
                        steps_sid,
                        int(steps_rec["last_wave_index"]),
                        int(steps_rec["max_waves"]),
                    )
                except Exception as exc:
                    await _send_http_json(writer, *_campaign_error_response(exc))
                    return
            result = None
            dispatched = False
            pre_dispatch_exc = False
            st_lock = (
                st_sess["task_lock"]
                if isinstance(st_sess, dict) and isinstance(st_sess.get("task_lock"), asyncio.Lock)
                else state.task_lock
            )
            try:
                if st_cid and st_sha:
                    state.receipt_journal.record(
                        campaign_lease_id=st_cid,
                        steps_sha256=st_sha,
                        plan_digest_sha256=st_pdig,
                        generation_epoch=st_epoch,
                        status="in_flight",
                        task_id=str(body.get("task_id") or ""),
                    )
                async with st_lock:
                    dispatched = True
                    result = await run_batch_steps(
                        state,
                        steps,
                        stop_bg_on_complete=stop_bg,
                        continue_on_error=cont_err,
                        campaign_lease=lease_obj if isinstance(lease_obj, dict) else None,
                        target_nickname=st_nick,
                        target_device_id=batch_pt_did,
                    )
            except BaseException:
                if st_cid and st_sha:
                    state.receipt_journal.record(campaign_lease_id=st_cid, steps_sha256=st_sha, plan_digest_sha256=st_pdig, generation_epoch=st_epoch, status="aborted", task_id=str(body.get("task_id") or ""))
                if not dispatched:
                    pre_dispatch_exc = True
                raise
            finally:
                _release_registered_lease(steps_reg, result, pre_dispatch_failure=pre_dispatch_exc)
            if st_cid and st_sha:
                if isinstance(result, dict) and result.get("ok"):
                    rdig = hashlib.sha256(json.dumps(result, separators=(",", ":"), sort_keys=True, default=str).encode("utf-8")).hexdigest()
                    state.receipt_journal.record(
                        campaign_lease_id=st_cid,
                        steps_sha256=st_sha,
                        plan_digest_sha256=st_pdig,
                        generation_epoch=st_epoch,
                        status="completed",
                        task_id=str(body.get("task_id") or ""),
                        result_digest=rdig,
                        receipt_summary={"status": result.get("status", "COMPLETED")},
                    )
                else:
                    state.receipt_journal.record(campaign_lease_id=st_cid, steps_sha256=st_sha, plan_digest_sha256=st_pdig, generation_epoch=st_epoch, status="aborted", task_id=str(body.get("task_id") or ""))
            await _send_http_json(writer, 200, "OK", result)
            return

        if path == "/goal" and method == "POST":
            body = await _read_json_or_400(reader, headers, writer)
            if body is None:
                return
            if _require_e2ee_v2_enabled():
                await _send_http_json(
                    writer,
                    403,
                    "Forbidden",
                    {"ok": False, "error": "CHAOS_REQUIRE_E2EE_V2 rejects plaintext /goal requests"},
                )
                return
            if not _legacy_goal_enabled():
                await _send_http_json(
                    writer,
                    403,
                    "Forbidden",
                    {
                        "ok": False,
                        "error_code": "LEGACY_GOAL_DISABLED",
                        "error": "LEGACY_GOAL_DISABLED: /goal is disabled unless CHAOS_ALLOW_LEGACY_GOAL=1 and CHAOS_REQUIRE_E2EE_V2 is unset",
                    },
                )
                return
            try:
                _reject_forbidden_step_keys(body, "/goal")
            except Phase0MutationForbiddenError as exc:
                await _send_http_json(
                    writer,
                    403,
                    "Forbidden",
                    {"ok": False, "error_code": "PHASE0_MUTATION_FORBIDDEN", "error": str(exc)},
                )
                return
            goal = str(body.get("goal") or "").strip()
            if not goal:
                await _send_http_json(
                    writer,
                    400,
                    "Bad Request",
                    {"ok": False, "error": "'goal' must be a non-empty string."},
                )
                return
            try:
                max_steps = _require_strict_int(body.get("max_steps", 15), "max_steps")
                stop_bg = _opt_strict_bool(body, "stop_bg_on_complete", True)
                req_phase = _opt_strict_phase(body)
            except ValueError as exc:
                await _send_http_json(writer, 400, "Bad Request", {"ok": False, "error": str(exc)})
                return
            if req_phase == "INVESTIGATE":
                try:
                    if _opt_strict_bool(body, "contains_mutations", False):
                        await _send_http_json(
                            writer,
                            403,
                            "Forbidden",
                            {
                                "ok": False,
                                "error_code": "PHASE0_MUTATION_FORBIDDEN",
                                "error": "PHASE0_MUTATION_FORBIDDEN: /goal INVESTIGATE flagged contains_mutations",
                            },
                        )
                        return
                except ValueError as exc:
                    await _send_http_json(
                        writer,
                        403,
                        "Forbidden",
                        {
                            "ok": False,
                            "error_code": "PHASE0_MUTATION_FORBIDDEN",
                            "error": f"PHASE0_MUTATION_FORBIDDEN: {exc}",
                        },
                    )
                    return
                if body.get("campaign_lease") is not None:
                    await _send_http_json(
                        writer,
                        403,
                        "Forbidden",
                        {
                            "ok": False,
                            "error_code": "PHASE0_MUTATION_FORBIDDEN",
                            "error": "PHASE0_MUTATION_FORBIDDEN: /goal INVESTIGATE cannot attach campaign_lease",
                        },
                    )
                    return
            else:
                try:
                    _opt_strict_bool(body, "contains_mutations", False)
                except ValueError as exc:
                    await _send_http_json(writer, 400, "Bad Request", {"ok": False, "error": str(exc)})
                    return
            if req_phase == "EXECUTE_SILENTLY" and not isinstance(body.get("campaign_lease"), dict):
                await _send_http_json(
                    writer,
                    403,
                    "Forbidden",
                    {
                        "ok": False,
                        "error_code": "UNLEASED_MUTATION_FORBIDDEN",
                        "error": "403 UNLEASED_MUTATION_FORBIDDEN: /goal EXECUTE_SILENTLY requires CampaignApprovalLease",
                    },
                )
                return
            agent_key = os.environ.get("AGENT_API_KEY", "").strip()
            if not agent_key:
                await _send_http_json(
                    writer,
                    503,
                    "Unavailable",
                    {"ok": False, "status": "error", "error": "AGENT_API_KEY is not configured."},
                )
                return
            if not state.is_mobile_online():
                await _send_http_json(
                    writer,
                    503,
                    "Unavailable",
                    {"ok": False, "status": "error", "error": PHONE_DISCONNECTED_MSG},
                )
                return
            goal_preauth = False
            goal_reg: tuple[CampaignLeaseLedger, str, str, str, int, int] | None = None
            if isinstance(body.get("campaign_lease"), dict):
                try:
                    _verify_goal_lease_binding(goal, body["campaign_lease"])
                    goal_sid = str(body.get("session_id") or "")
                    goal_rec = state.campaign_ledger.register_or_verify_wave(
                        body["campaign_lease"],
                        device_id="mobile",
                        session_id=goal_sid,
                        now_ms=state.now_ms(),
                        source="goal",
                        allow_pre_registered_once=True,
                    )
                    goal_reg = (
                        state.campaign_ledger,
                        str(goal_rec["campaign_id"]),
                        "mobile",
                        goal_sid,
                        int(goal_rec["last_wave_index"]),
                        int(goal_rec["max_waves"]),
                    )
                    goal_preauth = req_phase in ("", "EXECUTE_SILENTLY")
                except Exception as exc:
                    await _send_http_json(writer, *_campaign_error_response(exc))
                    return

            result = None
            dispatched = False
            pre_dispatch_exc = False
            try:
                async with state.task_lock:
                    dispatched = True
                    result = await run_goal_loop(
                        state,
                        goal=goal,
                        agent_api_key=agent_key,
                        max_steps=max_steps,
                        stop_bg_on_complete=stop_bg,
                        batch_preauthorized=goal_preauth,
                        phase=req_phase,
                    )
            except Exception as exc:
                if not dispatched:
                    pre_dispatch_exc = True
                await _send_http_json(
                    writer,
                    502,
                    "Bad Gateway",
                    {"ok": False, "status": "error", "error": f"Goal execution failed: {exc}"},
                )
                return
            except BaseException:
                if not dispatched:
                    pre_dispatch_exc = True
                raise
            finally:
                if not (isinstance(result, dict) and result.get("status") == "confirmation_required"):
                    _release_registered_lease(goal_reg, result, pre_dispatch_failure=pre_dispatch_exc)
            if result.get("error_code") in ("UNLEASED_MUTATION_FORBIDDEN", "PHASE0_MUTATION_FORBIDDEN"):
                await _send_http_json(writer, 403, "Forbidden", result)
            else:
                await _send_http_json(writer, 200, "OK", result)
            return

        await _send_http_json(writer, 404, "Not Found", {"ok": False, "error": "Not found"})
    except Exception:
        pass
    finally:
        try:
            writer.close()
        except Exception:
            pass
        if in_general:
            state._active_general_connections = max(0, state._active_general_connections - 1)
        if in_reserved_preauth:
            state._active_reserved_preauth_ws = max(0, state._active_reserved_preauth_ws - 1)
        if in_authed_ws:
            state._active_authed_ws = max(0, state._active_authed_ws - 1)
        state._active_connections = max(0, state._active_connections - 1)
        if cur_task is not None:
            state._active_client_tasks.discard(cur_task)


async def _shutdown_relay_state(state: RelayState) -> None:
    """Fail pending RPCs, close active WS clients gracefully, and drain background sync & write tasks."""
    state._shutting_down = True
    for fut in list(state.pending.values()):
        if not fut.done():
            fut.set_result({"ok": False, "error": "Relay shutting down"})
    state.pending.clear()
    state._pending_owners.clear()
    writers = [w for w in (state.phone_writer, state.desktop_writer, *state.mobile_writers.values()) if w is not None]
    state.phone_writer = None
    state.desktop_writer = None
    state.phone_meta = None
    state.bg_display_active = False
    state.mobile_writers.clear()
    for w in writers:
        try:
            await _send_ws_frame_locked(state, w, 0x8, b"", timeout_s=1.0)
        except Exception:
            pass
        state._writer_locks.pop(w, None)
        try:
            w.close()
        except Exception:
            pass
    cur_task = asyncio.current_task()
    client_tasks = [t for t in list(state._active_client_tasks) if t is not cur_task and not t.done()]
    if client_tasks:
        _done, still_clients = await asyncio.wait(client_tasks, timeout=2.0)
        if still_clients:
            for task in still_clients:
                task.cancel()
            await asyncio.gather(*still_clients, return_exceptions=True)
    while state._bg_tasks:
        pending_bg = list(state._bg_tasks)
        _done, still_pending = await asyncio.wait(pending_bg, timeout=2.0)
        if still_pending:
            for task in still_pending:
                task.cancel()
            await asyncio.gather(*still_pending, return_exceptions=True)
    # Ensure every in-flight thread write completes before callers remove temporary state directories.
    while state._state_save_futures:
        pending_saves = list(state._state_save_futures)
        await asyncio.gather(*pending_saves, return_exceptions=True)

    def _drain_save_lock() -> None:
        with state._state_save_lock:
            pass

    await asyncio.to_thread(_drain_save_lock)
    ephemeral_dir = getattr(state, "_ephemeral_audit_dir", None)
    if ephemeral_dir is not None:
        try:
            ephemeral_dir.cleanup()
        except OSError:
            pass
        state._ephemeral_audit_dir = None


def _is_loopback_host(host: str) -> bool:
    text = str(host or "").strip().lower().strip("[]")
    if text == "localhost":
        return True
    try:
        import ipaddress as _ip

        return bool(_ip.ip_address(text).is_loopback)
    except ValueError:
        return False


def _refuse_unauthenticated_bind(host: str, secret: str) -> None:
    """CWE-1327: exposed (wildcard/non-loopback) binds require the >=32-char relay secret."""
    if not _is_loopback_host(host) and len(str(secret or "").strip()) < 32:
        raise PermissionError("CWE1327_UNAUTHENTICATED_BIND: exposed relay bind requires CHAOS_CONTROL_SECRET")


async def serve(
    host: str,
    port: int,
    secret: str,
    tls_cert: str | None = None,
    tls_key: str | None = None,
    minimal_healthz: bool = False,
) -> None:
    _refuse_unauthenticated_bind(host, secret)
    state = RelayState(secret, load_persisted_state=True, minimal_healthz=minimal_healthz)
    ssl_ctx = None
    if tls_cert and tls_key:
        ssl_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ssl_ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        ssl_ctx.load_cert_chain(tls_cert, tls_key)

    server = await asyncio.start_server(
        lambda r, w: handle_client(state, r, w),
        host,
        port,
        ssl=ssl_ctx,
    )
    stop_event = asyncio.Event()
    loop = asyncio.get_running_loop()
    installed_sigs: list[signal.Signals] = []
    for sig in (signal.SIGTERM, signal.SIGINT):
        try:
            loop.add_signal_handler(sig, stop_event.set)
            installed_sigs.append(sig)
        except (NotImplementedError, RuntimeError):
            pass

    worker_task = asyncio.create_task(drive_task_worker(state))
    watchdog_task = asyncio.create_task(idle_display_watchdog_loop(state))
    try:
        await stop_event.wait()
    finally:
        for sig in installed_sigs:
            try:
                loop.remove_signal_handler(sig)
            except (NotImplementedError, RuntimeError):
                pass
        server.close()
        watchdog_task.cancel()
        worker_task.cancel()
        await asyncio.gather(watchdog_task, worker_task, return_exceptions=True)
        try:
            await _shutdown_relay_state(state)
        finally:
            await server.wait_closed()


def main() -> None:
    p = argparse.ArgumentParser(description=f"ChaosControl Cloud Relay (v{VERSION})")
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=int(os.environ.get("PORT", "10000")))
    p.add_argument("--vault", help="Optional path to chaos-control-pairing-vault.json")
    p.add_argument("--tls-cert", help="Optional PEM cert for direct TLS listener")
    p.add_argument("--tls-key", help="Optional PEM key for direct TLS listener")
    p.add_argument(
        "--enable-lan",
        action="store_true",
        help="Allow non-loopback LAN bind when paired with --tls-cert, --tls-key, and >=32-char secret.",
    )
    p.add_argument(
        "--minimal-healthz",
        action="store_true",
        help="Return minimal {\"ok\": true} on /healthz without version/device/session metadata.",
    )
    args = p.parse_args()

    secret = os.environ.get("CHAOS_CONTROL_SECRET", "").strip()
    if not secret and args.vault:
        with open(args.vault, encoding="utf-8") as vf:
            secret = str(json.load(vf).get("relay_secret_hex", "")).strip()
    if len(secret) < 32:
        raise SystemExit("CHAOS_CONTROL_SECRET environment variable (>=32 characters) is required.")

    allow_public = os.environ.get("CHAOS_RELAY_ALLOW_PUBLIC_BIND", "").strip() == "1"
    if not _is_loopback_host(args.host):
        lan_tls_ok = bool(args.enable_lan and args.tls_cert and args.tls_key and len(secret) >= 32)
        if not (lan_tls_ok or (allow_public and len(secret) >= 32)):
            raise SystemExit(
                "Refusing non-loopback bind without --enable-lan --tls-cert --tls-key "
                "(or CHAOS_RELAY_ALLOW_PUBLIC_BIND=1) and a >=32-character secret."
            )

    minimal_healthz = bool(args.minimal_healthz) or (
        os.environ.get("CHAOS_RELAY_MINIMAL_HEALTHZ", "").strip() == "1"
    )
    asyncio.run(
        serve(
            args.host,
            args.port,
            secret,
            args.tls_cert,
            args.tls_key,
            minimal_healthz=minimal_healthz,
        )
    )


def map_require_user_confirmation_to_agui(summary: Any, proposed_action: Any) -> dict[str, Any]:
    """Map relay require_user_confirmation onto AG-UI 1.0 interrupt without importing security.*."""
    interrupt_id = "int-" + hashlib.sha256(
        json.dumps({"summary": summary, "proposed_action": proposed_action}, sort_keys=True, default=str).encode("utf-8")
    ).hexdigest()[:16]
    return {
        "type": "RUN_FINISHED",
        "outcome": "interrupt",
        "interrupt": {
            "id": interrupt_id,
            "reason": "REVIEWING",
            "payload": {
                "summary": str(summary or ""),
                "proposed_action": proposed_action,
            },
        },
    }


if __name__ == "__main__":
    main()
