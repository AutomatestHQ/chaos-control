#!/usr/bin/env python3
"""
chaos_desktop_daemon.py - Standalone Cross-Platform Desktop Queue Worker (`ChaosControl v4.0.0`).

Operates 100% independently of any paired Android phone, with optional live Relay v1.3.0 presence:
  - Sends periodic `POST /devices/heartbeat` (every 15s) when `--relay-url` + `CHAOS_RELAY_SECRET`
    (or pairing vault JSON) are configured.
  - Automatically adopts server-side nickname renames (`update_local_nickname`) initiated from the
    ChaosControl mobile app (`POST /devices/rename`).
  - Immediately pauses execution & closes active sessions when `disconnected_by_user == True`
    until reconnected (`--reconnect` or `./chaos-control reconnect-desktop`).
  - Polls `queue/<nickname>/` for unclaimed `task-*.json` `ChaosEnvelope v3` files, atomically
    claiming (`DONE_task-*.json`), verifying ECDSA P-256 + `BatchApprovalLease`, scrubbing PII,
    recording playbooks in `LearningEngine`, and reaping idle browser sessions after `90s`.
"""

from __future__ import annotations

import argparse
import asyncio
import base64
import collections
import concurrent.futures
import errno
import gc
import hashlib
import hmac
import http.client
import importlib.util
import inspect
import json
import os
import random
import re
import ssl
import stat
import struct
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from core.device_registry import DeviceRegistry, validate_nickname  # noqa: E402
from core.learning_engine import LearningEngine, scrub_sensitive_telemetry  # noqa: E402
from core.multi_transport_failover import (  # noqa: E402
    MultiTransportFailoverController,
    TransportCandidate,
    build_transport_candidates_from_urls,
    decode_ccb1_beacon,
)
from core.safe_fs import (  # noqa: E402
    _read_fd_bounded,
    atomic_write_regular_file,
    fsync_parent_dir,
    is_link_or_junction,
    read_regular_file,
)
from core.version import APP_VERSION, APP_VERSION_CODE  # noqa: E402
from core.version_resolver import (  # noqa: E402
    COMMIT_VERSION_RE,
    resolve_runtime_version,
    version_to_android_code,
)

_CACHED_DAEMON_VERSION: tuple[str, int] | None = None


def _resolve_daemon_app_version() -> tuple[str, int]:
    """Resolve and cache commit-derived CalVer `(app_version, app_version_code)` for desktop peer reporting (#443)."""
    global _CACHED_DAEMON_VERSION
    if _CACHED_DAEMON_VERSION is not None:
        return _CACHED_DAEMON_VERSION
    try:
        info = resolve_runtime_version(
            repo_root=REPO_ROOT,
            release_meta_path=REPO_ROOT / "RELEASE_META.json",
        )
        ver = str(info.get("version") or APP_VERSION).strip() or APP_VERSION
        raw_code = info.get("android_version_code", APP_VERSION_CODE)
        code = int(raw_code) if not isinstance(raw_code, bool) and int(raw_code) > 0 else int(APP_VERSION_CODE)
    except Exception:
        ver, code = APP_VERSION, int(APP_VERSION_CODE)
    _CACHED_DAEMON_VERSION = (ver, code)
    return _CACHED_DAEMON_VERSION
from security import chaos_crypto as cc  # noqa: E402

_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_NAMED_DEVICE_NICK_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{1,23}$")
_STREAM_CERT_REQ_MAX_SKEW_MS = 120_000
_STREAM_CERT_DEFAULT_TTL_MS = 7 * 24 * 60 * 60 * 1000
_STREAM_VIEWER_SPKI_BINDINGS_FILE = "stream_viewer_spki_bindings.json"
_MAX_STREAM_VIEWER_SPKI_BINDINGS = 64
_MAX_STREAM_VIEWER_SPKI_BINDINGS_PER_DEVICE = 8
_MAX_STREAM_VIEWER_SPKI_BINDINGS_BYTES = 65_536


def _read_private_secret_file(path: Path, *, limit: int) -> bytes | None:
    """Open private secret file once with O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC and verify uid/0600-0400 mode."""
    if is_link_or_junction(path):
        return None
    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    try:
        fd = os.open(path, flags)
    except OSError:
        return None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return None
        if os.name == "posix":
            if st.st_uid != os.getuid():
                return None
            if stat.S_IMODE(st.st_mode) & 0o077:
                return None
        return _read_fd_bounded(fd, limit)
    except OSError:
        return None
    finally:
        os.close(fd)


def _normalize_mobile_viewer_aliases(raw_ident: str) -> tuple[str, ...]:
    clean = str(raw_ident or "").strip().lower()
    if not clean:
        return ()
    out = [clean]
    for prefix in ("slot:mobile:", "mobile:"):
        if clean.startswith(prefix) and len(clean) > len(prefix):
            out.append(clean[len(prefix) :].strip())
    return tuple(dict.fromkeys(x for x in out if x))


def _load_named_mobile_e2ee_catalog(
    secrets_dir: Path,
    registry: DeviceRegistry,
    *,
    owner_hash: str,
    primary_key: bytes,
) -> tuple[dict[str, bytes], set[str], dict[str, str], dict[str, bytes], dict[str, str]]:
    """Load isolated 32-byte E2EE keys for active non-revoked named mobile devices.

    Returns (active_keys_by_ident, all_named_mobile_idents, ident_to_nick, nick_to_key, nick_to_enrolled_spki).
    Any identifier in all_named_mobile_idents must NEVER fall back to primary_key if its
    isolated vault is missing, tampered, or revoked.
    """
    active_keys: dict[str, bytes] = {}
    all_named_idents: set[str] = set()
    ident_to_nick: dict[str, str] = {}
    nick_to_key: dict[str, bytes] = {}
    nick_to_enrolled_spki: dict[str, str] = {}
    ambiguous_idents: set[str] = set()
    raw_data = getattr(registry, "_data", None)
    named = raw_data.get("named_devices") if isinstance(raw_data, dict) else None
    if not isinstance(named, dict):
        named = {}

    revoked_spkis = {str(x).strip().lower() for x in getattr(registry, "revoked_spkis", ()) if str(x).strip()}
    expected_oh = str(owner_hash or "").strip().lower()
    seen_keys: list[bytes] = [bytes(primary_key)] if isinstance(primary_key, (bytes, bytearray)) else []

    for raw_key, entry in sorted(named.items()):
        if not isinstance(entry, dict):
            continue
        if str(entry.get("slot") or "").strip().lower() != "mobile":
            continue
        nick = str(entry.get("nickname") or raw_key).strip().lower()
        idents: set[str] = set()
        for raw_val in (
            raw_key,
            nick,
            f"slot:mobile:{nick}" if nick else "",
            f"mobile:{nick}" if nick else "",
            str(entry.get("device_id") or ""),
            str(entry.get("subslot_device_id") or ""),
        ):
            for tok in _normalize_mobile_viewer_aliases(raw_val):
                idents.add(tok)
        raw_aliases = entry.get("aliases")
        if isinstance(raw_aliases, list):
            for alias in raw_aliases:
                if isinstance(alias, str):
                    for tok in _normalize_mobile_viewer_aliases(alias):
                        idents.add(tok)
        expected_spki = str(entry.get("spki_sha256") or "").strip().lower()
        if _HEX64_RE.fullmatch(expected_spki):
            idents.add(f"spki:{expected_spki}")
        all_named_idents.update(idents)

        if str(entry.get("status") or "").strip().lower() != "active":
            continue
        if not _NAMED_DEVICE_NICK_RE.fullmatch(nick):
            continue
        if not _HEX64_RE.fullmatch(expected_spki) or expected_spki in revoked_spkis:
            continue

        vault_path = secrets_dir / f"mobile_pairing_vault_{nick}.json"
        raw_vault = _read_private_secret_file(vault_path, limit=256_000)
        if raw_vault is None:
            continue
        try:
            vault_doc = json.loads(raw_vault.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            continue
        if not isinstance(vault_doc, dict):
            continue

        vault_oh = str(vault_doc.get("owner_hash") or "").strip().lower()
        if not expected_oh or not vault_oh or not hmac.compare_digest(
            expected_oh.encode("utf-8"), vault_oh.encode("utf-8")
        ):
            continue
        vault_spki = str(vault_doc.get("device_spki_sha256") or "").strip().lower()
        if not _HEX64_RE.fullmatch(vault_spki) or not hmac.compare_digest(
            expected_spki.encode("utf-8"), vault_spki.encode("utf-8")
        ):
            continue
        if vault_spki in revoked_spkis:
            continue

        e2ee_hex = str(vault_doc.get("e2ee_master_key_hex") or "").strip().lower()
        if not _HEX64_RE.fullmatch(e2ee_hex):
            continue
        dev_key = bytes.fromhex(e2ee_hex)
        if len(dev_key) != 32:
            continue
        if any(hmac.compare_digest(dev_key, prev) for prev in seen_keys):
            continue
        seen_keys.append(dev_key)
        nick_to_key[nick] = dev_key
        nick_to_enrolled_spki[nick] = expected_spki
        for ident in idents:
            if ident in active_keys and not hmac.compare_digest(active_keys[ident], dev_key):
                ambiguous_idents.add(ident)
                active_keys.pop(ident, None)
                ident_to_nick.pop(ident, None)
            elif ident not in ambiguous_idents:
                active_keys[ident] = dev_key
                ident_to_nick[ident] = nick

    active_primary = registry.get_active_device("mobile")
    active_primary_nick = str((active_primary or {}).get("nickname") or "").strip().lower()
    raw_history = raw_data.get("history") if isinstance(raw_data, dict) else None
    if isinstance(raw_history, list):
        for h in raw_history:
            if not isinstance(h, dict):
                continue
            if str(h.get("slot") or "").strip().lower() != "mobile":
                continue
            if str(h.get("event") or "").strip().lower() not in ("revoked", "rotated_out"):
                continue
            h_spki = str(h.get("spki_sha256") or "").strip().lower()
            if _HEX64_RE.fullmatch(h_spki):
                all_named_idents.add(f"spki:{h_spki}")
            h_nick = str(h.get("nickname") or "").strip().lower()
            if h_nick and h_nick != active_primary_nick:
                for raw_val in (
                    h_nick,
                    f"slot:mobile:{h_nick}",
                    f"mobile:{h_nick}",
                    str(h.get("subslot_device_id") or ""),
                ):
                    for tok in _normalize_mobile_viewer_aliases(raw_val):
                        all_named_idents.add(tok)

    return active_keys, all_named_idents, ident_to_nick, nick_to_key, nick_to_enrolled_spki


def _load_named_mobile_e2ee_keys(
    secrets_dir: Path,
    registry: DeviceRegistry,
    *,
    owner_hash: str,
    primary_key: bytes,
) -> tuple[dict[str, bytes], set[str]]:
    """Load isolated 32-byte E2EE keys for active non-revoked named mobile devices."""
    active_keys, all_named_idents, _ident_to_nick, _nick_to_key, _nick_to_spki = _load_named_mobile_e2ee_catalog(
        secrets_dir,
        registry,
        owner_hash=owner_hash,
        primary_key=primary_key,
    )
    return active_keys, all_named_idents


def _extract_primary_mobile_identity(registry: DeviceRegistry) -> tuple[set[str], str, bool]:
    """Return (primary_mobile_idents, enrolled_spki_sha256, primary_revoked) for the primary mobile slot.

    - primary_revoked=False, enrolled_spki="" when no primary mobile was ever enrolled.
    - primary_revoked=True, enrolled_spki="" when primary mobile was enrolled and revoked/inactive.
    - primary_revoked=False, enrolled_spki=<64-hex> when primary mobile is active and non-revoked.
    """
    raw_data = getattr(registry, "_data", None)
    slots = raw_data.get("slots") if isinstance(raw_data, dict) else None
    raw_mobile = slots.get("mobile") if isinstance(slots, dict) else None
    if raw_mobile is None:
        raw_history = raw_data.get("history") if isinstance(raw_data, dict) else None
        had_mobile_revocation = isinstance(raw_history, list) and any(
            isinstance(h, dict)
            and str(h.get("slot") or "").strip().lower() == "mobile"
            and str(h.get("event") or "").strip().lower() in ("revoked", "rotated_out")
            for h in raw_history
        )
        return set(), "", had_mobile_revocation
    if not isinstance(raw_mobile, dict):
        return set(), "", True
    revoked_spkis = {str(x).strip().lower() for x in getattr(registry, "revoked_spkis", ()) if str(x).strip()}
    status = str(raw_mobile.get("status") or "").strip().lower()
    raw_spki = str(raw_mobile.get("spki_sha256") or "").strip().lower()
    if status != "active" or not _HEX64_RE.fullmatch(raw_spki) or raw_spki in revoked_spkis:
        return set(), "", True
    idents: set[str] = {f"spki:{raw_spki}"}
    nick = str(raw_mobile.get("nickname") or "").strip().lower()
    for raw_val in (
        nick,
        f"slot:mobile:{nick}" if nick else "",
        f"mobile:{nick}" if nick else "",
        str(raw_mobile.get("device_id") or ""),
        str(raw_mobile.get("subslot_device_id") or ""),
    ):
        for tok in _normalize_mobile_viewer_aliases(raw_val):
            idents.add(tok)
    return idents, raw_spki, False


def _load_stream_viewer_spki_bindings(secrets_dir: Path) -> tuple[dict[str, dict[str, Any]], bool]:
    """Read stream_viewer_spki_bindings.json with 0600 + O_NOFOLLOW checks.

    Returns (bindings, ok). Missing file returns ({}, True). Symlinks, unsafe permissions,
    non-regular files, oversized files, or malformed records fail closed with ({}, False).
    """
    path = secrets_dir / _STREAM_VIEWER_SPKI_BINDINGS_FILE
    if is_link_or_junction(path):
        return {}, False
    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    try:
        fd = os.open(path, flags)
    except FileNotFoundError:
        return {}, True
    except OSError:
        return {}, False
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return {}, False
        if os.name == "posix":
            if st.st_uid != os.getuid():
                return {}, False
            if stat.S_IMODE(st.st_mode) & 0o077:
                return {}, False
        raw = _read_fd_bounded(fd, _MAX_STREAM_VIEWER_SPKI_BINDINGS_BYTES)
        if raw is None:
            return {}, False
    except OSError:
        return {}, False
    finally:
        os.close(fd)

    try:
        doc = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return {}, False
    if not isinstance(doc, dict) or len(doc) > _MAX_STREAM_VIEWER_SPKI_BINDINGS:
        return {}, False

    validated: dict[str, dict[str, Any]] = {}
    for spki, rec in doc.items():
        if not isinstance(spki, str) or not _HEX64_RE.fullmatch(spki):
            return {}, False
        if not isinstance(rec, dict):
            return {}, False
        is_primary = rec.get("is_primary")
        raw_nick = rec.get("nickname")
        bound_at_ms = rec.get("bound_at_ms")
        raw_dev_spki = rec.get("device_spki_sha256", "")
        if not isinstance(is_primary, bool):
            return {}, False
        if not isinstance(raw_nick, str):
            return {}, False
        if not isinstance(raw_dev_spki, str):
            return {}, False
        clean_dev_spki = raw_dev_spki.strip().lower()
        if clean_dev_spki and not _HEX64_RE.fullmatch(clean_dev_spki):
            return {}, False
        clean_nick = raw_nick.strip().lower()
        if is_primary:
            if clean_nick:
                return {}, False
        else:
            if not _NAMED_DEVICE_NICK_RE.fullmatch(clean_nick):
                return {}, False
            if not _HEX64_RE.fullmatch(clean_dev_spki):
                return {}, False
        if isinstance(bound_at_ms, bool) or not isinstance(bound_at_ms, int) or bound_at_ms < 0:
            return {}, False
        validated[spki] = {
            "nickname": clean_nick,
            "is_primary": is_primary,
            "bound_at_ms": bound_at_ms,
            "device_spki_sha256": clean_dev_spki,
        }
    return validated, True


def _save_stream_viewer_spki_bindings(
    secrets_dir: Path,
    bindings: dict[str, dict[str, Any]],
    *,
    prefer_spki: str = "",
) -> dict[str, dict[str, Any]]:
    """Prune per-device (8) and globally (64) by recency and atomically write stream_viewer_spki_bindings.json (0600 O_NOFOLLOW)."""
    path = secrets_dir / _STREAM_VIEWER_SPKI_BINDINGS_FILE
    if is_link_or_junction(path):
        raise OSError(errno.ELOOP, f"Refusing symlink/junction: {path.name}")
    ordered = sorted(
        bindings.items(),
        key=lambda item: (int(item[1].get("bound_at_ms", 0)), item[0] == prefer_spki, item[0]),
        reverse=True,
    )
    per_device_kept: list[tuple[str, dict[str, Any]]] = []
    bucket_counts: dict[tuple[bool, str], int] = {}
    for spki, rec in ordered:
        bucket = (bool(rec.get("is_primary", False)), str(rec.get("nickname") or "").strip().lower())
        cnt = bucket_counts.get(bucket, 0)
        if cnt >= _MAX_STREAM_VIEWER_SPKI_BINDINGS_PER_DEVICE:
            continue
        bucket_counts[bucket] = cnt + 1
        per_device_kept.append((spki, rec))
    pruned = {spki: dict(rec) for spki, rec in per_device_kept[:_MAX_STREAM_VIEWER_SPKI_BINDINGS]}
    payload = json.dumps(pruned, sort_keys=True, separators=(",", ":")).encode("utf-8")
    atomic_write_regular_file(path, payload, mode=0o600)
    return pruned


def _resolve_min_stream_cert_epoch(registry: DeviceRegistry) -> tuple[int | None, str]:
    raw_reg_epoch = getattr(registry, "min_stream_cert_epoch", 1)
    if raw_reg_epoch is None or raw_reg_epoch == "":
        reg_min_epoch = 1
    elif isinstance(raw_reg_epoch, bool):
        return None, "registry min_stream_cert_epoch must be a positive integer >= 1"
    elif isinstance(raw_reg_epoch, int):
        if raw_reg_epoch < 1:
            return None, "registry min_stream_cert_epoch must be >= 1"
        reg_min_epoch = raw_reg_epoch
    elif isinstance(raw_reg_epoch, str):
        s_reg = raw_reg_epoch.strip()
        if not s_reg:
            reg_min_epoch = 1
        elif not (s_reg.isascii() and s_reg.isdigit()) or int(s_reg) < 1:
            return None, "registry min_stream_cert_epoch must be a positive integer >= 1"
        else:
            reg_min_epoch = int(s_reg)
    else:
        return None, "registry min_stream_cert_epoch must be a positive integer >= 1"

    raw_env_epoch = os.environ.get("CHAOS_MIN_STREAM_CERT_EPOCH", "").strip()
    if not raw_env_epoch:
        env_min_epoch = 1
    elif not (raw_env_epoch.isascii() and raw_env_epoch.isdigit()) or int(raw_env_epoch) < 1:
        return None, "CHAOS_MIN_STREAM_CERT_EPOCH must be a positive integer >= 1"
    else:
        env_min_epoch = int(raw_env_epoch)
    return max(1, reg_min_epoch, env_min_epoch), ""


def _resolve_user_agent(default_ua: str) -> str:
    raw = os.environ.get("CHAOS_CONTROL_USER_AGENT", "")
    if not raw:
        return default_ua
    if len(raw) > 256:
        raise ValueError("CHAOS_CONTROL_USER_AGENT must not exceed 256 characters")
    if any(not (0x20 <= ord(ch) <= 0x7E) for ch in raw):
        raise ValueError("CHAOS_CONTROL_USER_AGENT must contain only printable ASCII characters (0x20-0x7E)")
    return raw.strip() or default_ua


DEFAULT_USER_AGENT = _resolve_user_agent(f"ChaosControl-Desktop/{APP_VERSION}")


def _load_bridge_module() -> Any:
    bridge_path = Path(__file__).resolve().parent / "shaft_mcp_bridge.py"
    spec = importlib.util.spec_from_file_location("chaos_desktop_shaft_mcp_bridge", bridge_path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _load_sibling_module(mod_name: str, filename: str) -> Any:
    mod_path = Path(__file__).resolve().parent / filename
    if not mod_path.is_file():
        return None
    spec = importlib.util.spec_from_file_location(mod_name, mod_path)
    if spec is None or spec.loader is None:
        return None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[mod_name] = mod
    spec.loader.exec_module(mod)
    return mod


_bridge = _load_bridge_module()
DesktopBatchExecutor = _bridge.DesktopBatchExecutor
_shaft_client_mod = _load_sibling_module("chaos_desktop_shaft_mcp_client", "shaft_mcp_client.py")
_guide_hud_mod = _load_sibling_module("chaos_desktop_guide_hud", "guide_hud.py")
_ios_companion_mod = _load_sibling_module("chaos_desktop_ios_companion", "ios_companion.py")
_cross_os_media_mod = _load_sibling_module("chaos_desktop_cross_os_media_input_bridge", "cross_os_media_input_bridge.py")
_input_takeover_mod = _load_sibling_module("chaos_desktop_input_takeover", "input_takeover.py")
_acp_mux_mod = _load_sibling_module("chaos_desktop_acp_worker_mux", "acp_worker_mux.py")
_sandbox_mod = _load_sibling_module("chaos_desktop_sandbox_runner", "sandbox_runner.py")
_stream_backend_mod = _load_sibling_module("chaos_desktop_stream_backend", "desktop_stream_backend.py")
_file_transfer_mod = _load_sibling_module("chaos_file_transfer_backend", "file_transfer_backend.py")
_FILE_TRANSFER_VERBS: frozenset[str] = frozenset(
    {
        "file.list",
        "file.upload.init",
        "file.upload.chunk",
        "file.upload.commit",
        "file.download.init",
        "file.download.chunk",
        "file.download.verify",
        "file.cancel",
    }
)

_CORE_MOD_CACHE: dict[str, Any] = {}
_MAX_MIRROR_VIEWERS = 32
_MAX_MIRROR_VIEWER_ID_LEN = 128
_MAX_HEARTBEAT_RESPONSE_BYTES = 65_536
_ORIG_URLOPEN = urllib.request.urlopen


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> Any:
        return None


def _open_heartbeat_request(req: urllib.request.Request, *, timeout: float) -> Any:
    if urllib.request.urlopen is not _ORIG_URLOPEN:
        return urllib.request.urlopen(req, timeout=timeout)
    opener = urllib.request.build_opener(_NoRedirectHandler(), urllib.request.ProxyHandler({}))
    return opener.open(req, timeout=timeout)


def _read_bounded_bytes(resp: Any, max_bytes: int) -> bytes:
    try:
        raw = resp.read(max_bytes + 1)
    except TypeError:
        raw = resp.read()
    if len(raw) > max_bytes:
        raise ValueError(f"response exceeds maximum {max_bytes} bytes")
    return raw
_GC_CYCLE_INTERVAL = 64
_MAX_HEARTBEAT_HISTORY = 128
_MAX_LEASE_HISTORY = 128
_MAX_DIAG_RING = 128
_DIAG_RING: collections.deque[dict[str, Any]] = collections.deque(maxlen=_MAX_DIAG_RING)


def _get_rss_mib() -> float | None:
    """Return current process RSS in MiB using stdlib /proc/self/status or resource fallback."""
    status_path = Path("/proc/self/status")
    if status_path.is_file():
        try:
            for line in status_path.read_text(encoding="utf-8", errors="ignore").splitlines():
                if line.startswith("VmRSS:"):
                    parts = line.split()
                    if len(parts) >= 2 and parts[1].isdigit():
                        return round(int(parts[1]) / 1024.0, 2)
        except OSError:
            pass
    try:
        import resource

        ru = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        divisor = (1024.0 * 1024.0) if sys.platform == "darwin" else 1024.0
        return round(float(ru) / divisor, 2)
    except Exception:
        return None


def _spki_b64_to_pem(spki_b64: str) -> str:
    clean = "".join(str(spki_b64 or "").split())
    lines = [clean[i : i + 64] for i in range(0, len(clean), 64)]
    return "-----BEGIN PUBLIC KEY-----\n" + "\n".join(lines) + "\n-----END PUBLIC KEY-----\n"


def enforce_compiled_crypto_for_daemon(*, allow_pure_python_test_crypto: bool = False) -> dict[str, Any]:
    """Fail-loud unless compiled `cryptography` is loaded or explicit test override is set."""
    env_override = os.environ.get("CHAOS_ALLOW_PURE_PYTHON_TEST_CRYPTO", "").strip() == "1"
    allowed = bool(allow_pure_python_test_crypto or env_override)
    compiled = bool(getattr(cc, "_HAS_CRYPTOGRAPHY", False))
    if compiled:
        return {"ok": True, "compiled": True, "override": False}
    if allowed:
        return {"ok": True, "compiled": False, "override": True}
    payload = {
        "event": "crypto_backend_compiled_required",
        "error_code": "CRYPTO_BACKEND_COMPILED_REQUIRED",
        "python": sys.executable,
        "detail": (
            "Refusing to run standalone desktop daemon on slow pure-Python crypto fallback; "
            "use a venv with compiled `cryptography` or pass --allow-pure-python-test-crypto."
        ),
    }
    safe_stdio_write(sys.stderr, json.dumps(payload, sort_keys=True) + "\n")
    raise cc.ChaosSecurityError(
        "CRYPTO_BACKEND_COMPILED_REQUIRED",
        "Compiled `cryptography` backend is required for daemon operation",
    )

MAX_BATCH_TIMEOUT_MS = 300_000
MIN_BATCH_TIMEOUT_MS = 1_000
DEFAULT_INTERACTIVE_TIMEOUT_S = 20.0
DEFAULT_BROWSER_BATCH_TIMEOUT_S = 60.0
PROGRESS_HEARTBEAT_INTERVAL_S = 10.0


def _payload_has_browser_cmd(obj: Any) -> bool:
    if not isinstance(obj, dict):
        return False
    cmd = str(obj.get("cmd") or "").strip().lower()
    if cmd.startswith("browser."):
        return True
    for key in ("steps", "item_groups", "waves", "items"):
        seq = obj.get(key)
        if isinstance(seq, list):
            for entry in seq:
                if _payload_has_browser_cmd(entry):
                    return True
    return False


def _sanitize_positive_timeout_ms(raw: Any) -> int | None:
    if raw is None or isinstance(raw, bool):
        return None
    if isinstance(raw, int):
        return raw if raw > 0 else None
    return None


def _resolve_batch_timeout_s(
    payload: Any,
    *,
    task_dict: Any | None = None,
    default_ms: int | None = None,
) -> float:
    is_v3_env = isinstance(payload, dict) and cc.is_chaos_envelope_v3(payload)
    # For ChaosEnvelope v3, NEVER trust unsigned outer payload timeout/cmd fields; use verified task_dict only.
    sources = (task_dict,) if is_v3_env else (task_dict, payload)
    raw: int | None = None
    for src in sources:
        if isinstance(src, dict):
            cand = _sanitize_positive_timeout_ms(src.get("batch_timeout_ms"))
            if cand is None:
                cand = _sanitize_positive_timeout_ms(src.get("timeout_ms"))
            if cand is not None:
                raw = cand
                break
    if raw is None:
        raw = _sanitize_positive_timeout_ms(default_ms)
    if raw is not None:
        clamped_ms = max(MIN_BATCH_TIMEOUT_MS, min(MAX_BATCH_TIMEOUT_MS, raw))
        return clamped_ms / 1000.0
    if any(_payload_has_browser_cmd(src) for src in sources):
        return DEFAULT_BROWSER_BATCH_TIMEOUT_S
    return DEFAULT_INTERACTIVE_TIMEOUT_S


_MAX_CONFIG_BYTES = 65_536
_MAX_SECRET_BYTES = 4_096
_MAX_TASK_BYTES = 2 * 1024 * 1024
_MAX_WS_MESSAGE_BYTES = 8 * 1024 * 1024
_WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
_WS_BACKOFF_SCHEDULE_S: tuple[float, ...] = (1.0, 2.0, 4.0, 8.0, 15.0, 30.0, 60.0, 120.0)
_WS_STABLE_RESET_S: float = 15.0
_HB_BACKOFF_MAX_S: float = 120.0
_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "::1", "localhost"})


def _compute_ws_backoff_delay_s(
    schedule: tuple[float, ...],
    attempt: int,
    *,
    rng: Any = None,
) -> float:
    """Compute bounded +/-25% jittered WS reconnect delay."""
    eff_sched = schedule or _WS_BACKOFF_SCHEDULE_S
    idx = min(max(attempt - 1, 0), len(eff_sched) - 1)
    base = float(eff_sched[idx])
    lo = min(eff_sched)
    hi = max(eff_sched)
    rand_fn = rng.uniform if rng is not None else random.uniform
    jitter = float(rand_fn(-0.25, 0.25)) * base
    return max(lo, min(hi, base + jitter))
_VALID_SERVER_WS_OPCODES = frozenset({0x0, 0x1, 0x2, 0x8, 0x9, 0xA})
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_SAFE_TASK_ID_RE = re.compile(r"[^A-Za-z0-9._-]+")


def safe_stdio_write(stream: Any, text: str) -> bool:
    """Guard detached daemon stdout/stderr writes against BrokenPipeError / EPIPE (#181)."""
    try:
        stream.write(text)
        if hasattr(stream, "flush"):
            stream.flush()
        return True
    except BrokenPipeError:
        return False
    except OSError as exc:
        if getattr(exc, "errno", None) == 32:  # EPIPE
            return False
        return False


def install_proactor_accept_reset_shield(loop: asyncio.AbstractEventLoop) -> dict[str, int]:
    """Shield asyncio ProactorEventLoop from transient WinError 10054 ConnectionResetError on accept() (#181)."""
    stats = {"suppressed_resets": 0}
    prev_handler = loop.get_exception_handler()

    def _shielded_handler(active_loop: asyncio.AbstractEventLoop, context: dict[str, Any]) -> None:
        exc = context.get("exception")
        winerror = getattr(exc, "winerror", None)
        if isinstance(exc, ConnectionResetError) and (winerror in (10054, None)):
            stats["suppressed_resets"] += 1
            return
        if prev_handler is not None:
            prev_handler(active_loop, context)
        else:
            active_loop.default_exception_handler(context)

    loop.set_exception_handler(_shielded_handler)
    return stats


class LoopbackCapabilityGate:
    """Enforce consume-vs-admin loopback bearer split & x-chaos-csrf header on local HTTP endpoints (#181)."""

    def __init__(
        self,
        *,
        consume_token: str | None = None,
        admin_token: str | None = None,
    ) -> None:
        c_tok = str(consume_token if consume_token is not None else os.environ.get("CHAOS_LOOPBACK_CONSUME_TOKEN", "")).strip()
        a_tok = str(admin_token if admin_token is not None else os.environ.get("CHAOS_LOOPBACK_ADMIN_TOKEN", "")).strip()
        if c_tok and a_tok and hmac.compare_digest(c_tok.encode("utf-8"), a_tok.encode("utf-8")):
            raise ValueError("LOOPBACK_TOKENS_MUST_BE_DISTINCT")
        self._consume_token = c_tok
        self._admin_token = a_tok

    def authorize(
        self,
        *,
        capability: str,
        bearer_token: str,
        headers: dict[str, str] | None = None,
        expected_port: int | None = None,
    ) -> dict[str, Any]:
        cap = str(capability or "").strip().lower()
        if cap not in ("consume", "admin"):
            return {"ok": False, "error_code": "LOOPBACK_UNKNOWN_CAPABILITY", "max_approvals": 1}
        if expected_port is not None:
            if isinstance(expected_port, bool) or not isinstance(expected_port, int) or not (1 <= expected_port <= 65535):
                return {"ok": False, "error_code": "LOOPBACK_INVALID_PORT", "max_approvals": 1}
        low_hdrs = {str(k).lower(): str(v).strip() for k, v in (headers or {}).items()}
        host = low_hdrs.get("host", "").lower()
        if expected_port is not None:
            allowed_hosts = {f"127.0.0.1:{expected_port}", f"localhost:{expected_port}", f"[::1]:{expected_port}"}
            if host not in allowed_hosts:
                return {"ok": False, "error_code": "LOOPBACK_HOST_DENIED", "max_approvals": 1}
        else:
            host_match = re.fullmatch(r"(127\.0\.0\.1|localhost|\[::1\])(?::([1-9][0-9]{0,4}))?", host)
            if not host_match or (host_match.group(2) is not None and int(host_match.group(2)) > 65535):
                return {"ok": False, "error_code": "LOOPBACK_HOST_DENIED", "max_approvals": 1}
        origin = low_hdrs.get("origin", "")
        if origin:
            norm_origin = origin.lower()
            if expected_port is not None:
                allowed_origins = {
                    f"{scheme}://{lb_host}:{expected_port}"
                    for scheme in ("http", "https")
                    for lb_host in ("127.0.0.1", "localhost", "[::1]")
                }
                if norm_origin not in allowed_origins:
                    return {"ok": False, "error_code": "LOOPBACK_ORIGIN_DENIED", "max_approvals": 1}
            else:
                orig_match = re.fullmatch(
                    r"https?://(127\.0\.0\.1|localhost|\[::1\])(?::([1-9][0-9]{0,4}))?",
                    norm_origin,
                )
                if not orig_match or (orig_match.group(2) is not None and int(orig_match.group(2)) > 65535):
                    return {"ok": False, "error_code": "LOOPBACK_ORIGIN_DENIED", "max_approvals": 1}
        if low_hdrs.get("x-chaos-csrf") != "1":
            return {"ok": False, "error_code": "LOOPBACK_CSRF_HEADER_REQUIRED", "max_approvals": 1}

        provided = str(bearer_token or "").strip()
        expected = self._consume_token if cap == "consume" else self._admin_token
        if len(expected) < 16 or len(provided) < 16:
            return {"ok": False, "error_code": "LOOPBACK_TOKEN_MISSING_OR_WEAK", "max_approvals": 1}
        if not hmac.compare_digest(provided.encode("utf-8"), expected.encode("utf-8")):
            return {"ok": False, "error_code": "LOOPBACK_CAPABILITY_FORBIDDEN", "max_approvals": 1}
        return {"ok": True, "capability": cap, "max_approvals": 1}


def _log_diag(scope: str, exc: BaseException) -> None:
    _DIAG_RING.append({
        "scope": str(scope)[:64],
        "exc_type": type(exc).__name__,
        "ts_ms": int(time.time() * 1000),
    })
    safe_stdio_write(sys.stderr, f"[desktop_daemon] {scope}: {type(exc).__name__}\n")


def _der_read_tlv(buf: bytes, offset: int) -> tuple[int, int, int, int]:
    """Return (tag, header_end, value_end, next_offset) for one minimal ASN.1 DER TLV."""
    if offset + 2 > len(buf):
        raise ValueError("Truncated DER TLV header")
    tag = buf[offset]
    first_len = buf[offset + 1]
    if first_len < 0x80:
        length = first_len
        hdr_end = offset + 2
    else:
        num_bytes = first_len & 0x7F
        if num_bytes == 0 or num_bytes > 4 or offset + 2 + num_bytes > len(buf):
            raise ValueError("Invalid DER length encoding")
        len_bytes = buf[offset + 2 : offset + 2 + num_bytes]
        if len_bytes[0] == 0:
            raise ValueError("Non-minimal DER length encoding")
        length = int.from_bytes(len_bytes, "big")
        if length < 0x80 or (num_bytes > 1 and length < (1 << (8 * (num_bytes - 1)))):
            raise ValueError("Non-minimal DER length encoding")
        hdr_end = offset + 2 + num_bytes
    val_end = hdr_end + length
    if val_end > len(buf):
        raise ValueError("Truncated DER TLV payload")
    return tag, hdr_end, val_end, val_end


def _extract_cert_spki_sha256(cert_der: bytes) -> str:
    """Pure-stdlib X.509 DER SubjectPublicKeyInfo SHA-256 extractor."""
    tag, hdr_end, cert_end, _ = _der_read_tlv(cert_der, 0)
    if tag != 0x30 or cert_end != len(cert_der):
        raise ValueError("Certificate is not a valid DER SEQUENCE")
    tbs_tag, tbs_hdr, tbs_end, _ = _der_read_tlv(cert_der, hdr_end)
    if tbs_tag != 0x30:
        raise ValueError("Missing TBSCertificate SEQUENCE")
    pos = tbs_hdr
    first_tag, _, _, next_pos = _der_read_tlv(cert_der, pos)
    if first_tag == 0xA0:  # optional explicit [0] version
        pos = next_pos
    # Skip serialNumber, signature, issuer, validity, subject (5 fields).
    for _ in range(5):
        _, _, _, pos = _der_read_tlv(cert_der, pos)
    spki_tag, _, _, spki_end = _der_read_tlv(cert_der, pos)
    if spki_tag != 0x30 or spki_end > tbs_end:
        raise ValueError("Missing SubjectPublicKeyInfo SEQUENCE")
    return hashlib.sha256(cert_der[pos:spki_end]).hexdigest()


def _normalize_ws_url(raw_url: str) -> str:
    clean = (raw_url or "").strip()
    if not clean:
        return ""
    parsed_in = urllib.parse.urlsplit(clean)
    scheme = parsed_in.scheme.lower()
    if scheme == "https":
        scheme = "wss"
    elif scheme == "http":
        scheme = "ws"
    if scheme not in ("ws", "wss") or not parsed_in.hostname:
        return ""
    host = parsed_in.hostname.strip().lower()
    if scheme == "ws" and host not in _LOOPBACK_HOSTS:
        raise cc.ChaosSecurityError(
            "INSECURE_RELAY_WS_URL",
            f"Refusing plaintext ws:// connection to non-loopback host {host!r}; use wss://",
        )
    path = (parsed_in.path or "").rstrip("/")
    if not path.endswith("/ws"):
        path = f"{path}/ws"
    return urllib.parse.urlunsplit((scheme, parsed_in.netloc, path, "", ""))


def resolve_desktop_relay_ws_url(
    secrets_dir: Path,
    *,
    explicit_relay_ws_url: str = "",
    explicit_relay_url: str = "",
    resolved_http_url: str = "",
) -> str:
    if explicit_relay_url == "__DISABLE__":
        return ""
    cand = (explicit_relay_ws_url or os.environ.get("CHAOS_RELAY_WS_URL", "")).strip()
    desk_cfg_doc: dict[str, Any] | None = None
    desk_cfg = secrets_dir / "desktop_relay_config.json"
    if not cand and os.path.lexists(desk_cfg):
        try:
            desk_cfg_doc = _read_settings_safe(desk_cfg, _MAX_CONFIG_BYTES)
            if desk_cfg_doc is not None:
                cand = str(desk_cfg_doc.get("relay_ws_url") or "").strip()
        except (OSError, ValueError, TypeError) as exc:
            _log_diag("read_desktop_relay_config", exc)
    vault_cfg = secrets_dir / "mobile_pairing_vault_v2.json"
    if not cand and os.path.lexists(vault_cfg):
        try:
            doc = _read_settings_safe(vault_cfg, _MAX_CONFIG_BYTES)
            if doc is not None and (desk_cfg_doc is not None or explicit_relay_url or os.environ.get("CHAOS_RELAY_URL")):
                cand = str(doc.get("relay_ws_url") or "").strip()
        except (OSError, ValueError, TypeError) as exc:
            _log_diag("read_pairing_vault_ws", exc)
    if not cand:
        cand = (explicit_relay_url or resolved_http_url).strip()
    return _normalize_ws_url(cand)


def _derive_http_base_from_url(raw_url: str) -> str:
    clean = (raw_url or "").strip()
    if not clean:
        return ""
    parsed = urllib.parse.urlsplit(clean)
    scheme = parsed.scheme.lower()
    if scheme == "wss":
        scheme = "https"
    elif scheme == "ws":
        scheme = "http"
    if scheme not in ("http", "https") or not parsed.netloc:
        return ""
    path = parsed.path or ""
    if path.endswith("/ws"):
        path = path[:-3]
    return urllib.parse.urlunsplit((scheme, parsed.netloc, path.rstrip("/"), "", "")).rstrip("/")


def resolve_desktop_transport_candidates(
    secrets_dir: Path,
    *,
    relay_http_url: str = "",
    relay_ws_url: str = "",
    relay_spki_pins: tuple[str, ...] = (),
    tunnel_url: str = "",
    tunnel_ws_url: str = "",
    lan_url: str = "",
    lan_ws_url: str = "",
    local_relay_url: str = "",
    ccb1_beacon: str = "",
    e2ee_master_key: bytes | None = None,
    owner_hash: str = "",
) -> tuple[TransportCandidate, ...]:
    """Resolve ordered lan / tunnel / relay candidates from args, env, config, and optional CCB1 beacon."""
    desk_cfg_doc: dict[str, Any] = {}
    desk_cfg = secrets_dir / "desktop_relay_config.json"
    if os.path.lexists(desk_cfg):
        try:
            loaded = _read_settings_safe(desk_cfg, _MAX_CONFIG_BYTES)
            if isinstance(loaded, dict):
                desk_cfg_doc = loaded
        except (OSError, ValueError, TypeError) as exc:
            _log_diag("read_desktop_transport_config", exc)

    eff_local_relay = (
        local_relay_url
        or os.environ.get("CHAOS_LOCAL_RELAY_URL", "")
        or str(desk_cfg_doc.get("local_relay_url") or "")
    ).strip()
    eff_tunnel_http = (
        tunnel_url
        or os.environ.get("CHAOS_TUNNEL_URL", "")
        or str(desk_cfg_doc.get("tunnel_http_url") or "")
    ).strip()
    eff_tunnel_ws = (
        tunnel_ws_url
        or os.environ.get("CHAOS_TUNNEL_WS_URL", "")
        or str(desk_cfg_doc.get("tunnel_ws_url") or "")
        or eff_tunnel_http
    ).strip()
    eff_lan_http = (
        lan_url
        or os.environ.get("CHAOS_LAN_URL", "")
        or str(desk_cfg_doc.get("lan_http_url") or "")
    ).strip()
    eff_lan_ws = (
        lan_ws_url
        or os.environ.get("CHAOS_LAN_WS_URL", "")
        or str(desk_cfg_doc.get("lan_ws_url") or "")
        or eff_lan_http
    ).strip()

    if eff_tunnel_http and eff_tunnel_http.lower().startswith(("ws://", "wss://")):
        eff_tunnel_http = _derive_http_base_from_url(eff_tunnel_http)
    if eff_lan_http and eff_lan_http.lower().startswith(("ws://", "wss://")):
        eff_lan_http = _derive_http_base_from_url(eff_lan_http)

    candidates = list(
        build_transport_candidates_from_urls(
            relay_http_url=relay_http_url,
            relay_ws_url=relay_ws_url,
            relay_spki_pin=relay_spki_pins[0] if relay_spki_pins else "",
            tunnel_http_url=eff_tunnel_http,
            tunnel_ws_url=eff_tunnel_ws,
            lan_http_url=eff_lan_http,
            lan_ws_url=eff_lan_ws,
        )
    )

    if eff_local_relay:
        try:
            lp = urllib.parse.urlsplit(eff_local_relay)
            l_host = (lp.hostname or "").strip().lower()
            l_port = lp.port
            if (
                lp.scheme.lower() in ("http", "https", "ws", "wss")
                and l_host in ("127.0.0.1", "localhost", "::1")
                and lp.username is None
                and lp.password is None
                and not lp.fragment
                and (l_port is None or (1 <= l_port <= 65535))
            ):
                if lp.scheme.lower() in ("ws", "wss"):
                    local_http = _derive_http_base_from_url(eff_local_relay)
                    local_ws = _normalize_ws_url(eff_local_relay)
                else:
                    local_http = eff_local_relay.rstrip("/")
                    ws_scheme = "wss" if lp.scheme.lower() == "https" else "ws"
                    path = (lp.path or "").rstrip("/")
                    if not path.endswith("/ws"):
                        path = f"{path}/ws"
                    local_ws = urllib.parse.urlunsplit((ws_scheme, lp.netloc, path, "", ""))
                local_cand = TransportCandidate(
                    kind="lan",
                    ws_url=local_ws,
                    http_url=local_http,
                    priority=-1,
                )
                candidates = [c for c in candidates if c.kind != "lan"]
                candidates.insert(0, local_cand)
        except (cc.ChaosSecurityError, ValueError, TypeError) as exc:
            _log_diag("resolve_local_relay_url", exc)

    eff_beacon = (
        ccb1_beacon
        or os.environ.get("CHAOS_CCB1_BEACON", "")
        or str(desk_cfg_doc.get("ccb1_beacon") or "")
    ).strip()
    if eff_beacon and e2ee_master_key and owner_hash:
        try:
            payload = decode_ccb1_beacon(
                eff_beacon,
                e2ee_master_key=e2ee_master_key,
                owner_hash=owner_hash,
            )
            by_kind: dict[str, TransportCandidate] = {c.kind: c for c in candidates}
            for bc in payload.transports:
                existing = by_kind.get(bc.kind)
                if existing is not None and existing.spki_pin_sha256 and not bc.spki_pin_sha256:
                    bc = TransportCandidate(
                        kind=bc.kind,
                        ws_url=bc.ws_url,
                        http_url=bc.http_url,
                        spki_pin_sha256=existing.spki_pin_sha256,
                        priority=bc.priority,
                    )
                if existing is not None and existing.priority == -1 and bc.kind == "lan":
                    continue
                by_kind[bc.kind] = bc
            candidates = sorted(
                by_kind.values(),
                key=lambda c: (c.priority, {"lan": 0, "tunnel": 1, "relay": 2}.get(c.kind, 99)),
            )
        except (cc.ChaosSecurityError, ValueError, TypeError) as exc:
            _log_diag("decode_ccb1_beacon", exc)
    candidates.sort(key=lambda c: (c.priority, {"lan": 0, "tunnel": 1, "relay": 2}.get(c.kind, 99)))
    return tuple(candidates)


def _local_placeholder_spki_hashes(secrets_dir: Path) -> set[str]:
    hashes: set[str] = set()
    for fname in ("relay_leaf_primary.pem", "relay_leaf_standby_next.pem"):
        pem_path = secrets_dir / fname
        if os.path.islink(pem_path) or not os.path.lexists(pem_path):
            continue
        raw = read_regular_file(pem_path, limit=_MAX_SECRET_BYTES)
        if not raw:
            continue
        try:
            d = cc._stdlib_decode_priv_pem(raw.decode("utf-8"))
            pub_pt = cc._p256_scalar_mul(d, (cc._P256_GX, cc._P256_GY))
            if pub_pt is not None:
                spki_der = cc._stdlib_encode_spki_der(pub_pt)
                hashes.add(hashlib.sha256(spki_der).hexdigest().lower())
        except (cc.ChaosSecurityError, ValueError, TypeError, OverflowError) as exc:
            _log_diag("placeholder_spki_parse", exc)
            continue
    return hashes


def _require_hex64_pin(val: Any, label: str) -> str:
    clean = str(val or "").strip().lower()
    if not _HEX64_RE.fullmatch(clean):
        raise cc.ChaosSecurityError("RELAY_PIN_INVALID", f"Invalid 64-hex SPKI pin configured in {label}")
    return clean


def resolve_desktop_spki_pins(secrets_dir: Path) -> tuple[str, ...]:
    """Return explicit TLS SPKI SHA-256 pins; fail closed on malformed pins, skip only exact local dummy key hashes."""
    pins: list[str] = []
    for env_key in ("CHAOS_RELAY_SPKI_PIN_SHA256", "CHAOS_RELAY_NEXT_SPKI_PIN_SHA256"):
        raw_val = os.environ.get(env_key, "").strip()
        if raw_val:
            pins.append(_require_hex64_pin(raw_val, env_key))
    if pins:
        return tuple(dict.fromkeys(pins))

    desk_cfg = secrets_dir / "desktop_relay_config.json"
    if os.path.lexists(desk_cfg):
        doc = _read_settings_safe(desk_cfg, _MAX_CONFIG_BYTES)
        if not isinstance(doc, dict):
            raise cc.ChaosSecurityError("RELAY_PIN_INVALID", "desktop_relay_config.json must be a regular JSON object")
        if "relay_spki_pins" in doc and doc["relay_spki_pins"] is not None:
            raw_pins = doc["relay_spki_pins"]
            if not isinstance(raw_pins, list) or not raw_pins:
                raise cc.ChaosSecurityError("RELAY_PIN_INVALID", "desktop_relay_config.json relay_spki_pins must be a non-empty list")
            for item in raw_pins:
                pins.append(_require_hex64_pin(item, "desktop_relay_config.json"))
            return tuple(dict.fromkeys(pins))

    pins_file = secrets_dir / "relay_spki_pins.json"
    if os.path.lexists(pins_file):
        force_env = os.environ.get("CHAOS_ENFORCE_RELAY_SPKI_PIN", "").strip().lower() in ("1", "true", "yes")
        doc = _read_settings_safe(pins_file, _MAX_CONFIG_BYTES)
        if not isinstance(doc, dict):
            raise cc.ChaosSecurityError("RELAY_PIN_INVALID", "relay_spki_pins.json must be a JSON object")
        enforce = force_env or bool(doc.get("enforce"))
        dummy_hashes = set() if enforce else _local_placeholder_spki_hashes(secrets_dir)
        for key in ("relay_spki_pin_sha256", "relay_next_spki_pin_sha256"):
            raw_val = str(doc.get(key) or "").strip()
            if not raw_val:
                continue
            pin = _require_hex64_pin(raw_val, f"relay_spki_pins.json:{key}")
            if not enforce and pin in dummy_hashes:
                continue
            pins.append(pin)
    return tuple(dict.fromkeys(pins))


def _ws_xor_mask(payload: bytes, mask_key: bytes) -> bytes:
    if not payload:
        return b""
    key_stream = (mask_key * ((len(payload) + 3) // 4))[: len(payload)]
    return (int.from_bytes(payload, "big") ^ int.from_bytes(key_stream, "big")).to_bytes(len(payload), "big")


class _WsClientProtocolError(ValueError):
    """Raised when the relay sends a malformed RFC 6455 frame."""


async def _ws_read_server_frame(
    reader: asyncio.StreamReader,
    *,
    max_payload_bytes: int = _MAX_WS_MESSAGE_BYTES,
) -> tuple[bool, int, bytes]:
    hdr = await reader.readexactly(2)
    b0, b1 = hdr[0], hdr[1]
    if b0 & 0x70:
        raise _WsClientProtocolError("Unexpected reserved RSV bits in server WebSocket frame")
    if b1 & 0x80:
        raise _WsClientProtocolError("Server WebSocket frame must not be masked")
    fin = bool(b0 & 0x80)
    opcode = b0 & 0x0F
    if opcode not in _VALID_SERVER_WS_OPCODES:
        raise _WsClientProtocolError(f"Reserved server WebSocket opcode: {opcode:#x}")
    length = b1 & 0x7F
    if length == 126:
        length = struct.unpack("!H", await reader.readexactly(2))[0]
        if length < 126:
            raise _WsClientProtocolError("Non-minimal 16-bit WebSocket payload length")
    elif length == 127:
        raw_len = struct.unpack("!Q", await reader.readexactly(8))[0]
        if raw_len & (1 << 63) or raw_len < 65536:
            raise _WsClientProtocolError("Invalid or non-minimal 64-bit WebSocket payload length")
        length = raw_len
    if opcode >= 0x8 and (not fin or length > 125):
        raise _WsClientProtocolError("Invalid server WebSocket control frame")
    if length > max_payload_bytes:
        raise _WsClientProtocolError("Server WebSocket frame exceeds MAX_MESSAGE_BYTES")
    payload = await reader.readexactly(length) if length else b""
    return fin, opcode, payload


def _encode_masked_client_frame(opcode: int, payload: bytes) -> bytes:
    mask_key = os.urandom(4)
    length = len(payload)
    header = bytearray([0x80 | (opcode & 0x0F)])
    if length < 126:
        header.append(0x80 | length)
    elif length < 65536:
        header.append(0x80 | 126)
        header.extend(struct.pack("!H", length))
    else:
        header.append(0x80 | 127)
        header.extend(struct.pack("!Q", length))
    header.extend(mask_key)
    return bytes(header) + _ws_xor_mask(payload, mask_key)


class DesktopRelayWsClient:
    """Zero-dependency asyncio + ssl RFC 6455 outbound WebSocket client for `/ws?slot=desktop`."""

    def __init__(
        self,
        daemon: "StandaloneDesktopDaemon",
        *,
        relay_ws_url: str,
        relay_secret: str,
        spki_pins: tuple[str, ...] = (),
        ping_interval_s: float = 20.0,
        auth_timeout_s: float = 10.0,
        read_timeout_s: float | None = None,
        backoff_schedule_s: tuple[float, ...] = _WS_BACKOFF_SCHEDULE_S,
        ssl_context: ssl.SSLContext | None = None,
        failover: MultiTransportFailoverController | None = None,
    ) -> None:
        self.daemon = daemon
        self.relay_ws_url = _normalize_ws_url(relay_ws_url)
        self.relay_secret = relay_secret
        self.spki_pins = tuple(_require_hex64_pin(p, "DesktopRelayWsClient") for p in spki_pins)
        self.ping_interval_s = max(0.5, float(ping_interval_s))
        self.auth_timeout_s = max(1.0, float(auth_timeout_s))
        self.read_timeout_s = max(2.0, float(read_timeout_s if read_timeout_s is not None else self.ping_interval_s * 2.5))
        self.backoff_schedule_s = tuple(max(0.05, float(x)) for x in backoff_schedule_s) or (1.0,)
        self._ssl_context = ssl_context
        self.failover = failover if failover is not None else getattr(daemon, "failover", None)
        self._active_ws_kind: str = "relay"
        self._active_ws_url: str = self.relay_ws_url
        self._active_ws_pin: str = ""
        self._write_lock = asyncio.Lock()
        self._rpc_tasks: set[asyncio.Task[None]] = set()
        self._timed_out_tasks: set[asyncio.Task[Any]] = set()
        self._stream_pump_task: asyncio.Task[None] | None = None
        self._stream_display_id: str = "display-0"
        self._writer: asyncio.StreamWriter | None = None
        self._last_rx_mono: float = 0.0
        self._handshake_done: bool = False
        self._revoked: bool = False
        self.connected = False
        self._failure_recorded_for_attempt: bool = False
        self._next_ws_candidate: TransportCandidate | None = None
        self._last_error_sig: str = ""
        self._last_error_type: str = ""
        self._last_error_msg: str = ""
        self._last_error_count: int = 0

    def _build_target_url(self, ws_url: str | None = None) -> tuple[str, int, str, bool]:
        target_ws_url = ws_url if ws_url is not None else self._active_ws_url or self.relay_ws_url
        parsed = urllib.parse.urlsplit(target_ws_url)
        use_tls = parsed.scheme == "wss"
        host = (parsed.hostname or "").strip().lower()
        if not host:
            raise ValueError("Invalid relay_ws_url host")
        if not use_tls and host not in _LOOPBACK_HOSTS:
            raise cc.ChaosSecurityError("INSECURE_RELAY_WS_URL", f"Refusing non-loopback ws:// host {host!r}")
        port = parsed.port or (443 if use_tls else 80)
        with self.daemon._state_lock:
            nick = self.daemon.nickname
            plat = str(self.daemon.device_entry.get("platform") or "linux")
            want_reconn = self.daemon._pending_reconnect
        qs: dict[str, str] = {"slot": "desktop", "nickname": nick, "platform": plat}
        if want_reconn:
            qs["reconnect"] = "1"
        path = parsed.path or "/ws"
        target = f"{path}?{urllib.parse.urlencode(qs)}"
        return host, port, target, use_tls

    def _build_ssl_context(self) -> ssl.SSLContext:
        if self._ssl_context is not None:
            return self._ssl_context
        ctx = ssl.create_default_context()
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.check_hostname = True
        ctx.verify_mode = ssl.CERT_REQUIRED
        return ctx

    def _verify_peer_pin(self, writer: asyncio.StreamWriter) -> None:
        pins = (
            (self._active_ws_pin,)
            if self._active_ws_pin
            else (self.spki_pins if self._active_ws_kind == "relay" else ())
        )
        if not pins:
            return
        ssl_obj = writer.get_extra_info("ssl_object")
        if ssl_obj is None:
            raise cc.ChaosSecurityError("RELAY_PIN_MISMATCH", "Expected TLS socket for SPKI pin verification")
        cert_der = ssl_obj.getpeercert(binary_form=True)
        if not cert_der:
            raise cc.ChaosSecurityError("RELAY_PIN_MISMATCH", "Relay did not present a TLS leaf certificate")
        got_pin = _extract_cert_spki_sha256(cert_der)
        if not any(hmac.compare_digest(got_pin, pin) for pin in pins):
            raise cc.ChaosSecurityError("RELAY_PIN_MISMATCH", "Relay TLS leaf SPKI does not match pinned digest")

    async def _send_frame(self, writer: asyncio.StreamWriter, opcode: int, payload: bytes = b"") -> None:
        frame = _encode_masked_client_frame(opcode, payload)
        async with self._write_lock:
            if writer.is_closing():
                raise ConnectionError("WebSocket writer closed")
            writer.write(frame)
            await asyncio.wait_for(writer.drain(), timeout=10.0)

    async def _send_json(self, writer: asyncio.StreamWriter, obj: dict[str, Any]) -> None:
        await self._send_frame(writer, 0x1, json.dumps(obj, separators=(",", ":"), ensure_ascii=False).encode("utf-8"))

    async def _handshake(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter, host: str, port: int, target: str, use_tls: bool) -> None:
        ws_key = base64.b64encode(os.urandom(16)).decode("ascii")
        default_port = 443 if use_tls else 80
        disp_host = f"[{host}]" if ":" in host else host
        host_hdr = disp_host if port == default_port else f"{disp_host}:{port}"
        req = (
            f"GET {target} HTTP/1.1\r\n"
            f"Host: {host_hdr}\r\n"
            f"User-Agent: {DEFAULT_USER_AGENT}\r\n"
            "Upgrade: websocket\r\n"
            "Connection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {ws_key}\r\n"
            "Sec-WebSocket-Version: 13\r\n\r\n"
        )
        hs_timeout = min(10.0, max(0.2, float(getattr(self.daemon, "ws_connect_timeout_s", 10.0))))
        writer.write(req.encode("ascii"))
        await asyncio.wait_for(writer.drain(), timeout=hs_timeout)
        raw_hdr = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=hs_timeout)
        if len(raw_hdr) > 16_384:
            raise _WsClientProtocolError("Oversized WebSocket upgrade response")
        lines = raw_hdr.decode("iso-8859-1").split("\r\n")
        status_parts = lines[0].split(" ", 2) if lines else []
        if len(status_parts) < 2 or not status_parts[0].startswith("HTTP/1.") or status_parts[1] != "101":
            raise ConnectionError(f"WebSocket upgrade rejected: {lines[0] if lines else 'empty'}")
        hdrs: dict[str, str] = {}
        for line in lines[1:]:
            if ":" in line:
                k, v = line.split(":", 1)
                hdrs[k.strip().lower()] = v.strip()
        if hdrs.get("upgrade", "").lower() != "websocket":
            raise _WsClientProtocolError("Missing Upgrade: websocket header")
        if "upgrade" not in [t.strip().lower() for t in hdrs.get("connection", "").split(",")]:
            raise _WsClientProtocolError("Missing Connection: Upgrade header")
        expected_accept = base64.b64encode(hashlib.sha1((ws_key + _WS_GUID).encode("ascii")).digest()).decode("ascii")
        got_accept = hdrs.get("sec-websocket-accept", "")
        if not hmac.compare_digest(expected_accept, got_accept):
            raise _WsClientProtocolError("Invalid Sec-WebSocket-Accept digest")

    async def _read_message(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        *,
        timeout_s: float | None = None,
    ) -> dict[str, Any] | None:
        eff_timeout = self.read_timeout_s if timeout_s is None else max(0.5, float(timeout_s))
        deadline = time.monotonic() + eff_timeout
        frag_buf = bytearray()
        frag_opcode = 0
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise asyncio.TimeoutError("WebSocket message read deadline exceeded")
            try:
                fin, opcode, payload = await asyncio.wait_for(_ws_read_server_frame(reader), timeout=remaining)
            except asyncio.IncompleteReadError as exc:
                if not exc.partial and frag_opcode == 0:
                    return None
                raise
            self._last_rx_mono = time.monotonic()
            if opcode >= 0x8:
                if opcode == 0x8:
                    if len(payload) == 1:
                        raise _WsClientProtocolError("Invalid server close frame payload length")
                    try:
                        await self._send_frame(writer, 0x8, b"")
                    except (OSError, asyncio.TimeoutError, RuntimeError) as exc:
                        _log_diag("ws_close_reply", exc)
                    return None
                if opcode == 0x9:
                    await self._send_frame(writer, 0xA, payload)
                if timeout_s is None and opcode in (0x9, 0xA):
                    # Refresh idle deadline on valid control keepalive only (never extend fixed auth deadline).
                    deadline = time.monotonic() + eff_timeout
                continue
            if opcode in (0x1, 0x2):
                if frag_opcode != 0:
                    raise _WsClientProtocolError("Unexpected new data frame mid-fragmentation")
                frag_opcode = opcode
                frag_buf.clear()
                if len(payload) > _MAX_WS_MESSAGE_BYTES:
                    raise _WsClientProtocolError("WebSocket message exceeds MAX_MESSAGE_BYTES")
                frag_buf.extend(payload)
            elif opcode == 0x0 and frag_opcode != 0:
                if len(frag_buf) + len(payload) > _MAX_WS_MESSAGE_BYTES:
                    raise _WsClientProtocolError("WebSocket message exceeds MAX_MESSAGE_BYTES")
                frag_buf.extend(payload)
            else:
                raise _WsClientProtocolError("Unexpected continuation or reserved WebSocket frame")
            if not fin:
                continue
            completed_opcode = frag_opcode
            raw_msg = bytes(frag_buf)
            frag_buf.clear()
            frag_opcode = 0
            if completed_opcode != 0x1:
                continue
            obj = json.loads(raw_msg.decode("utf-8"))
            if isinstance(obj, dict):
                return obj

    def _verify_and_extract_rpc_sync(
        self,
        payload: Any,
    ) -> tuple[dict[str, Any] | None, Any | None, str | None, dict[str, Any] | None]:
        """Verify ChaosEnvelope v3 ONCE on the exec thread; return (task_dict, lease_obj, cur_nick, error_resp)."""
        if not isinstance(payload, dict) or not cc.is_chaos_envelope_v3(payload):
            return None, None, None, {
                "ok": False,
                "error_code": "ENVELOPE_REQUIRED",
                "error": "Desktop WS requires a signed ChaosEnvelope v3 payload",
            }
        should_reap = False
        revoked_nick = ""
        with self.daemon._state_lock:
            if self.daemon.disconnected_by_user or self.daemon._pending_reconnect:
                return None, None, None, {
                    "ok": False,
                    "error_code": "DEVICE_DISCONNECTED",
                    "error": "Desktop device is currently disconnected by user",
                }
            self.daemon.registry.reload()
            active_dev = self.daemon.registry.get_active_device("desktop")
            if active_dev is None or self.daemon.registry.is_spki_revoked(str(self.daemon.device_entry["spki_sha256"])):
                self._revoked = True
                should_reap = True
                revoked_nick = self.daemon.nickname
            else:
                if active_dev.get("nickname") and active_dev["nickname"] != self.daemon.nickname:
                    self.daemon.update_local_nickname(str(active_dev["nickname"]))
                revoked_snap = set(self.daemon.registry.revoked_spkis)
                cur_nick = self.daemon.nickname
        if should_reap:
            self.daemon.executor.reap_if_idle(idle_timeout_s=0.0)
            return None, None, None, {
                "ok": False,
                "error_code": "DEVICE_SPKI_REVOKED",
                "error": f"Desktop device '{revoked_nick}' has been revoked by owner",
            }
        try:
            task_dict, lease_obj = cc.open_and_verify_envelope_v3_with_lease(
                payload,
                owner_pub_spki_b64=self.daemon.vault["owner_pub_spki_b64"],
                e2ee_key=self.daemon.vault["e2ee_master_key"],
                expected_owner_hash=self.daemon.vault["owner_hash"],
                replay_cache=self.daemon.replay_cache,
                revoked_spkis=revoked_snap,
                expected_target_nickname=cur_nick,
                expected_target_slot="desktop",
                expected_device_spki_sha256=str(self.daemon.device_entry["spki_sha256"]),
            )
            return (task_dict if isinstance(task_dict, dict) else {}), lease_obj, cur_nick, None
        except Exception as exc:
            if not isinstance(exc, cc.ChaosSecurityError):
                _log_diag("rpc_envelope_verify", exc)
            return None, None, None, {
                "ok": False,
                "error_code": str(getattr(exc, "code", "ENVELOPE_VERIFICATION_FAILED")),
                "error": scrub_sensitive_telemetry(str(exc)),
            }

    def _run_rpc_envelope_sync(
        self,
        payload: Any,
        *,
        preverified: tuple[dict[str, Any], Any, str] | None = None,
    ) -> dict[str, Any]:
        if preverified is not None:
            task_dict_pre, lease_pre, cur_nick = preverified
        else:
            if not isinstance(payload, dict) or not cc.is_chaos_envelope_v3(payload):
                return {
                    "ok": False,
                    "error_code": "ENVELOPE_REQUIRED",
                    "error": "Desktop WS requires a signed ChaosEnvelope v3 payload",
                }
            should_reap = False
            with self.daemon._state_lock:
                if self.daemon.disconnected_by_user or self.daemon._pending_reconnect:
                    return {
                        "ok": False,
                        "error_code": "DEVICE_DISCONNECTED",
                        "error": "Desktop device is currently disconnected by user",
                    }
                self.daemon.registry.reload()
                active_dev = self.daemon.registry.get_active_device("desktop")
                if active_dev is None or self.daemon.registry.is_spki_revoked(str(self.daemon.device_entry["spki_sha256"])):
                    self._revoked = True
                    should_reap = True
                    revoked_nick = self.daemon.nickname
                else:
                    if active_dev.get("nickname") and active_dev["nickname"] != self.daemon.nickname:
                        self.daemon.update_local_nickname(str(active_dev["nickname"]))
                    revoked_snap = set(self.daemon.registry.revoked_spkis)
                    cur_nick = self.daemon.nickname
            if should_reap:
                self.daemon.executor.reap_if_idle(idle_timeout_s=0.0)
                return {
                    "ok": False,
                    "error_code": "DEVICE_SPKI_REVOKED",
                    "error": f"Desktop device '{revoked_nick}' has been revoked by owner",
                }
            task_dict_pre, lease_pre = None, None

        task_id = _sanitize_task_id(payload.get("task_id"), fallback="ws-rpc")
        try:
            self.daemon.executor.reload_blocked_apps()
            # Execute outside _state_lock so long browser/CLI steps never stall the WS event loop.
            # Serialization and Playwright thread affinity are enforced by _exec_pool(max_workers=1).
            locator = payload.get("locator") if isinstance(payload.get("locator"), dict) else None
            playbook_cache = None
            if locator:
                roots = locator.get("roots") if isinstance(locator.get("roots"), list) else []
                replay_step = dict(payload)
                if not str(replay_step.get("intent") or "").strip():
                    replay_step["intent"] = str(locator.get("intent") or task_id)
                replay = self.daemon.learning.replay_playbook_act(
                    replay_step,
                    str(locator.get("app") or payload.get("app") or "desktop-ws"),
                    str(locator.get("route") or "desktop"),
                    roots,
                    lambda _step, _roots: list(locator.get("selector_chain") or []),
                )
                playbook_cache = {
                    "status": replay.get("status"),
                    "model_calls": replay.get("model_calls"),
                }
            if preverified is not None and task_dict_pre is not None:
                exec_fn = getattr(self.daemon.executor, "execute_verified_envelope_v3", None)
                cls_exec_fn = getattr(type(self.daemon.executor), "execute_verified_envelope_v3", None)
                body_fn = getattr(self.daemon.executor, "_execute_verified_envelope_v3_body", None)
                if (
                    callable(body_fn)
                    and getattr(exec_fn, "__func__", None) is cls_exec_fn
                ):
                    from core.campaign_runner import enforce_upfront_lease_admission

                    enforce_upfront_lease_admission(task_dict_pre)
                    prev_active_lease = getattr(self.daemon.executor, "_active_lease", None)
                    self.daemon.executor._active_lease = lease_pre
                    try:
                        exec_res = body_fn(task_dict_pre, lease_pre, payload)
                    finally:
                        self.daemon.executor._active_lease = prev_active_lease
                else:
                    exec_res = exec_fn(
                        payload,
                        owner_pub_spki_b64=self.daemon.vault["owner_pub_spki_b64"],
                        e2ee_key=self.daemon.vault["e2ee_master_key"],
                        expected_owner_hash=self.daemon.vault["owner_hash"],
                        replay_cache=self.daemon.replay_cache,
                        revoked_spkis=set(self.daemon.registry.revoked_spkis),
                    )
            else:
                exec_res = self.daemon.executor.execute_verified_envelope_v3(
                    payload,
                    owner_pub_spki_b64=self.daemon.vault["owner_pub_spki_b64"],
                    e2ee_key=self.daemon.vault["e2ee_master_key"],
                    expected_owner_hash=self.daemon.vault["owner_hash"],
                    replay_cache=self.daemon.replay_cache,
                    revoked_spkis=revoked_snap,
                )
            if playbook_cache is not None and isinstance(exec_res, dict) and "playbook_cache" not in exec_res:
                exec_res = dict(exec_res)
                exec_res["playbook_cache"] = playbook_cache
            scrubbed = scrub_sensitive_telemetry(exec_res)
            exec_ok = bool(exec_res.get("ok", True))
            with self.daemon._state_lock:
                self.daemon.learning.record_execution_trace(
                    nickname=cur_nick,
                    slot="desktop",
                    app_or_domain=str(payload.get("app") or "desktop-ws"),
                    goal_key=task_id,
                    attempts=[{"ok": exec_ok, "cmd": "desktop-ws-batch", "steps": exec_res.get("steps_executed", 0)}],
                    verified_success=exec_ok,
                )
            return scrubbed if isinstance(scrubbed, dict) else {"ok": exec_ok, "output": scrubbed}
        except Exception as exc:
            if not isinstance(exc, cc.ChaosSecurityError):
                _log_diag("rpc_envelope_exec", exc)
            code = str(getattr(exc, "code", "EXECUTION_ERROR"))
            return {
                "ok": False,
                "error_code": code,
                "error": scrub_sensitive_telemetry(str(exc)),
            }
        finally:
            self.daemon._maybe_gc_collect()

    def _peek_verified_task_dict_for_timeout(self, payload: Any) -> dict[str, Any] | None:
        """Read-only signature check + decrypt of ChaosEnvelope v3 to resolve signed browser/timeout metadata."""
        if not isinstance(payload, dict) or not cc.is_chaos_envelope_v3(payload):
            return None
        try:
            task_dict, _lease = cc.open_and_verify_envelope_v3_with_lease(
                payload,
                owner_pub_spki_b64=self.daemon.vault["owner_pub_spki_b64"],
                e2ee_key=self.daemon.vault["e2ee_master_key"],
                expected_owner_hash=self.daemon.vault["owner_hash"],
                replay_cache=cc.BoundedReplayCache(max_entries=16),
                expected_target_nickname=self.daemon.nickname,
                expected_target_slot="desktop",
                expected_device_spki_sha256=str(self.daemon.device_entry["spki_sha256"]),
            )
            return task_dict if isinstance(task_dict, dict) else None
        except Exception:
            return None

    def _handle_stream_cert_request_sync(self, msg: dict[str, Any]) -> dict[str, Any]:
        """Verify mobile stream.cert_request on exec thread and issue an owner-signed PeerStreamCapabilityCert."""
        req_id = str(msg.get("request_id") or "").strip()[:128]
        with self.daemon._state_lock:
            if self.daemon.disconnected_by_user or self.daemon._pending_reconnect:
                return {
                    "ok": False,
                    "request_id": req_id,
                    "error_code": "DEVICE_DISCONNECTED",
                    "error": "Desktop device is currently disconnected by user",
                }
            self.daemon.registry.reload()
            active_dev = self.daemon.registry.get_active_device("desktop")
            if active_dev is None or self.daemon.registry.is_spki_revoked(str(self.daemon.device_entry["spki_sha256"])):
                self._revoked = True
                return {
                    "ok": False,
                    "request_id": req_id,
                    "error_code": "DEVICE_SPKI_REVOKED",
                    "error": f"Desktop device '{self.daemon.nickname}' has been revoked by owner",
                }
            revoked_snap = set(self.daemon.registry.revoked_spkis)
            owner_pub_spki_b64 = str(self.daemon.vault["owner_pub_spki_b64"])
            owner_hash = str(self.daemon.vault["owner_hash"])
            primary_key = bytes(self.daemon.vault["e2ee_master_key"])
            eff_min_cert_epoch, epoch_err = _resolve_min_stream_cert_epoch(self.daemon.registry)
            if eff_min_cert_epoch is None:
                return {
                    "ok": False,
                    "request_id": req_id,
                    "error_code": "STREAM_CERT_INVALID",
                    "error": epoch_err,
                }
            named_keys, all_named_idents, ident_to_nick, _nick_to_key, nick_to_enrolled_spki = _load_named_mobile_e2ee_catalog(
                self.daemon.secrets_dir,
                self.daemon.registry,
                owner_hash=owner_hash,
                primary_key=primary_key,
            )
            _primary_idents, primary_enrolled_spki, primary_revoked = _extract_primary_mobile_identity(self.daemon.registry)

        raw_priv = _read_private_secret_file(self.daemon.secrets_dir / "owner_signing_key.pem", limit=16_384)
        if raw_priv is None:
            return {
                "ok": False,
                "request_id": req_id,
                "error_code": "OWNER_SIGNING_KEY_UNAVAILABLE",
                "error": "owner_signing_key.pem is missing or has unsafe permissions/symlink",
            }
        try:
            owner_priv_pem = raw_priv.decode("utf-8")
        except UnicodeDecodeError:
            return {
                "ok": False,
                "request_id": req_id,
                "error_code": "OWNER_SIGNING_KEY_UNAVAILABLE",
                "error": "owner_signing_key.pem is not valid UTF-8 PEM",
            }

        viewer_nick = str(msg.get("viewer_nickname") or "").strip()
        if (
            not viewer_nick
            or len(viewer_nick) > 64
            or "|" in viewer_nick
            or any(not (0x20 <= ord(ch) <= 0x7E) for ch in viewer_nick)
        ):
            return {
                "ok": False,
                "request_id": req_id,
                "error_code": "STREAM_CERT_REQ_INVALID",
                "error": "viewer_nickname must be 1..64 printable ASCII characters without '|'",
            }

        viewer_spki_b64 = str(msg.get("viewer_device_spki_b64") or "").strip()
        if not viewer_spki_b64 or len(viewer_spki_b64) > 512:
            return {
                "ok": False,
                "request_id": req_id,
                "error_code": "STREAM_CERT_REQ_INVALID",
                "error": "viewer_device_spki_b64 is required",
            }
        try:
            viewer_spki_pem = _spki_b64_to_pem(viewer_spki_b64)
            viewer_spki_der = cc._decode_p256_spki_der(viewer_spki_pem)
        except Exception:
            return {
                "ok": False,
                "request_id": req_id,
                "error_code": "STREAM_CERT_REQ_INVALID",
                "error": "viewer_device_spki_b64 must be a valid ECDSA P-256 SPKI",
            }
        viewer_spki_sha256 = hashlib.sha256(viewer_spki_der).hexdigest()
        if viewer_spki_sha256 in revoked_snap:
            return {
                "ok": False,
                "request_id": req_id,
                "error_code": "STREAM_CERT_REVOKED",
                "error": "viewer_device_spki_sha256 is revoked in registry.json",
            }

        nonce = str(msg.get("nonce") or "").strip()
        if (
            len(nonce) < 16
            or len(nonce) > 128
            or "|" in nonce
            or any(not (0x21 <= ord(ch) <= 0x7E) for ch in nonce)
        ):
            return {
                "ok": False,
                "request_id": req_id,
                "error_code": "STREAM_CERT_REQ_INVALID",
                "error": "nonce must be 16..128 printable non-whitespace ASCII chars without '|'",
            }

        ts_ms = msg.get("ts_ms")
        if isinstance(ts_ms, bool) or not isinstance(ts_ms, int) or ts_ms < 0:
            return {
                "ok": False,
                "request_id": req_id,
                "error_code": "STREAM_CERT_REQ_INVALID",
                "error": "ts_ms must be a non-negative integer",
            }
        now_ms = int(time.time() * 1000)
        if abs(now_ms - ts_ms) > _STREAM_CERT_REQ_MAX_SKEW_MS:
            return {
                "ok": False,
                "request_id": req_id,
                "error_code": "STREAM_CERT_REQ_STALE",
                "error": "stream.cert_request ts_ms outside 120s freshness window",
            }

        pop_sig_b64 = str(msg.get("pop_sig_b64") or "").strip()
        if not pop_sig_b64 or len(pop_sig_b64) > 256:
            return {
                "ok": False,
                "request_id": req_id,
                "error_code": "STREAM_CERT_POP_INVALID",
                "error": "pop_sig_b64 is required",
            }
        try:
            pop_sig_der = base64.b64decode(pop_sig_b64, validate=True)
        except Exception:
            return {
                "ok": False,
                "request_id": req_id,
                "error_code": "STREAM_CERT_POP_INVALID",
                "error": "pop_sig_b64 is not valid base64",
            }
        pop_transcript = f"CHAOS_STREAM_CERT_POP|v1|{viewer_spki_b64}|{nonce}|{ts_ms}".encode("utf-8")
        if not cc.ecdsa_p256_verify(viewer_spki_der, pop_transcript, pop_sig_der):
            return {
                "ok": False,
                "request_id": req_id,
                "error_code": "STREAM_CERT_POP_INVALID",
                "error": "ECDSA P-256 pop_sig_b64 verification failed",
            }

        auth_mac_hex = str(msg.get("auth_mac_hex") or "").strip().lower()
        if not _HEX64_RE.fullmatch(auth_mac_hex):
            return {
                "ok": False,
                "request_id": req_id,
                "error_code": "STREAM_CERT_AUTH_MAC_INVALID",
                "error": "auth_mac_hex must be 64 lowercase hex characters",
            }

        # Bind caller identity strictly: prioritize relay-authenticated identity + viewer SPKI;
        # never union keys across distinct named devices when viewer_nickname disagrees with relay caller.
        relay_bound_idents: list[str] = []
        for candidate_id in (
            str(msg.get("src_subslot_device_id") or ""),
            str(msg.get("src_device_id") or ""),
            str(msg.get("src_nickname") or ""),
        ):
            for tok in _normalize_mobile_viewer_aliases(candidate_id):
                if tok not in relay_bound_idents:
                    relay_bound_idents.append(tok)
        relay_bound_idents.append(f"spki:{viewer_spki_sha256}")

        nick_idents = list(_normalize_mobile_viewer_aliases(viewer_nick))
        src_did_low = str(msg.get("src_device_id") or "").strip().lower()
        is_secondary_mobile_prefix = src_did_low.startswith("mobile:")

        def _resolve_single_named_device(tokens: list[str]) -> tuple[bool, bytes | None, str]:
            matched_any = False
            chosen_key: bytes | None = None
            chosen_nick = ""
            for tok in tokens:
                if tok in all_named_idents:
                    matched_any = True
                    nk = named_keys.get(tok)
                    nn = ident_to_nick.get(tok, "")
                    if nk is not None and nn:
                        if chosen_key is None:
                            chosen_key = nk
                            chosen_nick = nn
                        elif not hmac.compare_digest(chosen_key, nk) or chosen_nick != nn:
                            return True, None, ""
                    else:
                        return True, None, ""
            return matched_any, chosen_key, chosen_nick

        relay_matched_named, relay_named_key, relay_named_nick = _resolve_single_named_device(relay_bound_idents)
        nick_matched_named, nick_named_key, nick_named_nick = _resolve_single_named_device(nick_idents)

        selected_key: bytes | None = None
        matched_named_nick = ""
        bound_enrolled_spki = ""
        is_primary = False
        if relay_matched_named or nick_matched_named or is_secondary_mobile_prefix:
            if relay_matched_named and nick_matched_named:
                if (
                    relay_named_key is None
                    or nick_named_key is None
                    or not relay_named_nick
                    or relay_named_nick != nick_named_nick
                    or not hmac.compare_digest(relay_named_key, nick_named_key)
                ):
                    return {
                        "ok": False,
                        "request_id": req_id,
                        "error_code": "STREAM_CERT_AUTH_MAC_INVALID",
                        "error": "Caller identity conflicts with requested named mobile device",
                    }
                selected_key = relay_named_key
                matched_named_nick = relay_named_nick
            elif relay_matched_named:
                selected_key = relay_named_key
                matched_named_nick = relay_named_nick
            elif nick_matched_named:
                selected_key = nick_named_key
                matched_named_nick = nick_named_nick
            bound_enrolled_spki = nick_to_enrolled_spki.get(matched_named_nick, "")
            if selected_key is None or not matched_named_nick or not _HEX64_RE.fullmatch(bound_enrolled_spki):
                return {
                    "ok": False,
                    "request_id": req_id,
                    "error_code": "STREAM_CERT_REVOKED",
                    "error": "Named mobile device is revoked, inactive, or missing valid isolated pairing vault",
                }
        else:
            if primary_revoked:
                return {
                    "ok": False,
                    "request_id": req_id,
                    "error_code": "STREAM_CERT_REVOKED",
                    "error": "Primary mobile device is revoked or inactive in registry.json",
                }
            selected_key = primary_key
            bound_enrolled_spki = primary_enrolled_spki
            is_primary = True

        mac_msg = (
            f"CHAOS_STREAM_CERT_REQ|v1|{viewer_nick}|{viewer_spki_sha256}|{nonce}|{ts_ms}"
        ).encode("utf-8")
        expected_mac = hmac.new(selected_key, mac_msg, hashlib.sha256).hexdigest()
        if not hmac.compare_digest(auth_mac_hex, expected_mac):
            return {
                "ok": False,
                "request_id": req_id,
                "error_code": "STREAM_CERT_AUTH_MAC_INVALID",
                "error": "HMAC-SHA256 auth_mac_hex verification failed",
            }

        with self.daemon._state_lock:
            _pre_bindings, pre_disk_ok = _load_stream_viewer_spki_bindings(self.daemon.secrets_dir)
        if not pre_disk_ok:
            return {
                "ok": False,
                "request_id": req_id,
                "error_code": "STREAM_BINDING_STORE_UNSAFE",
                "error": "stream_viewer_spki_bindings.json failed security validation",
            }

        try:
            self.daemon._stream_cert_req_replay_cache.check_and_record(
                f"cert_req:{viewer_spki_sha256}:{nonce}",
                now_ms=now_ms,
                ttl_ms=_STREAM_CERT_REQ_MAX_SKEW_MS * 2,
            )
        except Exception as exc:
            return {
                "ok": False,
                "request_id": req_id,
                "error_code": str(getattr(exc, "code", "STREAM_CERT_REQ_REPLAYED")),
                "error": scrub_sensitive_telemetry(str(exc)),
            }

        try:
            cert = cc.issue_peer_stream_cert(
                owner_priv_pem=owner_priv_pem,
                owner_spki_pem=_spki_b64_to_pem(owner_pub_spki_b64),
                viewer_device_spki_pem=viewer_spki_pem,
                host_scope="*",
                allowed_ops=cc.PEER_CAPABILITY_ALLOWED_OPS_V2,
                schema=cc.PEER_STREAM_CERT_SCHEMA_V2,
                ttl_ms=_STREAM_CERT_DEFAULT_TTL_MS,
                cert_epoch=eff_min_cert_epoch,
                now_ms=now_ms,
                enrolled_device_spki_sha256=(
                    bound_enrolled_spki if _HEX64_RE.fullmatch(bound_enrolled_spki) else None
                ),
            )
        except Exception as exc:
            return {
                "ok": False,
                "request_id": req_id,
                "error_code": str(getattr(exc, "code", "STREAM_CERT_ISSUE_FAILED")),
                "error": scrub_sensitive_telemetry(str(exc)),
            }

        with self.daemon._state_lock:
            disk_bindings, disk_ok = _load_stream_viewer_spki_bindings(self.daemon.secrets_dir)
            if not disk_ok:
                return {
                    "ok": False,
                    "request_id": req_id,
                    "error_code": "STREAM_BINDING_STORE_UNSAFE",
                    "error": "stream_viewer_spki_bindings.json failed security validation",
                }
            disk_bindings[viewer_spki_sha256] = {
                "nickname": matched_named_nick,
                "is_primary": is_primary,
                "bound_at_ms": now_ms,
                "device_spki_sha256": bound_enrolled_spki,
            }
            try:
                pruned = _save_stream_viewer_spki_bindings(
                    self.daemon.secrets_dir,
                    disk_bindings,
                    prefer_spki=viewer_spki_sha256,
                )
            except OSError as exc:
                return {
                    "ok": False,
                    "request_id": req_id,
                    "error_code": "STREAM_BINDING_STORE_UNSAFE",
                    "error": scrub_sensitive_telemetry(str(exc)),
                }
            self.daemon._stream_viewer_spki_bindings = pruned

        return {
            "ok": True,
            "request_id": req_id,
            "peer_stream_cert": cert,
        }

    def _resolve_viewer_e2ee_keys_sync(
        self,
        viewers: list[str],
        extra_viewer_meta: dict[str, dict[str, str]] | None = None,
    ) -> dict[str, bytes]:
        """Resolve per-viewer 32-byte E2EE key (primary vs active named-device isolated vault)."""
        with self.daemon._state_lock:
            self.daemon.registry.reload()
            owner_hash = str(self.daemon.vault["owner_hash"])
            primary_key = bytes(self.daemon.vault["e2ee_master_key"])
            revoked_spkis = {
                str(x).strip().lower() for x in getattr(self.daemon.registry, "revoked_spkis", ()) if str(x).strip()
            }
            viewer_meta = {k: dict(v) for k, v in self.daemon._mirror_viewer_meta.items()}
            if extra_viewer_meta:
                for ek, ev in extra_viewer_meta.items():
                    if not isinstance(ev, dict):
                        continue
                    merged = dict(viewer_meta.get(ek) or {})
                    for mk, mv in ev.items():
                        if isinstance(mv, str) and mv.strip():
                            merged[mk] = mv.strip()
                    viewer_meta[ek] = merged
            named_keys, all_named_idents, ident_to_nick, nick_to_key, nick_to_enrolled_spki = _load_named_mobile_e2ee_catalog(
                self.daemon.secrets_dir,
                self.daemon.registry,
                owner_hash=owner_hash,
                primary_key=primary_key,
            )
            primary_idents, primary_enrolled_spki, primary_revoked = _extract_primary_mobile_identity(self.daemon.registry)
            spki_bindings, bindings_ok = _load_stream_viewer_spki_bindings(self.daemon.secrets_dir)
            if bindings_ok:
                self.daemon._stream_viewer_spki_bindings = dict(spki_bindings)
        if not bindings_ok:
            return {}
        resolved: dict[str, bytes] = {}
        for viewer in viewers:
            meta = viewer_meta.get(viewer) or {}
            tokens: list[str] = list(_normalize_mobile_viewer_aliases(viewer))
            subslot = str(meta.get("subslot_device_id") or "").strip().lower()
            if subslot:
                for tok in _normalize_mobile_viewer_aliases(subslot):
                    if tok not in tokens:
                        tokens.append(tok)
            src_nick = str(meta.get("src_nickname") or "").strip().lower()
            if src_nick:
                for tok in _normalize_mobile_viewer_aliases(src_nick):
                    if tok not in tokens:
                        tokens.append(tok)
            raw_spki_sha = str(meta.get("spki_sha256") or "").strip().lower()
            spki_sha = raw_spki_sha if _HEX64_RE.fullmatch(raw_spki_sha) else ""
            if spki_sha:
                if spki_sha in revoked_spkis:
                    continue
                spki_tok = f"spki:{spki_sha}"
                if spki_tok not in tokens:
                    tokens.append(spki_tok)
            is_secondary_prefix = str(viewer or "").strip().lower().startswith("mobile:")

            token_hit_any_named = False
            token_hit_unresolvable_named = False
            matched_token_nicks: set[str] = set()
            for tok in tokens:
                if tok in all_named_idents:
                    token_hit_any_named = True
                    nn = ident_to_nick.get(tok, "")
                    nk = named_keys.get(tok)
                    if nn and nk is not None:
                        matched_token_nicks.add(nn)
                    else:
                        token_hit_unresolvable_named = True

            binding = spki_bindings.get(spki_sha) if spki_sha else None
            if binding is not None:
                bound_dev_spki = str(binding.get("device_spki_sha256") or "").strip().lower()
                if binding.get("is_primary") is False:
                    bound_nick = str(binding.get("nickname") or "").strip().lower()
                    cur_enrolled_spki = nick_to_enrolled_spki.get(bound_nick, "")
                    if (
                        not bound_nick
                        or token_hit_unresolvable_named
                        or not _HEX64_RE.fullmatch(bound_dev_spki)
                        or not _HEX64_RE.fullmatch(cur_enrolled_spki)
                        or cur_enrolled_spki in revoked_spkis
                        or not hmac.compare_digest(bound_dev_spki, cur_enrolled_spki)
                    ):
                        continue
                    if matched_token_nicks and matched_token_nicks != {bound_nick}:
                        continue
                    if src_nick and not any(
                        tok == bound_nick or ident_to_nick.get(tok) == bound_nick
                        for tok in _normalize_mobile_viewer_aliases(src_nick)
                    ):
                        continue
                    bound_key = nick_to_key.get(bound_nick)
                    if bound_key is not None:
                        resolved[viewer] = bound_key
                else:
                    if token_hit_any_named or is_secondary_prefix or primary_revoked:
                        continue
                    if primary_enrolled_spki:
                        if not bound_dev_spki or not hmac.compare_digest(bound_dev_spki, primary_enrolled_spki):
                            continue
                    elif bound_dev_spki:
                        continue
                    resolved[viewer] = primary_key
            elif token_hit_any_named or is_secondary_prefix:
                if not token_hit_unresolvable_named and len(matched_token_nicks) == 1:
                    only_nick = next(iter(matched_token_nicks))
                    nk = nick_to_key.get(only_nick)
                    if nk is not None:
                        resolved[viewer] = nk
            elif primary_revoked:
                continue
            elif all_named_idents and not any(tok in primary_idents for tok in tokens):
                continue
            else:
                resolved[viewer] = primary_key
        return resolved

    def _verify_stream_message_sync(self, mtype: str, msg: dict[str, Any]) -> dict[str, Any]:
        """Verify WS `stream.*` auth on the exec thread with registry reload and revocation checks."""
        with self.daemon._state_lock:
            if self.daemon.disconnected_by_user or self.daemon._pending_reconnect:
                return {
                    "ok": False,
                    "error_code": "DEVICE_DISCONNECTED",
                    "error": "Desktop device is currently disconnected by user",
                }
            self.daemon.registry.reload()
            active_dev = self.daemon.registry.get_active_device("desktop")
            if active_dev is None or self.daemon.registry.is_spki_revoked(str(self.daemon.device_entry["spki_sha256"])):
                self._revoked = True
                return {
                    "ok": False,
                    "error_code": "DEVICE_SPKI_REVOKED",
                    "error": f"Desktop device '{self.daemon.nickname}' has been revoked by owner",
                }
            if active_dev.get("nickname") and active_dev["nickname"] != self.daemon.nickname:
                self.daemon.update_local_nickname(str(active_dev["nickname"]))
            revoked_snap = set(self.daemon.registry.revoked_spkis)
            cur_nick = self.daemon.nickname

        dispatch_msg = dict(msg)
        dispatch_msg.pop("_verified_viewer_spki_sha256", None)
        dispatch_msg.pop("_verified_target_host", None)
        env_v3 = (
            msg.get("chaos_envelope_v3")
            if isinstance(msg.get("chaos_envelope_v3"), dict)
            else (
                msg.get("payload")
                if isinstance(msg.get("payload"), dict) and cc.is_chaos_envelope_v3(msg.get("payload"))
                else None
            )
        )
        if env_v3 is not None:
            try:
                task_dict, lease_obj = cc.open_and_verify_envelope_v3_with_lease(
                    env_v3,
                    owner_pub_spki_b64=self.daemon.vault["owner_pub_spki_b64"],
                    e2ee_key=self.daemon.vault["e2ee_master_key"],
                    expected_owner_hash=self.daemon.vault["owner_hash"],
                    replay_cache=self.daemon.replay_cache,
                    revoked_spkis=revoked_snap,
                    expected_target_nickname=cur_nick,
                    expected_target_slot="desktop",
                    expected_device_spki_sha256=str(self.daemon.device_entry["spki_sha256"]),
                )
                if isinstance(task_dict, dict):
                    dispatch_msg.update(task_dict)
                    dispatch_msg.pop("_verified_viewer_spki_sha256", None)
                    for relay_hdr in ("src_nickname", "src_subslot_device_id", "subslot_device_id"):
                        if relay_hdr in msg:
                            dispatch_msg[relay_hdr] = msg[relay_hdr]
                        else:
                            dispatch_msg.pop(relay_hdr, None)
                verified = (
                    isinstance(lease_obj, (cc.BatchApprovalLease, cc.CampaignApprovalLease))
                    or env_v3.get("batch_preauthorized") is True
                )
                return {
                    "ok": True,
                    "verified": verified,
                    "auth_kind": "envelope_v3",
                    "dispatch_msg": dispatch_msg,
                    "signed_task_dict": dict(task_dict) if isinstance(task_dict, dict) else {},
                }
            except Exception as exc:
                return {
                    "ok": False,
                    "error_code": str(getattr(exc, "code", "ENVELOPE_VERIFICATION_FAILED")),
                    "error": scrub_sensitive_telemetry(str(exc)),
                }

        verify_peer_fn = getattr(cc, "verify_peer_stream_auth", None)
        peer_cert = (
            msg.get("peer_stream_cert")
            if isinstance(msg.get("peer_stream_cert"), dict)
            else (
                msg.get("capability_cert")
                if isinstance(msg.get("capability_cert"), dict)
                else (msg.get("stream_cert") if isinstance(msg.get("stream_cert"), dict) else None)
            )
        )
        peer_pop = (
            msg.get("stream_pop")
            if isinstance(msg.get("stream_pop"), dict)
            else (msg.get("pop") if isinstance(msg.get("pop"), dict) else None)
        )
        if callable(verify_peer_fn) and (peer_cert is not None or peer_pop is not None):
            if peer_cert is None or peer_pop is None:
                return {
                    "ok": False,
                    "error_code": "STREAM_POP_INVALID",
                    "error": "Both PeerStreamCapabilityCert and stream_pop dict are required",
                }
            try:
                own_hosts = {
                    h.lower(): h
                    for h in (
                        cur_nick,
                        f"slot:desktop:{cur_nick}",
                        str(self.daemon.device_entry.get("device_id") or "").strip(),
                        str(getattr(self, "_relay_device_id", "") or "").strip(),
                    )
                    if h
                }
                pop_target = str(peer_pop.get("target_host") or "").strip()
                expected_host_val = own_hosts.get(pop_target.lower(), cur_nick)
                raw_reg_epoch = getattr(self.daemon.registry, "min_stream_cert_epoch", 1)
                if raw_reg_epoch is None or raw_reg_epoch == "":
                    reg_min_epoch = 1
                elif isinstance(raw_reg_epoch, bool):
                    return {
                        "ok": False,
                        "error_code": "STREAM_CERT_INVALID",
                        "error": "registry min_stream_cert_epoch must be a positive integer >= 1",
                    }
                elif isinstance(raw_reg_epoch, int):
                    if raw_reg_epoch < 1:
                        return {
                            "ok": False,
                            "error_code": "STREAM_CERT_INVALID",
                            "error": "registry min_stream_cert_epoch must be >= 1",
                        }
                    reg_min_epoch = raw_reg_epoch
                elif isinstance(raw_reg_epoch, str):
                    s_reg = raw_reg_epoch.strip()
                    if not s_reg:
                        reg_min_epoch = 1
                    elif not (s_reg.isascii() and s_reg.isdigit()) or int(s_reg) < 1:
                        return {
                            "ok": False,
                            "error_code": "STREAM_CERT_INVALID",
                            "error": "registry min_stream_cert_epoch must be a positive integer >= 1",
                        }
                    else:
                        reg_min_epoch = int(s_reg)
                else:
                    return {
                        "ok": False,
                        "error_code": "STREAM_CERT_INVALID",
                        "error": "registry min_stream_cert_epoch must be a positive integer >= 1",
                    }
                raw_env_epoch = os.environ.get("CHAOS_MIN_STREAM_CERT_EPOCH", "").strip()
                if not raw_env_epoch:
                    env_min_epoch = 1
                elif not (raw_env_epoch.isascii() and raw_env_epoch.isdigit()) or int(raw_env_epoch) < 1:
                    return {
                        "ok": False,
                        "error_code": "STREAM_CERT_INVALID",
                        "error": "CHAOS_MIN_STREAM_CERT_EPOCH must be a positive integer >= 1",
                    }
                else:
                    env_min_epoch = int(raw_env_epoch)
                eff_min_cert_epoch = max(1, reg_min_epoch, env_min_epoch)
                # #423: Require explicit file.* capability scope on PeerStreamCapabilityCert v2;
                # stream.input-only certs MUST NOT authorize file transfer even with valid e2ee_master_key.
                peer_res = verify_peer_fn(
                    cert=peer_cert,
                    pop=peer_pop,
                    owner_spki_pem=_spki_b64_to_pem(self.daemon.vault["owner_pub_spki_b64"]),
                    expected_cmd=mtype,
                    expected_host=expected_host_val,
                    revoked_spkis=revoked_snap,
                    replay_cache=self.daemon._stream_pop_replay_cache,
                    min_cert_epoch=eff_min_cert_epoch,
                )
                if isinstance(peer_res, dict) and peer_res.get("ok") is False:
                    return {
                        "ok": False,
                        "error_code": str(peer_res.get("error_code") or "PEER_STREAM_AUTH_FAILED"),
                        "error": scrub_sensitive_telemetry(str(peer_res.get("error") or "Peer stream auth denied")),
                    }
                verified_spki = (
                    str(peer_res.get("viewer_device_spki_sha256") or "").strip().lower()
                    if isinstance(peer_res, dict)
                    else ""
                )
                if verified_spki:
                    dispatch_msg["_verified_viewer_spki_sha256"] = verified_spki
                dispatch_msg["_verified_target_host"] = expected_host_val
                return {
                    "ok": True,
                    "verified": True,
                    "auth_kind": "peer_stream_cert",
                    "dispatch_msg": dispatch_msg,
                }
            except Exception as exc:
                return {
                    "ok": False,
                    "error_code": str(getattr(exc, "code", "PEER_STREAM_AUTH_FAILED")),
                    "error": scrub_sensitive_telemetry(str(exc)),
                }

        return {
            "ok": True,
            "verified": False,
            "auth_kind": "none",
            "dispatch_msg": dispatch_msg,
        }

    async def _stop_stream_pump(self) -> None:
        task = self._stream_pump_task
        self._stream_pump_task = None
        if task is not None and not task.done():
            task.cancel()
            try:
                await task
            except asyncio.CancelledError:
                pass
            except Exception as exc:
                _log_diag("stream_pump_cancel", exc)

    def _start_stream_pump(self, writer: asyncio.StreamWriter, display_id: str) -> None:
        old = self._stream_pump_task
        if old is not None and not old.done():
            old.cancel()
        self._stream_display_id = str(display_id or "display-0")
        self._stream_pump_task = asyncio.create_task(self._stream_pump_loop(writer))

    async def _stream_pump_loop(self, writer: asyncio.StreamWriter) -> None:
        start_epoch = int(self.daemon.epoch_guard.current())
        first_tick = True
        try:
            while not writer.is_closing() and not self._revoked:
                with self.daemon._state_lock:
                    active = bool(self.daemon._mirror_active)
                    viewers = list(self.daemon._mirror_viewers)
                    fps = int(self.daemon._mirror_fps or 0)
                    disp_id = self._stream_display_id
                    disconnected = bool(self.daemon.disconnected_by_user or self.daemon._pending_reconnect)
                if not active or not viewers or fps <= 0 or disconnected:
                    return
                if int(self.daemon.epoch_guard.current()) != start_epoch:
                    return
                eff_fps = min(30, max(1, fps))
                tick_start = time.monotonic()
                frame_res = await self.daemon._run_on_exec_thread(
                    self.daemon.handle_mirror_command,
                    "stream.frame",
                    {"display_id": disp_id, "force": first_tick},
                )
                first_tick = False
                if (
                    isinstance(frame_res, dict)
                    and frame_res.get("ok") is True
                    and not frame_res.get("idle_unchanged")
                    and frame_res.get("frame_b64")
                ):
                    src_id = (
                        str(getattr(self, "_relay_device_id", "") or "").strip()
                        or f"slot:desktop:{self.daemon.nickname}"
                    )
                    ts_ms = int(frame_res.get("ts_ms") or int(time.time() * 1000))
                    raw_png = base64.b64decode(str(frame_res["frame_b64"]))
                    viewer_keys = await self.daemon._run_on_exec_thread(
                        self._resolve_viewer_e2ee_keys_sync, viewers
                    )
                    aad = f"stream.frame|{src_id}|{disp_id}|{ts_ms}".encode("utf-8")
                    for viewer in viewers:
                        e2ee_key = viewer_keys.get(viewer)
                        if not e2ee_key or len(e2ee_key) != 32:
                            continue
                        iv = os.urandom(12)
                        ct, tag = cc.aes256_gcm_encrypt(e2ee_key, iv, raw_png, aad)
                        e2ee_nonce_b64 = base64.b64encode(iv).decode("ascii")
                        e2ee_ct_b64 = base64.b64encode(ct + tag).decode("ascii")
                        await self._send_json(
                            writer,
                            {
                                "type": "stream.frame",
                                "src_device_id": src_id,
                                "host_device_id": src_id,
                                "dst_device_id": viewer,
                                "display_id": disp_id,
                                "mime_type": str(frame_res.get("mime_type") or "image/png"),
                                "e2ee_alg": "AES-256-GCM",
                                "e2ee_nonce_b64": e2ee_nonce_b64,
                                "e2ee_ciphertext_b64": e2ee_ct_b64,
                                "width": int(frame_res.get("width") or 0),
                                "height": int(frame_res.get("height") or 0),
                                "ciphertext_sha256": hashlib.sha256(ct + tag).hexdigest(),
                                "hud_excluded": bool(frame_res.get("hud_excluded", True)),
                                "ts_ms": ts_ms,
                                "sent_at_ms": ts_ms,
                                "target_fps": eff_fps,
                                "generation_epoch": int(frame_res.get("generation_epoch") or start_epoch),
                            },
                        )
                elapsed = time.monotonic() - tick_start
                sleep_s = max(0.01, (1.0 / float(eff_fps)) - elapsed)
                await asyncio.sleep(sleep_s)
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            _log_diag("stream_pump_loop", exc)

    async def _handle_rpc_task(self, writer: asyncio.StreamWriter, req_id: str, payload: Any) -> None:
        # Verify & decrypt ChaosEnvelope v3 ONCE off the event-loop thread.
        task_dict, lease_obj, cur_nick, verify_err = await self.daemon._run_on_exec_thread(
            self._verify_and_extract_rpc_sync, payload
        )
        if verify_err is not None:
            payload = None
            try:
                await self._send_json(writer, {"type": "rpc_result", "id": req_id, "result": verify_err})
            except (OSError, asyncio.TimeoutError, RuntimeError, TypeError, ValueError) as exc:
                _log_diag("ws_rpc_result_send", exc)
            if self._revoked:
                try:
                    await self._send_frame(writer, 0x8, b"")
                except (OSError, asyncio.TimeoutError, RuntimeError) as exc:
                    _log_diag("ws_revoked_close_send", exc)
                writer.close()
            return

        eff_timeout_s = _resolve_batch_timeout_s(
            payload,
            task_dict=task_dict,
            default_ms=self.daemon.batch_timeout_ms,
        )
        preverified = (task_dict, lease_obj, cur_nick) if (task_dict is not None and cur_nick is not None) else None
        exec_task = asyncio.create_task(
            self.daemon._run_on_exec_thread(self._run_rpc_envelope_sync, payload, preverified=preverified)
        )
        payload = None
        started = time.monotonic()

        async def _progress_loop() -> None:
            while not exec_task.done():
                await asyncio.sleep(PROGRESS_HEARTBEAT_INTERVAL_S)
                if exec_task.done():
                    return
                elapsed_ms = int((time.monotonic() - started) * 1000)
                try:
                    await self._send_json(
                        writer,
                        {
                            "type": "progress",
                            "id": req_id,
                            "status": "running",
                            "elapsed_ms": elapsed_ms,
                        },
                    )
                except (OSError, asyncio.TimeoutError, RuntimeError) as exc:
                    _log_diag("ws_progress_send", exc)
                    return

        progress_task = asyncio.create_task(_progress_loop())
        try:
            result = await asyncio.wait_for(asyncio.shield(exec_task), timeout=eff_timeout_s)
        except asyncio.TimeoutError:
            eg = getattr(self.daemon.executor, "epoch_guard", None)
            bump_fn = getattr(eg, "bump", None) if eg is not None else None
            if callable(bump_fn):
                bump_fn("BATCH_TIMEOUT")
            elif eg is not None and callable(getattr(eg, "bump_takeover", None)):
                eg.bump_takeover()
            abort_fn = getattr(getattr(self.daemon.executor, "browser", None), "abort_active_operation", None)
            if callable(abort_fn):
                try:
                    abort_fn()
                except Exception as exc:
                    _log_diag("browser_abort_on_timeout", exc)
            if len(self._timed_out_tasks) < 32:
                self._timed_out_tasks.add(exec_task)
                exec_task.add_done_callback(
                    lambda t: (self._timed_out_tasks.discard(t), t.exception() if not t.cancelled() else None)
                )
            else:
                exec_task.cancel()
            result = {
                "ok": False,
                "error_code": "BATCH_TIMEOUT",
                "error": f"Desktop batch exceeded timeout ({int(eff_timeout_s * 1000)}ms)",
            }
        finally:
            preverified = None
            task_dict = None
            lease_obj = None
            progress_task.cancel()
            try:
                await progress_task
            except asyncio.CancelledError:
                pass
            except Exception as exc:
                _log_diag("ws_progress_cancel", exc)
        try:
            await self._send_rpc_result_safe(writer, req_id, result)
        except (OSError, asyncio.TimeoutError, RuntimeError, TypeError, ValueError) as exc:
            _log_diag("ws_rpc_result_send", exc)
        if self._revoked:
            try:
                await self._send_frame(writer, 0x8, b"")
            except (OSError, asyncio.TimeoutError, RuntimeError) as exc:
                _log_diag("ws_revoked_close_send", exc)
            writer.close()

    async def _send_rpc_result_safe(
        self,
        writer: asyncio.StreamWriter,
        req_id: str,
        result: Any,
    ) -> None:
        envelope = {"type": "rpc_result", "id": req_id, "result": result}
        encoded = json.dumps(envelope, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        if len(encoded) > _MAX_WS_MESSAGE_BYTES:
            safe_req_id = str(req_id)[:256]
            fallback = {
                "type": "rpc_result",
                "id": safe_req_id,
                "result": {
                    "ok": False,
                    "error": "RPC_RESULT_TOO_LARGE",
                    "error_code": "RPC_RESULT_TOO_LARGE",
                    "detail": (
                        f"Serialized rpc_result ({len(encoded)} B) exceeds "
                        f"{_MAX_WS_MESSAGE_BYTES} B WebSocket cap"
                    ),
                    "byte_length": len(encoded),
                    "max_bytes": _MAX_WS_MESSAGE_BYTES,
                },
            }
            encoded = json.dumps(fallback, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        await self._send_frame(writer, 0x1, encoded)

    async def _resolve_ws_auth_readiness(self) -> dict[str, Any]:
        cached = getattr(self.daemon, "_cached_ws_readiness", None)
        wait_cap = min(2.0, max(0.25, float(self.auth_timeout_s) * 0.2))
        loop = asyncio.get_running_loop()
        inflight = getattr(self, "_inflight_readiness_task", None)
        if inflight is None or inflight.done() or inflight.get_loop() is not loop:
            runner = getattr(self.daemon, "_run_on_readiness_thread", None) or self.daemon._run_on_exec_thread
            inflight = asyncio.ensure_future(
                runner(self.daemon.executor.get_readiness)
            )
            self._inflight_readiness_task = inflight

            def _on_readiness_done(fut: asyncio.Future[Any]) -> None:
                try:
                    if not fut.cancelled():
                        res = fut.result()
                        if isinstance(res, dict):
                            self.daemon._cached_ws_readiness = dict(res)
                except Exception as exc:
                    _log_diag("ws_auth_readiness_bg_failed", exc)

            inflight.add_done_callback(_on_readiness_done)

        try:
            fresh = await asyncio.wait_for(asyncio.shield(inflight), timeout=wait_cap)
            if isinstance(fresh, dict):
                self.daemon._cached_ws_readiness = dict(fresh)
                return dict(fresh)
        except (asyncio.TimeoutError, Exception) as exc:
            _log_diag("ws_auth_readiness_fast_fallback", exc)
        if isinstance(cached, dict):
            return dict(cached)
        return {"ok": True, "busy_exec_pool": True}

    async def _ping_loop(self, writer: asyncio.StreamWriter) -> None:
        while not writer.is_closing():
            await asyncio.sleep(self.ping_interval_s)
            if (time.monotonic() - self._last_rx_mono) >= self.read_timeout_s:
                writer.close()
                return
            await self._send_frame(writer, 0x9, b"ping")

    async def run_once(self) -> None:
        self._failure_recorded_for_attempt = False
        if self._next_ws_candidate is not None:
            cand = self._next_ws_candidate
            self._next_ws_candidate = None
        else:
            cand = self.failover.select_next_candidate(require_ws=True) if self.failover is not None else None
        if cand is not None:
            self._active_ws_kind = cand.kind
            self._active_ws_url = _normalize_ws_url(cand.effective_ws_url())
            self._active_ws_pin = cand.spki_pin_sha256
        else:
            self._active_ws_kind = "relay"
            self._active_ws_url = self.relay_ws_url
            self._active_ws_pin = ""
        host, port, target, use_tls = self._build_target_url(self._active_ws_url)
        ssl_ctx = self._build_ssl_context() if use_tls else None
        connect_timeout = min(10.0, max(0.2, float(getattr(self.daemon, "ws_connect_timeout_s", 10.0))))
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(
                    host,
                    port,
                    ssl=ssl_ctx,
                    server_hostname=host if use_tls else None,
                ),
                timeout=connect_timeout,
            )
        except Exception as exc:
            if self.failover is not None:
                self._failure_recorded_for_attempt = True
                self.failover.record_failure(self._active_ws_kind, exc)
                if hasattr(self.daemon, "_sync_transport_status"):
                    self.daemon._sync_transport_status()
            raise
        self._writer = writer
        self._handshake_done = False
        self._last_rx_mono = time.monotonic()
        ping_task: asyncio.Task[None] | None = None
        try:
            if use_tls:
                self._verify_peer_pin(writer)
            await self._handshake(reader, writer, host, port, target, use_tls)
            self._handshake_done = True

            challenge = await self._read_message(reader, writer, timeout_s=self.auth_timeout_s)
            if not challenge or challenge.get("type") != "challenge" or not isinstance(challenge.get("nonce"), str):
                raise _WsClientProtocolError("Relay did not send challenge nonce")
            nonce = challenge["nonce"]
            mac = hmac.new(self.relay_secret.encode("utf-8"), nonce.encode("utf-8"), hashlib.sha256).hexdigest()
            readiness = await self._resolve_ws_auth_readiness()
            app_ver, app_ver_code = _resolve_daemon_app_version()
            with self.daemon._state_lock:
                pre_disc_epoch = self.daemon._disconnect_epoch
                auth_msg: dict[str, Any] = {
                    "type": "auth",
                    "hmac": mac,
                    "slot": "desktop",
                    "nickname": self.daemon.nickname,
                    "platform": str(self.daemon.device_entry.get("platform") or "linux"),
                    "device_id": str(self.daemon.device_entry.get("device_id") or ""),
                    "app_version": app_ver,
                    "app_version_code": app_ver_code,
                    "capabilities": list(
                        self.daemon.device_entry.get("capabilities")
                        or ["browser", "cli-scoped", "desktop-ui", "shaft-cli", "shaft-mcp"]
                    ),
                    "readiness": readiness,
                }
                if self.daemon._pending_reconnect:
                    auth_msg["reconnect"] = True
            await self._send_json(writer, auth_msg)

            auth_resp = await self._read_message(reader, writer, timeout_s=self.auth_timeout_s)
            if not auth_resp:
                raise ConnectionError("Relay closed socket before authed confirmation")
            auth_evt = str(auth_resp.get("event") or "")
            if auth_evt == "remote_disconnect" or (
                auth_evt == "device_disconnected" and bool(auth_resp.get("disconnected_by_user", False))
            ):
                with self.daemon._state_lock:
                    self.daemon.disconnected_by_user = True
                    self.daemon._pending_reconnect = False
                    self.daemon._disconnect_epoch += 1
                await self.daemon._run_on_exec_thread(self.daemon.executor.reap_if_idle, 0.0)
                return
            if auth_resp.get("type") != "authed":
                raise ConnectionError(f"Relay rejected WS auth: {scrub_sensitive_telemetry(str(auth_resp.get('error') or auth_resp))}")
            eff_nick = str(auth_resp.get("nickname") or "").strip()
            with self.daemon._state_lock:
                cur_nick = self.daemon.nickname
            if eff_nick and eff_nick != cur_nick:
                bg_tasks = getattr(self, "_deferred_sync_tasks", None)
                if bg_tasks is None:
                    bg_tasks = set()
                    self._deferred_sync_tasks = bg_tasks
                nick_task = asyncio.create_task(
                    asyncio.to_thread(self.daemon.update_local_nickname, eff_nick)
                )
                bg_tasks.add(nick_task)

                def _finish_nick_sync(t: asyncio.Task[Any]) -> None:
                    bg_tasks.discard(t)
                    if not t.cancelled() and t.exception() is not None:
                        _log_diag("ws_auth_nickname_sync_failed", t.exception())

                nick_task.add_done_callback(_finish_nick_sync)
                try:
                    await asyncio.wait_for(asyncio.shield(nick_task), timeout=2.0)
                except asyncio.TimeoutError as exc:
                    _log_diag("ws_auth_nickname_sync_deferred", exc)
            self._relay_device_id = (
                str(auth_resp.get("device_id") or "").strip()
                or f"slot:desktop:{eff_nick or self.daemon.nickname}"
            )
            with self.daemon._state_lock:
                if self.daemon._disconnect_epoch != pre_disc_epoch:
                    raise ConnectionError("Disconnect state changed during WebSocket authentication")
                self.daemon.disconnected_by_user = False
                self.daemon._pending_reconnect = False
                self.connected = True
                self.daemon._ws_connected = True
                if self.daemon._last_heartbeat_mono == 0.0:
                    self.daemon._last_heartbeat_mono = time.monotonic()
            if self.failover is not None:
                self.failover.record_connected(self._active_ws_kind)
                if hasattr(self.daemon, "_sync_transport_status"):
                    self.daemon._sync_transport_status()
            await asyncio.to_thread(self.daemon._touch_heartbeat_safe)

            ping_task = asyncio.create_task(self._ping_loop(writer))
            while not self._revoked:
                msg = await self._read_message(reader, writer)
                if msg is None:
                    break
                evt = str(msg.get("event") or "")
                mtype = str(msg.get("type") or "")
                if evt == "device_renamed" and str(msg.get("slot") or "") == "desktop":
                    new_nick = str(msg.get("nickname") or "").strip()
                    if new_nick:
                        await self.daemon._run_on_exec_thread(self.daemon.update_local_nickname, new_nick)
                    continue
                if evt in ("remote_disconnect", "device_disconnected") and (
                    str(msg.get("slot") or "desktop") == "desktop"
                ) and (evt == "remote_disconnect" or bool(msg.get("disconnected_by_user", False))):
                    with self.daemon._state_lock:
                        self.daemon.disconnected_by_user = True
                        self.daemon._pending_reconnect = False
                        self.daemon._disconnect_epoch += 1
                    await self.daemon._run_on_exec_thread(self.daemon.executor.reap_if_idle, 0.0)
                    try:
                        await self._send_frame(writer, 0x8, b"")
                    except (OSError, asyncio.TimeoutError, RuntimeError) as exc:
                        _log_diag("ws_disconnect_close_send", exc)
                    break
                if mtype == "rpc":
                    req_id = str(msg.get("id") or "")
                    if req_id:
                        if len(self._rpc_tasks) >= 16:
                            await self._send_json(
                                writer,
                                {
                                    "type": "rpc_result",
                                    "id": req_id,
                                    "result": {"ok": False, "error_code": "BUSY", "error": "Too many queued RPCs"},
                                },
                            )
                            continue
                        task = asyncio.create_task(self._handle_rpc_task(writer, req_id, msg.get("payload")))
                        self._rpc_tasks.add(task)
                        task.add_done_callback(self._rpc_tasks.discard)
                elif mtype == "stream.cert_request":
                    relay_src_id = (
                        str(getattr(self, "_relay_device_id", "") or "").strip()
                        or f"slot:desktop:{self.daemon.nickname}"
                    )
                    cert_res = await self.daemon._run_on_exec_thread(
                        self._handle_stream_cert_request_sync, msg
                    )
                    reply: dict[str, Any] = {
                        "type": "stream.cert_response",
                        "ok": bool(cert_res.get("ok")),
                        "src_device_id": relay_src_id,
                        "dst_device_id": str(msg.get("src_device_id") or ""),
                        "request_id": str(cert_res.get("request_id") or msg.get("request_id") or ""),
                    }
                    if cert_res.get("ok"):
                        reply["peer_stream_cert"] = cert_res["peer_stream_cert"]
                    else:
                        reply["error_code"] = str(cert_res.get("error_code") or "STREAM_CERT_REQUEST_DENIED")
                        reply["error"] = str(cert_res.get("error") or "Stream certificate request denied")
                    await self._send_json(writer, reply)
                elif mtype in ("stream.start", "stream.stop", "stream.frame", "stream.input", "stream.status"):
                    if mtype in ("stream.frame", "stream.status"):
                        # Never echo received stream.frame or relay stream.status ACKs back to relay.
                        continue
                    relay_src_id = (
                        str(getattr(self, "_relay_device_id", "") or "").strip()
                        or f"slot:desktop:{self.daemon.nickname}"
                    )
                    auth_check = await self.daemon._run_on_exec_thread(
                        self._verify_stream_message_sync, mtype, msg
                    )
                    if not auth_check.get("ok"):
                        await self._send_json(
                            writer,
                            {
                                "type": "stream.status",
                                "src_device_id": relay_src_id,
                                "host_device_id": relay_src_id,
                                "dst_device_id": str(msg.get("src_device_id") or ""),
                                "request_id": str(msg.get("request_id") or ""),
                                "payload": {
                                    "ok": False,
                                    "cmd": mtype,
                                    "error_code": str(auth_check.get("error_code") or "ENVELOPE_VERIFICATION_FAILED"),
                                    "error": str(auth_check.get("error") or "Stream verification failed"),
                                },
                            },
                        )
                        continue
                    dispatch_msg = dict(auth_check.get("dispatch_msg") or msg)
                    verified_stream = bool(auth_check.get("verified"))
                    if mtype in ("stream.start", "stream.input", "stream.stop") and not verified_stream:
                        await self._send_json(
                            writer,
                            {
                                "type": "stream.status",
                                "src_device_id": relay_src_id,
                                "host_device_id": relay_src_id,
                                "dst_device_id": str(msg.get("src_device_id") or ""),
                                "request_id": str(msg.get("request_id") or ""),
                                "payload": {
                                    "ok": False,
                                    "cmd": mtype,
                                    "error_code": "UNLEASED_MUTATION_FORBIDDEN",
                                    "error": (
                                        "Signed ChaosEnvelope v3 with verified lease or PeerStreamCapabilityCert "
                                        "required for remote stream control"
                                    ),
                                },
                            },
                        )
                        continue
                    stream_res = await self.daemon._run_on_exec_thread(
                        lambda: self.daemon.handle_mirror_command(
                            mtype, dispatch_msg, _verified_envelope=verified_stream
                        )
                    )
                    if mtype == "stream.start" and isinstance(stream_res, dict) and stream_res.get("ok"):
                        if int(stream_res.get("target_fps") or 0) > 0:
                            self._start_stream_pump(writer, str(dispatch_msg.get("display_id") or "display-0"))
                        else:
                            await self._stop_stream_pump()
                    elif mtype == "stream.stop" and isinstance(stream_res, dict) and stream_res.get("ok"):
                        if not self.daemon._mirror_active:
                            await self._stop_stream_pump()
                    await self._send_json(
                        writer,
                        {
                            "type": "stream.status",
                            "src_device_id": relay_src_id,
                            "host_device_id": relay_src_id,
                            "dst_device_id": str(msg.get("src_device_id") or ""),
                            "request_id": str(msg.get("request_id") or ""),
                            "payload": stream_res,
                        },
                    )
                elif mtype in _FILE_TRANSFER_VERBS:
                    relay_src_id = (
                        str(getattr(self, "_relay_device_id", "") or "").strip()
                        or f"slot:desktop:{self.daemon.nickname}"
                    )
                    auth_check = await self.daemon._run_on_exec_thread(
                        self._verify_stream_message_sync, mtype, msg
                    )
                    if not auth_check.get("ok"):
                        file_res: dict[str, Any] = {
                            "ok": False,
                            "cmd": mtype,
                            "error_code": str(auth_check.get("error_code") or "ENVELOPE_VERIFICATION_FAILED"),
                            "error": str(auth_check.get("error") or "File transfer auth verification failed"),
                        }
                    else:
                        dispatch_msg = dict(auth_check.get("dispatch_msg") or msg)
                        verified_ft = bool(auth_check.get("verified"))
                        auth_kind = str(auth_check.get("auth_kind") or "")
                        if not verified_ft:
                            file_res = {
                                "ok": False,
                                "cmd": mtype,
                                "error_code": "UNLEASED_MUTATION_FORBIDDEN",
                                "error": "Signed ChaosEnvelope v3 or PeerStreamCapabilityCert required for file transfer",
                            }
                        elif auth_kind == "envelope_v3":
                            signed_task = auth_check.get("signed_task_dict")
                            signed_params = dict(signed_task) if isinstance(signed_task, dict) else {}
                            if str(signed_params.get("cmd") or "").strip().lower() != mtype:
                                file_res = {
                                    "ok": False,
                                    "cmd": mtype,
                                    "error_code": "ENVELOPE_CMD_MISMATCH",
                                    "error": "Signed envelope cmd does not match outer file transfer verb",
                                }
                            else:
                                file_res = await self.daemon._run_on_exec_thread(
                                    lambda: self.daemon.handle_file_transfer_command(
                                        mtype, signed_params, owner_spki="envelope_v3:owner"
                                    )
                                )
                        elif auth_kind == "peer_stream_cert":
                            owner_spki = str(dispatch_msg.get("_verified_viewer_spki_sha256") or "").strip().lower()
                            if not owner_spki:
                                file_res = {
                                    "ok": False,
                                    "cmd": mtype,
                                    "error_code": "UNLEASED_MUTATION_FORBIDDEN",
                                    "error": "Verified viewer SPKI required for peer_stream_cert file transfer",
                                }
                            else:
                                viewer_id_raw = str(msg.get("src_device_id") or "").strip()
                                viewer_key_id = viewer_id_raw or f"spki:{owner_spki}"
                                extra_meta = {
                                    viewer_key_id: {
                                        "spki_sha256": owner_spki,
                                        "src_nickname": str(msg.get("src_nickname") or "").strip(),
                                        "subslot_device_id": str(
                                            msg.get("src_subslot_device_id") or msg.get("subslot_device_id") or ""
                                        ).strip(),
                                    }
                                }
                                viewer_keys = await self.daemon._run_on_exec_thread(
                                    self._resolve_viewer_e2ee_keys_sync,
                                    [viewer_key_id],
                                    extra_meta,
                                )
                                viewer_e2ee_key = viewer_keys.get(viewer_key_id)
                                if not isinstance(viewer_e2ee_key, (bytes, bytearray)) or len(viewer_e2ee_key) != 32:
                                    file_res = {
                                        "ok": False,
                                        "cmd": mtype,
                                        "error_code": "E2EE_REQUIRED",
                                        "error": "Verified viewer E2EE key unavailable or device revoked",
                                    }
                                elif not self.daemon.verify_file_transfer_request_mac(
                                    mtype,
                                    dispatch_msg,
                                    viewer_spki_sha256=owner_spki,
                                    target_host=str(dispatch_msg.get("_verified_target_host") or relay_src_id),
                                    e2ee_key=bytes(viewer_e2ee_key),
                                ):
                                    file_res = {
                                        "ok": False,
                                        "cmd": mtype,
                                        "error_code": "FILE_REQ_MAC_INVALID",
                                        "error": "File transfer request MAC missing or invalid for authenticated peer",
                                    }
                                else:
                                    eff_key = bytes(viewer_e2ee_key)
                                    file_res = await self.daemon._run_on_exec_thread(
                                        lambda: self.daemon.handle_file_transfer_command(
                                            mtype, dispatch_msg, owner_spki=owner_spki, e2ee_key=eff_key
                                        )
                                    )
                        else:
                            file_res = {
                                "ok": False,
                                "cmd": mtype,
                                "error_code": "UNLEASED_MUTATION_FORBIDDEN",
                                "error": "Unsupported authentication kind for file transfer",
                            }
                    await self._send_json(
                        writer,
                        {
                            "type": "file.response",
                            "src_device_id": relay_src_id,
                            "host_device_id": relay_src_id,
                            "dst_device_id": str(msg.get("src_device_id") or ""),
                            "request_id": str(msg.get("request_id") or ""),
                            "payload": file_res,
                        },
                    )
        finally:
            self.connected = False
            self._handshake_done = False
            with self.daemon._state_lock:
                self.daemon._ws_connected = False
            await self._stop_stream_pump()
            if ping_task is not None:
                ping_task.cancel()
                try:
                    await ping_task
                except asyncio.CancelledError:
                    pass
                except Exception as exc:
                    _log_diag("ws_ping_cancel", exc)
            for t in list(self._rpc_tasks):
                t.cancel()
            if self._rpc_tasks:
                await asyncio.gather(*list(self._rpc_tasks), return_exceptions=True)
            for t in list(self._timed_out_tasks):
                t.cancel()
            if self._timed_out_tasks:
                await asyncio.gather(*list(self._timed_out_tasks), return_exceptions=True)
                self._timed_out_tasks.clear()
            self._writer = None
            try:
                writer.close()
                await asyncio.wait_for(writer.wait_closed(), timeout=2.0)
            except (OSError, asyncio.TimeoutError, RuntimeError) as exc:
                tr = getattr(writer, "transport", None)
                if tr is not None and hasattr(tr, "abort"):
                    tr.abort()
                if not isinstance(exc, (asyncio.TimeoutError, OSError)):
                    _log_diag("ws_writer_close", exc)
    async def close(self) -> None:
        w = self._writer
        if w is not None and not w.is_closing():
            if self._handshake_done:
                try:
                    await self._send_frame(w, 0x8, b"")
                except (OSError, asyncio.TimeoutError, RuntimeError) as exc:
                    _log_diag("ws_close_frame", exc)
            try:
                w.close()
            except (OSError, RuntimeError) as exc:
                _log_diag("ws_close_writer", exc)

    def _flush_collapsed_error_log(self) -> None:
        if self._last_error_count > 1:
            print(
                f"[desktop_ws] reconnect after error ({self._last_error_type}): {self._last_error_msg} (x{self._last_error_count})",
                file=sys.stderr,
                flush=True,
            )
        self._last_error_sig = ""
        self._last_error_type = ""
        self._last_error_msg = ""
        self._last_error_count = 0

    def _record_ws_error_log(self, exc: BaseException) -> None:
        err_type = type(exc).__name__
        err_msg = scrub_sensitive_telemetry(str(exc))
        sig = f"{err_type}:{err_msg}"
        if sig == self._last_error_sig:
            self._last_error_count += 1
            return
        self._flush_collapsed_error_log()
        self._last_error_sig = sig
        self._last_error_type = err_type
        self._last_error_msg = err_msg
        self._last_error_count = 1
        print(
            f"[desktop_ws] reconnect after error ({err_type}): {err_msg}",
            file=sys.stderr,
            flush=True,
        )

    async def run_forever(self, stop_event: asyncio.Event | None = None) -> None:
        attempt = 0
        try:
            while (stop_event is None or not stop_event.is_set()) and not self._revoked:
                if self.daemon.disconnected_by_user and not self.daemon._pending_reconnect:
                    wait_s = self.daemon.heartbeat_interval_s
                    if stop_event is not None:
                        try:
                            await asyncio.wait_for(stop_event.wait(), timeout=wait_s)
                            return
                        except asyncio.TimeoutError:
                            pass
                    else:
                        await asyncio.sleep(wait_s)
                    if self.daemon.relay_url:
                        await asyncio.to_thread(self.daemon._probe_relay_heartbeat, reap_browser=False)
                        if self.daemon.disconnected_by_user:
                            await self.daemon._run_on_exec_thread(self.daemon.executor.reap_if_idle, 0.0)
                    continue
                if self.failover is not None:
                    open_wait_s = self.failover.next_ready_delay_s(require_ws=True)
                    if open_wait_s is not None and open_wait_s > 0.0:
                        if stop_event is not None:
                            try:
                                await asyncio.wait_for(stop_event.wait(), timeout=open_wait_s)
                                return
                            except asyncio.TimeoutError:
                                pass
                        else:
                            await asyncio.sleep(open_wait_s)
                        continue
                t_start = time.monotonic()
                try:
                    await self.run_once()
                    if (time.monotonic() - t_start) >= _WS_STABLE_RESET_S:
                        attempt = 0
                        self._flush_collapsed_error_log()
                    else:
                        attempt += 1
                    if self.daemon.disconnected_by_user or self._revoked:
                        continue
                except asyncio.CancelledError:
                    raise
                except Exception as exc:
                    if (
                        self.failover is not None
                        and not self.connected
                        and not self._failure_recorded_for_attempt
                    ):
                        self.failover.record_failure(self._active_ws_kind, exc)
                        if hasattr(self.daemon, "_sync_transport_status"):
                            self.daemon._sync_transport_status()
                    self._record_ws_error_log(exc)
                    attempt += 1
                if (stop_event is not None and stop_event.is_set()) or self._revoked:
                    return
                if self.failover is not None and len(self.failover.candidates()) > 1:
                    attempt_pool = self.failover.ordered_attempt_candidates(require_ws=True)
                    fallback_cand = next(
                        (
                            c
                            for c in attempt_pool
                            if c.kind != self._active_ws_kind and not self.failover.is_circuit_open(c.kind)
                        ),
                        None,
                    )
                    if fallback_cand is not None:
                        self._next_ws_candidate = fallback_cand
                        delay = 0.05
                        if stop_event is not None:
                            try:
                                await asyncio.wait_for(stop_event.wait(), timeout=delay)
                                return
                            except asyncio.TimeoutError:
                                pass
                        else:
                            await asyncio.sleep(delay)
                        continue
                delay = _compute_ws_backoff_delay_s(self.backoff_schedule_s, attempt)
                if stop_event is not None:
                    try:
                        await asyncio.wait_for(stop_event.wait(), timeout=delay)
                        return
                    except asyncio.TimeoutError:
                        pass
                else:
                    await asyncio.sleep(delay)
        finally:
            self._flush_collapsed_error_log()


def _sanitize_task_id(raw: Any, fallback: str = "") -> str:
    for candidate in (raw, fallback):
        if isinstance(candidate, str):
            cleaned = _SAFE_TASK_ID_RE.sub("_", candidate.strip())[:128]
            if cleaned and cleaned not in (".", ".."):
                return cleaned
    seed = repr(raw if raw is not None else fallback).encode("utf-8", errors="replace")
    return f"invalid-{hashlib.sha256(seed).hexdigest()[:12]}"


def _result_file_path(results_dir: Path, task_id: str) -> Path:
    safe_id = _sanitize_task_id(task_id)
    results_resolved = results_dir.resolve()
    out_file = results_dir / f"result-{safe_id}.json"
    if out_file.resolve().parent != results_resolved:
        raise cc.ChaosSecurityError("TASK_ID_INVALID", "Result path escapes results directory")
    return out_file


def _read_json_safe(path: Path, limit: int) -> dict[str, Any] | None:
    raw = read_regular_file(path, limit=limit)
    if raw is None:
        return None
    doc = json.loads(raw.decode("utf-8"))
    return doc if isinstance(doc, dict) else None


def _read_settings_safe(path: Path, limit: int) -> dict[str, Any] | None:
    """Owner-UID + 0600 + O_NOFOLLOW settings read (CVE-2026-138167, #152)."""
    from core.safe_settings_store import load_owner_settings

    return load_owner_settings(path, limit)


def _write_0600(path: Path, text: str) -> None:
    atomic_write_regular_file(path, text.encode("utf-8"), mode=0o600)


def _ensure_0700_bus_tree(bus_root: Path, nickname: str) -> tuple[Path, Path]:
    clean_nick = validate_nickname(nickname)
    queue_parent = bus_root / "queue"
    results_parent = bus_root / "results"
    queue_dir = queue_parent / clean_nick
    results_dir = results_parent / clean_nick
    for d in (bus_root, queue_parent, results_parent, queue_dir, results_dir):
        d.mkdir(parents=True, exist_ok=True, mode=0o700)
        os.chmod(d, 0o700)
    return queue_dir, results_dir


def resolve_desktop_relay_credentials(
    secrets_dir: Path,
    *,
    explicit_relay_url: str = "",
    explicit_relay_secret: str = "",
    relay_secret_env: str = "CHAOS_RELAY_SECRET",
) -> tuple[str, str]:
    relay_url = (explicit_relay_url or os.environ.get("CHAOS_RELAY_URL", "")).strip()
    relay_secret = (
        explicit_relay_secret
        or os.environ.get(relay_secret_env, "").strip()
        or os.environ.get("CHAOS_RELAY_SECRET", "").strip()
        or os.environ.get("CHAOS_CONTROL_SECRET", "").strip()
    )

    desk_cfg = secrets_dir / "desktop_relay_config.json"
    desk_cfg_doc: dict[str, Any] | None = None
    if os.path.lexists(desk_cfg):
        try:
            desk_cfg_doc = _read_settings_safe(desk_cfg, _MAX_CONFIG_BYTES)
            if desk_cfg_doc is not None and not relay_url:
                relay_url = str(desk_cfg_doc.get("relay_http_url") or "").strip()
        except (OSError, ValueError, TypeError) as exc:
            _log_diag("read_desktop_relay_config", exc)

    vault_cfg = secrets_dir / "mobile_pairing_vault_v2.json"
    if os.path.lexists(vault_cfg):
        try:
            doc = _read_settings_safe(vault_cfg, _MAX_CONFIG_BYTES)
            if doc is not None:
                if not relay_url and explicit_relay_url != "__DISABLE__":
                    # Only auto-load vault URL if relay_secret or desktop_relay_config is present
                    if desk_cfg_doc is not None or os.environ.get("CHAOS_RELAY_URL"):
                        relay_url = str(doc.get("relay_http_url") or "").strip()
                if not relay_secret:
                    relay_secret = str(doc.get("relay_secret_hex") or "").strip()
        except (OSError, ValueError, TypeError) as exc:
            _log_diag("read_pairing_vault_creds", exc)

    sec_file = secrets_dir / "relay_hmac_secret.hex"
    if not relay_secret and os.path.lexists(sec_file):
        try:
            raw_sec = read_regular_file(sec_file, limit=_MAX_SECRET_BYTES)
            if raw_sec is not None:
                relay_secret = raw_sec.decode("utf-8").strip()
        except (OSError, ValueError) as exc:
            _log_diag("read_relay_hmac_secret", exc)

    if relay_url.startswith("wss://"):
        relay_url = "https://" + relay_url[len("wss://") :]
    elif relay_url.startswith("ws://"):
        relay_url = "http://" + relay_url[len("ws://") :]
    relay_url = relay_url.rstrip("/")
    if relay_url.endswith("/ws"):
        relay_url = relay_url[:-3].rstrip("/")

    return relay_url, relay_secret


WS_HTTP_KEEPALIVE_INTERVAL_S = 600.0
COLD_WAKE_HEARTBEAT_TIMEOUT_S = 35.0

class StandaloneDesktopDaemon:
    """Standalone desktop task-bus worker (`queue/<nickname>/` -> `results/<nickname>/`)."""

    def __init__(
        self,
        *,
        nickname: str,
        secrets_dir: str | Path,
        bus_root: str | Path,
        workspace_roots: list[str | Path],
        platform_name: str | None = None,
        idle_timeout_s: float = 90.0,
        relay_url: str = "",
        relay_ws_url: str = "",
        relay_secret: str = "",
        relay_secret_env: str = "CHAOS_RELAY_SECRET",
        heartbeat_interval_s: float = 15.0,
        reconnect_on_start: bool = False,
        mock_backend: bool = False,
        shaft_client: Any | None = None,
        guide_hud: Any | None = None,
        ios_companion: Any | None = None,
        batch_timeout_ms: int | None = None,
        require_compiled_crypto: bool = False,
        allow_pure_python_test_crypto: bool = False,
        stream_capturer: Any | None = None,
        stream_input_injector: Any | None = None,
    ) -> None:
        self._mock_backend = bool(mock_backend)
        self._allow_pure_python_test_crypto = bool(
            allow_pure_python_test_crypto
            or os.environ.get("CHAOS_ALLOW_PURE_PYTHON_TEST_CRYPTO", "").strip() == "1"
        )
        if require_compiled_crypto:
            enforce_compiled_crypto_for_daemon(
                allow_pure_python_test_crypto=self._allow_pure_python_test_crypto
            )
        self.nickname = validate_nickname(nickname)
        self.secrets_dir = Path(secrets_dir).expanduser().resolve()
        self.vault = cc.generate_owner_vault(self.secrets_dir)
        self.registry = DeviceRegistry(self.vault)
        dev = self.registry.get_active_device(self.nickname) or self.registry.get_active_device("desktop")
        if dev is None or dev.get("slot") != "desktop":
            raise cc.ChaosSecurityError(
                "DEVICE_NOT_ENROLLED",
                f"Active desktop device '{self.nickname}' is not enrolled in registry.json",
            )
        self.nickname = str(dev["nickname"])
        self.device_entry = dev
        self.bus_root = Path(bus_root).expanduser().resolve()
        self.queue_dir, self.results_dir = _ensure_0700_bus_tree(self.bus_root, self.nickname)

        self.replay_cache = cc.BoundedReplayCache(max_entries=1024)
        self._stream_pop_replay_cache = cc.TtlStreamPopReplayCache(max_entries=4096)
        self._stream_cert_req_replay_cache = cc.TtlStreamPopReplayCache(max_entries=4096)
        self.learning = LearningEngine(self.secrets_dir / "learning")
        self.idle_timeout_s = float(idle_timeout_s)
        sanitized_bt = _sanitize_positive_timeout_ms(batch_timeout_ms)
        if sanitized_bt is not None:
            self.batch_timeout_ms: int | None = max(
                MIN_BATCH_TIMEOUT_MS, min(MAX_BATCH_TIMEOUT_MS, sanitized_bt)
            )
        else:
            self.batch_timeout_ms = None
        if guide_hud is None and _guide_hud_mod is not None:
            guide_hud = _guide_hud_mod.GuideHudController(enable_tk=False)
        if shaft_client is None and _shaft_client_mod is not None and not mock_backend:
            raw_port = os.environ.get("CHAOS_SHAFT_MCP_PORT", "").strip()
            lease_path = _shaft_client_mod.DEFAULT_LEASE_PATH
            has_http_cfg = bool(raw_port) or lease_path.is_file()
            stdio_cmd = (
                _shaft_client_mod.discover_shaft_mcp_command()
                if callable(getattr(_shaft_client_mod, "discover_shaft_mcp_command", None))
                else None
            )
            if has_http_cfg:
                try:
                    port_val = (
                        int(raw_port)
                        if (raw_port.isascii() and raw_port.isdigit() and 1 <= int(raw_port) <= 65535)
                        else None
                    )
                    if port_val is not None or (not raw_port and lease_path.is_file()):
                        shaft_client = _shaft_client_mod.ShaftMcpClient(
                            port=port_val,
                            lease_path=lease_path,
                        )
                except (OSError, ValueError, TypeError, RuntimeError) as exc:
                    _log_diag("init_shaft_client", exc)
                    shaft_client = None
            elif stdio_cmd is not None:
                try:
                    shaft_client = _shaft_client_mod.ShaftMcpClient(
                        transport="stdio",
                        command=stdio_cmd,
                        lazy_boot=True,
                    )
                except (OSError, ValueError, TypeError, RuntimeError) as exc:
                    _log_diag("init_shaft_client_stdio", exc)
                    shaft_client = None
        if ios_companion is None and _ios_companion_mod is not None:
            try:
                if mock_backend:
                    ios_companion = _ios_companion_mod.IosCompanionBridge(discovery_fn=lambda: [])
                else:
                    ios_companion = _ios_companion_mod.IosCompanionBridge()
            except (OSError, ValueError, TypeError, RuntimeError) as exc:
                _log_diag("init_ios_companion", exc)
                ios_companion = None
        self.shaft_client = shaft_client
        self.guide_hud = guide_hud
        self.ios_companion = ios_companion
        extra_scrub = (relay_secret_env,) if relay_secret_env else ()
        self.executor = DesktopBatchExecutor(
            nickname=self.nickname,
            device_spki_sha256=str(dev["spki_sha256"]),
            allowed_workspace_roots=workspace_roots,
            platform_name=platform_name or str(dev.get("platform", "")),
            extra_scrub_env=extra_scrub,
            mock_backend=mock_backend,
            secrets_dir=self.secrets_dir,
            shaft_client=self.shaft_client,
            guide_hud=self.guide_hud,
            ios_companion=self.ios_companion,
        )
        if self.guide_hud is not None and getattr(self.guide_hud, "epoch_guard", None) is not self.executor.epoch_guard:
            self.guide_hud.epoch_guard = self.executor.epoch_guard
        self.executor.acp_runtime = self
        self.epoch_guard = self.executor.epoch_guard
        self.takeover_kill_switch = (
            _input_takeover_mod.DoubleEscKillSwitch(epoch_guard=self.epoch_guard)
            if _input_takeover_mod is not None
            else None
        )
        self.mirror_arbiter = (
            _cross_os_media_mod.SyntheticInputTakeoverArbiter(
                generation_epoch=int(self.epoch_guard.current()),
                on_takeover=lambda _epoch, _reason: self._on_physical_takeover(_reason),
            )
            if _cross_os_media_mod is not None
            else None
        )
        self.mirror_cursor_cache = (
            _cross_os_media_mod.OutOfBandCursorCache()
            if _cross_os_media_mod is not None
            else None
        )
        from core.headed_terminal_launcher import HeadedTerminalLauncher

        self.terminal_launcher = HeadedTerminalLauncher(
            epoch_guard=self.epoch_guard,
            allowed_workspace_roots=workspace_roots,
        )
        self.executor._headed_terminal_launcher = self.terminal_launcher
        self.executor._mirror_dispatch_fn = lambda c, s: self.handle_mirror_command(
            c,
            s,
            _verified_envelope=(
                isinstance(getattr(self.executor, "_active_lease", None), cc.CampaignApprovalLease)
                or getattr(self.executor, "_batch_preauthorized", False) is True
            ),
        )
        self._mirror_active: bool = False
        self._mirror_fps: int = 0
        self._mirror_viewers: set[str] = set()
        self._mirror_viewer_meta: dict[str, dict[str, str]] = {}
        self._stream_viewer_spki_bindings: dict[str, dict[str, Any]] = {}
        self._mirror_active_writer: str | None = None
        self._mirror_active_writer_spki: str | None = None
        self._mirror_pipeline: dict[str, Any] | None = None
        self._stream_capturer = stream_capturer
        self._stream_input_injector = stream_input_injector
        if self._stream_capturer is None and _stream_backend_mod is not None and not self._mock_backend:
            self._stream_capturer = _stream_backend_mod.DesktopFrameCapturer(
                platform_name=str(dev.get("platform") or ""),
            )
        if self._stream_input_injector is None and _stream_backend_mod is not None and not self._mock_backend:
            self._stream_input_injector = _stream_backend_mod.DesktopOsInputInjector(
                platform_name=str(dev.get("platform") or ""),
                screen_size_fn=(
                    self._stream_capturer.get_screen_size
                    if self._stream_capturer is not None
                    else None
                ),
            )
        self.file_transfer_backend: Any = (
            _file_transfer_mod.DesktopFileTransferBackend()
            if _file_transfer_mod is not None
            else None
        )
        self._session_index: Any = None
        self._session_index_path: Path | None = None
        self._exec_pool_closed: bool = False
        self._readiness_pool_closed: bool = False
        self._gc_cycle_count: int = 0
        self._heartbeat_history: collections.deque[dict[str, Any]] = collections.deque(
            maxlen=_MAX_HEARTBEAT_HISTORY
        )
        self._lease_history: collections.deque[dict[str, Any]] = collections.deque(
            maxlen=_MAX_LEASE_HISTORY
        )
        self._mirror_monitors: list[Any] = (
            [
                _cross_os_media_mod.MonitorDescriptor(
                    display_id="display-0",
                    name="Primary",
                    origin_x=0,
                    origin_y=0,
                    width=1920,
                    height=1080,
                    is_primary=True,
                )
            ]
            if _cross_os_media_mod is not None
            else []
        )

        resolved_url, resolved_sec = resolve_desktop_relay_credentials(
            self.secrets_dir,
            explicit_relay_url=relay_url,
            explicit_relay_secret=relay_secret,
            relay_secret_env=relay_secret_env,
        )
        self.relay_url = resolved_url
        self.relay_ws_url = resolve_desktop_relay_ws_url(
            self.secrets_dir,
            explicit_relay_ws_url=relay_ws_url,
            explicit_relay_url=relay_url,
            resolved_http_url=resolved_url,
        )
        self.relay_spki_pins = resolve_desktop_spki_pins(self.secrets_dir)
        self.relay_secret = resolved_sec
        self.heartbeat_interval_s = max(1.0, float(heartbeat_interval_s))
        self.disconnected_by_user: bool = False
        self._pending_reconnect: bool = bool(reconnect_on_start)
        self._disconnect_epoch: int = 0
        self._last_heartbeat_mono: float = 0.0
        self._hb_fail_count: int = 0
        self._hb_next_probe_mono: float = 0.0
        self.ws_http_keepalive_s: float = WS_HTTP_KEEPALIVE_INTERVAL_S
        self.heartbeat_timeout_s: float = 10.0
        self.ws_connect_timeout_s: float = 10.0
        self._ws_connected: bool = False
        self._state_lock = threading.RLock()
        self._exec_pool = concurrent.futures.ThreadPoolExecutor(
            max_workers=1,
            thread_name_prefix="chaos-desk-exec",
        )
        self._readiness_pool = concurrent.futures.ThreadPoolExecutor(
            max_workers=1,
            thread_name_prefix="chaos-desk-ready",
        )
        if not self.relay_url and self.relay_ws_url:
            parsed_ws = urllib.parse.urlsplit(self.relay_ws_url)
            if parsed_ws.scheme in ("ws", "wss") and parsed_ws.netloc:
                http_scheme = "https" if parsed_ws.scheme == "wss" else "http"
                self.relay_url = f"{http_scheme}://{parsed_ws.netloc}"
        e2ee_key_bytes: bytes | None = None
        if isinstance(self.vault, dict):
            raw_master_bytes = self.vault.get("e2ee_master_key")
            if isinstance(raw_master_bytes, (bytes, bytearray)) and len(raw_master_bytes) == 32:
                e2ee_key_bytes = bytes(raw_master_bytes)
            if e2ee_key_bytes is None:
                raw_master_hex = self.vault.get("e2ee_master_key_hex")
                if isinstance(raw_master_hex, str) and len(raw_master_hex.strip()) == 64:
                    try:
                        decoded_hex = bytes.fromhex(raw_master_hex.strip())
                        if len(decoded_hex) == 32:
                            e2ee_key_bytes = decoded_hex
                    except ValueError:
                        e2ee_key_bytes = None
            if e2ee_key_bytes is None:
                e2ee_key_raw = self.vault.get("e2ee_master_key_b64")
                if isinstance(e2ee_key_raw, str) and e2ee_key_raw:
                    try:
                        decoded_k = base64.b64decode(e2ee_key_raw)
                        if len(decoded_k) == 32:
                            e2ee_key_bytes = decoded_k
                    except (ValueError, TypeError):
                        e2ee_key_bytes = None
        owner_hash_str = str(self.vault.get("owner_hash") or "") if isinstance(self.vault, dict) else ""
        transport_cands = resolve_desktop_transport_candidates(
            self.secrets_dir,
            relay_http_url=self.relay_url,
            relay_ws_url=self.relay_ws_url,
            relay_spki_pins=self.relay_spki_pins,
            e2ee_master_key=e2ee_key_bytes,
            owner_hash=owner_hash_str,
        )
        self.failover = MultiTransportFailoverController(transport_cands)
        self.active_transport: str = self.failover.active_transport
        self.transport_banner: str = self.failover.transport_banner
        self.last_transport_error: str = self.failover.last_transport_error
        self.acp_mux = None
        self.acp_mux_started = False
        self.start_worker_mux()

    def _ensure_failover(self) -> MultiTransportFailoverController:
        ctrl = getattr(self, "failover", None)
        if ctrl is None:
            cands = build_transport_candidates_from_urls(
                relay_ws_url=getattr(self, "relay_ws_url", "") or "",
                relay_http_url=getattr(self, "relay_url", "") or "",
            )
            ctrl = MultiTransportFailoverController(cands)
            self.failover = ctrl
        return ctrl

    def _sync_transport_status(self) -> None:
        snap = self._ensure_failover().status_snapshot()
        with self._state_lock:
            self.active_transport = str(snap.get("transport_mode") or "offline")
            self.transport_banner = str(snap.get("transport_banner") or "Offline")
            self.last_transport_error = str(snap.get("last_transport_error") or "")

    def _on_physical_takeover(self, reason: str = "host_hid") -> int:
        new_epoch = self.epoch_guard.bump_takeover()
        with self._state_lock:
            self._mirror_active_writer = None
            self._mirror_active_writer_spki = None
        if self.mirror_arbiter is not None:
            self.mirror_arbiter.generation_epoch = int(new_epoch)
            self.mirror_arbiter.remote_control_active = False
            self.mirror_arbiter.preempted_reason = str(reason)
        if _input_takeover_mod is not None:
            _input_takeover_mod.emit_takeover_event("node.control_taken")
        return int(new_epoch)

    def handle_mirror_command(
        self,
        cmd: str,
        params: dict[str, Any] | None = None,
        *,
        _verified_envelope: bool = False,
    ) -> dict[str, Any]:
        """Handle desktop `mirror.*` / `stream.*` commands via cross_os_media_input_bridge + input_takeover."""
        step = dict(params or {})
        action = str(cmd or "").split(".", 1)[-1].strip().lower()
        if _cross_os_media_mod is None or self.mirror_arbiter is None:
            return {"ok": False, "cmd": cmd, "error_code": "MEDIA_BRIDGE_UNAVAILABLE"}

        if action == "start":
            if (
                not self._mock_backend
                and not getattr(cc, "_HAS_CRYPTOGRAPHY", False)
                and not self._allow_pure_python_test_crypto
            ):
                return {
                    "ok": False,
                    "cmd": cmd,
                    "error_code": "CRYPTO_BACKEND_COMPILED_REQUIRED",
                    "error": "Compiled `cryptography` backend required before enabling desktop streaming",
                }
            plat = str(self.device_entry.get("platform") or "linux").strip().lower()
            if plat not in ("linux", "macos", "windows"):
                plat = "linux"
            session_type = "wayland" if plat == "linux" else ("aqua" if plat == "macos" else "win32_user")
            encoders = (
                ("vaapi_h264_ll", "openh264_bsd_sw")
                if plat == "linux"
                else (("videotoolbox_h264_realtime", "openh264_bsd_sw") if plat == "macos" else ("mf_h264_ll", "openh264_bsd_sw"))
            )
            env = _cross_os_media_mod.DesktopHostEnvironment(
                os_name=plat,
                session_type=session_type,
                available_encoders=encoders,
                has_screen_permission=True,
                has_input_permission=True,
                wayland_restore_token_sealed=True,
            )
            pipeline = _cross_os_media_mod.negotiate_desktop_pipeline(env)
            raw_viewer = step.get("viewer_device_id") if step.get("viewer_device_id") is not None else step.get("src_device_id")
            viewer = raw_viewer.strip() if isinstance(raw_viewer, str) else ""
            if not viewer or len(viewer) > _MAX_MIRROR_VIEWER_ID_LEN:
                return {
                    "ok": False,
                    "cmd": cmd,
                    "error_code": "INVALID_VIEWER_ID",
                    "error": f"Non-empty viewer_device_id (<= {_MAX_MIRROR_VIEWER_ID_LEN} chars) required",
                }
            raw_req_ctrl = step.get("request_control", True)
            if not isinstance(raw_req_ctrl, bool):
                return {"ok": False, "cmd": cmd, "error_code": "INVALID_PARAM", "error": "request_control must be bool"}
            req_ctrl = raw_req_ctrl
            raw_fps = step.get("requested_fps", 30)
            if raw_fps is None:
                req_fps = 30
            elif (
                isinstance(raw_fps, bool)
                or not isinstance(raw_fps, int)
                or not (0 <= raw_fps <= 30 or raw_fps in (60, 90, 120))
            ):
                return {
                    "ok": False,
                    "cmd": cmd,
                    "error_code": "ERR_UNSUPPORTED_FPS",
                    "error": f"requested_fps must be an integer in (0..30, 60, 90, 120), got {raw_fps!r}",
                }
            else:
                req_fps = raw_fps
            if req_ctrl:
                has_preauth = _verified_envelope is True
                if not has_preauth:
                    raw_env = step.get("chaos_envelope_v3")
                    if isinstance(raw_env, dict) and cc.is_chaos_envelope_v3(raw_env):
                        try:
                            _task_d, lease_obj = cc.open_and_verify_envelope_v3_with_lease(
                                raw_env,
                                owner_pub_spki_b64=self.vault["owner_pub_spki_b64"],
                                e2ee_key=self.vault["e2ee_master_key"],
                                expected_owner_hash=self.vault["owner_hash"],
                                replay_cache=self.replay_cache,
                                expected_target_nickname=self.nickname,
                                expected_target_slot="desktop",
                                expected_device_spki_sha256=str(self.device_entry["spki_sha256"]),
                            )
                            has_preauth = isinstance(lease_obj, (cc.BatchApprovalLease, cc.CampaignApprovalLease)) or raw_env.get("batch_preauthorized") is True
                        except Exception as exc:
                            return {
                                "ok": False,
                                "cmd": cmd,
                                "error_code": str(getattr(exc, "code", "ENVELOPE_VERIFICATION_FAILED")),
                                "error": f"Invalid ChaosEnvelope v3 for mirror.start: {exc}",
                            }
                if not has_preauth:
                    return {
                        "ok": False,
                        "cmd": cmd,
                        "error_code": "UNLEASED_MUTATION_FORBIDDEN",
                        "error": "mirror.start with request_control=True requires verified ChaosEnvelope v3 + CampaignApprovalLease",
                    }
            with self._state_lock:
                if viewer not in self._mirror_viewers and len(self._mirror_viewers) >= _MAX_MIRROR_VIEWERS:
                    return {
                        "ok": False,
                        "cmd": cmd,
                        "error_code": "ERR_TOO_MANY_VIEWERS",
                        "error": f"Maximum viewer limit ({_MAX_MIRROR_VIEWERS}) reached",
                    }
                if req_ctrl and self._mirror_active_writer is not None and self._mirror_active_writer != viewer:
                    return {
                        "ok": False,
                        "cmd": cmd,
                        "error_code": "ERR_CONTROL_LOCK_HELD",
                        "error": f"Control lock held by {self._mirror_active_writer}",
                    }
                if req_ctrl and self._mirror_active_writer == viewer and self._mirror_active_writer_spki is not None:
                    raw_vspki = step.get("_verified_viewer_spki_sha256")
                    caller_spki = raw_vspki.strip().lower() if isinstance(raw_vspki, str) else ""
                    if not caller_spki or not hmac.compare_digest(caller_spki, self._mirror_active_writer_spki):
                        return {
                            "ok": False,
                            "cmd": cmd,
                            "error_code": "ERR_CONTROL_LOCK_HELD",
                            "error": "Caller SPKI does not match active control writer",
                        }
                raw_vspki = step.get("_verified_viewer_spki_sha256")
                clean_vspki = (
                    raw_vspki.strip().lower()
                    if isinstance(raw_vspki, str) and raw_vspki.strip()
                    else ""
                )
                if viewer in self._mirror_viewers:
                    existing_meta = self._mirror_viewer_meta.get(viewer) or {}
                    existing_spki = str(existing_meta.get("spki_sha256") or "").strip().lower()
                    if (existing_spki or clean_vspki) and not (
                        existing_spki and clean_vspki and hmac.compare_digest(existing_spki, clean_vspki)
                    ):
                        return {
                            "ok": False,
                            "cmd": cmd,
                            "error_code": "ERR_VIEWER_IDENTITY_CONFLICT",
                            "error": "Caller SPKI conflicts with active viewer session for this viewer_device_id",
                        }
                self._mirror_viewers.add(viewer)
                clean_vsubslot = str(
                    step.get("src_subslot_device_id") or step.get("subslot_device_id") or ""
                ).strip()
                clean_vnick = str(step.get("src_nickname") or "").strip().lower()
                self._mirror_viewer_meta[viewer] = {
                    "spki_sha256": clean_vspki,
                    "subslot_device_id": clean_vsubslot,
                    "src_nickname": clean_vnick,
                }
                if req_ctrl:
                    self._mirror_active_writer = viewer
                    self._mirror_active_writer_spki = clean_vspki or None
                    self.mirror_arbiter.generation_epoch = int(self.epoch_guard.current())
                    self.mirror_arbiter.remote_control_active = True
                self._mirror_active = req_fps > 0
                self._mirror_fps = req_fps
                self._mirror_pipeline = pipeline
                return {
                    "ok": True,
                    "cmd": cmd,
                    "state": "STREAMING_ZERO_BFRAME" if req_fps > 0 else "IDLE_LINK_REST",
                    "target_fps": self._mirror_fps,
                    "active_writer_device_id": self._mirror_active_writer,
                    "generation_epoch": int(self.epoch_guard.current()),
                    "pipeline": pipeline,
                }

        if action == "stop":
            viewer = str(step.get("viewer_device_id") or step.get("src_device_id") or "")
            is_takeover = bool(step.get("takeover", False))
            reset_idle = False
            with self._state_lock:
                if is_takeover and self._mirror_active_writer_spki is not None:
                    raw_vspki = step.get("_verified_viewer_spki_sha256")
                    caller_spki = raw_vspki.strip().lower() if isinstance(raw_vspki, str) else ""
                    if not caller_spki or not hmac.compare_digest(caller_spki, self._mirror_active_writer_spki):
                        return {
                            "ok": False,
                            "cmd": cmd,
                            "error_code": "ERR_NOT_ACTIVE_CONTROL_WRITER",
                            "error": "Caller SPKI does not match active control writer",
                        }
                if is_takeover:
                    self._mirror_active_writer = None
                    self._mirror_active_writer_spki = None
                if viewer:
                    raw_vspki = step.get("_verified_viewer_spki_sha256")
                    caller_spki = raw_vspki.strip().lower() if isinstance(raw_vspki, str) else ""
                    if self._mirror_active_writer == viewer and self._mirror_active_writer_spki is not None:
                        if not caller_spki or not hmac.compare_digest(caller_spki, self._mirror_active_writer_spki):
                            return {
                                "ok": False,
                                "cmd": cmd,
                                "error_code": "ERR_NOT_ACTIVE_CONTROL_WRITER",
                                "error": "Caller SPKI does not match active control writer",
                            }
                    existing_meta = self._mirror_viewer_meta.get(viewer) or {}
                    existing_spki = str(existing_meta.get("spki_sha256") or "").strip().lower()
                    if existing_spki and (not caller_spki or not hmac.compare_digest(caller_spki, existing_spki)):
                        return {
                            "ok": False,
                            "cmd": cmd,
                            "error_code": "ERR_VIEWER_IDENTITY_CONFLICT",
                            "error": "Caller SPKI conflicts with active viewer session for this viewer_device_id",
                        }
                    self._mirror_viewers.discard(viewer)
                    self._mirror_viewer_meta.pop(viewer, None)
                    if self._mirror_active_writer == viewer:
                        self._mirror_active_writer = None
                        self._mirror_active_writer_spki = None
                else:
                    self._mirror_viewers.clear()
                    self._mirror_viewer_meta.clear()
                    self._mirror_active_writer = None
                    self._mirror_active_writer_spki = None
                if not self._mirror_viewers:
                    self._mirror_active = False
                    self._mirror_fps = 0
                    self._mirror_pipeline = None
                    self.mirror_arbiter.remote_control_active = False
                    inflight = getattr(self.mirror_arbiter, "_inflight_event_ids", None)
                    if inflight is not None and hasattr(inflight, "clear"):
                        inflight.clear()
                    reset_idle = True
                resp_stop = {
                    "ok": True,
                    "cmd": cmd,
                    "state": "IDLE_LINK_REST" if not self._mirror_active else "STREAMING_ZERO_BFRAME",
                    "target_fps": self._mirror_fps,
                    "active_writer_device_id": self._mirror_active_writer,
                    "generation_epoch": int(self.epoch_guard.current()),
                }
            if reset_idle and self._stream_capturer is not None and hasattr(self._stream_capturer, "reset_idle_state"):
                self._stream_capturer.reset_idle_state()
            return resp_stop

        if action == "status":
            with self._state_lock:
                return {
                    "ok": True,
                    "cmd": cmd,
                    "state": "STREAMING_ZERO_BFRAME" if self._mirror_active else "IDLE_LINK_REST",
                    "target_fps": self._mirror_fps if self._mirror_active else 0,
                    "viewers_count": len(self._mirror_viewers),
                    "active_writer_device_id": self._mirror_active_writer,
                    "generation_epoch": int(self.epoch_guard.current()),
                    "pipeline": self._mirror_pipeline,
                }

        if action == "frame":
            with self._state_lock:
                if not self._mirror_active or not self._mirror_viewers:
                    return {
                        "ok": True,
                        "cmd": cmd,
                        "state": "IDLE_LINK_REST",
                        "target_fps": 0,
                        "generation_epoch": int(self.epoch_guard.current()),
                    }
                target_fps = self._mirror_fps
            disp = str(step.get("display_id") or "display-0")
            if self._stream_capturer is not None:
                cap = self._stream_capturer.capture_frame(
                    display_id=disp,
                    force=bool(step.get("force", False)),
                )
                self._maybe_gc_collect()
                if not cap.get("ok"):
                    return {
                        "ok": False,
                        "cmd": cmd,
                        "state": "CAPTURE_ERROR",
                        "target_fps": 0,
                        "display_id": disp,
                        "generation_epoch": int(self.epoch_guard.current()),
                        "hud_excluded": True,
                        "error_code": str(cap.get("error_code") or "FRAME_CAPTURE_FAILED"),
                        "error": str(cap.get("error") or "Frame capture failed"),
                    }
                return {
                    **cap,
                    "cmd": cmd,
                    "state": "IDLE_LINK_REST" if cap.get("idle_unchanged") else "STREAMING_ZERO_BFRAME",
                    "target_fps": target_fps,
                    "generation_epoch": int(self.epoch_guard.current()),
                }
            return {
                "ok": True,
                "cmd": cmd,
                "state": "STREAMING_ZERO_BFRAME",
                "target_fps": target_fps,
                "display_id": disp,
                "generation_epoch": int(self.epoch_guard.current()),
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
            if isinstance(ev_epoch, bool) or not isinstance(ev_epoch, int) or ev_epoch != int(self.epoch_guard.current()):
                return {
                    "ok": False,
                    "cmd": cmd,
                    "error_code": "USER_TAKEOVER_EPOCH_REVOKED",
                    "error": "Input requires strict-int generation_epoch matching active epoch",
                }
            with self._state_lock:
                if self._mirror_active_writer is None or sender != self._mirror_active_writer:
                    return {
                        "ok": False,
                        "cmd": cmd,
                        "error_code": "ERR_NOT_ACTIVE_CONTROL_WRITER",
                        "error": f"{sender!r} does not hold active control lock",
                    }
                if self._mirror_active_writer_spki is not None:
                    raw_vspki = step.get("_verified_viewer_spki_sha256")
                    caller_spki = raw_vspki.strip().lower() if isinstance(raw_vspki, str) else ""
                    if not caller_spki or not hmac.compare_digest(caller_spki, self._mirror_active_writer_spki):
                        return {
                            "ok": False,
                            "cmd": cmd,
                            "error_code": "ERR_NOT_ACTIVE_CONTROL_WRITER",
                            "error": "Caller SPKI does not match active control writer",
                        }
                if not self.mirror_arbiter.remote_control_active:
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
                px, py = _cross_os_media_mod.map_normalized_pointer_to_desktop(
                    self._mirror_monitors, display_id=disp, norm_x=nx, norm_y=ny
                )
                tagged = self.mirror_arbiter.build_injected_event(
                    {"action": str(step.get("action") or "move"), "px": px, "py": py, "display_id": disp},
                    expected_epoch=int(self.epoch_guard.current()),
                )
                resp: dict[str, Any] = {
                    "ok": True,
                    "cmd": cmd,
                    "accepted": True,
                    "px": px,
                    "py": py,
                    "generation_epoch": int(self.epoch_guard.current()),
                    "event_id": tagged["event_id"],
                }
                if self._stream_input_injector is not None and not self._mock_backend:
                    inj_payload = dict(step)
                    inj_payload["norm_x"] = nx
                    inj_payload["norm_y"] = ny
                    inj_res = self._stream_input_injector.inject(inj_payload)
                    if not inj_res.get("ok"):
                        return {
                            "ok": False,
                            "cmd": cmd,
                            "accepted": False,
                            "error_code": str(inj_res.get("error_code") or "INPUT_INJECT_FAILED"),
                            "error": str(inj_res.get("error") or "OS input injection failed"),
                            "generation_epoch": int(self.epoch_guard.current()),
                            "event_id": tagged["event_id"],
                        }
                    resp["injected"] = bool(inj_res.get("injected", True))
                    resp["backend"] = str(inj_res.get("backend") or "")
                    if inj_res.get("px") is not None:
                        resp["px"] = int(inj_res["px"])
                    if inj_res.get("py") is not None:
                        resp["py"] = int(inj_res["py"])
                return resp
            except Exception as exc:
                return {
                    "ok": False,
                    "cmd": cmd,
                    "error_code": str(getattr(exc, "code", "MIRROR_INPUT_ERROR")),
                    "error": str(exc),
                }
        return {"ok": False, "cmd": cmd, "error_code": "UNKNOWN_MIRROR_CMD"}

    def verify_file_transfer_request_mac(
        self,
        verb: str,
        params: dict[str, Any],
        *,
        viewer_spki_sha256: str,
        target_host: str,
        e2ee_key: bytes | None = None,
    ) -> bool:
        """Verify domain-separated HMAC-SHA256 binding file verb, target, viewer SPKI, and request fields."""
        if _file_transfer_mod is None:
            return False
        ftc = getattr(_file_transfer_mod, "ftc", None)
        eff_key = e2ee_key if e2ee_key is not None else self.vault.get("e2ee_master_key")
        if ftc is None or not isinstance(eff_key, (bytes, bytearray)) or len(eff_key) != 32:
            return False
        return bool(
            ftc.verify_file_request_mac(
                bytes(eff_key),
                params.get("file_req_mac"),
                verb=verb,
                target_host=target_host,
                viewer_spki_sha256=viewer_spki_sha256,
                request_id=str(params.get("request_id") or ""),
                transfer_id=str(params.get("transfer_id") or ""),
                seq="" if params.get("seq") is None else params.get("seq"),
                path=str(params.get("path") or ""),
                filename=str(params.get("filename") or ""),
                size="" if params.get("size") is None else params.get("size"),
                sha256=str(params.get("sha256") or ""),
                chunk_sha256=str(params.get("chunk_sha256") or ""),
            )
        )

    def handle_file_transfer_command(
        self,
        cmd: str,
        params: dict[str, Any] | None = None,
        *,
        owner_spki: str = "",
        e2ee_key: bytes | None = None,
    ) -> dict[str, Any]:
        """Handle authenticated cross-OS E2EE `file.*` commands (#410)."""
        if self.file_transfer_backend is None:
            return {
                "ok": False,
                "cmd": str(cmd or ""),
                "error_code": "FILE_TRANSFER_UNAVAILABLE",
                "error": "Desktop file transfer backend is not installed",
            }
        eff_key = e2ee_key if e2ee_key is not None else self.vault.get("e2ee_master_key")
        return self.file_transfer_backend.handle_command(
            cmd, params or {}, e2ee_key=eff_key, owner_spki=owner_spki
        )

    def start_worker_mux(self) -> dict[str, Any]:
        """Start the zero-port ACP multiplexer runtime used by live daemon turns (idempotent)."""
        if self.acp_mux_started and getattr(self, "acp_mux_runtime", None) is not None:
            return {
                "ok": True,
                "started": True,
                "reused": True,
                "profiles": list(self.acp_mux_runtime["profiles"]),
            }
        override = os.environ.get("CHAOS_ACP_MUX_DIR", "").strip()
        runtime = Path(override) if override else (Path.home() / ".chaos-control" / "acp-mux")
        runtime.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.acp_mux_log = runtime / "mux.jsonl"
        self.acp_mux_blobs = runtime / "blobs"
        self.acp_mux_blobs.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.acp_mux_started = _acp_mux_mod is not None
        self.acp_mux_runtime = {
            "profiles": sorted(getattr(_acp_mux_mod, "PROFILES", {}) or {}),
            "log_path": str(self.acp_mux_log),
            "blob_dir": str(self.acp_mux_blobs),
        }
        return {
            "ok": self.acp_mux_started,
            "started": self.acp_mux_started,
            "profiles": list(self.acp_mux_runtime["profiles"]),
        }

    def open_acp_worker(self, profile: str, lease: Any, *, transport: Any | None = None) -> Any:
        if _acp_mux_mod is None:
            raise cc.ChaosSecurityError("ACP_MUX_UNAVAILABLE", "acp_worker_mux is not installed")
        if not self.acp_mux_started:
            self.start_worker_mux()
        worker_lease = lease
        if not isinstance(worker_lease, getattr(_acp_mux_mod, "BatchLease", tuple)):
            roots = tuple(str(Path(r).resolve()) for r in (self.executor.allowed_workspace_roots or [Path.cwd()]))
            worker_lease = _acp_mux_mod.BatchLease(
                lease_id=str(getattr(lease, "campaign_id", None) or getattr(lease, "task_id", None) or "acp-live"),
                scope=frozenset({"execute", "read"}),
                allowed_roots=roots,
            )
        if transport is None:
            if _sandbox_mod is None:
                raise cc.ChaosSecurityError("ACP_TRANSPORT_REQUIRED", "sandbox runner is not installed")
            sandbox = _sandbox_mod.SandboxProfileRunner(list(self.executor.allowed_workspace_roots or [Path.cwd()]))
            worker_profile = _acp_mux_mod.PROFILES[profile]
            transport = _acp_mux_mod.SubprocessTransport.spawn(worker_profile, sandbox)
        self.acp_mux = _acp_mux_mod.AcpWorkerMux(
            profile,
            transport,
            worker_lease,
            log_path=self.acp_mux_log,
            blob_dir=self.acp_mux_blobs,
        )
        return self.acp_mux

    def _maybe_gc_collect(self) -> None:
        self._gc_cycle_count += 1
        if self._gc_cycle_count >= _GC_CYCLE_INTERVAL:
            self._gc_cycle_count = 0
            gc.collect()

    def _ensure_ring_buffers(self) -> None:
        if not hasattr(self, "_heartbeat_history"):
            self._heartbeat_history = collections.deque(maxlen=_MAX_HEARTBEAT_HISTORY)
        if not hasattr(self, "_lease_history"):
            self._lease_history = collections.deque(maxlen=_MAX_LEASE_HISTORY)

    def memory_and_buffer_telemetry(self) -> dict[str, Any]:
        """Return bounded process memory, crypto backend, and ring buffer utilization telemetry."""
        compiled = bool(getattr(cc, "_HAS_CRYPTOGRAPHY", False))
        with self._state_lock:
            self._ensure_ring_buffers()
            hb_len = len(self._heartbeat_history)
            lease_len = len(self._lease_history)
            viewer_len = len(self._mirror_viewers)
        replay_size_fn = getattr(self.replay_cache, "size", None)
        if callable(replay_size_fn):
            replay_len = int(replay_size_fn())
        else:
            replay_entries = getattr(self.replay_cache, "_entries", None)
            replay_len = len(replay_entries) if replay_entries is not None else 0
        pop_size_fn = getattr(self._stream_pop_replay_cache, "size", None)
        if callable(pop_size_fn):
            pop_len = int(pop_size_fn())
        else:
            pop_entries = getattr(self._stream_pop_replay_cache, "_entries", None)
            pop_len = len(pop_entries) if pop_entries is not None else 0
        cap_fn = getattr(self._stream_capturer, "telemetry_summary", None) if self._stream_capturer is not None else None
        cap_summary = cap_fn() if callable(cap_fn) else None
        ring_buffers: dict[str, Any] = {
            "heartbeat_history": {"len": hb_len, "maxlen": _MAX_HEARTBEAT_HISTORY},
            "lease_history": {"len": lease_len, "maxlen": _MAX_LEASE_HISTORY},
            "diag_ring": {"len": len(_DIAG_RING), "maxlen": _MAX_DIAG_RING},
            "mirror_viewers": {"len": viewer_len, "maxlen": _MAX_MIRROR_VIEWERS},
            "replay_cache": {"len": replay_len, "maxlen": int(getattr(self.replay_cache, "max_entries", 1024))},
            "stream_pop_replay_cache": {
                "len": pop_len,
                "maxlen": int(getattr(self._stream_pop_replay_cache, "max_entries", 4096)),
            },
        }
        if isinstance(cap_summary, dict):
            ring_buffers["capture_telemetry_ring"] = {
                "len": int(cap_summary.get("len", 0)),
                "maxlen": cap_summary.get("maxlen"),
            }
        t_snap = self._ensure_failover().status_snapshot()
        return {
            "rss_mib": _get_rss_mib(),
            "compiled_cryptography": compiled,
            "crypto_backend_fallback": not compiled,
            "ring_buffers": ring_buffers,
            "transport_mode": t_snap["transport_mode"],
            "transport_banner": t_snap["transport_banner"],
            "failover_candidates_count": t_snap["failover_candidates_count"],
        }

    def _get_session_index(self, db_path: Path) -> Any:
        from session_resurrection import SessionIndex

        resolved = db_path.resolve()
        with self._state_lock:
            if self._session_index is not None and self._session_index_path == resolved:
                return self._session_index
            old = self._session_index
            self._session_index = None
            self._session_index_path = None
        if old is not None and callable(getattr(old, "close", None)):
            try:
                old.close()
            except Exception as exc:
                _log_diag("session_index_close", exc)
        idx = SessionIndex(resolved)
        with self._state_lock:
            self._session_index = idx
            self._session_index_path = resolved
        return idx

    def close_clients(self) -> None:
        with self._state_lock:
            self._mirror_active = False
            self._mirror_fps = 0
            self._mirror_viewers.clear()
            self._mirror_active_writer = None
            self._mirror_active_writer_spki = None
            self._mirror_pipeline = None
            sess_idx = self._session_index
            self._session_index = None
            self._session_index_path = None
        if sess_idx is not None and callable(getattr(sess_idx, "close", None)):
            try:
                sess_idx.close()
            except Exception as exc:
                _log_diag("close_session_index", exc)
        if self.file_transfer_backend is not None and callable(getattr(self.file_transfer_backend, "close_all", None)):
            try:
                self.file_transfer_backend.close_all()
            except Exception as exc:
                _log_diag("close_file_transfer_backend", exc)
        for obj in (self._stream_capturer, self._stream_input_injector, self.guide_hud, self.shaft_client):
            close_fn = getattr(obj, "close", None) if obj is not None else None
            if callable(close_fn):
                try:
                    close_fn()
                except Exception as exc:
                    _log_diag("close_client", exc)
        if not self._exec_pool_closed:
            self._exec_pool_closed = True
            try:
                self._exec_pool.shutdown(wait=False, cancel_futures=True)
            except Exception as exc:
                _log_diag("exec_pool_shutdown", exc)
        if not self._readiness_pool_closed:
            self._readiness_pool_closed = True
            try:
                self._readiness_pool.shutdown(wait=False, cancel_futures=True)
            except Exception as exc:
                _log_diag("readiness_pool_shutdown", exc)

    def _touch_heartbeat_safe(self) -> None:
        with self._state_lock:
            try:
                self.registry.touch_heartbeat("desktop")
            except (cc.ChaosSecurityError, OSError, ValueError) as exc:
                _log_diag("registry_heartbeat", exc)

    async def _run_on_exec_thread(self, fn: Any, *args: Any, **kwargs: Any) -> Any:
        loop = asyncio.get_running_loop()
        return await loop.run_in_executor(self._exec_pool, lambda: fn(*args, **kwargs))

    async def _run_on_readiness_thread(self, fn: Any, *args: Any, **kwargs: Any) -> Any:
        loop = asyncio.get_running_loop()
        return await loop.run_in_executor(self._readiness_pool, lambda: fn(*args, **kwargs))

    def update_local_nickname(self, new_nickname: str) -> str:
        clean_new = validate_nickname(new_nickname)
        with self._state_lock:
            if clean_new == self.nickname:
                return clean_new

            old_queue_dir = self.queue_dir
            old_results_dir = self.results_dir
            updated_entry = self.registry.rename_device("desktop", clean_new)
            self.nickname = clean_new
            self.device_entry = updated_entry
            self.executor.nickname = clean_new

            new_queue_dir, new_results_dir = _ensure_0700_bus_tree(self.bus_root, clean_new)

            if old_queue_dir.is_dir() and old_queue_dir != new_queue_dir:
                for pending in sorted(old_queue_dir.glob("task-*.json")):
                    if not pending.is_symlink() and pending.is_file() and not pending.name.startswith("DONE_"):
                        dest = new_queue_dir / pending.name
                        if not dest.exists():
                            pending.rename(dest)
                            fsync_parent_dir(dest)
                if not any(old_queue_dir.iterdir()):
                    old_queue_dir.rmdir()

            if old_results_dir.is_dir() and old_results_dir != new_results_dir:
                for artifact in sorted(old_results_dir.iterdir()):
                    if not artifact.is_symlink() and artifact.is_file() and not artifact.name.startswith("DONE_"):
                        dest = new_results_dir / artifact.name
                        if not dest.exists():
                            artifact.rename(dest)
                            fsync_parent_dir(dest)
                if not any(old_results_dir.iterdir()):
                    old_results_dir.rmdir()

            self.queue_dir = new_queue_dir
            self.results_dir = new_results_dir
            return clean_new

    def send_heartbeat_once(self, *, reconnect: bool = False, reap_browser: bool = True) -> dict[str, Any]:
        with self._state_lock:
            self._ensure_ring_buffers()
        started_mono = time.monotonic()
        failover_ctrl = self._ensure_failover()
        attempt_cands = list(failover_ctrl.ordered_attempt_candidates(require_http=True))
        if attempt_cands:
            non_open_cands = [c for c in attempt_cands if not failover_ctrl.is_circuit_open(c.kind)]
            if not non_open_cands:
                with self._state_lock:
                    self._heartbeat_history.append({
                        "ok": False,
                        "skipped": True,
                        "error": "All transport circuits open",
                        "ts_ms": int(time.time() * 1000),
                        "elapsed_ms": 0.0,
                    })
                return {"ok": False, "skipped": True, "error": "All transport circuits open"}
            attempt_cands = non_open_cands
        if not attempt_cands and self.relay_url:
            attempt_cands = [TransportCandidate(kind="relay", http_url=self.relay_url.rstrip("/"))]
        if not attempt_cands or len(self.relay_secret) < 16:
            with self._state_lock:
                self._heartbeat_history.append({
                    "ok": False,
                    "skipped": True,
                    "ts_ms": int(time.time() * 1000),
                    "elapsed_ms": 0.0,
                })
            return {"ok": False, "skipped": True}

        app_ver, app_ver_code = _resolve_daemon_app_version()
        payload = {
            "slot": "desktop",
            "nickname": self.nickname,
            "platform": str(self.device_entry.get("platform") or "linux"),
            "device_id": str(self.device_entry.get("device_id") or ""),
            "app_version": app_ver,
            "app_version_code": app_ver_code,
            "capabilities": list(self.device_entry.get("capabilities") or []),
            "readiness": self.executor.get_readiness(),
            "reconnect": bool(reconnect),
        }
        body_bytes = json.dumps(payload).encode("utf-8")
        headers = {
            "User-Agent": DEFAULT_USER_AGENT,
            "Content-Type": "application/json",
            "Accept": "application/json",
            "Authorization": f"Bearer {self.relay_secret}",
        }
        eff_timeout = (
            self.heartbeat_timeout_s
            if self.heartbeat_timeout_s != 10.0
            else (10.0 if self._ws_connected else COLD_WAKE_HEARTBEAT_TIMEOUT_S)
        )
        data: Any = None
        winning_kind = ""
        last_err_resp: dict[str, Any] | None = None
        for cand in attempt_cands:
            base_http = cand.effective_http_url()
            if not base_http:
                continue
            req = urllib.request.Request(
                f"{base_http}/devices/heartbeat",
                data=body_bytes,
                headers=headers,
                method="POST",
            )
            try:
                with _open_heartbeat_request(req, timeout=eff_timeout) as resp:
                    raw_body = _read_bounded_bytes(resp, _MAX_HEARTBEAT_RESPONSE_BYTES)
                    data = json.loads(raw_body.decode("utf-8"))
                winning_kind = cand.kind
                break
            except urllib.error.HTTPError as he:
                raw = he.read(4096).decode("utf-8", errors="replace") if he.fp is not None else ""
                banner = failover_ctrl.record_failure(cand.kind, f"HTTP {int(he.code)}")
                self._sync_transport_status()
                last_err_resp = {
                    "ok": False,
                    "http_status": int(he.code),
                    "error": raw[:300],
                    "transport": cand.kind,
                    "transport_banner": banner,
                }
                with self._state_lock:
                    self._heartbeat_history.append({
                        "ok": False,
                        "http_status": int(he.code),
                        "ts_ms": int(time.time() * 1000),
                        "elapsed_ms": round((time.monotonic() - started_mono) * 1000.0, 2),
                    })
                # Do not retry on explicit auth/client rejections unless it's a 5xx outage.
                if int(he.code) < 500:
                    return last_err_resp
            except (urllib.error.URLError, http.client.HTTPException, OSError, TimeoutError, ValueError) as exc:
                _log_diag("heartbeat_post", exc)
                err_cause = exc.reason if isinstance(exc, urllib.error.URLError) and isinstance(exc.reason, BaseException) else exc
                banner = failover_ctrl.record_failure(cand.kind, err_cause)
                self._sync_transport_status()
                last_err_resp = {
                    "ok": False,
                    "error": str(exc),
                    "transport": cand.kind,
                    "transport_banner": banner,
                }
                with self._state_lock:
                    self._heartbeat_history.append({
                        "ok": False,
                        "error_type": type(exc).__name__,
                        "ts_ms": int(time.time() * 1000),
                        "elapsed_ms": round((time.monotonic() - started_mono) * 1000.0, 2),
                    })

        if data is None:
            return last_err_resp or {"ok": False, "error": "No reachable transport candidate"}

        if isinstance(data, dict):
            connected_banner = failover_ctrl.record_connected(winning_kind or "relay")
            self._sync_transport_status()
            data.setdefault("transport", winning_kind or "relay")
            data.setdefault("transport_banner", connected_banner)
            server_nick = str(data.get("nickname") or "").strip()
            with self._state_lock:
                if server_nick and server_nick != self.nickname:
                    try:
                        self.update_local_nickname(server_nick)
                    except (cc.ChaosSecurityError, OSError, ValueError) as exc:
                        _log_diag("heartbeat_rename", exc)
                new_disc = bool(data.get("disconnected_by_user", False))
                if new_disc and (not self.disconnected_by_user or self._pending_reconnect):
                    self._disconnect_epoch += 1
                self.disconnected_by_user = new_disc
                if new_disc:
                    self._pending_reconnect = False
                else:
                    try:
                        self.registry.touch_heartbeat("desktop")
                    except (cc.ChaosSecurityError, OSError, ValueError) as exc:
                        _log_diag("heartbeat_touch", exc)
                self._heartbeat_history.append({
                    "ok": bool(data.get("ok", False)),
                    "disconnected_by_user": new_disc,
                    "ts_ms": int(time.time() * 1000),
                    "elapsed_ms": round((time.monotonic() - started_mono) * 1000.0, 2),
                })
            if new_disc and reap_browser:
                self.executor.reap_if_idle(idle_timeout_s=0.0)
            return data
        with self._state_lock:
            self._heartbeat_history.append({
                "ok": False,
                "error_type": "MalformedResponse",
                "ts_ms": int(time.time() * 1000),
                "elapsed_ms": round((time.monotonic() - started_mono) * 1000.0, 2),
            })
        return {"ok": False, "error": "Malformed heartbeat response"}

    def reconnect(self) -> dict[str, Any]:
        resp = self.send_heartbeat_once(reconnect=True)
        if isinstance(resp, dict) and resp.get("ok") is True and not bool(resp.get("disconnected_by_user", False)):
            with self._state_lock:
                self._pending_reconnect = False
                self._last_heartbeat_mono = time.monotonic()
        return resp

    def _probe_relay_heartbeat(self, *, reap_browser: bool = True) -> bool:
        with self._state_lock:
            want_reconn = self._pending_reconnect
        resp = self.send_heartbeat_once(reconnect=want_reconn, reap_browser=reap_browser)
        now_mono = time.monotonic()
        if isinstance(resp, dict) and resp.get("ok") is True:
            with self._state_lock:
                self._last_heartbeat_mono = now_mono
                self._hb_fail_count = 0
                self._hb_next_probe_mono = 0.0
                if not bool(resp.get("disconnected_by_user", False)):
                    self._pending_reconnect = False
            return True
        with self._state_lock:
            self._last_heartbeat_mono = now_mono
            fails = int(getattr(self, "_hb_fail_count", 0)) + 1
            self._hb_fail_count = fails
            backoff_s = min(_HB_BACKOFF_MAX_S, self.heartbeat_interval_s * (2 ** min(fails - 1, 4)))
            self._hb_next_probe_mono = now_mono + backoff_s
        return False

    def _list_pending_task_files(self) -> list[Path]:
        if not self.queue_dir.is_dir():
            return []
        return sorted(
            p
            for p in self.queue_dir.glob("task-*.json")
            if not p.is_symlink() and p.is_file() and not p.name.startswith("DONE_")
        )

    def process_queue_once(self, *, now_ms: int | None = None) -> list[dict[str, Any]]:
        has_transport = bool(self.relay_url or self._ensure_failover().candidates())
        has_relay = bool(has_transport and len(self.relay_secret) >= 16)
        probed_this_tick = False
        heartbeat_ok = True
        if has_relay and not self._ws_connected:
            now_mono = time.monotonic()
            next_probe = float(getattr(self, "_hb_next_probe_mono", 0.0))
            due_for_probe = (
                now_mono >= next_probe
                if next_probe > 0.0
                else (now_mono - self._last_heartbeat_mono) >= self.heartbeat_interval_s
            )
            if self._last_heartbeat_mono == 0.0 or self._pending_reconnect or due_for_probe:
                probed_this_tick = True
                heartbeat_ok = self._probe_relay_heartbeat()

        elif has_relay and self._ws_connected:
            now_mono = time.monotonic()
            if self._last_heartbeat_mono == 0.0:
                self._last_heartbeat_mono = now_mono
            elif (now_mono - self._last_heartbeat_mono) >= self.ws_http_keepalive_s:
                probed_this_tick = True
                heartbeat_ok = self._probe_relay_heartbeat(reap_browser=False)
        with self._state_lock:
            disconnected = self.disconnected_by_user or self._pending_reconnect
        if disconnected:
            self.executor.reap_if_idle(idle_timeout_s=0.0)
            return []

        with self._state_lock:
            self.registry.reload()
            active_dev = self.registry.get_active_device("desktop")
            if active_dev is None or self.registry.is_spki_revoked(str(self.device_entry["spki_sha256"])):
                raise cc.ChaosSecurityError(
                    "DEVICE_SPKI_REVOKED",
                    f"Desktop device '{self.nickname}' has been revoked by owner",
                )
            if active_dev.get("nickname") and active_dev["nickname"] != self.nickname:
                self.update_local_nickname(str(active_dev["nickname"]))
            pending_files = self._list_pending_task_files()

        processed_results: list[dict[str, Any]] = []
        if pending_files and has_relay and not self._ws_connected:
            if not probed_this_tick:
                heartbeat_ok = self._probe_relay_heartbeat()
                with self._state_lock:
                    pending_files = self._list_pending_task_files()
            with self._state_lock:
                blocked = (not heartbeat_ok) or self.disconnected_by_user or self._pending_reconnect
            if blocked:
                self.executor.reap_if_idle(idle_timeout_s=0.0)
                return []

        if not pending_files and has_relay and not heartbeat_ok:
            self.executor.reap_if_idle(idle_timeout_s=self.idle_timeout_s)
            return []

        for task_file in pending_files:
            if task_file.is_symlink():
                continue
            claimed_path = task_file.with_name(f"DONE_{task_file.name}")
            try:
                task_file.rename(claimed_path)
            except FileNotFoundError:
                continue
            fsync_parent_dir(claimed_path)

            try:
                raw_doc = _read_json_safe(claimed_path, _MAX_TASK_BYTES)
            except (OSError, ValueError, TypeError) as exc:
                _log_diag("read_task_file", exc)
                raw_doc = None
            if raw_doc is None:
                task_id = _sanitize_task_id(task_file.stem.replace("task-", "", 1))
                result_doc = {
                    "task_id": task_id,
                    "target_nickname": self.nickname,
                    "target_slot": "desktop",
                    "status": "error",
                    "ok": False,
                    "error_code": "TASK_FILE_INVALID",
                    "error": "Task file is non-regular, oversized, or invalid JSON",
                    "steps_executed": 0,
                    "completed_at": datetime.now(timezone.utc).isoformat(),
                }
                out_file = _result_file_path(self.results_dir, task_id)
                _write_0600(out_file, json.dumps(result_doc, indent=2, sort_keys=True, ensure_ascii=False) + "\n")
                processed_results.append(result_doc)
                continue
            task_id = _sanitize_task_id(raw_doc.get("task_id"), fallback=task_file.stem.replace("task-", "", 1))
            locked = False
            wave_snap = None
            try:
                mcp_desc = raw_doc.get("mcp_server") or raw_doc.get("mcp_descriptor")
                if mcp_desc:
                    from core.mcp_exec_guard import McpSocketExecPolicyGuard

                    mcp_decision = McpSocketExecPolicyGuard().validate(mcp_desc)
                    if not mcp_decision.get("ok"):
                        raise cc.ChaosSecurityError(
                            str(mcp_decision.get("error_code") or "DENY_MCP_RAW_EXEC_SOCKET"),
                            "MCP raw-exec or unpinned launcher denied",
                        )
                from core.session_lock import SessionLockError, session_lock_id
                from core.state_store import SESSION_LOCKS

                lock_id = session_lock_id("desktop", self.nickname)
                try:
                    SESSION_LOCKS.acquire(lock_id, device_id=self.nickname)
                    locked = True
                except SessionLockError as exc:
                    raise cc.ChaosSecurityError(exc.code, str(exc)) from exc
                self.executor.reload_blocked_apps()
                wave_snap = None
                try:
                    from wave_snapshot import rollback_workspace, snapshot_workspace

                    roots = list(getattr(self.executor, "allowed_workspace_roots", []) or [Path.cwd()])
                    workspace = Path(roots[0])
                    if (workspace / ".git").exists():
                        wave_snap = snapshot_workspace(workspace)
                        if isinstance(wave_snap, dict) and isinstance(wave_snap.get("files"), dict):
                            wave_snap["files"].clear()
                            wave_snap.pop("files", None)
                except Exception as snap_exc:
                    _log_diag("wave_snapshot", snap_exc)
                try:
                    runtime_dir = Path.home() / ".chaos-control" / "run"
                    runtime_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
                    tier = "kernel_sandbox" if sys.platform.startswith("linux") else "sandbox"
                    self._get_session_index(Path.home() / ".chaos-control" / "sessions.sqlite").record_spawn(
                        task_id,
                        argv=["chaos-desktop-daemon", task_id],
                        cwd=str(Path.cwd()),
                        env_profile_id="default",
                        runtime_dir=runtime_dir,
                        isolation_tier=tier,
                    )
                    _publish_isolation_tier(tier)
                except Exception as res_exc:
                    _log_diag("session_resurrection", res_exc)
                try:
                    from pty_backpressure import PtyLane

                    PtyLane().push_control("LEASE", {"task_id": task_id})
                except Exception as pty_exc:
                    _log_diag("pty_backpressure", pty_exc)
                exec_res = self.executor.execute_verified_envelope_v3(
                    raw_doc,
                    owner_pub_spki_b64=self.vault["owner_pub_spki_b64"],
                    e2ee_key=self.vault["e2ee_master_key"],
                    expected_owner_hash=self.vault["owner_hash"],
                    replay_cache=self.replay_cache,
                    revoked_spkis=self.registry.revoked_spkis,
                    now_ms=now_ms,
                )
                scrubbed_out = scrub_sensitive_telemetry(exec_res)
                exec_status = str(exec_res.get("status") or "completed")
                exec_ok = bool(exec_res.get("ok", True))
                result_doc = {
                    "task_id": task_id,
                    "target_nickname": self.nickname,
                    "target_slot": "desktop",
                    "status": exec_status,
                    "ok": exec_ok,
                    "hitl_prompts_triggered": 0,
                    "approvals_during_execution": int(exec_res.get("approvals_during_execution", 0)),
                    "approvals_after_execution": int(exec_res.get("approvals_after_execution", 0)),
                    "teardown_stop_bg_verified": bool(exec_res.get("teardown_stop_bg_verified", True)),
                    "unexpected_findings": list(exec_res.get("unexpected_findings") or []),
                    "steps_executed": int(exec_res.get("steps_executed", 0)),
                    "output": scrubbed_out,
                    "completed_at": datetime.now(timezone.utc).isoformat(),
                }
                self.learning.record_execution_trace(
                    nickname=self.nickname,
                    slot="desktop",
                    app_or_domain=str(raw_doc.get("app") or "desktop-session"),
                    goal_key=task_id,
                    attempts=[{"ok": exec_ok, "cmd": "desktop-batch", "steps": exec_res.get("steps_executed", 0)}],
                    verified_success=bool(exec_ok),
                    now_ms=now_ms,
                )
            except Exception as exc:
                if wave_snap is not None:
                    try:
                        from wave_snapshot import rollback_workspace

                        rollback_workspace(wave_snap)
                    except Exception as rb_exc:
                        _log_diag("wave_rollback", rb_exc)
                if not isinstance(exc, cc.ChaosSecurityError):
                    _log_diag("queue_task_exec", exc)
                code = getattr(exc, "code", "EXECUTION_ERROR")
                result_doc = {
                    "task_id": task_id,
                    "target_nickname": self.nickname,
                    "target_slot": "desktop",
                    "status": "error",
                    "ok": False,
                    "error_code": code,
                    "error": scrub_sensitive_telemetry(str(exc)),
                    "steps_executed": 0,
                    "completed_at": datetime.now(timezone.utc).isoformat(),
                }
            finally:
                if isinstance(wave_snap, dict):
                    wave_snap.pop("files", None)
                wave_snap = None
                if locked:
                    from core.session_lock import session_lock_id
                    from core.state_store import SESSION_LOCKS

                    SESSION_LOCKS.release(session_lock_id("desktop", self.nickname))
                self._maybe_gc_collect()

            out_file = _result_file_path(self.results_dir, task_id)
            _write_0600(out_file, json.dumps(result_doc, indent=2, sort_keys=True, ensure_ascii=False) + "\n")
            with self._state_lock:
                self._ensure_ring_buffers()
                self._lease_history.append({
                    "task_id": task_id,
                    "ok": bool(result_doc.get("ok", False)),
                    "error_code": str(result_doc.get("error_code") or ""),
                    "steps_executed": int(result_doc.get("steps_executed", 0)),
                    "ts_ms": int(time.time() * 1000),
                })
            processed_results.append(result_doc)

        self.executor.reap_if_idle(idle_timeout_s=self.idle_timeout_s)
        return processed_results

    def _effective_initial_ws_url(self) -> str:
        if self.relay_ws_url:
            return self.relay_ws_url
        cands = self._ensure_failover().candidates()
        for cand in cands:
            ws_u = cand.effective_ws_url()
            if ws_u:
                return ws_u
        return ""

    async def serve_forever_async(
        self,
        poll_interval_s: float = 2.0,
        *,
        stop_event: asyncio.Event | None = None,
    ) -> None:
        install_proactor_accept_reset_shield(asyncio.get_running_loop())
        ws_client: DesktopRelayWsClient | None = None
        ws_task: asyncio.Task[None] | None = None
        eff_ws_url = self._effective_initial_ws_url()
        if eff_ws_url and len(self.relay_secret) >= 16:
            ws_client = DesktopRelayWsClient(
                self,
                relay_ws_url=eff_ws_url,
                relay_secret=self.relay_secret,
                spki_pins=self.relay_spki_pins,
            )
            ws_task = asyncio.create_task(ws_client.run_forever(stop_event=stop_event))
        try:
            self.start_worker_mux()
            interval = max(0.2, poll_interval_s)
            while stop_event is None or not stop_event.is_set():
                await self._run_on_exec_thread(self.process_queue_once)
                if stop_event is not None:
                    try:
                        await asyncio.wait_for(stop_event.wait(), timeout=interval)
                        break
                    except asyncio.TimeoutError:
                        pass
                else:
                    await asyncio.sleep(interval)
        finally:
            try:
                if ws_client is not None:
                    await ws_client.close()
                if ws_task is not None:
                    ws_task.cancel()
                    try:
                        await ws_task
                    except asyncio.CancelledError:
                        pass
                    except Exception as exc:
                        _log_diag("ws_task_cancel", exc)
                try:
                    await self._run_on_exec_thread(self.executor.reap_if_idle, 0.0)
                except Exception as exc:
                    _log_diag("shutdown_reap", exc)
                self.close_clients()
            finally:
                self._exec_pool.shutdown(wait=False, cancel_futures=True)
                self._readiness_pool.shutdown(wait=False, cancel_futures=True)

    def serve_forever(self, poll_interval_s: float = 2.0) -> None:
        if self._effective_initial_ws_url() and len(self.relay_secret) >= 16:
            asyncio.run(self.serve_forever_async(poll_interval_s=poll_interval_s))
            return
        while True:
            self.process_queue_once()
            time.sleep(max(0.2, poll_interval_s))


def _daemon_process_live() -> bool:
    proc_root = Path("/proc")
    if not proc_root.is_dir():
        return False
    me = os.getpid()
    for entry in proc_root.iterdir():
        if not entry.name.isdigit() or int(entry.name) == me:
            continue
        try:
            cmd = (entry / "cmdline").read_bytes().replace(b"\x00", b" ").decode("utf-8", "replace")
        except OSError:
            continue
        if "chaos_desktop_daemon.py" in cmd and "--status-json" not in cmd:
            return True
    return False


def _shaft_loopback_port() -> int | None:
    raw = os.environ.get("CHAOS_SHAFT_MCP_PORT", "").strip()
    if raw.isascii() and raw.isdigit() and 1 <= int(raw) <= 65535:
        return int(raw)
    lease = Path.home() / ".chaos-control" / "runtime" / "shaft-mcp-lease.json"
    if not lease.is_file():
        return None
    try:
        payload = json.loads(lease.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    port = payload.get("port") if isinstance(payload, dict) else None
    if isinstance(port, int) and not isinstance(port, bool) and 1 <= port <= 65535:
        return port
    return None


def _shaft_loopback_healthy() -> bool:
    port = _shaft_loopback_port()
    if port is None:
        return False
    try:
        import socket

        with socket.create_connection(("127.0.0.1", port), timeout=0.15):
            return True
    except OSError:
        return False


def _paired_mobile_spki_present(secrets_dir: str) -> bool:
    root = Path(secrets_dir).expanduser()
    if not root.is_dir():
        return False
    try:
        return any(path.is_file() and "spki" in path.name.lower() for path in root.iterdir())
    except OSError:
        return False


def _load_core_attr(module_file: str, attr: str):
    mod = _CORE_MOD_CACHE.get(module_file)
    if mod is None:
        path = Path(__file__).resolve().parents[1] / "core" / module_file
        if not path.is_file():
            return None
        spec = importlib.util.spec_from_file_location("_chaos_" + module_file.replace(".", "_"), path)
        if spec is None or spec.loader is None:
            return None
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        _CORE_MOD_CACHE[module_file] = mod
    return getattr(mod, attr, None)


def _load_hud_snapshot() -> dict[str, Any] | None:
    fn = _load_core_attr("terminal_hud_status.py", "snapshot")
    if not callable(fn):
        return None
    out = fn()
    return out if isinstance(out, dict) else None


def _publish_isolation_tier(tier: str) -> None:
    try:
        fn = _load_core_attr("terminal_hud_status.py", "note_isolation_tier")
        if callable(fn):
            fn(tier)
    except Exception:
        return


def build_status_json(
    *,
    nickname: str = "",
    relay_url: str = "",
    simulate_mobile_peer: bool = False,
    bus_root: str = "",
    secrets_dir: str = "",
) -> dict[str, Any]:
    started = time.perf_counter()
    bus = Path(bus_root).expanduser() if bus_root else Path.home() / ".chaos-control" / "bus"
    paired = bool(simulate_mobile_peer) or _paired_mobile_spki_present(
        secrets_dir or str(Path.home() / ".chaos-control" / "secrets")
    )
    runtime = resolve_runtime_version(
        repo_root=REPO_ROOT,
        release_meta_path=REPO_ROOT / "RELEASE_META.json",
    )
    runtime_version = str(runtime.get("version") or APP_VERSION)
    try:
        runtime_code = (
            version_to_android_code(runtime_version)
            if COMMIT_VERSION_RE.fullmatch(runtime_version)
            else APP_VERSION_CODE
        )
    except ValueError:
        runtime_code = APP_VERSION_CODE
    payload = {
        "ok": True,
        "schema": "chaos-desktop-status/v1",
        "version": runtime_version,
        "android_version_code": int(runtime_code),
        "version_source": runtime.get("source", "fallback"),
        "commit_sha": runtime.get("commit_sha", ""),
        "daemon_live": _daemon_process_live(),
        "nickname": nickname,
        "relay_ws_slot_desktop": False,
        "relay_url_configured": bool(relay_url),
        "drive_queue_bus": bus.is_dir(),
        "paired_mobile_spki_present": paired,
        "shaft_mcp_loopback_healthy": _shaft_loopback_healthy(),
        "simulate_mobile_peer": bool(simulate_mobile_peer),
        "credential_fields_present": False,
        "is_busy": False,
        "attached_clients": 0,
        "compiled_cryptography": bool(getattr(cc, "_HAS_CRYPTOGRAPHY", False)),
        "crypto_backend_fallback": not bool(getattr(cc, "_HAS_CRYPTOGRAPHY", False)),
        "rss_mib": _get_rss_mib(),
        "ring_buffer_caps": {
            "heartbeat_history": _MAX_HEARTBEAT_HISTORY,
            "lease_history": _MAX_LEASE_HISTORY,
            "diag_ring": _MAX_DIAG_RING,
            "mirror_viewers": _MAX_MIRROR_VIEWERS,
        },
    }
    try:
        from core.state_store import SESSION_LOCKS

        from core.session_lock import session_lock_id

        payload.update(SESSION_LOCKS.telemetry(session_lock_id("desktop", nickname)))
    except Exception:
        pass
    try:
        if _sandbox_mod is not None:
            roots = [str(Path.cwd())]
            payload["sandbox"] = _sandbox_mod.SandboxProfileRunner(roots).doctor()
    except Exception as exc:
        payload["sandbox"] = {"ok": False, "code": type(exc).__name__}
    try:
        here = Path(__file__).resolve().parent
        payload["acp_profiles"] = ["opencode", "codex", "gemini"]
        payload["session_resurrection"] = (here / "session_resurrection.py").is_file()
        payload["pty_backpressure"] = (here / "pty_backpressure.py").is_file()
        payload["watcher_tokens"] = (here / "watcher_tokens.py").is_file()
        payload["wave_snapshot"] = (here / "wave_snapshot.py").is_file()
        payload["wave_snapshot_ready"] = payload["wave_snapshot"]
    except Exception as exc:
        payload["wave_runtime"] = {"ok": False, "code": type(exc).__name__}
    try:
        hud = _load_hud_snapshot()
        if isinstance(hud, dict):
            payload.update(hud)
    except Exception:
        pass
    cleaned = scrub_sensitive_telemetry(payload)
    elapsed_ms = (time.perf_counter() - started) * 1000.0
    cleaned["elapsed_ms"] = elapsed_ms
    cleaned["within_500ms"] = elapsed_ms < 500.0
    return cleaned


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=f"ChaosControl v{APP_VERSION} Standalone Desktop Daemon")
    ap.add_argument("--nickname", required=False, default="", help="Enrolled desktop nickname")
    ap.add_argument("--status-json", action="store_true", help="Emit secret-redacted readiness JSON and exit")
    ap.add_argument("--simulate-mobile-peer", action="store_true", help="Deterministic mobile-peer fixture for CI")
    ap.add_argument(
        "--secrets-dir",
        default=str(Path.home() / ".chaos-control" / "secrets"),
        help="0700 owner secrets directory",
    )
    ap.add_argument(
        "--bus-root",
        default=str(Path.home() / ".chaos-control" / "bus"),
        help="Local task bus root containing queue/<nickname> and results/<nickname>",
    )
    ap.add_argument(
        "--workspace-root",
        action="append",
        default=None,
        help="Allowed workspace root(s) for cli.exec_scoped",
    )
    ap.add_argument(
        "--relay-url",
        default="",
        help="Optional live ChaosControl Relay URL (e.g. https://your-relay.example.com) for 15s heartbeats and WS tunnel",
    )
    ap.add_argument(
        "--relay-ws-url",
        default="",
        help="Optional explicit Relay WebSocket URL (wss://.../ws); defaults to derived --relay-url",
    )
    ap.add_argument(
        "--relay-secret-env",
        default="CHAOS_RELAY_SECRET",
        help="Environment variable holding Relay Bearer secret (falls back to pairing vault JSON)",
    )
    ap.add_argument(
        "--heartbeat-interval",
        type=float,
        default=15.0,
        help="Heartbeat interval in seconds (default: 15.0)",
    )
    ap.add_argument(
        "--reconnect",
        action="store_true",
        help="Clear remote user-disconnect flag on the relay upon startup",
    )
    ap.add_argument("--once", action="store_true", help="Send heartbeat / process pending tasks once and exit")
    ap.add_argument(
        "--allow-pure-python-test-crypto",
        action="store_true",
        help="Allow pure-Python crypto fallback (test/CI only; never recommended for production)",
    )
    args = ap.parse_args(argv)
    if args.status_json or args.simulate_mobile_peer:
        report = build_status_json(
            nickname=args.nickname,
            relay_url=args.relay_url,
            simulate_mobile_peer=bool(args.simulate_mobile_peer),
            bus_root=args.bus_root,
            secrets_dir=args.secrets_dir,
        )
        print(json.dumps(report, indent=2, sort_keys=True))
        return 0 if report.get("ok") and report.get("within_500ms") else 1
    if not args.nickname:
        ap.error("--nickname is required unless --status-json or --simulate-mobile-peer")

    enforce_compiled_crypto_for_daemon(
        allow_pure_python_test_crypto=bool(args.allow_pure_python_test_crypto)
    )

    roots = args.workspace_root or [str(Path.cwd())]
    try:
        from browser_watchdog import sweep_unlocked_profile

        profile_root = Path(os.environ.get("CHAOS_BROWSER_PROFILE") or (Path.home() / ".chaos-control" / "browser-profile"))
        if profile_root.exists():
            sweep_unlocked_profile(profile_root)
    except Exception:
        pass
    explicit_sec = os.environ.get(args.relay_secret_env, "").strip()
    daemon = StandaloneDesktopDaemon(
        nickname=args.nickname,
        secrets_dir=args.secrets_dir,
        bus_root=args.bus_root,
        workspace_roots=roots,
        relay_url=args.relay_url,
        relay_ws_url=args.relay_ws_url,
        relay_secret=explicit_sec,
        relay_secret_env=args.relay_secret_env,
        heartbeat_interval_s=args.heartbeat_interval,
        reconnect_on_start=bool(args.reconnect),
    )
    if args.once:
        res = daemon.process_queue_once()
        print(
            json.dumps(
                {
                    "ok": True,
                    "nickname": daemon.nickname,
                    "disconnected_by_user": daemon.disconnected_by_user,
                    "processed": len(res),
                },
                sort_keys=True,
            )
        )
        return 0
    daemon.serve_forever()
    return 0


if __name__ == "__main__":
    sys.exit(main())
