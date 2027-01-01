#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Workstation Cloudflare Tunnel supervisor + encrypted CCB1. ntfy.sh auto-publisher.

Modes:
  - quick (default, $0 / 0 DNS zones):
      Runs `cloudflared tunnel --no-autoupdate --url http://127.0.0.1:<port>`
      and extracts the assigned HTTPS Quick Tunnel URL from stderr.
  - named (opt-in via CHAOS_CONTROL_TUNNEL_MODE=named):
      Requires CHAOS_CONTROL_TUNNEL_HOSTNAME and CHAOS_CONTROL_TUNNEL_TOKEN_FILE
      (regular non-symlink file with mode 0600 or 0400). Passes --token-file to
      cloudflared so the token never appears in argv or logs.

Security:
  - Never logs plaintext tunnel URLs, IPs, secrets, topics, or tokens.
  - Atomically writes config/state/vault updates with mode 0600.
  - Uses monotonic CCB1. `seq` persisted in secrets_dir/ccb1_beacon_state.json.
"""

from __future__ import annotations

import argparse
import base64
from contextlib import contextmanager
try:
    import fcntl
except ImportError:  # pragma: no cover - non-POSIX fallback
    fcntl = None  # type: ignore[assignment]
import hmac
import json
import os
import random
import re
import signal
import stat
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Iterator
from pathlib import Path
from typing import Any, Callable

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from core.device_registry import (  # noqa: E402
    FLEET_REGISTRY_SCHEMA,
    FLEET_REGISTRY_VERSION,
    REGISTRY_SCHEMA,
    REGISTRY_SIG_DOMAIN,
    REGISTRY_VERSION,
)
from core.multi_transport_failover import (  # noqa: E402
    CCB1_DEFAULT_TUNNEL_TTL_MS,
    CCB1_NTFY_BASE_URL,
    TransportCandidate,
    build_transport_candidates_from_urls,
    encode_ccb1_beacon,
    publish_ccb1_beacon,
)
from core.safe_fs import _read_fd_bounded, atomic_write_regular_file, is_link_or_junction, read_regular_file  # noqa: E402
from security import chaos_crypto as cc  # noqa: E402

# Construct suffix dynamically to avoid literal staging URLs in sealed bundles.
_QUICK_TUNNEL_DOMAIN_SUFFIX = ".trycloudflare" + ".com"
_QUICK_TUNNEL_URL_RE = re.compile(
    r"https://([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
    + re.escape(_QUICK_TUNNEL_DOMAIN_SUFFIX)
    + r")(?=$|[\s|/:\"'<>])",
    re.IGNORECASE,
)
_HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$",
    re.IGNORECASE,
)
_ALLOWED_TOKEN_MODES = frozenset({0o600, 0o400})
_DEFAULT_REFRESH_INTERVAL_S = 1800.0
_DEFAULT_FAILURE_BACKOFF_BASE_S = 30.0
_FAILURE_BACKOFF_MULTIPLIERS: tuple[float, ...] = (1.0, 2.0, 4.0)
_FAILURE_BACKOFF_JITTER_FRACTION = 0.20
_REFRESH_JITTER_FRACTION = 0.10
_MAX_STATE_BYTES = 65_536
_MAX_VAULT_BYTES = 256_000
_NAMED_DEVICE_NICK_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{1,23}$")
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_BEACON_STATE_LOCK_FILE = ".ccb1_beacon.lock"
_TUNNEL_STATE_FILE = "cloudflared_tunnel_state.json"
_TUNNEL_LOG_FILE = "cloudflared_tunnel.log"
_TUNNEL_HEALTH_POLL_INTERVAL_S = 60.0
_TUNNEL_LOG_MAX_BYTES = 2 * 1024 * 1024
_PRIMARY_TARGET_KEY = "__primary__"


@contextmanager
def _beacon_state_lock(secrets_dir: Path) -> Iterator[None]:
    """Cross-process file lock serializing CCB1 seq allocation and vault RMW updates."""
    secrets_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    lock_path = secrets_dir / _BEACON_STATE_LOCK_FILE
    if is_link_or_junction(lock_path):
        raise PermissionError("Refusing symlink CCB1 beacon lock file")
    flags = (
        os.O_CREAT
        | os.O_RDWR
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    fd = os.open(lock_path, flags, 0o600)
    locked = False
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise PermissionError("Refusing non-regular CCB1 beacon lock file")
        if os.name == "posix":
            if st.st_uid != os.getuid():
                raise PermissionError("CCB1 beacon lock file must be owned by current uid")
            os.fchmod(fd, 0o600)
        if fcntl is not None:
            fcntl.flock(fd, fcntl.LOCK_EX)
            locked = True
        yield
    finally:
        try:
            if locked and fcntl is not None:
                fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)


def _strict_json_pairs_hook(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f"Duplicate JSON key: {k!r}")
        out[k] = v
    return out


def _reject_nonfinite_json(val: str) -> Any:
    raise ValueError(f"Non-finite JSON constant rejected: {val!r}")


def _log_safe(event: str) -> None:
    """Emit zero-PII, zero-URL, zero-token operational log lines to stderr."""
    sys.stderr.write(f"[chaos-tunnel] {event}\n")
    sys.stderr.flush()


def extract_quick_tunnel_url(line: str) -> str:
    """Extract an HTTPS Quick Tunnel URL from a cloudflared stderr line, or return ''."""
    if not line:
        return ""
    match = _QUICK_TUNNEL_URL_RE.search(line)
    if not match:
        return ""
    host = match.group(1).lower()
    return f"https://{host}"


def validate_named_tunnel_hostname(hostname: str) -> str:
    clean = str(hostname or "").strip().lower().rstrip(".")
    if not clean or not _HOSTNAME_RE.fullmatch(clean):
        raise ValueError("CHAOS_CONTROL_TUNNEL_HOSTNAME must be a valid bare DNS hostname")
    return clean


def validate_tunnel_token_file(token_file: str | Path) -> Path:
    """Fail-closed validation for named tunnel --token-file (regular, non-symlink, 0600/0400)."""
    raw = str(token_file or "").strip()
    if not raw:
        raise ValueError("CHAOS_CONTROL_TUNNEL_TOKEN_FILE is required in named tunnel mode")
    cand = Path(raw).expanduser()
    try:
        st = os.lstat(cand)
    except OSError as exc:
        raise ValueError("Tunnel token file does not exist or cannot be stat'd") from exc
    if stat.S_ISLNK(st.st_mode) or cand.is_symlink():
        raise PermissionError("Refusing symlink tunnel token file")
    if not stat.S_ISREG(st.st_mode):
        raise PermissionError("Tunnel token file must be a regular file")
    if os.name == "posix":
        if st.st_uid != os.getuid():
            raise PermissionError(
                f"Tunnel token file must be owned by current uid {os.getuid()} (got {st.st_uid})"
            )
        mode = stat.S_IMODE(st.st_mode)
        if mode not in _ALLOWED_TOKEN_MODES:
            raise PermissionError(
                f"Tunnel token file permissions too permissive (got {oct(mode)}, require 0o600 or 0o400)"
            )
    if st.st_size <= 0:
        raise ValueError("Tunnel token file must not be empty")
    return cand.resolve()


def resolve_tunnel_mode_config(
    *,
    mode: str = "quick",
    hostname: str = "",
    token_file: str | Path | None = None,
    allow_quick_fallback: bool = False,
) -> dict[str, Any]:
    """Resolve effective tunnel mode with fail-closed 0600 named checks & opt-in quick disaster fallback.

    Rules (#437 / D1-A):
      - `named` mode requires valid DNS `hostname` AND a regular, non-symlink, uid-owned
        `0600`/`0400` `token_file`.
      - Insecure permissions (e.g. `0644`), symlinks, or invalid hostnames ALWAYS fail closed,
        even when `allow_quick_fallback=True` (never mask a security violation).
      - When `allow_quick_fallback=True` and named credentials (`hostname` / `token_file`) are
        absent/unprovisioned, falls back explicitly to `quick` disaster mode with `fallback_active=True`.
    """
    norm_mode = str(mode or "quick").strip().lower()
    if norm_mode not in ("quick", "named"):
        raise ValueError(f"Unsupported tunnel mode: {mode!r} (expected 'quick' or 'named')")
    if norm_mode == "quick":
        return {
            "effective_mode": "quick",
            "requested_mode": "quick",
            "fallback_active": False,
            "hostname": "",
            "named_https_url": "",
            "token_file": None,
        }

    raw_host = str(hostname or "").strip()
    raw_tf = str(token_file or "").strip()
    if raw_host:
        clean_host = validate_named_tunnel_hostname(raw_host)
    else:
        clean_host = ""
    if raw_tf:
        cand_tf = Path(raw_tf).expanduser()
        try:
            os.lstat(cand_tf)
            tf_exists = True
        except FileNotFoundError:
            tf_exists = False
        if tf_exists:
            validate_tunnel_token_file(cand_tf)
    if not raw_host or not raw_tf:
        if allow_quick_fallback:
            return {
                "effective_mode": "quick",
                "requested_mode": "named",
                "fallback_active": True,
                "fallback_reason": "named_credentials_unprovisioned",
                "hostname": "",
                "named_https_url": "",
                "token_file": None,
            }
        if not raw_host:
            validate_named_tunnel_hostname(raw_host)
        validate_tunnel_token_file(raw_tf)

    cand = Path(raw_tf).expanduser()
    try:
        os.lstat(cand)
        cand_exists = True
    except FileNotFoundError:
        cand_exists = False
    if not cand_exists:
        if allow_quick_fallback:
            return {
                "effective_mode": "quick",
                "requested_mode": "named",
                "fallback_active": True,
                "fallback_reason": "named_token_file_missing",
                "hostname": "",
                "named_https_url": "",
                "token_file": None,
            }
    verified_tf = validate_tunnel_token_file(cand)
    return {
        "effective_mode": "named",
        "requested_mode": "named",
        "fallback_active": False,
        "hostname": clean_host,
        "named_https_url": f"https://{clean_host}",
        "token_file": verified_tf,
    }


def build_cloudflared_command(
    *,
    cloudflared_bin: str = "cloudflared",
    mode: str = "quick",
    local_port: int = 10000,
    token_file: str | Path | None = None,
) -> list[str]:
    """Construct safe cloudflared argv with zero token values in argv."""
    norm_mode = str(mode or "quick").strip().lower()
    if norm_mode == "quick":
        if isinstance(local_port, bool) or not isinstance(local_port, int) or not (1 <= local_port <= 65535):
            raise ValueError("local_port must be between 1 and 65535")
        return [
            cloudflared_bin,
            "tunnel",
            "--no-autoupdate",
            "--url",
            f"http://127.0.0.1:{local_port}",
        ]
    if norm_mode == "named":
        verified_token_file = validate_tunnel_token_file(token_file or "")
        return [
            cloudflared_bin,
            "tunnel",
            "--no-autoupdate",
            "run",
            "--token-file",
            str(verified_token_file),
        ]
    raise ValueError(f"Unsupported tunnel mode: {mode!r} (expected 'quick' or 'named')")


def _read_json_0600_safe(path: Path, max_bytes: int = _MAX_STATE_BYTES) -> dict[str, Any]:
    if not os.path.lexists(path):
        return {}
    raw = read_regular_file(path, limit=max_bytes)
    if raw is None:
        return {}
    try:
        doc = json.loads(raw.decode("utf-8"))
        return doc if isinstance(doc, dict) else {}
    except (UnicodeDecodeError, json.JSONDecodeError):
        return {}


def _write_json_0600(path: Path, doc: dict[str, Any]) -> None:
    payload = (json.dumps(doc, indent=2, sort_keys=True) + "\n").encode("utf-8")
    atomic_write_regular_file(path, payload, mode=0o600)


def _derive_ws_from_https(https_url: str) -> str:
    parsed = urllib.parse.urlsplit(https_url.strip())
    scheme = "wss" if parsed.scheme.lower() == "https" else "ws"
    path = (parsed.path or "").rstrip("/")
    if not path.endswith("/ws"):
        path = f"{path}/ws"
    return urllib.parse.urlunsplit((scheme, parsed.netloc, path, "", ""))


def load_owner_beacon_credentials(secrets_dir: Path) -> tuple[bytes, str, str]:
    """Load (e2ee_master_key_bytes, owner_hash, device_nickname) from secrets_dir."""
    key_bytes: bytes | None = None
    owner_hash = ""
    nickname = ""

    # 1. Real owner vault layout (owner_e2ee_master.key + owner_identity_lock.json)
    raw_mk = read_regular_file(secrets_dir / "owner_e2ee_master.key", limit=4096)
    if raw_mk is not None:
        mk_text = raw_mk.decode("utf-8", errors="ignore").strip()
        if len(mk_text) == 64:
            try:
                cand_key = bytes.fromhex(mk_text)
                if len(cand_key) == 32:
                    key_bytes = cand_key
            except ValueError:
                pass
        elif len(raw_mk) == 32:
            key_bytes = bytes(raw_mk)
    id_lock = _read_json_0600_safe(secrets_dir / "owner_identity_lock.json", _MAX_VAULT_BYTES)
    if id_lock:
        owner_hash = str(id_lock.get("owner_hash") or "").strip()

    # 2. Fallback to owner_vault.json / mobile_pairing_vault_v2.json
    if key_bytes is None or not owner_hash:
        for fname in ("owner_vault.json", "mobile_pairing_vault_v2.json"):
            vault = _read_json_0600_safe(secrets_dir / fname, _MAX_VAULT_BYTES)
            if not vault:
                continue
            if not owner_hash:
                owner_hash = str(vault.get("owner_hash") or "").strip()
            if not nickname:
                nickname = str(vault.get("device_nickname") or "").strip()
            if key_bytes is None:
                key_hex = str(vault.get("e2ee_master_key_hex") or "").strip()
                key_b64 = str(vault.get("e2ee_master_key_b64") or "").strip()
                if len(key_hex) == 64:
                    try:
                        cand_key = bytes.fromhex(key_hex)
                        if len(cand_key) == 32:
                            key_bytes = cand_key
                    except ValueError:
                        pass
                if key_bytes is None and key_b64:
                    try:
                        cand_key = base64.b64decode(key_b64)
                        if len(cand_key) == 32:
                            key_bytes = cand_key
                    except (ValueError, TypeError):
                        pass
            if key_bytes is not None and owner_hash:
                break

    if key_bytes is None or not owner_hash:
        raise cc.ChaosSecurityError(
            "CCB1_CREDENTIALS_MISSING",
            "Missing E2EE master key or owner_hash in secrets_dir vault",
        )
    if len(key_bytes) != 32:
        raise cc.ChaosSecurityError("CCB1_KEY_INVALID", "e2ee_master_key must be 32 bytes")

    if not nickname:
        reg_doc = _read_json_0600_safe(secrets_dir / "registry.json", _MAX_VAULT_BYTES)
        devices = reg_doc.get("devices") if isinstance(reg_doc.get("devices"), dict) else {}
        desktop = devices.get("desktop") if isinstance(devices.get("desktop"), dict) else {}
        nickname = str(desktop.get("nickname") or "workstation").strip()
    return key_bytes, owner_hash, nickname


def next_beacon_seq(secrets_dir: Path) -> int:
    state_path = secrets_dir / "ccb1_beacon_state.json"
    doc = _read_json_0600_safe(state_path)
    prev = doc.get("seq", 0)
    if isinstance(prev, bool) or not isinstance(prev, int) or prev < 0:
        prev = 0
    return prev + 1


def persist_beacon_state(secrets_dir: Path, *, seq: int, tunnel_http_url: str, publish_ms: int) -> Path:
    state_path = secrets_dir / "ccb1_beacon_state.json"
    _write_json_0600(
        state_path,
        {
            "seq": int(seq),
            "last_tunnel_http_url": tunnel_http_url.rstrip("/"),
            "last_publish_ms": int(publish_ms),
        },
    )
    return state_path


def update_configs_with_beacon(
    secrets_dir: Path,
    *,
    tunnel_http_url: str,
    local_relay_url: str = "",
    ccb1_beacon: str = "",
    ccb1_seq: int | None = None,
) -> dict[str, bool]:
    """Atomically update desktop_relay_config.json and (if present) mobile_pairing_vault_v2.json."""
    clean_tunnel_http = tunnel_http_url.strip().rstrip("/")
    clean_tunnel_ws = _derive_ws_from_https(clean_tunnel_http) if clean_tunnel_http else ""

    desk_cfg_path = secrets_dir / "desktop_relay_config.json"
    desk_doc = _read_json_0600_safe(desk_cfg_path)
    if clean_tunnel_http:
        desk_doc["tunnel_http_url"] = clean_tunnel_http
        desk_doc["tunnel_ws_url"] = clean_tunnel_ws
    if local_relay_url.strip():
        desk_doc["local_relay_url"] = local_relay_url.strip().rstrip("/")
    if ccb1_beacon:
        desk_doc["ccb1_beacon"] = ccb1_beacon
    if ccb1_seq is not None:
        desk_doc["ccb1_seq"] = int(ccb1_seq)
    _write_json_0600(desk_cfg_path, desk_doc)

    mobile_vault_updated = False
    mobile_vault_path = secrets_dir / "mobile_pairing_vault_v2.json"
    if os.path.lexists(mobile_vault_path) and not mobile_vault_path.is_symlink():
        mv_doc = _read_json_0600_safe(mobile_vault_path, _MAX_VAULT_BYTES)
        if mv_doc:
            if clean_tunnel_http:
                mv_doc["tunnel_http_url"] = clean_tunnel_http
                mv_doc["tunnel_ws_url"] = clean_tunnel_ws
            if ccb1_beacon:
                mv_doc["ccb1_beacon"] = ccb1_beacon
            if ccb1_seq is not None:
                mv_doc["ccb1_seq"] = int(ccb1_seq)
            _write_json_0600(mobile_vault_path, mv_doc)
            mobile_vault_updated = True

    return {
        "desktop_config_updated": True,
        "mobile_vault_updated": mobile_vault_updated,
    }


def _jittered_refresh_interval(base_s: float = _DEFAULT_REFRESH_INTERVAL_S) -> float:
    jitter = random.uniform(-_REFRESH_JITTER_FRACTION, _REFRESH_JITTER_FRACTION) * base_s
    return max(1.0, base_s + jitter)


def _jittered_failure_backoff(fail_count: int, base_s: float = _DEFAULT_FAILURE_BACKOFF_BASE_S) -> float:
    idx = max(0, min(len(_FAILURE_BACKOFF_MULTIPLIERS) - 1, fail_count - 1))
    delay = max(0.01, float(base_s)) * _FAILURE_BACKOFF_MULTIPLIERS[idx]
    jitter = random.uniform(-_FAILURE_BACKOFF_JITTER_FRACTION, _FAILURE_BACKOFF_JITTER_FRACTION) * delay
    return max(0.01, delay + jitter)


def _read_private_regular_file(path: Path, *, limit: int) -> bytes | None:
    """Open once with O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC (plus Windows reparse guard) and verify uid/mode."""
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


def _read_private_json_safe(path: Path, max_bytes: int = _MAX_VAULT_BYTES) -> dict[str, Any]:
    raw = _read_private_regular_file(path, limit=max_bytes)
    if raw is None:
        return {}
    try:
        doc = json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=_strict_json_pairs_hook,
            parse_constant=_reject_nonfinite_json,
        )
        return doc if isinstance(doc, dict) else {}
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError):
        return {}


def _is_quick_tunnel_url(raw_url: str) -> bool:
    clean = (raw_url or "").strip()
    if not clean:
        return False
    try:
        host = (urllib.parse.urlsplit(clean).hostname or "").strip().lower().rstrip(".")
    except ValueError:
        return False
    return bool(host) and host.endswith(_QUICK_TUNNEL_DOMAIN_SUFFIX)


def _normalize_url_for_compare(raw_url: str) -> str:
    clean = (raw_url or "").strip()
    if not clean:
        return ""
    try:
        parsed = urllib.parse.urlsplit(clean)
        scheme = parsed.scheme.lower()
        host = (parsed.hostname or "").strip().lower().rstrip(".")
        port = parsed.port
        if not host:
            return clean.lower().rstrip("/")
        is_default_port = (
            (scheme in ("https", "wss") and port == 443)
            or (scheme in ("http", "ws") and port == 80)
        )
        fmt_host = f"[{host}]" if ":" in host else host
        netloc = fmt_host if (port is None or is_default_port) else f"{fmt_host}:{port}"
        return urllib.parse.urlunsplit((scheme, netloc, parsed.path.rstrip("/"), "", ""))
    except ValueError:
        return clean.lower().rstrip("/")


def _verify_registry_for_named_devices(
    secrets_dir: Path,
    reg_doc: dict[str, Any],
    owner_hash: str,
) -> bool:
    """Fail-closed schema, owner_hash, owner_kid & ECDSA signature check for registry.json."""
    is_v3 = str(reg_doc.get("version") or "") == REGISTRY_VERSION and reg_doc.get("schema") == REGISTRY_SCHEMA
    is_v4 = (
        str(reg_doc.get("version") or "") == FLEET_REGISTRY_VERSION
        and reg_doc.get("schema") == FLEET_REGISTRY_SCHEMA
    )
    if not (is_v3 or is_v4):
        _log_safe("named_devices_skipped reason=registry_schema_invalid")
        return False

    expected_oh = owner_hash.strip().lower()
    got_oh = str(reg_doc.get("owner_hash") or "").strip().lower()
    if not expected_oh or not got_oh or not hmac.compare_digest(
        expected_oh.encode("utf-8"), got_oh.encode("utf-8")
    ):
        _log_safe("named_devices_skipped reason=registry_owner_hash_mismatch")
        return False

    spki_raw = _read_private_regular_file(secrets_dir / "owner_signing_pub.spki.b64", limit=4096)
    if spki_raw is None:
        _log_safe("named_devices_skipped reason=owner_signing_pub_missing_or_unsafe")
        return False

    sig_b64 = str(reg_doc.get("sig_b64") or "").strip()
    if not sig_b64:
        _log_safe("named_devices_skipped reason=registry_signature_missing")
        return False

    try:
        spki_b64_text = spki_raw.decode("ascii").strip()
        spki_der = base64.b64decode(spki_b64_text, validate=True)
        expected_kid = cc.spki_sha256_hex(spki_b64_text).strip().lower()
        got_kid = str(reg_doc.get("owner_kid") or "").strip().lower()
        if not got_kid or not hmac.compare_digest(expected_kid.encode("utf-8"), got_kid.encode("utf-8")):
            _log_safe("named_devices_skipped reason=registry_owner_kid_mismatch")
            return False
        sig_der = base64.b64decode(sig_b64, validate=True)
        unsigned = {k: v for k, v in reg_doc.items() if k != "sig_b64"}
        canonical = json.dumps(unsigned, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        if not cc.ecdsa_p256_verify(spki_der, REGISTRY_SIG_DOMAIN + canonical, sig_der):
            _log_safe("named_devices_skipped reason=registry_signature_invalid")
            return False
    except Exception:
        _log_safe("named_devices_skipped reason=registry_signature_error")
        return False
    return True


def load_named_mobile_beacon_targets(
    secrets_dir: Path,
    *,
    owner_hash: str,
    primary_key: bytes,
) -> list[tuple[str, bytes, Path, str]]:
    """Load isolated active mobile named_devices as (nick, dev_key, vault_path, expected_spki).

    Strictly excludes revoked/inactive entries, symlinks, non-private perms, SPKI/owner
    mismatches, revoked SPKIs, and keys colliding with the primary key or another named device.
    """
    reg_doc = _read_private_json_safe(secrets_dir / "registry.json", _MAX_VAULT_BYTES)
    if not reg_doc:
        return []
    named = reg_doc.get("named_devices")
    if not isinstance(named, dict) or not named:
        return []
    if not _verify_registry_for_named_devices(secrets_dir, reg_doc, owner_hash):
        return []

    raw_revoked = reg_doc.get("revoked_spkis")
    revoked_spkis: set[str] = set()
    if isinstance(raw_revoked, list):
        for item in raw_revoked:
            if isinstance(item, str):
                clean_rev = item.strip().lower()
                if _HEX64_RE.fullmatch(clean_rev):
                    revoked_spkis.add(clean_rev)
            elif isinstance(item, dict):
                clean_rev = str(item.get("spki_sha256") or "").strip().lower()
                if _HEX64_RE.fullmatch(clean_rev):
                    revoked_spkis.add(clean_rev)

    expected_oh = owner_hash.strip().lower()
    seen_keys: list[bytes] = [bytes(primary_key)]
    targets: list[tuple[str, bytes, Path, str]] = []

    for raw_key, entry in sorted(named.items()):
        if not isinstance(entry, dict):
            continue
        if str(entry.get("slot") or "").strip().lower() != "mobile":
            continue
        if str(entry.get("status") or "").strip().lower() != "active":
            continue
        nick = str(entry.get("nickname") or raw_key).strip().lower()
        if not _NAMED_DEVICE_NICK_RE.fullmatch(nick) or str(raw_key).strip().lower() != nick:
            _log_safe("named_device_vault_skipped reason=invalid_nickname")
            continue

        expected_spki = str(entry.get("spki_sha256") or "").strip().lower()
        if not _HEX64_RE.fullmatch(expected_spki):
            _log_safe("named_device_vault_skipped reason=registry_spki_missing")
            continue
        if expected_spki in revoked_spkis:
            _log_safe("named_device_vault_skipped reason=spki_revoked")
            continue

        vault_path = secrets_dir / f"mobile_pairing_vault_{nick}.json"
        if not os.path.lexists(vault_path):
            continue
        if is_link_or_junction(vault_path):
            _log_safe("named_device_vault_skipped reason=symlink_rejected")
            continue
        vault_doc = _read_private_json_safe(vault_path, _MAX_VAULT_BYTES)
        if not vault_doc:
            _log_safe("named_device_vault_skipped reason=unreadable_or_unsafe_vault")
            continue

        vault_oh = str(vault_doc.get("owner_hash") or "").strip().lower()
        if not vault_oh or not hmac.compare_digest(
            expected_oh.encode("utf-8"), vault_oh.encode("utf-8")
        ):
            _log_safe("named_device_vault_skipped reason=owner_hash_mismatch")
            continue

        vault_spki = str(vault_doc.get("device_spki_sha256") or "").strip().lower()
        if not _HEX64_RE.fullmatch(vault_spki) or not hmac.compare_digest(
            expected_spki.encode("utf-8"), vault_spki.encode("utf-8")
        ):
            _log_safe("named_device_vault_skipped reason=spki_mismatch")
            continue
        if vault_spki in revoked_spkis:
            _log_safe("named_device_vault_skipped reason=spki_revoked")
            continue

        e2ee_hex = str(vault_doc.get("e2ee_master_key_hex") or "").strip().lower()
        if not _HEX64_RE.fullmatch(e2ee_hex):
            _log_safe("named_device_vault_skipped reason=invalid_e2ee_key")
            continue
        dev_key = bytes.fromhex(e2ee_hex)
        if len(dev_key) != 32:
            continue
        if any(hmac.compare_digest(dev_key, prev) for prev in seen_keys):
            _log_safe("named_device_vault_skipped reason=duplicate_key_rejected")
            continue

        seen_keys.append(dev_key)
        targets.append((nick, dev_key, vault_path, expected_spki))

    return targets


def _update_named_device_vault(
    vault_path: Path,
    *,
    expected_owner_hash: str,
    expected_spki: str,
    expected_key_hex: str,
    tunnel_http_url: str,
    tunnel_ws_url: str,
    lan_http_url: str = "",
    lan_ws_url: str = "",
    ccb1_beacon: str = "",
    ccb1_seq: int | None = None,
) -> bool:
    """Atomically update a named device vault only if its identity/key have not rotated."""
    if not os.path.lexists(vault_path) or is_link_or_junction(vault_path):
        return False
    mv_doc = _read_private_json_safe(vault_path, _MAX_VAULT_BYTES)
    if not mv_doc:
        return False
    cur_oh = str(mv_doc.get("owner_hash") or "").strip().lower()
    cur_spki = str(mv_doc.get("device_spki_sha256") or "").strip().lower()
    cur_key = str(mv_doc.get("e2ee_master_key_hex") or "").strip().lower()
    if (
        not hmac.compare_digest(expected_owner_hash.strip().lower().encode("utf-8"), cur_oh.encode("utf-8"))
        or not hmac.compare_digest(expected_spki.strip().lower().encode("utf-8"), cur_spki.encode("utf-8"))
        or not hmac.compare_digest(expected_key_hex.strip().lower().encode("utf-8"), cur_key.encode("utf-8"))
    ):
        _log_safe("named_device_vault_update_skipped reason=vault_rotated_in_flight")
        return False
    if tunnel_http_url:
        mv_doc["tunnel_http_url"] = tunnel_http_url
        mv_doc["tunnel_ws_url"] = tunnel_ws_url
    if lan_http_url:
        mv_doc["lan_http_url"] = lan_http_url
    else:
        mv_doc.pop("lan_http_url", None)
    if lan_ws_url:
        mv_doc["lan_ws_url"] = lan_ws_url
    else:
        mv_doc.pop("lan_ws_url", None)
    if ccb1_beacon:
        mv_doc["ccb1_beacon"] = ccb1_beacon
    if ccb1_seq is not None:
        mv_doc["ccb1_seq"] = int(ccb1_seq)
    _write_json_0600(vault_path, mv_doc)
    return True


def build_and_publish_tunnel_beacon(
    *,
    secrets_dir: Path,
    tunnel_http_url: str,
    local_relay_url: str = "",
    ntfy_base_url: str = CCB1_NTFY_BASE_URL,
    ttl_ms: int = CCB1_DEFAULT_TUNNEL_TTL_MS,
    device_nickname: str = "",
    dry_run: bool = False,
    publish_fn: Callable[..., dict[str, Any]] | None = None,
    skip_targets: set[str] | None = None,
) -> dict[str, Any]:
    """Encode CCB1. beacons with locked monotonic seq for primary + active named mobile devices."""
    e2ee_key, owner_hash, default_nick = load_owner_beacon_credentials(secrets_dir)
    clean_nick = (device_nickname or default_nick).strip() or "workstation"
    clean_tunnel_http = tunnel_http_url.strip().rstrip("/")
    clean_tunnel_ws = _derive_ws_from_https(clean_tunnel_http)

    desk_doc = _read_json_0600_safe(secrets_dir / "desktop_relay_config.json")
    relay_http = str(desk_doc.get("relay_http_url") or "").strip()
    relay_ws = str(desk_doc.get("relay_ws_url") or "").strip()
    if (
        _is_quick_tunnel_url(relay_ws)
        or _is_quick_tunnel_url(relay_http)
        or (relay_ws and _normalize_url_for_compare(relay_ws) == _normalize_url_for_compare(clean_tunnel_ws))
        or (relay_http and _normalize_url_for_compare(relay_http) == _normalize_url_for_compare(clean_tunnel_http))
    ):
        relay_http = ""
        relay_ws = ""
    lan_http = str(desk_doc.get("lan_http_url") or "").strip()
    lan_ws = str(desk_doc.get("lan_ws_url") or "").strip()

    transports: list[TransportCandidate] = list(
        build_transport_candidates_from_urls(
            lan_http_url=lan_http,
            lan_ws_url=lan_ws,
            tunnel_http_url=clean_tunnel_http,
            tunnel_ws_url=clean_tunnel_ws,
            relay_http_url=relay_http,
            relay_ws_url=relay_ws,
        )
    )
    now_ms = int(time.time() * 1000)
    if dry_run:
        seq = next_beacon_seq(secrets_dir)
    else:
        with _beacon_state_lock(secrets_dir):
            seq = next_beacon_seq(secrets_dir)
            persist_beacon_state(
                secrets_dir,
                seq=seq,
                tunnel_http_url=clean_tunnel_http,
                publish_ms=now_ms,
            )

    token = encode_ccb1_beacon(
        e2ee_master_key=e2ee_key,
        owner_hash=owner_hash,
        device_nickname=clean_nick,
        transports=transports,
        ts_ms=now_ms,
        ttl_ms=ttl_ms,
        seq=seq,
    )

    eff_skip = skip_targets if skip_targets is not None else set()
    succeeded_targets: set[str] = set()
    fn = publish_fn or publish_ccb1_beacon
    pub_result: dict[str, Any]
    primary_exc: Exception | None = None
    if dry_run:
        pub_result = {"ok": True, "dry_run": True}
    elif _PRIMARY_TARGET_KEY in eff_skip:
        pub_result = {"ok": True, "skipped": True}
        succeeded_targets.add(_PRIMARY_TARGET_KEY)
    else:
        try:
            pub_result = fn(
                token,
                e2ee_master_key=e2ee_key,
                owner_hash=owner_hash,
                ntfy_base_url=ntfy_base_url,
            )
            if bool(pub_result.get("ok", False)):
                succeeded_targets.add(_PRIMARY_TARGET_KEY)
        except Exception as exc:
            primary_exc = exc
            pub_result = {"ok": False}

    # Publish isolated per-device CCB1. beacons for every active named mobile device.
    named_targets = load_named_mobile_beacon_targets(
        secrets_dir,
        owner_hash=owner_hash,
        primary_key=e2ee_key,
    )
    named_published = 0
    named_failed = 0
    named_vaults_updated = 0
    for dev_nick, dev_key, dev_vault_path, dev_spki in named_targets:
        if not dry_run and dev_nick in eff_skip:
            succeeded_targets.add(dev_nick)
            continue
        dev_token = encode_ccb1_beacon(
            e2ee_master_key=dev_key,
            owner_hash=owner_hash,
            device_nickname=dev_nick,
            transports=transports,
            ts_ms=now_ms,
            ttl_ms=ttl_ms,
            seq=seq,
        )
        if dry_run:
            named_published += 1
            continue
        try:
            dev_res = fn(
                dev_token,
                e2ee_master_key=dev_key,
                owner_hash=owner_hash,
                ntfy_base_url=ntfy_base_url,
            )
            dev_ok = bool(dev_res.get("ok", False))
        except Exception as exc:
            dev_ok = False
            _log_safe(f"named_device_beacon_publish_error type={type(exc).__name__}")
        if dev_ok:
            named_published += 1
            succeeded_targets.add(dev_nick)
            with _beacon_state_lock(secrets_dir):
                if _update_named_device_vault(
                    dev_vault_path,
                    expected_owner_hash=owner_hash,
                    expected_spki=dev_spki,
                    expected_key_hex=dev_key.hex(),
                    tunnel_http_url=clean_tunnel_http,
                    tunnel_ws_url=clean_tunnel_ws,
                    lan_http_url=lan_http,
                    lan_ws_url=lan_ws,
                    ccb1_beacon=dev_token,
                    ccb1_seq=seq,
                ):
                    named_vaults_updated += 1
        else:
            named_failed += 1

    if dry_run:
        return {
            "ok": True,
            "seq": seq,
            "ttl_ms": int(ttl_ms),
            "beacon": token,
            "dry_run": True,
            "http_status": None,
            "desktop_config_updated": False,
            "mobile_vault_updated": False,
            "named_devices_published": named_published,
            "named_devices_failed": 0,
            "named_vaults_updated": 0,
            "succeeded_targets": sorted(succeeded_targets),
        }

    if primary_exc is not None:
        raise primary_exc

    with _beacon_state_lock(secrets_dir):
        if _PRIMARY_TARGET_KEY not in eff_skip:
            update_res = update_configs_with_beacon(
                secrets_dir,
                tunnel_http_url=clean_tunnel_http,
                local_relay_url=local_relay_url,
                ccb1_beacon=token,
                ccb1_seq=seq,
            )
        else:
            update_res = {"desktop_config_updated": False, "mobile_vault_updated": False}

    overall_ok = bool(pub_result.get("ok", False)) and (named_failed == 0)
    return {
        "ok": overall_ok,
        "seq": seq,
        "ttl_ms": int(ttl_ms),
        "beacon": token,
        "dry_run": False,
        "http_status": pub_result.get("http_status"),
        "desktop_config_updated": update_res["desktop_config_updated"],
        "mobile_vault_updated": update_res["mobile_vault_updated"],
        "named_devices_published": named_published,
        "named_devices_failed": named_failed,
        "named_vaults_updated": named_vaults_updated,
        "succeeded_targets": sorted(succeeded_targets),
    }


def _is_pid_alive(pid: int) -> bool:
    if isinstance(pid, bool) or not isinstance(pid, int) or pid <= 1:
        return False
    try:
        os.kill(pid, 0)
    except OSError:
        return False
    stat_path = Path(f"/proc/{pid}/stat")
    if stat_path.is_file():
        try:
            raw_stat = stat_path.read_text(encoding="utf-8", errors="replace")
            rparen = raw_stat.rfind(")")
            if rparen >= 0:
                fields = raw_stat[rparen + 1 :].strip().split()
                if fields and fields[0] == "Z":
                    return False
        except OSError:
            return False
    if os.name == "posix":
        status_path = Path(f"/proc/{pid}/status")
        if status_path.is_file():
            try:
                for line in status_path.read_text(encoding="utf-8", errors="replace").splitlines():
                    if line.startswith("Uid:"):
                        parts = line.split()
                        if len(parts) >= 2 and int(parts[1]) != os.getuid():
                            return False
                        break
            except (OSError, ValueError):
                return False
    return True


def _read_proc_cmdline(pid: int) -> list[str] | None:
    if isinstance(pid, bool) or not isinstance(pid, int) or pid <= 1:
        return None
    cmdline_path = Path(f"/proc/{pid}/cmdline")
    try:
        with open(cmdline_path, "rb") as fh:
            raw = fh.read(_MAX_STATE_BYTES)
    except OSError:
        return None
    if not raw:
        return None
    parts = [part for part in raw.decode("utf-8", errors="replace").split("\x00") if part]
    return parts or None


def _read_proc_starttime_ticks(pid: int) -> int | None:
    if not sys.platform.startswith("linux") or isinstance(pid, bool) or not isinstance(pid, int) or pid <= 1:
        return None
    try:
        raw = Path(f"/proc/{pid}/stat").read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    rparen = raw.rfind(")")
    if rparen < 0:
        return None
    fields = raw[rparen + 1 :].split()
    # Field 3 (state) is index 0; field 22 (starttime) is index 19.
    if len(fields) <= 19 or not fields[19].isdigit():
        return None
    return int(fields[19])


def _canonical_path_str(p: str | Path | None) -> str:
    s = str(p or "").strip()
    if not s:
        return ""
    try:
        return str(Path(s).expanduser().resolve())
    except OSError:
        return s


def _is_valid_cloudflared_cmdline(
    cmdline: list[str] | None,
    *,
    mode: str,
    local_port: int,
    token_file: str | Path | None = None,
) -> bool:
    if not cmdline or not isinstance(cmdline, list):
        return False
    exe_name = Path(str(cmdline[0])).name.lower()
    if exe_name not in ("cloudflared", "cloudflared.exe"):
        return False
    args = [str(a) for a in cmdline[1:]]
    if "tunnel" not in args:
        return False
    if mode == "quick":
        target = f"http://127.0.0.1:{local_port}"
        for idx, tok in enumerate(args):
            if tok == "--url" and idx + 1 < len(args) and args[idx + 1].rstrip("/") == target:
                return True
            if tok.startswith("--url=") and tok.split("=", 1)[1].rstrip("/") == target:
                return True
        return False
    if mode == "named":
        if "run" not in args:
            return False
        tf_val = ""
        for idx, tok in enumerate(args):
            if tok == "--token-file" and idx + 1 < len(args):
                tf_val = args[idx + 1]
                break
            if tok.startswith("--token-file="):
                tf_val = tok.split("=", 1)[1]
                break
        if not tf_val:
            return False
        expected_tf = _canonical_path_str(token_file)
        if expected_tf:
            return _canonical_path_str(tf_val) == expected_tf
        return True
    return False


def _http_healthz_ok(base_url: str, *, timeout_s: float = 3.0, bypass_proxy: bool = False) -> bool:
    clean = str(base_url or "").strip().rstrip("/")
    if not clean:
        return False
    parsed = urllib.parse.urlsplit(clean)
    scheme = parsed.scheme.lower()
    if bypass_proxy:
        if scheme != "http" or parsed.hostname != "127.0.0.1":
            return False
    elif scheme != "https":
        return False
    req = urllib.request.Request(
        f"{clean}/healthz",
        method="GET",
        headers={"User-Agent": "ChaosControl-Tunnel/1.0"},
    )
    opener = (
        urllib.request.build_opener(urllib.request.ProxyHandler({}))
        if bypass_proxy
        else urllib.request.build_opener()
    )
    try:
        with opener.open(req, timeout=timeout_s) as resp:
            return 200 <= int(getattr(resp, "status", 0)) < 300
    except (OSError, urllib.error.URLError, ValueError):
        return False


def _check_tunnel_health(tunnel_url: str, local_port: int, *, timeout_s: float = 3.0) -> bool:
    if not _http_healthz_ok(f"http://127.0.0.1:{local_port}", timeout_s=timeout_s, bypass_proxy=True):
        return False
    return _http_healthz_ok(tunnel_url, timeout_s=timeout_s, bypass_proxy=False)


def _save_tunnel_state(
    secrets_dir: Path,
    *,
    pid: int,
    url: str,
    port: int,
    mode: str,
    token_file: str | Path | None = None,
) -> None:
    if isinstance(pid, bool) or not isinstance(pid, int) or pid <= 1:
        return
    if isinstance(port, bool) or not isinstance(port, int) or not (1 <= port <= 65535):
        return
    clean_url = str(url or "").strip().rstrip("/")
    if not clean_url:
        return
    secrets_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    doc: dict[str, Any] = {
        "pid": pid,
        "url": clean_url,
        "port": port,
        "mode": str(mode or "quick").strip().lower(),
        "updated_at_ms": int(time.time() * 1000),
    }
    if doc["mode"] == "named" and token_file:
        doc["token_file"] = _canonical_path_str(token_file)
    _write_json_0600(secrets_dir / _TUNNEL_STATE_FILE, doc)


def _clear_tunnel_state(secrets_dir: Path) -> None:
    state_path = secrets_dir / _TUNNEL_STATE_FILE
    try:
        if is_link_or_junction(state_path):
            return
        state_path.unlink(missing_ok=True)
    except OSError:
        pass


def _default_kill_pid(pid: int, sig: int) -> None:
    if isinstance(pid, bool) or not isinstance(pid, int) or pid <= 1 or pid == os.getpid():
        return
    try:
        os.kill(pid, sig)
    except ProcessLookupError:
        pass


def _list_matching_cloudflared_pids(
    *,
    mode: str,
    local_port: int,
    token_file: str | Path | None = None,
) -> list[int]:
    if not sys.platform.startswith("linux"):
        return []
    if mode == "named" and not str(token_file or "").strip():
        return []
    proc_root = Path("/proc")
    if not proc_root.is_dir():
        return []
    my_uid = os.getuid()
    my_pid = os.getpid()
    matches: list[int] = []
    try:
        entries = list(proc_root.iterdir())
    except OSError:
        return []
    for entry in entries:
        name = entry.name
        if not name.isdigit():
            continue
        pid = int(name)
        if pid <= 1 or pid == my_pid:
            continue
        try:
            st = entry.stat()
            if st.st_uid != my_uid:
                continue
        except OSError:
            continue
        cmdline = _read_proc_cmdline(pid)
        if _is_valid_cloudflared_cmdline(cmdline, mode=mode, local_port=local_port, token_file=token_file):
            matches.append(pid)
    return sorted(matches)


def _reap_cloudflared_pid(
    pid: int,
    *,
    pid_alive_fn: Callable[[int], bool],
    terminate_pid_fn: Callable[[int, int], None],
    verify_identity_fn: Callable[[int], bool] | None = None,
    timeout_s: float = 5.0,
) -> bool:
    if isinstance(pid, bool) or not isinstance(pid, int) or pid <= 1 or pid == os.getpid():
        return False
    if not pid_alive_fn(pid):
        return False
    if verify_identity_fn is not None and not verify_identity_fn(pid):
        return False
    try:
        terminate_pid_fn(pid, signal.SIGTERM)
    except OSError:
        return False
    deadline = time.monotonic() + max(0.1, float(timeout_s))
    while time.monotonic() < deadline:
        if not pid_alive_fn(pid):
            return True
        time.sleep(0.05)
    if pid_alive_fn(pid):
        if verify_identity_fn is not None and not verify_identity_fn(pid):
            return True
        kill_sig = getattr(signal, "SIGKILL", signal.SIGTERM)
        try:
            terminate_pid_fn(pid, kill_sig)
        except OSError:
            pass
    return True


def try_adopt_running_tunnel(
    *,
    secrets_dir: Path,
    local_port: int,
    mode: str,
    named_https_url: str = "",
    token_file: str | Path | None = None,
    proc_cmdline_fn: Callable[[int], list[str] | None] | None = None,
    pid_alive_fn: Callable[[int], bool] | None = None,
    health_check_fn: Callable[[str, int], bool] | None = None,
) -> tuple[int, str] | None:
    """Adopt a healthy running cloudflared process from 0600 O_NOFOLLOW state without rotating URL."""
    state_path = secrets_dir / _TUNNEL_STATE_FILE
    state = _read_private_json_safe(state_path, _MAX_STATE_BYTES)
    if not state:
        return None
    raw_pid = state.get("pid")
    raw_port = state.get("port")
    raw_url = str(state.get("url") or "").strip().rstrip("/")
    raw_mode = str(state.get("mode") or "quick").strip().lower()
    if (
        isinstance(raw_pid, bool)
        or not isinstance(raw_pid, int)
        or raw_pid <= 1
        or isinstance(raw_port, bool)
        or not isinstance(raw_port, int)
        or raw_port != local_port
        or raw_mode != mode
        or not raw_url
    ):
        return None
    if mode == "quick":
        if not _is_quick_tunnel_url(raw_url):
            return None
    elif mode == "named":
        if not named_https_url or _normalize_url_for_compare(raw_url) != _normalize_url_for_compare(named_https_url):
            return None
    else:
        return None

    eff_alive = pid_alive_fn or _is_pid_alive
    eff_cmdline = proc_cmdline_fn or _read_proc_cmdline
    eff_health = health_check_fn or _check_tunnel_health

    if not eff_alive(raw_pid):
        return None
    cmdline = eff_cmdline(raw_pid)
    if not _is_valid_cloudflared_cmdline(cmdline, mode=mode, local_port=local_port, token_file=token_file):
        return None
    if not eff_health(raw_url, local_port):
        return None
    return raw_pid, raw_url


def _open_private_tunnel_log(secrets_dir: Path) -> Path:
    secrets_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    log_path = secrets_dir / _TUNNEL_LOG_FILE
    if is_link_or_junction(log_path):
        raise PermissionError("Refusing symlink cloudflared tunnel log file")
    flags = (
        os.O_CREAT
        | os.O_RDWR
        | os.O_TRUNC
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    fd = os.open(log_path, flags, 0o600)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise PermissionError("Refusing non-regular cloudflared tunnel log file")
        if os.name == "posix":
            if st.st_uid != os.getuid():
                raise PermissionError("cloudflared tunnel log file must be owned by current uid")
            os.fchmod(fd, 0o600)
    finally:
        os.close(fd)
    return log_path


def run_tunnel_supervisor(
    *,
    secrets_dir: Path,
    local_port: int = 10000,
    mode: str = "quick",
    hostname: str = "",
    token_file: str | Path | None = None,
    cloudflared_bin: str = "cloudflared",
    ntfy_base_url: str = CCB1_NTFY_BASE_URL,
    refresh_interval_s: float = _DEFAULT_REFRESH_INTERVAL_S,
    failure_backoff_base_s: float = _DEFAULT_FAILURE_BACKOFF_BASE_S,
    ttl_ms: int = CCB1_DEFAULT_TUNNEL_TTL_MS,
    stop_event: threading.Event | None = None,
    publish_fn: Callable[..., dict[str, Any]] | None = None,
    popen_factory: Callable[..., Any] | None = None,
    proc_cmdline_fn: Callable[[int], list[str] | None] | None = None,
    pid_alive_fn: Callable[[int], bool] | None = None,
    health_check_fn: Callable[[str, int], bool] | None = None,
    preserve_healthy_on_stop: bool | None = None,
    terminate_pid_fn: Callable[[int, int], None] | None = None,
    list_orphan_pids_fn: Callable[[], list[int]] | None = None,
    allow_quick_fallback: bool = False,
) -> int:
    """Supervise cloudflared and auto-publish encrypted CCB1. beacons on start, rotation, and refresh."""
    resolved_cfg = resolve_tunnel_mode_config(
        mode=mode,
        hostname=hostname,
        token_file=token_file,
        allow_quick_fallback=allow_quick_fallback,
    )
    norm_mode = str(resolved_cfg["effective_mode"])
    named_https_url = str(resolved_cfg["named_https_url"])
    eff_token_file = resolved_cfg["token_file"]
    if resolved_cfg.get("fallback_active"):
        _log_safe(f"named_tunnel_quick_disaster_fallback reason={resolved_cfg.get('fallback_reason', 'unknown')}")

    cmd = build_cloudflared_command(
        cloudflared_bin=cloudflared_bin,
        mode=norm_mode,
        local_port=local_port,
        token_file=eff_token_file,
    )
    local_relay_url = f"http://127.0.0.1:{local_port}"
    eff_stop = stop_event or threading.Event()
    eff_pid_alive = pid_alive_fn or _is_pid_alive
    eff_proc_cmdline = proc_cmdline_fn or _read_proc_cmdline
    if preserve_healthy_on_stop is None:
        env_preserve = os.environ.get("CHAOS_CONTROL_TUNNEL_PRESERVE_ON_STOP", "1").strip().lower()
        eff_preserve_on_stop = env_preserve not in ("0", "false", "no", "off")
    else:
        eff_preserve_on_stop = bool(preserve_healthy_on_stop)
    real_os_reap = popen_factory is None and pid_alive_fn is None and proc_cmdline_fn is None
    eff_terminate_pid = terminate_pid_fn or (_default_kill_pid if real_os_reap else None)

    def _do_reap_pid(
        target_pid: int,
        expected_starttime: int | None = None,
        expected_token_file: str | Path | None = None,
    ) -> bool:
        if eff_terminate_pid is None:
            return False
        captured_start = expected_starttime if expected_starttime is not None else (
            _read_proc_starttime_ticks(target_pid) if real_os_reap else None
        )
        pinned_tf = expected_token_file if expected_token_file is not None else eff_token_file

        def _verify_pid(p: int) -> bool:
            cmdline = eff_proc_cmdline(p)
            matches_quick = _is_valid_cloudflared_cmdline(
                cmdline, mode="quick", local_port=local_port, token_file=None
            )
            # Never match an arbitrary named cloudflared process unless pinned to a specific token_file!
            matches_named = bool(pinned_tf) and _is_valid_cloudflared_cmdline(
                cmdline, mode="named", local_port=local_port, token_file=pinned_tf
            )
            if not (matches_quick or matches_named):
                return False
            if real_os_reap and sys.platform.startswith("linux"):
                try:
                    if Path(f"/proc/{p}").stat().st_uid != os.getuid():
                        return False
                except OSError:
                    return False
                cur_start = _read_proc_starttime_ticks(p)
                if captured_start is None or cur_start != captured_start:
                    return False
            return True

        reaped = _reap_cloudflared_pid(
            target_pid,
            pid_alive_fn=eff_pid_alive,
            terminate_pid_fn=eff_terminate_pid,
            verify_identity_fn=_verify_pid,
            timeout_s=5.0 if real_os_reap else 0.15,
        )
        if reaped:
            _log_safe(f"reaped_orphan_cloudflared pid={target_pid}")
        return reaped

    def _reap_stale_orphans(exclude_pid: int | None = None) -> None:
        if eff_terminate_pid is None:
            return
        candidates: dict[int, tuple[int | None, str | Path | None]] = {}
        state_doc = _read_private_json_safe(secrets_dir / _TUNNEL_STATE_FILE, _MAX_STATE_BYTES)
        if isinstance(state_doc, dict):
            raw_pid = state_doc.get("pid")
            raw_port = state_doc.get("port")
            raw_mode = str(state_doc.get("mode") or "quick").strip().lower()
            recorded_tf = str(state_doc.get("token_file") or "").strip() or eff_token_file
            if (
                not isinstance(raw_pid, bool)
                and isinstance(raw_pid, int)
                and raw_pid > 1
                and raw_pid != exclude_pid
                and raw_port == local_port
                and raw_mode in ("quick", "named")
                and eff_pid_alive(raw_pid)
                and (raw_mode == "quick" or bool(recorded_tf))
                and _is_valid_cloudflared_cmdline(
                    eff_proc_cmdline(raw_pid), mode=raw_mode, local_port=local_port, token_file=recorded_tf
                )
            ):
                candidates[raw_pid] = (
                    _read_proc_starttime_ticks(raw_pid) if real_os_reap else None,
                    recorded_tf if raw_mode == "named" else None,
                )
        if list_orphan_pids_fn is not None:
            for orphan_pid in list_orphan_pids_fn():
                if not isinstance(orphan_pid, bool) and isinstance(orphan_pid, int) and orphan_pid > 1 and orphan_pid != exclude_pid:
                    candidates.setdefault(orphan_pid, (None, eff_token_file))
        elif real_os_reap:
            scan_modes: list[tuple[str, str | Path | None]] = [("quick", None)]
            if eff_token_file:
                scan_modes.append(("named", eff_token_file))
            for scan_mode, scan_tf in scan_modes:
                for orphan_pid in _list_matching_cloudflared_pids(
                    mode=scan_mode, local_port=local_port, token_file=scan_tf
                ):
                    if orphan_pid != exclude_pid:
                        candidates[orphan_pid] = (_read_proc_starttime_ticks(orphan_pid), scan_tf)
        for orphan_pid in sorted(candidates):
            st_ticks, pinned_tf = candidates[orphan_pid]
            _do_reap_pid(orphan_pid, expected_starttime=st_ticks, expected_token_file=pinned_tf)

    state_lock = threading.Lock()
    current_url: dict[str, str] = {"value": named_https_url}
    url_event = threading.Event()
    if named_https_url:
        url_event.set()

    proc: Any = None
    adopted_pid: int | None = None
    reader_thr: threading.Thread | None = None
    log_tail_path: Path | None = None

    adopted = try_adopt_running_tunnel(
        secrets_dir=secrets_dir,
        local_port=local_port,
        mode=norm_mode,
        named_https_url=named_https_url,
        token_file=eff_token_file,
        proc_cmdline_fn=proc_cmdline_fn,
        pid_alive_fn=eff_pid_alive,
        health_check_fn=health_check_fn,
    )
    if adopted is not None:
        adopted_pid, adopted_url = adopted
        _reap_stale_orphans(exclude_pid=adopted_pid)
        with state_lock:
            current_url["value"] = adopted_url
            url_event.set()
        _save_tunnel_state(
            secrets_dir,
            pid=adopted_pid,
            url=adopted_url,
            port=local_port,
            mode=norm_mode,
            token_file=eff_token_file,
        )
        _log_safe("adopted_running_cloudflared")
    elif popen_factory is not None:
        _reap_stale_orphans(exclude_pid=None)
        proc = popen_factory(
            cmd,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            text=True,
            bufsize=1,
        )
    else:
        _reap_stale_orphans(exclude_pid=None)
        log_tail_path = _open_private_tunnel_log(secrets_dir)
        write_flags = os.O_WRONLY | os.O_APPEND | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
        log_fd = os.open(log_tail_path, write_flags)
        try:
            proc = subprocess.Popen(
                cmd,
                stdout=subprocess.DEVNULL,
                stderr=log_fd,
                start_new_session=True,
            )
        finally:
            os.close(log_fd)

    def _persist_active_state(url_val: str) -> None:
        if not url_val:
            return
        active_pid = adopted_pid if adopted_pid is not None else getattr(proc, "pid", None)
        if isinstance(active_pid, int) and not isinstance(active_pid, bool) and active_pid > 1:
            _save_tunnel_state(
                secrets_dir,
                pid=active_pid,
                url=url_val,
                port=local_port,
                mode=norm_mode,
                token_file=eff_token_file,
            )

    def _stderr_reader() -> None:
        if log_tail_path is not None:
            try:
                read_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
                rfd = os.open(log_tail_path, read_flags)
                with os.fdopen(rfd, "r", encoding="utf-8", errors="replace") as fh:
                    while not eff_stop.is_set():
                        line = fh.readline()
                        if not line:
                            if proc is not None and proc.poll() is not None:
                                break
                            try:
                                if os.fstat(fh.fileno()).st_size > _TUNNEL_LOG_MAX_BYTES:
                                    wflags = (
                                        os.O_WRONLY
                                        | os.O_TRUNC
                                        | getattr(os, "O_NOFOLLOW", 0)
                                        | getattr(os, "O_CLOEXEC", 0)
                                    )
                                    tfd = os.open(log_tail_path, wflags)
                                    os.close(tfd)
                                    fh.seek(0)
                            except OSError:
                                pass
                            time.sleep(0.1)
                            continue
                        if norm_mode == "quick":
                            found = extract_quick_tunnel_url(line)
                            if found:
                                with state_lock:
                                    if current_url["value"] != found:
                                        current_url["value"] = found
                                        url_event.set()
                                        _log_safe("quick_tunnel_url_updated")
                                try:
                                    _persist_active_state(found)
                                except OSError:
                                    pass
            except (OSError, ValueError):
                pass
            return

        stream = getattr(proc, "stderr", None)
        if stream is None:
            return
        try:
            for line in stream:
                if eff_stop.is_set():
                    break
                if norm_mode == "quick":
                    found = extract_quick_tunnel_url(line)
                    if found:
                        with state_lock:
                            if current_url["value"] != found:
                                current_url["value"] = found
                                url_event.set()
                                _log_safe("quick_tunnel_url_updated")
                        try:
                            _persist_active_state(found)
                        except OSError:
                            pass
        except (OSError, ValueError):
            pass

    if proc is not None:
        reader_thr = threading.Thread(target=_stderr_reader, name="chaos-tunnel-stderr", daemon=True)
        reader_thr.start()

    eff_runtime_health = health_check_fn if health_check_fn is not None else (
        _check_tunnel_health if popen_factory is None else None
    )
    last_published_url = ""
    observed_url = ""
    persisted_url = ""
    published_targets_for_url: set[str] = set()
    next_refresh_mono = 0.0
    next_publish_retry_mono = 0.0
    next_health_probe_mono = time.monotonic() + _TUNNEL_HEALTH_POLL_INTERVAL_S
    publish_fail_count = 0
    try:
        while not eff_stop.is_set():
            if proc is not None:
                if proc.poll() is not None:
                    _log_safe(f"cloudflared_exited code={proc.returncode}")
                    return int(proc.returncode or 1)
            elif adopted_pid is not None:
                if not eff_pid_alive(adopted_pid):
                    _log_safe("adopted_cloudflared_exited")
                    return 1

            with state_lock:
                active_url = current_url["value"]
                url_event.clear()

            if active_url and active_url != persisted_url:
                _persist_active_state(active_url)
                persisted_url = active_url

            now_mono = time.monotonic()
            if (
                active_url
                and eff_runtime_health is not None
                and adopted_pid is not None
                and now_mono >= next_health_probe_mono
            ):
                next_health_probe_mono = now_mono + _TUNNEL_HEALTH_POLL_INTERVAL_S
                if not eff_runtime_health(active_url, local_port):
                    _log_safe("adopted_cloudflared_unhealthy")
                    _do_reap_pid(adopted_pid)
                    adopted_pid = None
                    _clear_tunnel_state(secrets_dir)
                    return 1
            if active_url != observed_url:
                observed_url = active_url
                published_targets_for_url.clear()
                next_publish_retry_mono = 0.0
                publish_fail_count = 0

            is_refresh_due = active_url == last_published_url and now_mono >= next_refresh_mono
            if is_refresh_due:
                published_targets_for_url.clear()

            should_publish = (
                bool(active_url)
                and now_mono >= next_publish_retry_mono
                and (active_url != last_published_url or now_mono >= next_refresh_mono)
            )
            if should_publish:
                try:
                    res = build_and_publish_tunnel_beacon(
                        secrets_dir=secrets_dir,
                        tunnel_http_url=active_url,
                        local_relay_url=local_relay_url,
                        ntfy_base_url=ntfy_base_url,
                        ttl_ms=ttl_ms,
                        publish_fn=publish_fn,
                        skip_targets=published_targets_for_url,
                    )
                    published_targets_for_url.update(res.get("succeeded_targets") or ())
                    if not res.get("ok", False):
                        raise cc.ChaosSecurityError("CCB1_PUBLISH_FAILED", "Beacon publish returned ok=False")
                    last_published_url = active_url
                    publish_fail_count = 0
                    next_publish_retry_mono = 0.0
                    next_refresh_mono = now_mono + _jittered_refresh_interval(refresh_interval_s)
                    _log_safe(
                        f"beacon_published seq={res['seq']} named={res.get('named_devices_published', 0)}"
                    )
                except Exception as exc:
                    publish_fail_count += 1
                    backoff_s = _jittered_failure_backoff(publish_fail_count, base_s=failure_backoff_base_s)
                    next_publish_retry_mono = now_mono + backoff_s
                    _log_safe(f"beacon_publish_error type={type(exc).__name__} retry_in_s={backoff_s:.1f}")

            if active_url:
                now_after = time.monotonic()
                if next_publish_retry_mono > now_after:
                    next_due = next_publish_retry_mono
                elif active_url != last_published_url:
                    next_due = now_after
                else:
                    next_due = next_refresh_mono
                wait_s = max(0.05, min(0.25, next_due - now_after))
                url_event.wait(timeout=wait_s)
            else:
                url_event.wait(timeout=0.5)
        return 0
    finally:
        with state_lock:
            exit_url = current_url["value"]
        if proc is not None:
            try:
                if proc.poll() is None:
                    should_preserve = False
                    if eff_preserve_on_stop and eff_stop.is_set() and exit_url:
                        if eff_runtime_health is None:
                            should_preserve = True
                        else:
                            try:
                                should_preserve = bool(eff_runtime_health(exit_url, local_port))
                            except Exception:
                                should_preserve = False
                    if should_preserve:
                        try:
                            _persist_active_state(exit_url)
                        except OSError:
                            pass
                        _log_safe("preserving_healthy_cloudflared_on_exit")
                    else:
                        if real_os_reap and os.name == "posix" and isinstance(getattr(proc, "pid", None), int) and proc.pid > 1:
                            try:
                                os.killpg(proc.pid, signal.SIGTERM)
                            except OSError:
                                proc.terminate()
                        else:
                            proc.terminate()
                        try:
                            proc.wait(timeout=5.0)
                        except subprocess.TimeoutExpired:
                            if real_os_reap and os.name == "posix" and isinstance(getattr(proc, "pid", None), int) and proc.pid > 1:
                                try:
                                    os.killpg(proc.pid, signal.SIGKILL)
                                except OSError:
                                    proc.kill()
                            else:
                                proc.kill()
                            try:
                                proc.wait(timeout=5.0)
                            except subprocess.TimeoutExpired:
                                pass
                        if not eff_preserve_on_stop:
                            _clear_tunnel_state(secrets_dir)
            except OSError:
                pass
        elif adopted_pid is not None:
            adopted_healthy = True
            if eff_runtime_health is not None and exit_url:
                try:
                    adopted_healthy = bool(eff_runtime_health(exit_url, local_port))
                except Exception:
                    adopted_healthy = False
            if (not eff_preserve_on_stop) or (not adopted_healthy):
                _do_reap_pid(adopted_pid)
                _clear_tunnel_state(secrets_dir)
        if reader_thr is not None:
            reader_thr.join(timeout=1.0)
        stderr_stream = getattr(proc, "stderr", None) if proc is not None else None
        if stderr_stream is not None and stderr_stream is not proc:
            close_fn = getattr(stderr_stream, "close", None)
            if callable(close_fn):
                try:
                    close_fn()
                except (OSError, ValueError):
                    pass


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Chaos Control Cloudflare Tunnel + CCB1. auto-publisher")
    ap.add_argument(
        "--secrets-dir",
        default=os.environ.get("CHAOS_SECRETS_DIR", str(Path.home() / ".chaos-control" / "secrets")),
    )
    ap.add_argument("--port", type=int, default=int(os.environ.get("CHAOS_LOCAL_RELAY_PORT", "10000")))
    ap.add_argument(
        "--mode",
        choices=("quick", "named"),
        default=os.environ.get("CHAOS_CONTROL_TUNNEL_MODE", "quick").strip().lower() or "quick",
    )
    ap.add_argument("--hostname", default=os.environ.get("CHAOS_CONTROL_TUNNEL_HOSTNAME", ""))
    ap.add_argument("--token-file", default=os.environ.get("CHAOS_CONTROL_TUNNEL_TOKEN_FILE", ""))
    ap.add_argument("--cloudflared-bin", default=os.environ.get("CHAOS_CLOUDFLARED_BIN", "cloudflared"))
    ap.add_argument("--ntfy-url", default=os.environ.get("CHAOS_CCB1_NTFY_URL", CCB1_NTFY_BASE_URL))
    ap.add_argument("--refresh-interval-s", type=float, default=_DEFAULT_REFRESH_INTERVAL_S)
    ap.add_argument("--ttl-ms", type=int, default=CCB1_DEFAULT_TUNNEL_TTL_MS)
    ap.add_argument(
        "--no-preserve-on-stop",
        action="store_true",
        help="Terminate child or adopted cloudflared cleanly on SIGTERM/SIGINT instead of preserving.",
    )
    ap.add_argument(
        "--allow-quick-fallback",
        action="store_true",
        help="Disaster fallback only: fall back to Quick Tunnel when named credentials are unprovisioned (never masks insecure 0644/symlink token files).",
    )
    args = ap.parse_args(argv)

    stop_event = threading.Event()

    def _on_sig(_signum: int, _frame: Any) -> None:
        stop_event.set()

    for sig in (signal.SIGTERM, signal.SIGINT):
        try:
            signal.signal(sig, _on_sig)
        except (ValueError, OSError):
            pass

    return run_tunnel_supervisor(
        secrets_dir=Path(args.secrets_dir).expanduser().resolve(),
        local_port=args.port,
        mode=args.mode,
        hostname=args.hostname,
        token_file=args.token_file or None,
        cloudflared_bin=args.cloudflared_bin,
        ntfy_base_url=args.ntfy_url,
        refresh_interval_s=args.refresh_interval_s,
        ttl_ms=args.ttl_ms,
        stop_event=stop_event,
        preserve_healthy_on_stop=False if args.no_preserve_on_stop else None,
        allow_quick_fallback=bool(args.allow_quick_fallback),
    )


if __name__ == "__main__":
    sys.exit(main())
