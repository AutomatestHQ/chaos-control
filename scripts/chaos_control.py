#!/usr/bin/env python3
"""
chaos_control.py - ChaosControl v4.0.0 Multi-Device Zero-Popup Sealer, APK Builder & Task Router.

Usage:
  ./chaos-control init-and-seal --owner-email <email> \
      [--existing-p12 <path>] [--keystore-alias <alias>] \
      [--relay-ws-url <wss://.../ws>] [--relay-secret-env CHAOS_RELAY_SECRET] \
      [--drive-queue-id <id>] [--drive-results-id <id>] \
      [--relay-spki-pin <sha256>] [--relay-next-spki-pin <sha256>] \
      [--relay-url <https_url>] [--device-nickname <nick>] \
      [--secrets-dir ~/.chaos-control/secrets] \
      [--output dist/chaos-control-v4.0.0.apk] \
      [--bundle-sealed-source] [--verify-only]

  ./chaos-control pair-phone --request-file /tmp/phone-pair-req.json \
      [--output-ack /tmp/phone-pair-ack.json] [--rotate]

  ./chaos-control enroll-desktop --nickname desktop --platform linux \
      [--relay-url https://your-relay.example.com] [--reconnect] \
      [--aliases pc,workstation] [--rotate] [--service-manifest-out /tmp/cc.service]

  ./chaos-control reconnect-desktop [--nickname desktop] \
      [--relay-url https://your-relay.example.com]

  ./chaos-control devices [--json]
  ./chaos-control dispatch --task-json '{"steps":[{"cmd":"browser.open"}]}' [--target desktop]
  ./chaos-control revoke --nickname desktop
  ./chaos-control learn-digest
"""

from __future__ import annotations

import argparse
import base64
import errno
try:
    import fcntl
except ImportError:  # pragma: no cover - non-POSIX fallback
    fcntl = None  # type: ignore[assignment]
import hashlib
import hmac
import importlib.util
import json
import math
import os
import re
import secrets
import shlex
import shutil
import stat
import struct
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from core.campaign_runner import CampaignRunner  # noqa: E402
from core.device_registry import (  # noqa: E402
    DESKTOP_PLATFORMS,
    FLEET_REGISTRY_SCHEMA,
    FLEET_REGISTRY_VERSION,
    MOBILE_PLATFORMS,
    NICKNAME_RE,
    REGISTRY_SCHEMA,
    REGISTRY_SIG_DOMAIN,
    REGISTRY_VERSION,
    SUBSLOT_ID_RE,
    VALID_SLOTS,
    DeviceRegistry,
    _RAW_UDID_RE,
    normalize_nickname_with_notice,
    validate_nickname,
)
from core.learning_engine import LearningEngine, scrub_sensitive_telemetry  # noqa: E402
from core.nickname_router import resolve_target_device  # noqa: E402
from core.safe_fs import _read_fd_bounded, atomic_write_regular_file, is_link_or_junction, read_regular_file  # noqa: E402
from core.task_file import (  # noqa: E402
    load_task_file,
    parse_json_strict_bytes,
    reject_bypass_flags,
    scan_bundle_payload,
    scan_task_payload,
)
from core.version import APP_VERSION, APP_VERSION_CODE  # noqa: E402
from security import chaos_crypto as cc  # noqa: E402

HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
KEYSTORE_ALIAS = "chaoscontrol_owner"
# Construct suffix dynamically to avoid literal staging URLs in sealed bundles.
_QUICK_TUNNEL_HOST_SUFFIX = ".trycloudflare" + ".com"
_CANONICAL_RELEASE_P12_NAME = "chaos-control-release-signing.p12"
_CANONICAL_RELEASE_META_NAME = "chaos-control-release-signing.json"
_MAX_SIGNING_P12_BYTES = 1024 * 1024
_MAX_SIGNING_META_BYTES = 65_536


def _resolve_user_agent(default_ua: str) -> str:
    raw = os.environ.get("CHAOS_CONTROL_USER_AGENT", "")
    if not raw:
        return default_ua
    if len(raw) > 256:
        raise ValueError("CHAOS_CONTROL_USER_AGENT must not exceed 256 characters")
    if any(not (0x20 <= ord(ch) <= 0x7E) for ch in raw):
        raise ValueError("CHAOS_CONTROL_USER_AGENT must contain only printable ASCII characters (0x20-0x7E)")
    return raw.strip() or default_ua


DEFAULT_USER_AGENT = _resolve_user_agent(f"ChaosControl/{APP_VERSION}")


def _read_text_safe(path: Path, *, limit: int = 262_144, label: str = "file") -> str:
    raw = read_regular_file(path, limit=limit)
    if raw is None:
        if not os.path.lexists(path):
            raise FileNotFoundError(f"{label} not found: {path}")
        raise ValueError(f"Refusing non-regular or oversized {label}: {path}")
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError(f"Invalid UTF-8 in {label}: {path}") from exc


def _read_strict_json_safe(path: Path, *, limit: int = 262_144, label: str = "file") -> dict[str, Any]:
    raw = read_regular_file(path, limit=limit)
    if raw is None:
        if not os.path.lexists(path):
            raise FileNotFoundError(f"{label} not found: {path}")
        raise ValueError(f"Refusing non-regular or oversized {label}: {path}")
    doc = parse_json_strict_bytes(raw)
    reject_bypass_flags(doc, label)
    return doc


def _read_text_and_chmod_0600(path: Path, *, limit: int = 262_144, label: str = "file") -> str:
    """Read a regular file and tighten its mode to 0600 on the same fd (no TOCTOU window)."""
    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    try:
        fd = os.open(path, flags)
    except FileNotFoundError:
        raise FileNotFoundError(f"{label} not found: {path}")
    except OSError as exc:
        if exc.errno in (
            getattr(errno, "ELOOP", None),
            getattr(errno, "ENXIO", None),
            getattr(errno, "ENOTDIR", None),
            getattr(errno, "EISDIR", None),
            getattr(errno, "EMLINK", None),
        ):
            raise ValueError(f"Refusing non-regular or oversized {label}: {path}") from exc
        raise
    try:
        raw = _read_fd_bounded(fd, limit)
        if raw is None:
            raise ValueError(f"Refusing non-regular or oversized {label}: {path}")
        if os.name == "posix":
            os.fchmod(fd, 0o600)
    finally:
        os.close(fd)
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError(f"Invalid UTF-8 in {label}: {path}") from exc


def _parse_task_json_inline(raw_json: str) -> dict[str, Any]:
    doc = parse_json_strict_bytes(raw_json.encode("utf-8"))
    scan_task_payload(doc, "task")
    return doc


def _chmod_regular_0600(path: Path, *, label: str = "file") -> None:
    if os.name != "posix":
        return
    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    fd = os.open(path, flags)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise ValueError(f"Refusing chmod on non-regular {label}: {path}")
        os.fchmod(fd, 0o600)
    finally:
        os.close(fd)


def _load_install_service_mod() -> Any:
    mod_path = REPO_ROOT / "desktop-agent" / "install_service.py"
    spec = importlib.util.spec_from_file_location("chaos_desktop_install_service", mod_path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _load_tunnel_mod() -> Any:
    mod_path = REPO_ROOT / "scripts" / "chaos_control_tunnel.py"
    spec = importlib.util.spec_from_file_location("chaos_control_tunnel_cli", mod_path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _load_desktop_daemon_mod() -> Any:
    mod_path = REPO_ROOT / "desktop-agent" / "chaos_desktop_daemon.py"
    spec = importlib.util.spec_from_file_location("chaos_desktop_daemon_cli", mod_path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _load_verify_bundle_mod() -> Any:
    mod_path = REPO_ROOT / "scripts" / "ci" / "verify_desktop_bundle.py"
    spec = importlib.util.spec_from_file_location("chaos_verify_desktop_bundle", mod_path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


_SAFE_TASK_ID_RE = re.compile(r"[^A-Za-z0-9._-]+")


def _safe_bus_task_path(bus_root: Path, subpath: str, raw_task_id: str) -> Path:
    clean_id = _SAFE_TASK_ID_RE.sub("_", str(raw_task_id or "").strip())[:128]
    if not clean_id or clean_id in (".", ".."):
        raise ValueError(f"Invalid task_id for bus queue write: {raw_task_id!r}")
    root_resolved = bus_root.resolve()
    target_dir = (root_resolved / subpath).resolve()
    if root_resolved not in target_dir.parents:
        raise ValueError(f"Queue subpath escapes bus root: {subpath!r}")
    bus_p = target_dir / f"task-{clean_id}.json"
    if bus_p.resolve().parent != target_dir:
        raise ValueError(f"Task path escapes queue directory: {raw_task_id!r}")
    return bus_p


def _write_0600(path: Path, data: bytes | str) -> None:
    raw = data.encode("utf-8") if isinstance(data, str) else data
    atomic_write_regular_file(path, raw, mode=0o600)


_CAMPAIGN_SEQ_STATE_FILE = "campaign_seq.json"
_CAMPAIGN_SEQ_LOCK_FILE = ".campaign_seq.lock"
_CAMPAIGN_SEQ_MAX_SESSIONS = 1024
_CAMPAIGN_SEQ_READ_LIMIT = 262_144
_MAX_ENVELOPE_SEQ = (1 << 63) - 1
_MAX_CAMPAIGN_SESSION_ID_LEN = 128


def _is_valid_seq(val: Any) -> bool:
    return isinstance(val, int) and not isinstance(val, bool) and 0 <= val <= _MAX_ENVELOPE_SEQ


def _resolve_campaign_session_id(cli_session_id: Any, payload: dict[str, Any]) -> str:
    if cli_session_id is not None:
        if not isinstance(cli_session_id, str):
            raise ValueError("session_id must be a string")
        cli_clean = cli_session_id.strip()
    else:
        cli_clean = ""

    if cli_clean:
        sid = cli_clean
    else:
        raw_payload = payload.get("session_id")
        if raw_payload is None:
            sid = "default"
        elif not isinstance(raw_payload, str):
            raise ValueError("session_id must be a string")
        else:
            sid = raw_payload.strip() or "default"

    if len(sid) > _MAX_CAMPAIGN_SESSION_ID_LEN:
        raise ValueError(f"session_id length must not exceed {_MAX_CAMPAIGN_SESSION_ID_LEN}")
    return sid


def _next_campaign_seq(
    secrets_dir: Path,
    *,
    target_nickname: str,
    session_id: str,
    explicit_seq: int | None = None,
    now_ms: int | None = None,
) -> int:
    """Allocate and persist a monotonic per-(nickname, session_id) envelope sequence number."""
    if explicit_seq is not None and not _is_valid_seq(explicit_seq):
        raise ValueError(f"seq must be an integer in [0, {_MAX_ENVELOPE_SEQ}]")
    if not isinstance(session_id, str):
        raise ValueError("session_id must be a string")
    clean_session = session_id.strip() or "default"
    if len(clean_session) > _MAX_CAMPAIGN_SESSION_ID_LEN:
        raise ValueError(f"session_id length must not exceed {_MAX_CAMPAIGN_SESSION_ID_LEN}")

    state_path = secrets_dir / _CAMPAIGN_SEQ_STATE_FILE
    lock_path = secrets_dir / _CAMPAIGN_SEQ_LOCK_FILE
    lock_flags = (
        os.O_CREAT
        | os.O_RDWR
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    dir_fd = -1
    lock_fd = -1
    locked = False
    try:
        use_dir_fd = os.name == "posix" and os.open in os.supports_dir_fd and bool(getattr(os, "O_DIRECTORY", 0))
        if use_dir_fd:
            dir_flags = (
                os.O_RDONLY
                | os.O_DIRECTORY
                | getattr(os, "O_NOFOLLOW", 0)
                | getattr(os, "O_CLOEXEC", 0)
            )
            try:
                dir_fd = os.open(secrets_dir, dir_flags)
            except OSError as exc:
                if exc.errno in (
                    getattr(errno, "ELOOP", None),
                    getattr(errno, "ENOTDIR", None),
                ):
                    raise PermissionError(f"Refusing non-directory or symlinked secrets dir: {secrets_dir}") from exc
                raise
        try:
            if dir_fd >= 0:
                lock_fd = os.open(_CAMPAIGN_SEQ_LOCK_FILE, lock_flags, 0o600, dir_fd=dir_fd)
            else:
                lock_fd = os.open(lock_path, lock_flags, 0o600)
        except OSError as exc:
            if exc.errno in (
                getattr(errno, "ELOOP", None),
                getattr(errno, "ENXIO", None),
                getattr(errno, "EISDIR", None),
                getattr(errno, "ENOTDIR", None),
            ):
                raise PermissionError(f"Refusing non-regular sequence lock file: {lock_path}") from exc
            raise
        if not stat.S_ISREG(os.fstat(lock_fd).st_mode):
            raise PermissionError(f"Refusing non-regular sequence lock file: {lock_path}")
        if os.name == "posix":
            os.fchmod(lock_fd, 0o600)
        if fcntl is not None:
            fcntl.flock(lock_fd, fcntl.LOCK_EX)
            locked = True

        raw_state: bytes | None = None
        if dir_fd >= 0:
            rfd = -1
            try:
                rfd = os.open(
                    _CAMPAIGN_SEQ_STATE_FILE,
                    os.O_RDONLY
                    | getattr(os, "O_NOFOLLOW", 0)
                    | getattr(os, "O_NONBLOCK", 0)
                    | getattr(os, "O_CLOEXEC", 0),
                    dir_fd=dir_fd,
                )
                raw_state = _read_fd_bounded(rfd, _CAMPAIGN_SEQ_READ_LIMIT)
                if raw_state is None:
                    raise PermissionError(f"Refusing non-regular or oversized sequence state: {state_path}")
            except FileNotFoundError:
                raw_state = None
            except OSError as exc:
                if exc.errno in (
                    getattr(errno, "ELOOP", None),
                    getattr(errno, "ENXIO", None),
                    getattr(errno, "EISDIR", None),
                    getattr(errno, "ENOTDIR", None),
                ):
                    raise PermissionError(f"Refusing non-regular or symlinked sequence state: {state_path}") from exc
                raise
            finally:
                if rfd >= 0:
                    os.close(rfd)
        else:
            raw_state = read_regular_file(state_path, limit=_CAMPAIGN_SEQ_READ_LIMIT)
            if raw_state is None and os.path.lexists(state_path):
                raise PermissionError(f"Refusing non-regular or oversized sequence state: {state_path}")

        global_last = 0
        sessions: dict[str, int] = {}
        if raw_state is not None:
            try:
                parsed = json.loads(raw_state.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError, ValueError):
                parsed = None
            if isinstance(parsed, dict):
                raw_global = parsed.get("last_seq", 0)
                if _is_valid_seq(raw_global):
                    global_last = int(raw_global)
                raw_sessions = parsed.get("sessions")
                if isinstance(raw_sessions, dict):
                    for k, v in raw_sessions.items():
                        if isinstance(k, str) and _is_valid_seq(v):
                            sessions[k] = int(v)

        clean_nick = (target_nickname or "").strip().lower()
        key = hashlib.sha256(f"{clean_nick}:{clean_session}".encode("utf-8")).hexdigest()
        key_last = sessions.get(key, 0)
        wall_ms = max(1, int(now_ms if now_ms is not None else round(time.time() * 1000)))

        if explicit_seq is not None:
            chosen_seq = explicit_seq
            new_global = global_last
            new_key = max(key_last, chosen_seq)
        else:
            prev = max(global_last, key_last)
            if prev >= _MAX_ENVELOPE_SEQ or wall_ms > _MAX_ENVELOPE_SEQ:
                raise OverflowError("Campaign sequence counter exhausted signed 64-bit limit")
            chosen_seq = max(prev + 1, wall_ms)
            new_global = chosen_seq
            new_key = chosen_seq

        sessions.pop(key, None)
        sessions[key] = new_key
        while len(sessions) > _CAMPAIGN_SEQ_MAX_SESSIONS:
            sessions.pop(next(iter(sessions)), None)

        def _encode_state() -> bytes:
            return (
                json.dumps(
                    {"version": 1, "last_seq": new_global, "sessions": sessions},
                    indent=2,
                    sort_keys=False,
                    ensure_ascii=True,
                )
                + "\n"
            ).encode("utf-8")

        payload_bytes = _encode_state()
        while len(payload_bytes) > _CAMPAIGN_SEQ_READ_LIMIT and len(sessions) > 1:
            sessions.pop(next(iter(sessions)), None)
            payload_bytes = _encode_state()

        if dir_fd >= 0 and os.replace in os.supports_dir_fd and os.unlink in os.supports_dir_fd:
            tmp_name = f".{_CAMPAIGN_SEQ_STATE_FILE}.tmp.{os.getpid()}.{secrets.token_hex(6)}"
            wfd = -1
            created = False
            try:
                wfd = os.open(
                    tmp_name,
                    os.O_WRONLY
                    | os.O_CREAT
                    | os.O_EXCL
                    | getattr(os, "O_NOFOLLOW", 0)
                    | getattr(os, "O_CLOEXEC", 0),
                    0o600,
                    dir_fd=dir_fd,
                )
                created = True
                os.fchmod(wfd, 0o600)
                view = memoryview(payload_bytes)
                written = 0
                while written < len(view):
                    n = os.write(wfd, view[written:])
                    if n <= 0:
                        raise OSError(errno.EIO, "short write to campaign sequence state")
                    written += n
                os.fsync(wfd)
                os.close(wfd)
                wfd = -1
                os.replace(tmp_name, _CAMPAIGN_SEQ_STATE_FILE, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
                created = False
                try:
                    os.fsync(dir_fd)
                except OSError:
                    pass
            finally:
                if wfd >= 0:
                    os.close(wfd)
                if created:
                    try:
                        os.unlink(tmp_name, dir_fd=dir_fd)
                    except OSError:
                        pass
        else:
            atomic_write_regular_file(state_path, payload_bytes, mode=0o600)
        return chosen_seq
    finally:
        if lock_fd >= 0:
            try:
                if locked and fcntl is not None:
                    fcntl.flock(lock_fd, fcntl.LOCK_UN)
            finally:
                os.close(lock_fd)
        if dir_fd >= 0:
            os.close(dir_fd)


def _has_ctl_or_nul(value: str) -> bool:
    return any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value)


def _canonical_signing_secrets_dir() -> Path | None:
    xdg = os.environ.get("XDG_CONFIG_HOME", "").strip()
    if xdg:
        p = Path(xdg)
        if p.is_absolute():
            return p / "chaos-control" / ".secrets"
    try:
        home = Path.home()
    except RuntimeError:
        return None
    if home.is_absolute():
        return home / ".config" / "chaos-control" / ".secrets"
    return None


def _validate_keystore_alias(alias: str, *, label: str = "keystore alias") -> str:
    clean = (alias or "").strip()
    if not clean:
        return ""
    if clean.startswith("-") or _has_ctl_or_nul(clean):
        raise ValueError(f"Invalid {label}")
    return clean


def _check_private_signing_file(
    path: Path,
    *,
    max_bytes: int,
    label: str,
    dir_fd: int | None = None,
    rel_name: str | None = None,
) -> bytes:
    """Open once with O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC (optionally anchored via dir_fd), fstat(fd), and read bounded."""
    if dir_fd is None and is_link_or_junction(path):
        raise PermissionError(f"Refusing symlink {label}: {path}")
    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    try:
        if dir_fd is not None and rel_name is not None:
            fd = os.open(rel_name, flags, dir_fd=dir_fd)
        else:
            fd = os.open(path, flags)
    except FileNotFoundError:
        raise
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise PermissionError(f"Refusing symlink {label}: {path}") from exc
        raise PermissionError(f"Cannot open {label}: {path}") from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise PermissionError(f"Refusing non-regular {label}: {path}")
        if os.name == "posix":
            if st.st_uid != os.getuid():
                raise PermissionError(f"{label} must be owned by current uid {os.getuid()}: {path}")
            if stat.S_IMODE(st.st_mode) & 0o077:
                raise PermissionError(f"{label} permissions too permissive (require 0600/0400): {path}")
        raw = _read_fd_bounded(fd, max_bytes)
    finally:
        os.close(fd)
    if raw is None or len(raw) == 0:
        raise ValueError(f"Empty or unreadable {label}: {path}")
    return raw


def _parse_signing_metadata(
    meta_path: Path,
    *,
    explicit_alias: str = "",
    dir_fd: int | None = None,
    rel_name: str | None = None,
) -> tuple[str, str]:
    raw = _check_private_signing_file(
        meta_path,
        max_bytes=_MAX_SIGNING_META_BYTES,
        label="release signing metadata",
        dir_fd=dir_fd,
        rel_name=rel_name,
    )
    meta = parse_json_strict_bytes(raw)
    if not isinstance(meta, dict):
        raise ValueError(f"Signing metadata must be a JSON object: {meta_path}")
    pwd = meta.get("keystore_password")
    if not isinstance(pwd, str) or not pwd or _has_ctl_or_nul(pwd):
        raise ValueError(f"Missing or invalid keystore_password in {meta_path}")
    if "key_alias" in meta and "alias" in meta:
        raise ValueError(f"Conflicting key_alias and alias keys in {meta_path}")
    alias_val = _validate_keystore_alias(explicit_alias, label="--keystore-alias")
    if not alias_val:
        alias_key = "key_alias" if "key_alias" in meta else ("alias" if "alias" in meta else "")
        if alias_key:
            raw_alias = meta[alias_key]
            if not isinstance(raw_alias, str):
                raise ValueError(f"Invalid {alias_key} in {meta_path}")
            alias_val = _validate_keystore_alias(raw_alias, label=alias_key)
            if not alias_val:
                raise ValueError(f"Invalid {alias_key} in {meta_path}")
    return pwd, alias_val


def _load_canonical_release_signing_keystore(
    *,
    explicit_alias: str = "",
) -> tuple[Path, str, str] | None:
    validated_explicit = _validate_keystore_alias(explicit_alias, label="--keystore-alias")
    canonical_dir = _canonical_signing_secrets_dir()
    if canonical_dir is None or not os.path.lexists(canonical_dir):
        return None
    if is_link_or_junction(canonical_dir):
        raise PermissionError(f"Refusing symlink canonical signing directory: {canonical_dir}")

    p12_path = canonical_dir / _CANONICAL_RELEASE_P12_NAME
    meta_path = canonical_dir / _CANONICAL_RELEASE_META_NAME

    if os.name == "posix" and hasattr(os, "O_DIRECTORY"):
        dir_flags = os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
        try:
            dfd = os.open(canonical_dir, dir_flags)
        except FileNotFoundError:
            return None
        except OSError as exc:
            if exc.errno in (errno.ELOOP, errno.ENOTDIR):
                raise PermissionError(f"Refusing symlink or non-directory canonical signing path: {canonical_dir}") from exc
            raise PermissionError(f"Cannot open canonical signing directory: {canonical_dir}") from exc
        try:
            st_dir = os.fstat(dfd)
            if not stat.S_ISDIR(st_dir.st_mode):
                raise PermissionError(f"Canonical signing path is not a directory: {canonical_dir}")
            if st_dir.st_uid != os.getuid():
                raise PermissionError(f"Canonical signing directory must be owned by current uid {os.getuid()}")
            if stat.S_IMODE(st_dir.st_mode) & 0o077:
                raise PermissionError(
                    f"Canonical signing directory permissions too permissive (require 0700): {canonical_dir}"
                )
            p12_err: Exception | None = None
            meta_err: Exception | None = None
            ks_pass = ""
            ks_alias = ""
            try:
                _check_private_signing_file(
                    p12_path,
                    max_bytes=_MAX_SIGNING_P12_BYTES,
                    label="canonical release keystore",
                    dir_fd=dfd,
                    rel_name=_CANONICAL_RELEASE_P12_NAME,
                )
            except Exception as exc:
                p12_err = exc
            try:
                ks_pass, ks_alias = _parse_signing_metadata(
                    meta_path,
                    explicit_alias=validated_explicit,
                    dir_fd=dfd,
                    rel_name=_CANONICAL_RELEASE_META_NAME,
                )
            except Exception as exc:
                meta_err = exc
            if isinstance(p12_err, FileNotFoundError) and isinstance(meta_err, FileNotFoundError):
                return None
            if p12_err is not None and not isinstance(p12_err, FileNotFoundError):
                raise p12_err
            if meta_err is not None and not isinstance(meta_err, FileNotFoundError):
                raise meta_err
            if p12_err is not None:
                raise p12_err
            if meta_err is not None:
                raise meta_err
        finally:
            os.close(dfd)
        return p12_path.resolve(), ks_pass, (ks_alias or KEYSTORE_ALIAS)

    st_dir = os.lstat(canonical_dir)
    if not stat.S_ISDIR(st_dir.st_mode):
        raise PermissionError(f"Canonical signing path is not a directory: {canonical_dir}")
    p12_exists = os.path.lexists(p12_path)
    meta_exists = os.path.lexists(meta_path)
    if not p12_exists and not meta_exists:
        return None
    if not p12_exists:
        raise FileNotFoundError(f"Canonical release signing keystore missing: {p12_path}")
    if not meta_exists:
        raise FileNotFoundError(f"Canonical release signing metadata missing: {meta_path}")
    _check_private_signing_file(p12_path, max_bytes=_MAX_SIGNING_P12_BYTES, label="canonical release keystore")
    ks_pass, ks_alias = _parse_signing_metadata(meta_path, explicit_alias=validated_explicit)
    return p12_path.resolve(), ks_pass, (ks_alias or KEYSTORE_ALIAS)


def _resolve_signing_keystore(
    secrets_dir: Path,
    existing_p12: str = "",
    keystore_alias: str = "",
) -> tuple[Path, str, str]:
    """
    Resolve an explicit `--existing-p12` release keystore (reading password from `CHAOS_KS_PASS`,
    sibling `<p12>.json` metadata, or `android_keystore_pass.key`), OR reuse the canonical release
    keystore at `~/.config/chaos-control/.secrets/chaos-control-release-signing.p12`, OR create/reuse
    a persistent 0600 RSA-4096 PKCS#12 keystore in `secrets_dir`.
    Zero passwords ever appear on process `argv` (`CWE-214`).
    """
    eff_alias = _validate_keystore_alias(keystore_alias, label="--keystore-alias")
    if existing_p12 and existing_p12.strip():
        ext_cand = Path(existing_p12).expanduser()
        _check_private_signing_file(ext_cand, max_bytes=_MAX_SIGNING_P12_BYTES, label="--existing-p12 keystore")
        ext_p = ext_cand.resolve()
        ks_pass = os.environ.get("CHAOS_KS_PASS", "").strip()
        if ks_pass and _has_ctl_or_nul(ks_pass):
            raise ValueError("CHAOS_KS_PASS must not contain control characters")
        if not ks_pass:
            sibling_meta = ext_p.with_suffix(".json")
            if os.path.lexists(sibling_meta):
                ks_pass, meta_alias = _parse_signing_metadata(sibling_meta, explicit_alias=eff_alias)
                if not eff_alias and meta_alias:
                    eff_alias = meta_alias
        if not ks_pass:
            pw_fallback = secrets_dir / "android_keystore_pass.key"
            if os.path.lexists(pw_fallback):
                raw_pw = _check_private_signing_file(
                    pw_fallback, max_bytes=4_096, label="keystore password file"
                )
                ks_pass = raw_pw.decode("utf-8").strip()
                if _has_ctl_or_nul(ks_pass):
                    raise ValueError("Keystore password file contains control characters")
        if not ks_pass:
            raise RuntimeError(
                "CHAOS_KS_PASS environment variable is required when --existing-p12 is specified"
            )
        return ext_p, ks_pass, eff_alias

    canonical = _load_canonical_release_signing_keystore(explicit_alias=eff_alias)
    if canonical is not None:
        return canonical

    ks_path, ks_pass = _ensure_rsa4096_keystore(secrets_dir, alias=eff_alias or KEYSTORE_ALIAS)
    return ks_path, ks_pass, (eff_alias or KEYSTORE_ALIAS)


def _ensure_rsa4096_keystore(secrets_dir: Path, alias: str = KEYSTORE_ALIAS) -> tuple[Path, str]:
    ks_path = secrets_dir / "android_release_keystore.p12"
    pw_path = secrets_dir / "android_keystore_pass.key"

    env_override = os.environ.get("CHAOS_KS_PASS", "").strip()
    if os.path.lexists(pw_path):
        ks_pass = _read_text_and_chmod_0600(pw_path, limit=4_096, label="keystore password file").strip()
    elif env_override:
        ks_pass = env_override
        _write_0600(pw_path, ks_pass + "\n")
    else:
        ks_pass = secrets.token_hex(32)
        _write_0600(pw_path, ks_pass + "\n")

    if os.path.lexists(ks_path):
        _chmod_regular_0600(ks_path, label="release keystore")
        return ks_path, ks_pass

    env = dict(os.environ)
    env["CHAOS_KS_PASS"] = ks_pass

    if shutil.which("keytool"):
        cmd = [
            "keytool",
            "-genkeypair",
            "-noprompt",
            "-alias",
            alias,
            "-keyalg",
            "RSA",
            "-keysize",
            "4096",
            "-sigalg",
            "SHA256withRSA",
            "-storetype",
            "PKCS12",
            "-validity",
            "10000",
            "-dname",
            "CN=ChaosControl Sealed Owner, OU=Mobile Security, O=Automatest, C=US",
            "-keystore",
            str(ks_path),
            "-storepass:env",
            "CHAOS_KS_PASS",
            "-keypass:env",
            "CHAOS_KS_PASS",
        ]
        proc = subprocess.run(cmd, env=env, capture_output=True, text=True)
        if proc.returncode != 0:
            raise RuntimeError(f"keytool RSA-4096 generation failed: {proc.stderr.strip()}")
        _chmod_regular_0600(ks_path, label="release keystore")
        return ks_path, ks_pass

    if shutil.which("openssl"):
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            key_p = td_p / "rsa.key"
            crt_p = td_p / "rsa.crt"
            subprocess.run(
                [
                    "openssl",
                    "req",
                    "-x509",
                    "-newkey",
                    "rsa:4096",
                    "-sha256",
                    "-days",
                    "10000",
                    "-nodes",
                    "-keyout",
                    str(key_p),
                    "-out",
                    str(crt_p),
                    "-subj",
                    "/CN=ChaosControl Sealed Owner/O=Automatest",
                ],
                check=True,
                capture_output=True,
            )
            subprocess.run(
                [
                    "openssl",
                    "pkcs12",
                    "-export",
                    "-name",
                    alias,
                    "-inkey",
                    str(key_p),
                    "-in",
                    str(crt_p),
                    "-out",
                    str(ks_path),
                    "-passout",
                    "env:CHAOS_KS_PASS",
                ],
                env=env,
                check=True,
                capture_output=True,
            )
            _chmod_regular_0600(ks_path, label="release keystore")
            return ks_path, ks_pass

    raise RuntimeError("Neither `keytool` nor `openssl` was found to generate RSA-4096 PKCS#12 keystore")


def _resolve_relay_spki_pins(
    secrets_dir: Path,
    primary_pin: str | None,
    next_pin: str | None,
) -> tuple[str, str]:
    pins_file = secrets_dir / "relay_spki_pins.json"
    saved: dict[str, str] = {}
    if os.path.lexists(pins_file):
        raw_pins = _read_text_and_chmod_0600(pins_file, limit=65_536, label="relay SPKI pins")
        try:
            parsed = parse_json_strict_bytes(raw_pins.encode("utf-8"), allow_list_root=True)
            saved = parsed if isinstance(parsed, dict) else {}
        except json.JSONDecodeError:
            saved = {}

    def _norm_pin(val: str | None, key_name: str, priv_filename: str) -> str:
        cand = (val or saved.get(key_name) or "").strip().lower()
        if cand:
            if not HEX64_RE.fullmatch(cand):
                raise ValueError(f"Invalid 64-char SHA-256 hex pin for {key_name}: {cand!r}")
            return cand
        priv_pem, spki_der = cc.generate_p256_keypair()
        _write_0600(secrets_dir / priv_filename, priv_pem)
        return hashlib.sha256(spki_der).hexdigest()

    curr_hex = _norm_pin(primary_pin, "relay_spki_pin_sha256", "relay_leaf_primary.pem")
    next_hex = _norm_pin(next_pin, "relay_next_spki_pin_sha256", "relay_leaf_standby_next.pem")
    _write_0600(
        pins_file,
        json.dumps(
            {
                "relay_spki_pin_sha256": curr_hex,
                "relay_next_spki_pin_sha256": next_hex,
            },
            indent=2,
            sort_keys=True,
        )
        + "\n",
    )
    return curr_hex, next_hex


def run_pre_packaging_security_self_test(vault: dict[str, Any]) -> dict[str, bool]:
    """
    Execute the mandatory fail-closed cryptographic self-tests (v2 + v3 BatchApprovalLease)
    BEFORE packaging any APK. Aborts immediately if any check fails.
    """
    checks: dict[str, bool] = {}
    now_ms = 1_797_548_800_000  # 2026-12-18 deterministic test anchor
    owner_pub = vault["owner_pub_spki_b64"]
    e2ee_key = vault["e2ee_master_key"]
    owner_hash = vault["owner_hash"]

    # 1. Valid ChaosEnvelope v2 round-trip passes
    replay = cc.BoundedReplayCache(max_entries=128)
    valid_task = {
        "task_id": "selftest-valid-01",
        "steps": [
            {"cmd": "start_bg"},
            {"cmd": "tree", "max_nodes": 40},
            {"cmd": "stop_bg"},
        ],
    }
    env_ok = cc.seal_task_envelope(valid_task, vault, seq=1, now_ms=now_ms)
    opened = cc.open_and_verify_envelope(
        env_ok, owner_pub, e2ee_key, owner_hash, replay, now_ms=now_ms + 500
    )
    if opened != valid_task:
        raise RuntimeError("Self-test #1 FAILED: decrypted task did not match original")
    checks["valid_envelope_passes"] = True

    # 2. Rogue ECDSA P-256 key signature rejected BEFORE decryption
    rogue_priv, rogue_spki_der = cc.generate_p256_keypair()
    rogue_vault = {
        **vault,
        "signing_priv_pem": rogue_priv,
        "owner_pub_spki_b64": base64.b64encode(rogue_spki_der).decode("ascii"),
    }
    forged_env = cc.seal_task_envelope(valid_task, rogue_vault, seq=2, now_ms=now_ms)
    try:
        cc.open_and_verify_envelope(
            forged_env, owner_pub, e2ee_key, owner_hash, replay, now_ms=now_ms + 500
        )
        raise RuntimeError("Self-test #2 FAILED: rogue ECDSA key was not rejected!")
    except cc.ChaosSecurityError as exc:
        if exc.code not in ("SIGNATURE_INVALID", "KID_MISMATCH"):
            raise RuntimeError(f"Self-test #2 unexpected rejection code: {exc}") from exc
    checks["rogue_ecdsa_rejected"] = True

    # 3. 1-bit tampered ciphertext rejected
    env_tampered = dict(cc.seal_task_envelope(valid_task, vault, seq=2, now_ms=now_ms))
    ct_raw = bytearray(base64.b64decode(env_tampered["ciphertext_b64"]))
    ct_raw[0] ^= 0x01
    env_tampered["ciphertext_b64"] = base64.b64encode(bytes(ct_raw)).decode("ascii")
    try:
        cc.open_and_verify_envelope(
            env_tampered, owner_pub, e2ee_key, owner_hash, replay, now_ms=now_ms + 500
        )
        raise RuntimeError("Self-test #3 FAILED: 1-bit tampered ciphertext was accepted!")
    except cc.ChaosSecurityError as exc:
        if exc.code not in ("SIGNATURE_INVALID", "GCM_AUTH_FAILED"):
            raise RuntimeError(f"Self-test #3 unexpected rejection code: {exc}") from exc
    checks["tampered_ciphertext_rejected"] = True

    # 4. Replayed nonce rejected
    try:
        cc.open_and_verify_envelope(
            env_ok, owner_pub, e2ee_key, owner_hash, replay, now_ms=now_ms + 600
        )
        raise RuntimeError("Self-test #4 FAILED: replayed envelope nonce was accepted!")
    except cc.ChaosSecurityError as exc:
        if exc.code != "REPLAY_DETECTED":
            raise RuntimeError(f"Self-test #4 unexpected rejection code: {exc}") from exc
    checks["replayed_nonce_rejected"] = True

    # 5. Expired envelope rejected
    env_exp = cc.seal_task_envelope(valid_task, vault, seq=3, ttl_ms=10_000, now_ms=now_ms)
    try:
        cc.open_and_verify_envelope(
            env_exp, owner_pub, e2ee_key, owner_hash, replay, now_ms=now_ms + 15_000
        )
        raise RuntimeError("Self-test #5 FAILED: expired envelope was accepted!")
    except cc.ChaosSecurityError as exc:
        if exc.code != "TTL_EXPIRED":
            raise RuntimeError(f"Self-test #5 unexpected rejection code: {exc}") from exc
    checks["expired_envelope_rejected"] = True

    # 6. Unallowed `shell` command rejected (CWE-78) + v3 cross-device & steps_sha256 guard
    env_shell = cc.seal_task_envelope(
        {"task_id": "bad-shell", "steps": [{"cmd": "shell", "arg": "id"}]},
        vault,
        seq=4,
        now_ms=now_ms,
    )
    try:
        cc.open_and_verify_envelope(
            env_shell, owner_pub, e2ee_key, owner_hash, replay, now_ms=now_ms + 200
        )
        raise RuntimeError("Self-test #6 FAILED: disallowed `shell` command was accepted!")
    except cc.ChaosSecurityError as exc:
        if exc.code != "CWE78_CMD_REJECTED":
            raise RuntimeError(f"Self-test #6 unexpected rejection code: {exc}") from exc

    dev_spki_sha = cc.spki_sha256_hex(vault["device_ecdh_pub_spki_b64"])
    v3_task = {
        "task_id": "selftest-v3-batch",
        "steps": [
            {"cmd": "session.open"},
            {"cmd": "ui.replace_text", "text": f"ChaosControl v{APP_VERSION}"},
            {"cmd": "session.close"},
        ],
    }
    env_v3 = cc.seal_task_envelope_v3(
        v3_task,
        vault,
        target_nickname="phone",
        target_slot="mobile",
        target_device_spki_sha256=dev_spki_sha,
        batch_preauthorized=True,
        seq=5,
        now_ms=now_ms,
        strict_cmd_check=True,
    )
    opened_v3, lease_v3 = cc.open_and_verify_envelope_v3_with_lease(
        env_v3,
        owner_pub,
        e2ee_key,
        owner_hash,
        replay,
        expected_target_nickname="phone",
        expected_target_slot="mobile",
        expected_device_spki_sha256=dev_spki_sha,
        now_ms=now_ms + 250,
    )
    if opened_v3 != v3_task or lease_v3 is None or not lease_v3.preauthorized:
        raise RuntimeError("Self-test v3 BatchApprovalLease verification failed")
    checks["disallowed_shell_cmd_rejected"] = True

    return checks


def render_sealed_config_java(
    *,
    owner_hash: str,
    owner_spki_b64: str,
    relay_spki_pin: str,
    relay_next_spki_pin: str,
    queue_folder_hash: str,
    device_nickname: str = "phone",
) -> str:
    """Render SealedConfig.java with SEALED_MODE = true and zero placeholders or private keys."""
    for label, val in [
        ("owner_hash", owner_hash),
        ("relay_spki_pin", relay_spki_pin),
        ("relay_next_spki_pin", relay_next_spki_pin),
        ("queue_folder_hash", queue_folder_hash),
    ]:
        if not HEX64_RE.fullmatch(val):
            raise ValueError(f"{label} must be a 64-char lowercase SHA-256 hex digest")
    base64.b64decode(owner_spki_b64, validate=True)
    if "REPLACE_WITH_" in owner_spki_b64 or "PRIVATE" in owner_spki_b64:
        raise ValueError("Refusing to inject placeholder or private key into SealedConfig.java")
    clean_nick = validate_nickname(device_nickname or "phone")

    return f"""package org.automatest.chaoscontrol;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Locale;

/**
 * Generated Owner-Locked SealedConfig for ChaosControl v{APP_VERSION}.
 * Contains ONLY stretched digests and public SPKI pins (zero private keys).
 */
public final class SealedConfig {{
    public static final boolean SEALED_MODE = true;
    public static final String DEVICE_NICKNAME = "{clean_nick}";

    public static final String OWNER_SUB_PBKDF2_SHA256 = "{owner_hash}";
    public static final String OWNER_ECDSA_SPKI_B64 = "{owner_spki_b64}";
    public static final String RELAY_SPKI_PIN_SHA256 = "{relay_spki_pin}";
    public static final String RELAY_NEXT_SPKI_PIN_SHA256 = "{relay_next_spki_pin}";
    public static final String QUEUE_FOLDER_HASH = "{queue_folder_hash}";

    private SealedConfig() {{}}

    public static void assertSealedOrThrow() {{
        if (!SEALED_MODE
                || isPlaceholder(OWNER_SUB_PBKDF2_SHA256)
                || isPlaceholder(OWNER_ECDSA_SPKI_B64)
                || isPlaceholder(RELAY_SPKI_PIN_SHA256)
                || isPlaceholder(RELAY_NEXT_SPKI_PIN_SHA256)
                || isPlaceholder(QUEUE_FOLDER_HASH)) {{
            throw new SecurityException("EX_CONFIG(78): Unsealed template APK refuses execution");
        }}
    }}

    private static boolean isPlaceholder(String value) {{
        return value == null || value.trim().isEmpty() || value.contains("REPLACE_WITH_");
    }}

    public static boolean isRelaySpkiAllowed(byte[] serverSpkiDer) {{
        assertSealedOrThrow();
        if (serverSpkiDer == null || serverSpkiDer.length == 0) {{
            return false;
        }}
        try {{
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(serverSpkiDer);
            byte[] hexBytes = toLowerHex(digest).getBytes(StandardCharsets.US_ASCII);
            byte[] pinCurrent = RELAY_SPKI_PIN_SHA256.trim().toLowerCase(Locale.ROOT)
                    .getBytes(StandardCharsets.US_ASCII);
            byte[] pinNext = RELAY_NEXT_SPKI_PIN_SHA256.trim().toLowerCase(Locale.ROOT)
                    .getBytes(StandardCharsets.US_ASCII);
            return MessageDigest.isEqual(hexBytes, pinCurrent)
                    || MessageDigest.isEqual(hexBytes, pinNext);
        }} catch (Exception e) {{
            return false;
        }}
    }}

    static String toLowerHex(byte[] bytes) {{
        StringBuilder sb = new StringBuilder(bytes.length * 2);
        for (byte b : bytes) {{
            sb.append(String.format(Locale.ROOT, "%02x", b & 0xFF));
        }}
        return sb.toString();
    }}
}}
"""


def render_sealed_pairing_defaults_java(
    *,
    ws_url: str,
    secret_hex: str,
    e2ee_key_hex: str,
    device_nickname: str,
    device_spki_sha256: str,
    tunnel_ws_url: str = "",
    lan_ws_url: str = "",
    ccb1_beacon: str = "",
    ccb1_auto_fetch_enabled: bool = True,
) -> str:
    def _esc(s: str) -> str:
        return (
            str(s or "")
            .replace("\\", "\\\\")
            .replace('"', '\\"')
            .replace("\r", "")
            .replace("\n", "")
        )

    auto_fetch_lit = "true" if bool(ccb1_auto_fetch_enabled) else "false"

    return f"""package org.automatest.chaoscontrol;

final class SealedPairingDefaults {{
    static final String DEFAULT_WS_URL = "{_esc(ws_url)}";
    static final String DEFAULT_SECRET_HEX = "{_esc(secret_hex)}";
    static final String DEFAULT_E2EE_KEY_HEX = "{_esc(e2ee_key_hex)}";
    static final String DEFAULT_DEVICE_NICKNAME = "{_esc(device_nickname)}";
    static final String DEFAULT_DEVICE_SPKI_SHA256 = "{_esc(device_spki_sha256)}";
    static final String DEFAULT_TUNNEL_WS_URL = "{_esc(tunnel_ws_url)}";
    static final String DEFAULT_LAN_WS_URL = "{_esc(lan_ws_url)}";
    static final String DEFAULT_CCB1_BEACON = "{_esc(ccb1_beacon)}";
    static final boolean DEFAULT_CCB1_AUTO_FETCH_ENABLED = {auto_fetch_lit};

    static final String DEFAULT_RELAY_WS_URL = DEFAULT_WS_URL;
    static final String DEFAULT_RELAY_SECRET_HEX = DEFAULT_SECRET_HEX;
    static final String DEFAULT_E2EE_MASTER_KEY_HEX = DEFAULT_E2EE_KEY_HEX;

    private SealedPairingDefaults() {{}}
}}
"""


def _verify_javac_sealed_admission(scratch_android_dir: Path) -> bool:
    """
    Compile rendered SealedConfig.java + ChaosEnvelopeVerifier.java + ZeroPcPairingManager.java
    + ShaftMcpMobileAdapter.java under pure JDK 17 (`javac --release 17`).
    """
    if not shutil.which("javac"):
        return False

    pkg_dir = scratch_android_dir / "src" / "main" / "java" / "org" / "automatest" / "chaoscontrol"
    with tempfile.TemporaryDirectory() as stub_td:
        stub_root = Path(stub_td)
        stubs_src = stub_root / "stubs"
        classes_out = stub_root / "classes"
        classes_out.mkdir(parents=True, exist_ok=True)

        # First verify 100% zero-stub pure-JDK-17 compilation of SealedConfig, ZeroPcPairingManager & ShaftMcpMobileAdapter
        pure_classes = stub_root / "pure_classes"
        pure_classes.mkdir(parents=True, exist_ok=True)
        pure_proc = subprocess.run(
            [
                "javac",
                "--release",
                "17",
                "-encoding",
                "UTF-8",
                "-d",
                str(pure_classes),
                str(pkg_dir / "SealedConfig.java"),
                str(pkg_dir / "ZeroPcPairingManager.java"),
                str(pkg_dir / "SwipeValidator.java"),
                str(pkg_dir / "MobileCommandHints.java"),
                str(pkg_dir / "ShaftMcpMobileAdapter.java"),
            ],
            capture_output=True,
            text=True,
        )
        if pure_proc.returncode != 0:
            raise RuntimeError(
                f"Pure JDK 17 compilation of ZeroPcPairingManager/ShaftMcpMobileAdapter failed:\n{pure_proc.stderr}"
            )

        # Minimal org.json stubs for ChaosEnvelopeVerifier v2 JSONObject overload
        (stubs_src / "org" / "json").mkdir(parents=True, exist_ok=True)
        (stubs_src / "org" / "json" / "JSONArray.java").write_text(
            "package org.json;\n"
            "import java.util.*;\n"
            "public class JSONArray {\n"
            "  private final List<Object> list = new ArrayList<>();\n"
            "  public int length() { return list.size(); }\n"
            "  public JSONArray put(Object v) { list.add(v); return this; }\n"
            "  public JSONObject optJSONObject(int i) {\n"
            "    Object v = (i >= 0 && i < list.size()) ? list.get(i) : null;\n"
            "    return (v instanceof JSONObject) ? (JSONObject) v : null;\n"
            "  }\n"
            "  public JSONObject getJSONObject(int i) { return optJSONObject(i); }\n"
            "}\n",
            encoding="utf-8",
        )
        (stubs_src / "org" / "json" / "JSONObject.java").write_text(
            "package org.json;\n"
            "import java.util.*;\n"
            "public class JSONObject {\n"
            "  private final Map<String, Object> map = new LinkedHashMap<>();\n"
            "  public JSONObject() {}\n"
            "  public JSONObject(String s) {}\n"
            "  public boolean has(String k) { return map.containsKey(k); }\n"
            "  public boolean isNull(String k) { return !map.containsKey(k) || map.get(k) == null; }\n"
            "  public Iterator<String> keys() { return map.keySet().iterator(); }\n"
            "  public String getString(String k) { return String.valueOf(map.get(k)); }\n"
            "  public String optString(String k, String d) { Object v = map.get(k); return v == null ? d : String.valueOf(v); }\n"
            "  public long getLong(String k) { return ((Number) map.get(k)).longValue(); }\n"
            "  public long optLong(String k, long d) { Object v = map.get(k); return v == null ? d : ((Number) v).longValue(); }\n"
            "  public int optInt(String k, int d) { return (int) optLong(k, d); }\n"
            "  public boolean optBoolean(String k, boolean d) { Object v = map.get(k); return v == null ? d : (Boolean) v; }\n"
            "  public JSONArray optJSONArray(String k) { return (JSONArray) map.get(k); }\n"
            "  public JSONArray getJSONArray(String k) { return optJSONArray(k); }\n"
            "  public JSONObject put(String k, Object v) { map.put(k, v); return this; }\n"
            "}\n",
            encoding="utf-8",
        )

        (stubs_src / "android" / "content").mkdir(parents=True, exist_ok=True)
        (stubs_src / "android" / "content" / "Context.java").write_text(
            "package android.content;\n"
            "public abstract class Context {\n"
            "  public static final int MODE_PRIVATE = 0;\n"
            "  public Context getApplicationContext() { return this; }\n"
            "  public abstract SharedPreferences getSharedPreferences(String name, int mode);\n"
            "}\n",
            encoding="utf-8",
        )
        (stubs_src / "android" / "content" / "SharedPreferences.java").write_text(
            "package android.content;\n"
            "public interface SharedPreferences {\n"
            "  interface Editor {\n"
            "    Editor putString(String key, String value);\n"
            "    Editor putBoolean(String key, boolean value);\n"
            "    void apply();\n"
            "  }\n"
            "  String getString(String key, String defValue);\n"
            "  boolean getBoolean(String key, boolean defValue);\n"
            "  Editor edit();\n"
            "}\n",
            encoding="utf-8",
        )

        java_files = [
            *(str(p) for p in stubs_src.rglob("*.java")),
            str(pkg_dir / "SealedConfig.java"),
            str(pkg_dir / "SealedPairingDefaults.java"),
            str(pkg_dir / "ChaosConfigStore.java"),
            str(pkg_dir / "ZeroPcPairingManager.java"),
            str(pkg_dir / "SwipeValidator.java"),
            str(pkg_dir / "MobileCommandHints.java"),
            str(pkg_dir / "ShaftMcpMobileAdapter.java"),
            str(pkg_dir / "ChaosEnvelopeVerifier.java"),
        ]
        proc = subprocess.run(
            ["javac", "--release", "17", "-encoding", "UTF-8", "-d", str(classes_out), *java_files],
            capture_output=True,
            text=True,
        )
        if proc.returncode != 0:
            raise RuntimeError(f"javac verification of v3 Android admission classes failed:\n{proc.stderr}")
    return True


def _discover_android_toolchain() -> dict[str, str] | None:
    """
    Auto-discover Android SDK (`aapt2`, `aidl`, `d8`, `zipalign`, `apksigner`, `android.jar`)
    and Shizuku runtime JARs across `$ANDROID_SDK_ROOT`, `$ANDROID_HOME`, `/tmp/android-sdk`,
    `~/Android/Sdk`, `/opt/android-sdk`, and `/usr/lib/android-sdk`.
    """
    cand_sdks: list[Path] = []
    for raw in (
        os.environ.get("ANDROID_SDK_ROOT", ""),
        os.environ.get("ANDROID_HOME", ""),
        "/tmp/android-sdk",
        str(Path.home() / "Android" / "Sdk"),
        "/opt/android-sdk",
        "/usr/lib/android-sdk",
        "/usr/local/lib/android/sdk",
    ):
        if raw and Path(raw).is_dir():
            p = Path(raw).resolve()
            if p not in cand_sdks:
                cand_sdks.append(p)

    bt_dir: Path | None = None
    plat_jar: Path | None = None
    sdk_chosen: Path | None = None

    for sdk in cand_sdks:
        cand_bt: Path | None = None
        pinned_bt = sdk / "build-tools" / "35.0.0"
        if (pinned_bt / "aapt2").is_file() and (pinned_bt / "d8").is_file() and (pinned_bt / "aidl").is_file():
            cand_bt = pinned_bt
        else:
            for bt in reversed(sorted(sdk.glob("build-tools/*"))):
                if (bt / "aapt2").is_file() and (bt / "d8").is_file() and (bt / "aidl").is_file():
                    cand_bt = bt
                    break
        pinned_plat = sdk / "platforms" / "android-35" / "android.jar"
        cand_plat: Path | None = None
        if pinned_plat.is_file():
            cand_plat = pinned_plat
        else:
            plat_candidates = sorted(sdk.glob("platforms/android-*/android.jar"))
            if plat_candidates:
                cand_plat = plat_candidates[-1]
        if cand_bt is not None and cand_plat is not None:
            sdk_chosen = sdk
            bt_dir = cand_bt
            plat_jar = cand_plat
            break

    if sdk_chosen is None or bt_dir is None or plat_jar is None:
        return None

    shizuku_dirs = [
        Path(os.environ["SHIZUKU_LIBS_DIR"]) if os.environ.get("SHIZUKU_LIBS_DIR") else None,
        Path("/tmp/shizuku-libs"),
        Path.home() / ".chaos-control" / "cache" / "shizuku-libs",
        sdk_chosen / "shizuku-libs",
    ]
    shizuku_chosen: Path | None = None
    req_jars = ("shizuku-api.jar", "shizuku-provider.jar", "shizuku-shared.jar", "shizuku-aidl.jar")
    for sdir in shizuku_dirs:
        if sdir is not None and sdir.is_dir() and all((sdir / j).is_file() for j in req_jars):
            shizuku_chosen = sdir.resolve()
            break

    if shizuku_chosen is None:
        return None

    return {
        "ANDROID_SDK_ROOT": str(sdk_chosen),
        "ANDROID_BUILD_TOOLS_DIR": str(bt_dir),
        "ANDROID_PLATFORM_JAR": str(plat_jar),
        "SHIZUKU_LIBS_DIR": str(shizuku_chosen),
    }


def _has_full_android_sdk() -> bool:
    return _discover_android_toolchain() is not None


REQUIRED_SEALED_DEX_DESCRIPTORS: tuple[str, ...] = (
    "Lorg/automatest/chaoscontrol/MainActivity;",
    "Lorg/automatest/chaoscontrol/AboutVersionFormatter;",
    "Lorg/automatest/chaoscontrol/SealedConfig;",
    "Lorg/automatest/chaoscontrol/SealedPairingDefaults;",
    "Lorg/automatest/chaoscontrol/ChaosEnvelopeVerifier;",
    "Lorg/automatest/chaoscontrol/ChaosRelayService;",
    "Lorg/automatest/chaoscontrol/ChaosBgUserService;",
    "Lorg/automatest/chaoscontrol/LiveScreenMirrorActivity;",
    "Lorg/automatest/chaoscontrol/PackageReplacedReceiver;",
)

FORBIDDEN_DEX_PLACEHOLDERS: tuple[str, ...] = (
    "REPLACE_WITH_OWNER_SUB_PBKDF2_SHA256",
    "REPLACE_WITH_OWNER_ECDSA_SPKI_B64",
    "REPLACE_WITH_RELAY_SPKI_PIN_SHA256",
    "REPLACE_WITH_RELAY_NEXT_SPKI_PIN_SHA256",
    "REPLACE_WITH_QUEUE_FOLDER_HASH",
    "BEGIN " + "PRIVATE KEY",
    "BEGIN EC " + "PRIVATE KEY",
)


def _detect_jdk_major() -> int:
    java_home = os.environ.get("JAVA_HOME", "")
    java_bin = "java"
    if java_home:
        cand = Path(java_home) / "bin" / ("java.exe" if os.name == "nt" else "java")
        if cand.is_absolute() and cand.is_file() and os.access(cand, os.X_OK):
            java_bin = str(cand)
    try:
        proc = subprocess.run([java_bin, "-version"], capture_output=True, text=True, check=False, timeout=15)
    except (OSError, subprocess.TimeoutExpired):
        return 0
    raw = (proc.stderr or "") + "\n" + (proc.stdout or "")
    for raw_ln in raw.splitlines():
        ln = raw_ln.strip()
        if not ln or re.match(r"^(?:NOTE:\s+)?Picked up\s+", ln, re.I):
            continue
        m = re.match(r'^(?:openjdk|java)(?:\s+version)?\s+"?(\d+)(?:\.(\d+))?', ln, re.I)
        if m:
            major = int(m.group(1))
            if major == 1 and m.group(2):
                major = int(m.group(2))
            return major
    return 0


def _read_uleb128(buf: bytes, offset: int) -> tuple[int, int]:
    result = 0
    shift = 0
    pos = offset
    limit = min(len(buf), offset + 5)
    while pos < limit:
        byte = buf[pos]
        pos += 1
        result |= (byte & 0x7F) << shift
        if (byte & 0x80) == 0:
            return result, pos
        shift += 7
    raise ValueError(f"Malformed ULEB128 in DEX string table at offset {offset}")


_MAX_DEX_BYTES = 32 * 1024 * 1024
_MAX_TOTAL_DEX_BYTES = 64 * 1024 * 1024
_MAX_DEX_STRING_IDS = 500_000
_PLACEHOLDER_TOKEN_RE = re.compile(r"REPLACE_WITH_[A-Z0-9_]+")


def _parse_dex_bytes(dex_bytes: bytes, *, dex_name: str = "classes.dex") -> tuple[set[str], list[str]]:
    """Parse DEX 035-041 header, string pool, type table, and class_defs using pure stdlib."""
    if len(dex_bytes) < 112:
        raise ValueError(f"{dex_name}: truncated DEX header ({len(dex_bytes)} bytes)")
    magic = dex_bytes[:8]
    if magic[:4] != b"dex\n" or magic[7:8] != b"\x00" or not magic[4:7].isdigit():
        raise ValueError(f"{dex_name}: invalid DEX magic {magic!r}")
    file_size, header_size, endian_tag = struct.unpack_from("<III", dex_bytes, 32)
    if header_size < 112 or file_size < header_size or endian_tag != 0x12345678 or file_size != len(dex_bytes):
        raise ValueError(
            f"{dex_name}: invalid DEX header metadata (file_size={file_size}, len={len(dex_bytes)}, header_size={header_size}, endian={hex(endian_tag)})"
        )
    string_ids_size, string_ids_off = struct.unpack_from("<II", dex_bytes, 56)
    type_ids_size, type_ids_off = struct.unpack_from("<II", dex_bytes, 64)
    class_defs_size, class_defs_off = struct.unpack_from("<II", dex_bytes, 96)

    if string_ids_size > _MAX_DEX_STRING_IDS:
        raise ValueError(f"{dex_name}: string_ids_size exceeds cap ({string_ids_size} > {_MAX_DEX_STRING_IDS})")
    if string_ids_off + string_ids_size * 4 > len(dex_bytes):
        raise ValueError(f"{dex_name}: string_ids table out of bounds")
    if type_ids_off + type_ids_size * 4 > len(dex_bytes):
        raise ValueError(f"{dex_name}: type_ids table out of bounds")
    if class_defs_off + class_defs_size * 32 > len(dex_bytes):
        raise ValueError(f"{dex_name}: class_defs table out of bounds")

    strings: list[str] = []
    leaks: list[str] = []
    for i in range(string_ids_size):
        (str_data_off,) = struct.unpack_from("<I", dex_bytes, string_ids_off + i * 4)
        if str_data_off >= len(dex_bytes):
            raise ValueError(f"{dex_name}: string_data_off out of bounds for string[{i}]")
        _, start = _read_uleb128(dex_bytes, str_data_off)
        end = dex_bytes.find(b"\x00", start)
        if end < 0:
            raise ValueError(f"{dex_name}: unterminated MUTF-8 string[{i}]")
        s_val = dex_bytes[start:end].decode("utf-8", errors="replace")
        strings.append(s_val)
        for bad in FORBIDDEN_DEX_PLACEHOLDERS:
            if bad in s_val and bad not in leaks:
                leaks.append(bad)
        for m_ph in _PLACEHOLDER_TOKEN_RE.findall(s_val):
            if m_ph not in leaks:
                leaks.append(m_ph)

    type_descriptors: list[str] = []
    for i in range(type_ids_size):
        (desc_idx,) = struct.unpack_from("<I", dex_bytes, type_ids_off + i * 4)
        if desc_idx >= len(strings):
            raise ValueError(f"{dex_name}: type_ids[{i}] descriptor index {desc_idx} out of bounds")
        type_descriptors.append(strings[desc_idx])

    defined_classes: set[str] = set()
    for i in range(class_defs_size):
        (class_idx,) = struct.unpack_from("<I", dex_bytes, class_defs_off + i * 32)
        if class_idx >= len(type_descriptors):
            raise ValueError(f"{dex_name}: class_defs[{i}] class_idx {class_idx} out of bounds")
        defined_classes.add(type_descriptors[class_idx])

    return defined_classes, leaks


def inspect_apk_dex(
    apk_path: Path,
    *,
    required_descriptors: tuple[str, ...] = REQUIRED_SEALED_DEX_DESCRIPTORS,
) -> dict[str, Any]:
    """Inspect all classes*.dex entries in an APK via a single O_NOFOLLOW fd, asserting descriptors, ZIP_STORED, bounded reads, no duplicates, and zero placeholders."""
    apk_p = Path(apk_path).expanduser()
    if apk_p.is_symlink():
        raise ValueError(f"Refusing symlink APK: {apk_p}")
    o_flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    try:
        fd = os.open(apk_p, o_flags)
    except OSError as exc:
        raise ValueError(f"Refusing unreadable, symlink, or missing APK: {apk_p}") from exc
    dex_files: list[str] = []
    seen_dex: set[str] = set()
    all_classes: set[str] = set()
    leaks: list[str] = []
    total_dex_bytes = 0
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"Refusing non-regular APK: {apk_p}")
        with os.fdopen(fd, "rb", closefd=False) as apk_fh, zipfile.ZipFile(apk_fh, "r") as zf:
            names = set(zf.namelist())
            if "AndroidManifest.xml" not in names:
                raise ValueError(f"APK missing AndroidManifest.xml: {apk_p}")
            for info in sorted(zf.infolist(), key=lambda x: x.filename):
                if re.fullmatch(r"classes\d*\.dex", info.filename):
                    if info.filename in seen_dex:
                        raise ValueError(f"Duplicate DEX entry rejected in APK: {info.filename}")
                    seen_dex.add(info.filename)
                    if info.compress_type != zipfile.ZIP_STORED:
                        raise ValueError(
                            f"APK {info.filename} must be ZIP_STORED (uncompressed), got compress_type={info.compress_type}"
                        )
                    if info.file_size > _MAX_DEX_BYTES:
                        raise ValueError(f"APK {info.filename} exceeds max DEX cap ({info.file_size} > {_MAX_DEX_BYTES})")
                    chunks: list[bytes] = []
                    read_len = 0
                    with zf.open(info, "r") as dfh:
                        while True:
                            chunk = dfh.read(65536)
                            if not chunk:
                                break
                            read_len += len(chunk)
                            total_dex_bytes += len(chunk)
                            if read_len > _MAX_DEX_BYTES or total_dex_bytes > _MAX_TOTAL_DEX_BYTES:
                                raise ValueError(f"APK {info.filename} exceeded DEX read size cap")
                            chunks.append(chunk)
                    dex_files.append(info.filename)
                    classes_i, leaks_i = _parse_dex_bytes(b"".join(chunks), dex_name=info.filename)
                    all_classes.update(classes_i)
                    for lk in leaks_i:
                        if lk not in leaks:
                            leaks.append(lk)
    finally:
        os.close(fd)
    if not dex_files:
        raise ValueError(f"APK contains zero classes*.dex entries: {apk_p}")
    missing = [desc for desc in required_descriptors if desc not in all_classes]
    if missing:
        raise RuntimeError(f"APK DEX missing required ChaosControl class descriptors: {missing}")
    if leaks:
        raise RuntimeError(f"APK DEX contains forbidden unsealed placeholder or secret strings: {leaks}")
    return {
        "dex_files": dex_files,
        "class_count": len(all_classes),
        "verified_descriptors": list(required_descriptors),
        "placeholder_leaks": [],
    }


def _resolve_expected_apk_calver() -> tuple[str | None, int | None]:
    """Resolve expected CalVer (versionName, versionCode) for post-seal APK verification."""
    from core import version_resolver  # noqa: PLC0415

    override_ver = os.environ.get("CHAOS_CONTROL_DERIVED_VERSION", "").strip().removeprefix("v")
    if override_ver:
        version_resolver.parse_commit_version(override_ver)
        return override_ver, version_resolver.version_to_android_code(override_ver)
    if (REPO_ROOT / ".git").exists():
        meta = version_resolver.derive_from_git(REPO_ROOT)
        return str(meta["version"]), int(meta["android_version_code"])
    return APP_VERSION, APP_VERSION_CODE


def _resolve_android_tool(tool_name: str, explicit_bin: str | None = None) -> str:
    if explicit_bin:
        cand = Path(explicit_bin).expanduser()
        if not cand.is_file() or not os.access(cand, os.X_OK):
            raise FileNotFoundError(f"Requested {tool_name} binary not executable: {cand}")
        return str(cand)
    toolchain = _discover_android_toolchain()
    if toolchain is not None:
        bt_cand = Path(toolchain["ANDROID_BUILD_TOOLS_DIR"]) / tool_name
        if bt_cand.is_file() and os.access(bt_cand, os.X_OK):
            return str(bt_cand)
    on_path = shutil.which(tool_name)
    if on_path:
        return on_path
    raise FileNotFoundError(f"Required Android build tool not found: {tool_name}")


def verify_sealed_apk(
    apk_path: Path,
    *,
    apksigner_bin: str | None = None,
    aapt2_bin: str | None = None,
    expected_version_name: str | None = None,
    expected_version_code: int | None = None,
    required_descriptors: tuple[str, ...] = REQUIRED_SEALED_DEX_DESCRIPTORS,
) -> dict[str, Any]:
    """Fail-closed sealed APK verifier: apksigner --min-sdk-version 24 + DEX descriptors + CalVer badging."""
    raw_apk = Path(apk_path).expanduser()
    if raw_apk.is_symlink() or not raw_apk.is_file():
        raise ValueError(f"Refusing symlink, non-regular, or missing APK: {raw_apk}")
    apk_p = raw_apk.resolve()

    signer = _resolve_android_tool("apksigner", apksigner_bin)
    jvm_args = ["-J-enable-native-access=ALL-UNNAMED"] if _detect_jdk_major() >= 24 else []
    verify_env = {k: v for k, v in os.environ.items() if k not in ("SIGNING_KS_PASS", "CHAOS_KS_PASS")}
    proc = subprocess.run(
        [signer, *jvm_args, "verify", "--verbose", "--min-sdk-version", "24", str(apk_p)],
        env=verify_env,
        capture_output=True,
        text=True,
        check=False,
        timeout=60,
    )
    combined_out = (proc.stdout or "") + "\n" + (proc.stderr or "")
    if proc.returncode != 0:
        raise RuntimeError(f"apksigner verify --min-sdk-version 24 failed (rc={proc.returncode}): {combined_out.strip()}")
    v2_ok = "Verified using v2 scheme (APK Signature Scheme v2): true" in combined_out
    v3_ok = "Verified using v3 scheme (APK Signature Scheme v3): true" in combined_out
    if not (v2_ok and v3_ok):
        raise RuntimeError(f"apksigner verify did not confirm both v2 and v3 signing schemes: {combined_out.strip()}")

    dex_info = inspect_apk_dex(apk_p, required_descriptors=required_descriptors)

    version_name = ""
    version_code = 0
    try:
        aapt2 = _resolve_android_tool("aapt2", aapt2_bin)
    except FileNotFoundError:
        aapt2 = ""
    if aapt2:
        bp = subprocess.run(
            [aapt2, "dump", "badging", str(apk_p)],
            capture_output=True,
            text=True,
            check=False,
            timeout=30,
        )
        if bp.returncode != 0:
            raise RuntimeError(f"aapt2 dump badging failed: {(bp.stderr or bp.stdout).strip()}")
        m_vn = re.search(r"versionName='([^']+)'", bp.stdout)
        m_vc = re.search(r"versionCode='(\d+)'", bp.stdout)
        version_name = m_vn.group(1) if m_vn else ""
        version_code = int(m_vc.group(1)) if m_vc else 0
        if expected_version_name and version_name != expected_version_name:
            raise RuntimeError(f"APK versionName drift: got {version_name!r}, expected {expected_version_name!r}")
        if expected_version_code is not None and version_code != expected_version_code:
            raise RuntimeError(f"APK versionCode drift: got {version_code}, expected {expected_version_code}")
    elif expected_version_name or expected_version_code is not None:
        raise FileNotFoundError("aapt2 is required to verify expected APK versionName/versionCode")

    return {
        "ok": True,
        "apk_path": str(apk_p),
        "apk_sha256": _sha256_file(apk_p),
        "apksigner_min_sdk": 24,
        "signature_schemes": ["v2", "v3"],
        "version_name": version_name,
        "version_code": version_code,
        **dex_info,
    }


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while True:
            chunk = f.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def _emit_nickname_notice_if_ascii(raw_target: str) -> None:
    stripped = (raw_target or "").strip()
    if not stripped:
        return
    lowered = stripped.lower()
    if NICKNAME_RE.fullmatch(lowered) and lowered != stripped:
        print(f"Notice: Normalized device nickname '{stripped}' -> '{lowered}'", file=sys.stderr)


def _derive_relay_urls(raw_relay_url: str, explicit_ws_url: str) -> tuple[str, str]:
    clean_ws = (explicit_ws_url or "").strip()
    clean_http = (raw_relay_url or "").strip().rstrip("/")
    if not clean_http and not clean_ws:
        raise SystemExit(
            "Missing relay URL: pass --relay-url (or CHAOS_RELAY_URL) or --relay-ws-url."
        )
    if clean_ws:
        parsed_ws = urllib.parse.urlsplit(clean_ws)
        ws_scheme = parsed_ws.scheme.lower()
        if (
            ws_scheme not in ("ws", "wss")
            or not parsed_ws.hostname
            or parsed_ws.username is not None
            or parsed_ws.password is not None
        ):
            raise SystemExit(
                f"Invalid --relay-ws-url {clean_ws!r}; expected ws:// or wss:// URL with host and no userinfo."
            )
    if clean_http:
        parsed_http = urllib.parse.urlsplit(clean_http)
        relay_http_url = clean_http
    else:
        parsed_ws = urllib.parse.urlsplit(clean_ws)
        http_scheme = "https" if parsed_ws.scheme.lower() == "wss" else "http"
        base_path = parsed_ws.path.rstrip("/")
        if base_path.endswith("/ws"):
            base_path = base_path[:-3]
        relay_http_url = urllib.parse.urlunsplit((http_scheme, parsed_ws.netloc, base_path, "", "")).rstrip("/")
        parsed_http = urllib.parse.urlsplit(relay_http_url)
    if clean_ws:
        relay_ws_url = clean_ws
    elif parsed_http.scheme.lower() in ("https", "http") and parsed_http.hostname:
        ws_scheme = "wss" if parsed_http.scheme.lower() == "https" else "ws"
        ws_path = parsed_http.path.rstrip("/")
        if not ws_path.endswith("/ws"):
            ws_path = ws_path + "/ws"
        relay_ws_url = urllib.parse.urlunsplit((ws_scheme, parsed_http.netloc, ws_path, "", ""))
    else:
        relay_ws_url = relay_http_url
    return relay_http_url, relay_ws_url


def _resolve_relay_secret_hex(secrets_dir: Path, relay_secret_env_name: str) -> str:
    relay_sec_file = secrets_dir / "relay_hmac_secret.hex"
    env_name = (relay_secret_env_name or "").strip()
    if env_name:
        env_secret_val = os.environ.get(env_name, "").strip()
        if len(env_secret_val) < 32:
            raise RuntimeError(
                f"Environment variable '{env_name}' must hold a >=32-char relay HMAC secret"
            )
        _write_0600(relay_sec_file, env_secret_val + "\n")
        return env_secret_val
    if os.path.lexists(relay_sec_file):
        return _read_text_and_chmod_0600(
            relay_sec_file, limit=4_096, label="relay HMAC secret"
        ).strip()
    relay_secret_hex = secrets.token_hex(32)
    _write_0600(relay_sec_file, relay_secret_hex + "\n")
    return relay_secret_hex


def _load_device_vault(
    vault: dict[str, Any],
    secrets_dir: Path,
    device_entry: dict[str, Any] | None,
) -> dict[str, Any]:
    """Return a device-scoped vault using per-device E2EE master key when enrolled with an isolated vault."""
    if not isinstance(device_entry, dict) or str(device_entry.get("slot") or "").strip().lower() != "mobile":
        return vault
    nick = str(device_entry.get("nickname") or "").strip().lower()
    if not nick or not NICKNAME_RE.fullmatch(nick):
        return vault
    per_dev_path = secrets_dir / f"mobile_pairing_vault_{nick}.json"
    if os.path.islink(per_dev_path):
        raise cc.ChaosSecurityError(
            "SYMLINK_REJECTED",
            f"Refusing symlinked per-device pairing vault for '{nick}'",
        )
    if not os.path.lexists(per_dev_path):
        return vault
    doc = _read_strict_json_safe(per_dev_path, limit=65_536, label=f"mobile pairing vault ({nick})")
    if not isinstance(doc, dict):
        return vault
    expected_spki = str(device_entry.get("spki_sha256") or "").strip().lower()
    vault_spki = str(doc.get("device_spki_sha256") or "").strip().lower()
    if expected_spki and vault_spki and not hmac.compare_digest(expected_spki.encode("ascii"), vault_spki.encode("ascii")):
        raise cc.ChaosSecurityError(
            "TARGET_DEVICE_MISMATCH",
            f"Per-device vault SPKI mismatch for '{nick}'",
        )
    e2ee_hex = str(doc.get("e2ee_master_key_hex") or "").strip().lower()
    if not HEX64_RE.fullmatch(e2ee_hex):
        raise cc.ChaosSecurityError(
            "KEY_INVALID",
            f"Per-device vault for '{nick}' missing valid 64-hex e2ee_master_key_hex",
        )
    scoped = dict(vault)
    scoped["e2ee_master_key_hex"] = e2ee_hex
    scoped["e2ee_master_key"] = bytes.fromhex(e2ee_hex)
    return scoped


def _generate_distinct_e2ee_key_hex(primary_hex: str) -> str:
    clean_primary = (primary_hex or "").strip().lower()
    while True:
        cand = secrets.token_hex(32)
        if cand != clean_primary:
            return cand


def _is_quick_tunnel_url(raw_url: str) -> bool:
    clean = (raw_url or "").strip()
    if not clean:
        return False
    try:
        host = (urllib.parse.urlsplit(clean).hostname or "").strip().lower().rstrip(".")
    except ValueError:
        return False
    return bool(host) and host.endswith(_QUICK_TUNNEL_HOST_SUFFIX)


def _strip_host_trailing_dot(raw_url: str) -> str:
    clean = (raw_url or "").strip()
    if not clean:
        return ""
    try:
        parsed = urllib.parse.urlsplit(clean)
        if parsed.username is not None or parsed.password is not None:
            return clean
        host = (parsed.hostname or "").strip().lower().rstrip(".")
        if not host:
            return clean
        port = parsed.port
        scheme = parsed.scheme.lower()
        is_default_port = (
            (scheme in ("https", "wss") and port == 443)
            or (scheme in ("http", "ws") and port == 80)
        )
        fmt_host = f"[{host}]" if ":" in host else host
        netloc = fmt_host if (port is None or is_default_port) else f"{fmt_host}:{port}"
        return urllib.parse.urlunsplit((scheme, netloc, parsed.path, parsed.query, parsed.fragment))
    except ValueError:
        return clean


def _derive_optional_url_pair(raw_http_url: str, raw_ws_url: str) -> tuple[str, str]:
    clean_http = _strip_host_trailing_dot((raw_http_url or "").strip().rstrip("/")).rstrip("/")
    clean_ws = _strip_host_trailing_dot((raw_ws_url or "").strip())
    if not clean_http and not clean_ws:
        return "", ""
    h_url, w_url = _derive_relay_urls(clean_http, clean_ws)
    return _strip_host_trailing_dot(h_url).rstrip("/"), _strip_host_trailing_dot(w_url)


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


def _read_optional_json_dict(path: Path, *, label: str) -> dict[str, Any]:
    if not os.path.lexists(path):
        return {}
    try:
        raw = _check_private_signing_file(path, max_bytes=65_536, label=label)
        doc = parse_json_strict_bytes(raw)
        return doc if isinstance(doc, dict) else {}
    except (FileNotFoundError, PermissionError, OSError, ValueError):
        return {}


def _pick_url_pair_from_sources(
    sources: tuple[dict[str, Any], ...],
    http_key: str,
    ws_key: str,
) -> tuple[str, str]:
    """Read (http_url, ws_url) atomically from the first config source that defines either key."""
    for doc in sources:
        if not doc:
            continue
        h_val = str(doc.get(http_key) or "").strip()
        w_val = str(doc.get(ws_key) or "").strip()
        if h_val or w_val:
            return h_val, w_val
    return "", ""


def _resolve_sealed_transport_urls(
    secrets_dir: Path,
    *,
    relay_url: str = "",
    relay_ws_url: str = "",
    tunnel_url: str = "",
    tunnel_ws_url: str = "",
    lan_ws_url: str = "",
    inherit_from_primary: bool = True,
) -> dict[str, str]:
    """Resolve relay, tunnel, and LAN URLs cleanly without misclassifying tunnels as KIND_RELAY."""
    desk_doc = (
        _read_optional_json_dict(
            secrets_dir / "desktop_relay_config.json",
            label="desktop relay config",
        )
        if inherit_from_primary
        else {}
    )
    primary_doc = (
        _read_optional_json_dict(
            secrets_dir / "mobile_pairing_vault_v2.json",
            label="primary mobile pairing vault",
        )
        if inherit_from_primary
        else {}
    )

    t_http_in = (tunnel_url or "").strip()
    t_ws_in = (tunnel_ws_url or "").strip()
    tunnel_explicit = bool(t_http_in or t_ws_in)
    if not tunnel_explicit and inherit_from_primary:
        t_http_in, t_ws_in = _pick_url_pair_from_sources(
            (desk_doc, primary_doc), "tunnel_http_url", "tunnel_ws_url"
        )
    eff_tunnel_http, eff_tunnel_ws = _derive_optional_url_pair(t_http_in, t_ws_in)

    l_http_in = ""
    l_ws_in = (lan_ws_url or "").strip()
    if not l_ws_in and inherit_from_primary:
        l_http_in, l_ws_in = _pick_url_pair_from_sources(
            (desk_doc, primary_doc), "lan_http_url", "lan_ws_url"
        )
    eff_lan_http, eff_lan_ws = _derive_optional_url_pair(l_http_in, l_ws_in)

    r_http_in = (relay_url or "").strip()
    r_ws_in = (relay_ws_url or "").strip()
    relay_explicit = bool(r_http_in or r_ws_in)
    if not relay_explicit and inherit_from_primary:
        r_http_in, r_ws_in = _pick_url_pair_from_sources(
            (primary_doc, desk_doc), "relay_http_url", "relay_ws_url"
        )
    eff_relay_http, eff_relay_ws = _derive_optional_url_pair(r_http_in, r_ws_in)

    # Never classify a Cloudflare Quick Tunnel (or duplicate tunnel endpoint) as KIND_RELAY.
    if _is_quick_tunnel_url(eff_relay_ws) or _is_quick_tunnel_url(eff_relay_http):
        if not tunnel_explicit and (relay_explicit or not eff_tunnel_ws):
            eff_tunnel_http, eff_tunnel_ws = eff_relay_http, eff_relay_ws
        eff_relay_http, eff_relay_ws = "", ""
    elif eff_tunnel_ws and eff_relay_ws and (
        _normalize_url_for_compare(eff_relay_ws) == _normalize_url_for_compare(eff_tunnel_ws)
        or (
            eff_tunnel_http
            and eff_relay_http
            and _normalize_url_for_compare(eff_relay_http) == _normalize_url_for_compare(eff_tunnel_http)
        )
    ):
        eff_relay_http, eff_relay_ws = "", ""

    if not eff_relay_ws and not eff_tunnel_ws and not eff_lan_ws:
        raise SystemExit(
            "Missing relay or tunnel URL: pass --relay-url (or CHAOS_RELAY_URL), --relay-ws-url, --tunnel-url, or --tunnel-ws-url."
        )

    return {
        "relay_http_url": eff_relay_http,
        "relay_ws_url": eff_relay_ws,
        "tunnel_http_url": eff_tunnel_http,
        "tunnel_ws_url": eff_tunnel_ws,
        "lan_http_url": eff_lan_http,
        "lan_ws_url": eff_lan_ws,
    }


def _encode_initial_sealed_ccb1_beacon(
    *,
    e2ee_key_hex: str,
    owner_hash: str,
    device_nickname: str,
    transports: dict[str, str],
) -> str:
    """Encode an initial device-isolated CCB1. beacon (seq=0) under this device's own E2EE key."""
    from core.multi_transport_failover import (
        CCB1_DEFAULT_TUNNEL_TTL_MS,
        build_transport_candidates_from_urls,
        encode_ccb1_beacon,
    )

    cands = build_transport_candidates_from_urls(
        lan_http_url=transports.get("lan_http_url", ""),
        lan_ws_url=transports.get("lan_ws_url", ""),
        tunnel_http_url=transports.get("tunnel_http_url", ""),
        tunnel_ws_url=transports.get("tunnel_ws_url", ""),
        relay_http_url=transports.get("relay_http_url", ""),
        relay_ws_url=transports.get("relay_ws_url", ""),
    )
    if not cands:
        return ""
    return encode_ccb1_beacon(
        e2ee_master_key=bytes.fromhex(e2ee_key_hex),
        owner_hash=owner_hash,
        device_nickname=device_nickname,
        transports=cands,
        ttl_ms=CCB1_DEFAULT_TUNNEL_TTL_MS,
        seq=0,
    )


def _seal_secondary_mobile_device(
    *,
    secrets_dir: Path,
    owner_email: str,
    raw_nickname: str,
    platform: str = "android",
    aliases: list[str] | None = None,
    subslot_device_id: str | None = None,
    device_spki_b64: str = "",
    relay_url: str = "",
    relay_ws_url: str = "",
    tunnel_url: str = "",
    tunnel_ws_url: str = "",
    lan_ws_url: str = "",
    ccb1_beacon: str = "",
    ccb1_auto_fetch_enabled: bool = True,
    relay_secret_env: str = "",
    relay_spki_pin: str = "",
    relay_next_spki_pin: str = "",
    drive_queue_id: str = "",
    existing_p12: str = "",
    keystore_alias: str = "",
    output_path: Path | None = None,
    verify_only: bool = False,
    bundle_sealed_source: bool = False,
    rotate: bool = False,
    reuse_device_key: bool = False,
) -> dict[str, Any]:
    """Enroll and seal an isolated secondary named mobile device without touching primary `slots['mobile']`."""
    if reuse_device_key and rotate:
        raise cc.ChaosSecurityError(
            "CONFLICTING_FLAGS",
            "--reuse-device-key and --rotate are mutually exclusive",
        )
    secrets_dir.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    secrets_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    os.chmod(secrets_dir, 0o700)

    clean_nick, notice = normalize_nickname_with_notice(raw_nickname)
    if notice:
        print(f"Notice: {notice}")
    if clean_nick in VALID_SLOTS:
        raise cc.ChaosSecurityError(
            "NICKNAME_RESERVED",
            f"Secondary mobile nickname '{clean_nick}' is reserved for canonical slot names {VALID_SLOTS}",
        )

    vault = cc.generate_owner_vault(secrets_dir, owner_identifier=owner_email or "owner@example.com")
    registry = DeviceRegistry(vault)

    transports = _resolve_sealed_transport_urls(
        secrets_dir,
        relay_url=relay_url,
        relay_ws_url=relay_ws_url,
        tunnel_url=tunnel_url,
        tunnel_ws_url=tunnel_ws_url,
        lan_ws_url=lan_ws_url,
        inherit_from_primary=True,
    )
    eff_relay_http = transports["relay_http_url"]
    eff_relay_ws = transports["relay_ws_url"]
    eff_tunnel_http = transports["tunnel_http_url"]
    eff_tunnel_ws = transports["tunnel_ws_url"]
    eff_lan_http = transports["lan_http_url"]
    eff_lan_ws = transports["lan_ws_url"]
    relay_secret_hex = _resolve_relay_secret_hex(secrets_dir, relay_secret_env)

    # Enforce uniqueness against primary slots & other named devices without touching slots["mobile"]
    per_device_vault_path = secrets_dir / f"mobile_pairing_vault_{clean_nick}.json"
    if reuse_device_key:
        entry = registry.verify_reusable_named_device(
            slot="mobile",
            nickname=clean_nick,
            platform=platform,
        )
        eff_spki_b64 = str(entry["device_spki_b64"]).strip()
        device_spki_sha = str(entry["spki_sha256"]).strip().lower()
        if (device_spki_b64 or "").strip():
            _, supplied_sha = registry._validate_spki_and_sha(device_spki_b64.strip())
            if supplied_sha != device_spki_sha:
                raise cc.ChaosSecurityError(
                    "SPKI_MISMATCH",
                    "--device-spki-b64 does not match the active enrolled SPKI under --reuse-device-key",
                )
        dev_priv_pem = None
        fresh_e2ee_hex = ""
        eff_ccb1_beacon = (ccb1_beacon or "").strip()
        eff_ccb1_seq = 0
        if per_device_vault_path.is_symlink():
            raise cc.ChaosSecurityError(
                "SYMLINK_FORBIDDEN",
                f"Refusing symlink per-device pairing vault under --reuse-device-key: {per_device_vault_path}",
            )
        if per_device_vault_path.exists():
            try:
                prev_doc = _read_strict_json_safe(
                    per_device_vault_path, limit=65_536, label="existing secondary mobile pairing vault"
                )
            except Exception as exc:
                raise cc.ChaosSecurityError(
                    "VAULT_UNREADABLE",
                    f"Existing pairing vault {per_device_vault_path.name} is unreadable or corrupt under --reuse-device-key: {exc}",
                ) from exc
            if (
                not isinstance(prev_doc, dict)
                or prev_doc.get("owner_hash") != vault["owner_hash"]
                or prev_doc.get("device_nickname") != clean_nick
                or str(prev_doc.get("device_spki_sha256") or "").strip().lower() != device_spki_sha
            ):
                raise cc.ChaosSecurityError(
                    "VAULT_IDENTITY_MISMATCH",
                    f"Existing pairing vault {per_device_vault_path.name} does not match active enrolled identity for '{clean_nick}'",
                )
            cand_e2ee = str(prev_doc.get("e2ee_master_key_hex") or "").strip().lower()
            if len(cand_e2ee) != 64 or not all(c in "0123456789abcdef" for c in cand_e2ee):
                raise cc.ChaosSecurityError(
                    "VAULT_E2EE_KEY_INVALID",
                    f"Existing pairing vault {per_device_vault_path.name} has invalid e2ee_master_key_hex under --reuse-device-key",
                )
            fresh_e2ee_hex = cand_e2ee
            if (
                not eff_ccb1_beacon
                and isinstance(prev_doc.get("ccb1_beacon"), str)
                and prev_doc["ccb1_beacon"].startswith("CCB1.")
                and prev_doc.get("relay_http_url", "") == eff_relay_http
                and prev_doc.get("relay_ws_url", "") == eff_relay_ws
                and prev_doc.get("tunnel_http_url", "") == eff_tunnel_http
                and prev_doc.get("tunnel_ws_url", "") == eff_tunnel_ws
                and prev_doc.get("lan_http_url", "") == eff_lan_http
                and prev_doc.get("lan_ws_url", "") == eff_lan_ws
            ):
                eff_ccb1_beacon = prev_doc["ccb1_beacon"]
                raw_seq = prev_doc.get("ccb1_seq", 0)
                if isinstance(raw_seq, int) and not isinstance(raw_seq, bool) and raw_seq >= 0:
                    eff_ccb1_seq = raw_seq
        if not fresh_e2ee_hex:
            fresh_e2ee_hex = _generate_distinct_e2ee_key_hex(str(vault.get("e2ee_master_key_hex") or ""))
    else:
        eff_ccb1_seq = 0
        # Generate fresh per-device P-256 hardware keypair (or verify caller-supplied SPKI)
        if (device_spki_b64 or "").strip():
            eff_spki_b64 = device_spki_b64.strip()
            dev_priv_pem = None
        else:
            dev_priv_pem, dev_spki_der = cc.generate_p256_keypair()
            eff_spki_b64 = base64.b64encode(dev_spki_der).decode("ascii")

        entry = registry.register_named_device(
            slot="mobile",
            nickname=clean_nick,
            platform=platform,
            device_spki_b64=eff_spki_b64,
            subslot_device_id=subslot_device_id or clean_nick,
            aliases=aliases,
            rotate=rotate,
        )
        device_spki_sha = str(entry["spki_sha256"]).strip().lower()
        if dev_priv_pem is not None:
            _write_0600(secrets_dir / f"device_ecdh_key_{clean_nick}.pem", dev_priv_pem)
            _write_0600(secrets_dir / f"device_ecdh_pub_{clean_nick}.spki.b64", eff_spki_b64 + "\n")

        fresh_e2ee_hex = _generate_distinct_e2ee_key_hex(str(vault.get("e2ee_master_key_hex") or ""))
        eff_ccb1_beacon = (ccb1_beacon or "").strip()

    if not eff_ccb1_beacon and (eff_tunnel_ws or eff_lan_ws or eff_relay_ws):
        eff_ccb1_beacon = _encode_initial_sealed_ccb1_beacon(
            e2ee_key_hex=fresh_e2ee_hex,
            owner_hash=vault["owner_hash"],
            device_nickname=clean_nick,
            transports=transports,
        )

    per_device_vault: dict[str, Any] = {
        "schema": "chaos-control-pairing-vault/v3",
        "relay_http_url": eff_relay_http,
        "relay_ws_url": eff_relay_ws,
        "relay_secret_hex": relay_secret_hex,
        "e2ee_master_key_hex": fresh_e2ee_hex,
        "owner_pub_spki_b64": vault["owner_pub_spki_b64"],
        "owner_spki_sha256": vault["kid"],
        "owner_hash": vault["owner_hash"],
        "device_nickname": clean_nick,
        "subslot_device_id": entry["subslot_device_id"],
        "device_spki_sha256": device_spki_sha,
        "allow_main_display_default": False,
    }
    if eff_tunnel_http:
        per_device_vault["tunnel_http_url"] = eff_tunnel_http
    if eff_tunnel_ws:
        per_device_vault["tunnel_ws_url"] = eff_tunnel_ws
    if eff_lan_http:
        per_device_vault["lan_http_url"] = eff_lan_http
    if eff_lan_ws:
        per_device_vault["lan_ws_url"] = eff_lan_ws
    if eff_ccb1_beacon:
        per_device_vault["ccb1_beacon"] = eff_ccb1_beacon
        per_device_vault["ccb1_seq"] = eff_ccb1_seq
    _write_0600(per_device_vault_path, json.dumps(per_device_vault, indent=2, sort_keys=True) + "\n")

    relay_pin, relay_next_pin = _resolve_relay_spki_pins(secrets_dir, relay_spki_pin, relay_next_spki_pin)
    queue_raw = (drive_queue_id or "").strip() or "local-direct-queue"
    queue_folder_hash = hashlib.sha256(
        f"ChaosControl-QueueLock-v2|{vault['owner_hash']}|{queue_raw}|{clean_nick}".encode("utf-8")
    ).hexdigest()

    sealed_java_code = render_sealed_config_java(
        owner_hash=vault["owner_hash"],
        owner_spki_b64=vault["owner_pub_spki_b64"],
        relay_spki_pin=relay_pin,
        relay_next_spki_pin=relay_next_pin,
        queue_folder_hash=queue_folder_hash,
        device_nickname=clean_nick,
    )
    sealed_defaults_code = render_sealed_pairing_defaults_java(
        ws_url=eff_relay_ws,
        secret_hex=relay_secret_hex,
        e2ee_key_hex=fresh_e2ee_hex,
        device_nickname=clean_nick,
        device_spki_sha256=device_spki_sha,
        tunnel_ws_url=eff_tunnel_ws,
        lan_ws_url=eff_lan_ws,
        ccb1_beacon=eff_ccb1_beacon,
        ccb1_auto_fetch_enabled=ccb1_auto_fetch_enabled,
    )
    for label, txt in (("SealedConfig.java", sealed_java_code), ("SealedPairingDefaults.java", sealed_defaults_code)):
        if re.search(r"REPLACE_WITH_[A-Z0-9_]+", txt):
            raise RuntimeError(f"Unsealed placeholder leaked into {label}")
        if ("BEGIN " + "PRIVATE KEY") in txt or ("BEGIN EC " + "PRIVATE KEY") in txt:
            raise RuntimeError(f"Private key material leaked into {label}")

    default_out = Path(f"dist/chaos-control-v{APP_VERSION}-{clean_nick}.apk")
    target_apk = (output_path or default_out).expanduser().resolve()
    out_dir = target_apk.parent
    out_dir.mkdir(parents=True, exist_ok=True)

    emitted_artifacts: list[Path] = []
    built_signed_apk = False
    javac_verified = False

    manifest_doc = {
        "schema": "chaos-secondary-mobile-seal/v1",
        "version": APP_VERSION,
        "device_nickname": clean_nick,
        "subslot_device_id": entry["subslot_device_id"],
        "slot": "mobile",
        "platform": platform,
        "device_spki_sha256": device_spki_sha,
        "owner_kid": vault["kid"],
        "owner_hash": vault["owner_hash"],
        "queue_subpath": entry["queue_subpath"],
        "results_subpath": entry["results_subpath"],
        "relay_ws_url": eff_relay_ws,
        "relay_http_url": eff_relay_http,
        "has_tunnel_ws_url": bool(eff_tunnel_ws),
        "has_lan_ws_url": bool(eff_lan_ws),
        "has_ccb1_beacon": bool(eff_ccb1_beacon),
        "relay_spki_pin_sha256": relay_pin,
        "relay_next_spki_pin_sha256": relay_next_pin,
        "pairing_vault_path": str(per_device_vault_path),
        "verify_only": bool(verify_only),
    }
    manifest_path = out_dir / f"sealed-mobile-{clean_nick}.json"
    _write_0600(manifest_path, json.dumps(manifest_doc, indent=2, sort_keys=True) + "\n")
    emitted_artifacts.append(manifest_path)

    toolchain = None if verify_only else _discover_android_toolchain()
    can_build_apk = toolchain is not None and not verify_only and not bundle_sealed_source

    if not verify_only:
        ks_path, ks_pass, ks_alias = _resolve_signing_keystore(
            secrets_dir,
            existing_p12=existing_p12,
            keystore_alias=keystore_alias,
        )
        with tempfile.TemporaryDirectory(prefix=f"chaos_sealed_{clean_nick}_") as scratch_td:
            scratch_root = Path(scratch_td)
            os.chmod(scratch_root, 0o700)
            scratch_android = scratch_root / "android-app"
            shutil.copytree(REPO_ROOT / "android-app", scratch_android)
            scratch_core = scratch_root / "core"
            scratch_core.mkdir(parents=True, exist_ok=True)
            shutil.copy2(REPO_ROOT / "core" / "version.py", scratch_core / "version.py")
            for extra_py in ("version_resolver.py", "safe_fs.py"):
                src_py = REPO_ROOT / "core" / extra_py
                if src_py.is_file() and not src_py.is_symlink():
                    shutil.copy2(src_py, scratch_core / extra_py)
            pkg_target_dir = (
                scratch_android
                / "src"
                / "main"
                / "java"
                / "org"
                / "automatest"
                / "chaoscontrol"
            )
            (pkg_target_dir / "SealedConfig.java").write_text(sealed_java_code, encoding="utf-8")
            (pkg_target_dir / "SealedPairingDefaults.java").write_text(sealed_defaults_code, encoding="utf-8")
            for jf in scratch_android.rglob("*.java"):
                txt = _read_text_safe(jf, limit=1_048_576, label="generated Java file")
                if re.search(r"REPLACE_WITH_[A-Z0-9_]+", txt):
                    raise RuntimeError(f"Unsealed placeholder leaked into scratch build file {jf.name}")
                if ("BEGIN " + "PRIVATE KEY") in txt or ("BEGIN EC " + "PRIVATE KEY") in txt:
                    raise RuntimeError(f"Private key material leaked into scratch build file {jf.name}")
            javac_verified = _verify_javac_sealed_admission(scratch_android)
            if can_build_apk:
                assert toolchain is not None
                env = dict(os.environ)
                env.update(toolchain)
                env["SIGNING_P12_PATH"] = str(ks_path)
                env["SIGNING_KS_PASS"] = ks_pass
                if ks_alias:
                    env["SIGNING_KS_ALIAS"] = ks_alias
                else:
                    env.pop("SIGNING_KS_ALIAS", None)
                env["OUTPUT_APK_PATH"] = str(target_apk)
                env["CHAOS_CONTROL_REPO_ROOT"] = str(REPO_ROOT)
                env["CHAOS_SEALED_BY_INIT_AND_SEAL"] = "1"
                subprocess.run(
                    ["bash", str(scratch_android / "build-apk.sh")],
                    cwd=str(scratch_android),
                    env=env,
                    check=True,
                )
                expected_vn, expected_vc = _resolve_expected_apk_calver()
                verify_sealed_apk(
                    target_apk,
                    apksigner_bin=str(Path(toolchain["ANDROID_BUILD_TOOLS_DIR"]) / "apksigner")
                    if (Path(toolchain["ANDROID_BUILD_TOOLS_DIR"]) / "apksigner").is_file()
                    else None,
                    aapt2_bin=str(Path(toolchain["ANDROID_BUILD_TOOLS_DIR"]) / "aapt2")
                    if (Path(toolchain["ANDROID_BUILD_TOOLS_DIR"]) / "aapt2").is_file()
                    else None,
                    expected_version_name=expected_vn,
                    expected_version_code=expected_vc,
                )
                os.chmod(target_apk, 0o600)
                emitted_artifacts.append(target_apk)
                built_signed_apk = True
            else:
                bundle_stem = target_apk.stem if target_apk.suffix == ".apk" else target_apk.name
                bundle_path = out_dir / f"{bundle_stem}-sealed-source.tar.gz"
                fd = os.open(bundle_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
                os.close(fd)
                with tarfile.open(bundle_path, "w:gz") as tf:
                    tf.add(scratch_android, arcname="android-app")
                os.chmod(bundle_path, 0o600)
                emitted_artifacts.append(bundle_path)
    else:
        sealed_preview_path = out_dir / f"SealedConfig.{clean_nick}.sealed.java"
        _write_0600(sealed_preview_path, sealed_java_code)
        emitted_artifacts.append(sealed_preview_path)

    sha256sums_path = out_dir / "SHA256SUMS.txt"
    sum_lines = [f"{_sha256_file(art)}  {art.name}" for art in emitted_artifacts]
    _write_0600(sha256sums_path, "\n".join(sum_lines) + "\n")

    return {
        "ok": True,
        "device_nickname": clean_nick,
        "normalization_notice": notice,
        "subslot_device_id": entry["subslot_device_id"],
        "device_spki_sha256": device_spki_sha,
        "pairing_vault_path": str(per_device_vault_path),
        "manifest_path": str(manifest_path),
        "checksums_path": str(sha256sums_path),
        "queue_subpath": entry["queue_subpath"],
        "built_signed_apk": built_signed_apk,
        "javac_verified": javac_verified,
        "verify_only": bool(verify_only),
        "reused_device_key": bool(reuse_device_key),
    }


def cmd_seal_secondary_mobile(args: argparse.Namespace) -> int:
    raw_sec = Path(args.secrets_dir).expanduser()
    with acquire_pairing_lock(raw_sec, label="seal-secondary-mobile"):
        aliases = [a.strip() for a in (getattr(args, "aliases", "") or "").split(",") if a.strip()]
        out_p = Path(args.output).expanduser() if getattr(args, "output", "") else None
        result = _seal_secondary_mobile_device(
            secrets_dir=raw_sec.resolve(),
            owner_email=getattr(args, "owner_email", "") or "owner@example.com",
            raw_nickname=args.nickname,
            platform=getattr(args, "platform", "android") or "android",
            aliases=aliases,
            subslot_device_id=getattr(args, "subslot_device_id", "") or None,
            device_spki_b64=getattr(args, "device_spki_b64", "") or "",
            relay_url=getattr(args, "relay_url", "") or "",
            relay_ws_url=getattr(args, "relay_ws_url", "") or "",
            tunnel_url=getattr(args, "tunnel_url", "") or "",
            tunnel_ws_url=getattr(args, "tunnel_ws_url", "") or "",
            lan_ws_url=getattr(args, "lan_ws_url", "") or "",
            relay_secret_env=getattr(args, "relay_secret_env", "") or "",
            relay_spki_pin=getattr(args, "relay_spki_pin", "") or "",
            relay_next_spki_pin=getattr(args, "relay_next_spki_pin", "") or "",
            drive_queue_id=getattr(args, "drive_queue_id", "") or "",
            existing_p12=getattr(args, "existing_p12", "") or "",
            keystore_alias=getattr(args, "keystore_alias", "") or "",
            output_path=out_p,
            verify_only=bool(getattr(args, "verify_only", False)),
            bundle_sealed_source=bool(getattr(args, "bundle_sealed_source", False)),
            rotate=bool(getattr(args, "rotate", False)),
            reuse_device_key=bool(getattr(args, "reuse_device_key", False)),
        )
        print(json.dumps(result, indent=2, sort_keys=True))
    return 0


def cmd_init_and_seal(args: argparse.Namespace) -> int:
    secrets_dir = Path(args.secrets_dir).expanduser().resolve()
    named_dev_override = (getattr(args, "named_device", "") or "").strip()
    reuse_key_flag = bool(getattr(args, "reuse_device_key", False))
    rotate_flag = bool(getattr(args, "rotate", False))
    if bool(getattr(args, "secondary_mobile", False)) or named_dev_override:
        raw_nick = named_dev_override or (getattr(args, "device_nickname", "") or "")
        if not raw_nick:
            raise SystemExit("--secondary-mobile requires --named-device or --device-nickname.")
        out_p = Path(args.output).expanduser() if getattr(args, "output", "") else None
        with acquire_pairing_lock(secrets_dir):
            result = _seal_secondary_mobile_device(
                secrets_dir=secrets_dir,
                owner_email=args.owner_email,
                raw_nickname=raw_nick,
                platform="android",
                relay_url=getattr(args, "relay_url", "") or "",
                relay_ws_url=getattr(args, "relay_ws_url", "") or "",
                tunnel_url=getattr(args, "tunnel_url", "") or "",
                tunnel_ws_url=getattr(args, "tunnel_ws_url", "") or "",
                lan_ws_url=getattr(args, "lan_ws_url", "") or "",
                relay_secret_env=getattr(args, "relay_secret_env", "") or "",
                relay_spki_pin=getattr(args, "relay_spki_pin", "") or "",
                relay_next_spki_pin=getattr(args, "relay_next_spki_pin", "") or "",
                drive_queue_id=getattr(args, "drive_queue_id", "") or "",
                existing_p12=getattr(args, "existing_p12", "") or "",
                keystore_alias=getattr(args, "keystore_alias", "") or "",
                output_path=out_p,
                verify_only=bool(getattr(args, "verify_only", False)),
                bundle_sealed_source=bool(getattr(args, "bundle_sealed_source", False)),
                rotate=rotate_flag,
                reuse_device_key=reuse_key_flag,
            )
        print(json.dumps(result, indent=2, sort_keys=True))
        return 0
    if reuse_key_flag or rotate_flag:
        raise SystemExit("--reuse-device-key and --rotate on init-and-seal require --named-device or --secondary-mobile.")

    secrets_dir.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    secrets_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    os.chmod(secrets_dir, 0o700)

    # Step 1: Generate or load persistent 0600 secrets + RSA-4096 signing keystore
    vault = cc.generate_owner_vault(secrets_dir, owner_identifier=args.owner_email)
    ks_path, ks_pass, ks_alias = _resolve_signing_keystore(
        secrets_dir,
        existing_p12=getattr(args, "existing_p12", "") or "",
        keystore_alias=getattr(args, "keystore_alias", "") or "",
    )
    relay_pin, relay_next_pin = _resolve_relay_spki_pins(
        secrets_dir, args.relay_spki_pin, args.relay_next_spki_pin
    )

    relay_secret_hex = _resolve_relay_secret_hex(
        secrets_dir, getattr(args, "relay_secret_env", "") or ""
    )

    queue_raw = (args.drive_queue_id or "").strip() or "local-direct-queue"
    queue_folder_hash = hashlib.sha256(
        f"ChaosControl-QueueLock-v2|{vault['owner_hash']}|{queue_raw}".encode("utf-8")
    ).hexdigest()

    transports = _resolve_sealed_transport_urls(
        secrets_dir,
        relay_url=args.relay_url or "",
        relay_ws_url=getattr(args, "relay_ws_url", "") or "",
        tunnel_url=getattr(args, "tunnel_url", "") or "",
        tunnel_ws_url=getattr(args, "tunnel_ws_url", "") or "",
        lan_ws_url=getattr(args, "lan_ws_url", "") or "",
        inherit_from_primary=False,
    )
    relay_http_url = transports["relay_http_url"]
    relay_ws_url = transports["relay_ws_url"]
    tunnel_http_url = transports["tunnel_http_url"]
    tunnel_ws_url = transports["tunnel_ws_url"]
    lan_http_url = transports["lan_http_url"]
    lan_ws_url = transports["lan_ws_url"]

    device_nick, nick_notice = normalize_nickname_with_notice(getattr(args, "device_nickname", "") or "phone")
    if nick_notice:
        print(f"Notice: {nick_notice}")
    device_spki_sha = cc.spki_sha256_hex(vault["device_ecdh_pub_spki_b64"])

    # Initialize signed v3 registry.json (`0600`) in secrets_dir if not yet created
    registry = DeviceRegistry(vault)
    if registry.get_active_device("mobile") is None:
        registry.enroll_device(
            slot="mobile",
            nickname=device_nick,
            platform="android",
            device_spki_b64=vault["device_ecdh_pub_spki_b64"],
        )

    mobile_vault_path = secrets_dir / "mobile_pairing_vault_v2.json"
    primary_ccb1_beacon = ""
    if mobile_vault_path.is_file() and not mobile_vault_path.is_symlink():
        try:
            prev_vault_doc = _read_strict_json_safe(
                mobile_vault_path, limit=65_536, label="existing mobile pairing vault"
            )
            if (
                isinstance(prev_vault_doc, dict)
                and isinstance(prev_vault_doc.get("ccb1_beacon"), str)
                and prev_vault_doc["ccb1_beacon"].startswith("CCB1.")
                and prev_vault_doc.get("owner_hash") == vault["owner_hash"]
                and prev_vault_doc.get("device_nickname") == device_nick
                and prev_vault_doc.get("e2ee_master_key_hex") == vault["e2ee_master_key_hex"]
                and prev_vault_doc.get("relay_http_url", "") == relay_http_url
                and prev_vault_doc.get("relay_ws_url", "") == relay_ws_url
                and prev_vault_doc.get("tunnel_http_url", "") == tunnel_http_url
                and prev_vault_doc.get("tunnel_ws_url", "") == tunnel_ws_url
                and prev_vault_doc.get("lan_http_url", "") == lan_http_url
                and prev_vault_doc.get("lan_ws_url", "") == lan_ws_url
            ):
                primary_ccb1_beacon = prev_vault_doc["ccb1_beacon"]
        except Exception:
            primary_ccb1_beacon = ""
    if not primary_ccb1_beacon:
        primary_ccb1_beacon = _encode_initial_sealed_ccb1_beacon(
            e2ee_key_hex=vault["e2ee_master_key_hex"],
            owner_hash=vault["owner_hash"],
            device_nickname=device_nick,
            transports=transports,
        )

    # Partitioned mobile pairing config (NO owner_signing_key.pem & NO keystore password!)
    mobile_pairing_vault: dict[str, Any] = {
        "schema": "chaos-control-pairing-vault/v3",
        "relay_http_url": relay_http_url,
        "relay_ws_url": relay_ws_url,
        "relay_secret_hex": relay_secret_hex,
        "e2ee_master_key_hex": vault["e2ee_master_key_hex"],
        "owner_pub_spki_b64": vault["owner_pub_spki_b64"],
        "owner_spki_sha256": vault["kid"],
        "owner_hash": vault["owner_hash"],
        "device_nickname": device_nick,
        "device_spki_sha256": device_spki_sha,
        "allow_main_display_default": False,
    }
    if tunnel_http_url:
        mobile_pairing_vault["tunnel_http_url"] = tunnel_http_url
    if tunnel_ws_url:
        mobile_pairing_vault["tunnel_ws_url"] = tunnel_ws_url
    if lan_http_url:
        mobile_pairing_vault["lan_http_url"] = lan_http_url
    if lan_ws_url:
        mobile_pairing_vault["lan_ws_url"] = lan_ws_url
    if primary_ccb1_beacon:
        mobile_pairing_vault["ccb1_beacon"] = primary_ccb1_beacon
        mobile_pairing_vault["ccb1_seq"] = 0
    _write_0600(mobile_vault_path, json.dumps(mobile_pairing_vault, indent=2, sort_keys=True) + "\n")

    # Step 2: Automated Pre-Packaging Security Self-Test (aborts build if any check fails!)
    self_test_results = run_pre_packaging_security_self_test(vault)

    # Step 3: Materialize isolated scratch copy, inject SealedConfig + SealedPairingDefaults, compile/sign APK
    output_apk = Path(args.output).expanduser().resolve()
    out_dir = output_apk.parent
    out_dir.mkdir(parents=True, exist_ok=True)

    emitted_artifacts: list[Path] = []
    javac_verified = False
    built_signed_apk = False
    toolchain = _discover_android_toolchain()

    with tempfile.TemporaryDirectory(prefix="chaos_sealed_build_") as scratch_td:
        scratch_root = Path(scratch_td)
        os.chmod(scratch_root, 0o700)
        scratch_android = scratch_root / "android-app"
        shutil.copytree(REPO_ROOT / "android-app", scratch_android)
        scratch_core = scratch_root / "core"
        scratch_core.mkdir(parents=True, exist_ok=True)
        shutil.copy2(REPO_ROOT / "core" / "version.py", scratch_core / "version.py")
        version_resolver_src = REPO_ROOT / "core" / "version_resolver.py"
        if version_resolver_src.is_file() and not version_resolver_src.is_symlink():
            shutil.copy2(version_resolver_src, scratch_core / "version_resolver.py")
        safe_fs_src = REPO_ROOT / "core" / "safe_fs.py"
        if safe_fs_src.is_file() and not safe_fs_src.is_symlink():
            shutil.copy2(safe_fs_src, scratch_core / "safe_fs.py")

        sealed_java_code = render_sealed_config_java(
            owner_hash=vault["owner_hash"],
            owner_spki_b64=vault["owner_pub_spki_b64"],
            relay_spki_pin=relay_pin,
            relay_next_spki_pin=relay_next_pin,
            queue_folder_hash=queue_folder_hash,
            device_nickname=device_nick,
        )
        pkg_target_dir = (
            scratch_android
            / "src"
            / "main"
            / "java"
            / "org"
            / "automatest"
            / "chaoscontrol"
        )
        (pkg_target_dir / "SealedConfig.java").write_text(sealed_java_code, encoding="utf-8")

        sealed_defaults_code = render_sealed_pairing_defaults_java(
            ws_url=relay_ws_url,
            secret_hex=relay_secret_hex,
            e2ee_key_hex=vault["e2ee_master_key_hex"],
            device_nickname=device_nick,
            device_spki_sha256=device_spki_sha,
            tunnel_ws_url=tunnel_ws_url,
            lan_ws_url=lan_ws_url,
            ccb1_beacon=primary_ccb1_beacon,
            ccb1_auto_fetch_enabled=True,
        )
        (pkg_target_dir / "SealedPairingDefaults.java").write_text(
            sealed_defaults_code,
            encoding="utf-8",
        )

        # Audit scratch source: zero REPLACE_WITH_ placeholders, zero private keys
        for jf in scratch_android.rglob("*.java"):
            txt = _read_text_safe(jf, limit=1_048_576, label="generated Java file")
            if re.search(r"REPLACE_WITH_[A-Z0-9_]+", txt):
                raise RuntimeError(f"Unsealed placeholder leaked into scratch build file {jf.name}")
            if ("BEGIN " + "PRIVATE KEY") in txt or ("BEGIN EC " + "PRIVATE KEY") in txt:
                raise RuntimeError(f"Private key material leaked into scratch build file {jf.name}")

        javac_verified = _verify_javac_sealed_admission(scratch_android)

        can_build_apk = (
            toolchain is not None
            and not args.verify_only
            and not args.bundle_sealed_source
        )
        if can_build_apk:
            assert toolchain is not None
            env = dict(os.environ)
            env.update(toolchain)
            env["SIGNING_P12_PATH"] = str(ks_path)
            env["SIGNING_KS_PASS"] = ks_pass
            if ks_alias:
                env["SIGNING_KS_ALIAS"] = ks_alias
            else:
                env.pop("SIGNING_KS_ALIAS", None)
            env["OUTPUT_APK_PATH"] = str(output_apk)
            env["CHAOS_CONTROL_REPO_ROOT"] = str(REPO_ROOT)
            env["CHAOS_SEALED_BY_INIT_AND_SEAL"] = "1"
            _manifest_path = scratch_android / "src" / "main" / "AndroidManifest.xml"
            if _manifest_path.is_file():
                _m_text = _manifest_path.read_text(encoding="utf-8")
                _vn = re.search(r'android:versionName="([^"]+)"', _m_text)
                _vc = re.search(r'android:versionCode="([^"]+)"', _m_text)
                if not _vn or _vn.group(1) != APP_VERSION or not _vc or _vc.group(1) != str(APP_VERSION_CODE):
                    raise RuntimeError(
                        f"AndroidManifest.xml version drift: got {_vn.group(1) if _vn else None}/"
                        f"{_vc.group(1) if _vc else None}, expected {APP_VERSION}/{APP_VERSION_CODE}"
                    )
            subprocess.run(
                ["bash", str(scratch_android / "build-apk.sh")],
                cwd=str(scratch_android),
                env=env,
                check=True,
            )
            expected_vn, expected_vc = _resolve_expected_apk_calver()
            verify_sealed_apk(
                output_apk,
                apksigner_bin=str(Path(toolchain["ANDROID_BUILD_TOOLS_DIR"]) / "apksigner")
                if (Path(toolchain["ANDROID_BUILD_TOOLS_DIR"]) / "apksigner").is_file()
                else None,
                aapt2_bin=str(Path(toolchain["ANDROID_BUILD_TOOLS_DIR"]) / "aapt2")
                if (Path(toolchain["ANDROID_BUILD_TOOLS_DIR"]) / "aapt2").is_file()
                else None,
                expected_version_name=expected_vn,
                expected_version_code=expected_vc,
            )
            os.chmod(output_apk, 0o600)
            emitted_artifacts.append(output_apk)
            built_signed_apk = True
        else:
            bundle_stem = output_apk.stem if output_apk.suffix == ".apk" else output_apk.name
            bundle_path = out_dir / f"{bundle_stem}-sealed-source.tar.gz"
            fd = os.open(bundle_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            os.close(fd)
            with tarfile.open(bundle_path, "w:gz") as tf:
                tf.add(scratch_android, arcname="android-app")
            os.chmod(bundle_path, 0o600)
            emitted_artifacts.append(bundle_path)

            sealed_preview_path = out_dir / "SealedConfig.sealed.java"
            _write_0600(sealed_preview_path, sealed_java_code)
            emitted_artifacts.append(sealed_preview_path)

    sha256sums_path = out_dir / "SHA256SUMS.txt"
    sum_lines = [f"{_sha256_file(art)}  {art.name}" for art in emitted_artifacts]
    _write_0600(sha256sums_path, "\n".join(sum_lines) + "\n")

    # Step 4: Write 0600 agent-setup-card.md + print Quick Connect summary
    setup_card_path = (
        Path(args.setup_card_path).expanduser().resolve()
        if args.setup_card_path
        else (secrets_dir.parent / "agent-setup-card.md")
    )
    queue_line = args.drive_queue_id or "<set-your-private-drive-queue-folder-id>"
    results_line = args.drive_results_id or "<set-your-private-drive-results-folder-id>"
    setup_card_md = (
        f"# ChaosControl v{APP_VERSION} — Sealed Multi-Device Zero-Popup Setup Card\n\n"
        f"- **Owner Identity Digest (`PBKDF2-HMAC-SHA256`, 210k)**: `{vault['owner_hash']}`\n"
        f"- **Owner Signing Key ID (`SHA-256(SPKI)`)**: `{vault['kid']}`\n"
        f"- **Owner Public `ECDSA P-256` SPKI (`OWNER_ECDSA_SPKI_B64`)**: `{vault['owner_pub_spki_b64']}`\n"
        f"- **Enrolled Mobile Nickname**: `{device_nick}` (`queue/{device_nick}` -> `results/{device_nick}`)\n"
        f"- **Relay Primary SPKI Pin**: `{relay_pin}`\n"
        f"- **Relay Standby (`next`) SPKI Pin**: `{relay_next_pin}`\n"
        f"- **Drive Queue Folder ID**: `{queue_line}`\n"
        f"- **Drive Results Folder ID**: `{results_line}`\n"
        f"- **Local Secrets Vault (`0700`)**: `{secrets_dir}`\n"
        f"- **Signed Multi-Device Registry (`0600`)**: `{registry.path}`\n"
        f"- **Mobile Pairing Vault (`0600`, zero private signing key)**: `{mobile_vault_path}`\n\n"
        "## Dispatch a Pre-Authorized Multi-Step Batch (Approve Once, Zero Per-Step Popups)\n\n"
        "```bash\n"
        "./chaos-control dispatch \\\n"
        f"  --secrets-dir {secrets_dir} \\\n"
        f"  --target {device_nick} \\\n"
        "  --task-json '{\"steps\":[{\"cmd\":\"session.open\"},{\"cmd\":\"ui.tree\",\"max_nodes\":60},{\"cmd\":\"session.close\"}]}' \\\n"
        "  --output /tmp/task-v3-check.json\n"
        "```\n"
    )
    _write_0600(setup_card_path, setup_card_md)

    mode_label = (
        f"Signed Release APK -> {output_apk}"
        if built_signed_apk
        else f"Verified Sealed Source Bundle -> {emitted_artifacts[0]} (javac_verified={javac_verified})"
    )
    print(f"=== ChaosControl v{APP_VERSION} Owner-Locked Seal Complete ===")
    print(f"  Pre-Packaging Security Self-Test : {len(self_test_results)}/6 PASSED")
    print(f"  Owner Key ID (SHA-256 SPKI)      : {vault['kid']}")
    print(f"  Owner PBKDF2-SHA256 (210k)       : {vault['owner_hash'][:16]}...{vault['owner_hash'][-8:]}")
    print(f"  Artifact                         : {mode_label}")
    print(f"  Checksums                        : {sha256sums_path}")
    return 0


def cmd_seal_task(args: argparse.Namespace) -> int:
    secrets_dir = Path(args.secrets_dir).expanduser().resolve()
    if not (secrets_dir / "owner_signing_key.pem").is_file():
        raise SystemExit(f"Vault not initialized in {secrets_dir}; run `init-and-seal` first.")
    vault = cc.generate_owner_vault(secrets_dir)
    task_dict = (
        load_task_file(args.task_file)
        if args.task_file
        else _parse_task_json_inline(args.task_json)
    )
    envelope = cc.seal_task_envelope(
        task_dict,
        vault,
        task_id=args.task_id,
        session_id=args.session_id,
        seq=args.seq,
        ttl_ms=args.ttl_ms,
        strict_cmd_check=True,
    )
    rendered = json.dumps(envelope, indent=2, sort_keys=True) + "\n"
    if args.output:
        out_p = Path(args.output).expanduser().resolve()
        _write_0600(out_p, rendered)
        print(f"Sealed ChaosEnvelope v2 ({envelope['task_id']}) -> {out_p}")
    else:
        sys.stdout.write(rendered)
    return 0


@contextmanager
def acquire_pairing_lock(secrets_dir: str | Path, *, label: str = "pairing") -> Iterator[Path]:
    """Acquire an exclusive `0600` non-blocking pairing lock file (`O_CREAT|O_EXCL|O_NOFOLLOW`)."""
    raw_sec = Path(secrets_dir).expanduser()
    if raw_sec.is_symlink():
        raise PermissionError(f"EXPLICIT_REJECT: refusing symlink secrets directory {raw_sec.name}")
    if os.path.lexists(raw_sec):
        try:
            raw_st = raw_sec.lstat()
        except OSError as exc:
            raise PermissionError(f"EXPLICIT_REJECT: cannot inspect secrets directory {raw_sec.name}") from exc
        if not stat.S_ISDIR(raw_st.st_mode):
            raise PermissionError(f"EXPLICIT_REJECT: secrets directory is not a directory {raw_sec.name}")
    else:
        raw_sec.mkdir(parents=True, exist_ok=True, mode=0o700)
        if raw_sec.is_symlink() or not stat.S_ISDIR(raw_sec.lstat().st_mode):
            raise PermissionError(f"EXPLICIT_REJECT: secrets directory is not a real directory {raw_sec.name}")
    sec_dir = raw_sec.resolve()
    lock_name = ".pairing.lock"
    lock_path = sec_dir / lock_name
    dfd = -1
    fd = -1
    use_dir_fd = False
    open_target: str | Path = lock_path
    our_stat: os.stat_result | None = None
    try:
        if os.name == "posix":
            dir_flags = (
                os.O_RDONLY
                | getattr(os, "O_DIRECTORY", 0)
                | getattr(os, "O_NOFOLLOW", 0)
                | getattr(os, "O_CLOEXEC", 0)
            )
            try:
                dfd = os.open(raw_sec, dir_flags)
            except OSError as exc:
                if exc.errno in (getattr(errno, "ELOOP", -1), getattr(errno, "ENOTDIR", -1)):
                    raise PermissionError(
                        f"EXPLICIT_REJECT: refusing non-directory or symlink secrets directory {raw_sec.name}"
                    ) from exc
                raise
            os.fchmod(dfd, 0o700)
            use_dir_fd = True
            open_target = lock_name
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
        for attempt in range(2):
            try:
                fd = os.open(open_target, flags, 0o600, dir_fd=dfd) if use_dir_fd else os.open(open_target, flags, 0o600)
                our_stat = os.fstat(fd)
                break
            except FileExistsError as exc:
                try:
                    lst = (
                        os.stat(open_target, dir_fd=dfd, follow_symlinks=False)
                        if use_dir_fd
                        else os.lstat(lock_path)
                    )
                except FileNotFoundError:
                    if attempt == 0:
                        continue
                    raise FileExistsError(f"PAIRING_ALREADY_IN_PROGRESS: lock held at {lock_path.name}") from exc
                if stat.S_ISLNK(lst.st_mode) or not stat.S_ISREG(lst.st_mode):
                    raise PermissionError("EXPLICIT_REJECT: pairing lock is not a regular file") from exc
                if attempt == 0 and _try_unlink_stale_pairing_lock(lock_path, lst, dir_fd=dfd if use_dir_fd else None):
                    continue
                raise FileExistsError(f"PAIRING_ALREADY_IN_PROGRESS: lock held at {lock_path.name}") from exc
            except OSError as exc:
                if exc.errno == getattr(errno, "ELOOP", -1):
                    raise PermissionError("EXPLICIT_REJECT: pairing lock is not a regular file") from exc
                raise
        if fd < 0:
            raise FileExistsError(f"PAIRING_ALREADY_IN_PROGRESS: lock held at {lock_path.name}")
        if os.name == "posix":
            os.fchmod(fd, 0o600)
        body = (
            json.dumps({"created_at": time.time(), "label": label, "pid": os.getpid()}, sort_keys=True) + "\n"
        ).encode("utf-8")
        view = memoryview(body)
        written = 0
        while written < len(view):
            n = os.write(fd, view[written:])
            if n <= 0:
                raise OSError(errno.EIO, "short write to pairing lock")
            written += n
        os.fsync(fd)
        os.close(fd)
        fd = -1
        yield lock_path
    finally:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
        if our_stat is not None:
            try:
                cur_stat = (
                    os.stat(open_target, dir_fd=dfd, follow_symlinks=False)
                    if use_dir_fd
                    else os.lstat(lock_path)
                )
            except OSError:
                cur_stat = None
            if cur_stat is not None and cur_stat.st_ino == our_stat.st_ino and cur_stat.st_dev == our_stat.st_dev:
                try:
                    os.unlink(open_target, dir_fd=dfd) if use_dir_fd else os.unlink(lock_path)
                except FileNotFoundError:
                    pass
        if dfd >= 0:
            try:
                os.close(dfd)
            except OSError:
                pass


def _try_unlink_stale_pairing_lock(
    lock_path: Path,
    lst: os.stat_result,
    *,
    dir_fd: int | None = None,
    max_age_s: float = 300.0,
) -> bool:
    use_dir_fd = dir_fd is not None and dir_fd >= 0
    target: str | Path = lock_path.name if use_dir_fd else lock_path
    rflags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    rfd = -1
    try:
        rfd = os.open(target, rflags, dir_fd=dir_fd) if use_dir_fd else os.open(target, rflags)
    except OSError:
        return False
    try:
        rst = os.fstat(rfd)
        if not stat.S_ISREG(rst.st_mode):
            return False
        if (rst.st_ino, rst.st_dev) != (lst.st_ino, lst.st_dev):
            return False
        if rst.st_size > 512:
            return False
        chunks: list[bytes] = []
        total = 0
        while total <= 512:
            try:
                chunk = os.read(rfd, 513 - total)
            except BlockingIOError:
                return False
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
            if total > 512:
                return False
        raw = b"".join(chunks)
    except OSError:
        return False
    finally:
        if rfd >= 0:
            try:
                os.close(rfd)
            except OSError:
                pass
    try:
        doc = parse_json_strict_bytes(raw)
    except (ValueError, json.JSONDecodeError):
        return False
    if not isinstance(doc, dict):
        return False
    pid = doc.get("pid")
    if isinstance(pid, bool) or not isinstance(pid, int) or pid <= 0:
        return False
    created_at = doc.get("created_at")
    if (
        isinstance(created_at, bool)
        or not isinstance(created_at, (int, float))
        or not math.isfinite(float(created_at))
    ):
        return False
    if (time.time() - float(created_at)) <= max_age_s:
        return False
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        pass
    except (PermissionError, OSError):
        return False
    else:
        return False
    try:
        cur = (
            os.stat(target, dir_fd=dir_fd, follow_symlinks=False)
            if use_dir_fd
            else os.lstat(target)
        )
        if cur.st_ino == lst.st_ino and cur.st_dev == lst.st_dev:
            os.unlink(target, dir_fd=dir_fd) if use_dir_fd else os.unlink(target)
            return True
    except FileNotFoundError:
        return True
    except OSError:
        return False
    return False


def cmd_pair_phone(args: argparse.Namespace) -> int:
    raw_sec = Path(args.secrets_dir).expanduser()
    with acquire_pairing_lock(raw_sec, label="pair-phone"):
        secrets_dir = raw_sec.resolve()
        vault = cc.generate_owner_vault(secrets_dir, owner_identifier=args.owner_email or "owner@example.com")
        registry = DeviceRegistry(vault)
        aliases = [a.strip() for a in (args.aliases or "").split(",") if a.strip()]

        req_doc = _read_strict_json_safe(Path(args.request_file).expanduser(), limit=65_536, label="pairing request")
        verified = cc.verify_zero_pc_pairing_request(req_doc)
        named_override = (getattr(args, "named_device", "") or "").strip()
        is_secondary = bool(getattr(args, "secondary_mobile", False)) or bool(named_override)
        raw_nick = named_override or str(verified["nickname"])
        clean_nick, nick_notice = normalize_nickname_with_notice(raw_nick)
        if nick_notice:
            print(f"Notice: {nick_notice}")
        verified = {**verified, "nickname": clean_nick}
        if is_secondary:
            entry = registry.register_named_device(
                slot="mobile",
                nickname=clean_nick,
                platform="android",
                device_spki_b64=verified["device_spki_b64"],
                subslot_device_id=clean_nick,
                aliases=aliases,
                rotate=bool(args.rotate),
            )
            primary_vault_path = secrets_dir / "mobile_pairing_vault_v2.json"
            relay_http_url = ""
            relay_ws_url = ""
            relay_secret_hex = ""
            if os.path.lexists(primary_vault_path) and not os.path.islink(primary_vault_path):
                primary_doc = _read_strict_json_safe(primary_vault_path, limit=65_536, label="primary mobile pairing vault")
                if isinstance(primary_doc, dict):
                    relay_http_url = str(primary_doc.get("relay_http_url") or "")
                    relay_ws_url = str(primary_doc.get("relay_ws_url") or "")
                    relay_secret_hex = str(primary_doc.get("relay_secret_hex") or "")
            if not relay_secret_hex:
                relay_secret_hex = _resolve_relay_secret_hex(secrets_dir, "")
            fresh_e2ee_hex = _generate_distinct_e2ee_key_hex(str(vault.get("e2ee_master_key_hex") or ""))
            per_dev_vault = {
                "schema": "chaos-control-pairing-vault/v3",
                "relay_http_url": relay_http_url,
                "relay_ws_url": relay_ws_url,
                "relay_secret_hex": relay_secret_hex,
                "e2ee_master_key_hex": fresh_e2ee_hex,
                "owner_pub_spki_b64": vault["owner_pub_spki_b64"],
                "owner_spki_sha256": vault["kid"],
                "owner_hash": vault["owner_hash"],
                "device_nickname": clean_nick,
                "subslot_device_id": entry["subslot_device_id"],
                "device_spki_sha256": entry["spki_sha256"],
                "allow_main_display_default": False,
            }
            _write_0600(
                secrets_dir / f"mobile_pairing_vault_{clean_nick}.json",
                json.dumps(per_dev_vault, indent=2, sort_keys=True) + "\n",
            )
        else:
            entry = registry.enroll_device(
                slot="mobile",
                nickname=clean_nick,
                platform="android",
                device_spki_b64=verified["device_spki_b64"],
                aliases=aliases,
                rotate=bool(args.rotate),
            )
        ack = cc.sign_zero_pc_pairing_ack(verified, vault)
        export_vault_bundle(secrets_dir, vault=vault, registry=registry)
        rendered = json.dumps(ack, indent=2, sort_keys=True) + "\n"
        if args.output_ack:
            out_p = Path(args.output_ack).expanduser().resolve()
            _write_0600(out_p, rendered)
            print(f"Paired mobile '{entry['nickname']}' ({entry['spki_sha256'][:16]}...) -> {out_p}")
        else:
            sys.stdout.write(rendered)
    return 0


def _relay_post_json(relay_url: str, path: str, secret: str, payload: dict[str, Any]) -> dict[str, Any]:
    req = urllib.request.Request(
        f"{relay_url.rstrip('/')}{path}",
        data=json.dumps(payload).encode("utf-8"),
        headers={
            "User-Agent": DEFAULT_USER_AGENT,
            "Content-Type": "application/json",
            "Accept": "application/json",
            "Authorization": f"Bearer {secret}",
        },
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=10.0) as resp:
        return json.loads(resp.read().decode("utf-8"))


def cmd_enroll_desktop(args: argparse.Namespace) -> int:
    raw_sec = Path(args.secrets_dir).expanduser()
    with acquire_pairing_lock(raw_sec, label="enroll-desktop"):
        return _cmd_enroll_desktop_locked(args, raw_sec.resolve())


def _cmd_enroll_desktop_locked(args: argparse.Namespace, secrets_dir: Path) -> int:
    vault = cc.generate_owner_vault(secrets_dir, owner_identifier=args.owner_email or "owner@example.com")
    registry = DeviceRegistry(vault)
    clean_nick = validate_nickname(args.nickname)
    aliases = [a.strip() for a in (args.aliases or "").split(",") if a.strip()]

    priv_path = secrets_dir / f"desktop_{clean_nick}_key.pem"
    pub_path = secrets_dir / f"desktop_{clean_nick}_pub.spki.b64"
    if args.rotate or not (priv_path.is_file() and pub_path.is_file()):
        priv_pem, spki_der = cc.generate_p256_keypair()
        spki_b64 = base64.b64encode(spki_der).decode("ascii")
        _write_0600(priv_path, priv_pem)
        _write_0600(pub_path, spki_b64 + "\n")
    else:
        spki_b64 = _read_text_safe(pub_path, limit=8_192, label="desktop public key").strip()

    existing_desk = registry.get_active_device("desktop")
    if (
        existing_desk is not None
        and not args.rotate
        and existing_desk.get("nickname") == clean_nick
        and (
            getattr(args, "reconnect", False)
            or getattr(args, "migrate_legacy", False)
            or getattr(args, "install_service", False)
        )
    ):
        entry = existing_desk
    else:
        entry = registry.enroll_device(
            slot="desktop",
            nickname=clean_nick,
            platform=args.platform,
            device_spki_b64=spki_b64,
            aliases=aliases,
            rotate=bool(args.rotate),
        )

    relay_url_arg = (getattr(args, "relay_url", "") or os.environ.get("CHAOS_RELAY_URL", "")).strip()
    if relay_url_arg:
        _write_0600(
            secrets_dir / "desktop_relay_config.json",
            json.dumps({"relay_http_url": relay_url_arg.rstrip("/")}, indent=2, sort_keys=True) + "\n",
        )

    relay_heartbeat: dict[str, Any] | None = None
    daemon_mod = _load_desktop_daemon_mod()
    resolved_url, resolved_sec = daemon_mod.resolve_desktop_relay_credentials(
        secrets_dir,
        explicit_relay_url=relay_url_arg,
        relay_secret_env=getattr(args, "relay_secret_env", "CHAOS_RELAY_SECRET"),
    )
    if resolved_url and len(resolved_sec) >= 16:
        try:
            relay_heartbeat = _relay_post_json(
                resolved_url,
                "/devices/heartbeat",
                resolved_sec,
                {
                    "slot": "desktop",
                    "nickname": entry["nickname"],
                    "platform": entry["platform"],
                    "device_id": entry["device_id"],
                    "capabilities": entry["capabilities"],
                    "reconnect": True,
                },
            )
            server_nick = str((relay_heartbeat or {}).get("nickname") or "").strip()
            if server_nick and server_nick != entry["nickname"]:
                entry = registry.rename_device("desktop", server_nick)
        except Exception as exc:
            relay_heartbeat = {"ok": False, "error": str(exc)}

    svc_mod = _load_install_service_mod()
    legacy_detected = svc_mod.detect_legacy_v1_artifacts()
    legacy_migration = (
        svc_mod.migrate_legacy_v1_artifacts()
        if getattr(args, "migrate_legacy", False)
        else None
    )

    manifest_info = None
    if args.service_manifest_out or args.install_service:
        manifest_info = svc_mod.write_service_manifest(
            args.platform,
            nickname=entry["nickname"],
            secrets_dir=secrets_dir,
            workspace_root=args.workspace_root or str(Path.cwd()),
            relay_url=resolved_url,
            output_path=args.service_manifest_out or None,
        )

    vault_bundle_info = export_vault_bundle(secrets_dir, vault=vault, registry=registry)

    out_summary: dict[str, Any] = {
        "ok": True,
        "device": {
            "nickname": entry["nickname"],
            "slot": entry["slot"],
            "platform": entry["platform"],
            "spki_sha256": entry["spki_sha256"],
            "queue_subpath": entry["queue_subpath"],
            "results_subpath": entry["results_subpath"],
        },
        "service_manifest": manifest_info,
        "legacy_v1_detected": legacy_detected,
        "vault_bundle_path": vault_bundle_info["output_path"],
    }
    if legacy_migration is not None:
        out_summary["legacy_v1_migration"] = legacy_migration
    if relay_heartbeat is not None:
        out_summary["relay_heartbeat"] = relay_heartbeat
    print(json.dumps(out_summary, indent=2, sort_keys=True))
    return 0


def cmd_setup_workstation_relay(args: argparse.Namespace) -> int:
    from core.multi_transport_failover import _validate_transport_url, build_transport_candidates_from_urls

    clean_tunnel = str(args.tunnel_url or "").strip().rstrip("/")
    clean_lan = str(args.lan_url or "").strip().rstrip("/")

    def _to_http_ws(raw_url: str, field_name: str) -> tuple[str, str]:
        parsed = urllib.parse.urlsplit(raw_url)
        scheme = parsed.scheme.lower()
        if scheme in ("ws", "wss"):
            validated_ws = _validate_transport_url(
                raw_url,
                allowed_secure="wss",
                allowed_loopback="ws",
                field_name=field_name,
            )
            vp = urllib.parse.urlsplit(validated_ws)
            h_scheme = "https" if scheme == "wss" else "http"
            path = vp.path[:-3] if vp.path.endswith("/ws") else vp.path
            http_u = urllib.parse.urlunsplit((h_scheme, vp.netloc, path.rstrip("/"), "", "")).rstrip("/")
            ws_u = validated_ws
        else:
            validated_http = _validate_transport_url(
                raw_url,
                allowed_secure="https",
                allowed_loopback="http",
                field_name=field_name,
            )
            vp = urllib.parse.urlsplit(validated_http)
            http_u = validated_http.rstrip("/")
            w_scheme = "wss" if scheme == "https" else "ws"
            path = (vp.path or "").rstrip("/")
            if not path.endswith("/ws"):
                path = f"{path}/ws"
            ws_u = urllib.parse.urlunsplit((w_scheme, vp.netloc, path, "", ""))
        return http_u, ws_u

    tunnel_http = tunnel_ws = ""
    lan_http = lan_ws = ""
    try:
        if clean_tunnel:
            tunnel_http, tunnel_ws = _to_http_ws(clean_tunnel, "tunnel_url")
        if clean_lan:
            lan_http, lan_ws = _to_http_ws(clean_lan, "lan_url")
        if tunnel_http or lan_http:
            build_transport_candidates_from_urls(
                tunnel_http_url=tunnel_http,
                tunnel_ws_url=tunnel_ws,
                lan_http_url=lan_http,
                lan_ws_url=lan_ws,
            )
    except cc.ChaosSecurityError as exc:
        raise SystemExit(f"ERROR: invalid transport URL ({exc.code}): {exc}") from None

    secrets_dir = Path(args.secrets_dir).expanduser().resolve()
    secrets_dir.mkdir(parents=True, exist_ok=True, mode=0o700)

    relay_secret = os.environ.get(getattr(args, "relay_secret_env", "CHAOS_RELAY_SECRET"), "").strip()
    if len(relay_secret) < 32:
        for cand_name in ("owner_vault.json", "mobile_pairing_vault_v2.json"):
            cand_path = secrets_dir / cand_name
            if not cand_path.is_file() or cand_path.is_symlink():
                continue
            try:
                doc = json.loads(cand_path.read_text(encoding="utf-8"))
                cand_sec = str(doc.get("relay_secret_hex") or "").strip()
                if len(cand_sec) >= 32:
                    relay_secret = cand_sec
                    break
            except (OSError, UnicodeDecodeError, json.JSONDecodeError):
                continue
    if len(relay_secret) < 32:
        relay_secret = secrets.token_hex(32)

    svc_mod = _load_install_service_mod()
    res = svc_mod.write_workstation_relay_services(
        secrets_dir=secrets_dir,
        relay_secret=relay_secret,
        port=int(args.port),
        mode=str(args.mode),
        hostname=str(args.hostname or ""),
        token_file=args.token_file or None,
        unit_dir=args.unit_dir or None,
        env_file_path=args.env_file or None,
        cloudflared_bin=str(args.cloudflared_bin or "cloudflared"),
        enable_service=(not bool(args.unit_dir)),
    )

    desk_cfg_path = secrets_dir / "desktop_relay_config.json"
    desk_doc: dict[str, Any] = {}
    if desk_cfg_path.is_file() and not desk_cfg_path.is_symlink():
        try:
            loaded = json.loads(desk_cfg_path.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                desk_doc = loaded
        except (OSError, UnicodeDecodeError, json.JSONDecodeError):
            desk_doc = {}

    local_relay_url = f"http://127.0.0.1:{int(args.port)}"
    desk_doc["local_relay_url"] = local_relay_url
    if tunnel_http:
        desk_doc["tunnel_http_url"] = tunnel_http
        desk_doc["tunnel_ws_url"] = tunnel_ws
    if lan_http:
        desk_doc["lan_http_url"] = lan_http
        desk_doc["lan_ws_url"] = lan_ws
    _write_0600(desk_cfg_path, json.dumps(desk_doc, indent=2, sort_keys=True) + "\n")

    mv_updated = False
    mv_path = secrets_dir / "mobile_pairing_vault_v2.json"
    if mv_path.is_file() and not mv_path.is_symlink() and (tunnel_http or lan_http):
        try:
            mv_doc = json.loads(mv_path.read_text(encoding="utf-8"))
            if isinstance(mv_doc, dict):
                if tunnel_http:
                    mv_doc["tunnel_http_url"] = tunnel_http
                    mv_doc["tunnel_ws_url"] = tunnel_ws
                if lan_http:
                    mv_doc["lan_http_url"] = lan_http
                    mv_doc["lan_ws_url"] = lan_ws
                _write_0600(mv_path, json.dumps(mv_doc, indent=2, sort_keys=True) + "\n")
                mv_updated = True
        except (OSError, UnicodeDecodeError, json.JSONDecodeError):
            pass

    print(
        json.dumps(
            {
                "ok": True,
                "local_relay_url": local_relay_url,
                "mode": res["mode"],
                "env_file": res["env_file"],
                "relay_unit_path": res["relay_unit_path"],
                "tunnel_unit_path": res["tunnel_unit_path"],
                "desktop_config_path": str(desk_cfg_path),
                "mobile_vault_updated": mv_updated,
            },
            indent=2,
            sort_keys=True,
        )
    )
    return 0


def cmd_publish_beacon(args: argparse.Namespace) -> int:
    secrets_dir = Path(args.secrets_dir).expanduser().resolve()
    tunnel_url = str(args.tunnel_url or "").strip()
    if not tunnel_url:
        desk_cfg_path = secrets_dir / "desktop_relay_config.json"
        if desk_cfg_path.is_file() and not desk_cfg_path.is_symlink():
            try:
                desk_doc = json.loads(desk_cfg_path.read_text(encoding="utf-8"))
                if isinstance(desk_doc, dict):
                    tunnel_url = str(desk_doc.get("tunnel_http_url") or desk_doc.get("tunnel_ws_url") or "").strip()
            except (OSError, UnicodeDecodeError, json.JSONDecodeError):
                tunnel_url = ""
    if not tunnel_url:
        raise SystemExit("ERROR: --tunnel-url is required (or set tunnel_http_url in desktop_relay_config.json)")
    if tunnel_url.lower().startswith(("ws://", "wss://")):
        parsed = urllib.parse.urlsplit(tunnel_url)
        h_scheme = "https" if parsed.scheme.lower() == "wss" else "http"
        path = parsed.path[:-3] if parsed.path.endswith("/ws") else parsed.path
        tunnel_url = urllib.parse.urlunsplit((h_scheme, parsed.netloc, path.rstrip("/"), "", "")).rstrip("/")

    tunnel_mod = _load_tunnel_mod()
    res = tunnel_mod.build_and_publish_tunnel_beacon(
        secrets_dir=secrets_dir,
        tunnel_http_url=tunnel_url,
        local_relay_url=str(args.local_relay_url or ""),
        ntfy_base_url=str(args.ntfy_url or "https://ntfy.sh"),
        ttl_ms=int(args.ttl_ms),
        device_nickname=str(args.nickname or ""),
        dry_run=bool(args.dry_run),
    )
    summary: dict[str, Any] = {
        "ok": res["ok"],
        "seq": res["seq"],
        "ttl_ms": res["ttl_ms"],
        "dry_run": res["dry_run"],
        "http_status": res.get("http_status"),
        "desktop_config_updated": res["desktop_config_updated"],
        "mobile_vault_updated": res["mobile_vault_updated"],
        "named_devices_published": res.get("named_devices_published", 0),
        "named_devices_failed": res.get("named_devices_failed", 0),
        "named_vaults_updated": res.get("named_vaults_updated", 0),
    }
    if getattr(args, "print_beacon", False):
        summary["beacon"] = res["beacon"]
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0 if bool(res.get("ok", False)) else 1


def cmd_reconnect_desktop(args: argparse.Namespace) -> int:
    secrets_dir = Path(args.secrets_dir).expanduser().resolve()
    vault = cc.generate_owner_vault(secrets_dir)
    registry = DeviceRegistry(vault)
    desk = (
        registry.get_active_device(args.nickname)
        if getattr(args, "nickname", "")
        else registry.get_active_device("desktop")
    )
    if desk is None or desk.get("slot") != "desktop":
        raise SystemExit("No enrolled desktop device found in registry.json; run `enroll-desktop` first.")

    daemon_mod = _load_desktop_daemon_mod()
    resolved_url, resolved_sec = daemon_mod.resolve_desktop_relay_credentials(
        secrets_dir,
        explicit_relay_url=(args.relay_url or os.environ.get("CHAOS_RELAY_URL", "")).strip(),
        relay_secret_env=args.relay_secret_env,
    )
    if not resolved_url:
        raise SystemExit(
            f"Relay URL missing; pass --relay-url (or CHAOS_RELAY_URL) or configure pairing vault in {secrets_dir}."
        )
    if len(resolved_sec) < 16:
        raise SystemExit(
            f"Relay secret missing; set {args.relay_secret_env} or import pairing vault JSON in {secrets_dir}."
        )

    try:
        _relay_post_json(
            resolved_url,
            "/devices/disconnect",
            resolved_sec,
            {"slot": "desktop", "action": "reconnect"},
        )
        hb = _relay_post_json(
            resolved_url,
            "/devices/heartbeat",
            resolved_sec,
            {
                "slot": "desktop",
                "nickname": desk["nickname"],
                "platform": desk["platform"],
                "device_id": desk.get("device_id", ""),
                "capabilities": desk.get("capabilities", []),
                "reconnect": True,
            },
        )
    except urllib.error.HTTPError as he:
        err = he.read().decode("utf-8", errors="replace") if he.fp is not None else ""
        raise SystemExit(f"Relay HTTP {he.code}: {err}") from he

    server_nick = str(hb.get("nickname") or desk["nickname"]).strip()
    if server_nick and server_nick != desk["nickname"]:
        desk = registry.rename_device("desktop", server_nick)
    registry.touch_heartbeat("desktop")

    print(
        json.dumps(
            {
                "ok": True,
                "slot": "desktop",
                "nickname": desk["nickname"],
                "online": bool(hb.get("online", True)),
                "disconnected_by_user": bool(hb.get("disconnected_by_user", False)),
            },
            indent=2,
            sort_keys=True,
        )
    )
    return 0


def _resolved_display_version() -> str:
    try:
        from core.version_resolver import resolve_runtime_version

        return str(
            resolve_runtime_version(
                repo_root=REPO_ROOT,
                release_meta_path=REPO_ROOT / "RELEASE_META.json",
            ).get("version")
            or APP_VERSION
        )
    except Exception:
        return APP_VERSION


def cmd_devices(args: argparse.Namespace) -> int:
    secrets_dir = Path(args.secrets_dir).expanduser().resolve()
    vault = cc.generate_owner_vault(secrets_dir)
    registry = DeviceRegistry(vault)
    reg_slots = registry.to_dict().get("slots") or {}
    devices: list[dict[str, Any]] = []
    for d in registry.list_active_devices():
        item = dict(d)
        prim = reg_slots.get(item.get("slot"))
        is_primary = (
            isinstance(prim, dict)
            and prim.get("status") == "active"
            and prim.get("nickname") == item.get("nickname")
            and prim.get("spki_sha256") == item.get("spki_sha256")
        )
        item["is_primary"] = is_primary
        item["role"] = "primary" if is_primary else "named"
        item["subslot_device_id"] = str(item.get("subslot_device_id") or item.get("nickname") or "").strip().lower()
        item["status"] = str(item.get("status") or "active")
        devices.append(item)
    if args.json:
        enriched = []
        for d in devices:
            item = dict(d)
            if "readiness" not in item:
                if d.get("slot") == "desktop":
                    try:
                        bridge = _load_desktop_daemon_mod()._bridge
                        adapter = bridge.select_os_ui_adapter(d.get("platform") or None)
                        item["readiness"] = adapter.readiness_probe()
                    except Exception:
                        item["readiness"] = {
                            "platform": d.get("platform", ""),
                            "background_ready": False,
                            "guide_ready": False,
                            "requires_elevation": False,
                        }
                else:
                    item["readiness"] = {
                        "platform": d.get("platform", ""),
                        "background_ready": False,
                        "foreground_ready": False,
                        "guide_ready": False,
                        "requires_elevation": False,
                    }
            enriched.append(item)
        print(
            json.dumps(
                {
                    "version": APP_VERSION,
                    "active_count": len(enriched),
                    "devices": enriched,
                    "revoked_spki_count": len(registry.revoked_spkis),
                },
                indent=2,
                sort_keys=True,
                ensure_ascii=False,
            )
        )
        return 0

    print(f"ChaosControl v{_resolved_display_version()} Active Devices ({len(devices)}):")
    if not devices:
        print("  (no devices enrolled)")
    for d in devices:
        print(
            f"  - [{d['slot']}] {d['nickname']} ({d['platform']}) "
            f"role={d['role']} subslot={d['subslot_device_id']} status={d['status']} "
            f"spki={d['spki_sha256'][:16]}... bus={d['queue_subpath']}"
        )
    return 0


def cmd_dispatch(args: argparse.Namespace) -> int:
    secrets_dir = Path(args.secrets_dir).expanduser().resolve()
    if not (secrets_dir / "owner_signing_key.pem").is_file():
        raise SystemExit(f"Vault not initialized in {secrets_dir}; run `init-and-seal` or `enroll-desktop` first.")
    vault = cc.generate_owner_vault(secrets_dir)
    registry = DeviceRegistry(vault)
    learning = LearningEngine(secrets_dir / "learning")

    task_dict = (
        load_task_file(args.task_file)
        if args.task_file
        else _parse_task_json_inline(args.task_json)
    )
    if args.target:
        _emit_nickname_notice_if_ascii(args.target)
    resolved_dev = resolve_target_device(
        registry,
        target=args.target or None,
        task=task_dict,
        app_or_domain=args.app or None,
        learned_preferences=learning.get_preferred_device_map(),
        enforce_heartbeat=not bool(args.skip_heartbeat_check),
    )

    if bool(args.no_batch_lease):
        raw_steps = list(task_dict.get("steps")) if isinstance(task_dict.get("steps"), list) else (
            [task_dict] if "cmd" in task_dict else []
        )
        raw_groups = task_dict.get("item_groups") if isinstance(task_dict.get("item_groups"), list) else []
        raw_waves = task_dict.get("waves") if isinstance(task_dict.get("waves"), list) else []
        if raw_groups or raw_waves:
            raise cc.UnleasedMutationError(
                "UNLEASED_MUTATION_FORBIDDEN: item_groups/waves dispatch cannot use --no-batch-lease without CampaignApprovalLease"
            )
        if any(cc.is_mutating_step(s) for s in raw_steps if isinstance(s, dict)):
            raise cc.UnleasedMutationError(
                "UNLEASED_MUTATION_FORBIDDEN: mutating dispatch cannot use --no-batch-lease without CampaignApprovalLease"
            )

    device_vault = _load_device_vault(vault, secrets_dir, resolved_dev)
    envelope_v3 = cc.seal_task_envelope_v3(
        task_dict,
        device_vault,
        target_nickname=resolved_dev["nickname"],
        target_slot=resolved_dev["slot"],
        target_device_spki_sha256=resolved_dev["spki_sha256"],
        batch_preauthorized=not bool(args.no_batch_lease),
        task_id=args.task_id,
        session_id=args.session_id,
        seq=args.seq,
        ttl_ms=args.ttl_ms,
        strict_cmd_check=True,
    )
    rendered = json.dumps(envelope_v3, indent=2, sort_keys=True, ensure_ascii=False) + "\n"

    if args.output:
        out_p = Path(args.output).expanduser().resolve()
        _write_0600(out_p, rendered)
        print(
            f"Dispatched ChaosEnvelope v3 ({envelope_v3['task_id']}) -> "
            f"{resolved_dev['nickname']} [{resolved_dev['slot']}] @ {out_p}"
        )
    elif args.bus_root:
        bus_root_p = Path(args.bus_root).expanduser().resolve()
        bus_p = _safe_bus_task_path(bus_root_p, resolved_dev["queue_subpath"], str(envelope_v3["task_id"]))
        for d in (bus_root_p, bus_root_p / "queue", bus_p.parent):
            d.mkdir(parents=True, exist_ok=True, mode=0o700)
            os.chmod(d, 0o700)
        _write_0600(bus_p, rendered)
        print(
            f"Queued ChaosEnvelope v3 ({envelope_v3['task_id']}) -> "
            f"{resolved_dev['nickname']} [{resolved_dev['slot']}] @ {bus_p}"
        )
    else:
        sys.stdout.write(rendered)
    return 0


def export_vault_bundle(
    secrets_dir: Path,
    *,
    output_path: Path | None = None,
    vault: dict[str, Any] | None = None,
    registry: DeviceRegistry | None = None,
) -> dict[str, Any]:
    """Export public signed registry metadata into a zero-secret v3 vault bundle (0600)."""
    from core.safe_fs import read_regular_file

    sec_dir = Path(secrets_dir).expanduser().resolve()
    if vault is None:
        required_vault_files = (
            "owner_signing_key.pem",
            "owner_signing_pub.spki.b64",
            "owner_e2ee_master.key",
            "owner_device_ecdh_key.pem",
            "owner_device_ecdh_pub.spki.b64",
            "owner_identity_lock.json",
        )
        for fname in required_vault_files:
            vf = sec_dir / fname
            if os.path.islink(vf) or not os.path.lexists(vf):
                raise SystemExit(
                    f"Vault incomplete or contains symlink ({fname}) in {sec_dir}; refusing to generate/overwrite keys during export."
                )
    reg_path = registry.path if registry is not None else (sec_dir / "registry.json")
    if os.path.islink(reg_path) or not os.path.lexists(reg_path):
        raise SystemExit(f"Missing or symlinked registry.json in {sec_dir}; refusing to export.")
    eff_vault = vault if vault is not None else cc.generate_owner_vault(sec_dir)
    eff_reg = registry if registry is not None else DeviceRegistry(eff_vault)
    raw_reg = read_regular_file(eff_reg.path, limit=1024 * 1024)
    if raw_reg is None:
        raise SystemExit(f"Refusing to read non-regular or oversized registry.json: {eff_reg.path}")
    reg_doc = parse_json_strict_bytes(raw_reg)
    eff_reg._verify_doc(reg_doc)
    raw_target = (
        Path(output_path).expanduser()
        if output_path is not None
        else (sec_dir / "chaos-control-e2ee-vault-v3.json")
    )
    if os.path.islink(raw_target):
        raise SystemExit(f"Refusing to write vault bundle through symlink: {raw_target}")
    target = raw_target.parent.resolve() / raw_target.name
    named_vault_meta: list[dict[str, str]] = []
    for named_entry in eff_reg.list_named_devices(slot="mobile"):
        n_nick = str(named_entry.get("nickname") or "").strip().lower()
        n_vault_file = f"mobile_pairing_vault_{n_nick}.json"
        n_vault_path = sec_dir / n_vault_file
        if os.path.lexists(n_vault_path) and not os.path.islink(n_vault_path):
            named_vault_meta.append({
                "device_nickname": n_nick,
                "subslot_device_id": str(named_entry.get("subslot_device_id") or n_nick),
                "device_spki_sha256": str(named_entry.get("spki_sha256") or ""),
                "vault_filename": n_vault_file,
            })
    bundle = {
        "schema": "chaos-control-e2ee-vault/v3",
        "owner_hash": str(eff_vault["owner_hash"]),
        "owner_kid": str(eff_vault["kid"]),
        "owner_pub_spki_b64": str(eff_vault["owner_pub_spki_b64"]),
        "files": {
            "registry.json": json.dumps(reg_doc, indent=2, sort_keys=True, ensure_ascii=False) + "\n",
        },
    }
    if named_vault_meta:
        bundle["named_mobile_vault_metadata"] = named_vault_meta
    _write_0600(target, json.dumps(bundle, indent=2, sort_keys=True) + "\n")
    return {"ok": True, "output_path": str(target), "owner_hash": bundle["owner_hash"]}


def cmd_export_vault_bundle(args: argparse.Namespace) -> int:
    secrets_dir = Path(args.secrets_dir).expanduser().resolve()
    out_p = Path(args.output).expanduser() if args.output else None
    info = export_vault_bundle(secrets_dir, output_path=out_p)
    print(json.dumps(info, indent=2, sort_keys=True))
    return 0


def cmd_revoke(args: argparse.Namespace) -> int:
    raw_sec = Path(args.secrets_dir).expanduser()
    with acquire_pairing_lock(raw_sec, label="revoke"):
        secrets_dir = raw_sec.resolve()
        vault = cc.generate_owner_vault(secrets_dir)
        registry = DeviceRegistry(vault)
        _emit_nickname_notice_if_ascii(args.nickname)
        revoked = registry.revoke_device(args.nickname)
        export_vault_bundle(secrets_dir, vault=vault, registry=registry)
        print(
            json.dumps(
                {
                    "ok": True,
                    "revoked_nickname": revoked["nickname"],
                    "slot": revoked["slot"],
                    "tombstoned_spki_sha256": revoked["spki_sha256"],
                },
                indent=2,
                sort_keys=True,
            )
        )
    return 0


def cmd_learn_digest(args: argparse.Namespace) -> int:
    secrets_dir = Path(args.secrets_dir).expanduser().resolve()
    learning = LearningEngine(secrets_dir / "learning")
    sys.stdout.write(learning.render_memory_digest())
    return 0


def cmd_self_test(args: argparse.Namespace) -> int:
    with tempfile.TemporaryDirectory() as td:
        vault = cc.generate_owner_vault(Path(td) / "secrets", owner_identifier="selftest@example.com")
        res = run_pre_packaging_security_self_test(vault)
        print(json.dumps({"ok": True, "checks": res}, indent=2, sort_keys=True))
    return 0


def cmd_bundle_desktop(args: argparse.Namespace) -> int:
    bundle_mod = _load_verify_bundle_mod()
    out_dir = Path(args.output_dir).expanduser().resolve()
    if args.verify_only:
        res = bundle_mod.verify_bundle_manifest(out_dir)
    else:
        build_res = bundle_mod.build_desktop_bundle(REPO_ROOT, out_dir)
        verify_res = bundle_mod.verify_bundle_manifest(out_dir)
        res = {**build_res, "verified_count": verify_res["verified_count"]}
    print(json.dumps(res, indent=2, sort_keys=True))
    return 0


DOCTOR_EXIT_CODES: dict[str, int] = {
    "ok": 0,
    "warn": 0,
    "fail": 1,
    "explicit_reject": 2,
    "cleanup_unconfirmed": 3,
    "already_running": 4,
    "timeout": 5,
    "cancelled": 6,
}

_DOCTOR_SENSITIVE_FILES: tuple[str, ...] = (
    "owner_signing_key.pem",
    "e2ee_master_key.hex",
    "owner_e2ee_master.key",
    "owner_device_ecdh_key.pem",
    "relay_hmac_secret.hex",
    "registry.json",
    "mobile_pairing_vault_v2.json",
    "android_release_keystore.p12",
    "android_keystore_pass.key",
)
_DOCTOR_SENSITIVE_GLOBS: tuple[str, ...] = ("*.pem", "*.key", "*.hex", "*.p12")


def _doctor_check_secrets_permissions(sec_dir: Path) -> dict[str, Any]:
    q_sec = shlex.quote(str(sec_dir))
    try:
        sec_st = sec_dir.lstat()
    except FileNotFoundError:
        return {
            "name": "secrets_permissions",
            "status": "fail",
            "detail": f"Secrets directory missing: {sec_dir}",
            "fix": f"./chaos-control enroll-desktop --nickname <nick> --platform linux --secrets-dir {q_sec}",
        }
    if stat.S_ISLNK(sec_st.st_mode):
        return {
            "name": "secrets_permissions",
            "status": "fail",
            "error_kind": "explicit_reject",
            "detail": f"Refusing symlink secrets directory: {sec_dir}",
            "fix": f"Replace symlink with a real 0700 directory at {q_sec}",
        }
    if not stat.S_ISDIR(sec_st.st_mode):
        return {
            "name": "secrets_permissions",
            "status": "fail",
            "detail": f"Secrets directory missing: {sec_dir}",
            "fix": f"./chaos-control enroll-desktop --nickname <nick> --platform linux --secrets-dir {q_sec}",
        }

    if os.name == "nt":
        return {
            "name": "secrets_permissions",
            "status": "pass",
            "detail": f"Secrets directory {sec_dir} exists (POSIX st_mode permission check skipped on Windows).",
        }

    bad_modes: list[str] = []
    symlink_files: list[str] = []
    dir_mode = sec_st.st_mode & 0o777
    if (dir_mode & 0o077) != 0:
        bad_modes.append(f"{sec_dir} (mode {oct(dir_mode)}, expected 0o700)")

    checked_paths: list[Path] = [sec_dir / name for name in _DOCTOR_SENSITIVE_FILES]
    for pattern in _DOCTOR_SENSITIVE_GLOBS:
        checked_paths.extend(sorted(sec_dir.glob(pattern)))
    with os.scandir(sec_dir) as it:
        for entry in sorted(it, key=lambda e: e.name):
            if entry.is_symlink():
                checked_paths.append(sec_dir / entry.name)

    seen: set[Path] = set()
    checked_count = 0
    for fpath in checked_paths:
        if fpath in seen:
            continue
        try:
            fst = fpath.lstat()
        except FileNotFoundError:
            continue
        if stat.S_ISLNK(fst.st_mode):
            seen.add(fpath)
            symlink_files.append(fpath.name)
            continue
        if not stat.S_ISREG(fst.st_mode):
            continue
        seen.add(fpath)
        checked_count += 1
        fmode = fst.st_mode & 0o777
        if (fmode & 0o077) != 0:
            bad_modes.append(f"{fpath.name} (mode {oct(fmode)}, expected 0o600)")

    if symlink_files:
        return {
            "name": "secrets_permissions",
            "status": "fail",
            "error_kind": "explicit_reject",
            "detail": f"Refusing symlink sensitive file(s): {', '.join(symlink_files)}",
            "fix": f"Replace symlink file(s) with regular 0600 files in {q_sec}",
        }

    if bad_modes:
        return {
            "name": "secrets_permissions",
            "status": "fail",
            "detail": f"Insecure permissions on: {', '.join(bad_modes)}",
            "fix": f"chmod 0700 {q_sec} && find {q_sec} -maxdepth 1 -type f -exec chmod 0600 {{}} +",
        }

    return {
        "name": "secrets_permissions",
        "status": "pass",
        "detail": f"Secrets directory {sec_dir} and {checked_count} sensitive file(s) are owner-only.",
    }


_RAW_HEX_SECRET_RE = re.compile(r"(?<![0-9a-fA-F])[0-9a-fA-F]{32,}(?![0-9a-fA-F])")


def _scrub_doctor_text(val: str) -> str:
    return _RAW_HEX_SECRET_RE.sub("[REDACTED_HEX]", str(scrub_sensitive_telemetry(val)))


def _doctor_check_spki_and_vault(sec_dir: Path) -> tuple[dict[str, Any], str | None]:
    q_sec = shlex.quote(str(sec_dir))
    if sec_dir.is_symlink():
        return (
            {
                "name": "spki_and_vault",
                "status": "fail",
                "error_kind": "explicit_reject",
                "detail": f"Refusing symlink secrets directory: {sec_dir}",
                "fix": f"Replace symlink with a real 0700 directory at {q_sec}",
            },
            None,
        )
    pub_path = sec_dir / "owner_signing_pub.spki.b64"
    priv_path = sec_dir / "owner_signing_key.pem"
    id_lock_path = sec_dir / "owner_identity_lock.json"
    reg_path = sec_dir / "registry.json"

    missing: list[str] = []
    non_regular: list[str] = []
    for p in (priv_path, pub_path, id_lock_path, reg_path):
        try:
            st = p.lstat()
        except FileNotFoundError:
            missing.append(p.name)
            continue
        if not stat.S_ISREG(st.st_mode):
            non_regular.append(p.name)
    if missing:
        return (
            {
                "name": "spki_and_vault",
                "status": "fail",
                "detail": f"Missing owner vault/registry file(s): {', '.join(missing)}",
                "fix": f"./chaos-control enroll-desktop --nickname <nick> --platform linux --secrets-dir {q_sec}",
            },
            None,
        )
    if non_regular:
        return (
            {
                "name": "spki_and_vault",
                "status": "fail",
                "error_kind": "explicit_reject",
                "detail": f"Refusing non-regular or symlink owner vault/registry file(s): {', '.join(non_regular)}",
                "fix": f"Replace symlink/non-regular file(s) with regular files in {q_sec}",
            },
            None,
        )

    try:
        owner_spki_b64 = _read_text_safe(pub_path, limit=65_536, label="owner public key").strip()
        owner_spki_der = base64.b64decode(owner_spki_b64, validate=True)
        if len(owner_spki_der) < 65:
            raise ValueError("Owner SPKI DER shorter than 65 bytes")
        expected_kid = hashlib.sha256(owner_spki_der).hexdigest()
    except Exception as exc:
        return (
            {
                "name": "spki_and_vault",
                "status": "fail",
                "detail": f"Invalid owner SPKI in {pub_path.name}: {exc}",
                "fix": f"Re-initialize vault or restore valid {shlex.quote(pub_path.name)} in {q_sec}",
            },
            None,
        )

    try:
        lock_doc = _read_strict_json_safe(id_lock_path, limit=65_536, label="owner identity lock")
        expected_owner_hash = str(lock_doc.get("owner_hash", "")).strip().lower()
        if not HEX64_RE.fullmatch(expected_owner_hash):
            raise ValueError("owner_hash is not a 64-char hex digest")
    except Exception as exc:
        return (
            {
                "name": "spki_and_vault",
                "status": "fail",
                "detail": f"Malformed {id_lock_path.name}: {exc}",
                "fix": f"Restore or regenerate {shlex.quote(str(id_lock_path))} via init-and-seal/enroll-desktop",
            },
            None,
        )

    try:
        reg_doc = _read_strict_json_safe(reg_path, limit=262_144, label="device registry")
        if not isinstance(reg_doc, dict):
            raise ValueError("registry.json is not a JSON object")
        is_v3 = str(reg_doc.get("version", "")) == REGISTRY_VERSION and reg_doc.get("schema") == REGISTRY_SCHEMA
        is_v4 = str(reg_doc.get("version", "")) == FLEET_REGISTRY_VERSION and reg_doc.get("schema") == FLEET_REGISTRY_SCHEMA
        if not (is_v3 or is_v4):
            raise ValueError("Unsupported registry.json schema/version")
        got_kid = str(reg_doc.get("owner_kid", "")).strip().lower()
        if not got_kid or not hmac.compare_digest(expected_kid.encode("ascii"), got_kid.encode("ascii")):
            raise ValueError("registry.json owner_kid mismatch")
        got_oh = str(reg_doc.get("owner_hash", "")).strip().lower()
        if not got_oh or not hmac.compare_digest(expected_owner_hash.encode("ascii"), got_oh.encode("ascii")):
            raise ValueError("registry.json owner_hash mismatch")

        sig_b64 = str(reg_doc.get("sig_b64", "")).strip()
        if not sig_b64:
            raise ValueError("Missing sig_b64 in registry.json")
        sig_der = base64.b64decode(sig_b64, validate=True)
        unsigned = {k: v for k, v in reg_doc.items() if k != "sig_b64"}
        unsigned_bytes = json.dumps(
            unsigned, sort_keys=True, separators=(",", ":"), ensure_ascii=False
        ).encode("utf-8")
        if not cc.ecdsa_p256_verify(owner_spki_der, REGISTRY_SIG_DOMAIN + unsigned_bytes, sig_der):
            raise ValueError("ECDSA P-256 signature verification failed on registry.json")

        slots = reg_doc.get("slots")
        if not isinstance(slots, dict) or any(k not in VALID_SLOTS for k in slots.keys()):
            raise ValueError("Invalid slots map in registry.json")

        revoked = {
            str(x).strip().lower()
            for x in reg_doc.get("revoked_spkis", [])
            if str(x).strip()
        }
        active_devices: list[str] = []
        active_desktop_nick: str | None = None
        active_spkis: set[str] = set()
        for slot_name in VALID_SLOTS:
            entry = slots.get(slot_name)
            if entry is None:
                continue
            if not isinstance(entry, dict):
                raise ValueError(f"Slot {slot_name} entry is malformed")
            if entry.get("status") != "active":
                continue
            nick = str(entry.get("nickname", "")).strip()
            dev_spki_b64 = str(entry.get("device_spki_b64", "")).strip()
            dev_spki_der = base64.b64decode(dev_spki_b64, validate=True)
            if len(dev_spki_der) < 65:
                raise ValueError(f"Device '{nick}' SPKI DER shorter than 65 bytes")
            computed_sha = hashlib.sha256(dev_spki_der).hexdigest()
            recorded_sha = str(entry.get("spki_sha256", "")).strip().lower()
            if not hmac.compare_digest(computed_sha.encode("ascii"), recorded_sha.encode("ascii")):
                raise ValueError(f"Device '{nick}' spki_sha256 does not match device_spki_b64")
            if recorded_sha in revoked:
                raise ValueError(f"Active device '{nick}' SPKI is listed in revoked_spkis")
            if recorded_sha in active_spkis:
                raise ValueError(f"Duplicate active hardware SPKI on device '{nick}'")
            active_spkis.add(recorded_sha)
            active_devices.append(f"{slot_name}:{nick}")
            if slot_name == "desktop":
                active_desktop_nick = nick

        named = reg_doc.get("named_devices")
        if named is not None:
            if not isinstance(named, dict):
                raise ValueError("Invalid named_devices map in registry.json")
            for nkey in sorted(named.keys()):
                nval = named[nkey]
                if not isinstance(nkey, str) or nkey in VALID_SLOTS or not NICKNAME_RE.fullmatch(nkey) or not isinstance(nval, dict):
                    raise ValueError(f"Invalid named_devices entry {nkey!r}")
                nslot = nval.get("slot")
                if nslot not in VALID_SLOTS:
                    raise ValueError(f"Invalid slot in named_devices[{nkey!r}]")
                nplat = nval.get("platform")
                valid_plats = MOBILE_PLATFORMS if nslot == "mobile" else DESKTOP_PLATFORMS
                if not isinstance(nplat, str) or nplat not in valid_plats:
                    raise ValueError(f"Invalid platform in named_devices[{nkey!r}]")
                prof = nval.get("device_profile")
                if prof is not None and prof != f"{nslot}-{nplat}":
                    raise ValueError(f"Invalid device_profile in named_devices[{nkey!r}]")
                nstatus = nval.get("status")
                if nstatus not in ("active", "revoked"):
                    raise ValueError(f"Invalid status in named_devices[{nkey!r}]")
                sub_id = nval.get("subslot_device_id")
                if sub_id is not None and (
                    not isinstance(sub_id, str)
                    or not SUBSLOT_ID_RE.fullmatch(sub_id)
                    or _RAW_UDID_RE.fullmatch(sub_id)
                ):
                    raise ValueError(f"Invalid subslot_device_id in named_devices[{nkey!r}]")
                if nval.get("nickname") != nkey:
                    raise ValueError(f"Nickname mismatch in named_devices[{nkey!r}]")
                dev_spki_b64 = str(nval.get("device_spki_b64", "")).strip()
                dev_spki_der = base64.b64decode(dev_spki_b64, validate=True)
                if len(dev_spki_der) < 65:
                    raise ValueError(f"Named device '{nkey}' SPKI DER shorter than 65 bytes")
                computed_sha = hashlib.sha256(dev_spki_der).hexdigest()
                recorded_sha = str(nval.get("spki_sha256", "")).strip().lower()
                if not hmac.compare_digest(computed_sha.encode("ascii"), recorded_sha.encode("ascii")):
                    raise ValueError(f"Named device '{nkey}' spki_sha256 does not match device_spki_b64")
                if nstatus == "active":
                    if recorded_sha in revoked:
                        raise ValueError(f"Active named device '{nkey}' SPKI is listed in revoked_spkis")
                    if recorded_sha in active_spkis:
                        raise ValueError(f"Duplicate active hardware SPKI on named device '{nkey}'")
                    active_spkis.add(recorded_sha)
                    active_devices.append(f"{nslot}:{nkey}")
    except Exception as exc:
        return (
            {
                "name": "spki_and_vault",
                "status": "fail",
                "detail": f"Vault/registry verification failed: {exc}",
                "fix": f"Inspect {shlex.quote(str(reg_path))} or re-enroll device cleanly",
            },
            None,
        )

    pins_file = sec_dir / "relay_spki_pins.json"
    if os.path.lexists(pins_file):
        is_non_reg_pin = False
        try:
            try:
                pin_st = pins_file.lstat()
            except FileNotFoundError:
                pin_st = None
            if pin_st is not None:
                is_non_reg_pin = not stat.S_ISREG(pin_st.st_mode)
                if is_non_reg_pin:
                    raise ValueError("refusing symlink or non-regular relay_spki_pins.json")
                pins_doc = _read_strict_json_safe(pins_file, limit=65_536, label="relay SPKI pins")
                if not isinstance(pins_doc, dict):
                    raise ValueError("relay_spki_pins.json must be a JSON object")
                for key in ("relay_spki_pin_sha256", "relay_next_spki_pin_sha256"):
                    val = str(pins_doc.get(key, "")).strip()
                    if not HEX64_RE.fullmatch(val):
                        raise ValueError(f"Pin '{key}' must match ^[0-9a-f]{{64}}$")
        except Exception as exc:
            err_chk: dict[str, Any] = {
                "name": "spki_and_vault",
                "status": "fail",
                "detail": scrub_sensitive_telemetry(f"Invalid {pins_file.name}: {exc}"),
                "fix": f"Regenerate {shlex.quote(str(pins_file))} via ./chaos-control init-and-seal",
            }
            if is_non_reg_pin:
                err_chk["error_kind"] = "explicit_reject"
            return (err_chk, active_desktop_nick)

    dev_summary = ", ".join(active_devices) if active_devices else "none"
    return (
        {
            "name": "spki_and_vault",
            "status": "pass",
            "detail": f"Owner vault & registry signature valid (kid={expected_kid[:16]}..., active={dev_summary}).",
        },
        active_desktop_nick,
    )


def _doctor_check_queue_bus(bus_path: Path, active_desktop_nick: str | None) -> dict[str, Any]:
    targets: list[Path] = [bus_path]
    if active_desktop_nick:
        targets.extend([
            bus_path / "queue",
            bus_path / "results",
            bus_path / "queue" / active_desktop_nick,
            bus_path / "results" / active_desktop_nick,
        ])

    missing: list[str] = []
    symlinks: list[str] = []
    unwritable: list[str] = []
    loose_perms: list[str] = []

    for tgt in targets:
        if tgt.is_symlink():
            symlinks.append(str(tgt))
            continue
        if not tgt.is_dir():
            missing.append(str(tgt))
            continue
        if not os.access(tgt, os.W_OK | os.X_OK):
            unwritable.append(str(tgt))
        if os.name != "nt":
            mode = tgt.stat().st_mode & 0o777
            if (mode & 0o022) != 0:
                loose_perms.append(f"{tgt} (mode {oct(mode)})")

    if symlinks:
        return {
            "name": "queue_bus",
            "status": "fail",
            "error_kind": "explicit_reject",
            "detail": f"Refusing symlink queue bus path(s): {', '.join(symlinks)}",
            "fix": "Replace symlink queue bus directories with real 0700 directories",
        }

    if missing or unwritable or loose_perms:
        problems: list[str] = []
        if missing:
            problems.append(f"missing: {', '.join(missing)}")
        if unwritable:
            problems.append(f"not writable: {', '.join(unwritable)}")
        if loose_perms:
            problems.append(f"group/world writable: {', '.join(loose_perms)}")
        mkdir_targets = " ".join(shlex.quote(str(p)) for p in targets)
        return {
            "name": "queue_bus",
            "status": "fail",
            "detail": "; ".join(problems),
            "fix": f"mkdir -p {mkdir_targets} && chmod 0700 {mkdir_targets}",
        }

    return {
        "name": "queue_bus",
        "status": "pass",
        "detail": f"Queue bus {bus_path} is writable with owner-only write permissions.",
    }


def _doctor_check_systemd_service(
    *,
    home: Path,
    manifest_path: Path,
    skip_systemd: bool,
    svc_mod: Any,
    systemctl_runner: Callable[[list[str]], Any] | None,
    active_desktop_nick: str | None = None,
) -> dict[str, Any]:
    nick_token = shlex.quote(active_desktop_nick) if active_desktop_nick else "<nick>"
    legacy = svc_mod.detect_legacy_v1_artifacts(home_dir=home)
    legacy_warn = (
        f"Legacy v1.0.0 artifacts detected ({', '.join(legacy['unit_names']) or legacy['relay_dir']})"
        if legacy.get("detected")
        else ""
    )

    if skip_systemd or not sys.platform.startswith("linux"):
        if legacy_warn:
            return {
                "name": "systemd_service",
                "status": "warn",
                "detail": f"Systemd activation check skipped; {legacy_warn}.",
                "fix": f"./chaos-control enroll-desktop --nickname {nick_token} --platform linux --reconnect --migrate-legacy",
            }
        return {
            "name": "systemd_service",
            "status": "pass",
            "detail": "Systemd check skipped (--skip-systemd or non-Linux platform).",
        }

    if not manifest_path.is_file():
        detail = f"Service manifest missing: {manifest_path}"
        if legacy_warn:
            detail = f"{detail}; {legacy_warn}"
        return {
            "name": "systemd_service",
            "status": "fail",
            "detail": detail,
            "fix": f"./chaos-control enroll-desktop --nickname {nick_token} --platform linux --reconnect --install-service",
        }

    cmd = ["systemctl", "--user", "is-active", "chaos-control-desktop.service"]
    try:
        if systemctl_runner is not None:
            proc = systemctl_runner(cmd)
            rc = int(getattr(proc, "returncode", 1))
            out = str(getattr(proc, "stdout", "") or "").strip()
        elif shutil.which("systemctl") is None:
            return {
                "name": "systemd_service",
                "status": "fail",
                "detail": "systemctl binary not found in PATH",
                "fix": "Ensure systemd user session is available or run doctor with --skip-systemd",
            }
        else:
            proc = subprocess.run(cmd, capture_output=True, text=True, check=False, timeout=10.0)
            rc = proc.returncode
            out = (proc.stdout or "").strip()
    except (subprocess.TimeoutExpired, TimeoutError):
        return {
            "name": "systemd_service",
            "status": "fail",
            "error_kind": "timeout",
            "detail": "Timed out checking chaos-control-desktop.service status",
            "fix": "Retry doctor or pass --skip-systemd if systemd user session is hung",
        }
    except PermissionError:
        return {
            "name": "systemd_service",
            "status": "fail",
            "error_kind": "explicit_reject",
            "detail": "Permission denied querying systemd user session",
            "fix": "Check XDG_RUNTIME_DIR ownership or run doctor with --skip-systemd",
        }

    if rc != 0 or (out and out != "active"):
        detail = f"chaos-control-desktop.service is not active (state={out or f'rc={rc}'})"
        if legacy_warn:
            detail = f"{detail}; {legacy_warn}"
        return {
            "name": "systemd_service",
            "status": "fail",
            "detail": detail,
            "fix": "systemctl --user daemon-reload && systemctl --user enable --now chaos-control-desktop.service",
        }

    if legacy_warn:
        return {
            "name": "systemd_service",
            "status": "warn",
            "detail": f"chaos-control-desktop.service is active, but {legacy_warn}.",
            "fix": f"./chaos-control enroll-desktop --nickname {nick_token} --platform linux --reconnect --migrate-legacy",
        }

    return {
        "name": "systemd_service",
        "status": "pass",
        "detail": f"Service manifest present ({manifest_path}) and chaos-control-desktop.service is active.",
    }


def _doctor_check_path_wrapper(
    *,
    bin_path: Path,
    install_path: Path,
    path_env: str | None,
) -> dict[str, Any]:
    wrapper = bin_path / "chaos-control"
    q_inst = shlex.quote(str(install_path))
    q_bin = shlex.quote(str(bin_path))
    q_wrap = shlex.quote(str(wrapper))
    resolved_target: Path | None = None
    in_bin_dir = False

    if wrapper.is_symlink() or wrapper.exists():
        in_bin_dir = True
        try:
            resolved_target = wrapper.resolve(strict=True)
        except OSError:
            return {
                "name": "path_wrapper",
                "status": "fail",
                "detail": f"Broken wrapper symlink: {wrapper}",
                "fix": f"./upgrade-desktop.sh --dest {q_inst} --bin-dir {q_bin}",
            }
        if not resolved_target.is_file() or not os.access(wrapper, os.X_OK):
            q_target = shlex.quote(str(resolved_target))
            return {
                "name": "path_wrapper",
                "status": "fail",
                "detail": f"Wrapper {wrapper} is not an executable file",
                "fix": f"chmod +x {q_target} && ln -sfn {q_target} {q_wrap}",
            }
    else:
        which_path = shutil.which("chaos-control", path=path_env)
        if which_path:
            w_p = Path(which_path)
            try:
                resolved_target = w_p.resolve(strict=True)
            except OSError:
                resolved_target = None
            if resolved_target is None or not resolved_target.is_file() or not os.access(w_p, os.X_OK):
                resolved_target = None
        if resolved_target is None:
            return {
                "name": "path_wrapper",
                "status": "fail",
                "detail": f"Executable wrapper not found at {wrapper} or in PATH",
                "fix": f"./upgrade-desktop.sh --dest {q_inst} --bin-dir {q_bin}",
            }

    raw_path = os.environ.get("PATH", "") if path_env is None else path_env
    path_entries: set[Path] = set()
    for seg in raw_path.split(os.pathsep):
        if not seg.strip():
            continue
        try:
            path_entries.add(Path(seg).expanduser().resolve())
        except OSError:
            continue

    bin_resolved = bin_path.expanduser().resolve()
    if bin_resolved not in path_entries:
        return {
            "name": "path_wrapper",
            "status": "warn",
            "detail": f"Wrapper resolves ({resolved_target}), but {bin_path} is missing from $PATH.",
            "fix": f'export PATH={q_bin}:"$PATH"',
        }
    if not in_bin_dir:
        q_target = shlex.quote(str(resolved_target))
        return {
            "name": "path_wrapper",
            "status": "warn",
            "detail": f"chaos-control resolved via PATH ({resolved_target}), but {wrapper} is absent.",
            "fix": f"ln -sfn {q_target} {q_wrap}",
        }

    return {
        "name": "path_wrapper",
        "status": "pass",
        "detail": f"Wrapper {wrapper} -> {resolved_target} is executable and in $PATH.",
    }


def _doctor_check_browser_and_shaft_readiness(
    *,
    home: Path,
    path_env: str | None = None,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Check #6 (ADR-008): read-only browser live-attach, isolated Playwright venv & SHAFT readiness."""
    runtime_root = home / ".chaos-control" / "runtime"
    shaft_root = runtime_root / "shaft"
    lease_path = runtime_root / "shaft-mcp-lease.json"

    def _which_scoped(name: str) -> str | None:
        return shutil.which(name, path=path_env) if path_env is not None else shutil.which(name)

    playwright_available = False
    shaft_cli_installed = False
    shaft_mcp_installed = False
    shaft_mcp_connected = False
    devtools_port_present = False
    live_browser_attach_ready = False

    desktop_dir = str(REPO_ROOT / "desktop-agent")
    if desktop_dir not in sys.path:
        sys.path.insert(0, desktop_dir)

    try:
        from playwright_worker import resolve_browser_venv_python

        venv_py = resolve_browser_venv_python(runtime_root, home=home)
        if venv_py is not None:
            playwright_available = True
    except Exception:
        pass

    if not playwright_available:
        try:
            import importlib.util as _ilu

            playwright_available = bool(_which_scoped("playwright") or _ilu.find_spec("playwright") is not None)
        except Exception:
            playwright_available = bool(_which_scoped("playwright"))

    def _is_exec_file(p: Path) -> bool:
        try:
            return p.is_file() and os.access(p, os.X_OK)
        except OSError:
            return False

    cli_cands = [shaft_root / "bin" / "shaft-cli", shaft_root / "bin" / "shaft-cli.cmd"]
    mcp_cands = [shaft_root / "bin" / "shaft-mcp", shaft_root / "bin" / "shaft-mcp.cmd"]
    shaft_cli_installed = any(_is_exec_file(p) for p in cli_cands) or bool(_which_scoped("shaft-cli"))
    shaft_mcp_installed = any(_is_exec_file(p) for p in mcp_cands) or bool(_which_scoped("shaft-mcp"))

    # Read-only lease check for warm shaft-mcp connection without spawning JVM or hitting network
    try:
        from shaft_mcp_client import read_shaft_mcp_lease

        lease_doc = read_shaft_mcp_lease(lease_path)
        if (
            isinstance(lease_doc, dict)
            and isinstance(lease_doc.get("port"), int)
            and not isinstance(lease_doc.get("port"), bool)
            and 1 <= lease_doc["port"] <= 65535
        ):
            shaft_mcp_connected = True
    except Exception:
        shaft_mcp_connected = False

    try:
        from browser_bridge import default_user_data_dirs, discover_devtools_active_port

        for ch, root_dir in default_user_data_dirs("auto", home=home):
            try:
                found = discover_devtools_active_port(ch, user_data_dir=root_dir, probe_timeout_s=0.15)
                if found.get("ok"):
                    devtools_port_present = True
                    break
            except Exception:
                continue
    except Exception:
        devtools_port_present = False

    browser_engines = {
        "playwright": playwright_available,
        "shaft-mcp": bool(shaft_mcp_installed or shaft_mcp_connected),
        "shaft-cli": shaft_cli_installed,
    }
    any_engine = any(browser_engines.values())
    live_browser_attach_ready = bool(devtools_port_present and any_engine)

    flags: dict[str, Any] = {
        "live_browser_attach_ready": live_browser_attach_ready,
        "devtools_active_port_present": devtools_port_present,
        "playwright_available": playwright_available,
        "shaft_cli_installed": shaft_cli_installed,
        "shaft_mcp_installed": shaft_mcp_installed,
        "shaft_mcp_connected": shaft_mcp_connected,
        "browser_engines": browser_engines,
    }
    if any_engine:
        detail = (
            f"Browser engines ready (playwright={playwright_available}, shaft_cli={shaft_cli_installed}, "
            f"shaft_mcp={shaft_mcp_installed}, shaft_mcp_connected={shaft_mcp_connected}, "
            f"live_attach={live_browser_attach_ready})."
        )
        check: dict[str, Any] = {
            "name": "browser_and_shaft_readiness",
            "status": "pass",
            "detail": detail,
            **flags,
        }
    else:
        check = {
            "name": "browser_and_shaft_readiness",
            "status": "warn",
            "detail": (
                f"No browser engine installed yet (playwright={playwright_available}, "
                f"shaft_mcp={shaft_mcp_installed}, live_attach={live_browser_attach_ready})."
            ),
            "fix": "./chaos-control browser-setup --install-playwright",
            **flags,
        }
    return check, flags


_GH_TOKEN_VERIFY_CMD_LINUX = (
    "systemctl --user show-environment | grep '^GH_TOKEN=' "
    "| grep -cvE '^GH_TOKEN=[$]?[\"'\\'']?[[:space:]]*[\"'\\'']?$'"
)
_GH_TOKEN_FIX_HINT_SHELL_GENERIC = (
    "Export GH_TOKEN without shell history (bash/zsh: 'read -rs GH_TOKEN && export GH_TOKEN'; "
    "POSIX sh/PowerShell: load it from your secret store or env file). "
    "Note: 'gh auth login' configures gh CLI hosts/keyring only and does not set GH_TOKEN."
)
_GH_TOKEN_FIX_HINT_SYSTEMD_LINUX = (
    "Load GH_TOKEN into the systemd user environment with "
    "'systemctl --user import-environment GH_TOKEN' (immediate) or an owner-only (0600) "
    "~/.config/environment.d/*.conf file (applies after re-login or "
    "'systemctl --user daemon-reexec'); a unit's EnvironmentFile= only applies to that unit. "
    f"Verify with: {_GH_TOKEN_VERIFY_CMD_LINUX}"
)
_GH_TOKEN_FIX_HINT_SHELL_LINUX = f"{_GH_TOKEN_FIX_HINT_SHELL_GENERIC} {_GH_TOKEN_FIX_HINT_SYSTEMD_LINUX}"


def _gh_token_fix_hint(*, systemd_only: bool = False) -> str:
    if not sys.platform.startswith("linux"):
        return _GH_TOKEN_FIX_HINT_SHELL_GENERIC
    return _GH_TOKEN_FIX_HINT_SYSTEMD_LINUX if systemd_only else _GH_TOKEN_FIX_HINT_SHELL_LINUX


def _systemd_env_has_gh_token(stdout: str) -> bool:
    found = False
    for line in (stdout or "").splitlines():
        if not line.startswith("GH_TOKEN="):
            continue
        val = line[9:].strip()
        if val.startswith("$") and len(val) >= 3 and val[1] == val[-1] and val[1] in ('"', "'"):
            val = val[2:-1].strip()
        elif len(val) >= 2 and val[0] == val[-1] and val[0] in ('"', "'"):
            val = val[1:-1].strip()
        found = bool(val)
    return found


def _doctor_check_gh_token(
    *,
    skip_systemd: bool,
    systemctl_runner: Callable[[list[str]], Any] | None,
) -> dict[str, Any]:
    """Check GH_TOKEN presence in current (and, when live, systemd user) env without reading/logging values."""
    has_gh_token = bool((os.environ.get("GH_TOKEN") or "").strip())
    has_github_token = bool((os.environ.get("GITHUB_TOKEN") or "").strip())
    if not has_gh_token:
        detail = (
            "GH_TOKEN is unset or empty (GITHUB_TOKEN is set as fallback, value redacted); "
            "GitHub CLI and broker operations requiring GH_TOKEN may warn or fail."
            if has_github_token
            else "GH_TOKEN is unset or empty in the current environment; "
            "GitHub CLI and broker operations requiring GH_TOKEN may warn or fail."
        )
        return {
            "name": "gh_token",
            "status": "warn",
            "detail": detail,
            "fix": _gh_token_fix_hint(systemd_only=False),
        }

    if (
        not skip_systemd
        and sys.platform.startswith("linux")
        and systemctl_runner is None
        and shutil.which("systemctl") is not None
    ):
        try:
            proc = subprocess.run(
                ["systemctl", "--user", "show-environment"],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                check=False,
                timeout=5.0,
            )
        except (subprocess.TimeoutExpired, TimeoutError, PermissionError, OSError, UnicodeError, ValueError):
            return {
                "name": "gh_token",
                "status": "pass",
                "detail": (
                    "GH_TOKEN is set in current environment (value redacted; "
                    "systemd user environment check unavailable)."
                ),
            }
        if proc.returncode != 0:
            return {
                "name": "gh_token",
                "status": "pass",
                "detail": (
                    "GH_TOKEN is set in current environment (value redacted; "
                    "systemd user environment check unavailable)."
                ),
            }
        if not _systemd_env_has_gh_token(proc.stdout or ""):
            return {
                "name": "gh_token",
                "status": "warn",
                "detail": (
                    "GH_TOKEN is set in current environment, but missing or empty in "
                    "systemd user environment (values redacted)."
                ),
                "fix": _gh_token_fix_hint(systemd_only=True),
            }

    return {
        "name": "gh_token",
        "status": "pass",
        "detail": "GH_TOKEN is set in the environment (value redacted).",
    }


def run_doctor_checks(
    *,
    secrets_dir: str | Path | None = None,
    bus_root: str | Path | None = None,
    install_dir: str | Path | None = None,
    bin_dir: str | Path | None = None,
    service_manifest: str | Path | None = None,
    skip_systemd: bool = False,
    home_dir: Path | None = None,
    systemctl_runner: Callable[[list[str]], Any] | None = None,
    path_env: str | None = None,
) -> dict[str, Any]:
    """Run read-only local node health diagnostics across permissions, vault/SPKI, bus, systemd, PATH, browser/SHAFT, and GH_TOKEN."""
    home = (home_dir or Path.home()).expanduser().resolve()
    sec_dir = (
        Path(secrets_dir).expanduser()
        if secrets_dir
        else (home / ".chaos-control" / "secrets")
    )
    bus_path = (
        Path(bus_root).expanduser()
        if bus_root
        else (home / ".chaos-control" / "bus")
    )
    inst_path = (
        Path(install_dir).expanduser().resolve()
        if install_dir
        else Path(os.environ.get("CHAOS_CONTROL_HOME") or (home / ".local" / "share" / "chaos-control"))
        .expanduser()
        .resolve()
    )
    bin_path = (
        Path(bin_dir).expanduser().resolve()
        if bin_dir
        else Path(os.environ.get("CHAOS_CONTROL_BIN_DIR") or (home / ".local" / "bin"))
        .expanduser()
        .resolve()
    )

    svc_mod = _load_install_service_mod()
    manifest_path = (
        Path(service_manifest).expanduser().resolve()
        if service_manifest
        else svc_mod.default_service_manifest_path("linux", home_dir=home)
    )

    c_perms = _doctor_check_secrets_permissions(sec_dir)
    c_vault, active_desktop_nick = _doctor_check_spki_and_vault(sec_dir)
    c_bus = _doctor_check_queue_bus(bus_path, active_desktop_nick)
    c_systemd = _doctor_check_systemd_service(
        home=home,
        manifest_path=manifest_path,
        skip_systemd=skip_systemd,
        svc_mod=svc_mod,
        systemctl_runner=systemctl_runner,
        active_desktop_nick=active_desktop_nick,
    )
    c_path = _doctor_check_path_wrapper(
        bin_path=bin_path,
        install_path=inst_path,
        path_env=path_env,
    )
    c_browser, browser_flags = _doctor_check_browser_and_shaft_readiness(
        home=home,
        path_env=path_env,
    )
    c_gh_token = _doctor_check_gh_token(
        skip_systemd=skip_systemd,
        systemctl_runner=systemctl_runner,
    )

    checks = [c_perms, c_vault, c_bus, c_systemd, c_path, c_browser, c_gh_token]
    for chk in checks:
        if "detail" in chk:
            chk["detail"] = _scrub_doctor_text(str(chk["detail"]))
        if "fix" in chk:
            chk["fix"] = _scrub_doctor_text(str(chk["fix"]))

    has_fail = any(c["status"] == "fail" for c in checks)
    has_warn = any(c["status"] == "warn" for c in checks)
    overall = "fail" if has_fail else ("warn" if has_warn else "pass")

    exit_reason = "ok"
    if has_fail:
        exit_reason = "fail"
        priority = ("cancelled", "timeout", "already_running", "cleanup_unconfirmed", "explicit_reject", "fail")
        kinds = {str(c.get("error_kind") or "fail") for c in checks if c["status"] == "fail"}
        for candidate in priority:
            if candidate in kinds:
                exit_reason = candidate
                break
    elif has_warn:
        exit_reason = "warn"

    readiness = _doctor_readiness_booleans()
    readiness.update(
        {
            "live_browser_attach_ready": bool(browser_flags["live_browser_attach_ready"]),
            "playwright_available": bool(browser_flags["playwright_available"]),
            "shaft_mcp_installed": bool(browser_flags["shaft_mcp_installed"]),
            "shaft_mcp_connected": bool(browser_flags["shaft_mcp_connected"]),
        }
    )

    return {
        "ok": not has_fail,
        "status": overall,
        "exit_reason": exit_reason,
        "exit_code": DOCTOR_EXIT_CODES[exit_reason],
        "checks": checks,
        "readiness": readiness,
    }


def _doctor_readiness_booleans() -> dict[str, bool]:
    try:
        from core.bench_runner import doctor_readiness_booleans

        return doctor_readiness_booleans()
    except Exception:
        return {
            "hud_capture_exclusion": False,
            "input_origin_discrimination": False,
            "wayland_portal_stream_ready": False,
            "audio_vad_ready": False,
            "gpu_vram_budget_ok": False,
            "spdx_worker_policy_ok": False,
        }


def _emit_doctor_report(report: dict[str, Any], *, as_json: bool) -> int:
    if as_json:
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        print(f"ChaosControl v{_resolved_display_version()} Doctor ({report['status'].upper()}):")
        for chk in report["checks"]:
            tag = chk["status"].upper()
            print(f"  [{tag}] {chk['name']}: {chk['detail']}")
            if chk.get("fix"):
                print(f"         fix: {chk['fix']}")
    return int(report.get("exit_code", 0 if report.get("ok") else 1))


def cmd_bench(args: argparse.Namespace) -> int:
    from core.bench_runner import run_bench

    report = run_bench(
        output_dir=args.output or None,
        ci_synthetic=bool(args.ci_synthetic),
        with_local_gpu=bool(args.with_local_gpu),
    )
    if args.json or True:
        print(json.dumps(report, indent=2, sort_keys=True))
    return 0 if report.get("ok") else 1


def _mcp_host_snippet(host: str) -> dict[str, Any]:
    return {
        "mcpServers": {
            "chaos-control": {
                "command": "python3",
                "args": ["mcp_server.py", "--slot", "desktop"],
            }
        },
        "host": host,
    }


def cmd_mcp(args: argparse.Namespace) -> int:
    from core.safe_fs import atomic_write_regular_file, read_regular_file

    host = (args.connect or "").strip().lower()
    snippet = _mcp_host_snippet(host or "stdio")
    if args.print_config and not host:
        print(json.dumps(snippet, indent=2, sort_keys=True))
        return 0
    if host:
        allowed = {"claude", "codex", "cursor", "opencode", "grok", "gemini", "antigravity"}
        if host not in allowed:
            print(json.dumps({"ok": False, "error": "unknown host"}, sort_keys=True))
            return 2
        cfg_path = Path(args.config_path) if args.config_path else None
        existing: dict[str, Any] = {}
        if cfg_path and cfg_path.exists():
            raw = read_regular_file(cfg_path, limit=256 * 1024)
            if raw:
                loaded = json.loads(raw.decode("utf-8"))
                if isinstance(loaded, dict):
                    existing = loaded
            backup = cfg_path.with_suffix(cfg_path.suffix + ".chaos-bak")
            atomic_write_regular_file(backup, (json.dumps(existing, indent=2, sort_keys=True) + "\n").encode("utf-8"), mode=0o600)
        merged = dict(existing)
        servers = dict(merged.get("mcpServers") or {})
        servers["chaos-control"] = snippet["mcpServers"]["chaos-control"]
        merged["mcpServers"] = servers
        if cfg_path:
            atomic_write_regular_file(
                cfg_path,
                (json.dumps(merged, indent=2, sort_keys=True) + "\n").encode("utf-8"),
                mode=0o600,
            )
        print(json.dumps({"ok": True, "host": host, "merged_keys": sorted(merged.keys())}, sort_keys=True))
        return 0
    if args.print_config:
        print(json.dumps(snippet, indent=2, sort_keys=True))
        return 0
    import mcp_server

    argv = ["--slot", "desktop"]
    if args.headless:
        argv.append("--headless")
    return int(mcp_server.main(argv))


def _ensure_private_setup_dir(path: Path) -> Path:
    if path.is_symlink():
        raise PermissionError(f"Refusing symlink runtime directory: {path}")
    path.mkdir(parents=True, exist_ok=True, mode=0o700)
    if os.name != "nt":
        os.chmod(path, 0o700)
    return path.resolve()


PINNED_PLAYWRIGHT_VERSION = "1.52.0"


def _validate_runtime_dir_path(raw: str | Path | None, default: Path) -> Path:
    if raw is None or not str(raw).strip():
        return default.expanduser().resolve()
    text = str(raw).strip()
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in text):
        raise ValueError("runtime_dir contains control characters")
    if text.startswith("-"):
        raise ValueError("runtime_dir must not start with '-'")
    p = Path(text).expanduser()
    if ".." in p.parts or any(part.startswith("-") for part in p.parts):
        raise ValueError("runtime_dir contains traversal or option-like path segment")
    if p.is_symlink():
        raise PermissionError(f"Refusing symlink runtime directory: {p}")
    return p.resolve()


def run_browser_setup(
    *,
    install_playwright: bool = False,
    install_shaft: bool = False,
    verify_live_attach: bool = False,
    browser_channel: str = "auto",
    runtime_dir: str | Path | None = None,
    user_data_dir: str | Path | None = None,
    dry_run: bool = False,
    home_dir: Path | None = None,
    subprocess_runner: Callable[..., Any] | None = None,
) -> dict[str, Any]:
    """Zero-root ADR-008 browser-setup bootstrapper (isolated browser-venv, pinned SHAFT, Chrome 136+ attach check)."""
    home = (home_dir or Path.home()).expanduser().resolve()
    rt_root = _validate_runtime_dir_path(runtime_dir, home / ".chaos-control" / "runtime")
    venv_dir = rt_root / "browser-venv"
    shaft_dir = rt_root / "shaft"
    desktop_dir = str(REPO_ROOT / "desktop-agent")
    if desktop_dir not in sys.path:
        sys.path.insert(0, desktop_dir)

    from browser_bridge import (
        BrowserBridgeError,
        CDP_ATTACH_CONSENT_REQUIRED,
        DEVTOOLS_ACTIVE_PORT_MISSING,
        DEVTOOLS_PORT_STALE,
        discover_devtools_active_port,
        redact_devtools_ws_url,
    )
    from playwright_worker import scrub_worker_env

    actions: list[dict[str, Any]] = []
    overall_ok = True
    venv_python = (
        venv_dir / "Scripts" / "python.exe" if os.name == "nt" else venv_dir / "bin" / "python"
    )
    runner = subprocess_runner or subprocess.run

    if install_playwright:
        plan_cmds = [
            [sys.executable, "-m", "venv", str(venv_dir)],
            [str(venv_python), "-m", "pip", "install", f"playwright=={PINNED_PLAYWRIGHT_VERSION}"],
            [str(venv_python), "-m", "playwright", "install", "chromium"],
        ]
        if dry_run:
            actions.append(
                {
                    "action": "install_playwright",
                    "ok": True,
                    "dry_run": True,
                    "playwright_version": PINNED_PLAYWRIGHT_VERSION,
                    "venv_dir": str(venv_dir),
                    "venv_python": str(venv_python),
                    "commands": plan_cmds,
                    "mutates_system_site_packages": False,
                }
            )
        else:
            _ensure_private_setup_dir(rt_root)
            if venv_dir.is_symlink():
                raise PermissionError(f"Refusing symlink browser-venv path: {venv_dir}")
            clean_env = scrub_worker_env()
            step_ok = True
            detail = "Isolated browser-venv provisioned with Playwright Chromium."
            for idx, argv in enumerate(plan_cmds):
                proc = runner(argv, shell=False, env=clean_env, capture_output=True, text=True, timeout=600)
                if idx == 0 and venv_dir.exists() and not venv_dir.is_symlink() and os.name != "nt":
                    os.chmod(venv_dir, 0o700)
                if int(getattr(proc, "returncode", 1)) != 0:
                    step_ok = False
                    overall_ok = False
                    stderr = _scrub_doctor_text(str(getattr(proc, "stderr", "") or getattr(proc, "stdout", "")).strip())
                    detail = f"Command {argv[0]} failed: {stderr[:300]}"
                    break
            actions.append(
                {
                    "action": "install_playwright",
                    "ok": step_ok,
                    "dry_run": False,
                    "playwright_version": PINNED_PLAYWRIGHT_VERSION,
                    "venv_dir": str(venv_dir),
                    "venv_python": str(venv_python),
                    "mutates_system_site_packages": False,
                    "detail": detail,
                }
            )

    if install_shaft:
        from shaft_mcp_bridge import build_shaft_bootstrap_plan

        plan = build_shaft_bootstrap_plan(runtime_root=shaft_dir)
        tool_index_path = shaft_dir / "tool-index.json"
        sha256_verified = False
        if not dry_run:
            _ensure_private_setup_dir(rt_root)
            _ensure_private_setup_dir(shaft_dir)
            _ensure_private_setup_dir(shaft_dir / "bin")
        if tool_index_path.is_file() and not tool_index_path.is_symlink():
            try:
                from shaft_mcp_client import load_tool_index_from_file

                idx = load_tool_index_from_file(tool_index_path)
                sha256_verified = bool(idx.get("sha256"))
            except Exception:
                sha256_verified = False
        actions.append(
            {
                "action": "install_shaft",
                "ok": True,
                "dry_run": bool(dry_run),
                "plan": plan,
                "tool_index_path": str(tool_index_path),
                "tool_index_verified": sha256_verified,
                "requires_elevation": False,
            }
        )

    if verify_live_attach:
        try:
            found = discover_devtools_active_port(
                browser_channel,
                user_data_dir=user_data_dir,
            )
            actions.append(
                {
                    "action": "verify_live_attach",
                    "ok": True,
                    "channel": found.get("channel"),
                    "port": found.get("port"),
                    "pid": found.get("pid"),
                    "ws_url_redacted": found.get("ws_url_redacted"),
                    "guidance": "Chrome 136+/144+ DevToolsActivePort verified on 127.0.0.1.",
                }
            )
        except BrowserBridgeError as exc:
            overall_ok = False
            guidance = (
                "Open chrome://inspect/#remote-debugging in Chrome 136+/144+ and toggle remote debugging ON, "
                "then accept the one-time 'Allow remote debugging?' prompt."
            )
            if exc.error_code == DEVTOOLS_PORT_STALE:
                guidance = "Chrome exited or debugging port is stale. Restart Chrome and verify chrome://inspect/#remote-debugging."
            elif exc.error_code == CDP_ATTACH_CONSENT_REQUIRED:
                guidance = "Click 'Allow' on Chrome's local 'Allow remote debugging?' dialog."
            actions.append(
                {
                    "action": "verify_live_attach",
                    "ok": False,
                    "error_code": exc.error_code,
                    "detail": redact_devtools_ws_url(str(exc)),
                    "guidance": guidance,
                }
            )

    chk, flags = _doctor_check_browser_and_shaft_readiness(home=home)
    return {
        "ok": overall_ok,
        "runtime_dir": str(rt_root),
        "browser_venv_dir": str(venv_dir),
        "shaft_dir": str(shaft_dir),
        "dry_run": bool(dry_run),
        "actions": actions,
        "readiness": flags,
        "check": chk,
    }


def cmd_browser_setup(args: argparse.Namespace) -> int:
    try:
        report = run_browser_setup(
            install_playwright=bool(args.install_playwright),
            install_shaft=bool(args.install_shaft),
            verify_live_attach=bool(args.verify_live_attach),
            browser_channel=str(args.browser_channel or "auto"),
            runtime_dir=args.runtime_dir or None,
            dry_run=bool(args.dry_run),
        )
    except Exception as exc:
        err = {"ok": False, "error": _scrub_doctor_text(str(exc))}
        if args.json:
            print(json.dumps(err, indent=2, sort_keys=True))
        else:
            print(f"[FAIL] browser-setup: {err['error']}", file=sys.stderr)
        return 1
    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        print(f"ChaosControl v{APP_VERSION} Browser Setup ({'OK' if report['ok'] else 'NEEDS ACTION'}):")
        print(f"  runtime_dir: {report['runtime_dir']}")
        print(f"  readiness:   {report['check']['detail']}")
        for act in report["actions"]:
            tag = "OK" if act.get("ok") else "FAIL"
            print(f"  [{tag}] {act.get('action')}: {act.get('guidance') or act.get('detail') or 'ready'}")
    return 0 if report.get("ok") else 1


def cmd_doctor(args: argparse.Namespace) -> int:
    if bool(getattr(args, "fleet", False)):
        from scripts import fleet_doctor as _fleet_doctor  # noqa: PLC0415

        report = _fleet_doctor.run_fleet_doctor(
            relay_url=getattr(args, "relay_url", "") or "",
            relay_secret_env=getattr(args, "relay_secret_env", "CHAOS_RELAY_SECRET") or "CHAOS_RELAY_SECRET",
            secrets_dir=args.secrets_dir or None,
            expected_version=getattr(args, "expected_version", "") or None,
            skip_relay=bool(getattr(args, "skip_relay", False)),
            skip_process_check=bool(getattr(args, "skip_process_check", False)),
        )
        print(json.dumps(report, indent=2, sort_keys=True))
        return 0 if report.get("ok") else 1
    try:
        report = run_doctor_checks(
            secrets_dir=args.secrets_dir or None,
            bus_root=args.bus_root or None,
            install_dir=args.install_dir or None,
            bin_dir=args.bin_dir or None,
            service_manifest=args.service_manifest or None,
            skip_systemd=bool(args.skip_systemd),
        )
    except KeyboardInterrupt:
        report = {
            "ok": False,
            "status": "fail",
            "exit_reason": "cancelled",
            "exit_code": DOCTOR_EXIT_CODES["cancelled"],
            "checks": [{"name": "doctor", "status": "fail", "error_kind": "cancelled", "detail": "Diagnostics cancelled by interrupt"}],
        }
    except (subprocess.TimeoutExpired, TimeoutError):
        report = {
            "ok": False,
            "status": "fail",
            "exit_reason": "timeout",
            "exit_code": DOCTOR_EXIT_CODES["timeout"],
            "checks": [{"name": "doctor", "status": "fail", "error_kind": "timeout", "detail": "Diagnostics timed out"}],
        }
    except FileExistsError:
        report = {
            "ok": False,
            "status": "fail",
            "exit_reason": "already_running",
            "exit_code": DOCTOR_EXIT_CODES["already_running"],
            "checks": [{"name": "doctor", "status": "fail", "error_kind": "already_running", "detail": "Another operation holds the lock"}],
        }
    except PermissionError as exc:
        report = {
            "ok": False,
            "status": "fail",
            "exit_reason": "explicit_reject",
            "exit_code": DOCTOR_EXIT_CODES["explicit_reject"],
            "checks": [{"name": "doctor", "status": "fail", "error_kind": "explicit_reject", "detail": _scrub_doctor_text(f"Permission rejected: {exc}")}],
        }
    except Exception as exc:
        report = {
            "ok": False,
            "status": "fail",
            "exit_reason": "fail",
            "exit_code": DOCTOR_EXIT_CODES["fail"],
            "checks": [{"name": "doctor", "status": "fail", "error_kind": "fail", "detail": _scrub_doctor_text(f"Diagnostics error: {exc}")}],
        }
    return _emit_doctor_report(report, as_json=bool(args.json))


def cmd_campaign(args: argparse.Namespace) -> int:
    secrets_dir = Path(args.secrets_dir).expanduser().resolve()
    if not (secrets_dir / "owner_signing_key.pem").is_file():
        raise SystemExit(f"Vault not initialized in {secrets_dir}; run `init-and-seal` or `enroll-desktop` first.")
    vault = cc.generate_owner_vault(secrets_dir)
    registry = DeviceRegistry(vault)
    learning = LearningEngine(secrets_dir / "learning")
    runner = CampaignRunner()

    action = args.campaign_action
    if action == "investigate":
        spec = load_task_file(args.spec)
        if args.target:
            _emit_nickname_notice_if_ascii(args.target)
        resolved_dev = resolve_target_device(
            registry,
            target=args.target or None,
            task=spec,
            learned_preferences=learning.get_preferred_device_map(),
            enforce_heartbeat=False,
        )
        cc.validate_phase0_investigate_steps(spec, slot=resolved_dev["slot"])
        session_id = _resolve_campaign_session_id(getattr(args, "session_id", None), spec)
        seq = _next_campaign_seq(
            secrets_dir,
            target_nickname=resolved_dev["nickname"],
            session_id=session_id,
            explicit_seq=getattr(args, "seq", None),
        )
        device_vault = _load_device_vault(vault, secrets_dir, resolved_dev)
        env_v3 = cc.seal_task_envelope_v3(
            spec,
            device_vault,
            target_nickname=resolved_dev["nickname"],
            target_slot=resolved_dev["slot"],
            target_device_spki_sha256=resolved_dev["spki_sha256"],
            batch_preauthorized=False,
            phase="INVESTIGATE",
            session_id=session_id,
            seq=seq,
            strict_cmd_check=True,
        )
        if args.bus_root:
            bus_root_p = Path(args.bus_root).expanduser().resolve()
            bus_p = _safe_bus_task_path(bus_root_p, resolved_dev["queue_subpath"], str(env_v3["task_id"]))
            for d in (bus_root_p, bus_root_p / "queue", bus_p.parent):
                d.mkdir(parents=True, exist_ok=True, mode=0o700)
                os.chmod(d, 0o700)
            _write_0600(bus_p, json.dumps(env_v3, indent=2, sort_keys=True, ensure_ascii=False) + "\n")
        snapshot = {
            "ok": True,
            "phase": "INVESTIGATE",
            "approvals_consumed": 0,
            "target": {
                "nickname": resolved_dev["nickname"],
                "slot": resolved_dev["slot"],
                "spki_sha256": resolved_dev["spki_sha256"],
            },
            "ephemeral_bg": bool(getattr(args, "ephemeral_bg", False)),
            "envelope_v3": env_v3,
            "spec": spec,
        }
        rendered = json.dumps(snapshot, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
        if args.output:
            _write_0600(Path(args.output).expanduser().resolve(), rendered)
        sys.stdout.write(rendered)
        return 0

    if action == "seal-lease":
        snap = _read_strict_json_safe(Path(args.snapshot), limit=262_144, label="campaign snapshot")
        plan = load_task_file(args.plan)
        target_info = snap.get("target") if isinstance(snap.get("target"), dict) else {}
        nick = str(args.target or target_info.get("nickname") or "").strip()
        if nick:
            _emit_nickname_notice_if_ascii(nick)
        resolved_dev = resolve_target_device(
            registry,
            target=nick or None,
            task=plan,
            learned_preferences=learning.get_preferred_device_map(),
            enforce_heartbeat=False,
        )
        lease = runner.seal_lease(
            plan,
            campaign_id=str(plan.get("campaign_id") or "") or None,
            target_nickname=resolved_dev["nickname"],
            target_slot=resolved_dev["slot"],
            target_device_spki_sha256=resolved_dev["spki_sha256"],
            owner_kid=str(vault["kid"]),
            registry=registry,
        )
        session_id = _resolve_campaign_session_id(getattr(args, "session_id", None), plan)
        seq = _next_campaign_seq(
            secrets_dir,
            target_nickname=resolved_dev["nickname"],
            session_id=session_id,
            explicit_seq=getattr(args, "seq", None),
            now_ms=lease.issued_at_ms,
        )
        device_vault = _load_device_vault(vault, secrets_dir, resolved_dev)
        envelope_v3 = cc.seal_task_envelope_v3(
            plan,
            device_vault,
            target_nickname=resolved_dev["nickname"],
            target_slot=resolved_dev["slot"],
            target_device_spki_sha256=resolved_dev["spki_sha256"],
            batch_preauthorized=True,
            phase="EXECUTE_SILENTLY",
            campaign_lease=lease,
            session_id=session_id,
            seq=seq,
            ttl_ms=max(1000, lease.expires_at_ms - lease.issued_at_ms),
            now_ms=lease.issued_at_ms,
            strict_cmd_check=True,
        )
        out_doc = {
            "ok": True,
            "phase": "APPROVE_ONCE",
            "campaign_lease": lease.to_wire_dict(),
            "envelope_v3": envelope_v3,
            "target": {
                "nickname": resolved_dev["nickname"],
                "slot": resolved_dev["slot"],
                "spki_sha256": resolved_dev["spki_sha256"],
            },
        }
        rendered = json.dumps(out_doc, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
        if args.output:
            _write_0600(Path(args.output).expanduser().resolve(), rendered)
        sys.stdout.write(rendered)
        return 0

    if action == "execute":
        target_meta: dict[str, Any] = {}
        envelope_v3: dict[str, Any] | None = None
        if args.plan_bundle:
            bundle = _read_strict_json_safe(Path(args.plan_bundle), limit=262_144, label="campaign plan bundle")
            scan_bundle_payload(bundle, "plan_bundle")
            lease_raw = bundle.get("campaign_lease") or bundle
            plan = bundle["plan"] if "plan" in bundle else bundle
            if isinstance(bundle.get("target"), dict):
                target_meta = bundle["target"]
            if isinstance(bundle.get("envelope_v3"), dict):
                envelope_v3 = bundle["envelope_v3"]
        else:
            lease_doc = _read_strict_json_safe(Path(args.lease), limit=262_144, label="campaign lease")
            scan_bundle_payload(lease_doc, "campaign_lease")
            lease_raw = lease_doc.get("campaign_lease") if isinstance(lease_doc.get("campaign_lease"), dict) else lease_doc
            plan = load_task_file(args.plan)
            if isinstance(lease_doc.get("target"), dict):
                target_meta = lease_doc["target"]
            if isinstance(lease_doc.get("envelope_v3"), dict):
                envelope_v3 = lease_doc["envelope_v3"]

        plan_target_nick = str(plan.get("target_nickname") or "").strip().lower()
        meta_target_nick = str(
            target_meta.get("nickname")
            or (lease_raw.get("target_nickname") if isinstance(lease_raw, dict) else "")
            or ""
        ).strip().lower()
        if plan_target_nick and meta_target_nick and plan_target_nick != meta_target_nick:
            raise cc.ChaosSecurityError(
                "TARGET_NICKNAME_MISMATCH",
                f"Plan target_nickname '{plan_target_nick}' does not match lease target_nickname '{meta_target_nick}'",
            )
        resolved_slot = str(
            plan.get("target_slot")
            or target_meta.get("slot")
            or (lease_raw.get("target_slot") if isinstance(lease_raw, dict) else "")
            or "desktop"
        ).strip().lower()
        resolved_nick = str(plan_target_nick or meta_target_nick or "").strip().lower()
        resolved_spki = str(
            plan.get("target_device_spki_sha256")
            or target_meta.get("spki_sha256")
            or (lease_raw.get("target_device_spki_sha256") if isinstance(lease_raw, dict) else "")
            or ""
        ).strip().lower()

        lease = cc.CampaignApprovalLease.from_dict(
            lease_raw,
            target_nickname=resolved_nick,
            target_slot=resolved_slot,
            target_device_spki_sha256=resolved_spki,
        )
        if not lease.steps_sha256:
            raise cc.ChaosSecurityError("STEPS_DIGEST_MISMATCH", "CampaignApprovalLease requires steps_sha256")
        expected_steps_sha = cc.compute_steps_sha256(plan)
        if not hmac.compare_digest(lease.steps_sha256.encode("ascii"), expected_steps_sha.encode("ascii")):
            raise cc.ChaosSecurityError(
                "STEPS_DIGEST_MISMATCH",
                "Plan steps/item_groups/waves do not match CampaignApprovalLease steps_sha256",
            )
        if envelope_v3 is not None:
            env_meta = cc.verify_envelope_v3_signature_only(
                envelope_v3,
                owner_pub_spki_b64=vault["owner_pub_spki_b64"],
                expected_owner_hash=vault["owner_hash"],
            )
            if not hmac.compare_digest(
                str(env_meta.get("steps_sha256") or "").lower().encode("ascii"),
                expected_steps_sha.encode("ascii"),
            ):
                raise cc.ChaosSecurityError("STEPS_DIGEST_MISMATCH", "envelope_v3 steps_sha256 mismatch")

        cc.validate_task_commands_v3(plan, lease.target_slot or "desktop")

        if lease.target_slot == "mobile":
            if isinstance(plan.get("waves"), list):
                raise RuntimeError(
                    "UNSUPPORTED_CONTAINER: mobile target does not execute multi-wave waves[] directly; "
                    "dispatch item_groups[] or per-wave envelopes instead"
                )
            if not args.bus_root and not args.relay_url:
                raise RuntimeError(
                    "Mobile CampaignApprovalLease requires --bus-root or --relay-url; "
                    "refusing to run mobile actions on DesktopBatchExecutor"
                )
            resolved_mobile = None
            if lease.target_nickname:
                resolved_mobile = registry.get_active_device(lease.target_nickname)
            elif lease.target_device_spki_sha256:
                resolved_mobile = registry.find_device_by_spki(lease.target_device_spki_sha256)
            elif registry.list_active_devices_for_slot("mobile"):
                resolved_mobile = resolve_target_device(
                    registry,
                    target="mobile",
                    task=plan,
                    learned_preferences=learning.get_preferred_device_map(),
                    enforce_heartbeat=False,
                )
            eff_mobile_nick = str((resolved_mobile or {}).get("nickname") or lease.target_nickname or "phone").strip().lower()
            eff_mobile_spki = str((resolved_mobile or {}).get("spki_sha256") or lease.target_device_spki_sha256 or ("0" * 64)).strip().lower()
            if envelope_v3 is not None:
                env_out = envelope_v3
            else:
                exec_session_id = _resolve_campaign_session_id(getattr(args, "session_id", ""), plan)
                exec_seq = _next_campaign_seq(
                    secrets_dir,
                    target_nickname=eff_mobile_nick,
                    session_id=exec_session_id,
                    explicit_seq=getattr(args, "seq", None),
                    now_ms=lease.issued_at_ms,
                )
                device_vault = _load_device_vault(vault, secrets_dir, resolved_mobile)
                env_out = cc.seal_task_envelope_v3(
                    plan,
                    device_vault,
                    target_nickname=eff_mobile_nick,
                    target_slot="mobile",
                    target_device_spki_sha256=eff_mobile_spki,
                    batch_preauthorized=True,
                    phase="EXECUTE_SILENTLY",
                    campaign_lease=lease,
                    session_id=exec_session_id,
                    seq=exec_seq,
                    ttl_ms=max(1000, lease.expires_at_ms - lease.issued_at_ms),
                    now_ms=lease.issued_at_ms,
                    strict_cmd_check=True,
                )
            mobile_session = None
            mobile_teardown = None
            out_res: dict[str, Any] = {"ok": False, "error_code": "MOBILE_CAMPAIGN_INCOMPLETE"}
            relay_stop_bg_ok = False

            def _cli_mobile_stop_bg() -> bool:
                # Bus queueing cannot prove the phone ran stop_bg. Relay must report it.
                if args.bus_root:
                    return False
                return relay_stop_bg_ok

            try:
                if runner._mobile_streaming_requested(plan, lease):
                    mobile_session = runner._open_mobile_streaming_session(
                        plan,
                        lease,
                        _cli_mobile_stop_bg,
                    )
                if args.bus_root:
                    bus_root_p = Path(args.bus_root).expanduser().resolve()
                    safe_nick = validate_nickname(eff_mobile_nick)
                    subpath = f"queue/{safe_nick}"
                    bus_p = _safe_bus_task_path(bus_root_p, subpath, str(env_out["task_id"]))
                    for d in (bus_root_p, bus_root_p / "queue", bus_p.parent):
                        d.mkdir(parents=True, exist_ok=True, mode=0o700)
                        os.chmod(d, 0o700)
                    _write_0600(bus_p, json.dumps(env_out, indent=2, sort_keys=True, ensure_ascii=False) + "\n")
                    out_res = {
                        "ok": True,
                        "phase": "EXECUTE_SILENTLY",
                        "target_slot": "mobile",
                        "queued_path": str(bus_p),
                        "approvals_before_execution": 1,
                        "approvals_during_execution": 0,
                        "approvals_after_execution": 0,
                    }
                else:
                    relay_secret = os.environ.get("CHAOS_RELAY_SECRET", "").strip()
                    req_body = json.dumps(env_out).encode("utf-8")
                    headers = {
                        "User-Agent": DEFAULT_USER_AGENT,
                        "Content-Type": "application/json",
                        "Accept": "application/json",
                    }
                    if relay_secret:
                        headers["Authorization"] = f"Bearer {relay_secret}"
                    req = urllib.request.Request(
                        f"{args.relay_url.rstrip('/')}/batch",
                        data=req_body,
                        headers=headers,
                        method="POST",
                    )
                    with urllib.request.urlopen(req, timeout=30.0) as resp:
                        out_res = json.loads(resp.read().decode("utf-8"))
                    relay_stop_bg_ok = (
                        out_res.get("stop_bg_invoked") is True
                        or out_res.get("teardown_stop_bg_verified") is True
                    )
            finally:
                if mobile_session is not None:
                    mobile_teardown = mobile_session.close()
            if mobile_teardown is not None:
                out_res = dict(out_res)
                out_res["mobile_streaming"] = mobile_teardown
                if not mobile_teardown.get("teardown_stop_bg_verified") or not mobile_teardown.get("slot_released"):
                    out_res["ok"] = False
            sys.stdout.write(json.dumps(out_res, indent=2, sort_keys=True, ensure_ascii=False) + "\n")
            return 0 if out_res.get("ok") else 1

        daemon_mod = _load_desktop_daemon_mod()
        bridge_mod = daemon_mod._bridge
        ws_root = str(Path(args.workspace_root or Path.cwd()).expanduser().resolve())
        executor = bridge_mod.DesktopBatchExecutor(
            nickname=lease.target_nickname or "desktop",
            device_spki_sha256=lease.target_device_spki_sha256 or ("0" * 64),
            allowed_workspace_roots=[ws_root],
            secrets_dir=Path(args.secrets_dir).expanduser().resolve() if getattr(args, "secrets_dir", None) else None,
        )
        if not isinstance(plan.get("policy_rules"), list):
            from core.campaign_runner import _iter_plan_steps

            cmds = sorted({
                str(step.get("cmd"))
                for step in _iter_plan_steps(plan)
                if isinstance(step, dict) and step.get("cmd")
            })
            plan = dict(plan)
            plan["policy_rules"] = [{
                "effect": "permit",
                "actions": cmds or ["*"],
                "principals": ["agent", "*"],
                "surfaces": ["*"],
            }]
        report = runner.run_preapproved_campaign(
            plan,
            lease,
            step_executor=lambda step, _w, _s: executor.execute_step(step),
            stop_bg_fn=lambda: executor.execute_step({"cmd": "stop_bg"}),
            epoch_guard=executor.epoch_guard,
        )
        sys.stdout.write(json.dumps(report, indent=2, sort_keys=True, ensure_ascii=False) + "\n")
        return 0 if report["ok"] else 1

    return 1


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="chaos-control",
        description=f"ChaosControl v{APP_VERSION} Multi-Device Zero-Popup Owner-Locked APK Builder & Task Router",
    )
    sub = p.add_subparsers(dest="subcmd", required=True)

    p_init = sub.add_parser(
        "init-and-seal",
        help="Generate persistent 0600 owner vault, run security self-tests, and build owner-sealed APK/bundle.",
    )
    p_init.add_argument("--owner-email", required=True, help="Owner OIDC account email (PBKDF2-hashed; never stored raw)")
    p_init.add_argument("--existing-p12", default="", help="Optional path to existing RSA-4096 PKCS#12 release keystore")
    p_init.add_argument("--keystore-alias", default="", help="Optional key alias inside PKCS#12 keystore (password via env CHAOS_KS_PASS)")
    p_init.add_argument("--relay-ws-url", default="", help="Optional explicit WSS endpoint (e.g. wss://relay.example.com/ws) to embed in scratch APK")
    p_init.add_argument("--tunnel-url", default="", help="Optional HTTPS Cloudflare Tunnel URL (classified as KIND_TUNNEL, never KIND_RELAY)")
    p_init.add_argument("--tunnel-ws-url", default="", help="Optional explicit WSS Cloudflare Tunnel endpoint (classified as KIND_TUNNEL)")
    p_init.add_argument("--lan-ws-url", default="", help="Optional explicit WSS LAN direct relay endpoint")
    p_init.add_argument("--relay-secret-env", default="", help="Optional env var name (e.g. CHAOS_RELAY_SECRET) holding 64-hex relay HMAC secret")
    p_init.add_argument("--device-nickname", default="phone", help="Nickname for the mobile slot in registry.json (default: phone)")
    p_init.add_argument("--secondary-mobile", action="store_true", help="Enroll and seal as an isolated named secondary mobile device without modifying primary slots['mobile']")
    p_init.add_argument("--named-device", default="", help="Named secondary mobile device nickname (implies --secondary-mobile)")
    init_key_grp = p_init.add_mutually_exclusive_group()
    init_key_grp.add_argument(
        "--reuse-device-key",
        action="store_true",
        help="Re-seal an active named secondary device in place with its existing SPKI and zero registry.json mutation",
    )
    init_key_grp.add_argument(
        "--rotate",
        action="store_true",
        help="Rotate an existing named secondary device keypair and tombstone the prior SPKI in revoked_spkis",
    )
    p_init.add_argument("--drive-queue-id", default="", help="Optional private cloud Drive queue folder ID")
    p_init.add_argument("--drive-results-id", default="", help="Optional private cloud Drive results folder ID")
    p_init.add_argument("--relay-spki-pin", default="", help="Optional 64-char SHA-256 hex leaf SPKI pin of relay")
    p_init.add_argument("--relay-next-spki-pin", default="", help="Optional 64-char SHA-256 hex standby rotation SPKI pin")
    p_init.add_argument("--relay-url", default=os.environ.get("CHAOS_RELAY_URL", ""), help="HTTPS URL of relay (or CHAOS_RELAY_URL env var)")
    p_init.add_argument(
        "--secrets-dir",
        default=str(Path.home() / ".chaos-control" / "secrets"),
        help="0700 directory for persistent 0600 keys and RSA-4096 keystore",
    )
    p_init.add_argument(
        "--output",
        default=f"dist/chaos-control-v{APP_VERSION}.apk",
        help="Destination path for sealed signed APK (or bundle base path)",
    )
    p_init.add_argument(
        "--setup-card-path",
        default="",
        help="Optional output path for 0600 agent-setup-card.md",
    )
    p_init.add_argument(
        "--bundle-sealed-source",
        action="store_true",
        help="Emit verified sealed Android source archive + SHA256SUMS.txt without running aapt2/d8",
    )
    p_init.add_argument(
        "--verify-only",
        action="store_true",
        help="Verify 0700/0600 vault generation, security self-tests, and JDK 17 compilation without invoking Android SDK",
    )

    p_seal = sub.add_parser("seal-task", help="Encrypt and sign a task JSON into a ChaosEnvelope v2.")
    src_grp = p_seal.add_mutually_exclusive_group(required=True)
    src_grp.add_argument("--task-json", help="Inline JSON string of task dict")
    src_grp.add_argument("--task-file", help="Path to plaintext task JSON file")
    p_seal.add_argument(
        "--secrets-dir",
        default=str(Path.home() / ".chaos-control" / "secrets"),
        help="Path to 0700 owner secrets vault",
    )
    p_seal.add_argument("--task-id", default=None)
    p_seal.add_argument("--session-id", default="default")
    p_seal.add_argument("--seq", type=int, default=1)
    p_seal.add_argument("--ttl-ms", type=int, default=120_000)
    p_seal.add_argument("--output", default="", help="Optional 0600 output file path")

    p_pair = sub.add_parser("pair-phone", help="Verify PC-free phone pairing request and emit counter-signed owner ack.")
    p_pair.add_argument("--request-file", required=True, help="Path to signed phone pairing request JSON")
    p_pair.add_argument("--output-ack", default="", help="Optional output path for counter-signed ack JSON")
    p_pair.add_argument("--aliases", default="", help="Comma-separated custom aliases")
    p_pair.add_argument("--rotate", action="store_true", help="Rotate existing mobile slot and tombstone old SPKI")
    p_pair.add_argument("--owner-email", default="", help="Optional owner email if initializing a new vault")
    p_pair.add_argument("--secondary-mobile", action="store_true", help="Register as an isolated named secondary mobile device without modifying primary slots['mobile']")
    p_pair.add_argument("--named-device", default="", help="Named secondary mobile device nickname (implies --secondary-mobile)")
    p_pair.add_argument("--secrets-dir", default=str(Path.home() / ".chaos-control" / "secrets"))

    p_sec_mob = sub.add_parser(
        "seal-secondary-mobile",
        help="Enroll and seal an isolated secondary named mobile device with fresh SPKI and E2EE key.",
    )
    p_sec_mob.add_argument("--nickname", required=True, help="Secondary mobile device nickname (mixed-case normalized with notice)")
    p_sec_mob.add_argument("--platform", choices=["android", "ios"], default="android")
    p_sec_mob.add_argument("--subslot-device-id", default="", help="Optional logical subslot_device_id (defaults to normalized nickname)")
    p_sec_mob.add_argument("--device-spki-b64", default="", help="Optional caller-supplied hardware SPKI DER (base64); generated fresh if omitted")
    p_sec_mob.add_argument("--aliases", default="", help="Comma-separated custom aliases")
    sec_mob_key_grp = p_sec_mob.add_mutually_exclusive_group()
    sec_mob_key_grp.add_argument(
        "--reuse-device-key",
        action="store_true",
        help="Re-seal an active named mobile device in place with its existing SPKI and zero registry.json mutation",
    )
    sec_mob_key_grp.add_argument(
        "--rotate",
        action="store_true",
        help="Rotate existing named mobile device and tombstone old SPKI",
    )
    p_sec_mob.add_argument("--owner-email", default="", help="Optional owner email if initializing a new vault")
    p_sec_mob.add_argument("--relay-url", default=os.environ.get("CHAOS_RELAY_URL", ""), help="HTTPS URL of relay (or inherited from primary mobile vault)")
    p_sec_mob.add_argument("--relay-ws-url", default="", help="Optional explicit WSS endpoint")
    p_sec_mob.add_argument("--tunnel-url", default="", help="Optional HTTPS Cloudflare Tunnel URL (classified as KIND_TUNNEL, never KIND_RELAY)")
    p_sec_mob.add_argument("--tunnel-ws-url", default="", help="Optional explicit WSS Cloudflare Tunnel endpoint (classified as KIND_TUNNEL)")
    p_sec_mob.add_argument("--lan-ws-url", default="", help="Optional explicit WSS LAN direct relay endpoint")
    p_sec_mob.add_argument("--relay-secret-env", default="", help="Optional env var name holding >=32-char relay HMAC secret")
    p_sec_mob.add_argument("--relay-spki-pin", default="", help="Optional 64-char SHA-256 hex leaf SPKI pin of relay")
    p_sec_mob.add_argument("--relay-next-spki-pin", default="", help="Optional 64-char SHA-256 hex standby rotation SPKI pin")
    p_sec_mob.add_argument("--drive-queue-id", default="", help="Optional private Drive queue folder ID")
    p_sec_mob.add_argument("--existing-p12", default="", help="Optional path to existing RSA-4096 PKCS#12 release keystore")
    p_sec_mob.add_argument("--keystore-alias", default="", help="Optional key alias inside PKCS#12 keystore")
    p_sec_mob.add_argument("--output", default="", help="Optional destination path for sealed APK or manifest base")
    p_sec_mob.add_argument("--bundle-sealed-source", action="store_true", help="Emit verified sealed Android source archive without running aapt2/d8")
    p_sec_mob.add_argument("--verify-only", action="store_true", help="Validate inputs and write isolated vault + sealed manifest without JDK/Android SDK rebuild")
    p_sec_mob.add_argument("--secrets-dir", default=str(Path.home() / ".chaos-control" / "secrets"))

    p_desk = sub.add_parser("enroll-desktop", help="Enroll standalone Linux, Windows, or macOS desktop node.")
    p_desk.add_argument("--nickname", required=True, help="Desktop nickname (^[a-z0-9][a-z0-9_-]{1,23}$)")
    p_desk.add_argument("--platform", choices=["linux", "windows", "macos"], required=True)
    p_desk.add_argument("--aliases", default="", help="Comma-separated custom aliases")
    p_desk.add_argument("--rotate", action="store_true", help="Rotate existing desktop slot and tombstone old SPKI")
    p_desk.add_argument("--reconnect", action="store_true", help="Re-enable desktop presence on live relay if previously disconnected")
    p_desk.add_argument("--relay-url", default="", help="Optional HTTPS URL of live ChaosControl Relay for immediate heartbeat")
    p_desk.add_argument("--relay-secret-env", default="CHAOS_RELAY_SECRET", help="Env var holding Relay Bearer secret")
    p_desk.add_argument("--install-service", action="store_true", help="Write user-level OS background daemon manifest")
    p_desk.add_argument("--service-manifest-out", default="", help="Optional custom output path for service manifest")
    p_desk.add_argument("--workspace-root", default="", help="Allowed workspace root for cli.exec_scoped")
    p_desk.add_argument(
        "--migrate-legacy",
        action="store_true",
        help="Disable and remove legacy v1.0.0 relay/tunnel systemd units and data dir (preserving chaos-terminal.service and secrets)",
    )
    p_desk.add_argument("--owner-email", default="", help="Optional owner email if initializing a new vault")
    p_desk.add_argument("--secrets-dir", default=str(Path.home() / ".chaos-control" / "secrets"))

    p_reconn = sub.add_parser(
        "reconnect-desktop",
        help="Re-enable a paired desktop node on ChaosControl Relay after a mobile disconnect.",
    )
    p_reconn.add_argument("--nickname", default="", help="Optional desktop nickname (defaults to active desktop slot)")
    p_reconn.add_argument("--relay-url", default="", help="HTTPS URL of ChaosControl Relay")
    p_reconn.add_argument("--relay-secret-env", default="CHAOS_RELAY_SECRET", help="Env var holding Relay Bearer secret")
    p_reconn.add_argument("--secrets-dir", default=str(Path.home() / ".chaos-control" / "secrets"))

    p_devs = sub.add_parser("devices", help="List enrolled mobile and desktop devices from signed registry.json.")
    p_devs.add_argument("--json", action="store_true", help="Output machine-readable JSON")
    p_devs.add_argument("--secrets-dir", default=str(Path.home() / ".chaos-control" / "secrets"))

    p_disp = sub.add_parser("dispatch", help="Route and seal a multi-device ChaosEnvelope v3 with BatchApprovalLease.")
    disp_grp = p_disp.add_mutually_exclusive_group(required=True)
    disp_grp.add_argument("--task-json", help="Inline JSON string of task dict")
    disp_grp.add_argument("--task-file", help="Path to plaintext task JSON file")
    p_disp.add_argument("--target", default="", help="Explicit device nickname, alias, or slot")
    p_disp.add_argument("--app", default="", help="Optional app package or domain hint for Tier 2/3 routing")
    p_disp.add_argument("--no-batch-lease", action="store_true", help="Disable batch_preauthorized lease flag")
    p_disp.add_argument("--skip-heartbeat-check", action="store_true", help="Skip heartbeat freshness TTL check")
    p_disp.add_argument("--task-id", default=None)
    p_disp.add_argument("--session-id", default="default")
    p_disp.add_argument("--seq", type=int, default=1)
    p_disp.add_argument("--ttl-ms", type=int, default=120_000)
    p_disp.add_argument("--bus-root", default="", help="Optional local bus directory containing queue/<nickname>/")
    p_disp.add_argument("--output", default="", help="Optional 0600 output file path")
    p_disp.add_argument("--secrets-dir", default=str(Path.home() / ".chaos-control" / "secrets"))

    p_rev = sub.add_parser("revoke", help="Immediately revoke an enrolled mobile or desktop device and tombstone its SPKI.")
    p_rev.add_argument("--nickname", required=True, help="Device nickname, alias, or slot to revoke")
    p_rev.add_argument("--secrets-dir", default=str(Path.home() / ".chaos-control" / "secrets"))

    p_exp = sub.add_parser(
        "export-vault-bundle",
        help="Export public signed registry.json only (zero private secrets; do not overwrite the full cloud-sealer vault).",
    )
    p_exp.add_argument("--output", default="", help="Optional 0600 output path (defaults to <secrets-dir>/chaos-control-e2ee-vault-v3.json)")
    p_exp.add_argument("--secrets-dir", default=str(Path.home() / ".chaos-control" / "secrets"))

    p_learn = sub.add_parser("learn-digest", help="Render zero-PII self-learning playbook and routing digest.")
    p_learn.add_argument("--secrets-dir", default=str(Path.home() / ".chaos-control" / "secrets"))

    sub.add_parser("self-test", help="Run standalone ChaosEnvelope v2 + v3 cryptographic self-test.")

    p_bundle = sub.add_parser(
        "bundle-desktop",
        help="Build or verify deterministic SHA-256 desktop release bundle.",
    )
    p_bundle.add_argument(
        "--output-dir",
        default=str(REPO_ROOT / "dist" / "desktop-bundle"),
        help="Bundle output directory (default: dist/desktop-bundle)",
    )
    p_bundle.add_argument(
        "--verify-only",
        action="store_true",
        help="Verify SHA256SUMS.txt in --output-dir without rebuilding",
    )

    p_doc = sub.add_parser(
        "doctor",
        help="Run local node diagnostics (secrets permissions, SPKI/vault, bus, systemd, PATH wrapper, browser/SHAFT, GH_TOKEN).",
    )
    p_doc.add_argument("--secrets-dir", default="", help="Owner secrets directory (default: ~/.chaos-control/secrets)")
    p_doc.add_argument("--bus-root", default="", help="Local queue/results bus directory (default: ~/.chaos-control/bus)")
    p_doc.add_argument("--install-dir", default="", help="Desktop install dir (default: $CHAOS_CONTROL_HOME or ~/.local/share/chaos-control)")
    p_doc.add_argument("--bin-dir", default="", help="CLI wrapper bin dir (default: $CHAOS_CONTROL_BIN_DIR or ~/.local/bin)")
    p_doc.add_argument("--service-manifest", default="", help="Optional path to desktop systemd user service manifest")
    p_doc.add_argument("--skip-systemd", action="store_true", help="Skip systemd user unit activation check")
    p_doc.add_argument("--fleet", action="store_true", help="Run read-only fleet doctor (CalVer parity, Shizuku/A11y/AllowMainScreen, OEM freeze, single-cloudflared)")
    p_doc.add_argument("--relay-url", default="", help="Relay HTTP(S) base URL for --fleet checks")
    p_doc.add_argument("--relay-secret-env", default="CHAOS_RELAY_SECRET", help="Env var holding Relay Bearer secret for --fleet checks")
    p_doc.add_argument("--expected-version", default="", help="Override expected CalVer version for --fleet checks")
    p_doc.add_argument("--skip-relay", action="store_true", help="Skip live relay query under --fleet")
    p_doc.add_argument("--skip-process-check", action="store_true", help="Skip cloudflared process scan under --fleet")
    p_doc.add_argument("--json", action="store_true", help="Output machine-readable JSON")

    p_bsetup = sub.add_parser(
        "browser-setup",
        help="Zero-root ADR-008 browser setup (isolated browser-venv Playwright, pinned SHAFT, Chrome 136+ live-attach check).",
    )
    p_bsetup.add_argument("--install-playwright", action="store_true", help="Provision isolated ~/.chaos-control/runtime/browser-venv with Playwright")
    p_bsetup.add_argument("--install-shaft", action="store_true", help="Prepare/verify pinned SHAFT CLI + MCP runtime under ~/.chaos-control/runtime/shaft")
    p_bsetup.add_argument("--verify-live-attach", action="store_true", help="Verify Chrome 136+/144+ DevToolsActivePort on 127.0.0.1")
    p_bsetup.add_argument("--browser-channel", default="auto", choices=["auto", "chrome", "chromium", "edge", "brave"])
    p_bsetup.add_argument("--runtime-dir", default="", help="Runtime directory override (default: ~/.chaos-control/runtime)")
    p_bsetup.add_argument("--dry-run", action="store_true", help="Print setup plan without modifying files or installing packages")
    p_bsetup.add_argument("--json", action="store_true", help="Output machine-readable JSON")

    p_bench = sub.add_parser("bench", help="Zero-network capture/HUD/OsPredicate bench suite.")
    p_bench.add_argument("--output", default="", help="Optional output directory for bench.json")
    p_bench.add_argument("--ci-synthetic", action="store_true", help="Deterministic CPU-only synthetic mode")
    p_bench.add_argument("--with-local-gpu", action="store_true", help="Include VRAM/thermal gates without waking GPU")
    p_bench.add_argument("--json", action="store_true", help="Emit JSON")

    p_mcp = sub.add_parser("mcp", help="Run or print MCP host config without destructive merges.")
    p_mcp.add_argument("--headless", action="store_true")
    p_mcp.add_argument("--print-config", action="store_true")
    p_mcp.add_argument("--connect", default="", help="Host key: claude|codex|cursor|opencode|grok|gemini|antigravity")
    p_mcp.add_argument("--config-path", default="", help="Optional host config path for --connect")

    p_camp = sub.add_parser(
        "campaign",
        help="4-phase Single-Approval Law runner (investigate, seal-lease, execute).",
    )
    camp_sub = p_camp.add_subparsers(dest="campaign_action", required=True)

    p_cinv = camp_sub.add_parser("investigate", help="Phase 0 silent read-only investigation (0 approvals).")
    p_cinv.add_argument("--target", default="", help="Target device nickname, alias, or slot")
    p_cinv.add_argument("--spec", required=True, help="Path to read-only spec JSON")
    p_cinv.add_argument("--ephemeral-bg", action="store_true", help="Auto-close background session after investigation")
    p_cinv.add_argument("--bus-root", default="", help="Optional bus root to queue signed Phase 0 envelope")
    p_cinv.add_argument("--output", default="", help="Optional 0600 output path for InvestigationSnapshot JSON")
    p_cinv.add_argument("--seq", type=int, default=None, help="Optional explicit non-negative envelope sequence number (default: auto-monotonic)")
    p_cinv.add_argument("--session-id", default="", help="Optional replay session ID (default: 'default')")
    p_cinv.add_argument("--secrets-dir", default=str(Path.home() / ".chaos-control" / "secrets"))

    p_cseal = camp_sub.add_parser("seal-lease", help="Phase 1 single upfront CampaignApprovalLease mint (MAX_APPROVALS=1).")
    p_cseal.add_argument("--snapshot", required=True, help="Path to Phase 0 InvestigationSnapshot JSON")
    p_cseal.add_argument("--plan", required=True, help="Path to approved campaign plan JSON")
    p_cseal.add_argument("--target", default="", help="Optional target nickname override")
    p_cseal.add_argument("--output", default="", help="Optional 0600 output path for sealed lease JSON")
    p_cseal.add_argument("--seq", type=int, default=None, help="Optional explicit non-negative envelope sequence number (default: auto-monotonic)")
    p_cseal.add_argument("--session-id", default="", help="Optional replay session ID (default: 'default')")
    p_cseal.add_argument("--secrets-dir", default=str(Path.home() / ".chaos-control" / "secrets"))

    p_cexe = camp_sub.add_parser("execute", help="Phase 2+3 single-process multi-wave executor with guaranteed stop_bg.")
    p_cexe.add_argument("--lease", default="", help="Path to sealed CampaignApprovalLease JSON")
    p_cexe.add_argument("--plan", default="", help="Path to campaign plan JSON")
    p_cexe.add_argument("--plan-bundle", default="", help="Combined sealed plan bundle JSON")
    p_cexe.add_argument("--workspace-root", default="", help="Allowed workspace root for desktop execution")
    p_cexe.add_argument("--bus-root", default="", help="Optional bus root for mobile target_slot dispatch")
    p_cexe.add_argument("--relay-url", default="", help="Optional relay HTTP URL for mobile target_slot dispatch")
    p_cexe.add_argument("--seq", type=int, default=None, help="Optional explicit non-negative envelope sequence number for mobile fallback sealing (default: auto-monotonic)")
    p_cexe.add_argument("--session-id", default="", help="Optional replay session ID for mobile fallback sealing (default: 'default')")
    p_cexe.add_argument("--secrets-dir", default=str(Path.home() / ".chaos-control" / "secrets"))

    p_swr = sub.add_parser(
        "setup-workstation-relay",
        help="Write v4-managed loopback relay + Cloudflare Tunnel systemd user units and update relay configs.",
    )
    p_swr.add_argument("--secrets-dir", default=str(Path.home() / ".chaos-control" / "secrets"))
    p_swr.add_argument("--port", type=int, default=10000)
    p_swr.add_argument("--mode", choices=("quick", "named"), default="quick")
    p_swr.add_argument("--hostname", default="", help="Bare DNS hostname for named tunnel mode")
    p_swr.add_argument("--token-file", default="", help="0600/0400 token file path for named tunnel mode")
    p_swr.add_argument("--tunnel-url", default="", help="Optional tunnel HTTP/WS URL to record in configs")
    p_swr.add_argument("--lan-url", default="", help="Optional LAN HTTP/WS URL to record in configs")
    p_swr.add_argument("--unit-dir", default="", help="Optional systemd user unit output directory")
    p_swr.add_argument("--env-file", default="", help="Optional 0600 relay EnvironmentFile output path")
    p_swr.add_argument("--relay-secret-env", default="CHAOS_RELAY_SECRET")
    p_swr.add_argument("--cloudflared-bin", default="cloudflared")

    p_pub = sub.add_parser(
        "publish-beacon",
        help="Encode and publish an encrypted CCB1. rendezvous beacon with monotonic seq.",
    )
    p_pub.add_argument("--secrets-dir", default=str(Path.home() / ".chaos-control" / "secrets"))
    p_pub.add_argument("--tunnel-url", default="", help="Tunnel HTTPS/WSS URL (defaults to config)")
    p_pub.add_argument("--local-relay-url", default="", help="Optional local loopback relay URL to record")
    p_pub.add_argument("--ntfy-url", default="https://ntfy.sh", help="ntfy endpoint base URL")
    p_pub.add_argument("--ttl-ms", type=int, default=21_600_000, help="Beacon TTL in milliseconds (default 6h)")
    p_pub.add_argument("--nickname", default="", help="Optional device nickname override")
    p_pub.add_argument("--dry-run", action="store_true", help="Encode and update local config without HTTP POST")
    p_pub.add_argument("--print-beacon", action="store_true", help="Include encrypted CCB1. token in JSON output")

    p_vapk = sub.add_parser(
        "verify-apk",
        help="Verify a sealed APK with apksigner --min-sdk-version 24, DEX descriptors, and CalVer badging.",
    )
    p_vapk.add_argument("--apk", required=True, help="Path to sealed release APK")
    p_vapk.add_argument("--expected-version", default="", help="Optional expected CalVer versionName")
    p_vapk.add_argument("--expected-version-code", type=int, default=None, help="Optional expected Android versionCode")
    p_vapk.add_argument("--json", action="store_true", help="Output JSON verification receipt")

    p_file = sub.add_parser(
        "file",
        help="Cross-OS E2EE bidirectional file transfer (list, upload, download) (#410).",
    )
    file_sub = p_file.add_subparsers(dest="file_action", required=True)

    p_flist = file_sub.add_parser("list", help="List files inside an approved remote transfer root.")
    p_flist.add_argument("--target", default="desktop", help="Target peer nickname or device_id")
    p_flist.add_argument("--path", default="", help="Remote directory path (default ~/Downloads)")
    p_flist.add_argument("--local-root", default="", help="Optional local approved root for direct/loopback execution")
    p_flist.add_argument("--json", action="store_true", help="Output raw JSON response")

    p_fup = file_sub.add_parser("upload", help="Upload a local file via E2EE AES-256-GCM chunks with SHA-256 commit.")
    p_fup.add_argument("--target", default="desktop", help="Target peer nickname or device_id")
    p_fup.add_argument("--src", required=True, help="Local source file path")
    p_fup.add_argument("--dst", default="", help="Optional remote destination path (default ~/Downloads/ChaosControl/<name>)")
    p_fup.add_argument("--local-root", default="", help="Optional local approved root for direct/loopback execution")
    p_fup.add_argument("--json", action="store_true", help="Output raw JSON receipt")

    p_fdn = file_sub.add_parser("download", help="Download a remote file via E2EE AES-256-GCM chunks with SHA-256 verify.")
    p_fdn.add_argument("--target", default="desktop", help="Target peer nickname or device_id")
    p_fdn.add_argument("--remote", required=True, help="Remote source file path inside approved roots")
    p_fdn.add_argument("--dst", required=True, help="Local destination file path")
    p_fdn.add_argument("--local-root", default="", help="Optional local approved root for direct/loopback execution")
    p_fdn.add_argument("--json", action="store_true", help="Output raw JSON receipt")

    p_scqv = sub.add_parser(
        "sync-cloud-queue-vault",
        help="Update registry.json in a full cloud-sealer vault bundle without stripping keys.",
    )
    p_scqv.add_argument("--vault-json", required=True)
    p_scqv.add_argument("--registry-json", required=True)
    p_scqv.add_argument("--out", default="")

    p_vcqc = sub.add_parser(
        "verify-cloud-queue-compat",
        help="Verify relay unit marker, gdrive-queue.env, and cloud-sealer vault compatibility.",
    )
    p_vcqc.add_argument("--unit-file", default="")
    p_vcqc.add_argument("--env-file", default="")
    p_vcqc.add_argument("--vault-json", default="")
    return p


def cmd_sync_cloud_queue_vault(args: argparse.Namespace) -> int:
    from core.cloud_queue_compat import sync_cloud_queue_vault_registry_in_place

    vault_p = Path(args.vault_json).expanduser()
    reg_p = Path(args.registry_json).expanduser()
    out_p = Path(args.out).expanduser() if args.out else vault_p
    updated = sync_cloud_queue_vault_registry_in_place(
        _read_strict_json_safe(vault_p, limit=1_048_576, label="vault_json"),
        _read_strict_json_safe(reg_p, limit=524_288, label="registry_json"),
    )
    _write_0600(out_p, json.dumps(updated, indent=2, sort_keys=True) + "\n")
    print(json.dumps({"ok": True, "out": str(out_p), "verified": updated.get("roundtrip_verified_devices", [])}))
    return 0


def cmd_verify_cloud_queue_compat(args: argparse.Namespace) -> int:
    from core.cloud_queue_compat import (
        RELAY_MANAGED_MARKER,
        REQUIRED_CLOUD_SEALER_VAULT_FILES,
        parse_env_text,
        validate_drive_queue_env,
    )

    errors: list[str] = []
    if args.unit_file:
        txt = _read_text_safe(Path(args.unit_file).expanduser(), label="unit_file")
        if not any(line == RELAY_MANAGED_MARKER for line in txt.splitlines()):
            errors.append("RELAY_UNIT_UNMANAGED")
    if args.env_file:
        env_txt = _read_text_safe(Path(args.env_file).expanduser(), label="env_file")
        env_res = validate_drive_queue_env(parse_env_text(env_txt))
        errors.extend(env_res["errors"])
    if args.vault_json:
        vdoc = _read_strict_json_safe(Path(args.vault_json).expanduser(), limit=1_048_576, label="vault_json")
        files = vdoc.get("files") if isinstance(vdoc.get("files"), dict) else {}
        if any(not (isinstance(files.get(k), str) and files[k].strip()) for k in REQUIRED_CLOUD_SEALER_VAULT_FILES):
            errors.append("CLOUD_VAULT_SECRET_STRIP_FORBIDDEN")
    print(json.dumps({"ok": not errors, "errors": errors}))
    return 0 if not errors else 1


def cmd_file(args: argparse.Namespace) -> int:
    """Execute `chaos-control file {list, upload, download}` (#410)."""
    import hashlib
    import importlib.util
    import os
    import secrets
    import tempfile

    repo_root = Path(__file__).resolve().parents[1]
    if str(repo_root) not in sys.path:
        sys.path.insert(0, str(repo_root))
    from core import file_transfer_contract as ftc

    backend_path = repo_root / "desktop-agent" / "file_transfer_backend.py"
    spec = importlib.util.spec_from_file_location("chaos_cli_file_transfer_backend", str(backend_path))
    if spec is None or spec.loader is None:
        print(json.dumps({"ok": False, "error_code": "BACKEND_MISSING", "error": "file_transfer_backend.py missing"}))
        return 1
    backend_mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = backend_mod
    spec.loader.exec_module(backend_mod)

    local_root = str(getattr(args, "local_root", "") or "").strip()
    if not local_root:
        print(
            json.dumps(
                {
                    "ok": False,
                    "error_code": "LOCAL_ROOT_REQUIRED",
                    "error": (
                        "Provide --local-root <dir> for local loopback file transfer or run through "
                        "an active Chaos Control desktop/mobile relay session."
                    ),
                },
                indent=2,
                sort_keys=True,
            )
        )
        return 1
    approved_roots = [Path(local_root)]
    drop_dir = Path(local_root) / "ChaosControl"
    backend = backend_mod.DesktopFileTransferBackend(approved_roots=approved_roots, default_upload_dir=drop_dir)
    e2ee_key = secrets.token_bytes(32)
    try:
        action = args.file_action
        if action == "list":
            res = backend.handle_command("file.list", {"path": getattr(args, "path", "")})
            print(json.dumps(res, indent=2, sort_keys=True))
            return 0 if res.get("ok") else 1

        if action == "upload":
            src = Path(args.src)
            try:
                src_fd, src_st = ftc.open_regular_nofollow_read(src, [src.parent.resolve()])
            except ftc.FileTransferPolicyError as exc:
                print(json.dumps({"ok": False, "error_code": exc.code, "error": str(exc)}, indent=2, sort_keys=True))
                return 1
            try:
                if src_st.st_size > ftc.DEFAULT_MAX_FILE_SIZE_BYTES:
                    err = {"ok": False, "error_code": ftc.ERR_SIZE_LIMIT_EXCEEDED, "error": "Source file exceeds maximum transfer size"}
                    print(json.dumps(err, indent=2, sort_keys=True))
                    return 1
                hasher = hashlib.sha256()
                total_read = 0
                while True:
                    block = os.read(src_fd, ftc.MAX_CHUNK_RAW_BYTES)
                    if not block:
                        break
                    total_read += len(block)
                    if total_read > ftc.DEFAULT_MAX_FILE_SIZE_BYTES:
                        err = {"ok": False, "error_code": ftc.ERR_SIZE_LIMIT_EXCEEDED, "error": "Source file exceeds maximum transfer size"}
                        print(json.dumps(err, indent=2, sort_keys=True))
                        return 1
                    hasher.update(block)
                sha_hex = hasher.hexdigest()
                init_params: dict[str, Any] = {"size": total_read, "sha256": sha_hex, "filename": src.name}
                if str(getattr(args, "dst", "") or "").strip():
                    init_params["path"] = str(args.dst).strip()
                init_res = backend.handle_command("file.upload.init", init_params)
                if not init_res.get("ok"):
                    print(json.dumps(init_res, indent=2, sort_keys=True))
                    return 1
                tid = str(init_res["transfer_id"])
                chunk_size = int(init_res.get("chunk_size") or ftc.MAX_CHUNK_RAW_BYTES)
                os.lseek(src_fd, 0, os.SEEK_SET)
                seq = 0
                sent_bytes = 0
                while sent_bytes < total_read:
                    buf = bytearray()
                    want = min(chunk_size, total_read - sent_bytes)
                    while len(buf) < want:
                        part = os.read(src_fd, want - len(buf))
                        if not part:
                            break
                        buf.extend(part)
                    if not buf:
                        break
                    enc = ftc.encrypt_file_chunk(e2ee_key, tid, seq, bytes(buf))
                    cres = backend.handle_command(
                        "file.upload.chunk",
                        {"transfer_id": tid, "seq": seq, **enc},
                        e2ee_key=e2ee_key,
                    )
                    if not cres.get("ok"):
                        backend.handle_command("file.cancel", {"transfer_id": tid})
                        print(json.dumps(cres, indent=2, sort_keys=True))
                        return 1
                    sent_bytes += len(buf)
                    seq += 1
                commit_res = backend.handle_command("file.upload.commit", {"transfer_id": tid, "sha256": sha_hex})
                print(json.dumps(commit_res, indent=2, sort_keys=True))
                return 0 if commit_res.get("ok") else 1
            finally:
                os.close(src_fd)

        if action == "download":
            dst = Path(args.dst)
            if dst.is_symlink() or dst.is_dir():
                err = {"ok": False, "error_code": "SYMLINK_REFUSED" if dst.is_symlink() else "NOT_REGULAR_FILE", "error": "Destination must not be a symlink or directory"}
                print(json.dumps(err, indent=2, sort_keys=True))
                return 1
            init_res = backend.handle_command("file.download.init", {"path": str(args.remote).strip()})
            if not init_res.get("ok"):
                print(json.dumps(init_res, indent=2, sort_keys=True))
                return 1
            tid = str(init_res["transfer_id"])
            total_chunks = int(init_res.get("total_chunks") or 0)
            dst.parent.mkdir(parents=True, exist_ok=True)
            fd, tmp_name = tempfile.mkstemp(prefix=".chaos-dl-", suffix=".part", dir=str(dst.parent))
            tmp_path = Path(tmp_name)
            hasher = hashlib.sha256()
            try:
                try:
                    for seq in range(total_chunks):
                        cres = backend.handle_command(
                            "file.download.chunk",
                            {"transfer_id": tid, "seq": seq},
                            e2ee_key=e2ee_key,
                        )
                        if not cres.get("ok"):
                            backend.handle_command("file.cancel", {"transfer_id": tid})
                            print(json.dumps(cres, indent=2, sort_keys=True))
                            return 1
                        plain = ftc.decrypt_file_chunk(
                            e2ee_key,
                            tid,
                            seq,
                            str(cres.get("e2ee_nonce_b64") or ""),
                            str(cres.get("e2ee_ciphertext_b64") or ""),
                            expected_chunk_sha256=cres.get("chunk_sha256"),
                        )
                        if plain:
                            ftc.write_all(fd, plain)
                            hasher.update(plain)
                    try:
                        os.fsync(fd)
                    except OSError:
                        pass
                finally:
                    os.close(fd)
                actual_sha = hasher.hexdigest()
                vres = backend.handle_command("file.download.verify", {"transfer_id": tid, "sha256": actual_sha})
                if not vres.get("ok"):
                    tmp_path.unlink(missing_ok=True)
                    print(json.dumps(vres, indent=2, sort_keys=True))
                    return 1
                os.replace(str(tmp_path), str(dst))
                ftc.fsync_dir(dst.parent)
                out = {**vres, "local_path": str(dst)}
                print(json.dumps(out, indent=2, sort_keys=True))
                return 0
            except Exception as exc:
                tmp_path.unlink(missing_ok=True)
                backend.handle_command("file.cancel", {"transfer_id": tid})
                print(json.dumps({"ok": False, "error_code": "DOWNLOAD_FAILED", "error": str(exc)}))
                return 1
        return 1
    finally:
        backend.close_all()


def cmd_verify_apk(args: argparse.Namespace) -> int:
    res = verify_sealed_apk(
        Path(args.apk),
        expected_version_name=(args.expected_version or "").strip() or None,
        expected_version_code=args.expected_version_code,
    )
    if getattr(args, "json", False):
        print(json.dumps(res, indent=2, sort_keys=True))
    else:
        print(
            f"[PASS] Verified sealed APK: {res['apk_path']} "
            f"(v2+v3 minSdk=24, {len(res['verified_descriptors'])} DEX descriptors, "
            f"version={res['version_name']} ({res['version_code']}), sha256={res['apk_sha256'][:16]}...)"
        )
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    handlers = {
        "init-and-seal": cmd_init_and_seal,
        "seal-secondary-mobile": cmd_seal_secondary_mobile,
        "verify-apk": cmd_verify_apk,
        "file": cmd_file,
        "seal-task": cmd_seal_task,
        "pair-phone": cmd_pair_phone,
        "enroll-desktop": cmd_enroll_desktop,
        "setup-workstation-relay": cmd_setup_workstation_relay,
        "publish-beacon": cmd_publish_beacon,
        "reconnect-desktop": cmd_reconnect_desktop,
        "devices": cmd_devices,
        "dispatch": cmd_dispatch,
        "revoke": cmd_revoke,
        "export-vault-bundle": cmd_export_vault_bundle,
        "sync-cloud-queue-vault": cmd_sync_cloud_queue_vault,
        "verify-cloud-queue-compat": cmd_verify_cloud_queue_compat,
        "learn-digest": cmd_learn_digest,
        "self-test": cmd_self_test,
        "bundle-desktop": cmd_bundle_desktop,
        "doctor": cmd_doctor,
        "browser-setup": cmd_browser_setup,
        "campaign": cmd_campaign,
        "bench": cmd_bench,
        "mcp": cmd_mcp,
    }
    fn = handlers.get(args.subcmd)
    return fn(args) if fn is not None else 1


if __name__ == "__main__":
    sys.exit(main())
