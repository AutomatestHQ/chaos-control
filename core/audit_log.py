#!/usr/bin/env python3
"""
audit_log.py - Append-Only Secret-Redacted JSONL Campaign Audit Log (stdlib-only).

Clean-room implementation enforcing:
  - Directory-fd anchored symlink/FIFO/directory refusal and POSIX 0600/0700 permissions
    mirroring `core.safe_fs` (no `is_symlink()` -> `chmod()` TOCTOU windows).
  - Recursive hyphen/camelCase-aware secret-key regex redaction + case-insensitive
    longest-first literal-secret scrubbing (keys + values) + collision-safe redacted keys.
  - Password-node scrubbing matching `core.learning_engine` plus hard omission of raw
    screen text, typed input, DOM dumps, screenshots, stdout/stderr, emails, serials, PII.
  - Bounded size-based rotation (`max_bytes`, `max_backups`) under a threading lock.
"""

from __future__ import annotations

import errno
import hashlib
import json
import os
import re
import stat
import threading
import time
from pathlib import Path
from typing import Any, Iterable

from core.learning_engine import scrub_sensitive_telemetry
from core.safe_fs import (
    _O_CLOEXEC,
    _O_DIRECTORY,
    _O_NOFOLLOW,
    _O_NONBLOCK,
    _fsync_dir_fd,
    _supports_posix_dirfd,
)

_EVENT_SLUG_RE = re.compile(r"^[a-z0-9._-]{1,64}$")
_CAMEL_BOUNDARY_RE = re.compile(r"([a-z0-9])([A-Z])")
# Zero-width split keeps acronym boundaries linear on long uppercase runs.
_ACRONYM_BOUNDARY_RE = re.compile(r"(?<=[A-Z])(?=[A-Z][a-z])")
_KEY_SEP_RE = re.compile(r"[-./:\s]+")

# Matches secret-bearing field names (after hyphen->underscore & camelCase splitting)
# while preserving benign action keys such as `key`, `keys`, `hotkey`, `key_combo`.
_AUDIT_SECRET_KEY_RE = re.compile(
    r"(?i)(?:^|_)(?:"
    r"password|passwd|passcode|pin|secret|token|apikey|api_key|authorization|"
    r"auth|auth_header|auth_token|bearer|cookie|set_cookie|private_key|priv_pem|"
    r"signing_key|signing_priv|master_key|e2ee_key|client_secret|relay_secret|"
    r"restore_token|ssh_key|db_pass|pwd|session_id|otp|totp|mfa_code|"
    r"verification_code|cvv|cvc|ssn|credential|credentials"
    r")(?:$|_)"
)

_OMITTED_CONTENT_KEYS: frozenset[str] = frozenset({
    "text",
    "typed_text",
    "input_text",
    "composer_text",
    "element_text",
    "header",
    "window_title",
    "present_nodes",
    "screen_text",
    "ocr_text",
    "raw_text",
    "dom",
    "dom_html",
    "html",
    "nodes",
    "changed_nodes",
    "prev_nodes",
    "som_masked",
    "screenshot",
    "image",
    "image_b64",
    "jpeg_b64",
    "png_b64",
    "content_desc",
    "content_description",
    "contentdescription",
    "desc",
    "hint",
    "clipboard",
    "stdout",
    "stderr",
    "email",
    "user_email",
    "phone",
    "phone_number",
    "serial",
    "device_serial",
    "imei",
    "android_id",
    "raw_body",
    "body",
    "value",
})

_PASSWORD_NODE_TEXT_KEYS: frozenset[str] = frozenset({
    "text",
    "value",
    "hint",
    "desc",
    "content_desc",
    "content_description",
    "contentdescription",
    "label",
    "raw_text",
})


def _decode_key_str(raw: Any) -> str:
    if isinstance(raw, (bytes, bytearray, memoryview)):
        return bytes(raw).decode("utf-8", errors="replace")
    return _scrub_utf8_text(str(raw))


def _norm_key_snake(raw: str) -> str:
    split = _ACRONYM_BOUNDARY_RE.sub("_", raw.strip())
    split = _CAMEL_BOUNDARY_RE.sub(r"\1_\2", split)
    return _KEY_SEP_RE.sub("_", split).lower().strip("_")


def _scrub_utf8_text(val: str) -> str:
    return val.encode("utf-8", errors="replace").decode("utf-8")


def _compile_literal_pattern(literals: Iterable[str]) -> re.Pattern[str] | None:
    cleaned = sorted(
        {s for s in literals if isinstance(s, str) and len(s) >= 4},
        key=len,
        reverse=True,
    )
    if not cleaned:
        return None
    return re.compile("|".join(re.escape(s) for s in cleaned), re.IGNORECASE)


def _redact_literal_secrets(text: str, lit_re: re.Pattern[str] | None) -> str:
    safe = _scrub_utf8_text(text)
    if lit_re is None:
        return safe
    return lit_re.sub("[REDACTED_SECRET]", safe)


def _assign_unique(target: dict[str, Any], key: str, value: Any) -> None:
    if key not in target:
        target[key] = value
        return
    idx = 2
    while f"{key}_{idx}" in target:
        idx += 1
    target[f"{key}_{idx}"] = value


def _is_password_node(d: dict[Any, Any]) -> bool:
    for raw_k, val in d.items():
        k_norm = _norm_key_snake(_decode_key_str(raw_k))
        if k_norm in ("password", "is_password"):
            if val is True or (isinstance(val, str) and val.strip().lower() == "true"):
                return True
        elif k_norm in ("input_type", "type"):
            if isinstance(val, str) and val.strip().lower() == "password":
                return True
    return False


def _sanitize_audit_value(
    val: Any,
    lit_re: re.Pattern[str] | None,
    _seen: set[int] | None = None,
) -> Any:
    if _seen is None:
        _seen = set()
    if isinstance(val, dict):
        obj_id = id(val)
        if obj_id in _seen:
            return "[CYCLE]"
        _seen.add(obj_id)
        try:
            pw_node = _is_password_node(val)
            cleaned: dict[str, Any] = {}
            for k, v in val.items():
                ks = _decode_key_str(k)
                k_snake = _norm_key_snake(ks)
                safe_k = _redact_literal_secrets(str(scrub_sensitive_telemetry(ks)), lit_re)
                if pw_node and k_snake in _PASSWORD_NODE_TEXT_KEYS:
                    _assign_unique(cleaned, safe_k, "[REDACTED_PASSWORD_NODE]")
                    continue
                if k_snake in _OMITTED_CONTENT_KEYS:
                    _assign_unique(cleaned, safe_k, "[OMITTED_CONTENT]")
                    continue
                if _AUDIT_SECRET_KEY_RE.search(k_snake):
                    _assign_unique(cleaned, safe_k, "[REDACTED_SECRET]")
                    continue
                _assign_unique(cleaned, safe_k, _sanitize_audit_value(v, lit_re, _seen))
            return cleaned
        finally:
            _seen.discard(obj_id)
    if isinstance(val, (list, tuple)):
        obj_id = id(val)
        if obj_id in _seen:
            return "[CYCLE]"
        _seen.add(obj_id)
        try:
            return [_sanitize_audit_value(item, lit_re, _seen) for item in val]
        finally:
            _seen.discard(obj_id)
    if isinstance(val, (bytes, bytearray, memoryview)):
        return "[OMITTED_BYTES]"
    if isinstance(val, str):
        return _redact_literal_secrets(str(scrub_sensitive_telemetry(_scrub_utf8_text(val))), lit_re)
    if val is None or isinstance(val, (bool, int, float)):
        return val
    return _redact_literal_secrets(str(scrub_sensitive_telemetry(_scrub_utf8_text(str(val)))), lit_re)


class CampaignAuditLog:
    """Thread-safe, bounded, symlink-safe 0600 JSONL campaign audit log."""

    def __init__(
        self,
        path: str | Path,
        *,
        max_bytes: int = 1_048_576,
        max_backups: int = 3,
        literal_secrets: Iterable[str] = (),
    ) -> None:
        if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or max_bytes <= 0:
            raise ValueError("max_bytes must be a positive integer")
        if isinstance(max_backups, bool) or not isinstance(max_backups, int) or max_backups < 0:
            raise ValueError("max_backups must be a non-negative integer")
        self.path = Path(path)
        if not self.path.name or self.path.name in (".", ".."):
            raise ValueError(f"Invalid audit log filename: {self.path.name!r}")
        self.max_bytes = max_bytes
        self.max_backups = max_backups
        self._lit_re = _compile_literal_pattern(literal_secrets)
        self._lock = threading.Lock()
        self._prev_record_sha256 = self._reload_chain_tail()

    def _reload_chain_tail(self) -> str:
        """Resume the hash chain from the last intact record on disk."""
        try:
            if not self.path.is_file() or self.path.is_symlink():
                return "0" * 64
            raw = self.path.read_bytes()
        except OSError:
            return "0" * 64
        last = ""
        for line in raw.decode("utf-8", errors="replace").splitlines():
            if line.strip():
                last = line
        if not last:
            return "0" * 64
        try:
            rec = json.loads(last)
        except json.JSONDecodeError:
            return "0" * 64
        digest = rec.get("record_sha256") if isinstance(rec, dict) else None
        if isinstance(digest, str) and len(digest) == 64:
            return digest
        return "0" * 64

    def _open_parent_dirfd(self) -> int:
        parent = self.path.parent
        if not (parent.exists() or parent.is_symlink()):
            parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        dfd = os.open(parent, os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW | _O_CLOEXEC)
        try:
            os.fchmod(dfd, 0o700)
            return dfd
        except BaseException:
            os.close(dfd)
            raise

    def _open_append_dirfd(self, dfd: int, name: str) -> int:
        flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC
        fd = os.open(name, flags, 0o600, dir_fd=dfd)
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise OSError(errno.EINVAL, f"Refusing non-regular audit log write: {name}")
            os.fchmod(fd, 0o600)
            return fd
        except BaseException:
            os.close(fd)
            raise

    def _rotate_dirfd(self, dfd: int) -> None:
        base = self.path.name
        if self.max_backups == 0:
            try:
                st = os.stat(base, dir_fd=dfd, follow_symlinks=False)
                if not stat.S_ISREG(st.st_mode):
                    raise OSError(errno.ELOOP, f"Refusing to unlink non-regular audit log: {base}")
                os.unlink(base, dir_fd=dfd)
            except FileNotFoundError:
                pass
            _fsync_dir_fd(dfd)
            return
        for idx in range(self.max_backups, 0, -1):
            src_name = base if idx == 1 else f"{base}.{idx - 1}"
            dst_name = f"{base}.{idx}"
            try:
                src_st = os.stat(src_name, dir_fd=dfd, follow_symlinks=False)
            except FileNotFoundError:
                continue
            if not stat.S_ISREG(src_st.st_mode):
                raise OSError(errno.ELOOP, f"Refusing to rotate non-regular audit file: {src_name}")
            try:
                dst_st = os.stat(dst_name, dir_fd=dfd, follow_symlinks=False)
                if not stat.S_ISREG(dst_st.st_mode):
                    raise OSError(errno.ELOOP, f"Refusing to overwrite non-regular audit backup: {dst_name}")
            except FileNotFoundError:
                pass
            os.replace(src_name, dst_name, src_dir_fd=dfd, dst_dir_fd=dfd)
            bfd = os.open(dst_name, os.O_RDONLY | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC, dir_fd=dfd)
            try:
                bst = os.fstat(bfd)
                if not stat.S_ISREG(bst.st_mode):
                    raise OSError(errno.EINVAL, f"Non-regular rotated backup: {dst_name}")
                os.fchmod(bfd, 0o600)
            finally:
                os.close(bfd)
        _fsync_dir_fd(dfd)

    def _write_all(self, fd: int, data: bytes) -> None:
        view = memoryview(data)
        written = 0
        while written < len(view):
            n = os.write(fd, view[written:])
            if n <= 0:
                raise OSError(errno.EIO, "short audit write")
            written += n

    def append(
        self,
        event: str,
        fields: dict[str, Any] | None = None,
        *,
        ts_ms: int | None = None,
    ) -> dict[str, Any]:
        """Sanitize and append one JSONL event record atomically with 0600 permissions."""
        if not isinstance(event, str) or not _EVENT_SLUG_RE.fullmatch(event):
            raise ValueError(f"Invalid audit event name: {event!r}")
        if fields is not None and not isinstance(fields, dict):
            raise TypeError("fields must be a dict or None")
        if ts_ms is None:
            record_ts = int(time.time() * 1000)
        elif isinstance(ts_ms, bool) or not isinstance(ts_ms, int) or ts_ms < 0:
            raise ValueError("ts_ms must be a non-negative integer")
        else:
            record_ts = ts_ms

        sanitized = _sanitize_audit_value(fields or {}, self._lit_re)
        denial_layer = None
        if isinstance(fields, dict):
            raw_layer = fields.get("denial_layer")
            if raw_layer in {"PERIMETER_TRANSPORT", "LEASE_POLICY", "CONTENT_SCANNER"}:
                denial_layer = raw_layer

        with self._lock:
            record: dict[str, Any] = {
                "event": event,
                "ts_ms": record_ts,
                "data": sanitized,
                "prev_record_sha256": self._prev_record_sha256,
            }
            if denial_layer is not None:
                record["denial_layer"] = denial_layer
            digest = hashlib.sha256(
                json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode(
                    "utf-8"
                )
            ).hexdigest()
            record["record_sha256"] = digest
            line = (
                json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)
                + "\n"
            ).encode("utf-8")
            if len(line) > self.max_bytes:
                raise ValueError(f"Audit record ({len(line)} bytes) exceeds max_bytes ({self.max_bytes})")
            if _supports_posix_dirfd():
                dfd = self._open_parent_dirfd()
                fd = -1
                try:
                    fd = self._open_append_dirfd(dfd, self.path.name)
                    st = os.fstat(fd)
                    if st.st_size > 0 and st.st_size + len(line) > self.max_bytes:
                        os.close(fd)
                        fd = -1
                        self._rotate_dirfd(dfd)
                        fd = self._open_append_dirfd(dfd, self.path.name)
                    self._write_all(fd, line)
                    os.fsync(fd)
                finally:
                    if fd >= 0:
                        os.close(fd)
                    os.close(dfd)
                self._prev_record_sha256 = digest
                return record

            # Non-POSIX fallback (mirrors dirfd symlink/non-regular checks via lstat)
            parent = self.path.parent
            if parent.is_symlink():
                raise OSError(errno.ELOOP, f"Refusing symlink audit parent directory: {parent}")
            if not parent.exists():
                parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            from core.safe_fs import fsync_parent_dir, open_regular_write

            fd = open_regular_write(self.path, mode=0o600, flags=os.O_APPEND)
            try:
                st = os.fstat(fd)
                if st.st_size > 0 and st.st_size + len(line) > self.max_bytes:
                    os.close(fd)
                    fd = -1
                    if self.max_backups == 0:
                        try:
                            cur_st = os.lstat(self.path)
                            if not stat.S_ISREG(cur_st.st_mode):
                                raise OSError(errno.ELOOP, f"Refusing to unlink non-regular audit log: {self.path.name}")
                            os.unlink(self.path)
                        except FileNotFoundError:
                            pass
                    else:
                        for idx in range(self.max_backups, 0, -1):
                            src = self.path if idx == 1 else self.path.with_name(f"{self.path.name}.{idx - 1}")
                            dst = self.path.with_name(f"{self.path.name}.{idx}")
                            try:
                                src_st = os.lstat(src)
                            except FileNotFoundError:
                                continue
                            if not stat.S_ISREG(src_st.st_mode):
                                raise OSError(errno.ELOOP, f"Refusing to rotate non-regular audit file: {src.name}")
                            try:
                                dst_st = os.lstat(dst)
                                if not stat.S_ISREG(dst_st.st_mode):
                                    raise OSError(errno.ELOOP, f"Refusing to overwrite non-regular audit backup: {dst.name}")
                            except FileNotFoundError:
                                pass
                            os.replace(src, dst)
                            if os.name == "posix":
                                os.chmod(dst, 0o600)
                    fsync_parent_dir(self.path)
                    fd = open_regular_write(self.path, mode=0o600, flags=os.O_APPEND)
                self._write_all(fd, line)
                os.fsync(fd)
            finally:
                if fd >= 0:
                    os.close(fd)
            self._prev_record_sha256 = digest
        return record
