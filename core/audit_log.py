#!/usr/bin/env python3
"""
audit_log.py - Append-Only Secret-Redacted JSONL Campaign Audit Log (stdlib-only).

Clean-room implementation enforcing:
  - Symlink/FIFO/directory refusal and POSIX 0600 permissions via `core.safe_fs`.
  - Recursive secret-key regex redaction + literal-secret scrubbing (longest-first).
  - Hard omission of raw screen text, typed input, DOM dumps, screenshots, stdout/stderr,
    emails, serials, and other PII fields.
  - Bounded size-based rotation (`max_bytes`, `max_backups`) under a threading lock.
"""

from __future__ import annotations

import errno
import json
import os
import re
import threading
import time
from pathlib import Path
from typing import Any, Iterable

from core.learning_engine import scrub_sensitive_telemetry
from core.safe_fs import fsync_parent_dir, open_regular_write

_EVENT_SLUG_RE = re.compile(r"^[a-z0-9._-]{1,64}$")

# Matches secret-bearing field names while avoiding benign action keys like `key`/`keys`/`hotkey`/`key_combo`.
_CAMEL_BOUNDARY_RE = re.compile(r"([a-z0-9])([A-Z])")
_AUDIT_SECRET_KEY_RE = re.compile(
    r"(?i)(?:^|[_-])(?:"
    r"password|passwd|passcode|pin|secret|token|apikey|api_key|authorization|"
    r"auth_header|bearer|cookie|set-cookie|private_key|priv_pem|signing_key|"
    r"signing_priv|master_key|e2ee_key|client_secret|relay_secret|restore_token|"
    r"otp|totp|mfa_code|verification_code|cvv|cvc|ssn|credential|credentials"
    r")(?:$|[_-])"
)

_OMITTED_CONTENT_KEYS: frozenset[str] = frozenset({
    "text",
    "typed_text",
    "input_text",
    "screen_text",
    "ocr_text",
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
    "desc",
    "hint",
    "clipboard",
    "stdout",
    "stderr",
    "email",
    "phone",
    "serial",
    "device_serial",
    "imei",
    "android_id",
    "raw_body",
    "body",
})

_OMITTED_VALUE_KEYS: frozenset[str] = frozenset({"value"})


def _redact_literal_secrets(text: str, literals: tuple[str, ...]) -> str:
    out = text
    for secret in literals:
        if secret in out:
            out = out.replace(secret, "[REDACTED_SECRET]")
    return out


def _sanitize_audit_value(val: Any, literals: tuple[str, ...], *, key_name: str = "") -> Any:
    if isinstance(val, dict):
        cleaned: dict[str, Any] = {}
        for k, v in val.items():
            ks = str(k)
            k_low = ks.strip().lower()
            k_snake = _CAMEL_BOUNDARY_RE.sub(r"\1_\2", ks.strip()).lower()
            safe_k = _redact_literal_secrets(str(scrub_sensitive_telemetry(ks)), literals)
            if k_low in _OMITTED_CONTENT_KEYS or k_low in _OMITTED_VALUE_KEYS or k_snake in _OMITTED_CONTENT_KEYS:
                cleaned[safe_k] = "[OMITTED_CONTENT]"
                continue
            if _AUDIT_SECRET_KEY_RE.search(k_snake):
                cleaned[safe_k] = "[REDACTED_SECRET]"
                continue
            cleaned[safe_k] = _sanitize_audit_value(v, literals, key_name=k_low)
        return cleaned
    if isinstance(val, (list, tuple)):
        return [_sanitize_audit_value(item, literals, key_name=key_name) for item in val]
    if isinstance(val, str):
        scrubbed = scrub_sensitive_telemetry(val)
        return _redact_literal_secrets(str(scrubbed), literals)
    if val is None or isinstance(val, (bool, int, float)):
        return val
    return _redact_literal_secrets(str(scrub_sensitive_telemetry(str(val))), literals)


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
        self._literal_secrets: tuple[str, ...] = tuple(
            sorted(
                {s for s in literal_secrets if isinstance(s, str) and len(s) >= 4},
                key=len,
                reverse=True,
            )
        )
        self._lock = threading.Lock()

    def _ensure_parent_dir(self) -> None:
        parent = self.path.parent
        if parent.is_symlink():
            raise OSError(errno.ELOOP, f"Refusing symlink audit parent directory: {parent}")
        if not parent.exists():
            parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        if os.name == "posix":
            os.chmod(parent, 0o700)

    def _rotate_locked(self) -> None:
        if self.max_backups == 0:
            try:
                os.unlink(self.path)
            except FileNotFoundError:
                pass
            fsync_parent_dir(self.path)
            return
        for idx in range(self.max_backups, 0, -1):
            src = self.path if idx == 1 else self.path.with_name(f"{self.path.name}.{idx - 1}")
            dst = self.path.with_name(f"{self.path.name}.{idx}")
            if not (src.exists() or src.is_symlink()):
                continue
            if idx == 1 and src.is_symlink():
                raise OSError(errno.ELOOP, f"Refusing to rotate symlink audit log: {src.name}")
            os.replace(src, dst)
            if os.name == "posix" and not dst.is_symlink():
                os.chmod(dst, 0o600)
        fsync_parent_dir(self.path)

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
        if not isinstance(event, str) or not _EVENT_SLUG_RE.match(event):
            raise ValueError(f"Invalid audit event name: {event!r}")
        if fields is not None and not isinstance(fields, dict):
            raise TypeError("fields must be a dict or None")
        if ts_ms is None:
            record_ts = int(time.time() * 1000)
        elif isinstance(ts_ms, bool) or not isinstance(ts_ms, int) or ts_ms < 0:
            raise ValueError("ts_ms must be a non-negative integer")
        else:
            record_ts = ts_ms

        sanitized = _sanitize_audit_value(fields or {}, self._literal_secrets)
        record: dict[str, Any] = {
            "event": event,
            "ts_ms": record_ts,
            "data": sanitized,
        }
        line = (
            json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)
            + "\n"
        ).encode("utf-8")
        if len(line) > self.max_bytes:
            raise ValueError(f"Audit record ({len(line)} bytes) exceeds max_bytes ({self.max_bytes})")

        with self._lock:
            self._ensure_parent_dir()
            fd = open_regular_write(self.path, mode=0o600, flags=os.O_APPEND)
            try:
                st = os.fstat(fd)
                if st.st_size > 0 and st.st_size + len(line) > self.max_bytes:
                    os.close(fd)
                    fd = -1
                    self._rotate_locked()
                    fd = open_regular_write(self.path, mode=0o600, flags=os.O_APPEND)
                self._write_all(fd, line)
                os.fsync(fd)
            finally:
                if fd >= 0:
                    os.close(fd)
        return record
