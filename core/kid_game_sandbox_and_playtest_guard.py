#!/usr/bin/env python3
"""COPPA/GDPR-K Kid-Game Sandbox Fence & VirtualDisplay Playtest Guard (Wave KGS-CTL-E1).

Pure-stdlib guard (zero network imports) enforcing:
  1. Zero-egress payload scanner blocking http(s)://, ws(s)://, WebRTC ICE/STUN/TURN(S), CDN,
     analytics, ad-SDK, chat, and IAP keys/strings.
  2. 0600 O_NOFOLLOW atomic local-only PII-free progress store rejecting child PII keys.
  3. Deterministic adult parental-gate challenge verifier.
  4. Single-approval (MAX_APPROVALS = 1) off-screen background VirtualDisplay playtest batch builder
     guaranteeing stop_bg finalization.
"""
from __future__ import annotations

from collections.abc import Mapping
import errno
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import secrets
import stat
from typing import Any

MAX_APPROVALS = 1
MID_RUN_APPROVALS_ALLOWED = 0
POST_RUN_APPROVALS_ALLOWED = 0

_EGRESS_URL_RE = re.compile(r"(?:https?|wss?)://[a-zA-Z0-9._~:/?#\[\]@!$&'()*+,;=-]+", re.IGNORECASE)
_FORBIDDEN_SUBSTRINGS = (
    "stun:",
    "stuns:",
    "turn:",
    "turns:",
    "rtcpeerconnection",
    "iceservers",
    "doubleclick",
    "googlesyndication",
    "mixpanel",
    "amplitude",
    "analytics",
    "ad_sdk",
    "in_app_purchase",
    "iap_checkout",
    "public_chat",
)
_CHILD_PII_KEYS = frozenset({
    "child_name",
    "full_name",
    "email",
    "dob",
    "date_of_birth",
    "gps",
    "latitude",
    "longitude",
    "photo",
    "face_photo",
    "phone",
    "home_address",
})


def scan_zero_egress_payload(text_or_json: str | dict[str, Any]) -> list[str]:
    blob = text_or_json if isinstance(text_or_json, str) else json.dumps(text_or_json, sort_keys=True)
    violations: list[str] = []
    for match in _EGRESS_URL_RE.findall(blob):
        violations.append(f"EGRESS_URL_BLOCKED: {match[:80]}")
    lower = blob.lower()
    for token in _FORBIDDEN_SUBSTRINGS:
        if token in lower:
            violations.append(f"EGRESS_CAPABILITY_BLOCKED: {token}")
    return violations


def _walk_pii_keys(obj: Any, violations: list[str]) -> None:
    if isinstance(obj, Mapping):
        for k, v in obj.items():
            if str(k).strip().lower() in _CHILD_PII_KEYS:
                violations.append(f"CHILD_PII_KEY_BLOCKED: {k}")
            _walk_pii_keys(v, violations)
    elif isinstance(obj, (list, tuple)):
        for item in obj:
            _walk_pii_keys(item, violations)


def validate_pii_free_progress(record: dict[str, Any]) -> list[str]:
    if not isinstance(record, Mapping):
        raise ValueError("progress record must be a dict")
    violations: list[str] = []
    _walk_pii_keys(record, violations)
    return violations


def write_pii_free_progress_0600(path: Path, record: dict[str, Any]) -> None:
    violations = validate_pii_free_progress(record)
    if violations:
        raise ValueError("; ".join(violations))
    # Serialize before touching the filesystem so TypeError/ValueError never truncates existing state.
    data = json.dumps(record, sort_keys=True).encode("utf-8")
    target = Path(path)
    if not target.name or target.name in (".", ".."):
        raise ValueError(f"Invalid target filename: {target.name!r}")

    o_nofollow = getattr(os, "O_NOFOLLOW", 0)
    o_nonblock = getattr(os, "O_NONBLOCK", 0)
    o_cloexec = getattr(os, "O_CLOEXEC", 0)
    o_directory = getattr(os, "O_DIRECTORY", 0)
    use_dirfd = os.name == "posix" and os.open in os.supports_dir_fd and os.replace in os.supports_dir_fd
    if not use_dirfd:
        try:
            existing = os.lstat(target)
        except FileNotFoundError:
            existing = None
        if existing is not None:
            if stat.S_ISLNK(existing.st_mode):
                raise OSError(errno.ELOOP, f"Refusing symlink target: {target}")
            if not stat.S_ISREG(existing.st_mode):
                raise OSError(errno.EINVAL, f"Not a regular file: {target}")
        tmp_path: Path | None = None
        try:
            for _ in range(16):
                cand = target.parent / f".tmp-kid-progress-{secrets.token_hex(12)}"
                try:
                    fd = os.open(str(cand), os.O_WRONLY | os.O_CREAT | os.O_EXCL | o_nofollow | o_nonblock | o_cloexec, 0o600)
                    tmp_path = cand
                    break
                except FileExistsError:
                    continue
            if tmp_path is None:
                raise OSError(errno.EEXIST, "Failed to allocate unique temporary file")
            try:
                view = memoryview(data)
                written = 0
                while written < len(view):
                    n = os.write(fd, view[written:])
                    if n <= 0:
                        raise OSError(f"Short write to {target}")
                    written += n
                os.fsync(fd)
            finally:
                os.close(fd)
            os.replace(tmp_path, target)
            tmp_path = None
        except BaseException:
            if tmp_path is not None:
                try:
                    os.unlink(tmp_path)
                except OSError:
                    pass
            raise
        return

    dir_flags = os.O_RDONLY | o_directory | o_nofollow | o_cloexec
    dfd = os.open(str(target.parent), dir_flags)
    tmp_name = ""
    try:
        try:
            existing = os.stat(target.name, dir_fd=dfd, follow_symlinks=False)
        except FileNotFoundError:
            existing = None
        if existing is not None:
            if stat.S_ISLNK(existing.st_mode):
                raise OSError(errno.ELOOP, f"Refusing symlink target: {target}")
            if not stat.S_ISREG(existing.st_mode):
                raise OSError(errno.EINVAL, f"Not a regular file: {target}")

        tmp_flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | o_nofollow | o_nonblock | o_cloexec
        fd = -1
        for _ in range(16):
            cand = f".tmp-kid-progress-{secrets.token_hex(12)}"
            try:
                fd = os.open(cand, tmp_flags, 0o600, dir_fd=dfd)
                tmp_name = cand
                break
            except FileExistsError:
                continue
        if fd < 0 or not tmp_name:
            raise OSError(errno.EEXIST, "Failed to allocate unique temporary file")
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise OSError(errno.EINVAL, f"Not a regular file: {target}")
            if os.name == "posix":
                os.fchmod(fd, 0o600)
            view = memoryview(data)
            written = 0
            while written < len(view):
                n = os.write(fd, view[written:])
                if n <= 0:
                    raise OSError(f"Short write to {target}")
                written += n
            os.fsync(fd)
        finally:
            os.close(fd)

        try:
            pre_replace = os.stat(target.name, dir_fd=dfd, follow_symlinks=False)
        except FileNotFoundError:
            pre_replace = None
        if pre_replace is not None:
            if stat.S_ISLNK(pre_replace.st_mode):
                raise OSError(errno.ELOOP, f"Refusing symlink target: {target}")
            if not stat.S_ISREG(pre_replace.st_mode):
                raise OSError(errno.EINVAL, f"Not a regular file: {target}")
        os.replace(tmp_name, target.name, src_dir_fd=dfd, dst_dir_fd=dfd)
        tmp_name = ""
        if hasattr(os, "fsync"):
            try:
                os.fsync(dfd)
            except OSError as exc:
                if exc.errno not in (errno.EINVAL, errno.EBADF, errno.EROFS):
                    raise
    except BaseException:
        if tmp_name:
            try:
                os.unlink(tmp_name, dir_fd=dfd)
            except OSError:
                pass
        raise
    finally:
        os.close(dfd)


def create_parental_gate_token(question_seed: str, expected_answer: str) -> str:
    payload = f"{question_seed.strip()}::{expected_answer.strip()}".encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def verify_parental_gate(question_seed: str, provided_answer: str, expected_token: str) -> bool:
    if (
        not isinstance(question_seed, str)
        or not isinstance(provided_answer, str)
        or not isinstance(expected_token, str)
        or not expected_token.isascii()
    ):
        return False
    candidate = create_parental_gate_token(question_seed, provided_answer)
    return hmac.compare_digest(candidate, expected_token)


def build_virtual_display_playtest_batch(app_id: str, steps: list[dict[str, Any]]) -> dict[str, Any]:
    if not isinstance(app_id, str) or not app_id.strip():
        raise ValueError("app_id is required")
    app_egress = scan_zero_egress_payload(app_id)
    if app_egress:
        raise ValueError("; ".join(app_egress))
    if not isinstance(steps, list) or not steps:
        raise ValueError("steps must be non-empty")
    for s in steps:
        if not isinstance(s, dict):
            raise ValueError("each step must be a dict")
        if str(s.get("cmd") or "").strip().lower() in ("start_bg", "stop_bg"):
            raise ValueError("caller steps must not override start_bg/stop_bg lifecycle")
        egress = scan_zero_egress_payload(s)
        if egress:
            raise ValueError("; ".join(egress))
    clean_app = app_id.strip()
    return {
        "execution_surface": "background",
        "stop_bg_on_complete": True,
        "approval_contract": {
            "MAX_APPROVALS": MAX_APPROVALS,
            "MID_RUN_APPROVALS_ALLOWED": MID_RUN_APPROVALS_ALLOWED,
            "POST_RUN_APPROVALS_ALLOWED": POST_RUN_APPROVALS_ALLOWED,
        },
        "steps": [
            {"cmd": "start_bg", "app_id": clean_app},
            *steps,
            {"cmd": "stop_bg", "app_id": clean_app},
        ],
    }
