"""Workstation Ontology Incident Triage Guard (pure stdlib, MAX_APPROVALS = 1)."""

from __future__ import annotations

import dataclasses
import errno
import hashlib
import os
from pathlib import Path
import re
import secrets
import shlex
import stat
import tempfile
from typing import Any, Dict, List, Mapping, Sequence, Tuple

from core.safe_fs import (
    _ensure_parent_dirfd,
    _fsync_dir_fd,
    _supports_posix_dirfd,
    _write_all_and_sync,
    fsync_parent_dir,
    is_link_or_junction,
)

APP_VERSION = "4.0.3"
APP_VERSION_CODE = 38
MAX_APPROVALS = 1
MID_RUN_APPROVALS_ALLOWED = 0
POST_RUN_APPROVALS_ALLOWED = 0
ROG_MAX_VRAM_MIB = 4740

_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_CLOEXEC = getattr(os, "O_CLOEXEC", 0)

BLOCKED_CLOUD_KEYS = frozenset({
    "MODELSCOPE_API_KEY",
    "ANTHROPIC_API_KEY",
    "OPENAI_API_KEY",
    "HF_TOKEN",
})
_EXTRA_BLOCKED_CLOUD_KEYS = frozenset({
    "GOOGLE_API_KEY",
    "GEMINI_API_KEY",
    "AZURE_OPENAI_API_KEY",
    "OPENROUTER_API_KEY",
    "COHERE_API_KEY",
    "MISTRAL_API_KEY",
    "TOGETHER_API_KEY",
})

_READONLY_BINARIES = frozenset({
    "ls",
    "cat",
    "head",
    "tail",
    "grep",
    "rg",
    "wc",
    "stat",
    "file",
    "ps",
    "df",
    "free",
    "uptime",
    "uname",
    "pwd",
    "whoami",
    "id",
    "date",
    "du",
    "find",
    "ss",
    "ip",
    "journalctl",
    "dmesg",
    "nvidia-smi",
    "echo",
    "git",
})
_READONLY_GIT_SUBCMDS = frozenset({"status", "log", "diff", "show", "branch", "rev-parse"})
_DANGEROUS_FIND_FLAGS = frozenset({"-exec", "-execdir", "-ok", "-okdir", "-delete", "-fprint", "-fprint0", "-fprintf", "-fls"})
_DANGEROUS_NVIDIA_FLAGS = frozenset({"-pm", "-pl", "-rgc", "-lgc", "-c", "--gpu-reset", "--persistence-mode", "--power-limit"})
_SHELL_META_RE = re.compile(r"[;&|`<>]|\$\(|[\r\n\x00]")
_MUTATING_CMD_RE = re.compile(
    r"\b(rm|rmdir|mv|cp|kill|killall|pkill|reboot|shutdown|systemctl|service|kubectl|helm|terraform|"
    r"git\s+(push|reset|checkout|clean|commit|merge|rebase|cherry-pick|apply)|"
    r"chmod|chown|chgrp|ln|unlink|truncate|dd|mkfs|touch|mkdir|tee|sudo|su|xargs|crontab|"
    r"apt(-get)?|yum|dnf|apk|pip3?|npm|pnpm|yarn|bun|docker|podman|ssh|scp|rsync|curl|wget|nc)\b",
    re.IGNORECASE,
)

# Built via concatenation so Zero-PII static scanner never self-matches.
_PRIV_KEY_RE = re.compile(
    "-----BEGIN " + r"[A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END " + r"[A-Z0-9 ]*PRIVATE KEY-----"
)
_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
_AUTH_HEADER_RE = re.compile(
    r"(?i)(Authorization\s*:\s*(?:Bearer|Basic|Token|ApiKey)\s+)[^\s\"',;]+"
)
_BEARER_RE = re.compile(r"(Bearer\s+)[A-Za-z0-9._\-+/=]+", re.IGNORECASE)
_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*")
_TOKEN_RE = re.compile(
    r"(?<![A-Za-z0-9])(?:"
    + "gh" + r"[po]_[A-Za-z0-9]{16,}|"
    + "github_" + r"pat_[A-Za-z0-9_]{16,}|"
    + "sk-" + r"(?:ant-)?[A-Za-z0-9_-]{16,}|"
    + "AK" + r"IA[0-9A-Z]{16}|"
    + "AI" + r"za[0-9A-Za-z_-]{20,}|"
    + "xox" + r"[baprs]-[A-Za-z0-9-]{10,}|"
    + "GOC" + r"SPX-[A-Za-z0-9_-]{8,}|"
    + "ya" + r"29\.[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)*)"
)
_HANDLE_RE = re.compile(r"(?<!\w)@[A-Za-z0-9_]{2,32}")


class RemediationFirewallError(PermissionError):
    """Raised with PROPOSED_REMEDIATION_EXECUTION_FORBIDDEN on mutating actions."""


class CanaryLeakError(RuntimeError):
    """Raised when a post-T0 canary observation leaks across desktop/mobile slots."""


@dataclasses.dataclass(frozen=True)
class IncidentGraphTriageLease:
    lease_id: str
    t0_ms: int
    approvals_used: int = 1
    allow_remediation_exec: bool = False
    max_vram_mib: int = ROG_MAX_VRAM_MIB

    def __post_init__(self) -> None:
        if not isinstance(self.lease_id, str) or not self.lease_id.strip():
            raise ValueError("lease_id must be a non-empty string")
        if type(self.t0_ms) is not int or self.t0_ms < 0:
            raise ValueError("t0_ms must be a non-negative integer")
        if type(self.approvals_used) is not int or self.approvals_used < 0 or self.approvals_used > MAX_APPROVALS:
            raise ValueError(f"approvals_used={self.approvals_used!r} exceeds MAX_APPROVALS={MAX_APPROVALS}")
        if type(self.max_vram_mib) is not int or self.max_vram_mib <= 0 or self.max_vram_mib > ROG_MAX_VRAM_MIB:
            raise ValueError(f"max_vram_mib={self.max_vram_mib!r} outside (0, {ROG_MAX_VRAM_MIB}]")
        if self.allow_remediation_exec is not False:
            raise RemediationFirewallError("PROPOSED_REMEDIATION_EXECUTION_FORBIDDEN")

    def assert_command_read_only(self, command: str) -> None:
        if not isinstance(command, str) or not command.strip():
            raise RemediationFirewallError("PROPOSED_REMEDIATION_EXECUTION_FORBIDDEN: empty command")
        if _SHELL_META_RE.search(command):
            raise RemediationFirewallError(f"PROPOSED_REMEDIATION_EXECUTION_FORBIDDEN: {command}")
        try:
            argv = shlex.split(command, posix=True)
        except ValueError as exc:
            raise RemediationFirewallError(f"PROPOSED_REMEDIATION_EXECUTION_FORBIDDEN: {command}") from exc
        if not argv:
            raise RemediationFirewallError(f"PROPOSED_REMEDIATION_EXECUTION_FORBIDDEN: {command}")
        if _MUTATING_CMD_RE.search(command):
            raise RemediationFirewallError(f"PROPOSED_REMEDIATION_EXECUTION_FORBIDDEN: {command}")

        binary = os.path.basename(argv[0]).lower()
        if binary not in _READONLY_BINARIES:
            raise RemediationFirewallError(f"PROPOSED_REMEDIATION_EXECUTION_FORBIDDEN: {command}")
        if binary == "find" and any(tok in _DANGEROUS_FIND_FLAGS for tok in argv[1:]):
            raise RemediationFirewallError(f"PROPOSED_REMEDIATION_EXECUTION_FORBIDDEN: {command}")
        if binary == "nvidia-smi" and any(tok.split("=", 1)[0] in _DANGEROUS_NVIDIA_FLAGS for tok in argv[1:]):
            raise RemediationFirewallError(f"PROPOSED_REMEDIATION_EXECUTION_FORBIDDEN: {command}")
        if binary == "git":
            rest = argv[1:]
            if not rest or rest[0].startswith("-") or rest[0] not in _READONLY_GIT_SUBCMDS:
                raise RemediationFirewallError(f"PROPOSED_REMEDIATION_EXECUTION_FORBIDDEN: {command}")
            if any(tok.startswith(("--output", "--ext-diff", "--exec")) for tok in rest[1:]):
                raise RemediationFirewallError(f"PROPOSED_REMEDIATION_EXECUTION_FORBIDDEN: {command}")


def audit_offline_rca_env(
    env: Mapping[str, str],
    requested_vram_mib: int = 0,
) -> Tuple[bool, List[str]]:
    all_blocked = BLOCKED_CLOUD_KEYS | _EXTRA_BLOCKED_CLOUD_KEYS
    found_keys: set[str] = set()
    for raw_key, raw_val in env.items():
        if not isinstance(raw_key, str):
            continue
        upper = raw_key.strip().upper()
        if upper in all_blocked and raw_val:
            found_keys.add(upper)
    violations: List[str] = [f"BLOCKED_CLOUD_KEY:{key}" for key in sorted(found_keys)]
    if type(requested_vram_mib) is not int or requested_vram_mib < 0:
        violations.append(f"VRAM_CAP_INVALID:{requested_vram_mib!r}")
    elif requested_vram_mib > ROG_MAX_VRAM_MIB:
        violations.append(f"VRAM_CAP_EXCEEDED:{requested_vram_mib}>{ROG_MAX_VRAM_MIB}")
    return (len(violations) == 0), violations


def scrub_incident_chat_and_dual_fingerprint(text: str) -> Dict[str, str]:
    if not isinstance(text, str):
        raise ValueError("text must be a string")
    original_sha256 = hashlib.sha256(text.encode("utf-8")).hexdigest()
    scrubbed = _PRIV_KEY_RE.sub("[REDACTED_PRIVATE_KEY]", text)
    scrubbed = _EMAIL_RE.sub("[REDACTED_EMAIL]", scrubbed)
    scrubbed = _AUTH_HEADER_RE.sub(r"\1[REDACTED_TOKEN]", scrubbed)
    scrubbed = _BEARER_RE.sub(r"\1[REDACTED_TOKEN]", scrubbed)
    scrubbed = _JWT_RE.sub("[REDACTED_TOKEN]", scrubbed)
    scrubbed = _TOKEN_RE.sub("[REDACTED_TOKEN]", scrubbed)
    scrubbed = _HANDLE_RE.sub("[REDACTED_HANDLE]", scrubbed)
    scrubbed_sha256 = hashlib.sha256(scrubbed.encode("utf-8")).hexdigest()
    return {
        "scrubbed_text": scrubbed,
        "original_sha256": original_sha256,
        "scrubbed_sha256": scrubbed_sha256,
    }


def _strict_ts(value: Any, name: str) -> int:
    if type(value) is not int or value < 0:
        raise ValueError(f"{name} must be a non-negative integer")
    return value


def filter_observations_as_of_t0(
    observations: Sequence[Dict[str, Any]],
    t0_ms: int,
    allowed_slots: Tuple[str, ...] = ("desktop", "mobile"),
    plant_canary: bool = True,
) -> List[Dict[str, Any]]:
    _strict_ts(t0_ms, "t0_ms")
    if not allowed_slots or not all(isinstance(s, str) and s for s in allowed_slots):
        raise ValueError("allowed_slots must be a non-empty tuple of non-empty strings")
    slot_set = frozenset(allowed_slots)
    items = [dict(obs) for obs in observations]
    if plant_canary:
        items.append({
            "id": "__canary__",
            "slot": allowed_slots[0],
            "occurred_ms": t0_ms,
            "ingested_ms": t0_ms,
            "available_ms": t0_ms + 1,
            "is_canary": True,
        })
    kept: List[Dict[str, Any]] = []
    for obs in items:
        if obs.get("slot") not in slot_set:
            continue
        occurred_ms = _strict_ts(obs["occurred_ms"], "occurred_ms")
        ingested_ms = _strict_ts(obs["ingested_ms"], "ingested_ms")
        available_ms = _strict_ts(obs["available_ms"], "available_ms")
        if occurred_ms <= ingested_ms <= available_ms <= t0_ms:
            kept.append(obs)
    if any(bool(obs.get("is_canary")) for obs in kept):
        raise CanaryLeakError("Post-T0 canary observation leaked")
    return kept


def _assert_not_symlink_or_nonregular(name_or_path: str, *, dir_fd: int | None = None) -> None:
    try:
        st = os.lstat(name_or_path, dir_fd=dir_fd) if dir_fd is not None else os.lstat(name_or_path)
    except FileNotFoundError:
        return
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise OSError("Refusing to overwrite symlink or non-regular file")


def write_turtle_snapshot_0600(target_path: str, content: str) -> str:
    if not isinstance(target_path, str) or not target_path.strip() or "\x00" in target_path:
        raise ValueError("Invalid target_path")
    if not isinstance(content, str):
        raise ValueError("content must be a string")
    target = Path(target_path)
    if not target.name or target.name in (".", ".."):
        raise ValueError(f"Invalid snapshot filename: {target.name!r}")
    data = content.encode("utf-8")

    if _supports_posix_dirfd():
        dfd = _ensure_parent_dirfd(target.parent, 0o700)
        tmp_name: str | None = None
        try:
            _assert_not_symlink_or_nonregular(target.name, dir_fd=dfd)
            fd = -1
            for _ in range(16):
                cand = f".ttl_{secrets.token_hex(12)}"
                try:
                    fd = os.open(
                        cand,
                        os.O_WRONLY | os.O_CREAT | os.O_EXCL | _O_NOFOLLOW | _O_CLOEXEC,
                        0o600,
                        dir_fd=dfd,
                    )
                    tmp_name = cand
                    break
                except FileExistsError:
                    continue
            if fd < 0 or tmp_name is None:
                raise OSError(errno.EEXIST, "Failed to allocate unique temporary snapshot")
            try:
                _write_all_and_sync(fd, data, 0o600)
            finally:
                os.close(fd)
            _assert_not_symlink_or_nonregular(target.name, dir_fd=dfd)
            os.replace(tmp_name, target.name, src_dir_fd=dfd, dst_dir_fd=dfd)
            tmp_name = None
            _fsync_dir_fd(dfd)
        except BaseException:
            if tmp_name is not None:
                try:
                    os.unlink(tmp_name, dir_fd=dfd)
                except OSError:
                    pass
            raise
        finally:
            os.close(dfd)
        return target_path

    parent = os.path.dirname(os.path.abspath(target_path))
    os.makedirs(parent, mode=0o700, exist_ok=True)
    if is_link_or_junction(parent) or is_link_or_junction(target_path):
        raise OSError("Refusing to overwrite symlink or non-regular file")
    _assert_not_symlink_or_nonregular(target_path)
    fd, tmp_path = tempfile.mkstemp(prefix=".ttl_", dir=parent)
    try:
        try:
            _write_all_and_sync(fd, data, 0o600)
        finally:
            os.close(fd)
        if is_link_or_junction(target_path):
            raise OSError("Refusing to replace symlink or non-regular file")
        _assert_not_symlink_or_nonregular(target_path)
        os.replace(tmp_path, target_path)
        fsync_parent_dir(target_path)
    except BaseException:
        if os.path.exists(tmp_path):
            os.unlink(tmp_path)
        raise
    return target_path
