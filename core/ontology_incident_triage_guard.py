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
    _ensure_parent_no_dirfd,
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
WORKSTATION_MAX_VRAM_MIB = 4740

_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_DIRECTORY = getattr(os, "O_DIRECTORY", 0)
_O_CLOEXEC = getattr(os, "O_CLOEXEC", 0)
_SYSTEM_SYMLINK_ROOTS = frozenset({"/var", "/tmp", "/etc"})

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

_ALLOWED_BIN_PREFIXES = ("/bin/", "/usr/bin/")
_READONLY_BINARIES = frozenset({
    "ls", "cat", "head", "tail", "grep", "rg", "wc", "stat", "file",
    "ps", "df", "free", "uptime", "uname", "pwd", "whoami", "id",
    "date", "du", "find", "ss", "ip", "journalctl", "dmesg",
    "nvidia-smi", "echo", "git",
})
_SAFE_VALUE_RE = re.compile(r"^[A-Za-z0-9.,:_%+/=@-]+$")
_READONLY_GIT_SUBCMDS = frozenset({"status", "log", "diff", "show", "rev-parse"})
_READONLY_GIT_BRANCH_FLAGS = frozenset({
    "--list", "-l", "-a", "--all", "-r", "--remotes", "-v", "-vv", "--show-current", "--no-color",
})
_DANGEROUS_GIT_FLAGS = frozenset({
    "-c", "-C", "--config-env", "--exec", "--exec-path", "--ext-diff", "--git-dir", "--no-index",
    "-O", "--orderfile", "--output", "--pager", "--textconv", "--upload-pack", "--work-tree",
})
_READONLY_IP_OBJECTS = frozenset({"addr", "address", "link", "route", "rule", "neigh", "neighbor", "maddr", "tunnel"})
_READONLY_IP_VERBS = frozenset({"show", "list", "ls", "get"})
_READONLY_IP_FLAGS = frozenset({"-4", "-6", "-j", "-json", "-br", "-brief", "-s", "-stats", "-d", "-details", "-o", "-oneline", "-r", "-resolve"})
_SAFE_FIND_FLAGS = frozenset({
    "-name", "-iname", "-type", "-maxdepth", "-mindepth", "-size", "-mtime", "-mmin",
    "-newer", "-empty", "-print", "-print0", "-ls", "-path", "-ipath", "-not",
    "-and", "-or", "-o", "-a", "-prune", "-perm", "-user", "-group",
})
_SS_LONG_ALLOW = frozenset({
    "--all", "--listening", "--tcp", "--udp", "--raw", "--unix", "--vsock",
    "--numeric", "--processes", "--summary", "--info", "--memory", "--extended",
    "--ipv4", "--ipv6", "--no-header", "--oneline", "--help", "--version",
})
_SS_SHORT_ALLOW = frozenset("altruxwSnHpmie46Ovh")
_DATE_LONG_ALLOW = frozenset({"--utc", "--universal", "--rfc-email", "--rfc-3339", "--iso-8601", "--help", "--version"})
_DATE_SHORT_ALLOW = frozenset("uRI")
_DMESG_LONG_ALLOW = frozenset({
    "--ctime", "--human", "--color", "--decode", "--facility", "--level",
    "--nopager", "--raw", "--reltime", "--show-delta", "--time-format",
    "--notime", "--userspace", "--kernel", "--help", "--version",
})
_DMESG_SHORT_ALLOW = frozenset("THxdrtPuklVh")
_JOURNAL_LONG_ALLOW = frozenset({
    "--unit", "--since", "--until", "--lines", "--no-pager", "--output",
    "--priority", "--boot", "--utc", "--reverse", "--quiet", "--kernel",
    "--user", "--system", "--list-boots", "--disk-usage", "--grep",
    "--identifier", "--help", "--version",
})
_JOURNAL_SHORT_ALLOW = frozenset("uSUnobrqkeshpt")
_JOURNAL_VAL_FLAGS = frozenset({"-u", "--unit", "-S", "--since", "-U", "--until", "-n", "--lines", "-o", "--output", "-p", "--priority", "-t", "--identifier", "-g", "--grep"})
_RG_LONG_ALLOW = frozenset({
    "--files", "--files-with-matches", "--files-without-match", "--count",
    "--ignore-case", "--smart-case", "--case-sensitive", "--fixed-strings",
    "--line-number", "--no-heading", "--with-filename", "--no-filename",
    "--hidden", "--no-ignore", "--glob", "--type", "--type-not", "--max-count",
    "--max-depth", "--context", "--before-context", "--after-context",
    "--json", "--stats", "--color", "--version", "--help",
    "--word-regexp", "--line-regexp", "--invert-match", "--only-matching",
})
_RG_SHORT_ALLOW = frozenset("liFsSnHhuwgvtCmABxo")
_RG_VAL_FLAGS = frozenset({"-g", "--glob", "-t", "--type", "-T", "--type-not", "-m", "--max-count", "-C", "--context", "-A", "--after-context", "-B", "--before-context", "--max-depth", "--color"})
_GREP_LONG_ALLOW = frozenset({
    "--ignore-case", "--invert-match", "--line-number", "--count",
    "--files-with-matches", "--files-without-match", "--recursive",
    "--dereference-recursive", "--extended-regexp", "--fixed-strings",
    "--basic-regexp", "--perl-regexp", "--word-regexp", "--line-regexp",
    "--only-matching", "--with-filename", "--no-filename", "--quiet",
    "--silent", "--no-messages", "--max-count", "--after-context",
    "--before-context", "--context", "--include", "--exclude",
    "--exclude-dir", "--color", "--help", "--version",
})
_GREP_SHORT_ALLOW = frozenset("ivncLlRrEFGwxoHhqsmABC")
_GREP_VAL_FLAGS = frozenset({"-m", "--max-count", "-A", "--after-context", "-B", "--before-context", "-C", "--context", "--include", "--exclude", "--exclude-dir", "--color"})
_FILE_LONG_ALLOW = frozenset({"--brief", "--mime", "--mime-type", "--mime-encoding", "--dereference", "--no-dereference", "--keep-going", "--help", "--version"})
_FILE_SHORT_ALLOW = frozenset("biLhkr")
_READONLY_NVIDIA_FLAGS = frozenset({
    "-q", "--query", "--query-gpu", "--query-apps", "--query-compute-apps",
    "--query-accounted-apps", "--query-retired-pages", "--query-remapped-rows",
    "--query-supported-clocks", "--format", "-L", "--list-gpus", "-i", "--id",
    "--version", "-h", "--help", "-x", "--xml-format", "-d", "--display",
    "-l", "--loop", "-lms", "--loop-ms",
})
_NVIDIA_VAL_FLAGS = frozenset({
    "-i", "--id", "-d", "--display", "-l", "--loop", "-lms", "--loop-ms",
    "--format", "--query-gpu", "--query-apps", "--query-compute-apps",
    "--query-accounted-apps", "--query-retired-pages", "--query-remapped-rows",
    "--query-supported-clocks",
})
_SHELL_META_RE = re.compile(r"[;&|`<>]|\$|[\r\n\x00]")
_MUTATING_CMD_RE = re.compile(
    r"\b(rm|rmdir|mv|cp|kill|killall|pkill|reboot|shutdown|systemctl|service|kubectl|helm|terraform|"
    r"git\s+(push|reset|checkout|clean|commit|merge|rebase|cherry-pick|apply)|"
    r"chmod|chown|chgrp|ln|unlink|truncate|dd|mkfs|touch|mkdir|tee|sudo|su|xargs|crontab|"
    r"apt(-get)?|yum|dnf|apk|pip3?|npm|pnpm|yarn|bun|docker|podman|ssh|scp|rsync|curl|wget|nc)\b",
    re.IGNORECASE,
)

# Built via concatenation so Zero-PII static scanner never self-matches. Linear non-backtracking scan.
_PRIV_KEY_RE = re.compile(
    "-----BEGIN " + r"[A-Z0-9 ]*PRIVATE KEY-----(?:[^-]|-(?!----END |----BEGIN ))*(?:-----END "
    + r"[A-Z0-9 ]*PRIVATE KEY-----|(?=-----BEGIN )|(?=-----END )|\Z)"
)
_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
_AUTH_HEADER_RE = re.compile(
    r"(?i)((?:Proxy-)?Authorization\s*:\s*(?:Bearer|Basic|Token|ApiKey)\s+|X-API-Key\s*:\s*)[^\s\"',;]+"
)
_BEARER_RE = re.compile(r"(Bearer\s+)[A-Za-z0-9._\-+/=]+", re.IGNORECASE)
_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*")
_TOKEN_RE = re.compile(
    r"(?<![A-Za-z0-9])(?:"
    + "gh" + r"[posur]_[A-Za-z0-9]{16,}|"
    + "github_" + r"pat_[A-Za-z0-9_]{16,}|"
    + "sk-" + r"(?:ant-)?[A-Za-z0-9_-]{16,}|"
    + "A" + r"[SK]IA[0-9A-Z]{16}|"
    + "AI" + r"za[0-9A-Za-z_-]{20,}|"
    + "xox" + r"[baprs]-[A-Za-z0-9-]{10,}|"
    + "GOC" + r"SPX-[A-Za-z0-9_-]{8,}|"
    + "ya" + r"29\.[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)*)"
)
_HANDLE_RE = re.compile(r"(?<!\w)@[A-Za-z0-9_](?:[A-Za-z0-9._-]{0,30}[A-Za-z0-9_])?")


class RemediationFirewallError(PermissionError):
    """Raised with PROPOSED_REMEDIATION_EXECUTION_FORBIDDEN on mutating actions."""


class CanaryLeakError(RuntimeError):
    """Raised when a post-T0 canary observation leaks across desktop/mobile slots."""


def _is_safe_flag_value(val: str) -> bool:
    return bool(val) and not val.startswith("-") and _SAFE_VALUE_RE.fullmatch(val) is not None


def _check_allowlisted_flags(
    args: list[str],
    *,
    long_allow: frozenset[str],
    short_allow: frozenset[str],
    val_flags: frozenset[str] = frozenset(),
) -> bool:
    idx = 0
    after_dd = False
    while idx < len(args):
        tok = args[idx]
        if after_dd:
            idx += 1
            continue
        if tok == "--":
            after_dd = True
            idx += 1
            continue
        if tok.startswith("--"):
            flag, has_eq, val = tok.partition("=")
            if flag not in long_allow:
                return False
            if has_eq and not val:
                return False
            if not has_eq and flag in val_flags:
                if idx + 1 >= len(args) or not _is_safe_flag_value(args[idx + 1]):
                    return False
                idx += 1
            idx += 1
            continue
        if tok.startswith("-") and len(tok) > 1:
            chars = tok[1:]
            if not all(ch in short_allow for ch in chars):
                return False
            last_flag = f"-{chars[-1]}"
            if last_flag in val_flags:
                if idx + 1 >= len(args) or not _is_safe_flag_value(args[idx + 1]):
                    return False
                idx += 1
            idx += 1
            continue
        idx += 1
    return True


def _validate_binary_args(binary: str, args: list[str]) -> bool:
    if binary == "find":
        return not any(tok.startswith("-") and tok not in _SAFE_FIND_FLAGS for tok in args)
    if binary == "rg":
        return _check_allowlisted_flags(args, long_allow=_RG_LONG_ALLOW, short_allow=_RG_SHORT_ALLOW, val_flags=_RG_VAL_FLAGS)
    if binary == "grep":
        return _check_allowlisted_flags(args, long_allow=_GREP_LONG_ALLOW, short_allow=_GREP_SHORT_ALLOW, val_flags=_GREP_VAL_FLAGS)
    if binary == "file":
        return _check_allowlisted_flags(args, long_allow=_FILE_LONG_ALLOW, short_allow=_FILE_SHORT_ALLOW)
    if binary == "ss":
        return _check_allowlisted_flags(args, long_allow=_SS_LONG_ALLOW, short_allow=_SS_SHORT_ALLOW)
    if binary == "date":
        return _check_allowlisted_flags(args, long_allow=_DATE_LONG_ALLOW, short_allow=_DATE_SHORT_ALLOW)
    if binary == "dmesg":
        return _check_allowlisted_flags(args, long_allow=_DMESG_LONG_ALLOW, short_allow=_DMESG_SHORT_ALLOW)
    if binary == "journalctl":
        return _check_allowlisted_flags(args, long_allow=_JOURNAL_LONG_ALLOW, short_allow=_JOURNAL_SHORT_ALLOW, val_flags=_JOURNAL_VAL_FLAGS)
    if binary == "nvidia-smi":
        idx = 0
        while idx < len(args):
            tok = args[idx]
            if not tok.startswith("-"):
                return False
            flag, has_eq, val = tok.partition("=")
            if flag not in _READONLY_NVIDIA_FLAGS:
                return False
            if has_eq:
                if not _is_safe_flag_value(val):
                    return False
            elif flag in _NVIDIA_VAL_FLAGS:
                if idx + 1 >= len(args) or not _is_safe_flag_value(args[idx + 1]):
                    return False
                idx += 1
            idx += 1
        return True
    if binary == "ip":
        idx = 0
        while idx < len(args) and args[idx].startswith("-"):
            if args[idx] not in _READONLY_IP_FLAGS:
                return False
            idx += 1
        if idx + 1 >= len(args):
            return False
        obj, verb = args[idx].lower(), args[idx + 1].lower()
        return obj in _READONLY_IP_OBJECTS and verb in _READONLY_IP_VERBS
    if binary == "git":
        if not args or args[0].startswith("-"):
            return False
        sub, rest = args[0], args[1:]
        if sub == "branch":
            for tok in rest:
                if tok in _READONLY_GIT_BRANCH_FLAGS or tok.startswith(("--color=", "--format=")):
                    continue
                return False
            return True
        if sub not in _READONLY_GIT_SUBCMDS:
            return False
        for tok in rest:
            flag = tok.split("=", 1)[0]
            if (
                flag in _DANGEROUS_GIT_FLAGS
                or (tok.startswith("-O") and len(tok) > 2)
                or (tok.startswith("-c") and len(tok) > 2)
                or (tok.startswith("-C") and len(tok) > 2)
            ):
                return False
        return True
    return True


@dataclasses.dataclass(frozen=True)
class IncidentGraphTriageLease:
    lease_id: str
    t0_ms: int
    approvals_used: int = 1
    allow_remediation_exec: bool = False
    max_vram_mib: int = WORKSTATION_MAX_VRAM_MIB

    def __post_init__(self) -> None:
        if not isinstance(self.lease_id, str) or not self.lease_id.strip():
            raise ValueError("lease_id must be a non-empty string")
        if type(self.t0_ms) is not int or self.t0_ms < 0:
            raise ValueError("t0_ms must be a non-negative integer")
        if type(self.approvals_used) is not int or self.approvals_used < 0 or self.approvals_used > MAX_APPROVALS:
            raise ValueError(f"approvals_used={self.approvals_used!r} exceeds MAX_APPROVALS={MAX_APPROVALS}")
        if type(self.max_vram_mib) is not int or self.max_vram_mib <= 0 or self.max_vram_mib > WORKSTATION_MAX_VRAM_MIB:
            raise ValueError(f"max_vram_mib={self.max_vram_mib!r} outside (0, {WORKSTATION_MAX_VRAM_MIB}]")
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

        exe = argv[0]
        if "/" in exe or "\\" in exe:
            norm_exe = exe.replace("\\", "/")
            if ".." in norm_exe.split("/") or not norm_exe.startswith(_ALLOWED_BIN_PREFIXES):
                raise RemediationFirewallError(f"PROPOSED_REMEDIATION_EXECUTION_FORBIDDEN: {command}")
            binary = norm_exe.rsplit("/", 1)[-1].lower()
        else:
            binary = exe.lower()
        if binary not in _READONLY_BINARIES or not _validate_binary_args(binary, argv[1:]):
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
        if upper in all_blocked and raw_val is not None and (not isinstance(raw_val, str) or raw_val != ""):
            found_keys.add(upper)
    violations: List[str] = [f"BLOCKED_CLOUD_KEY:{key}" for key in sorted(found_keys)]
    if type(requested_vram_mib) is not int or requested_vram_mib < 0:
        violations.append(f"VRAM_CAP_INVALID:{requested_vram_mib!r}")
    elif requested_vram_mib > WORKSTATION_MAX_VRAM_MIB:
        violations.append(f"VRAM_CAP_EXCEEDED:{requested_vram_mib}>{WORKSTATION_MAX_VRAM_MIB}")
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
        occurred_ms = _strict_ts(obs.get("occurred_ms"), "occurred_ms")
        ingested_ms = _strict_ts(obs.get("ingested_ms"), "ingested_ms")
        available_ms = _strict_ts(obs.get("available_ms"), "available_ms")
        if occurred_ms <= ingested_ms <= available_ms <= t0_ms:
            kept.append(obs)
    if any(bool(obs.get("is_canary")) or obs.get("id") == "__canary__" for obs in kept):
        raise CanaryLeakError("Post-T0 canary observation leaked")
    return kept


def _assert_not_symlink_or_nonregular(name_or_path: str, *, dir_fd: int | None = None) -> None:
    try:
        st = os.lstat(name_or_path, dir_fd=dir_fd) if dir_fd is not None else os.lstat(name_or_path)
    except FileNotFoundError:
        return
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise OSError("Refusing to overwrite symlink or non-regular file")


def _open_parent_dirfd_no_symlinks(parent: Path, dir_mode: int = 0o700) -> int:
    abs_parent = Path(os.path.abspath(str(parent)))
    parts = abs_parent.parts
    if not parts or parts[0] != "/":
        raise OSError(f"Invalid POSIX parent path: {abs_parent}")
    dir_flags = os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW | _O_CLOEXEC
    cur_fd = os.open("/", os.O_RDONLY | _O_DIRECTORY | _O_CLOEXEC)
    try:
        for idx, seg in enumerate(parts[1:]):
            if idx == 0 and f"/{seg}" in _SYSTEM_SYMLINK_ROOTS and os.path.islink(f"/{seg}"):
                next_fd = os.open(os.path.realpath(f"/{seg}"), dir_flags)
            else:
                created = False
                try:
                    os.mkdir(seg, dir_mode, dir_fd=cur_fd)
                    created = True
                except FileExistsError:
                    pass
                next_fd = os.open(seg, dir_flags, dir_fd=cur_fd)
                if created:
                    try:
                        os.fchmod(next_fd, dir_mode)
                    except BaseException:
                        os.close(next_fd)
                        raise
            prev_fd = cur_fd
            cur_fd = next_fd
            os.close(prev_fd)
        return cur_fd
    except BaseException:
        os.close(cur_fd)
        raise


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
        dfd = _open_parent_dirfd_no_symlinks(target.parent, 0o700)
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

    parent = Path(os.path.abspath(os.path.dirname(target_path)))
    cur = parent
    while True:
        if os.path.lexists(cur) and is_link_or_junction(cur):
            raise OSError("Refusing to traverse symlink or junction ancestor")
        if cur.parent == cur:
            break
        cur = cur.parent
    _ensure_parent_no_dirfd(parent, 0o700)
    if is_link_or_junction(parent) or is_link_or_junction(target_path):
        raise OSError("Refusing to overwrite symlink or non-regular file")
    _assert_not_symlink_or_nonregular(target_path)
    fd, tmp_path = tempfile.mkstemp(prefix=".ttl_", dir=str(parent))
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
