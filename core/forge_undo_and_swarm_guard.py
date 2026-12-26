"""[FRG-CTL-E1] Clean-room batch diff lease, secret-safe bash-undo journal, plan-mode purity gate,
isolated /swarm worktree guard, and interrupt-safe 0600 session checkpoint.

Enforces ChaosControl ADR-003 / ADR-005 single-upfront-approval invariants:
  - MAX_APPROVALS = 1
  - MID_RUN_APPROVALS_ALLOWED = 0
  - POST_RUN_APPROVALS_ALLOWED = 0

Note: ForgeBatchDiffAndSwarmLease.lease_digest is an unkeyed structural SHA-256 integrity
digest. Callers enforcing a trust boundary MUST verify it against an approval store or HMAC.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import math
import os
import posixpath
import re
import shlex
import shutil
import stat
import string
import sys
import time
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any, Mapping, Sequence

from core.linear_jwt_scrubber import REDACTION, scrub_jwts_linear
from core.safe_fs import atomic_write_regular_file, atomic_write_under_root, is_link_or_junction

MAX_APPROVALS = 1
MID_RUN_APPROVALS_ALLOWED = 0
POST_RUN_APPROVALS_ALLOWED = 0
MID_RUN_APPROVAL_POLICY = "FORBIDDEN"
POST_RUN_APPROVAL_POLICY = "FORBIDDEN"

MAX_UNDO_BLOB_BYTES = 16 * 1024 * 1024  # 16 MiB
DEFAULT_MIN_FREE_BYTES = 2 * 1024 * 1024 * 1024  # 2 GiB
DEFAULT_MIN_FREE_RATIO = 0.05  # 5%
DEFAULT_MIN_FREE_INODES = 10_000

_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_NONBLOCK = getattr(os, "O_NONBLOCK", 0)
_O_CLOEXEC = getattr(os, "O_CLOEXEC", 0)
_O_DIRECTORY = getattr(os, "O_DIRECTORY", 0)
_CASE_INSENSITIVE_FS = os.name == "nt" or sys.platform == "darwin"
_ASCII_LOWER_TRANS = str.maketrans(string.ascii_uppercase, string.ascii_lowercase)

_SAFE_ID_RE = re.compile(r"[A-Za-z0-9._-]{1,64}")
_SHA256_HEX_RE = re.compile(r"[0-9a-f]{64}")
_WINDOWS_DRIVE_RE = re.compile(r"^[A-Za-z]:")
_BAD_REF_CHARS = frozenset(" ~^:?*[\\")

_SECRET_DIR_NAMES = frozenset({".git", ".ssh", ".aws", ".gnupg", ".kube", ".docker", "secrets", "secret"})
_SECRET_EXACT_NAMES = frozenset(
    {
        ".git",
        ".env",
        ".envrc",
        ".env~",
        ".netrc",
        ".npmrc",
        ".pypirc",
        ".pgpass",
        ".htpasswd",
        "auth.json",
        "credentials",
        "credentials.json",
        "service-account.json",
        "service_account.json",
        "terraform.tfstate",
        "secret.json",
    }
)
_SECRET_SUFFIXES = (".pem", ".key", ".p12", ".pfx", ".jks", ".keystore", ".tfstate")
_SECRET_PREFIXES = (
    ".env.",
    ".env_",
    "terraform.tfstate.",
    "id_rsa",
    "id_ed25519",
    "id_ecdsa",
    "id_dsa",
    "secrets.",
    "secret.",
)

_READONLY_BUILTIN_TOOLS = frozenset({"read_file", "search_files", "list_dir", "grep", "glob"})
_MUTATING_BUILTIN_TOOLS = frozenset(
    {"write_file", "edit_file", "delete_file", "apply_patch", "bash", "exec", "cli.exec_scoped"}
)
_READONLY_SHELL_ALLOWED_BINS = frozenset(
    {"echo", "pwd", "ls", "cat", "head", "tail", "wc", "grep", "uname", "whoami", "true", "false", "git"}
)
_READONLY_SHELL_OPS = frozenset({"&&", "||", "|"})
_LS_READ_FLAGS = frozenset(
    {"-l", "-a", "-A", "-la", "-al", "-h", "-lh", "-d", "-1", "--all", "--almost-all", "-R", "-t", "-S"}
)
_WC_READ_FLAGS = frozenset({"-l", "-w", "-c", "-m", "--lines", "--words", "--bytes", "--chars"})
_UNAME_READ_FLAGS = frozenset({"-a", "-s", "-r", "-m", "-p", "-n", "--all"})
_GREP_READ_FLAGS = frozenset(
    {"-r", "-R", "-n", "-i", "-l", "-L", "-c", "-v", "-E", "-F", "-w", "-x", "-H", "-h", "-o", "-q", "-s"}
)
_GREP_VALUE_FLAGS = frozenset({"-e", "--include", "--exclude", "--exclude-dir"})
_HEAD_TAIL_VALUE_FLAGS = frozenset({"-n", "-c", "--lines", "--bytes"})

_GIT_READ_FLAGS: dict[str, frozenset[str]] = {
    "status": frozenset(
        {
            "-s",
            "--short",
            "-b",
            "--branch",
            "--porcelain",
            "-u",
            "-uno",
            "-unormal",
            "-uall",
            "--untracked-files=no",
            "--untracked-files=normal",
            "--untracked-files=all",
            "--ignored",
            "--",
        }
    ),
    "diff": frozenset(
        {
            "--stat",
            "--numstat",
            "--shortstat",
            "--name-only",
            "--name-status",
            "--cached",
            "--staged",
            "--check",
            "--summary",
            "--patch",
            "-p",
            "-u",
            "-w",
            "--no-color",
            "--color=never",
            "--exit-code",
            "--",
        }
    ),
    "log": frozenset(
        {
            "--oneline",
            "--stat",
            "--name-only",
            "--name-status",
            "--graph",
            "--decorate",
            "--all",
            "--no-merges",
            "--merges",
            "--first-parent",
            "--patch",
            "-p",
            "--no-color",
            "--color=never",
            "--",
        }
    ),
    "show": frozenset(
        {
            "--stat",
            "--name-only",
            "--name-status",
            "--summary",
            "--patch",
            "-p",
            "--no-color",
            "--color=never",
            "--no-patch",
            "-s",
            "--",
        }
    ),
    "rev-parse": frozenset(
        {
            "--show-toplevel",
            "--abbrev-ref",
            "--short",
            "--verify",
            "--is-inside-work-tree",
            "--git-dir",
            "--git-common-dir",
            "--",
        }
    ),
    "ls-files": frozenset(
        {
            "-c",
            "--cached",
            "-o",
            "--others",
            "-m",
            "--modified",
            "-d",
            "--deleted",
            "-s",
            "--stage",
            "-i",
            "--ignored",
            "--exclude-standard",
            "--",
        }
    ),
    "grep": frozenset(
        {
            "-n",
            "-i",
            "-l",
            "-L",
            "-c",
            "-v",
            "-E",
            "-F",
            "-w",
            "-I",
            "-h",
            "-H",
            "-q",
            "--name-only",
            "--files-with-matches",
            "--line-number",
            "--ignore-case",
            "--fixed-strings",
            "--extended-regexp",
            "--word-regexp",
            "--count",
            "--no-color",
            "--color=never",
            "--",
        }
    ),
    "branch": frozenset(
        {"--list", "-l", "--show-current", "-a", "--all", "-v", "-vv", "-r", "--remotes", "--merged", "--no-merged"}
    ),
    "tag": frozenset({"--list", "-l", "-n"}),
}

_KEY_PREFIXES = (
    "sk-ant-",
    "sk-or-",
    "sk-proj-",
    "sk_live_",
    "sk_test_",
    "sk-",
    "ghp_",
    "gho_",
    "ghu_",
    "ghs_",
    "ghr_",
    "github_pat_",
    "glpat-",
    "xoxb-",
    "xoxp-",
    "xoxr-",
    "xapp-",
    "npm_",
    "pypi-",
    "hf_",
    "AKIA",
    "ASIA",
    "AIza",
)
_KEY_CHARSET = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-")
_HEADER_SECRET_RE = re.compile(
    r"(?i)(['\"]?(?:authorization|x-api-key|x-auth-token|private-token|api[-_]key|cookie)['\"]?\s*[:=]\s*['\"]?"
    r"(?:(?:bearer|basic|token|apikey|digest)\s+)?|\b(?:bearer|basic|apikey|digest)\s+['\"]?)"
    r"[^\s'\"`,;}{]+"
)
_PEM_BEGIN = "-----begin "
_PEM_END = "-----end "


class ForgeGuardError(ValueError):
    """Fail-closed violation raised by [FRG-CTL-E1] guards."""

    def __init__(self, code: str, message: str) -> None:
        self.code = code
        super().__init__(f"{code}: {message}")


def _is_strict_int(val: Any) -> bool:
    return type(val) is int


def _is_strict_num(val: Any) -> bool:
    if type(val) not in (int, float):
        return False
    try:
        return math.isfinite(float(val))
    except OverflowError:
        return False


def _canonical_rel_prefix(raw: str, *, allow_empty: bool = False) -> str:
    if not isinstance(raw, str):
        raise ForgeGuardError("INVALID_PATH_PREFIX", f"Path prefix must be str: {raw!r}")
    cleaned = raw.replace("\\", "/").strip()
    if (
        not cleaned
        or cleaned.startswith("/")
        or "\x00" in cleaned
        or _WINDOWS_DRIVE_RE.match(cleaned)
    ):
        raise ForgeGuardError("INVALID_PATH_PREFIX", f"Unsafe path prefix: {raw!r}")
    norm = posixpath.normpath(cleaned)
    if norm == ".." or norm.startswith("../") or "/../" in norm:
        raise ForgeGuardError("INVALID_PATH_PREFIX", f"Traversal in path prefix: {raw!r}")
    if norm == ".":
        if allow_empty:
            return ""
        raise ForgeGuardError("INVALID_PATH_PREFIX", f"Wildcard '.' path prefix forbidden: {raw!r}")
    return norm.rstrip("/")


def _path_matches_prefix(rel_path: str, prefix: str) -> bool:
    if prefix == "":
        return False
    a = rel_path.lower() if _CASE_INSENSITIVE_FS else rel_path
    b = prefix.lower() if _CASE_INSENSITIVE_FS else prefix
    return a == b or a.startswith(b + "/")


def _has_link_component(root: Path, target: Path) -> bool:
    """Return True if target or any existing ancestor strictly inside root is a symlink/junction."""
    try:
        rel = target.relative_to(root)
    except ValueError:
        return True
    cur = root
    for part in rel.parts:
        cur = cur / part
        if is_link_or_junction(cur):
            return True
    return False


def _is_inside(child: Path, parent: Path) -> bool:
    try:
        child.relative_to(parent)
        return True
    except ValueError:
        return False


def _compute_lease_digest(
    *,
    allowed_path_prefixes: tuple[str, ...],
    max_changed_files: int,
    max_diff_bytes: int,
    swarm_max_workers: int,
    issued_at_epoch: int,
    expires_at_epoch: int,
    epoch_nonce: str,
) -> str:
    payload = {
        "allowed_path_prefixes": list(allowed_path_prefixes),
        "epoch_nonce": epoch_nonce,
        "expires_at_epoch": expires_at_epoch,
        "issued_at_epoch": issued_at_epoch,
        "max_approvals": MAX_APPROVALS,
        "max_changed_files": max_changed_files,
        "max_diff_bytes": max_diff_bytes,
        "mid_run_approval_policy": MID_RUN_APPROVAL_POLICY,
        "post_run_approval_policy": POST_RUN_APPROVAL_POLICY,
        "swarm_max_workers": swarm_max_workers,
    }
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


@dataclass(frozen=True)
class ForgeBatchDiffAndSwarmLease:
    """Single-upfront-approval SHA-256 lease bounding batch diffs and /swarm fan-out.

    ``lease_digest`` provides structural integrity only; callers must verify it against
    an external approval ledger or HMAC before trusting caller-supplied lease objects.
    """

    allowed_path_prefixes: tuple[str, ...]
    max_changed_files: int
    max_diff_bytes: int
    swarm_max_workers: int
    issued_at_epoch: int
    expires_at_epoch: int
    epoch_nonce: str
    lease_digest: str
    approvals_consumed: int = MAX_APPROVALS
    mid_run_approval_policy: str = MID_RUN_APPROVAL_POLICY
    post_run_approval_policy: str = POST_RUN_APPROVAL_POLICY


def issue_forge_batch_lease(
    *,
    allowed_path_prefixes: Sequence[str],
    max_changed_files: int,
    max_diff_bytes: int,
    swarm_max_workers: int = 1,
    ttl_seconds: int = 3600,
    epoch_nonce: str,
    now_epoch: int | None = None,
) -> ForgeBatchDiffAndSwarmLease:
    """Issue a single upfront batch-diff + swarm lease (approvals_consumed == 1)."""
    if isinstance(allowed_path_prefixes, (str, bytes)) or not allowed_path_prefixes:
        raise ForgeGuardError("INVALID_LEASE", "allowed_path_prefixes must be a non-empty sequence")
    if (
        not _is_strict_int(max_changed_files)
        or not _is_strict_int(max_diff_bytes)
        or not _is_strict_int(swarm_max_workers)
        or max_changed_files < 1
        or max_diff_bytes < 1
        or swarm_max_workers < 1
    ):
        raise ForgeGuardError("INVALID_LEASE", "file, diff-byte, and worker caps must be ints >= 1")
    if (
        not _is_strict_int(ttl_seconds)
        or ttl_seconds < 1
        or not isinstance(epoch_nonce, str)
        or not epoch_nonce.strip()
    ):
        raise ForgeGuardError("INVALID_LEASE", "ttl_seconds must be int >= 1 and epoch_nonce non-empty str")
    if now_epoch is not None and not _is_strict_int(now_epoch):
        raise ForgeGuardError("INVALID_LEASE", "now_epoch must be int or None")

    norm_prefixes = tuple(sorted({_canonical_rel_prefix(p) for p in allowed_path_prefixes}))
    issued = int(time.time()) if now_epoch is None else now_epoch
    expires = issued + ttl_seconds
    digest = _compute_lease_digest(
        allowed_path_prefixes=norm_prefixes,
        max_changed_files=max_changed_files,
        max_diff_bytes=max_diff_bytes,
        swarm_max_workers=swarm_max_workers,
        issued_at_epoch=issued,
        expires_at_epoch=expires,
        epoch_nonce=epoch_nonce.strip(),
    )
    return ForgeBatchDiffAndSwarmLease(
        allowed_path_prefixes=norm_prefixes,
        max_changed_files=max_changed_files,
        max_diff_bytes=max_diff_bytes,
        swarm_max_workers=swarm_max_workers,
        issued_at_epoch=issued,
        expires_at_epoch=expires,
        epoch_nonce=epoch_nonce.strip(),
        lease_digest=digest,
        approvals_consumed=MAX_APPROVALS,
    )


def verify_forge_batch_operation(
    lease: ForgeBatchDiffAndSwarmLease | None,
    *,
    changed_files: Sequence[str],
    diff_bytes: int,
    requested_workers: int = 1,
    headless_yes: bool = False,
    requires_mid_run_prompt: bool = False,
    now_epoch: int | None = None,
) -> dict[str, Any]:
    """Verify a batch edit or headless --yes execution against the single upfront lease."""
    if requires_mid_run_prompt:
        raise ForgeGuardError(
            "MID_RUN_APPROVAL_FORBIDDEN",
            "Per-edit interactive diff prompts violate MID_RUN_APPROVALS_ALLOWED = 0",
        )
    if lease is None:
        if headless_yes:
            raise ForgeGuardError(
                "HEADLESS_YES_WITHOUT_LEASE_FORBIDDEN",
                "Headless --yes is forbidden without a SHA-256 pre-authorized lease",
            )
        raise ForgeGuardError("LEASE_REQUIRED", "A valid ForgeBatchDiffAndSwarmLease is required")

    if not _is_strict_int(lease.approvals_consumed) or lease.approvals_consumed != MAX_APPROVALS:
        raise ForgeGuardError(
            "APPROVAL_BUDGET_VIOLATION",
            f"Expected approvals_consumed == {MAX_APPROVALS}, got {lease.approvals_consumed!r}",
        )
    if (
        lease.mid_run_approval_policy != MID_RUN_APPROVAL_POLICY
        or lease.post_run_approval_policy != POST_RUN_APPROVAL_POLICY
    ):
        raise ForgeGuardError("APPROVAL_POLICY_VIOLATION", "Mid/post-run approvals must be FORBIDDEN")
    if (
        not _is_strict_int(lease.max_changed_files)
        or not _is_strict_int(lease.max_diff_bytes)
        or not _is_strict_int(lease.swarm_max_workers)
        or lease.max_changed_files < 1
        or lease.max_diff_bytes < 1
        or lease.swarm_max_workers < 1
        or not _is_strict_int(lease.issued_at_epoch)
        or not _is_strict_int(lease.expires_at_epoch)
        or not isinstance(lease.epoch_nonce, str)
        or not lease.epoch_nonce.strip()
    ):
        raise ForgeGuardError("INVALID_LEASE", "Lease numeric or nonce fields are malformed")
    if isinstance(lease.allowed_path_prefixes, (str, bytes)) or not lease.allowed_path_prefixes:
        raise ForgeGuardError("INVALID_LEASE", "Lease allowed_path_prefixes must be non-empty")
    norm_prefixes = tuple(_canonical_rel_prefix(p) for p in lease.allowed_path_prefixes)

    expected = _compute_lease_digest(
        allowed_path_prefixes=norm_prefixes,
        max_changed_files=lease.max_changed_files,
        max_diff_bytes=lease.max_diff_bytes,
        swarm_max_workers=lease.swarm_max_workers,
        issued_at_epoch=lease.issued_at_epoch,
        expires_at_epoch=lease.expires_at_epoch,
        epoch_nonce=lease.epoch_nonce,
    )
    if not isinstance(lease.lease_digest, str) or not hmac.compare_digest(lease.lease_digest, expected):
        raise ForgeGuardError("LEASE_DIGEST_MISMATCH", "Lease digest verification failed")
    if lease.expires_at_epoch < lease.issued_at_epoch:
        raise ForgeGuardError("LEASE_EXPIRED", "Lease expiration precedes issuance")
    if now_epoch is not None and not _is_strict_int(now_epoch):
        raise ForgeGuardError("INVALID_LEASE", "now_epoch must be int or None")

    now = int(time.time()) if now_epoch is None else now_epoch
    if now < lease.issued_at_epoch:
        raise ForgeGuardError("LEASE_NOT_YET_VALID", "Batch lease issuance time is in the future")
    if now > lease.expires_at_epoch:
        raise ForgeGuardError("LEASE_EXPIRED", "Batch lease has expired")

    if isinstance(changed_files, (str, bytes)):
        raise ForgeGuardError("INVALID_PATH_PREFIX", "changed_files must be a sequence of paths")
    norm_files = [_canonical_rel_prefix(f) for f in changed_files]
    if len(norm_files) > lease.max_changed_files:
        raise ForgeGuardError(
            "MAX_CHANGED_FILES_EXCEEDED",
            f"{len(norm_files)} exceeds lease max_changed_files={lease.max_changed_files}",
        )
    if not _is_strict_int(diff_bytes) or diff_bytes < 0 or diff_bytes > lease.max_diff_bytes:
        raise ForgeGuardError(
            "MAX_DIFF_BYTES_EXCEEDED",
            f"diff_bytes={diff_bytes!r} exceeds lease max_diff_bytes={lease.max_diff_bytes}",
        )
    if not _is_strict_int(requested_workers) or requested_workers < 1 or requested_workers > lease.swarm_max_workers:
        raise ForgeGuardError(
            "SWARM_WORKER_CAP_EXCEEDED",
            f"requested_workers={requested_workers!r} exceeds max={lease.swarm_max_workers}",
        )

    for rel in norm_files:
        if not any(_path_matches_prefix(rel, p) for p in norm_prefixes):
            raise ForgeGuardError(
                "PATH_PREFIX_VIOLATION",
                f"Path {rel!r} is outside lease allowed_path_prefixes",
            )

    return {
        "ok": True,
        "lease_digest": lease.lease_digest,
        "approvals_consumed": lease.approvals_consumed,
        "mid_run_approvals": MID_RUN_APPROVALS_ALLOWED,
        "post_run_approvals": POST_RUN_APPROVALS_ALLOWED,
        "changed_file_count": len(norm_files),
        "diff_bytes": diff_bytes,
    }


def _is_secret_relative_path(rel_path: str) -> bool:
    posix = PurePosixPath(rel_path)
    parts_low = [p.lower() for p in posix.parts]
    if any(p in _SECRET_DIR_NAMES for p in parts_low[:-1]):
        return True
    name = posix.name.lower()
    if name in _SECRET_EXACT_NAMES:
        return True
    if any(name.startswith(p) for p in _SECRET_PREFIXES):
        return True
    if any(name.endswith(s) for s in _SECRET_SUFFIXES):
        return True
    if "credential" in name:
        return True
    return False


def _read_regular_nofollow(
    path: Path,
    max_bytes: int,
    *,
    reject_hardlinks: bool = False,
) -> tuple[bytes | None, str, int]:
    """Read a regular file strictly without following symlinks. Returns (data, status, mode)."""
    if is_link_or_junction(path):
        return None, "symlink", 0
    try:
        fd = os.open(str(path), os.O_RDONLY | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC)
    except OSError:
        return None, "unreadable", 0
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return None, "non_regular", 0
        if reject_hardlinks and st.st_nlink > 1:
            return None, "hardlink", 0
        if st.st_size > max_bytes:
            return None, "oversize", 0
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                return None, "oversize", 0
            chunks.append(chunk)
        return b"".join(chunks), "ok", stat.S_IMODE(st.st_mode) & 0o777
    finally:
        os.close(fd)


def _validate_undo_dirs(workspace_root: str | Path, state_dir: str | Path) -> tuple[Path, Path]:
    root = Path(workspace_root)
    if is_link_or_junction(root) or not root.is_dir():
        raise ForgeGuardError("INVALID_WORKSPACE_ROOT", f"Workspace root must be a real dir: {root}")
    sdir = Path(state_dir)
    if is_link_or_junction(sdir):
        raise ForgeGuardError("SYMLINK_STATE_DIR_FORBIDDEN", f"State dir cannot be a symlink: {sdir}")
    root_resolved = root.resolve()
    sdir_abs = Path(os.path.abspath(sdir))
    for base in (Path(os.path.abspath(root)), root_resolved):
        if _is_inside(sdir_abs, base) and _has_link_component(base, sdir_abs):
            raise ForgeGuardError("SYMLINK_STATE_DIR_FORBIDDEN", f"State dir traverses symlink: {sdir}")
    sdir_resolved = sdir.resolve()
    if sdir_resolved == root_resolved:
        raise ForgeGuardError("INVALID_STATE_DIR", "State dir must not equal workspace_root")
    if _is_inside(sdir_resolved, root_resolved):
        rel_parts = [p.lower() for p in sdir_resolved.relative_to(root_resolved).parts]
        if ".git" in rel_parts:
            raise ForgeGuardError("INVALID_STATE_DIR", f"State dir must not reside inside .git: {sdir}")
    blobs_dir = sdir_resolved / "blobs"
    if is_link_or_junction(blobs_dir):
        raise ForgeGuardError("SYMLINK_STATE_DIR_FORBIDDEN", f"Blobs dir cannot be a symlink: {blobs_dir}")
    return root_resolved, sdir_resolved


def _read_verified_blob(blobs_dir: Path, expected_sha: Any, *, max_bytes: int = MAX_UNDO_BLOB_BYTES) -> bytes:
    if is_link_or_junction(blobs_dir):
        raise ForgeGuardError("SYMLINK_STATE_DIR_FORBIDDEN", f"Blobs dir cannot be a symlink: {blobs_dir}")
    if not isinstance(expected_sha, str) or not _SHA256_HEX_RE.fullmatch(expected_sha):
        raise ForgeGuardError("UNDO_BLOB_INVALID", f"Invalid blob digest: {expected_sha!r}")
    blob_bytes, blob_status, _ = _read_regular_nofollow(blobs_dir / expected_sha, max_bytes)
    if blob_status != "ok" or blob_bytes is None:
        raise ForgeGuardError("UNDO_BLOB_MISSING", f"Missing blob {expected_sha}")
    if hashlib.sha256(blob_bytes).hexdigest() != expected_sha:
        raise ForgeGuardError("UNDO_BLOB_CORRUPT", f"Integrity mismatch for blob {expected_sha}")
    return blob_bytes


def _unlink_regular_anchored(dirpath: Path, fname: str) -> bool:
    """Unlink a regular file inside dirpath using dir_fd + O_DIRECTORY|O_NOFOLLOW on POSIX."""
    full = dirpath / fname
    if os.name == "posix" and _O_DIRECTORY and _O_NOFOLLOW:
        dfd = os.open(str(dirpath), os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW | _O_CLOEXEC)
        try:
            st = os.lstat(fname, dir_fd=dfd)
            if not stat.S_ISREG(st.st_mode):
                return False
            os.unlink(fname, dir_fd=dfd)
            return True
        finally:
            os.close(dfd)
    if is_link_or_junction(full):
        return False
    st = os.lstat(full)
    if not stat.S_ISREG(st.st_mode):
        return False
    full.unlink()
    return True


def _fchmod_regular_nofollow(target: Path, mode: int) -> None:
    if os.name != "posix":
        return
    fd = os.open(str(target), os.O_RDONLY | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ForgeGuardError("SYMLINK_TARGET_FORBIDDEN", f"Refusing chmod on non-regular file: {target}")
        if st.st_nlink > 1:
            raise ForgeGuardError("UNDO_HARDLINK_FORBIDDEN", f"Refusing chmod on hardlinked file: {target}")
        os.fchmod(fd, mode)
    finally:
        os.close(fd)


def capture_workspace_undo_snapshot(
    workspace_root: str | Path,
    state_dir: str | Path,
    snapshot_id: str,
    *,
    max_blob_bytes: int = MAX_UNDO_BLOB_BYTES,
) -> dict[str, Any]:
    """Capture a secret-safe O_NOFOLLOW undo snapshot covering regular non-hardlinked files only."""
    if not isinstance(snapshot_id, str) or not _SAFE_ID_RE.fullmatch(snapshot_id):
        raise ForgeGuardError("INVALID_SNAPSHOT_ID", f"Invalid snapshot_id: {snapshot_id!r}")
    if not _is_strict_int(max_blob_bytes) or max_blob_bytes < 1:
        raise ForgeGuardError("INVALID_UNDO_OPTIONS", "max_blob_bytes must be an int >= 1")
    root_resolved, sdir_resolved = _validate_undo_dirs(workspace_root, state_dir)

    blobs_dir = sdir_resolved / "blobs"
    files_map: dict[str, dict[str, Any]] = {}
    excluded_secrets: list[str] = []
    excluded_oversize: list[str] = []
    excluded_symlinks: list[str] = []
    excluded_hardlinks: list[str] = []

    for dirpath, dirnames, filenames in os.walk(root_resolved, followlinks=False):
        dp = Path(dirpath)
        dirnames[:] = sorted(
            d
            for d in dirnames
            if d.lower() != ".git"
            and not is_link_or_junction(dp / d)
            and not _is_inside((dp / d).resolve(), sdir_resolved)
        )
        for fname in sorted(filenames):
            if fname.lower() == ".git":
                continue
            full = dp / fname
            rel = full.relative_to(root_resolved).as_posix()
            if _is_secret_relative_path(rel):
                excluded_secrets.append(rel)
                continue
            data, status, mode = _read_regular_nofollow(full, max_blob_bytes, reject_hardlinks=True)
            if status in ("symlink", "non_regular"):
                excluded_symlinks.append(rel)
                continue
            if status == "hardlink":
                excluded_hardlinks.append(rel)
                continue
            if status == "oversize":
                excluded_oversize.append(rel)
                continue
            if status != "ok" or data is None:
                continue
            digest = hashlib.sha256(data).hexdigest()
            blob_path = blobs_dir / digest
            if is_link_or_junction(blob_path):
                raise ForgeGuardError("SYMLINK_STATE_DIR_FORBIDDEN", f"Blob path is symlink: {blob_path}")
            if os.path.lexists(blob_path):
                existing, ex_status, ex_mode = _read_regular_nofollow(blob_path, max_blob_bytes)
                if ex_status != "ok" or existing is None or hashlib.sha256(existing).hexdigest() != digest:
                    raise ForgeGuardError("UNDO_BLOB_CORRUPT", f"Existing blob integrity mismatch: {digest}")
                if os.name == "posix" and ex_mode != 0o600:
                    _fchmod_regular_nofollow(blob_path, 0o600)
            else:
                atomic_write_regular_file(blob_path, data, mode=0o600, parent_mode=0o700)
            files_map[rel] = {"sha256": digest, "size": len(data), "mode": mode}

    manifest = {
        "snapshot_id": snapshot_id,
        "workspace_root": str(root_resolved),
        "captured_at_epoch": int(time.time()),
        "max_blob_bytes": max_blob_bytes,
        "files": files_map,
        "excluded_secrets": sorted(excluded_secrets),
        "excluded_oversize": sorted(excluded_oversize),
        "excluded_symlinks": sorted(excluded_symlinks),
        "excluded_hardlinks": sorted(excluded_hardlinks),
    }
    manifest_path = sdir_resolved / f"snapshot-{snapshot_id}.json"
    atomic_write_regular_file(
        manifest_path,
        json.dumps(manifest, sort_keys=True, indent=2).encode("utf-8"),
        mode=0o600,
        parent_mode=0o700,
    )
    return manifest


def _load_and_validate_manifest(
    root_resolved: Path,
    sdir_resolved: Path,
    snapshot_id: str,
    *,
    max_blob_bytes: int,
) -> tuple[dict[str, dict[str, Any]], set[str], int]:
    manifest_path = sdir_resolved / f"snapshot-{snapshot_id}.json"
    raw, status, _ = _read_regular_nofollow(manifest_path, MAX_UNDO_BLOB_BYTES)
    if status != "ok" or raw is None:
        raise ForgeGuardError("SNAPSHOT_NOT_FOUND", f"Missing or unsafe snapshot: {snapshot_id}")
    try:
        manifest = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ForgeGuardError("INVALID_MANIFEST", f"Malformed snapshot JSON: {exc}") from exc
    if not isinstance(manifest, dict):
        raise ForgeGuardError("INVALID_MANIFEST", "Manifest root must be an object")
    if manifest.get("workspace_root") != str(root_resolved):
        raise ForgeGuardError("INVALID_MANIFEST", "Manifest workspace_root mismatch")
    raw_files = manifest.get("files")
    if not isinstance(raw_files, dict):
        raise ForgeGuardError("INVALID_MANIFEST", "Manifest files must be an object")
    raw_max = manifest.get("max_blob_bytes", MAX_UNDO_BLOB_BYTES)
    if not _is_strict_int(raw_max) or raw_max < 1 or raw_max > max_blob_bytes:
        raise ForgeGuardError("INVALID_MANIFEST", "Manifest max_blob_bytes out of allowed range")

    canon_files: dict[str, dict[str, Any]] = {}
    for raw_rel, meta in sorted(raw_files.items()):
        if not isinstance(meta, dict):
            raise ForgeGuardError("INVALID_MANIFEST", f"Manifest entry for {raw_rel!r} must be an object")
        rel = _canonical_rel_prefix(raw_rel)
        if rel in canon_files:
            raise ForgeGuardError("INVALID_MANIFEST", f"Duplicate canonical manifest path: {rel!r}")
        canon_files[rel] = meta

    # Reject file/directory prefix overlap inside the manifest (e.g. "a" and "a/b").
    keys_sorted = sorted(canon_files)
    seen_dirs: set[str] = set()
    for rel in keys_sorted:
        if rel in seen_dirs:
            raise ForgeGuardError("INVALID_MANIFEST", f"Manifest file/dir collision at {rel!r}")
        parts = rel.split("/")
        for i in range(1, len(parts)):
            anc = "/".join(parts[:i])
            if anc in canon_files:
                raise ForgeGuardError("INVALID_MANIFEST", f"Manifest file/dir collision: {anc!r} vs {rel!r}")
            seen_dirs.add(anc)

    excluded_set: set[str] = set()
    for key in ("excluded_secrets", "excluded_oversize", "excluded_symlinks", "excluded_hardlinks"):
        vals = manifest.get(key, [])
        if not isinstance(vals, list) or not all(isinstance(v, str) for v in vals):
            raise ForgeGuardError("INVALID_MANIFEST", f"Manifest {key} must be a list of strings")
        excluded_set.update(vals)
    return canon_files, excluded_set, raw_max


def restore_workspace_undo_snapshot(
    workspace_root: str | Path,
    state_dir: str | Path,
    snapshot_id: str,
    *,
    max_blob_bytes: int = MAX_UNDO_BLOB_BYTES,
) -> dict[str, Any]:
    """Two-phase restore: validate manifest, paths, ancestors, and all blobs BEFORE mutating."""
    if not isinstance(snapshot_id, str) or not _SAFE_ID_RE.fullmatch(snapshot_id):
        raise ForgeGuardError("INVALID_SNAPSHOT_ID", f"Invalid snapshot_id: {snapshot_id!r}")
    if not _is_strict_int(max_blob_bytes) or max_blob_bytes < 1:
        raise ForgeGuardError("INVALID_UNDO_OPTIONS", "max_blob_bytes must be an int >= 1")
    root_resolved, sdir_resolved = _validate_undo_dirs(workspace_root, state_dir)
    blobs_dir = sdir_resolved / "blobs"
    snap_files, excluded_set, blob_cap = _load_and_validate_manifest(
        root_resolved, sdir_resolved, snapshot_id, max_blob_bytes=max_blob_bytes
    )

    # Phase 1: preflight every canonical entry, ancestor dir type, and blob hash BEFORE any unlink/write.
    restore_plan: list[tuple[str, str, Path, bytes | None, int]] = []
    skipped_symlink = 0
    for rel, meta in sorted(snap_files.items()):
        if _is_secret_relative_path(rel):
            raise ForgeGuardError("INVALID_MANIFEST", f"Manifest entry targets secret path: {rel!r}")
        target = root_resolved / rel
        if _is_inside(target.resolve(strict=False), sdir_resolved):
            raise ForgeGuardError("INVALID_MANIFEST", f"Manifest entry targets state_dir: {rel!r}")
        if not _is_inside(target.resolve(strict=False), root_resolved):
            raise ForgeGuardError("INVALID_PATH_PREFIX", f"Manifest entry escapes workspace: {rel!r}")
        if _has_link_component(root_resolved, target):
            skipped_symlink += 1
            continue
        cur = root_resolved
        for part in rel.split("/")[:-1]:
            cur = cur / part
            if os.path.lexists(cur) and not stat.S_ISDIR(os.lstat(cur).st_mode):
                raise ForgeGuardError("UNDO_DIR_COLLISION", f"Ancestor is not a directory: {cur}")
        expected_sha = meta.get("sha256")
        raw_mode = meta.get("mode", 0o600)
        restore_mode = (raw_mode & 0o777) if _is_strict_int(raw_mode) else 0o600
        if os.path.lexists(target):
            st = os.lstat(target)
            if stat.S_ISDIR(st.st_mode):
                raise ForgeGuardError("UNDO_DIR_COLLISION", f"Regular file replaced by directory: {rel!r}")
            cur_bytes, cur_status, cur_mode = _read_regular_nofollow(target, blob_cap, reject_hardlinks=True)
            if cur_status == "ok" and cur_bytes is not None:
                if hashlib.sha256(cur_bytes).hexdigest() == expected_sha:
                    if os.name == "posix" and cur_mode != restore_mode:
                        restore_plan.append(("chmod", rel, target, None, restore_mode))
                    continue
            blob_bytes = _read_verified_blob(blobs_dir, expected_sha, max_bytes=blob_cap)
            restore_plan.append(("modify", rel, target, blob_bytes, restore_mode))
        else:
            blob_bytes = _read_verified_blob(blobs_dir, expected_sha, max_bytes=blob_cap)
            restore_plan.append(("create", rel, target, blob_bytes, restore_mode))

    # Phase 2: remove post-snapshot eligible regular files, then apply verified restores.
    created_removed = 0
    modified_restored = 0
    deleted_restored = 0
    skipped_excluded = 0

    for dirpath, dirnames, filenames in os.walk(root_resolved, followlinks=False):
        dp = Path(dirpath)
        dirnames[:] = sorted(
            d
            for d in dirnames
            if d.lower() != ".git"
            and not is_link_or_junction(dp / d)
            and not _is_inside((dp / d).resolve(), sdir_resolved)
        )
        for fname in sorted(filenames):
            if fname.lower() == ".git":
                continue
            full = dp / fname
            rel = full.relative_to(root_resolved).as_posix()
            if _is_secret_relative_path(rel) or rel in excluded_set:
                skipped_excluded += 1
                continue
            if is_link_or_junction(full):
                skipped_symlink += 1
                continue
            st = os.lstat(full)
            if not stat.S_ISREG(st.st_mode):
                skipped_symlink += 1
                continue
            if rel not in snap_files:
                if _unlink_regular_anchored(dp, fname):
                    created_removed += 1
                else:
                    skipped_symlink += 1

    for action, rel, target, blob_bytes, restore_mode in restore_plan:
        if action == "chmod":
            _fchmod_regular_nofollow(target, restore_mode)
            modified_restored += 1
            continue
        assert blob_bytes is not None
        atomic_write_under_root(
            root_resolved,
            tuple(rel.split("/")),
            blob_bytes,
            mode=restore_mode,
            parent_mode=0o700,
        )
        if action == "modify":
            modified_restored += 1
        else:
            deleted_restored += 1

    return {
        "snapshot_id": snapshot_id,
        "created_removed": created_removed,
        "modified_restored": modified_restored,
        "deleted_restored": deleted_restored,
        "skipped_excluded": skipped_excluded,
        "skipped_symlink": skipped_symlink,
    }


def _check_git_readonly(argv: list[str], *, trusted_git_root: str | Path | None = None) -> None:
    idx = 1
    while idx < len(argv):
        tok = argv[idx]
        if tok == "--no-pager":
            idx += 1
            continue
        if tok == "-C":
            if idx + 1 >= len(argv):
                raise ForgeGuardError("PLAN_MODE_MUTATION_FORBIDDEN", "git -C missing directory")
            if trusted_git_root is None:
                raise ForgeGuardError("PLAN_MODE_MUTATION_FORBIDDEN", "git -C requires trusted_git_root in plan mode")
            root_res = Path(trusted_git_root).resolve()
            cand_res = Path(argv[idx + 1]).resolve()
            if not _is_inside(cand_res, root_res):
                raise ForgeGuardError("PLAN_MODE_MUTATION_FORBIDDEN", "git -C target outside trusted_git_root")
            idx += 2
            continue
        if tok.startswith("-"):
            raise ForgeGuardError("PLAN_MODE_MUTATION_FORBIDDEN", f"Git global flag {tok!r} forbidden in plan mode")
        break
    if idx >= len(argv):
        raise ForgeGuardError("PLAN_MODE_MUTATION_FORBIDDEN", "Git invocation missing subcommand")
    sub = argv[idx]
    rest = argv[idx + 1 :]
    allowed_flags = _GIT_READ_FLAGS.get(sub)
    if allowed_flags is None:
        raise ForgeGuardError("PLAN_MODE_MUTATION_FORBIDDEN", f"Git subcommand {sub!r} forbidden in read-only plan mode")
    i = 0
    after_dd = False
    while i < len(rest):
        arg = rest[i]
        if after_dd:
            i += 1
            continue
        if arg == "--":
            after_dd = True
            i += 1
            continue
        if sub == "grep" and arg == "-e":
            if i + 1 >= len(rest):
                raise ForgeGuardError("PLAN_MODE_MUTATION_FORBIDDEN", "git grep -e missing pattern")
            i += 2
            continue
        if sub == "log" and arg == "-n":
            if i + 1 >= len(rest) or not rest[i + 1].isdigit():
                raise ForgeGuardError("PLAN_MODE_MUTATION_FORBIDDEN", "git log -n requires integer")
            i += 2
            continue
        if sub == "log" and arg.startswith("-") and arg[1:].isdigit():
            i += 1
            continue
        if arg.startswith("-"):
            if arg not in allowed_flags:
                raise ForgeGuardError("PLAN_MODE_MUTATION_FORBIDDEN", f"Git {sub} flag {arg!r} not in read-only allowlist")
        elif sub in ("branch", "tag"):
            raise ForgeGuardError("PLAN_MODE_MUTATION_FORBIDDEN", f"Git {sub} positional args forbidden in plan mode")
        i += 1


def _validate_readonly_segment(argv: list[str], *, trusted_git_root: str | Path | None = None) -> None:
    if not argv:
        return
    exe = argv[0]
    if "/" in exe or "\\" in exe:
        raise ForgeGuardError("PLAN_MODE_MUTATION_FORBIDDEN", f"Explicit executable path {exe!r} forbidden in plan mode")
    if exe not in _READONLY_SHELL_ALLOWED_BINS:
        raise ForgeGuardError("PLAN_MODE_MUTATION_FORBIDDEN", f"Executable {exe!r} not in read-only plan allowlist")
    rest = argv[1:]
    if exe == "git":
        _check_git_readonly(argv, trusted_git_root=trusted_git_root)
    elif exe == "ls":
        for a in rest:
            if a.startswith("-") and a != "--" and a not in _LS_READ_FLAGS:
                raise ForgeGuardError("PLAN_MODE_MUTATION_FORBIDDEN", f"ls flag {a!r} forbidden in plan mode")
    elif exe == "wc":
        for a in rest:
            if a.startswith("-") and a != "--" and a not in _WC_READ_FLAGS:
                raise ForgeGuardError("PLAN_MODE_MUTATION_FORBIDDEN", f"wc flag {a!r} forbidden in plan mode")
    elif exe == "uname":
        for a in rest:
            if a not in _UNAME_READ_FLAGS:
                raise ForgeGuardError("PLAN_MODE_MUTATION_FORBIDDEN", f"uname arg {a!r} forbidden in plan mode")
    elif exe in ("head", "tail"):
        i = 0
        while i < len(rest):
            a = rest[i]
            if a in _HEAD_TAIL_VALUE_FLAGS:
                if i + 1 >= len(rest) or not rest[i + 1].lstrip("+-").isdigit():
                    raise ForgeGuardError("PLAN_MODE_MUTATION_FORBIDDEN", f"{exe} requires numeric arg for {a!r}")
                i += 2
            elif a.startswith(("-n", "-c")) and a[2:].lstrip("+-").isdigit():
                i += 1
            elif a.startswith("-") and a != "--":
                raise ForgeGuardError("PLAN_MODE_MUTATION_FORBIDDEN", f"{exe} flag {a!r} forbidden in plan mode")
            else:
                i += 1
    elif exe == "grep":
        i = 0
        while i < len(rest):
            a = rest[i]
            if a in _GREP_VALUE_FLAGS:
                if i + 1 >= len(rest):
                    raise ForgeGuardError("PLAN_MODE_MUTATION_FORBIDDEN", f"grep {a!r} missing value")
                i += 2
            elif a.startswith(("--include=", "--exclude=", "--exclude-dir=")):
                i += 1
            elif a == "--":
                break
            elif a.startswith("-") and a not in _GREP_READ_FLAGS:
                raise ForgeGuardError("PLAN_MODE_MUTATION_FORBIDDEN", f"grep flag {a!r} forbidden in plan mode")
            else:
                i += 1
    elif exe == "cat":
        for a in rest:
            if a.startswith("-") and a not in ("-n", "-b", "-s", "--"):
                raise ForgeGuardError("PLAN_MODE_MUTATION_FORBIDDEN", f"cat flag {a!r} forbidden in plan mode")
    elif exe in ("pwd", "whoami", "true", "false") and rest:
        raise ForgeGuardError("PLAN_MODE_MUTATION_FORBIDDEN", f"{exe} takes no args in plan mode")


def _classify_readonly_command(command: str, *, trusted_git_root: str | Path | None = None) -> None:
    if any(ch in command for ch in ("\n", "\r", "\x00", "`", "$")) or "<(" in command or ">(" in command:
        raise ForgeGuardError(
            "PLAN_MODE_MUTATION_FORBIDDEN",
            "Multiline, expansion, or substitution syntax forbidden in plan mode",
        )
    lexer = shlex.shlex(command, posix=True, punctuation_chars=";&|<>")
    lexer.whitespace_split = True
    lexer.commenters = ""
    try:
        tokens = list(lexer)
    except ValueError as exc:
        raise ForgeGuardError("PLAN_MODE_MUTATION_FORBIDDEN", f"Unparseable shell command: {exc}") from exc

    segments: list[list[str]] = []
    cur: list[str] = []
    for tok in tokens:
        if set(tok) <= set(";&|<>") and tok:
            if tok not in _READONLY_SHELL_OPS:
                raise ForgeGuardError("PLAN_MODE_MUTATION_FORBIDDEN", f"Shell operator {tok!r} forbidden in plan mode")
            if not cur:
                raise ForgeGuardError("PLAN_MODE_MUTATION_FORBIDDEN", "Empty shell segment forbidden in plan mode")
            segments.append(cur)
            cur = []
        else:
            cur.append(tok)
    if not cur:
        raise ForgeGuardError("PLAN_MODE_MUTATION_FORBIDDEN", "Trailing shell operator or empty command forbidden")
    segments.append(cur)

    for seg in segments:
        if "=" in seg[0] and not seg[0].startswith("-") and re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", seg[0]):
            raise ForgeGuardError("PLAN_MODE_MUTATION_FORBIDDEN", "Inline environment assignment forbidden in plan mode")
        _validate_readonly_segment(seg, trusted_git_root=trusted_git_root)


def verify_plan_mode_readonly_step(
    tool_name: str,
    *,
    plan_mode: bool,
    command: str = "",
    allowed_readonly_mcp_tools: Sequence[str] = (),
    trusted_git_root: str | Path | None = None,
) -> dict[str, Any]:
    """Mechanically enforce read-only purity in plan / Phase-0 mode (including mcp__* tools)."""
    if type(plan_mode) is not bool:
        raise ForgeGuardError("PLAN_MODE_MUTATION_FORBIDDEN", "plan_mode must be a strict bool")
    if not isinstance(command, str):
        raise ForgeGuardError("PLAN_MODE_MUTATION_FORBIDDEN", "command must be a string")
    if not plan_mode:
        return {"allowed": True, "plan_mode": False, "tool_name": tool_name}

    norm = tool_name.strip() if isinstance(tool_name, str) else ""
    if norm in _MUTATING_BUILTIN_TOOLS:
        raise ForgeGuardError(
            "PLAN_MODE_MUTATION_FORBIDDEN",
            f"Tool {norm!r} is forbidden in read-only plan mode",
        )
    if command:
        _classify_readonly_command(command, trusted_git_root=trusted_git_root)
    if norm.startswith("mcp__"):
        if norm not in set(allowed_readonly_mcp_tools):
            raise ForgeGuardError(
                "PLAN_MODE_MUTATION_FORBIDDEN",
                f"Unallowlisted MCP tool {norm!r} is forbidden in read-only plan mode",
            )
        return {"allowed": True, "plan_mode": True, "tool_name": norm}

    if norm not in _READONLY_BUILTIN_TOOLS:
        raise ForgeGuardError(
            "PLAN_MODE_MUTATION_FORBIDDEN",
            f"Empty or unknown tool {norm!r} is fail-closed in read-only plan mode",
        )
    return {"allowed": True, "plan_mode": True, "tool_name": norm}


def _normalize_branch(raw: str) -> str:
    b = raw.strip()
    if b[:11].lower() == "refs/heads/":
        b = b[11:]
    if (
        not b
        or b.startswith(("-", "/"))
        or b.endswith(("/", "."))
        or "//" in b
        or ".." in b
        or "@{" in b
        or ".lock" in b
        or any(ch in _BAD_REF_CHARS or ord(ch) < 0x20 or ord(ch) == 0x7F for ch in b)
    ):
        raise ForgeGuardError("SWARM_BRANCH_COLLISION_FORBIDDEN", f"Invalid branch name: {raw!r}")
    return b.lower()


def _check_branch_collision(branch: str, seen_branches: set[str]) -> None:
    for other in seen_branches:
        if branch == other or branch.startswith(other + "/") or other.startswith(branch + "/"):
            raise ForgeGuardError(
                "SWARM_BRANCH_COLLISION_FORBIDDEN",
                f"Branch {branch!r} collides with {other!r}",
            )


def validate_swarm_worktree_plan(
    worktree_root: str | Path,
    workers: Sequence[Mapping[str, Any]],
    *,
    max_workers: int,
    min_free_bytes: int = DEFAULT_MIN_FREE_BYTES,
    min_free_ratio: float = DEFAULT_MIN_FREE_RATIO,
    min_free_inodes: int = DEFAULT_MIN_FREE_INODES,
    existing_branches: Sequence[str] = (),
    free_bytes_override: int | None = None,
    total_bytes_override: int | None = None,
    free_inodes_override: int | None = None,
) -> dict[str, Any]:
    """Validate isolated /swarm worktree placement, scope disjointness, branch uniqueness, and disk floor."""
    if not _is_strict_int(max_workers) or max_workers < 1:
        raise ForgeGuardError("INVALID_SWARM_PLAN", "max_workers must be >= 1")
    if not _is_strict_int(min_free_bytes) or min_free_bytes < 0 or not _is_strict_int(min_free_inodes) or min_free_inodes < 0:
        raise ForgeGuardError("INVALID_SWARM_PLAN", "min_free_bytes and min_free_inodes must be ints >= 0")
    if not _is_strict_num(min_free_ratio) or not (0.0 <= float(min_free_ratio) <= 1.0):
        raise ForgeGuardError("INVALID_SWARM_PLAN", "min_free_ratio must be finite in [0.0, 1.0]")
    if (free_bytes_override is None) != (total_bytes_override is None):
        raise ForgeGuardError("INVALID_SWARM_PLAN", "Provide both free_bytes_override and total_bytes_override or neither")
    if free_bytes_override is not None and (not _is_strict_int(free_bytes_override) or not _is_strict_int(total_bytes_override)):
        raise ForgeGuardError("INVALID_SWARM_PLAN", "byte overrides must be strict ints")
    if free_inodes_override is not None and not _is_strict_int(free_inodes_override):
        raise ForgeGuardError("INVALID_SWARM_PLAN", "free_inodes_override must be a strict int")
    if isinstance(existing_branches, (str, bytes)):
        raise ForgeGuardError("INVALID_SWARM_PLAN", "existing_branches must be a sequence, not str")
    if len(workers) > max_workers:
        raise ForgeGuardError(
            "SWARM_WORKER_CAP_EXCEEDED",
            f"{len(workers)} workers exceed max_workers={max_workers}",
        )

    root = Path(worktree_root)
    if is_link_or_junction(root):
        raise ForgeGuardError("SWARM_SYMLINK_FORBIDDEN", f"worktree_root is a symlink: {root}")
    root_resolved = root.resolve()

    probe = root_resolved
    while not probe.exists() and probe != probe.parent:
        probe = probe.parent
    if free_bytes_override is not None and total_bytes_override is not None:
        free_b, total_b = free_bytes_override, total_bytes_override
    else:
        usage = shutil.disk_usage(probe)
        free_b, total_b = int(usage.free), int(usage.total)

    ratio = (free_b / total_b) if total_b > 0 else 0.0
    if free_b < min_free_bytes or ratio < float(min_free_ratio):
        raise ForgeGuardError(
            "SWARM_DISK_FLOOR_BREACHED",
            f"free={free_b} ({ratio:.3f}) below floor ({min_free_bytes}, {float(min_free_ratio):.3f})",
        )

    free_inodes: int | None = None
    if free_inodes_override is not None:
        free_inodes = free_inodes_override
    elif hasattr(os, "statvfs"):
        free_inodes = int(os.statvfs(str(probe)).f_favail)
    if free_inodes is not None and free_inodes < min_free_inodes:
        raise ForgeGuardError(
            "SWARM_DISK_FLOOR_BREACHED",
            f"free_inodes={free_inodes} below floor ({min_free_inodes})",
        )

    seen_ids: set[str] = set()
    seen_branches: set[str] = {_normalize_branch(b) for b in existing_branches if isinstance(b, str) and b.strip()}
    claimed_scopes: list[tuple[str, str]] = []
    claimed_worktrees: list[tuple[str, Path]] = []
    validated_paths: list[str] = []

    for w in workers:
        raw_id = w.get("id")
        if not isinstance(raw_id, str):
            raise ForgeGuardError("INVALID_SWARM_PLAN", f"Worker id must be str: {raw_id!r}")
        wid = raw_id.strip()
        if not _SAFE_ID_RE.fullmatch(wid) or wid in seen_ids:
            raise ForgeGuardError("INVALID_SWARM_PLAN", f"Invalid or duplicate worker id: {wid!r}")
        seen_ids.add(wid)

        branch = w.get("branch")
        if branch is not None:
            if not isinstance(branch, str):
                raise ForgeGuardError("SWARM_BRANCH_COLLISION_FORBIDDEN", f"Branch must be str: {branch!r}")
            bname = _normalize_branch(branch)
            _check_branch_collision(bname, seen_branches)
            seen_branches.add(bname)

        raw_wt = w.get("worktree_path")
        if not isinstance(raw_wt, str) or "\x00" in raw_wt or not raw_wt.strip():
            raise ForgeGuardError("SWARM_WORKTREE_ESCAPE_FORBIDDEN", f"Unsafe or empty worktree for {wid}")
        raw_wt_s = raw_wt.strip()
        if ".." in raw_wt_s.replace("\\", "/").split("/"):
            raise ForgeGuardError("SWARM_WORKTREE_ESCAPE_FORBIDDEN", f"Traversal in worktree for {wid}")
        wt = Path(raw_wt_s)
        wt_full = wt if wt.is_absolute() else (Path.cwd() / wt)
        cur = wt_full
        while True:
            if is_link_or_junction(cur) and _is_inside(cur.resolve(), root_resolved):
                raise ForgeGuardError("SWARM_SYMLINK_FORBIDDEN", f"Worker {wid} path traverses symlink: {wt}")
            if cur == cur.parent:
                break
            cur = cur.parent
        wt_resolved = wt_full.resolve()
        if not _is_inside(wt_resolved, root_resolved) or wt_resolved == root_resolved:
            raise ForgeGuardError(
                "SWARM_WORKTREE_ESCAPE_FORBIDDEN",
                f"Worker {wid} path {wt_resolved} escapes or shares root {root_resolved}",
            )
        wt_cmp = Path(str(wt_resolved).lower()) if _CASE_INSENSITIVE_FS else wt_resolved
        for other_id, other_wt in claimed_worktrees:
            if wt_cmp == other_wt or _is_inside(wt_cmp, other_wt) or _is_inside(other_wt, wt_cmp):
                raise ForgeGuardError(
                    "SWARM_WORKTREE_COLLISION_FORBIDDEN",
                    f"Worker {wid} worktree {wt_resolved} overlaps {other_id} worktree {other_wt}",
                )
        claimed_worktrees.append((wid, wt_cmp))
        validated_paths.append(str(wt_resolved))

        scopes = w.get("scope_prefixes", ())
        if isinstance(scopes, (str, bytes)):
            raise ForgeGuardError("INVALID_SWARM_PLAN", f"scope_prefixes for {wid} must be a sequence, not str")
        for raw_scope in scopes:
            norm_scope = _canonical_rel_prefix(str(raw_scope))
            for other_id, other_scope in claimed_scopes:
                if _path_matches_prefix(norm_scope, other_scope) or _path_matches_prefix(
                    other_scope, norm_scope
                ):
                    raise ForgeGuardError(
                        "SWARM_SCOPE_COLLISION_FORBIDDEN",
                        f"Worker {wid} scope {norm_scope!r} overlaps {other_id} scope {other_scope!r}",
                    )
            claimed_scopes.append((wid, norm_scope))

    return {
        "ok": True,
        "worker_count": len(workers),
        "free_bytes": free_b,
        "free_ratio": round(ratio, 4),
        "free_inodes": free_inodes,
        "validated_worktrees": validated_paths,
    }


def _scrub_pem_blocks_linear(text: str) -> str:
    """Linear-time redaction of PEM/PGP private and secret key blocks (case-insensitive ASCII)."""
    low = text.translate(_ASCII_LOWER_TRANS)
    if _PEM_BEGIN not in low:
        return text
    if "private key" not in low and "secret key" not in low:
        return text
    out: list[str] = []
    pos = 0
    n = len(text)
    while pos < n:
        start = low.find(_PEM_BEGIN, pos)
        if start == -1:
            out.append(text[pos:])
            break
        hdr_end = low.find("-----", start + len(_PEM_BEGIN))
        if hdr_end == -1:
            out.append(text[pos:])
            break
        label = low[start + len(_PEM_BEGIN) : hdr_end]
        if "private key" not in label and "secret key" not in label:
            out.append(text[pos:hdr_end])
            pos = hdr_end
            continue
        close_marker = f"{_PEM_END}{label}-----"
        end_pos = low.find(close_marker, hdr_end + 5)
        out.append(text[pos:start])
        out.append(REDACTION)
        if end_pos == -1:
            break
        pos = end_pos + len(close_marker)
    return "".join(out)


def _scrub_prefixed_keys_linear(text: str) -> str:
    """Linear-time scrubber for provider BYOK keys and AWS/GitHub/GitLab/Slack/npm/PyPI/HF prefixes."""
    out: list[str] = []
    i = 0
    n = len(text)
    while i < n:
        matched_prefix = None
        for prefix in _KEY_PREFIXES:
            if text.startswith(prefix, i):
                if i == 0 or not text[i - 1].isalnum():
                    matched_prefix = prefix
                    break
        if matched_prefix is not None:
            j = i + len(matched_prefix)
            while j < n and text[j] in _KEY_CHARSET:
                j += 1
            if j - (i + len(matched_prefix)) >= 8:
                out.append(REDACTION)
                i = j
                continue
        out.append(text[i])
        i += 1
    return "".join(out)


def scrub_byok_and_tokens_linear(text: str) -> str:
    """Scrub JWTs, PEM/PGP private keys, auth headers, and BYOK prefixes in O(n)."""
    if not isinstance(text, str) or not text:
        return text
    step0 = _scrub_pem_blocks_linear(text)
    step1 = scrub_jwts_linear(step0)
    step2 = _scrub_prefixed_keys_linear(step1)
    return _HEADER_SECRET_RE.sub(r"\1" + REDACTION, step2)


def write_interrupt_checkpoint_safe(
    state_dir: str | Path,
    *,
    session_id: str,
    reason: str,
    turn_watermark: int,
    undo_snapshot_id: str | None,
    revoked_epoch: int,
    summary_text: str,
) -> Path:
    """Write a crash-consistent 0600 interrupt checkpoint scrubbed of JWTs and BYOK keys."""
    if reason not in {"SIGINT", "USER_TAKEOVER_EPOCH_REVOKED"}:
        raise ForgeGuardError("INVALID_INTERRUPT_REASON", f"Unsupported reason: {reason!r}")
    if not isinstance(session_id, str) or not _SAFE_ID_RE.fullmatch(session_id):
        raise ForgeGuardError("INVALID_SESSION_ID", f"Invalid session_id: {session_id!r}")
    if undo_snapshot_id is not None and (not isinstance(undo_snapshot_id, str) or not _SAFE_ID_RE.fullmatch(undo_snapshot_id)):
        raise ForgeGuardError("INVALID_SNAPSHOT_ID", f"Invalid undo_snapshot_id: {undo_snapshot_id!r}")
    if not _is_strict_int(turn_watermark) or not _is_strict_int(revoked_epoch) or turn_watermark < 0 or revoked_epoch < 0:
        raise ForgeGuardError("INVALID_WATERMARK", "turn_watermark and revoked_epoch must be ints >= 0")

    sdir = Path(state_dir)
    if is_link_or_junction(sdir):
        raise ForgeGuardError("SYMLINK_STATE_DIR_FORBIDDEN", f"State dir cannot be a symlink: {sdir}")
    cur = sdir if sdir.is_absolute() else (Path.cwd() / sdir)
    while cur != cur.parent:
        if cur.exists() and is_link_or_junction(cur) and str(cur) not in ("/var", "/tmp", "/etc"):
            raise ForgeGuardError("SYMLINK_STATE_DIR_FORBIDDEN", f"State dir ancestor cannot be a symlink: {cur}")
        cur = cur.parent

    payload = {
        "session_id": session_id,
        "reason": reason,
        "turn_watermark": turn_watermark,
        "undo_snapshot_id": undo_snapshot_id,
        "revoked_epoch": revoked_epoch,
        "saved_at_epoch": int(time.time()),
        "summary": scrub_byok_and_tokens_linear(summary_text),
    }
    target = sdir / f"checkpoint-{session_id}.json"
    atomic_write_regular_file(
        target,
        json.dumps(payload, sort_keys=True, indent=2).encode("utf-8"),
        mode=0o600,
        parent_mode=0o700,
    )
    return target
