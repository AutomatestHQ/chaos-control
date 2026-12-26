"""[FRG-CTL-E1] Clean-room batch diff lease, secret-safe bash-undo journal, plan-mode purity gate,
isolated /swarm worktree guard, and interrupt-safe 0600 session checkpoint.

Enforces ChaosControl ADR-003 / ADR-005 single-upfront-approval invariants:
  - MAX_APPROVALS = 1
  - MID_RUN_APPROVALS_ALLOWED = 0
  - POST_RUN_APPROVALS_ALLOWED = 0
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import posixpath
import re
import shlex
import shutil
import stat
import time
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any, Mapping, Sequence

from core.linear_jwt_scrubber import REDACTION, scrub_jwts_linear
from core.safe_fs import atomic_write_regular_file, is_link_or_junction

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
_SAFE_ID_RE = re.compile(r"[A-Za-z0-9._-]{1,64}")
_SHA256_HEX_RE = re.compile(r"[0-9a-f]{64}")

_SECRET_EXACT_NAMES = frozenset(
    {
        ".env",
        ".netrc",
        ".npmrc",
        ".pypirc",
        "auth.json",
        "credentials",
        "credentials.json",
        "service-account.json",
    }
)
_SECRET_SUFFIXES = (".pem", ".key", ".p12", ".pfx", ".jks", ".keystore")
_SECRET_PREFIXES = (".env.", "id_rsa", "id_ed25519", "id_ecdsa", "secrets.")

_READONLY_BUILTIN_TOOLS = frozenset({"read_file", "search_files", "list_dir", "grep", "glob"})
_MUTATING_BUILTIN_TOOLS = frozenset(
    {"write_file", "edit_file", "delete_file", "apply_patch", "bash", "exec", "cli.exec_scoped"}
)
_READONLY_GIT_SUBCOMMANDS = frozenset(
    {"status", "diff", "log", "show", "rev-parse", "ls-files", "grep", "branch", "tag"}
)
_GIT_READ_FLAGS = frozenset({"--list", "-l", "--show-current", "-a", "--all", "-v", "-vv"})
_GIT_WRITE_FLAGS = frozenset({"-d", "-D", "-m", "-M", "-f", "--force", "-c", "-C", "--delete", "--move", "--copy"})
_GIT_VALUE_GLOBAL_FLAGS = frozenset({"-C", "-c", "--git-dir", "--work-tree", "--namespace", "--config-env"})
_MUTATING_SHELL_BINS = frozenset(
    {
        "rm",
        "mv",
        "cp",
        "touch",
        "mkdir",
        "rmdir",
        "ln",
        "unlink",
        "truncate",
        "chmod",
        "chown",
        "chgrp",
        "tee",
        "dd",
        "install",
        "patch",
        "tar",
        "unzip",
        "rsync",
        "scp",
        "curl",
        "wget",
        "pip",
        "pip3",
        "uv",
        "npm",
        "pnpm",
        "yarn",
        "apt",
        "apt-get",
        "brew",
        "systemctl",
        "kill",
        "pkill",
        "mkfs",
        "sudo",
        "sh",
        "bash",
        "zsh",
    }
)
_WRAPPER_BINS = frozenset({"env", "command", "exec", "nohup", "nice", "ionice", "timeout"})
_SHELL_SPLIT_RE = re.compile(r"\|\||&&|;|\|")
_SHELL_REDIR_RE = re.compile(r"(?<![0-9<>])>{1,2}(?!&)|&>{1,2}")
_SED_PERL_INPLACE_RE = re.compile(r"\b(?:sed|perl)\s+[^\n;&|]*-i")
_INLINE_WRITE_RE = re.compile(
    r"\b(?:python3?|node|perl|ruby)\s+(?:-c|-e)\b[^\n;&|]*(?:open\(|write_text|writeFile|unlink|rmtree|system\(|exec\()"
)
_KEY_PREFIXES = (
    "sk-ant-",
    "sk-or-",
    "sk-proj-",
    "sk-",
    "ghp_",
    "gho_",
    "ghu_",
    "ghs_",
    "ghr_",
    "github_pat_",
    "AKIA",
    "AIza",
)
_KEY_CHARSET = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-")
_BEARER_HEADER_RE = re.compile(r"(?i)(authorization:\s*bearer\s+|x-api-key:\s*|\bbearer\s+)[A-Za-z0-9._~+/=-]+")
_PEM_BEGIN = "-----BEGIN "
_PEM_END = "-----END "


class ForgeGuardError(ValueError):
    """Fail-closed violation raised by [FRG-CTL-E1] guards."""

    def __init__(self, code: str, message: str) -> None:
        self.code = code
        super().__init__(f"{code}: {message}")


def _is_strict_int(val: Any) -> bool:
    return type(val) is int


def _canonical_rel_prefix(raw: str) -> str:
    cleaned = raw.replace("\\", "/").strip()
    if not cleaned or cleaned.startswith("/") or "\x00" in cleaned:
        raise ForgeGuardError("INVALID_PATH_PREFIX", f"Unsafe path prefix: {raw!r}")
    norm = posixpath.normpath(cleaned)
    if norm == ".." or norm.startswith("../") or "/../" in norm:
        raise ForgeGuardError("INVALID_PATH_PREFIX", f"Traversal in path prefix: {raw!r}")
    return "" if norm == "." else norm.rstrip("/")


def _path_matches_prefix(rel_path: str, prefix: str) -> bool:
    if prefix == "":
        return True
    return rel_path == prefix or rel_path.startswith(prefix + "/")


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
    """Single-upfront-approval SHA-256 lease bounding batch diffs and /swarm fan-out."""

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
    if not allowed_path_prefixes:
        raise ForgeGuardError("INVALID_LEASE", "allowed_path_prefixes must be non-empty")
    if (
        not _is_strict_int(max_changed_files)
        or not _is_strict_int(max_diff_bytes)
        or not _is_strict_int(swarm_max_workers)
        or max_changed_files < 1
        or max_diff_bytes < 1
        or swarm_max_workers < 1
    ):
        raise ForgeGuardError("INVALID_LEASE", "file, diff-byte, and worker caps must be ints >= 1")
    if not _is_strict_int(ttl_seconds) or ttl_seconds < 1 or not epoch_nonce or not epoch_nonce.strip():
        raise ForgeGuardError("INVALID_LEASE", "ttl_seconds must be int >= 1 and epoch_nonce non-empty")

    norm_prefixes = tuple(sorted({_canonical_rel_prefix(p) for p in allowed_path_prefixes}))
    issued = int(time.time()) if now_epoch is None else int(now_epoch)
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

    expected = _compute_lease_digest(
        allowed_path_prefixes=lease.allowed_path_prefixes,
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

    now = int(time.time()) if now_epoch is None else int(now_epoch)
    if now > lease.expires_at_epoch:
        raise ForgeGuardError("LEASE_EXPIRED", "Batch lease has expired")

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
        if not any(_path_matches_prefix(rel, p) for p in lease.allowed_path_prefixes):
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
    name = PurePosixPath(rel_path).name.lower()
    if name in _SECRET_EXACT_NAMES:
        return True
    if any(name.startswith(p) for p in _SECRET_PREFIXES):
        return True
    if any(name.endswith(s) for s in _SECRET_SUFFIXES):
        return True
    if "credential" in name:
        return True
    return False


def _read_regular_nofollow(path: Path, max_bytes: int) -> tuple[bytes | None, str, int]:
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
    sdir_resolved = sdir.resolve()
    if _is_inside(sdir_resolved, root_resolved) and ".git" in sdir_resolved.relative_to(root_resolved).parts:
        raise ForgeGuardError("INVALID_STATE_DIR", f"State dir must not reside inside .git: {sdir}")
    return root_resolved, sdir_resolved


def _read_verified_blob(blobs_dir: Path, expected_sha: Any) -> bytes:
    if not isinstance(expected_sha, str) or not _SHA256_HEX_RE.fullmatch(expected_sha):
        raise ForgeGuardError("UNDO_BLOB_INVALID", f"Invalid blob digest: {expected_sha!r}")
    blob_bytes, blob_status, _ = _read_regular_nofollow(blobs_dir / expected_sha, MAX_UNDO_BLOB_BYTES)
    if blob_status != "ok" or blob_bytes is None:
        raise ForgeGuardError("UNDO_BLOB_MISSING", f"Missing blob {expected_sha}")
    if hashlib.sha256(blob_bytes).hexdigest() != expected_sha:
        raise ForgeGuardError("UNDO_BLOB_CORRUPT", f"Integrity mismatch for blob {expected_sha}")
    return blob_bytes


def capture_workspace_undo_snapshot(
    workspace_root: str | Path,
    state_dir: str | Path,
    snapshot_id: str,
    *,
    max_blob_bytes: int = MAX_UNDO_BLOB_BYTES,
) -> dict[str, Any]:
    """Capture a secret-safe O_NOFOLLOW undo snapshot covering regular files only.

    Writes snapshot manifest and content-addressed blobs as 0600 regular files inside
    0700 state directories. Excludes .git, state_dir, secret dotfiles, symlinks, and
    >max_blob_bytes files.
    """
    if not _SAFE_ID_RE.fullmatch(snapshot_id):
        raise ForgeGuardError("INVALID_SNAPSHOT_ID", f"Invalid snapshot_id: {snapshot_id!r}")
    root_resolved, sdir_resolved = _validate_undo_dirs(workspace_root, state_dir)

    blobs_dir = sdir_resolved / "blobs"
    files_map: dict[str, dict[str, Any]] = {}
    excluded_secrets: list[str] = []
    excluded_oversize: list[str] = []
    excluded_symlinks: list[str] = []

    for dirpath, dirnames, filenames in os.walk(root_resolved, followlinks=False):
        dp = Path(dirpath)
        dirnames[:] = sorted(
            d
            for d in dirnames
            if d != ".git"
            and not is_link_or_junction(dp / d)
            and (dp / d).resolve() != sdir_resolved
        )
        for fname in sorted(filenames):
            full = dp / fname
            rel = full.relative_to(root_resolved).as_posix()
            if _is_secret_relative_path(rel):
                excluded_secrets.append(rel)
                continue
            data, status, mode = _read_regular_nofollow(full, max_blob_bytes)
            if status in ("symlink", "non_regular"):
                excluded_symlinks.append(rel)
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
            if not blob_path.exists():
                atomic_write_regular_file(blob_path, data, mode=0o600, parent_mode=0o700)
            files_map[rel] = {"sha256": digest, "size": len(data), "mode": mode}

    manifest = {
        "snapshot_id": snapshot_id,
        "workspace_root": str(root_resolved),
        "captured_at_epoch": int(time.time()),
        "files": files_map,
        "excluded_secrets": sorted(excluded_secrets),
        "excluded_oversize": sorted(excluded_oversize),
        "excluded_symlinks": sorted(excluded_symlinks),
    }
    manifest_path = sdir_resolved / f"snapshot-{snapshot_id}.json"
    atomic_write_regular_file(
        manifest_path,
        json.dumps(manifest, sort_keys=True, indent=2).encode("utf-8"),
        mode=0o600,
        parent_mode=0o700,
    )
    return manifest


def restore_workspace_undo_snapshot(
    workspace_root: str | Path,
    state_dir: str | Path,
    snapshot_id: str,
) -> dict[str, Any]:
    """Restore workspace to a captured snapshot, reverting bash-created/modified/deleted files."""
    if not _SAFE_ID_RE.fullmatch(snapshot_id):
        raise ForgeGuardError("INVALID_SNAPSHOT_ID", f"Invalid snapshot_id: {snapshot_id!r}")
    root_resolved, sdir_resolved = _validate_undo_dirs(workspace_root, state_dir)

    manifest_path = sdir_resolved / f"snapshot-{snapshot_id}.json"
    raw, status, _ = _read_regular_nofollow(manifest_path, MAX_UNDO_BLOB_BYTES)
    if status != "ok" or raw is None:
        raise ForgeGuardError("SNAPSHOT_NOT_FOUND", f"Missing or unsafe snapshot: {snapshot_id}")

    manifest = json.loads(raw.decode("utf-8"))
    snap_files: dict[str, dict[str, Any]] = manifest.get("files", {})
    excluded_set = set(manifest.get("excluded_secrets", [])) | set(
        manifest.get("excluded_oversize", [])
    )
    blobs_dir = sdir_resolved / "blobs"

    created_removed = 0
    modified_restored = 0
    deleted_restored = 0
    skipped_excluded = 0
    skipped_symlink = 0

    for dirpath, dirnames, filenames in os.walk(root_resolved, followlinks=False):
        dp = Path(dirpath)
        dirnames[:] = sorted(
            d
            for d in dirnames
            if d != ".git"
            and not is_link_or_junction(dp / d)
            and (dp / d).resolve() != sdir_resolved
        )
        for fname in sorted(filenames):
            full = dp / fname
            rel = full.relative_to(root_resolved).as_posix()
            if _is_secret_relative_path(rel) or rel in excluded_set:
                skipped_excluded += 1
                continue
            if is_link_or_junction(full):
                skipped_symlink += 1
                continue
            if rel not in snap_files:
                full.unlink()
                created_removed += 1

    for raw_rel, meta in sorted(snap_files.items()):
        rel = _canonical_rel_prefix(raw_rel)
        if not rel:
            raise ForgeGuardError("INVALID_PATH_PREFIX", f"Invalid manifest entry path: {raw_rel!r}")
        target = root_resolved / rel
        if _has_link_component(root_resolved, target):
            skipped_symlink += 1
            continue
        if not _is_inside(target.resolve(strict=False), root_resolved):
            raise ForgeGuardError("INVALID_PATH_PREFIX", f"Manifest entry escapes workspace: {raw_rel!r}")
        expected_sha = meta["sha256"]
        raw_mode = meta.get("mode", 0o600)
        restore_mode = (raw_mode & 0o777) if _is_strict_int(raw_mode) else 0o600
        if os.path.lexists(target):
            cur_bytes, cur_status, _ = _read_regular_nofollow(target, MAX_UNDO_BLOB_BYTES)
            if cur_status == "ok" and cur_bytes is not None:
                if hashlib.sha256(cur_bytes).hexdigest() == expected_sha:
                    continue
            blob_bytes = _read_verified_blob(blobs_dir, expected_sha)
            atomic_write_regular_file(target, blob_bytes, mode=restore_mode, parent_mode=0o700)
            modified_restored += 1
        else:
            blob_bytes = _read_verified_blob(blobs_dir, expected_sha)
            atomic_write_regular_file(target, blob_bytes, mode=restore_mode, parent_mode=0o700)
            deleted_restored += 1

    return {
        "snapshot_id": snapshot_id,
        "created_removed": created_removed,
        "modified_restored": modified_restored,
        "deleted_restored": deleted_restored,
        "skipped_excluded": skipped_excluded,
        "skipped_symlink": skipped_symlink,
    }


def _check_git_readonly(argv: list[str]) -> None:
    idx = 1
    while idx < len(argv):
        tok = argv[idx]
        if tok in _GIT_VALUE_GLOBAL_FLAGS:
            idx += 2
            continue
        if tok.startswith("--git-dir=") or tok.startswith("--work-tree=") or tok.startswith("--namespace="):
            idx += 1
            continue
        if tok.startswith("-"):
            idx += 1
            continue
        break
    if idx >= len(argv):
        raise ForgeGuardError("PLAN_MODE_MUTATION_FORBIDDEN", "Git invocation missing subcommand")
    sub = argv[idx]
    rest = argv[idx + 1 :]
    if sub not in _READONLY_GIT_SUBCOMMANDS:
        raise ForgeGuardError("PLAN_MODE_MUTATION_FORBIDDEN", f"Git subcommand {sub!r} forbidden in read-only plan mode")
    if sub in ("branch", "tag"):
        flags = set(rest)
        if flags & _GIT_WRITE_FLAGS:
            raise ForgeGuardError("PLAN_MODE_MUTATION_FORBIDDEN", f"Mutating git {sub} flag forbidden in read-only plan mode")
        if rest and not (flags & _GIT_READ_FLAGS):
            raise ForgeGuardError("PLAN_MODE_MUTATION_FORBIDDEN", f"Git {sub} with positional args forbidden in read-only plan mode")
    if sub == "diff" and any(a == "--output" or a.startswith("--output=") for a in rest):
        raise ForgeGuardError("PLAN_MODE_MUTATION_FORBIDDEN", "git diff --output is forbidden in read-only plan mode")


def _classify_readonly_command(command: str) -> None:
    if "$(" in command or "`" in command:
        raise ForgeGuardError("PLAN_MODE_MUTATION_FORBIDDEN", "Command substitution forbidden in read-only plan mode")
    if _SHELL_REDIR_RE.search(command):
        raise ForgeGuardError("PLAN_MODE_MUTATION_FORBIDDEN", "Shell redirection forbidden in read-only plan mode")
    if _SED_PERL_INPLACE_RE.search(command):
        raise ForgeGuardError("PLAN_MODE_MUTATION_FORBIDDEN", "In-place edit forbidden in read-only plan mode")
    if _INLINE_WRITE_RE.search(command):
        raise ForgeGuardError("PLAN_MODE_MUTATION_FORBIDDEN", "Inline script write forbidden in read-only plan mode")

    for segment in _SHELL_SPLIT_RE.split(command):
        seg = segment.strip()
        if not seg:
            continue
        try:
            argv = shlex.split(seg)
        except ValueError as exc:
            raise ForgeGuardError("PLAN_MODE_MUTATION_FORBIDDEN", f"Unparseable shell command: {exc}") from exc
        if not argv:
            continue
        idx = 0
        while idx < len(argv):
            tok = argv[idx]
            base = os.path.basename(tok).lower()
            if "=" in tok and not tok.startswith("-") and "/" not in tok.split("=", 1)[0]:
                idx += 1
                continue
            if base in _WRAPPER_BINS:
                idx += 1
                continue
            break
        if idx >= len(argv):
            continue
        cmd_argv = argv[idx:]
        exe = os.path.basename(cmd_argv[0]).lower()
        if exe in _MUTATING_SHELL_BINS:
            raise ForgeGuardError("PLAN_MODE_MUTATION_FORBIDDEN", f"Mutating binary {exe!r} forbidden in read-only plan mode")
        if exe == "find" and any(a in ("-delete", "-exec", "-execdir", "-ok", "-okdir") for a in cmd_argv[1:]):
            raise ForgeGuardError("PLAN_MODE_MUTATION_FORBIDDEN", "Mutating find flag forbidden in read-only plan mode")
        if exe == "xargs":
            raise ForgeGuardError("PLAN_MODE_MUTATION_FORBIDDEN", "xargs forbidden in read-only plan mode")
        if exe == "git":
            _check_git_readonly(cmd_argv)


def verify_plan_mode_readonly_step(
    tool_name: str,
    *,
    plan_mode: bool,
    command: str = "",
    allowed_readonly_mcp_tools: Sequence[str] = (),
) -> dict[str, Any]:
    """Mechanically enforce read-only purity in plan / Phase-0 mode (including mcp__* tools)."""
    if not plan_mode:
        return {"allowed": True, "plan_mode": False, "tool_name": tool_name}

    norm = (tool_name or "").strip()
    if norm in _MUTATING_BUILTIN_TOOLS:
        raise ForgeGuardError(
            "PLAN_MODE_MUTATION_FORBIDDEN",
            f"Tool {norm!r} is forbidden in read-only plan mode",
        )
    if command:
        _classify_readonly_command(command)
    if norm.startswith("mcp__"):
        if norm not in set(allowed_readonly_mcp_tools):
            raise ForgeGuardError(
                "PLAN_MODE_MUTATION_FORBIDDEN",
                f"Unallowlisted MCP tool {norm!r} is forbidden in read-only plan mode",
            )
        return {"allowed": True, "plan_mode": True, "tool_name": norm}

    if norm and norm not in _READONLY_BUILTIN_TOOLS:
        raise ForgeGuardError(
            "PLAN_MODE_MUTATION_FORBIDDEN",
            f"Unknown tool {norm!r} is fail-closed in read-only plan mode",
        )
    return {"allowed": True, "plan_mode": True, "tool_name": norm}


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
    if len(workers) > max_workers:
        raise ForgeGuardError(
            "SWARM_WORKER_CAP_EXCEEDED",
            f"{len(workers)} workers exceed max_workers={max_workers}",
        )

    root = Path(worktree_root)
    if is_link_or_junction(root):
        raise ForgeGuardError("SWARM_SYMLINK_FORBIDDEN", f"worktree_root is a symlink: {root}")
    root_resolved = root.resolve()

    probe = root_resolved if root_resolved.exists() else root_resolved.parent
    if free_bytes_override is not None and total_bytes_override is not None:
        free_b, total_b = int(free_bytes_override), int(total_bytes_override)
    else:
        usage = shutil.disk_usage(probe)
        free_b, total_b = int(usage.free), int(usage.total)

    ratio = (free_b / total_b) if total_b > 0 else 0.0
    if free_b < min_free_bytes or ratio < min_free_ratio:
        raise ForgeGuardError(
            "SWARM_DISK_FLOOR_BREACHED",
            f"free={free_b} ({ratio:.3f}) below floor ({min_free_bytes}, {min_free_ratio:.3f})",
        )

    free_inodes: int | None = None
    if free_inodes_override is not None:
        free_inodes = int(free_inodes_override)
    elif free_bytes_override is None and hasattr(os, "statvfs"):
        free_inodes = int(os.statvfs(str(probe)).f_favail)
    if free_inodes is not None and free_inodes < min_free_inodes:
        raise ForgeGuardError(
            "SWARM_DISK_FLOOR_BREACHED",
            f"free_inodes={free_inodes} below floor ({min_free_inodes})",
        )

    seen_ids: set[str] = set()
    seen_branches: set[str] = {b.strip() for b in existing_branches if b and b.strip()}
    claimed_scopes: list[tuple[str, str]] = []
    claimed_worktrees: list[tuple[str, Path]] = []
    validated_paths: list[str] = []

    for w in workers:
        wid = str(w.get("id", "")).strip()
        if not wid or wid in seen_ids:
            raise ForgeGuardError("INVALID_SWARM_PLAN", f"Duplicate or empty worker id: {wid!r}")
        seen_ids.add(wid)

        branch = w.get("branch")
        if branch is not None:
            bname = str(branch).strip()
            if not bname or bname in seen_branches:
                raise ForgeGuardError("SWARM_BRANCH_COLLISION_FORBIDDEN", f"Branch collision or empty: {bname!r}")
            seen_branches.add(bname)

        raw_wt = str(w.get("worktree_path", "")).strip()
        if not raw_wt:
            raise ForgeGuardError("SWARM_WORKTREE_ESCAPE_FORBIDDEN", f"Empty worktree for {wid}")
        wt = Path(raw_wt)
        if is_link_or_junction(wt):
            raise ForgeGuardError("SWARM_SYMLINK_FORBIDDEN", f"Worker worktree is symlink: {wt}")
        wt_resolved = wt.resolve()
        if not _is_inside(wt_resolved, root_resolved) or wt_resolved == root_resolved:
            raise ForgeGuardError(
                "SWARM_WORKTREE_ESCAPE_FORBIDDEN",
                f"Worker {wid} path {wt_resolved} escapes or shares root {root_resolved}",
            )
        wt_abs = Path(os.path.abspath(wt))
        for base in (Path(os.path.abspath(root)), root_resolved):
            if _is_inside(wt_abs, base) and _has_link_component(base, wt_abs):
                raise ForgeGuardError("SWARM_SYMLINK_FORBIDDEN", f"Worker {wid} path traverses symlink: {wt}")
        for other_id, other_wt in claimed_worktrees:
            if wt_resolved == other_wt or _is_inside(wt_resolved, other_wt) or _is_inside(other_wt, wt_resolved):
                raise ForgeGuardError(
                    "SWARM_WORKTREE_COLLISION_FORBIDDEN",
                    f"Worker {wid} worktree {wt_resolved} overlaps {other_id} worktree {other_wt}",
                )
        claimed_worktrees.append((wid, wt_resolved))
        validated_paths.append(str(wt_resolved))

        for raw_scope in w.get("scope_prefixes", ()):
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
    if _PEM_BEGIN not in text:
        return text
    out: list[str] = []
    pos = 0
    n = len(text)
    while pos < n:
        start = text.find(_PEM_BEGIN, pos)
        if start == -1:
            out.append(text[pos:])
            break
        end_hdr = text.find("PRIVATE KEY-----", start)
        if end_hdr == -1 or end_hdr - start > 64:
            out.append(text[pos : start + len(_PEM_BEGIN)])
            pos = start + len(_PEM_BEGIN)
            continue
        end_marker = text.find(_PEM_END, end_hdr)
        if end_marker == -1:
            out.append(text[pos:start])
            out.append(REDACTION)
            break
        end_close = text.find("PRIVATE KEY-----", end_marker)
        if end_close == -1:
            out.append(text[pos:start])
            out.append(REDACTION)
            break
        out.append(text[pos:start])
        out.append(REDACTION)
        pos = end_close + len("PRIVATE KEY-----")
    return "".join(out)


def _scrub_prefixed_keys_linear(text: str) -> str:
    """Linear-time scrubber for provider BYOK keys and AWS/GitHub token prefixes."""
    out: list[str] = []
    i = 0
    n = len(text)
    while i < n:
        matched_prefix = None
        for prefix in _KEY_PREFIXES:
            if text.startswith(prefix, i):
                if i == 0 or text[i - 1] not in _KEY_CHARSET:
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
    """Scrub JWTs, PEM private keys, Bearer headers, and BYOK provider keys in O(n)."""
    if not isinstance(text, str) or not text:
        return text
    step0 = _scrub_pem_blocks_linear(text)
    step1 = scrub_jwts_linear(step0)
    step2 = _scrub_prefixed_keys_linear(step1)
    return _BEARER_HEADER_RE.sub(r"\1" + REDACTION, step2)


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
    if not _SAFE_ID_RE.fullmatch(session_id):
        raise ForgeGuardError("INVALID_SESSION_ID", f"Invalid session_id: {session_id!r}")
    if undo_snapshot_id is not None and not _SAFE_ID_RE.fullmatch(undo_snapshot_id):
        raise ForgeGuardError("INVALID_SNAPSHOT_ID", f"Invalid undo_snapshot_id: {undo_snapshot_id!r}")
    if not _is_strict_int(turn_watermark) or not _is_strict_int(revoked_epoch) or turn_watermark < 0 or revoked_epoch < 0:
        raise ForgeGuardError("INVALID_WATERMARK", "turn_watermark and revoked_epoch must be ints >= 0")

    sdir = Path(state_dir)
    if is_link_or_junction(sdir):
        raise ForgeGuardError("SYMLINK_STATE_DIR_FORBIDDEN", f"State dir cannot be a symlink: {sdir}")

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
