"""Single-approval NVMe KV-slot persistence guard for ChaosControl.

Enforces MAX_APPROVALS = 1 (zero mid-run/post-run approvals), tenant scope isolation,
0600 O_NOFOLLOW atomic slot writes via core.safe_fs, secret/token redaction,
>= 16 GiB / >= 15% post-write NVMe free-space floor, daily SSD TBW write-budget
circuit breaker, and single-workstation RDMA/FUSE hf3fs mount blocking.
"""

from __future__ import annotations

from dataclasses import dataclass
import errno
import hashlib
import hmac
import os
from pathlib import Path
import re
from typing import Mapping

from core.safe_fs import (
    UnsafeFilenameError,
    atomic_write_under_root,
    is_link_or_junction,
    validate_safe_export_path,
)

MAX_APPROVALS = 1
MID_RUN_APPROVALS_ALLOWED = 0
POST_RUN_APPROVALS_ALLOWED = 0
MID_RUN_APPROVAL_POLICY = "FORBIDDEN"
POST_RUN_APPROVAL_POLICY = "FORBIDDEN"

MIN_FREE_NVME_BYTES = 16 * 1024 * 1024 * 1024  # 16 GiB
MIN_FREE_NVME_RATIO_NUM = 15
MIN_FREE_NVME_RATIO_DEN = 100
DEFAULT_MAX_DAILY_WRITE_BYTES = 100 * 1024 * 1024 * 1024  # 100 GiB

KV_SCOPE_ISOLATION_FORBIDDEN = "KV_SCOPE_ISOLATION_FORBIDDEN"
KV_SLOT_PATH_FORBIDDEN = "KV_SLOT_PATH_FORBIDDEN"
NVME_FREE_SPACE_FLOOR_BREACHED = "NVME_FREE_SPACE_FLOOR_BREACHED"
NVME_TBW_BUDGET_EXCEEDED = "NVME_TBW_BUDGET_EXCEEDED"
CLUSTER_3FS_SINGLE_NODE_FORBIDDEN = "CLUSTER_3FS_SINGLE_NODE_FORBIDDEN"

_SHA256_HEX_RE = re.compile(r"^[0-9a-fA-F]{64}\Z")
_SECRET_NAME_RE = re.compile(
    r"(?i)(?:token|secret|api[_-]?key|password|passwd|bearer|authorization|(?:[a-z0-9_]*_)?(?:ghp_|github_pat_)[a-z0-9._/-]+|\bsk-[a-z0-9._/-]+)"
)
_SECRET_VALUE_RE = re.compile(
    r"(?i)([a-z0-9_-]*(?:token|secret|api[_-]?key|password|passwd|authorization)[a-z0-9_-]*)(\s*[:=]\s*)(?:(?:bearer|basic)\s+)?(?:\"[^\"]*\"|'[^']*'|[^\s,;]+)"
    r"|\b(bearer|basic|password|passwd)(\s+)(\S+)"
    r"|(?:[a-z0-9_]*_)?(?:ghp_|github_pat_)[a-z0-9._/-]+"
    r"|\bsk-[a-z0-9._/-]+"
    r"|(?:password|passwd)[_-][^\s,;]+"
)
_CLUSTER_3FS_MOUNT_TYPE_RE = re.compile(
    r"(?i)(?:hf3fs|infiniband|foundationdb|(?:^|[^a-z0-9])(?:3fs|rdma|fdb)(?:$|[^a-z]))"
)
_CLUSTER_3FS_PATH_SEG_RE = re.compile(
    r"(?i)(?:hf3fs|infiniband|foundationdb|(?:^|[-.])(?:fuse\.)?(?:3fs|rdma|fdb)(?:$|[^a-z]))"
)


class KvSlotGuardError(RuntimeError):
    """Fail-closed error carrying a canonical reason code."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code


@dataclass(frozen=True)
class KvSlotPersistenceLease:
    """Single upfront approval lease bounding NVMe KV slot persistence."""

    project_scope_sha256: str
    slot_root: Path
    approvals_used: int = MAX_APPROVALS
    max_daily_write_bytes: int = DEFAULT_MAX_DAILY_WRITE_BYTES
    gpu_nodes: int = 1
    has_rdma: bool = False
    mid_run_approvals_allowed: int = MID_RUN_APPROVALS_ALLOWED
    post_run_approvals_allowed: int = POST_RUN_APPROVALS_ALLOWED

    def __post_init__(self) -> None:
        if not isinstance(self.project_scope_sha256, str) or not _SHA256_HEX_RE.fullmatch(
            self.project_scope_sha256
        ):
            raise KvSlotGuardError(
                KV_SCOPE_ISOLATION_FORBIDDEN,
                "project_scope_sha256 must be a 64-hex SHA-256 digest",
            )
        if not isinstance(self.slot_root, (str, Path)) or not str(self.slot_root).strip() or "\x00" in str(self.slot_root):
            raise KvSlotGuardError(KV_SLOT_PATH_FORBIDDEN, "slot_root must be a non-empty path")
        object.__setattr__(self, "slot_root", Path(self.slot_root))
        if type(self.approvals_used) is not int or self.approvals_used != MAX_APPROVALS:
            raise KvSlotGuardError(
                KV_SCOPE_ISOLATION_FORBIDDEN,
                f"Single-approval law violated: approvals_used={self.approvals_used!r} != {MAX_APPROVALS}",
            )
        if (
            type(self.mid_run_approvals_allowed) is not int
            or self.mid_run_approvals_allowed != MID_RUN_APPROVALS_ALLOWED
            or type(self.post_run_approvals_allowed) is not int
            or self.post_run_approvals_allowed != POST_RUN_APPROVALS_ALLOWED
        ):
            raise KvSlotGuardError(
                KV_SCOPE_ISOLATION_FORBIDDEN,
                "Single-approval law violated: mid-run/post-run approvals must be 0",
            )
        if type(self.max_daily_write_bytes) is not int or self.max_daily_write_bytes <= 0:
            raise KvSlotGuardError(NVME_TBW_BUDGET_EXCEEDED, "max_daily_write_bytes must be a positive int")
        if type(self.gpu_nodes) is not int or self.gpu_nodes < 1:
            raise KvSlotGuardError(CLUSTER_3FS_SINGLE_NODE_FORBIDDEN, "gpu_nodes must be a positive int")
        if not isinstance(self.has_rdma, bool):
            raise KvSlotGuardError(CLUSTER_3FS_SINGLE_NODE_FORBIDDEN, "has_rdma must be a bool")


def _redact_match(match: re.Match[str]) -> str:
    if match.group(1) is not None:
        return f"{match.group(1)}{match.group(2)}[REDACTED]"
    if match.group(3) is not None:
        return f"{match.group(3)}{match.group(4)}[REDACTED]"
    return "[REDACTED]"


def redact_slot_text(value: str) -> str:
    """Redact secret values and token bodies in slot filenames or metadata strings."""
    return _SECRET_VALUE_RE.sub(_redact_match, value)


def assert_single_node_not_3fs_mount(
    target_path: str | Path,
    mount_type: str = "",
    lease: KvSlotPersistenceLease | None = None,
) -> None:
    """Block RDMA/FUSE hf3fs kernel mounts on single-node workstations."""
    nodes = lease.gpu_nodes if lease else 1
    rdma = lease.has_rdma if lease else False
    raw_path = str(target_path)
    raw_mount = str(mount_type or "")
    if "\x00" in raw_path or "\x00" in raw_mount:
        raise KvSlotGuardError(
            CLUSTER_3FS_SINGLE_NODE_FORBIDDEN,
            "hf3fs/RDMA/FDB cluster mount forbidden on single-node workstation",
        )
    path_candidates = [raw_path]
    try:
        resolved = os.path.realpath(raw_path)
        if resolved and resolved != raw_path:
            path_candidates.append(resolved)
    except OSError:
        pass
    path_parts = [seg.strip() for cand in path_candidates for seg in re.split(r"[/\\:]+", cand) if seg.strip()]
    if (nodes < 2 or not rdma) and (
        any(_CLUSTER_3FS_PATH_SEG_RE.search(seg) for seg in path_parts)
        or _CLUSTER_3FS_MOUNT_TYPE_RE.search(raw_mount)
    ):
        raise KvSlotGuardError(
            CLUSTER_3FS_SINGLE_NODE_FORBIDDEN,
            "hf3fs/RDMA/FDB cluster mount forbidden on single-node workstation",
        )


def _assert_lease_valid(lease: KvSlotPersistenceLease) -> None:
    if (
        type(lease.approvals_used) is not int
        or lease.approvals_used != MAX_APPROVALS
        or type(lease.mid_run_approvals_allowed) is not int
        or lease.mid_run_approvals_allowed != MID_RUN_APPROVALS_ALLOWED
        or type(lease.post_run_approvals_allowed) is not int
        or lease.post_run_approvals_allowed != POST_RUN_APPROVALS_ALLOWED
    ):
        raise KvSlotGuardError(KV_SCOPE_ISOLATION_FORBIDDEN, "Single-approval law violated on lease")
    if type(lease.max_daily_write_bytes) is not int or lease.max_daily_write_bytes <= 0:
        raise KvSlotGuardError(NVME_TBW_BUDGET_EXCEEDED, "max_daily_write_bytes must be a positive int")


def assert_slot_scope(lease: KvSlotPersistenceLease, request_scope_sha256: str) -> None:
    """Block cross-repo KV prompt side-channel reuse using constant-time digest compare."""
    _assert_lease_valid(lease)
    if not isinstance(request_scope_sha256, str) or not _SHA256_HEX_RE.fullmatch(request_scope_sha256):
        raise KvSlotGuardError(
            KV_SCOPE_ISOLATION_FORBIDDEN,
            "request_scope_sha256 must be a 64-hex SHA-256 digest",
        )
    if not hmac.compare_digest(lease.project_scope_sha256.lower(), request_scope_sha256.lower()):
        raise KvSlotGuardError(
            KV_SCOPE_ISOLATION_FORBIDDEN,
            "request scope does not match lease project_scope_sha256",
        )


def validate_slot_path(lease: KvSlotPersistenceLease, rel_filename: str) -> Path:
    """Confine slot file paths to lease.slot_root without traversal, symlinks/junctions, or unsafe names."""
    if not isinstance(rel_filename, str) or not rel_filename or "\x00" in rel_filename:
        raise KvSlotGuardError(KV_SLOT_PATH_FORBIDDEN, "slot filename must be a non-empty string")
    if _SECRET_NAME_RE.search(rel_filename):
        raise KvSlotGuardError(
            KV_SLOT_PATH_FORBIDDEN,
            f"secret-bearing filename rejected: {redact_slot_text(rel_filename)}",
        )
    if rel_filename.startswith(("/", "\\")) or "\\" in rel_filename:
        raise KvSlotGuardError(KV_SLOT_PATH_FORBIDDEN, "absolute or backslash path rejected")
    if is_link_or_junction(lease.slot_root):
        raise KvSlotGuardError(KV_SLOT_PATH_FORBIDDEN, "symlink/junction slot_root rejected")
    try:
        resolved = validate_safe_export_path(rel_filename, lease.slot_root)
    except UnsafeFilenameError as exc:
        raise KvSlotGuardError(KV_SLOT_PATH_FORBIDDEN, str(exc)) from exc
    base = lease.slot_root.resolve()
    cur = base
    for part in Path(rel_filename).parts:
        cur = cur / part
        if is_link_or_junction(cur):
            raise KvSlotGuardError(KV_SLOT_PATH_FORBIDDEN, f"symlink/junction component rejected: {part!r}")
    return resolved


def assert_nvme_capacity_and_tbw(
    lease: KvSlotPersistenceLease,
    *,
    free_bytes: int,
    total_bytes: int,
    daily_written_bytes: int,
    write_bytes: int,
) -> None:
    """Enforce >= 16 GiB AND >= 15% post-write free NVMe floor plus daily TBW write budget."""
    _assert_lease_valid(lease)
    if type(daily_written_bytes) is not int or type(write_bytes) is not int:
        raise KvSlotGuardError(NVME_TBW_BUDGET_EXCEEDED, "daily_written_bytes and write_bytes must be ints")
    if daily_written_bytes < 0 or write_bytes < 0:
        raise KvSlotGuardError(NVME_TBW_BUDGET_EXCEEDED, "negative byte counts are forbidden")
    if type(free_bytes) is not int or type(total_bytes) is not int:
        raise KvSlotGuardError(NVME_FREE_SPACE_FLOOR_BREACHED, "free_bytes and total_bytes must be ints")
    post_free = free_bytes - write_bytes
    if (
        total_bytes <= 0
        or free_bytes < 0
        or free_bytes > total_bytes
        or post_free < MIN_FREE_NVME_BYTES
        or post_free * MIN_FREE_NVME_RATIO_DEN < total_bytes * MIN_FREE_NVME_RATIO_NUM
    ):
        raise KvSlotGuardError(
            NVME_FREE_SPACE_FLOOR_BREACHED,
            f"post_free={post_free} total={total_bytes} violates floor "
            f"({MIN_FREE_NVME_BYTES} B / {MIN_FREE_NVME_RATIO_NUM}%)",
        )
    if daily_written_bytes + write_bytes > lease.max_daily_write_bytes:
        raise KvSlotGuardError(
            NVME_TBW_BUDGET_EXCEEDED,
            f"{daily_written_bytes + write_bytes} > {lease.max_daily_write_bytes}",
        )


def write_kv_slot_file(
    lease: KvSlotPersistenceLease,
    *,
    request_scope_sha256: str,
    rel_filename: str,
    payload: bytes,
    metadata: Mapping[str, str] | None = None,
    free_bytes: int,
    total_bytes: int,
    daily_written_bytes: int = 0,
    mount_type: str = "ext4",
) -> dict[str, object]:
    """Atomically persist a 0600 O_NOFOLLOW KV slot file under MAX_APPROVALS = 1."""
    if not isinstance(payload, (bytes, bytearray)):
        raise KvSlotGuardError(KV_SLOT_PATH_FORBIDDEN, "payload must be bytes")
    data = bytes(payload)
    assert_slot_scope(lease, request_scope_sha256)
    assert_single_node_not_3fs_mount(lease.slot_root / rel_filename, mount_type=mount_type, lease=lease)
    target = validate_slot_path(lease, rel_filename)
    assert_nvme_capacity_and_tbw(
        lease,
        free_bytes=free_bytes,
        total_bytes=total_bytes,
        daily_written_bytes=daily_written_bytes,
        write_bytes=len(data),
    )
    try:
        real_root = lease.slot_root.resolve(strict=True)
        atomic_write_under_root(real_root, Path(rel_filename).parts, data, mode=0o600, parent_mode=0o700)
    except OSError as exc:
        if exc.errno in (errno.ELOOP, getattr(errno, "ENOTDIR", -1), errno.EISDIR, getattr(errno, "ENXIO", -1)):
            raise KvSlotGuardError(KV_SLOT_PATH_FORBIDDEN, f"unsafe slot write target: {exc}") from exc
        raise
    safe_meta = {
        redact_slot_text(str(k)): ("[REDACTED]" if _SECRET_NAME_RE.search(str(k)) else redact_slot_text(str(v)))
        for k, v in (metadata or {}).items()
    }
    return {
        "path": str(target),
        "bytes_written": len(data),
        "sha256": hashlib.sha256(data).hexdigest(),
        "mode": "0600",
        "metadata": safe_meta,
    }
