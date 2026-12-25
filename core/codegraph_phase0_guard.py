# SPDX-License-Identifier: Apache-2.0
"""Phase-0 CodeGraph v1.6.7 safety guard for ChaosControl (Wave CGR, CGR-CTL-E1).

Clean-room Python stdlib implementation (0 copied source lines from
colbymchenry/codegraph, MIT, Copyright (c) 2026 Colby Mchenry); reuses
core.safe_fs and core.graph_revision. Enforces MAX_APPROVALS = 1,
MID_RUN_APPROVALS_ALLOWED = 0, POST_RUN_APPROVALS_ALLOWED = 0, zero
interactive input(), and zero PII.
"""
from __future__ import annotations

import errno
import hashlib
import math
import os
import sqlite3
import stat
from pathlib import Path
from typing import Any, Mapping

from core import graph_revision as _graph_revision
from core import safe_fs as _safe_fs

MAX_APPROVALS = 1
MID_RUN_APPROVALS_ALLOWED = 0
POST_RUN_APPROVALS_ALLOWED = 0

CHARS_PER_TOKEN = 2.25
DEFAULT_PHASE0_MAX_TOKENS = 2200
DEFAULT_WAL_SOFT_CAP_BYTES = 67_108_864
DEFAULT_WAL_RATIO_CAP = 0.25
SQLITE_MAGIC = b"SQLite format 3\x00"
ACTIVE_LOCK_FILES = ("writer.pid", "rebuild.pid", "index.lock")

_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_NONBLOCK = getattr(os, "O_NONBLOCK", 0)
_O_CLOEXEC = getattr(os, "O_CLOEXEC", 0)

FORBIDDEN_TELEMETRY_HOSTS = (
    "telemetry.getcodegraph.com",
    "getcodegraph.com/api/waitlist",
)
REQUIRED_OFFLINE_ENV: dict[str, str] = {
    "DO_NOT_TRACK": "1",
    "CODEGRAPH_TELEMETRY": "0",
    "CODEGRAPH_NO_UPDATE_CHECK": "1",
}


def _dir_snapshot(directory: Path) -> list[tuple[str, int, int]]:
    snap: list[tuple[str, int, int]] = []
    with os.scandir(directory) as it:
        for entry in it:
            st = entry.stat(follow_symlinks=False)
            snap.append((entry.name, st.st_size, st.st_mtime_ns))
    snap.sort()
    return snap


def _regular_file_size(path: Path) -> int:
    try:
        st = os.lstat(path)
    except OSError:
        return 0
    if not stat.S_ISREG(st.st_mode):
        return 0
    return int(st.st_size)


def _iter_strings(obj: Any) -> list[str]:
    out: list[str] = []
    stack: list[Any] = [obj]
    seen: set[int] = set()
    while stack:
        cur = stack.pop()
        if isinstance(cur, str):
            out.append(cur)
        elif isinstance(cur, bytes):
            out.append(cur.decode("utf-8", errors="ignore"))
        elif isinstance(cur, Mapping):
            oid = id(cur)
            if oid in seen:
                continue
            seen.add(oid)
            for k, v in cur.items():
                stack.append(k)
                stack.append(v)
        elif isinstance(cur, (list, tuple, set, frozenset)):
            oid = id(cur)
            if oid in seen:
                continue
            seen.add(oid)
            stack.extend(cur)
    return out


def verify_and_open_readonly_codegraph(db_path: str | Path) -> dict[str, Any]:
    """Open a CodeGraph SQLite DB strictly read-only with symlink/FIFO/perm checks.

    Blocks #3309 FIFO hangs, #3417/#3418 group/world-writable DB/dir permissions,
    and asserts zero directory mutation (#3287/#3851).
    """
    path = Path(db_path)
    parent = path.parent
    try:
        parent_st = os.lstat(parent)
    except FileNotFoundError as exc:
        raise FileNotFoundError(f"CodeGraph directory missing: {parent}") from exc
    if _safe_fs.is_link_or_junction(parent) or stat.S_ISLNK(parent_st.st_mode):
        raise PermissionError(f"UNSAFE_CODEGRAPH_PERMISSIONS_FORBIDDEN: symlink parent {parent}")
    if not stat.S_ISDIR(parent_st.st_mode):
        raise NotADirectoryError(f"CodeGraph parent is not a directory: {parent}")
    parent_mode = stat.S_IMODE(parent_st.st_mode)
    if os.name == "posix" and (parent_mode & 0o022):
        raise PermissionError(
            f"UNSAFE_CODEGRAPH_PERMISSIONS_FORBIDDEN: dir mode {oct(parent_mode)}"
        )

    if _safe_fs.is_link_or_junction(path):
        raise PermissionError(f"UNSAFE_CODEGRAPH_PERMISSIONS_FORBIDDEN: symlink db {path}")

    before = _dir_snapshot(parent)
    flags = os.O_RDONLY | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC
    try:
        fd = os.open(str(path), flags)
    except OSError as exc:
        if exc.errno in (errno.ELOOP, errno.ENXIO):
            raise PermissionError(f"UNSAFE_CODEGRAPH_PERMISSIONS_FORBIDDEN: {exc}") from exc
        raise
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise PermissionError(f"UNSAFE_CODEGRAPH_PERMISSIONS_FORBIDDEN: non-regular {path}")
        db_mode = stat.S_IMODE(st.st_mode)
        if os.name == "posix" and (db_mode & 0o022):
            raise PermissionError(
                f"UNSAFE_CODEGRAPH_PERMISSIONS_FORBIDDEN: db mode {oct(db_mode)}"
            )
        magic = os.read(fd, 16)
        if magic != SQLITE_MAGIC:
            raise ValueError(f"INVALID_SQLITE_MAGIC: {path}")

        resolved_target = parent.resolve() / path.name
        if path.resolve() != resolved_target:
            raise PermissionError(f"UNSAFE_CODEGRAPH_PERMISSIONS_FORBIDDEN: symlink drift {path}")
        pre_st = os.lstat(path)
        if (
            stat.S_ISLNK(pre_st.st_mode)
            or pre_st.st_dev != st.st_dev
            or pre_st.st_ino != st.st_ino
        ):
            raise PermissionError(f"UNSAFE_CODEGRAPH_PERMISSIONS_FORBIDDEN: inode drift {path}")

        conn = sqlite3.connect(f"{resolved_target.as_uri()}?mode=ro", uri=True, timeout=0.0)
        try:
            conn.execute("PRAGMA query_only=ON")
            qo = conn.execute("PRAGMA query_only").fetchone()
            if not qo or int(qo[0]) != 1:
                raise PermissionError("UNSAFE_CODEGRAPH_PERMISSIONS_FORBIDDEN: query_only not active")
            tables = [
                r[0]
                for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name")
            ]
        finally:
            conn.close()

        post_st = os.lstat(path)
        if (
            stat.S_ISLNK(post_st.st_mode)
            or post_st.st_dev != st.st_dev
            or post_st.st_ino != st.st_ino
        ):
            raise PermissionError(f"UNSAFE_CODEGRAPH_PERMISSIONS_FORBIDDEN: post-open inode drift {path}")
    finally:
        os.close(fd)

    after = _dir_snapshot(parent)
    return {
        "ok": True,
        "opened_readonly": True,
        "zero_write_verified": before == after,
        "tables": tables,
    }


def evaluate_step_aside_and_wal_health(
    codegraph_dir: str | Path,
    *,
    db_name: str = "graph.db",
    soft_cap_bytes: int = DEFAULT_WAL_SOFT_CAP_BYTES,
    ratio_cap: float = DEFAULT_WAL_RATIO_CAP,
) -> dict[str, Any]:
    """Non-blocking inspection of writer.pid/rebuild.pid/index.lock (#1740) and .db-wal ratio (#1231)."""
    if not isinstance(db_name, str) or not db_name or db_name in (".", "..") or "/" in db_name or "\\" in db_name:
        raise ValueError(f"Invalid db_name: {db_name!r}")
    if isinstance(soft_cap_bytes, bool) or soft_cap_bytes < 0:
        raise ValueError("soft_cap_bytes must be a non-negative integer")
    if isinstance(ratio_cap, bool) or not math.isfinite(ratio_cap) or ratio_cap <= 0:
        raise ValueError("ratio_cap must be a finite positive float")

    cg_dir = Path(codegraph_dir)
    if _safe_fs.is_link_or_junction(cg_dir):
        raise PermissionError(f"UNSAFE_CODEGRAPH_PERMISSIONS_FORBIDDEN: symlink dir {cg_dir}")

    active_locks = [name for name in ACTIVE_LOCK_FILES if os.path.lexists(cg_dir / name)]
    db_bytes = _regular_file_size(cg_dir / db_name)
    wal_bytes = _regular_file_size(cg_dir / f"{db_name}-wal")
    ratio = (wal_bytes / max(db_bytes, 1)) if wal_bytes > 0 else 0.0
    wal_bp = (wal_bytes >= soft_cap_bytes) or (wal_bytes > 0 and ratio >= ratio_cap)

    return {
        "mode": "STEP_ASIDE_READONLY_SNAPSHOT" if active_locks else "READY_READONLY",
        "active_locks": active_locks,
        "db_bytes": db_bytes,
        "wal_bytes": wal_bytes,
        "wal_ratio": round(ratio, 4),
        "wal_backpressure_active": wal_bp,
        "non_blocking": True,
    }


def fence_borrowed_worktree_graph(
    worktree_root: str | Path,
    codegraph_dir: str | Path,
    *,
    has_worktree_overlay: bool = False,
) -> dict[str, Any]:
    """Return 409 BORROWED_WORKTREE_GRAPH_STALE if a linked worktree lacks its own overlay."""
    wt = Path(worktree_root).resolve()
    cg = Path(codegraph_dir).resolve()
    git_marker = wt / ".git"
    is_linked = git_marker.is_file() and not _safe_fs.is_link_or_junction(git_marker)
    borrowed = is_linked and not cg.is_relative_to(wt)
    if borrowed and not has_worktree_overlay:
        return {
            "ok": False,
            "status": 409,
            "error_code": "BORROWED_WORKTREE_GRAPH_STALE",
            "is_linked_worktree": True,
            "borrowed_parent_index": True,
        }
    return {
        "ok": True,
        "status": 200,
        "error_code": None,
        "is_linked_worktree": is_linked,
        "borrowed_parent_index": borrowed,
    }


def fence_codegraph_revision_and_scene(
    *,
    expected_graph_revision: str,
    live_graph_revision: str,
    expected_scene_revision: int,
    live_scene_revision: int,
) -> dict[str, Any]:
    """Delegate monotonic graph/scene watermark fencing to core.graph_revision."""
    return _graph_revision.fence_graph_and_scene(
        expected_graph_revision=expected_graph_revision,
        live_graph_revision=live_graph_revision,
        expected_scene_revision=expected_scene_revision,
        live_scene_revision=live_scene_revision,
    )


def enforce_phase0_codegraph_policy(
    env: Mapping[str, str],
    mcp_config: Mapping[str, Any],
    response_text: str,
    *,
    max_tokens: int = DEFAULT_PHASE0_MAX_TOKENS,
) -> dict[str, Any]:
    """Enforce offline telemetry env, autoAllow denial, and 2.25-char/tok Phase-0 ceiling."""
    if isinstance(max_tokens, bool) or not isinstance(max_tokens, int) or max_tokens < 1:
        raise ValueError("max_tokens must be a positive integer")

    violations: list[str] = []

    for key, expected in REQUIRED_OFFLINE_ENV.items():
        if str(env.get(key, "")) != expected:
            violations.append(f"MISSING_OFFLINE_ENV:{key}={expected}")

    cfg_blob = "\n".join(_iter_strings(mcp_config)).lower()
    for host in FORBIDDEN_TELEMETRY_HOSTS:
        if host in cfg_blob:
            violations.append(f"CODEGRAPH_TELEMETRY_EGRESS_FORBIDDEN:{host}")

    for aa_key in ("autoAllow", "auto_allow"):
        if aa_key not in mcp_config:
            continue
        auto_allow = mcp_config.get(aa_key)
        entries: list[str]
        if isinstance(auto_allow, str):
            entries = [auto_allow]
        elif isinstance(auto_allow, (list, tuple, set, frozenset)):
            entries = [str(e) for e in auto_allow]
        elif auto_allow is None:
            entries = []
        else:
            violations.append(f"AGENT_AUTO_ALLOW_ESCALATION_FORBIDDEN:{aa_key}")
            continue
        for entry in entries:
            s = entry.strip().lower()
            if s.startswith("mcp__codegraph") or s in ("*", "mcp__*"):
                violations.append(f"AGENT_AUTO_ALLOW_ESCALATION_FORBIDDEN:{entry}")

    est_tokens = math.ceil(len(response_text) / CHARS_PER_TOKEN) if response_text else 0
    compacted = False
    emitted_text = response_text
    if est_tokens > max_tokens:
        compacted = True
        digest12 = hashlib.sha256(response_text.encode("utf-8", errors="replace")).hexdigest()[:12]
        emitted_text = f"COMPACTED_PHASE0_GRAPH#sha256:{digest12} (orig_tok={est_tokens})"

    return {
        "ok": len(violations) == 0,
        "violations": violations,
        "estimated_tokens": est_tokens,
        "max_tokens": max_tokens,
        "compacted": compacted,
        "emitted_text": emitted_text,
    }
