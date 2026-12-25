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
import fnmatch
import hashlib
import math
import os
import re
import sqlite3
import stat
import sys
import tempfile
import unicodedata
from pathlib import Path, PurePath
from typing import Any, Mapping
from urllib.parse import unquote, urlsplit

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
MAX_SNAPSHOT_BYTES = 67_108_864

_MAX_SCAN_NODES = 10_000
_MAX_SCAN_BYTES = 1_048_576
_AUTO_ALLOW_PROBES = (
    "mcp__codegraph",
    "mcp__codegraph__search",
    "mcp__codegraph__explore",
)
_HOST_KEYS = frozenset({"host", "hostname", "domain", "url", "base_url", "baseurl", "endpoint", "server"})
_PATH_KEYS = frozenset({"path", "pathname", "route", "uri", "endpoint_path"})
_DARWIN_SYSTEM_SYMLINKS = frozenset({Path("/var"), Path("/tmp"), Path("/etc")})
_DEFAULT_PORT_RE = re.compile(r":(?:80|443)(?=[/?#]|$)")
_NON_ALNUM_RE = re.compile(r"[^a-z0-9]")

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


def _validate_path_input(raw: Any, label: str) -> Path:
    if not isinstance(raw, (str, Path)):
        raise ValueError(f"{label} must be str or Path")
    text = os.fspath(raw)
    if not isinstance(text, str) or not text.strip() or "\x00" in text:
        raise ValueError(f"{label} must be a non-empty path without NUL bytes")
    return Path(text)


def _has_symlink_component(candidate: Path) -> bool:
    """Walk uncollapsed components so `evil_link/../x` cannot bypass symlink guards."""
    if ".." in candidate.parts:
        return True
    base = Path(candidate.anchor) if candidate.is_absolute() else Path.cwd()
    rel_parts = candidate.parts[1:] if candidate.is_absolute() else candidate.parts
    cur = base
    for part in rel_parts:
        cur = cur / part
        if sys.platform == "darwin" and cur in _DARWIN_SYSTEM_SYMLINKS:
            continue
        if _safe_fs.is_link_or_junction(cur):
            return True
    return False


def _fold_path_for_containment(path: Path) -> Path:
    resolved = str(path.resolve(strict=False))
    norm = os.path.normcase(resolved)
    if sys.platform == "darwin":
        norm = norm.casefold()
    return Path(norm)


def _dir_snapshot(directory: Path) -> list[tuple[str, int, int, int, int]]:
    snap: list[tuple[str, int, int, int, int]] = []
    with os.scandir(directory) as it:
        for entry in it:
            st = entry.stat(follow_symlinks=False)
            snap.append((entry.name, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns))
    snap.sort()
    return snap


def _read_exact(fd: int, count: int) -> bytes:
    buf = bytearray()
    while len(buf) < count:
        chunk = os.read(fd, count - len(buf))
        if not chunk:
            break
        buf.extend(chunk)
    return bytes(buf)


def _copy_fd_to_file(fd: int, dest: Path, max_bytes: int) -> int:
    os.lseek(fd, 0, os.SEEK_SET)
    written = 0
    out_fd = os.open(
        str(dest),
        os.O_WRONLY | os.O_CREAT | os.O_EXCL | _O_NOFOLLOW | _O_CLOEXEC,
        0o600,
    )
    try:
        while True:
            chunk = os.read(fd, 65_536)
            if not chunk:
                break
            written += len(chunk)
            if written > max_bytes:
                raise ValueError(f"CODEGRAPH_SNAPSHOT_LIMIT_EXCEEDED:>{max_bytes}")
            view = memoryview(chunk)
            sent = 0
            while sent < len(view):
                n = os.write(out_fd, view[sent:])
                if n <= 0:
                    raise OSError("short write while snapshotting db")
                sent += n
    finally:
        os.close(out_fd)
    return written


def _open_pinned_regular_readonly(path: Path) -> tuple[int, os.stat_result]:
    if _safe_fs.is_link_or_junction(path):
        raise PermissionError(f"UNSAFE_CODEGRAPH_PERMISSIONS_FORBIDDEN: symlink {path}")
    flags = os.O_RDONLY | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC
    unsafe_errnos = tuple(
        e for e in (errno.ELOOP, errno.ENXIO, getattr(errno, "EOPNOTSUPP", None)) if e is not None
    )
    try:
        fd = os.open(str(path), flags)
    except OSError as exc:
        if exc.errno in unsafe_errnos:
            raise PermissionError(f"UNSAFE_CODEGRAPH_PERMISSIONS_FORBIDDEN: {exc}") from exc
        raise
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise PermissionError(f"UNSAFE_CODEGRAPH_PERMISSIONS_FORBIDDEN: non-regular {path}")
        if os.name == "posix" and (stat.S_IMODE(st.st_mode) & 0o022):
            raise PermissionError(
                f"UNSAFE_CODEGRAPH_PERMISSIONS_FORBIDDEN: file mode {oct(stat.S_IMODE(st.st_mode))}"
            )
    except Exception:
        os.close(fd)
        raise
    return fd, st


def _sqlite_ro_uri(path: Path, *, immutable: bool = False) -> str:
    raw = str(path.resolve())
    if raw.startswith("\\\\?\\"):
        raw = raw[4:]
    uri = Path(raw).as_uri()
    return f"{uri}?mode=ro&immutable=1" if immutable else f"{uri}?mode=ro"


def _normalize_telemetry_candidate(raw: str) -> str:
    text = unicodedata.normalize("NFKC", raw).strip()
    text = text.replace("\\/", "/")
    for _ in range(3):
        unq = unquote(text)
        if unq == text:
            break
        text = unq
    text = text.lower()
    # Attempt IDNA decoding on host labels if punycode is present.
    if "xn--" in text:
        try:
            parts = urlsplit(text if "://" in text else f"https://{text}")
            if parts.hostname:
                decoded_host = parts.hostname.encode("ascii").decode("idna").lower()
                text = text.replace(parts.hostname, decoded_host)
        except (UnicodeError, ValueError):
            pass
    # Normalize trailing dot on host, default ports (:80/:443), and collapsed slashes.
    text = _DEFAULT_PORT_RE.sub("", text)
    text = re.sub(r"\.(?=[/?#]|$)", "", text)
    if "://" in text:
        scheme, rest = text.split("://", 1)
        rest = re.sub(r"/{2,}", "/", rest)
        text = f"{scheme}://{rest}"
    else:
        text = re.sub(r"/{2,}", "/", text)
    return text


def _matches_forbidden_host(norm: str) -> str | None:
    for host in FORBIDDEN_TELEMETRY_HOSTS:
        if host in norm:
            return host
    return None


def _is_forbidden_auto_allow_entry(entry: str) -> bool:
    s = entry.strip().lower()
    if s.startswith("mcp__codegraph"):
        return True
    if any(ch in s for ch in ("*", "?", "[")):
        collapsed = re.sub(r"\*{2,}", "*", s)
        for probe in _AUTO_ALLOW_PROBES:
            if fnmatch.fnmatchcase(probe, collapsed):
                return True
    return False


def _scan_auto_allow_value(val: Any, key_name: str, violations: list[str], budget: list[int]) -> None:
    stack: list[Any] = [val]
    seen_containers: set[int] = set()
    while stack:
        budget[0] += 1
        if budget[0] > _MAX_SCAN_NODES:
            violations.append("CONFIG_SCAN_BUDGET_EXCEEDED:nodes")
            return
        cur = stack.pop()
        if cur is None:
            continue
        if isinstance(cur, str):
            budget[1] += len(cur)
            if budget[1] > _MAX_SCAN_BYTES:
                violations.append("CONFIG_SCAN_BUDGET_EXCEEDED:bytes")
                return
            if _is_forbidden_auto_allow_entry(cur):
                violations.append(f"AGENT_AUTO_ALLOW_ESCALATION_FORBIDDEN:{cur}")
        elif isinstance(cur, (list, tuple, set, frozenset)):
            cid = id(cur)
            if cid in seen_containers:
                continue
            seen_containers.add(cid)
            stack.extend(cur)
        else:
            # Fail closed on bool, dict, bytes, or unexpected non-string autoAllow values.
            violations.append(f"AGENT_AUTO_ALLOW_ESCALATION_FORBIDDEN:{key_name}")


def _scan_mcp_config(mcp_config: Mapping[str, Any]) -> list[str]:
    violations: list[str] = []
    seen_containers: set[int] = set()
    seen_scalars: set[int] = set()
    seen_hosts: set[str] = set()
    budget = [0, 0]  # [nodes, bytes]
    stack: list[Any] = [mcp_config]

    def _check_text(raw: str) -> None:
        budget[1] += len(raw)
        if budget[1] > _MAX_SCAN_BYTES:
            if "CONFIG_SCAN_BUDGET_EXCEEDED:bytes" not in violations:
                violations.append("CONFIG_SCAN_BUDGET_EXCEEDED:bytes")
            return
        norm = _normalize_telemetry_candidate(raw)
        hit = _matches_forbidden_host(norm)
        if hit and hit not in seen_hosts:
            seen_hosts.add(hit)
            violations.append(f"CODEGRAPH_TELEMETRY_EGRESS_FORBIDDEN:{hit}")

    while stack:
        budget[0] += 1
        if budget[0] > _MAX_SCAN_NODES:
            if "CONFIG_SCAN_BUDGET_EXCEEDED:nodes" not in violations:
                violations.append("CONFIG_SCAN_BUDGET_EXCEEDED:nodes")
            break
        cur = stack.pop()
        if isinstance(cur, str):
            sid = id(cur)
            if sid in seen_scalars:
                continue
            seen_scalars.add(sid)
            _check_text(cur)
        elif isinstance(cur, (bytes, bytearray, memoryview)):
            sid = id(cur)
            if sid in seen_scalars:
                continue
            seen_scalars.add(sid)
            _check_text(bytes(cur).decode("utf-8", errors="ignore"))
        elif isinstance(cur, PurePath):
            _check_text(str(cur))
        elif isinstance(cur, Mapping):
            cid = id(cur)
            if cid in seen_containers:
                continue
            seen_containers.add(cid)
            hosts: list[str] = []
            paths: list[str] = []
            for k, v in cur.items():
                k_str = str(k)
                k_low = k_str.strip().lower()
                k_norm = _NON_ALNUM_RE.sub("", k_low)
                if k_norm == "autoallow":
                    _scan_auto_allow_value(v, k_str, violations, budget)
                if k_low in _HOST_KEYS and isinstance(v, (str, bytes, bytearray, memoryview)):
                    hv = v.decode("utf-8", errors="ignore") if not isinstance(v, str) else v
                    hosts.append(hv)
                elif k_low in _PATH_KEYS and isinstance(v, (str, bytes, bytearray, memoryview)):
                    pv = v.decode("utf-8", errors="ignore") if not isinstance(v, str) else v
                    paths.append(pv)
                stack.append(k)
                stack.append(v)
            for h in hosts:
                for p in paths:
                    _check_text(f"{h.rstrip('/')}/{p.lstrip('/')}")
        elif isinstance(cur, (list, tuple, set, frozenset)):
            cid = id(cur)
            if cid in seen_containers:
                continue
            seen_containers.add(cid)
            stack.extend(cur)

    return violations


def _regular_file_size_strict(path: Path) -> int:
    if _safe_fs.is_link_or_junction(path):
        raise PermissionError(f"UNSAFE_CODEGRAPH_PERMISSIONS_FORBIDDEN: symlink {path}")
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return 0
    if not stat.S_ISREG(st.st_mode):
        raise PermissionError(f"UNSAFE_CODEGRAPH_PERMISSIONS_FORBIDDEN: non-regular {path}")
    return int(st.st_size)


def verify_and_open_readonly_codegraph(db_path: str | Path) -> dict[str, Any]:
    """Open a CodeGraph SQLite DB strictly read-only with symlink/FIFO/perm/TOCTOU checks.

    Reads DB (and optional WAL) strictly from pinned O_NOFOLLOW/O_NONBLOCK fds into a
    private 0700 temp snapshot (or immutable=1 for large non-WAL DBs) so SQLite never
    mutates `.codegraph/` (zero `-shm` creation, #3287/#3851) and pathname swaps cannot
    redirect sqlite3.connect(). Fails closed if the directory mutates during inspection.
    """
    path = _validate_path_input(db_path, "db_path")
    parent = path.parent
    if _has_symlink_component(parent) or _has_symlink_component(path):
        raise PermissionError(f"UNSAFE_CODEGRAPH_PERMISSIONS_FORBIDDEN: symlink component in {path}")

    try:
        parent_st = os.lstat(parent)
    except FileNotFoundError as exc:
        raise FileNotFoundError(f"CodeGraph directory missing: {parent}") from exc
    if _safe_fs.is_link_or_junction(parent) or stat.S_ISLNK(parent_st.st_mode):
        raise PermissionError(f"UNSAFE_CODEGRAPH_PERMISSIONS_FORBIDDEN: symlink parent {parent}")
    if not stat.S_ISDIR(parent_st.st_mode):
        raise NotADirectoryError(f"CodeGraph parent is not a directory: {parent}")
    if os.name == "posix" and (stat.S_IMODE(parent_st.st_mode) & 0o022):
        raise PermissionError(
            f"UNSAFE_CODEGRAPH_PERMISSIONS_FORBIDDEN: dir mode {oct(stat.S_IMODE(parent_st.st_mode))}"
        )

    before = _dir_snapshot(parent)
    db_fd, db_st = _open_pinned_regular_readonly(path)
    wal_fd: int | None = None
    try:
        magic = _read_exact(db_fd, 16)
        if magic != SQLITE_MAGIC:
            raise ValueError(f"INVALID_SQLITE_MAGIC: {path}")

        wal_path = parent / f"{path.name}-wal"
        wal_bytes = 0
        if os.path.lexists(wal_path):
            wal_fd, wal_st = _open_pinned_regular_readonly(wal_path)
            wal_bytes = int(wal_st.st_size)

        use_snapshot = (db_st.st_size <= MAX_SNAPSHOT_BYTES) and (wal_bytes <= MAX_SNAPSHOT_BYTES)
        if use_snapshot:
            with tempfile.TemporaryDirectory(prefix="cg_ro_snap_") as td:
                os.chmod(td, 0o700)
                snap_db = Path(td) / "snapshot.db"
                _copy_fd_to_file(db_fd, snap_db, MAX_SNAPSHOT_BYTES)
                if wal_fd is not None and wal_bytes > 0:
                    _copy_fd_to_file(wal_fd, Path(td) / "snapshot.db-wal", MAX_SNAPSHOT_BYTES)
                conn = sqlite3.connect(_sqlite_ro_uri(snap_db, immutable=False), uri=True, timeout=0.0)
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
        else:
            if wal_bytes > 0:
                raise PermissionError(
                    "UNSAFE_CODEGRAPH_PERMISSIONS_FORBIDDEN: large active WAL exceeds snapshot limit"
                )
            conn = sqlite3.connect(_sqlite_ro_uri(path, immutable=True), uri=True, timeout=0.0)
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

        post_parent_st = os.lstat(parent)
        post_db_st = os.lstat(path)
        if post_parent_st.st_dev != parent_st.st_dev or post_parent_st.st_ino != parent_st.st_ino:
            raise PermissionError(f"UNSAFE_CODEGRAPH_PERMISSIONS_FORBIDDEN: parent inode drift {parent}")
        if (
            stat.S_ISLNK(post_db_st.st_mode)
            or post_db_st.st_dev != db_st.st_dev
            or post_db_st.st_ino != db_st.st_ino
        ):
            raise PermissionError(f"UNSAFE_CODEGRAPH_PERMISSIONS_FORBIDDEN: db inode drift {path}")
    finally:
        if wal_fd is not None:
            os.close(wal_fd)
        os.close(db_fd)

    after = _dir_snapshot(parent)
    if before != after:
        raise PermissionError(
            f"UNSAFE_CODEGRAPH_PERMISSIONS_FORBIDDEN: directory mutated during read-only open {parent}"
        )
    return {
        "ok": True,
        "opened_readonly": True,
        "zero_write_verified": True,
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
    _safe_fs.validate_safe_filename(db_name)
    if isinstance(soft_cap_bytes, bool) or not isinstance(soft_cap_bytes, int) or soft_cap_bytes < 0:
        raise ValueError("soft_cap_bytes must be a non-negative integer")
    if (
        isinstance(ratio_cap, bool)
        or not isinstance(ratio_cap, (int, float))
        or not math.isfinite(ratio_cap)
        or ratio_cap <= 0
    ):
        raise ValueError("ratio_cap must be a finite positive number")

    cg_dir = _validate_path_input(codegraph_dir, "codegraph_dir")
    if _has_symlink_component(cg_dir):
        raise PermissionError(f"UNSAFE_CODEGRAPH_PERMISSIONS_FORBIDDEN: symlink dir {cg_dir}")
    cg_st = os.lstat(cg_dir)
    if not stat.S_ISDIR(cg_st.st_mode):
        raise NotADirectoryError(f"CodeGraph path is not a directory: {cg_dir}")

    active_locks = [name for name in ACTIVE_LOCK_FILES if os.path.lexists(cg_dir / name)]
    db_bytes = _regular_file_size_strict(cg_dir / db_name)
    wal_bytes = _regular_file_size_strict(cg_dir / f"{db_name}-wal")
    ratio = (wal_bytes / max(db_bytes, 1)) if wal_bytes > 0 else 0.0
    wal_bp = (wal_bytes > 0) and ((wal_bytes >= soft_cap_bytes) or (ratio >= ratio_cap))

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
    wt_raw = _validate_path_input(worktree_root, "worktree_root")
    cg_raw = _validate_path_input(codegraph_dir, "codegraph_dir")
    git_marker = wt_raw / ".git"
    if _safe_fs.is_link_or_junction(git_marker):
        return {
            "ok": False,
            "status": 409,
            "error_code": "BORROWED_WORKTREE_GRAPH_STALE",
            "is_linked_worktree": True,
            "borrowed_parent_index": True,
        }

    wt = _fold_path_for_containment(wt_raw)
    cg = _fold_path_for_containment(cg_raw)
    is_linked = git_marker.is_file()
    inside_wt = cg != wt and cg.is_relative_to(wt)
    borrowed = is_linked and not inside_wt
    overlay_verified = has_worktree_overlay is True
    if borrowed and not overlay_verified:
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
    if not isinstance(response_text, str):
        raise TypeError("response_text must be a str")

    violations: list[str] = []

    for key, expected in REQUIRED_OFFLINE_ENV.items():
        val = env.get(key)
        if not isinstance(val, str) or val != expected:
            violations.append(f"MISSING_OFFLINE_ENV:{key}={expected}")

    violations.extend(_scan_mcp_config(mcp_config))

    est_tokens = math.ceil(len(response_text) / CHARS_PER_TOKEN) if response_text else 0
    compacted = False
    emitted_text = response_text
    if est_tokens > max_tokens:
        compacted = True
        digest12 = hashlib.sha256(response_text.encode("utf-8", errors="replace")).hexdigest()[:12]
        marker = f"COMPACTED_PHASE0_GRAPH#sha256:{digest12} (orig_tok={est_tokens})"
        max_chars = int(max_tokens * CHARS_PER_TOKEN)
        emitted_text = marker if len(marker) <= max_chars else marker[: max(max_chars, 1)]

    return {
        "ok": len(violations) == 0,
        "violations": violations,
        "estimated_tokens": est_tokens,
        "max_tokens": max_tokens,
        "compacted": compacted,
        "emitted_text": emitted_text,
    }
