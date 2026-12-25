"""Lock-safe 0600 exploratory anti-repeat seed guard & ADR-005 Two-Gate contract.

Clean-room replacement for antialgorithm/scripts/history.py fixing all 3 flaws:
  1. Default-umask temp writes -> core.safe_fs.atomic_write_regular_file(mode=0o600).
  2. Lockless read() + stale-mtime lockfile race -> kernel fcntl.flock(LOCK_EX) on
     POSIX / msvcrt.locking(LK_NBLCK) retry loop on Windows spanning the ENTIRE
     read-avoid-append-rename critical section.
  3. Silent corrupt-line swallowing -> fail-visible quarantine counter + sibling log.

Also collapses multi-turn thin-prompt clarification into ADR-005 Two-Gate UX
(Gate 1: at most 1 optional high-cost scope confirmation; Gate 2: MAX_APPROVALS = 1
sealed CampaignApprovalLease with 0 mid-run or post-run prompts).
"""

from __future__ import annotations

import contextlib
import errno
import hashlib
import hmac
import json
import os
import re
import secrets
import stat
import time
from dataclasses import dataclass, field
from pathlib import Path
import sys
from typing import Iterator, Sequence

from core.safe_fs import (
    atomic_write_regular_file,
    is_link_or_junction,
    read_regular_file,
    validate_safe_filename,
)

try:
    import fcntl
except ImportError:  # pragma: no cover - Windows fallback
    fcntl = None  # type: ignore[assignment]

try:
    import msvcrt
except ImportError:  # pragma: no cover - POSIX
    msvcrt = None  # type: ignore[assignment]

MAX_APPROVALS = 1
MID_RUN_APPROVALS_ALLOWED = 0
POST_RUN_APPROVALS_ALLOWED = 0
MID_RUN_APPROVAL_POLICY = "FORBIDDEN"
POST_RUN_APPROVAL_POLICY = "FORBIDDEN"
MAX_GATE1_QUESTIONS = 1
DEFAULT_HISTORY_LIMIT = 300
DEFAULT_MAX_FILE_BYTES = 1024 * 1024  # 1 MiB
_MIN_MAX_FILE_BYTES = 1024

_SHA256_HEX_RE = re.compile(r"^[0-9a-fA-F]{64}\Z")
_DARWIN_SYSTEM_SYMLINKS = frozenset({Path("/var"), Path("/tmp"), Path("/etc")})
_WIN_LOCK_RETRY_ERRNOS = frozenset(
    e
    for e in (
        errno.EACCES,
        errno.EAGAIN,
        getattr(errno, "EDEADLK", None),
        getattr(errno, "EDEADLOCK", None),
    )
    if e is not None
)
_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_NONBLOCK = getattr(os, "O_NONBLOCK", 0)
_O_CLOEXEC = getattr(os, "O_CLOEXEC", 0)
_O_BINARY = getattr(os, "O_BINARY", 0)


@dataclass(frozen=True)
class DrawResult:
    domain: str
    axis: str
    value: str
    nonce: str
    exhausted_cycle: bool
    corrupt_lines_quarantined: int


@dataclass(frozen=True)
class CampaignApprovalLease:
    """Sealed ADR-005 Gate 2 approval lease binding exploratory generation parameters."""

    goal: str
    domain: str
    axes: tuple[str, ...]
    avoid_list: tuple[str, ...]
    seed_commitment: str
    approvals_used: int
    mid_run_prompts: int
    digest_sha256: str

    def verify(self) -> bool:
        if (
            type(self.approvals_used) is not int
            or self.approvals_used != MAX_APPROVALS
            or type(self.mid_run_prompts) is not int
            or self.mid_run_prompts != MID_RUN_APPROVALS_ALLOWED
            or not isinstance(self.goal, str)
            or not self.goal.strip()
            or not isinstance(self.domain, str)
            or not self.domain.strip()
            or not isinstance(self.axes, tuple)
            or not self.axes
            or not all(isinstance(a, str) and bool(a.strip()) for a in self.axes)
            or not isinstance(self.avoid_list, tuple)
            or not all(isinstance(a, str) for a in self.avoid_list)
            or not isinstance(self.seed_commitment, str)
            or not _SHA256_HEX_RE.fullmatch(self.seed_commitment)
            or not isinstance(self.digest_sha256, str)
            or not _SHA256_HEX_RE.fullmatch(self.digest_sha256)
        ):
            return False
        expected = _compute_lease_digest(
            self.goal,
            self.domain,
            self.axes,
            self.avoid_list,
            self.seed_commitment,
            self.approvals_used,
            self.mid_run_prompts,
        )
        return hmac.compare_digest(expected, self.digest_sha256.lower())


@dataclass(frozen=True)
class TwoGatePlan:
    gate1_question: str | None
    gate2_lease: CampaignApprovalLease
    notes: list[str] = field(default_factory=list)


def _compute_lease_digest(
    goal: str,
    domain: str,
    axes: Sequence[str],
    avoid_list: Sequence[str],
    seed_commitment: str,
    approvals_used: int,
    mid_run_prompts: int,
) -> str:
    canonical = json.dumps(
        {
            "goal": goal,
            "domain": domain,
            "axes": list(axes),
            "avoid_list": list(avoid_list),
            "seed_commitment": seed_commitment,
            "approvals_used": approvals_used,
            "mid_run_prompts": mid_run_prompts,
            "post_run_prompts": POST_RUN_APPROVALS_ALLOWED,
            "mid_run_approval_policy": MID_RUN_APPROVAL_POLICY,
            "post_run_approval_policy": POST_RUN_APPROVAL_POLICY,
        },
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    ).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def evaluate_two_gate(
    *,
    goal: str,
    domain: str,
    axes: Sequence[str],
    avoid_list: Sequence[str] = (),
    high_cost_ambiguity: bool = False,
    seed_nonce: str | None = None,
) -> TwoGatePlan:
    """Build an ADR-005 Two-Gate plan with MAX_APPROVALS = 1 and 0 mid-run prompts."""
    if not isinstance(goal, str) or not goal.strip():
        raise ValueError("goal must be non-empty")
    if not isinstance(domain, str) or not domain.strip():
        raise ValueError("domain must be non-empty")
    if isinstance(axes, (str, bytes)):
        raise ValueError("axes must be a sequence of strings")
    norm_axes = tuple(a.strip() for a in axes if isinstance(a, str) and a.strip())
    if not norm_axes:
        raise ValueError("at least one axis is required")
    if isinstance(avoid_list, (str, bytes)):
        raise ValueError("avoid_list must be a sequence of strings")
    norm_avoid = tuple(sorted({x.strip() for x in avoid_list if isinstance(x, str) and x.strip()}))

    if not isinstance(high_cost_ambiguity, bool):
        raise ValueError("high_cost_ambiguity must be a bool")
    gate1_q: str | None = None
    notes: list[str] = []
    if high_cost_ambiguity:
        gate1_q = (
            f"Confirm target scope and hard constraints for {domain.strip()!r} "
            f"(axes: {', '.join(norm_axes)}) before sealing the single approval lease?"
        )
        notes.append("Gate 1 emitted 1 high-cost scope confirmation question (max=1).")
    else:
        notes.append("Gate 1 skipped (low-cost/clear scope); sealing Gate 2 directly.")

    if seed_nonce is None:
        nonce = secrets.token_hex(16)
    elif isinstance(seed_nonce, str) and seed_nonce:
        nonce = seed_nonce
    else:
        raise ValueError("seed_nonce must be a non-empty string when provided")
    commitment = hashlib.sha256(nonce.encode("utf-8")).hexdigest()
    digest = _compute_lease_digest(
        goal.strip(),
        domain.strip(),
        norm_axes,
        norm_avoid,
        commitment,
        MAX_APPROVALS,
        MID_RUN_APPROVALS_ALLOWED,
    )
    lease = CampaignApprovalLease(
        goal=goal.strip(),
        domain=domain.strip(),
        axes=norm_axes,
        avoid_list=norm_avoid,
        seed_commitment=commitment,
        approvals_used=MAX_APPROVALS,
        mid_run_prompts=MID_RUN_APPROVALS_ALLOWED,
        digest_sha256=digest,
    )
    return TwoGatePlan(gate1_question=gate1_q, gate2_lease=lease, notes=notes)


def _acquire_os_lock(fd: int, *, timeout_s: float = 30.0) -> None:
    if os.name == "nt":
        if msvcrt is None:
            raise OSError(errno.ENOLCK, "msvcrt unavailable on Windows")
        deadline = time.monotonic() + timeout_s
        while True:
            try:
                if os.fstat(fd).st_size == 0:
                    os.lseek(fd, 0, os.SEEK_SET)
                    os.write(fd, b"\x00")
                os.lseek(fd, 0, os.SEEK_SET)
                msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
                return
            except OSError as exc:
                if exc.errno not in _WIN_LOCK_RETRY_ERRNOS or time.monotonic() >= deadline:
                    raise
                time.sleep(0.02)
    else:
        if fcntl is None:
            raise OSError(errno.ENOLCK, "fcntl unavailable on POSIX")
        fcntl.flock(fd, fcntl.LOCK_EX)


def _release_os_lock(fd: int) -> None:
    if os.name == "nt":
        if msvcrt is not None:
            os.lseek(fd, 0, os.SEEK_SET)
            msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
    elif fcntl is not None:
        fcntl.flock(fd, fcntl.LOCK_UN)


def _tail_jsonl_lines(data: bytes, max_bytes: int) -> bytes:
    """Trim oldest whole lines (never mid-UTF-8 code point) so payload stays <= `max_bytes`."""
    if len(data) <= max_bytes:
        return data
    lines = data.splitlines(keepends=True)
    kept: list[bytes] = []
    total = 0
    for line in reversed(lines):
        if total + len(line) > max_bytes:
            break
        kept.append(line)
        total += len(line)
    if kept:
        kept.reverse()
        return b"".join(kept)
    return data[-max_bytes:].decode("utf-8", errors="ignore").encode("utf-8")


class ExploratorySeedGuard:
    """Concurrency-safe, 0600, symlink-safe anti-repeat seed history backed by core.safe_fs."""

    def __init__(
        self,
        state_path: str | Path,
        *,
        limit: int = DEFAULT_HISTORY_LIMIT,
        max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
    ) -> None:
        if type(limit) is not int or limit < 1:
            raise ValueError("limit must be a positive integer")
        if type(max_file_bytes) is not int or max_file_bytes < _MIN_MAX_FILE_BYTES:
            raise ValueError(f"max_file_bytes must be an integer >= {_MIN_MAX_FILE_BYTES}")
        self.state_path = Path(state_path)
        self.quarantine_path = self.state_path.with_name(f"{self.state_path.name}.quarantine")
        self.lock_path = self.state_path.with_name(f"{self.state_path.name}.lock")
        validate_safe_filename(self.state_path.name)
        validate_safe_filename(self.quarantine_path.name)
        validate_safe_filename(self.lock_path.name)
        self.limit = limit
        self.max_file_bytes = max_file_bytes
        self._rng = secrets.SystemRandom()

    def _assert_safe_dir_ancestors(self, parent: Path) -> None:
        if ".." in parent.parts:
            raise OSError(errno.EINVAL, f"Parent traversal forbidden in state dir: {parent}")
        base = Path(parent.anchor) if parent.is_absolute() else Path.cwd()
        rel_parts = parent.parts[1:] if parent.is_absolute() else parent.parts
        cur = base
        for part in rel_parts:
            cur = cur / part
            if sys.platform == "darwin" and cur in _DARWIN_SYSTEM_SYMLINKS:
                continue
            if is_link_or_junction(cur):
                raise OSError(errno.ELOOP, f"Refusing symlink/junction state ancestor: {cur}")

    @contextlib.contextmanager
    def _exclusive_lock(self) -> Iterator[None]:
        parent = self.state_path.parent
        self._assert_safe_dir_ancestors(parent)
        parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        if is_link_or_junction(self.lock_path):
            raise OSError(errno.ELOOP, f"Refusing symlink/junction lock file: {self.lock_path.name}")
        flags = os.O_CREAT | os.O_RDWR | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC | _O_BINARY
        fd = os.open(self.lock_path, flags, 0o600)
        locked = False
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise OSError(errno.EINVAL, f"Refusing non-regular lock file: {self.lock_path.name}")
            if os.name == "posix":
                if hasattr(os, "geteuid") and st.st_uid != os.geteuid():
                    raise PermissionError(f"Lock file UID mismatch: {self.lock_path.name}")
                os.fchmod(fd, 0o600)
            _acquire_os_lock(fd)
            locked = True
            yield
        finally:
            try:
                if locked:
                    _release_os_lock(fd)
            finally:
                os.close(fd)

    def _read_and_quarantine_unlocked(self, *, persist_quarantine: bool) -> tuple[list[dict[str, object]], int]:
        if is_link_or_junction(self.state_path):
            raise OSError(errno.ELOOP, f"Refusing symlink/junction state file: {self.state_path.name}")
        if os.name == "posix" and hasattr(os, "geteuid") and os.path.lexists(self.state_path):
            if os.lstat(self.state_path).st_uid != os.geteuid():
                raise PermissionError(f"State file UID mismatch: {self.state_path.name}")
        raw = read_regular_file(self.state_path, limit=self.max_file_bytes)
        if raw is None:
            if os.path.lexists(self.state_path):
                raise OSError(errno.EINVAL, f"Refusing non-regular or oversized state file: {self.state_path.name}")
            return [], 0

        entries: list[dict[str, object]] = []
        corrupt_lines: list[str] = []
        for raw_line in raw.decode("utf-8", errors="replace").split("\n"):
            line = raw_line.rstrip("\r")
            if not line.strip():
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                corrupt_lines.append(line)
                continue
            if isinstance(obj, dict):
                entries.append(obj)
            else:
                corrupt_lines.append(line)

        if corrupt_lines and persist_quarantine:
            if is_link_or_junction(self.quarantine_path):
                raise OSError(errno.ELOOP, f"Refusing symlink/junction quarantine file: {self.quarantine_path.name}")
            existing_q = read_regular_file(self.quarantine_path, limit=self.max_file_bytes)
            if existing_q is None:
                if os.path.lexists(self.quarantine_path):
                    raise OSError(
                        errno.EINVAL,
                        f"Refusing non-regular or oversized quarantine file: {self.quarantine_path.name}",
                    )
                existing_q = b""
            sep = b"\n" if (existing_q and not existing_q.endswith(b"\n")) else b""
            new_q = existing_q + sep + "".join(f"{ln}\n" for ln in corrupt_lines).encode("utf-8")
            atomic_write_regular_file(
                self.quarantine_path,
                _tail_jsonl_lines(new_q, self.max_file_bytes),
                mode=0o600,
                parent_mode=0o700,
            )

        return entries, len(corrupt_lines)

    def _write_unlocked(self, entries: Sequence[dict[str, object]]) -> None:
        trimmed = list(entries)[-self.limit :]
        payload = "".join(json.dumps(e, sort_keys=True, ensure_ascii=True) + "\n" for e in trimmed).encode("utf-8")
        if len(payload) > self.max_file_bytes:
            payload = _tail_jsonl_lines(payload, self.max_file_bytes)
        atomic_write_regular_file(self.state_path, payload, mode=0o600, parent_mode=0o700)

    def load_entries(self, *, domain: str | None = None) -> tuple[list[dict[str, object]], int]:
        """Read history under the same exclusive lock used by draw/write operations."""
        with self._exclusive_lock():
            entries, corrupt = self._read_and_quarantine_unlocked(persist_quarantine=False)
            if domain is not None:
                entries = [e for e in entries if e.get("domain") == domain]
            return entries, corrupt

    def draw_and_record(
        self,
        *,
        domain: str,
        axis: str,
        candidates: Sequence[str],
        avoid: Sequence[str] = (),
    ) -> DrawResult:
        """Atomically read-avoid-append-rename under one exclusive lock critical section."""
        if not isinstance(domain, str) or not domain.strip():
            raise ValueError("domain must be a non-empty string")
        if not isinstance(axis, str) or not axis.strip():
            raise ValueError("axis must be a non-empty string")
        if isinstance(candidates, (str, bytes)) or isinstance(avoid, (str, bytes)):
            raise ValueError("candidates and avoid must be sequences of strings")
        avoid_norm = {a.strip().lower() for a in avoid if isinstance(a, str) and a.strip()}
        eligible = [c.strip() for c in candidates if isinstance(c, str) and c.strip() and c.strip().lower() not in avoid_norm]
        if not eligible:
            raise ValueError(f"No eligible candidates for domain={domain!r}, axis={axis!r}")

        with self._exclusive_lock():
            entries, corrupt = self._read_and_quarantine_unlocked(persist_quarantine=True)
            seen = {
                str(e.get("value", "")).strip().lower()
                for e in entries
                if e.get("domain") == domain and e.get("axis") == axis
            }
            fresh = [c for c in eligible if c.lower() not in seen]
            pool = fresh if fresh else eligible
            chosen = self._rng.choice(pool)
            nonce = secrets.token_hex(8)
            entries.append({"domain": domain, "axis": axis, "value": chosen, "nonce": nonce})
            self._write_unlocked(entries)
            return DrawResult(
                domain=domain,
                axis=axis,
                value=chosen,
                nonce=nonce,
                exhausted_cycle=not bool(fresh),
                corrupt_lines_quarantined=corrupt,
            )
