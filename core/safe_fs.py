"""Symlink- and FIFO-safe regular-file I/O helpers (stdlib-only).

Clean-room implementation addressing CWE-59 (symlink following), blocking
FIFO opens, unbounded file reads, and crash-unsafe state/lease writes.
"""

from __future__ import annotations

import errno
import hmac
import json
import os
import stat
import tempfile
from pathlib import Path
from typing import Any

_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_NONBLOCK = getattr(os, "O_NONBLOCK", 0)
_O_DIRECTORY = getattr(os, "O_DIRECTORY", 0)
_O_CLOEXEC = getattr(os, "O_CLOEXEC", 0)

_NON_REGULAR_OPEN_ERRNOS = frozenset(
    e
    for e in (
        getattr(errno, "ELOOP", None),
        getattr(errno, "ENXIO", None),
        getattr(errno, "ENOTDIR", None),
        getattr(errno, "EISDIR", None),
        getattr(errno, "EMLINK", None),
    )
    if e is not None
)


def fsync_parent_dir(path: str | Path) -> None:
    """Fsync parent directory on POSIX so renames/unlinks survive power loss."""
    if os.name != "posix":
        return
    parent = Path(path).parent
    flags = os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW | _O_CLOEXEC
    dfd = -1
    try:
        dfd = os.open(parent, flags)
        os.fsync(dfd)
    except OSError as exc:
        if exc.errno not in (errno.EINVAL, errno.EBADF, errno.EROFS):
            raise
    finally:
        if dfd >= 0:
            os.close(dfd)


def open_regular_write(path: str | Path, mode: int = 0o600, flags: int = 0) -> int:
    """Open `path` for writing without following symlinks or blocking on FIFOs.

    Verifies `S_ISREG` via `fstat` and enforces `mode` via `fchmod` on POSIX.
    Caller owns the returned file descriptor.
    """
    target = Path(path)
    open_flags = os.O_WRONLY | os.O_CREAT | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC | flags
    fd = os.open(target, open_flags, mode)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise OSError(errno.EINVAL, f"Refusing non-regular file write: {target.name}")
        if os.name == "posix":
            os.fchmod(fd, mode)
        return fd
    except BaseException:
        os.close(fd)
        raise


def read_regular_file(path: str | Path, limit: int = 65536) -> bytes | None:
    """Read up to `limit` bytes from a regular file without following symlinks or blocking.

    Returns `None` when the file is missing, non-regular (symlink/FIFO/dir/device),
    or exceeds `limit` bytes.
    """
    if isinstance(limit, bool) or not isinstance(limit, int) or limit < 0:
        raise ValueError("limit must be a non-negative integer")
    target = Path(path)
    open_flags = os.O_RDONLY | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC
    try:
        fd = os.open(target, open_flags)
    except FileNotFoundError:
        return None
    except OSError as exc:
        if exc.errno in _NON_REGULAR_OPEN_ERRNOS:
            return None
        raise
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return None
        if st.st_size > limit:
            return None
        chunks: list[bytes] = []
        total = 0
        target_read = limit + 1
        while total < target_read:
            try:
                chunk = os.read(fd, min(65536, target_read - total))
            except BlockingIOError:
                return None
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
            if total > limit:
                return None
        return b"".join(chunks)
    finally:
        os.close(fd)


def atomic_write_regular_file(path: str | Path, data: bytes, mode: int = 0o600) -> None:
    """Atomically write `data` to `path` (`mkstemp` -> `fchmod` -> `fsync` -> `os.replace` -> dir `fsync`)."""
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    if os.name == "posix":
        os.chmod(target.parent, 0o700)
    fd, tmp_name = tempfile.mkstemp(dir=target.parent, prefix=".tmp-chaos-")
    tmp_path = Path(tmp_name)
    try:
        try:
            view = memoryview(data)
            written = 0
            while written < len(view):
                n = os.write(fd, view[written:])
                if n <= 0:
                    raise OSError(errno.EIO, "short write")
                written += n
            if os.name == "posix":
                os.fchmod(fd, mode)
            os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(tmp_path, target)
        fsync_parent_dir(target)
    except BaseException:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise


def _strict_non_bool_int(val: Any) -> int | None:
    if isinstance(val, bool) or not isinstance(val, int):
        return None
    return val


def consume_control_marker(
    path: str | Path,
    *,
    expected_epoch: int | None = None,
    expected_lease_id: str | None = None,
    limit: int = 4096,
) -> bool:
    """Safely read and unlink a control/interrupt marker without following symlinks or blocking.

    Always removes non-directory entries at `path` (including symlinks, FIFOs,
    oversized files, corrupt JSON, and stale epoch/lease markers). Returns `True`
    only when a valid regular-file marker matches all requested expectations.
    """
    target = Path(path)
    try:
        lstat = os.lstat(target)
    except FileNotFoundError:
        return False
    if stat.S_ISDIR(lstat.st_mode):
        return False

    raw = read_regular_file(target, limit=limit)
    try:
        os.unlink(target)
        fsync_parent_dir(target)
    except FileNotFoundError:
        pass
    except IsADirectoryError:
        return False

    if raw is None or not raw:
        return False
    try:
        doc = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return False
    if not isinstance(doc, dict):
        return False

    if expected_epoch is not None:
        actual_epoch = _strict_non_bool_int(doc.get("generation_epoch", doc.get("epoch")))
        if actual_epoch is None or actual_epoch != expected_epoch:
            return False

    if expected_lease_id is not None:
        actual_lease = doc.get("lease_id", doc.get("campaign_id"))
        if not isinstance(actual_lease, str):
            return False
        if not hmac.compare_digest(
            actual_lease.encode("utf-8"), expected_lease_id.encode("utf-8")
        ):
            return False

    return True
