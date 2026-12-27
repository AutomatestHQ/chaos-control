"""Symlink- and FIFO-safe regular-file I/O helpers (stdlib-only).

Clean-room implementation addressing CWE-59 (symlink following), blocking
FIFO opens, unbounded file reads, and crash-unsafe state/lease writes.
"""

from __future__ import annotations

import errno
import hmac
import json
import os
import secrets
import stat
import tempfile
from pathlib import Path
from typing import Any

_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_NONBLOCK = getattr(os, "O_NONBLOCK", 0)
_O_DIRECTORY = getattr(os, "O_DIRECTORY", 0)
_O_CLOEXEC = getattr(os, "O_CLOEXEC", 0)
_IS_JUNCTION = getattr(os.path, "isjunction", None)
_FILE_ATTR_REPARSE_POINT = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x0400)


def is_link_or_junction(path: str | Path) -> bool:
    """Return True for POSIX symlinks and Windows NTFS directory junctions."""
    raw = os.fspath(path)
    if os.path.islink(raw):
        return True
    if _IS_JUNCTION is not None:
        try:
            return bool(_IS_JUNCTION(raw))
        except OSError as exc:
            if exc.errno in (errno.ENOENT, errno.ENOTDIR, errno.EINVAL):
                return False
            raise
    if os.name == "nt":
        try:
            st = os.lstat(raw)
        except OSError as exc:
            if exc.errno in (errno.ENOENT, errno.ENOTDIR, errno.EINVAL):
                return False
            raise
        if stat.S_ISLNK(st.st_mode):
            return True
        if int(getattr(st, "st_file_attributes", 0)) & _FILE_ATTR_REPARSE_POINT:
            return True
    return False


def atomic_write_under_root(
    root: str | Path,
    rel_parts: tuple[str, ...],
    data: bytes,
    mode: int = 0o600,
    *,
    parent_mode: int = 0o700,
) -> Path:
    """Atomically write `data` at `root / rel_parts` anchored via `O_DIRECTORY|O_NOFOLLOW` `dir_fd` walk."""
    if not rel_parts or any(not p or p in (".", "..") or "/" in p or "\\" in p for p in rel_parts):
        raise ValueError(f"Invalid relative parts: {rel_parts!r}")
    root_path = Path(root)
    if _supports_posix_dirfd():
        dir_flags = os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW | _O_CLOEXEC
        cur_fd = os.open(root_path, dir_flags)
        tmp_name: str | None = None
        try:
            for seg in rel_parts[:-1]:
                created = False
                try:
                    os.mkdir(seg, parent_mode, dir_fd=cur_fd)
                    created = True
                except FileExistsError:
                    pass
                next_fd = os.open(seg, dir_flags, dir_fd=cur_fd)
                if created:
                    try:
                        os.fchmod(next_fd, parent_mode)
                    except BaseException:
                        os.close(next_fd)
                        raise
                prev_fd = cur_fd
                cur_fd = next_fd
                os.close(prev_fd)
            fd = -1
            for _ in range(16):
                cand = f".tmp-chaos-{secrets.token_hex(12)}"
                try:
                    fd = os.open(
                        cand,
                        os.O_WRONLY | os.O_CREAT | os.O_EXCL | _O_NOFOLLOW | _O_CLOEXEC,
                        mode,
                        dir_fd=cur_fd,
                    )
                    tmp_name = cand
                    break
                except FileExistsError:
                    continue
            if fd < 0 or tmp_name is None:
                raise OSError(errno.EEXIST, "Failed to allocate unique temporary file")
            try:
                _write_all_and_sync(fd, data, mode)
            finally:
                os.close(fd)
            os.replace(tmp_name, rel_parts[-1], src_dir_fd=cur_fd, dst_dir_fd=cur_fd)
            tmp_name = None
            _fsync_dir_fd(cur_fd)
        except BaseException:
            if tmp_name is not None:
                try:
                    os.unlink(tmp_name, dir_fd=cur_fd)
                except OSError:
                    pass
            raise
        finally:
            os.close(cur_fd)
        return root_path.joinpath(*rel_parts)

    cur = root_path
    for part in rel_parts:
        cur = cur / part
        if is_link_or_junction(cur):
            raise OSError(errno.ELOOP, f"Refusing symlink/junction component: {cur}")
    atomic_write_regular_file(cur, data, mode=mode, parent_mode=parent_mode)
    return cur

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


def _read_fd_bounded(fd: int, limit: int) -> bytes | None:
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


def read_contained_regular_file(
    path: str | Path,
    base_dir: str | Path,
    *,
    limit: int = 65536,
    require_json: bool = False,
) -> bytes:
    """Read a regular file only when it stays inside `base_dir` without following symlinks."""
    raw = str(path)
    if "\x00" in raw or "%2e%2e" in raw.lower() or "%2f" in raw.lower():
        raise ValueError("PATH_TRAVERSAL")
    base = Path(base_dir).resolve()
    target = Path(raw)
    if not target.is_absolute():
        target = base / target
    if ".." in Path(raw).parts:
        raise ValueError("PATH_TRAVERSAL")
    if target.is_symlink() or Path(raw).is_symlink():
        raise ValueError("PATH_SYMLINK")
    resolved = target.resolve()
    if base not in resolved.parents and resolved != base:
        raise ValueError("PATH_ESCAPE")
    data = read_regular_file(resolved, limit=limit)
    if data is None:
        raise ValueError("PATH_NOT_REGULAR")
    if require_json:
        json.loads(data.decode("utf-8"))
    return data


def read_regular_file(path: str | Path, limit: int = 65536, *, missing_ok: bool = True) -> bytes | None:
    """Read up to `limit` bytes from a regular file without following symlinks or blocking.

    Returns `None` when the file is missing (if `missing_ok=True`), non-regular
    (symlink/FIFO/dir/device), or exceeds `limit` bytes. Raises `FileNotFoundError`
    when `missing_ok=False` and `os.open` reports `ENOENT`.
    """
    if isinstance(limit, bool) or not isinstance(limit, int) or limit < 0:
        raise ValueError("limit must be a non-negative integer")
    target = Path(path)
    if os.name == "nt" and is_link_or_junction(target):
        return None
    open_flags = os.O_RDONLY | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC
    try:
        fd = os.open(target, open_flags)
    except FileNotFoundError:
        if not missing_ok:
            raise
        return None
    except OSError as exc:
        if exc.errno in _NON_REGULAR_OPEN_ERRNOS:
            return None
        raise
    try:
        return _read_fd_bounded(fd, limit)
    finally:
        os.close(fd)


def _fsync_dir_fd(dfd: int) -> None:
    try:
        os.fsync(dfd)
    except OSError as exc:
        if exc.errno not in (errno.EINVAL, errno.EBADF, errno.EROFS):
            raise


def _write_all_and_sync(fd: int, data: bytes, mode: int) -> None:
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


def _supports_posix_dirfd() -> bool:
    # Linux Python 3.12 lists os.rename (not os.replace) in supports_dir_fd even though os.replace accepts dir_fd.
    return (
        os.name == "posix"
        and os.open in os.supports_dir_fd
        and os.mkdir in os.supports_dir_fd
        and os.rename in os.supports_dir_fd
        and os.unlink in os.supports_dir_fd
        and os.stat in os.supports_dir_fd
        and os.stat in os.supports_follow_symlinks
    )


def _ensure_parent_dirfd(parent: Path, dir_mode: int) -> int:
    """Open `parent` as an O_DIRECTORY|O_NOFOLLOW fd, creating missing segments atomically.

    Leaf-only symlink check on the deepest existing ancestor preserves OS system symlinks
    (e.g., macOS `/var -> /private/var`) above that ancestor. `fchmod(dir_mode)` runs only
    on segments newly created by `os.mkdir`, never on pre-existing directories.
    """
    dir_flags = os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW | _O_CLOEXEC
    missing: list[str] = []
    cur = parent
    while not os.path.lexists(cur):
        if cur.parent == cur:
            break
        missing.append(cur.name)
        cur = cur.parent

    cur_fd = os.open(cur, dir_flags)
    if not missing:
        return cur_fd
    try:
        for seg in reversed(missing):
            created = False
            try:
                os.mkdir(seg, dir_mode, dir_fd=cur_fd)
                created = True
            except FileExistsError:
                pass
            next_fd = os.open(seg, dir_flags, dir_fd=cur_fd)
            try:
                if created:
                    os.fchmod(next_fd, dir_mode)
            except BaseException:
                os.close(next_fd)
                raise
            os.close(cur_fd)
            cur_fd = next_fd
        return cur_fd
    except BaseException:
        os.close(cur_fd)
        raise


def _assert_real_dir_lstat(path: Path) -> None:
    st = os.lstat(path)
    if stat.S_ISLNK(st.st_mode):
        raise OSError(errno.ELOOP, f"Refusing symlinked parent directory: {path}")
    if not stat.S_ISDIR(st.st_mode):
        raise OSError(errno.ENOTDIR, f"Parent path is not a directory: {path}")


def _ensure_parent_no_dirfd(parent: Path, dir_mode: int) -> None:
    """Non-dirfd fallback: reject symlinked leaf-most parent and chmod only newly created dirs."""
    missing: list[Path] = []
    cur = parent
    while not os.path.lexists(cur):
        if cur.parent == cur:
            break
        missing.append(cur)
        cur = cur.parent

    if os.name == "posix" and os.path.lexists(cur):
        _assert_real_dir_lstat(cur)

    for seg in reversed(missing):
        created = False
        try:
            seg.mkdir(mode=dir_mode, exist_ok=False)
            created = True
        except FileExistsError:
            pass
        if os.name == "posix":
            _assert_real_dir_lstat(seg)
            if created:
                if _O_DIRECTORY and _O_NOFOLLOW:
                    sfd = os.open(seg, os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW | _O_CLOEXEC)
                    try:
                        os.fchmod(sfd, dir_mode)
                    finally:
                        os.close(sfd)
                else:
                    os.chmod(seg, dir_mode)


def atomic_write_regular_file(
    path: str | Path,
    data: bytes,
    mode: int = 0o600,
    *,
    parent_mode: int | None = None,
) -> None:
    """Atomically write `data` to `path` via temp `O_CREAT|O_EXCL|O_NOFOLLOW` -> `fchmod` -> `fsync` -> `os.replace` -> dir `fsync`.

    Symlink checks on existing parents are leaf-only (preserving OS symlinks such as `/var` above
    the deepest existing ancestor). When creating missing parents, newly created directories get
    `parent_mode` (or `0o700` when `parent_mode is None`); pre-existing directories are never chmodded.
    """
    target = Path(path)
    if not target.name or target.name in (".", ".."):
        raise ValueError(f"Invalid target filename: {target.name!r}")
    parent = target.parent
    dir_mode = 0o700 if parent_mode is None else parent_mode

    if _supports_posix_dirfd():
        dfd = _ensure_parent_dirfd(parent, dir_mode)
        tmp_name: str | None = None
        try:
            fd = -1
            for _ in range(16):
                cand = f".tmp-chaos-{secrets.token_hex(12)}"
                try:
                    fd = os.open(
                        cand,
                        os.O_WRONLY | os.O_CREAT | os.O_EXCL | _O_NOFOLLOW | _O_CLOEXEC,
                        mode,
                        dir_fd=dfd,
                    )
                    tmp_name = cand
                    break
                except FileExistsError:
                    continue
            if fd < 0 or tmp_name is None:
                raise OSError(errno.EEXIST, "Failed to allocate unique temporary file")
            try:
                _write_all_and_sync(fd, data, mode)
            finally:
                os.close(fd)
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
        return

    _ensure_parent_no_dirfd(parent, dir_mode)
    if os.name == "posix":
        _assert_real_dir_lstat(parent)
    fd, tmp_str = tempfile.mkstemp(dir=parent, prefix=".tmp-chaos-")
    tmp_path = Path(tmp_str)
    try:
        try:
            _write_all_and_sync(fd, data, mode)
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
    """Atomically claim, safely read, and unlink a control/interrupt marker without following symlinks or blocking.

    Always removes non-directory entries at `path` (including symlinks, FIFOs,
    oversized files, corrupt JSON, and stale epoch/lease markers). Returns `True`
    only when a valid regular-file marker matches all requested expectations.
    """
    if isinstance(limit, bool) or not isinstance(limit, int) or limit < 0:
        raise ValueError("limit must be a non-negative integer")
    target = Path(path)
    if not target.name or target.name in (".", ".."):
        return False

    raw: bytes | None = None
    if _supports_posix_dirfd():
        try:
            dfd = os.open(target.parent, os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW | _O_CLOEXEC)
        except FileNotFoundError:
            return False
        except OSError as exc:
            if exc.errno in _NON_REGULAR_OPEN_ERRNOS:
                return False
            raise
        claimed_name: str | None = None
        placeholder_created = False
        try:
            try:
                lstat = os.stat(target.name, dir_fd=dfd, follow_symlinks=False)
            except FileNotFoundError:
                return False
            if stat.S_ISDIR(lstat.st_mode):
                return False
            # Pre-create an empty regular file so rename(dir, file) fails atomically with ENOTDIR/EISDIR.
            for _ in range(16):
                cand = f".claimed-{os.getpid()}-{secrets.token_hex(12)}"
                try:
                    pfd = os.open(
                        cand,
                        os.O_WRONLY | os.O_CREAT | os.O_EXCL | _O_NOFOLLOW | _O_CLOEXEC,
                        0o600,
                        dir_fd=dfd,
                    )
                    os.close(pfd)
                    claimed_name = cand
                    placeholder_created = True
                    break
                except FileExistsError:
                    continue
            if claimed_name is None:
                return False
            try:
                os.replace(target.name, claimed_name, src_dir_fd=dfd, dst_dir_fd=dfd)
            except (FileNotFoundError, IsADirectoryError, NotADirectoryError):
                return False
            try:
                rfd = os.open(
                    claimed_name,
                    os.O_RDONLY | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC,
                    dir_fd=dfd,
                )
            except FileNotFoundError:
                return False
            except OSError as exc:
                if exc.errno in _NON_REGULAR_OPEN_ERRNOS:
                    raw = None
                else:
                    raise
            else:
                try:
                    raw = _read_fd_bounded(rfd, limit)
                finally:
                    os.close(rfd)
        finally:
            try:
                if placeholder_created and claimed_name is not None:
                    try:
                        os.unlink(claimed_name, dir_fd=dfd)
                    except (FileNotFoundError, IsADirectoryError):
                        pass
                    _fsync_dir_fd(dfd)
            finally:
                os.close(dfd)
    else:
        try:
            lstat = os.lstat(target)
        except FileNotFoundError:
            return False
        if stat.S_ISDIR(lstat.st_mode):
            return False
        claimed_path = target.with_name(f".claimed-{os.getpid()}-{secrets.token_hex(12)}")
        try:
            os.replace(target, claimed_path)
        except (FileNotFoundError, IsADirectoryError, NotADirectoryError):
            return False
        try:
            raw = read_regular_file(claimed_path, limit=limit)
        finally:
            try:
                os.unlink(claimed_path)
                fsync_parent_dir(target)
            except (FileNotFoundError, IsADirectoryError):
                pass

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
        try:
            if not hmac.compare_digest(
                actual_lease.encode("utf-8"), expected_lease_id.encode("utf-8")
            ):
                return False
        except UnicodeEncodeError:
            return False

    return True


MEDIA_PLAYLIST_EXTENSIONS: frozenset[str] = frozenset({".m3u", ".m3u8", ".pls", ".asx", ".xspf"})


class MediaIoGuardError(ValueError):
    """Fail-closed media I/O path validation error with deterministic machine code."""

    def __init__(self, code: str, message: str = "") -> None:
        super().__init__(f"{code}: {message}" if message else code)
        self.code = code


def _validate_media_path_syntax(raw_path: str | Path) -> Path:
    text = str(raw_path).strip()
    if not text or "\x00" in text or text.startswith("-"):
        raise MediaIoGuardError("media_path_invalid_option", f"Invalid media path: {raw_path!r}")
    if "://" in text:
        raise MediaIoGuardError("media_path_is_url", f"URL media path refused: {text!r}")
    p = Path(text)
    if p.suffix.lower() in MEDIA_PLAYLIST_EXTENSIONS:
        raise MediaIoGuardError("media_path_is_playlist", f"Playlist media path refused: {p.name!r}")
    return p


def _is_within_any_root(candidate: Path, resolved_roots: tuple[Path, ...]) -> bool:
    for root in resolved_roots:
        if candidate == root or root in candidate.parents:
            return True
    return False


def assert_safe_distinct_media_io(
    declared_inputs: list[str | Path] | tuple[str | Path, ...],
    output_path: str | Path,
    *,
    allowed_roots: list[str | Path] | tuple[str | Path, ...],
    overwrite: bool = False,
) -> dict[str, Any]:
    """Validate media inputs and output against symlink/hardlink collisions, FIFOs, URLs, and root escapes.

    Enforces:
      - Rejects leading '-', '://' URLs (`media_path_is_url`), and playlists (`media_path_is_playlist`).
      - Opens each declared input via `O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC`, verifies
        `S_ISREG` (`media_path_not_a_file`), and requires containment within `allowed_roots`.
      - Opens destination parent with `O_DIRECTORY | O_NOFOLLOW`, checks containment, refuses any
        destination sharing `(st_dev, st_ino)` or resolved realpath with any input (`output_is_input`),
        and refuses overwriting an existing output unless `overwrite=True` (`output_exists`).
    """
    if not declared_inputs:
        raise MediaIoGuardError("media_path_not_a_file", "At least one declared input is required")
    if not allowed_roots:
        raise MediaIoGuardError("path_outside_roots", "allowed_roots must be non-empty")

    resolved_roots = tuple(Path(r).resolve(strict=False) for r in allowed_roots)
    input_identities: set[tuple[int, int]] = set()
    input_realpaths: set[Path] = set()
    resolved_inputs: list[str] = []

    for raw_inp in declared_inputs:
        inp = _validate_media_path_syntax(raw_inp)
        if inp.is_symlink():
            raise MediaIoGuardError("media_path_not_a_file", f"Symlink input refused: {inp.name}")
        try:
            fd = os.open(inp, os.O_RDONLY | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC)
        except OSError as exc:
            raise MediaIoGuardError("media_path_not_a_file", f"Input unreadable or non-regular: {exc}") from exc
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise MediaIoGuardError("media_path_not_a_file", f"Input is not a regular file: {inp.name}")
            ident = (int(st.st_dev), int(st.st_ino))
        finally:
            os.close(fd)
        real_inp = inp.parent.resolve(strict=True) / inp.name
        if not _is_within_any_root(real_inp, resolved_roots):
            raise MediaIoGuardError("path_outside_roots", f"Input outside allowed_roots: {inp.name}")
        input_identities.add(ident)
        input_realpaths.add(real_inp)
        resolved_inputs.append(str(real_inp))

    dst = _validate_media_path_syntax(output_path)
    if not dst.name or dst.name in (".", ".."):
        raise MediaIoGuardError("media_path_invalid_option", f"Invalid output filename: {dst.name!r}")

    parent = dst.parent
    if os.name == "posix":
        try:
            dfd = os.open(parent, os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW | _O_CLOEXEC)
        except OSError as exc:
            raise MediaIoGuardError("media_path_not_a_file", f"Output parent invalid or symlinked: {exc}") from exc
        os.close(dfd)
    elif parent.is_symlink() or not parent.is_dir():
        raise MediaIoGuardError("media_path_not_a_file", "Output parent invalid or symlinked")

    real_parent = parent.resolve(strict=True)
    real_dst = real_parent / dst.name
    if not _is_within_any_root(real_dst, resolved_roots):
        raise MediaIoGuardError("path_outside_roots", f"Output outside allowed_roots: {dst.name}")

    try:
        dst_lstat = os.lstat(dst)
    except FileNotFoundError:
        dst_lstat = None

    if dst_lstat is not None:
        if stat.S_ISLNK(dst_lstat.st_mode):
            try:
                target_st = os.stat(dst)
                if (int(target_st.st_dev), int(target_st.st_ino)) in input_identities:
                    raise MediaIoGuardError("output_is_input", "Symlink output resolves to a declared input")
            except MediaIoGuardError:
                raise
            except OSError:
                pass
            raise MediaIoGuardError("media_path_not_a_file", f"Symlink output refused: {dst.name}")
        if not stat.S_ISREG(dst_lstat.st_mode):
            raise MediaIoGuardError("media_path_not_a_file", f"Non-regular output refused: {dst.name}")
        try:
            dfd_out = os.open(dst, os.O_RDONLY | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC)
        except OSError as exc:
            raise MediaIoGuardError("media_path_not_a_file", f"Output unreadable or non-regular: {exc}") from exc
        try:
            dst_st = os.fstat(dfd_out)
            if not stat.S_ISREG(dst_st.st_mode):
                raise MediaIoGuardError("media_path_not_a_file", f"Non-regular output refused: {dst.name}")
            dst_ident = (int(dst_st.st_dev), int(dst_st.st_ino))
        finally:
            os.close(dfd_out)
        if dst_ident in input_identities:
            raise MediaIoGuardError("output_is_input", "Output shares inode/device with a declared input")
        if not overwrite:
            raise MediaIoGuardError("output_exists", f"Output already exists and overwrite=False: {dst.name}")

    if real_dst in input_realpaths:
        raise MediaIoGuardError("output_is_input", "Output realpath collides with a declared input")

    return {
        "ok": True,
        "inputs": resolved_inputs,
        "output": str(real_dst),
        "input_identities": sorted(input_identities),
    }


WINDOWS_RESERVED_DEVICE_STEMS: frozenset[str] = frozenset({
    "CON",
    "PRN",
    "AUX",
    "NUL",
    "CONIN$",
    "CONOUT$",
    "CLOCK$",
    *(f"COM{i}" for i in range(1, 10)),
    *(f"LPT{i}" for i in range(1, 10)),
})
MAX_SAFE_FILENAME_UTF8_BYTES = 240
_SAFE_FILENAME_FORBIDDEN_CHARS = frozenset('<>:"/\\|?*')
_BIDI_CONTROL_CODEPOINTS = frozenset({0x061C, 0x200E, 0x200F})


def _is_bidi_control(code_pt: int) -> bool:
    return (
        code_pt in _BIDI_CONTROL_CODEPOINTS
        or 0x202A <= code_pt <= 0x202E
        or 0x2066 <= code_pt <= 0x2069
    )


class UnsafeFilenameError(ValueError):
    """Fail-closed cross-OS filename/export-path validation error."""

    def __init__(self, code: str, detail: str = "") -> None:
        super().__init__(f"{code}: {detail}" if detail else code)
        self.code = code


def validate_safe_filename(filename: str) -> str:
    """Validate a single basename across POSIX and Windows (reserved stems, ADS, control/bidi chars, <= 240 UTF-8 bytes)."""
    if not isinstance(filename, str):
        raise UnsafeFilenameError("FILENAME_NOT_STRING", "Filename must be a string")
    if not filename or filename in (".", ".."):
        raise UnsafeFilenameError("FILENAME_EMPTY_OR_DOT", f"Invalid filename: {filename!r}")
    if "/" in filename or "\\" in filename:
        raise UnsafeFilenameError("FILENAME_PATH_SEPARATOR", f"Filename must not contain path separators: {filename!r}")
    if ":" in filename:
        raise UnsafeFilenameError("FILENAME_ADS_COLON", f"Alternate Data Stream / colon forbidden: {filename!r}")
    for ch in filename:
        code_pt = ord(ch)
        if code_pt < 0x20 or code_pt == 0x7F:
            raise UnsafeFilenameError("FILENAME_CONTROL_CHAR", f"ASCII control char forbidden in {filename!r}")
        if _is_bidi_control(code_pt):
            raise UnsafeFilenameError("FILENAME_BIDI_CONTROL", f"Bidi override/control char forbidden in {filename!r}")
        if ch in _SAFE_FILENAME_FORBIDDEN_CHARS:
            raise UnsafeFilenameError("FILENAME_FORBIDDEN_CHAR", f"Forbidden character {ch!r} in {filename!r}")
    if filename.endswith(".") or filename.endswith(" "):
        raise UnsafeFilenameError("FILENAME_TRAILING_DOT_OR_SPACE", f"Trailing dot or space forbidden: {filename!r}")
    stem = filename.split(".", 1)[0].strip().upper()
    if stem in WINDOWS_RESERVED_DEVICE_STEMS:
        raise UnsafeFilenameError("FILENAME_WINDOWS_RESERVED_DEVICE", f"Windows reserved device stem forbidden: {filename!r}")
    byte_len = len(filename.encode("utf-8"))
    if byte_len > MAX_SAFE_FILENAME_UTF8_BYTES:
        raise UnsafeFilenameError(
            "FILENAME_TOO_LONG_UTF8",
            f"Filename exceeds {MAX_SAFE_FILENAME_UTF8_BYTES} UTF-8 bytes ({byte_len} bytes)",
        )
    return filename


def validate_safe_export_path(path: str | Path, base_dir: str | Path) -> Path:
    """Validate a cross-OS export path under `base_dir`, walking unresolved components before `.resolve()`."""
    raw = str(path)
    if "\x00" in raw:
        raise UnsafeFilenameError("FILENAME_CONTROL_CHAR", "NUL byte forbidden in export path")
    base_raw = Path(base_dir)
    base = base_raw.resolve()
    target = Path(raw)
    if ".." in target.parts:
        raise UnsafeFilenameError("PATH_TRAVERSAL", "Parent traversal '..' forbidden in export path")

    if not target.is_absolute():
        unresolved = base / target
        rel_unresolved = target
    else:
        if target.is_relative_to(base):
            unresolved = target
            rel_unresolved = target.relative_to(base)
        elif target.is_relative_to(base_raw):
            unresolved = target
            rel_unresolved = target.relative_to(base_raw)
        else:
            raise UnsafeFilenameError("PATH_ESCAPE", "Export path escapes base_dir")

    if not rel_unresolved.parts:
        raise UnsafeFilenameError("FILENAME_EMPTY_OR_DOT", "Export path cannot equal base_dir")
    for part in rel_unresolved.parts:
        validate_safe_filename(part)

    # Walk unresolved components BEFORE calling .resolve() so intermediate symlinks fail closed.
    walk_root = base if not target.is_absolute() or target.is_relative_to(base) else base_raw
    cur = walk_root
    for part in rel_unresolved.parts:
        cur = cur / part
        if cur.is_symlink():
            raise UnsafeFilenameError("PATH_SYMLINK", f"Symlink component forbidden in export path: {part!r}")

    resolved_parent = unresolved.parent.resolve()
    if resolved_parent != base and base not in resolved_parent.parents:
        raise UnsafeFilenameError("PATH_ESCAPE", "Export path escapes base_dir")
    return resolved_parent / unresolved.name


def verify_private_file_permissions(
    path: str | Path,
    *,
    platform_name: str | None = None,
    windows_dacl_inspector: Any = None,
    current_user: str | None = None,
) -> dict[str, Any]:
    """Verify private secret/state file permissions on POSIX (0600 + owner UID) and Windows (Owner/Admin DACL only)."""
    target = Path(path)
    try:
        lst = os.lstat(target)
    except OSError as exc:
        raise PermissionError(f"PRIVATE_FILE_UNAVAILABLE: {exc}") from exc
    if stat.S_ISLNK(lst.st_mode) or not stat.S_ISREG(lst.st_mode):
        raise PermissionError("PRIVATE_FILE_NOT_REGULAR")

    plat = (platform_name or os.name).lower()
    if plat in ("nt", "win32", "windows"):
        if callable(windows_dacl_inspector):
            aces = list(windows_dacl_inspector(target))
        else:
            aces = _inspect_windows_dacl_best_effort(target)
        allowed_principals: set[str] = {
            "OWNER",
            "SYSTEM",
            "ADMINISTRATORS",
            "BUILTIN\\ADMINISTRATORS",
            "NT AUTHORITY\\SYSTEM",
        }
        win_user = (current_user if current_user is not None else os.environ.get("USERNAME", "")).strip()
        win_domain = os.environ.get("USERDOMAIN", "").strip()
        if win_user:
            allowed_principals.add(win_user.upper())
            if "\\" not in win_user and win_domain:
                allowed_principals.add(f"{win_domain}\\{win_user}".upper())
        disallowed = [
            ace for ace in aces
            if str(ace.get("principal") or "").strip().upper() not in allowed_principals
        ]
        if not aces or disallowed:
            raise PermissionError(f"WINDOWS_DACL_TOO_PERMISSIVE: {disallowed or 'empty_dacl'}")
        return {"ok": True, "platform": "windows", "aces": len(aces)}

    mode = stat.S_IMODE(lst.st_mode)
    if mode != 0o600:
        raise PermissionError(f"POSIX_MODE_NOT_0600: {oct(mode)}")
    if hasattr(os, "geteuid") and lst.st_uid != os.geteuid():
        raise PermissionError(f"POSIX_OWNER_UID_MISMATCH: {lst.st_uid} != {os.geteuid()}")
    return {"ok": True, "platform": "posix", "mode": oct(mode)}


def _inspect_windows_dacl_best_effort(path: Path) -> list[dict[str, str]]:
    """Query Windows file DACL principals via icacls when running natively on Windows."""
    if os.name != "nt":
        return []
    import subprocess

    proc = subprocess.run(["icacls", str(path)], capture_output=True, text=True, timeout=5, check=False)
    if proc.returncode != 0:
        return []
    aces: list[dict[str, str]] = []
    for line in proc.stdout.splitlines():
        text = line.strip()
        if not text or text.lower().startswith("successfully processed"):
            continue
        if str(path) in text:
            text = text.replace(str(path), "", 1).strip()
        if ":" in text:
            principal, perms = text.split(":", 1)
            aces.append({"principal": principal.strip(), "perms": perms.strip()})
    return aces
