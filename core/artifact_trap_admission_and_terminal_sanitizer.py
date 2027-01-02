"""O_NOFOLLOW artifact trap admission guard and BiDi/ANSI terminal text sanitizer.

Rejects symlinks (`SYMLINK_O_NOFOLLOW`), non-regular files, path traversal, `.git/hooks`
payloads, and oversized/deep metadata headers, and strips CSI/OSC ANSI escapes, C0/C1
controls, and Trojan-Source BiDi overrides while preserving `U+200D` ZWJ.
"""

from __future__ import annotations

import errno
import os
from pathlib import Path
import re
import stat
from typing import Any

MAX_HEADER_BYTES = 16_777_216
MAX_JSON_DEPTH = 32

_ANSI_RE = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)")
_BIDI_OVERRIDES: frozenset[int] = frozenset(
    set(range(0x202A, 0x202F)) | set(range(0x2066, 0x206A)) | {0x061C, 0x200E, 0x200F}
)
_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_NONBLOCK = getattr(os, "O_NONBLOCK", 0)
_O_DIRECTORY = getattr(os, "O_DIRECTORY", 0)
_FILE_ATTRIBUTE_REPARSE_POINT = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)


def _is_reparse_or_symlink(st: os.stat_result) -> bool:
    if stat.S_ISLNK(st.st_mode):
        return True
    attrs = getattr(st, "st_file_attributes", 0)
    return bool(attrs & _FILE_ATTRIBUTE_REPARSE_POINT)


def _has_git_hooks_segment(normalized_path: str) -> bool:
    parts = [seg for seg in normalized_path.lower().split("/") if seg]
    for idx in range(len(parts) - 1):
        if parts[idx] == ".git" and parts[idx + 1] == "hooks":
            return True
    return False


def _has_traversal(normalized_path: str) -> bool:
    if not normalized_path or "\x00" in normalized_path or normalized_path.startswith("/"):
        return True
    if len(normalized_path) >= 2 and normalized_path[1] == ":" and normalized_path[0].isalpha():
        return True
    return ".." in normalized_path.split("/")


def admit_artifact_metadata(
    rel_path: str | None,
    is_symlink: bool | int,
    is_regular_file: bool | int,
    header_bytes: int,
    json_depth: int,
) -> dict[str, Any]:
    """Evaluate artifact admission metadata fail-closed against trap, traversal, and size caps."""
    norm = str(rel_path or "").replace("\\", "/")
    reasons: list[str] = []
    if is_symlink:
        reasons.append("SYMLINK_O_NOFOLLOW")
    if not is_regular_file:
        reasons.append("NON_REG")
    if _has_traversal(norm):
        reasons.append("TRAV")
    if _has_git_hooks_segment(norm):
        reasons.append("GIT_HOOK")
    if isinstance(header_bytes, bool) or not isinstance(header_bytes, int) or not (0 <= header_bytes <= MAX_HEADER_BYTES):
        reasons.append("HDR")
    if isinstance(json_depth, bool) or not isinstance(json_depth, int) or not (0 <= json_depth <= MAX_JSON_DEPTH):
        reasons.append("DEPTH")
    return {"admit": not reasons, "reasons": reasons}


def inspect_artifact_path_nofollow(
    path: str | Path,
    *,
    base_dir: str | Path | None = None,
    header_bytes: int = 0,
    json_depth: int = 0,
) -> dict[str, Any]:
    """Inspect a live filesystem path using O_NOFOLLOW + fstat without TOCTOU or intermediate symlink escapes."""
    p = Path(path)
    is_symlink = False
    is_regular = False

    if base_dir is not None:
        base = Path(base_dir)
        raw_p = os.fspath(p).replace("\\", "/")
        raw_base = os.fspath(base).replace("\\", "/").rstrip("/")
        if raw_p == raw_base:
            rel_str = ""
        elif raw_p.startswith(raw_base + "/"):
            rel_str = raw_p[len(raw_base) + 1 :]
        else:
            try:
                rel_str = str(p.relative_to(base)).replace("\\", "/")
            except ValueError:
                rel_str = f"../{p.name}"

        parts = [seg for seg in rel_str.split("/") if seg and seg != "."]
        if not parts or ".." in parts or rel_str.startswith("/"):
            return admit_artifact_metadata(rel_str, False, False, header_bytes, json_depth)

        if os.name == "posix" and _O_NOFOLLOW and os.open in os.supports_dir_fd:
            dir_fd: int | None = None
            leaf_fd: int | None = None
            try:
                dir_fd = os.open(os.fspath(base), os.O_RDONLY | _O_DIRECTORY)
                for seg in parts[:-1]:
                    next_fd = os.open(seg, os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW, dir_fd=dir_fd)
                    os.close(dir_fd)
                    dir_fd = next_fd
                leaf_fd = os.open(parts[-1], os.O_RDONLY | _O_NOFOLLOW | _O_NONBLOCK, dir_fd=dir_fd)
                st = os.fstat(leaf_fd)
                is_regular = stat.S_ISREG(st.st_mode)
            except OSError as exc:
                if exc.errno == errno.ELOOP:
                    is_symlink = True
                elif exc.errno == errno.ENOTDIR:
                    # Intermediate component may be a symlink when O_DIRECTORY|O_NOFOLLOW returns ENOTDIR.
                    cur = base
                    for seg in parts:
                        cur = cur / seg
                        try:
                            if _is_reparse_or_symlink(os.lstat(cur)):
                                is_symlink = True
                                break
                        except OSError:
                            break
                is_regular = False
            finally:
                if leaf_fd is not None:
                    os.close(leaf_fd)
                if dir_fd is not None:
                    os.close(dir_fd)
        else:
            cur = base
            for seg in parts[:-1]:
                cur = cur / seg
                try:
                    lst = os.lstat(cur)
                except OSError:
                    break
                if _is_reparse_or_symlink(lst):
                    is_symlink = True
                    break
            if not is_symlink:
                try:
                    lst = os.lstat(base.joinpath(*parts))
                    is_symlink = _is_reparse_or_symlink(lst) or p.is_symlink()
                    is_regular = (not is_symlink) and stat.S_ISREG(lst.st_mode)
                except OSError:
                    is_regular = False
        return admit_artifact_metadata(rel_str, is_symlink, is_regular, header_bytes, json_depth)

    # base_dir is None: inspect full path string for traversal/.git/hooks without discarding parent segments.
    raw_norm = os.fspath(p).replace("\\", "/")
    if p.is_absolute():
        rel_str = raw_norm.lstrip("/")
        if len(rel_str) >= 2 and rel_str[1] == ":" and rel_str[0].isalpha():
            rel_str = rel_str[2:].lstrip("/")
    else:
        rel_str = raw_norm

    if os.name == "posix" and _O_NOFOLLOW:
        fd: int | None = None
        try:
            fd = os.open(os.fspath(p), os.O_RDONLY | _O_NOFOLLOW | _O_NONBLOCK)
            st = os.fstat(fd)
            is_regular = stat.S_ISREG(st.st_mode)
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                is_symlink = True
            is_regular = False
        finally:
            if fd is not None:
                os.close(fd)
    else:
        try:
            lst = os.lstat(p)
            is_symlink = _is_reparse_or_symlink(lst) or p.is_symlink()
            is_regular = (not is_symlink) and stat.S_ISREG(lst.st_mode)
        except OSError:
            is_regular = False

    return admit_artifact_metadata(rel_str, is_symlink, is_regular, header_bytes, json_depth)


def sanitize_terminal_text(text: str | None) -> str:
    """Strip ANSI CSI/OSC sequences, CR, C0/C1 controls, DEL, and BiDi overrides while preserving ZWJ."""
    stripped = _ANSI_RE.sub("", str(text or ""))
    out: list[str] = []
    for ch in stripped:
        code = ord(ch)
        if code == 0x200D or ch in ("\n", "\t"):
            out.append(ch)
            continue
        if ch == "\r" or code < 32 or code == 127 or 128 <= code <= 159 or code in _BIDI_OVERRIDES:
            continue
        out.append(ch)
    return "".join(out)
