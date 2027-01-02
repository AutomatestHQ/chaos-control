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
    set(range(0x202A, 0x202F)) | set(range(0x2066, 0x206A)) | {0x061C}
)
_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_NONBLOCK = getattr(os, "O_NONBLOCK", 0)


def _has_git_hooks_segment(normalized_path: str) -> bool:
    parts = [seg for seg in normalized_path.lower().split("/") if seg]
    for idx in range(len(parts) - 1):
        if parts[idx] == ".git" and parts[idx + 1] == "hooks":
            return True
    return False


def _has_traversal(normalized_path: str) -> bool:
    if "\x00" in normalized_path or normalized_path.startswith("/"):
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
    """Inspect a live filesystem path using O_NOFOLLOW + fstat without TOCTOU symlink following."""
    p = Path(path)
    if base_dir is not None:
        base = Path(base_dir).resolve()
        try:
            rel_str = str(p.relative_to(base_dir)).replace("\\", "/")
        except ValueError:
            try:
                rel_str = str(p.resolve().relative_to(base)).replace("\\", "/")
            except ValueError:
                rel_str = f"../{p.name}"
    else:
        rel_str = p.name

    is_symlink = False
    is_regular = False

    if os.name == "posix" and _O_NOFOLLOW:
        flags = os.O_RDONLY | _O_NOFOLLOW | _O_NONBLOCK
        fd: int | None = None
        try:
            fd = os.open(os.fspath(p), flags)
            st = os.fstat(fd)
            is_regular = stat.S_ISREG(st.st_mode)
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                is_symlink = True
            else:
                try:
                    lst = os.lstat(p)
                    is_symlink = stat.S_ISLNK(lst.st_mode)
                    is_regular = stat.S_ISREG(lst.st_mode)
                except OSError:
                    is_regular = False
        finally:
            if fd is not None:
                os.close(fd)
    else:
        try:
            lst = os.lstat(p)
            is_symlink = stat.S_ISLNK(lst.st_mode) or p.is_symlink()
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
