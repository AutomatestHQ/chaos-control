"""Owner-only settings store loader (CVE-2026-138167, #152).

Settings and pairing files under ``~/.chaos-control`` are trusted only when they are regular
files (never symlinks), owned by the current effective UID, and not group/other accessible
(``0600`` or stricter). The read is ``O_NOFOLLOW`` and re-checked with ``fstat`` against the
``lstat`` identity, so a swap between check and open is refused.
"""

from __future__ import annotations

import json
import os
import stat
from pathlib import Path
from typing import Any

SETTINGS_NOT_REGULAR = "SETTINGS_NOT_REGULAR"
SETTINGS_NOT_OWNER = "SETTINGS_NOT_OWNER"
SETTINGS_INSECURE_PERMS = "SETTINGS_INSECURE_PERMS"
SETTINGS_TOO_LARGE = "SETTINGS_TOO_LARGE"
SETTINGS_SWAPPED = "SETTINGS_SWAPPED"


class SafeSettingsError(PermissionError):
    def __init__(self, code: str, detail: str = "") -> None:
        super().__init__(f"{code}: {detail}" if detail else code)
        self.code = code


def _check(st: os.stat_result, name: str) -> None:
    if not stat.S_ISREG(st.st_mode):
        raise SafeSettingsError(SETTINGS_NOT_REGULAR, name)
    if hasattr(os, "geteuid") and st.st_uid != os.geteuid():
        raise SafeSettingsError(SETTINGS_NOT_OWNER, name)
    if os.name != "nt" and stat.S_IMODE(st.st_mode) & 0o077:
        raise SafeSettingsError(SETTINGS_INSECURE_PERMS, f"{name} must be 0600")


def read_owner_settings_bytes(path: str | Path, limit: int = 65536) -> bytes:
    p = Path(path)
    lst = os.lstat(p)
    if stat.S_ISLNK(lst.st_mode):
        raise SafeSettingsError(SETTINGS_NOT_REGULAR, f"{p.name} is a symlink")
    _check(lst, p.name)
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    fd = os.open(p, flags)
    try:
        fst = os.fstat(fd)
        if (fst.st_dev, fst.st_ino) != (lst.st_dev, lst.st_ino):
            raise SafeSettingsError(SETTINGS_SWAPPED, p.name)
        _check(fst, p.name)
        if fst.st_size > limit:
            raise SafeSettingsError(SETTINGS_TOO_LARGE, p.name)
        chunks: list[bytes] = []
        total = 0
        while True:
            buf = os.read(fd, min(65536, limit + 1 - total))
            if not buf:
                break
            chunks.append(buf)
            total += len(buf)
            if total > limit:
                raise SafeSettingsError(SETTINGS_TOO_LARGE, p.name)
        return b"".join(chunks)
    finally:
        os.close(fd)


def load_owner_settings(path: str | Path, limit: int = 65536) -> dict[str, Any] | None:
    """Parse an owner-only JSON object; ``None`` when the document is not an object."""
    doc = json.loads(read_owner_settings_bytes(path, limit).decode("utf-8"))
    return doc if isinstance(doc, dict) else None
