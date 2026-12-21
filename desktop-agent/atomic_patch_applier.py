"""Exact-match focus-free patch applier (#145)."""

from __future__ import annotations

import os
import sys
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from core.safe_fs import atomic_write_regular_file

PATCH_AMBIGUOUS = "PATCH_AMBIGUOUS"
PATCH_NOT_FOUND = "PATCH_NOT_FOUND"
PATCH_FUZZY_FORBIDDEN = "PATCH_FUZZY_FORBIDDEN"


def apply_exact_patch(
    path: str | os.PathLike[str],
    old: str,
    new: str,
    *,
    fuzzy_threshold: float = 1.0,
) -> dict[str, Any]:
    if float(fuzzy_threshold) < 1.0:
        return {"ok": False, "error_code": PATCH_FUZZY_FORBIDDEN}
    target = Path(path)
    raw = target.read_bytes()
    newline = b"\r\n" if b"\r\n" in raw else b"\n"
    text = raw.decode("utf-8")
    count = text.count(old)
    if count == 0:
        return {"ok": False, "error_code": PATCH_NOT_FOUND, "matches": 0}
    if count != 1:
        return {"ok": False, "error_code": PATCH_AMBIGUOUS, "matches": count}
    updated = text.replace(old, new, 1)
    encoded = updated.encode("utf-8")
    if newline == b"\r\n":
        encoded = updated.replace("\r\n", "\n").replace("\n", "\r\n").encode("utf-8")
    atomic_write_regular_file(target, encoded, mode=0o644)
    return {"ok": True, "matches": 1, "focus_disrupted": False, "path": str(target)}
