"""Broker-layer realpath ignore and workspace confinement (#145)."""

from __future__ import annotations

import os
import sys
from pathlib import Path
from typing import Any, Iterable

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

IGNORE_DENIED = "IGNORE_DENIED"
SYMLINK_ESCAPE = "SYMLINK_ESCAPE"


def _load_ignore(root: Path) -> list[str]:
    path = root / ".chaosignore"
    if not path.is_file() or path.is_symlink():
        return [".git", ".env", "secrets"]
    lines = []
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if line and not line.startswith("#"):
            lines.append(line.rstrip("/"))
    return lines


def confine_realpath(workspace_root: str | os.PathLike[str], candidate: str | os.PathLike[str]) -> dict[str, Any]:
    root = Path(workspace_root).resolve()
    target = Path(candidate)
    try:
        resolved = target.resolve()
        resolved.relative_to(root)
    except (OSError, ValueError):
        return {"ok": False, "error_code": SYMLINK_ESCAPE, "path": str(candidate)}
    rel = resolved.relative_to(root).as_posix()
    for rule in _load_ignore(root):
        if rel == rule or rel.startswith(rule + "/") or Path(rel).name == rule:
            return {"ok": False, "error_code": IGNORE_DENIED, "path": rel, "rule": rule}
    if target.is_symlink():
        try:
            Path(os.path.realpath(target)).relative_to(root)
        except ValueError:
            return {"ok": False, "error_code": SYMLINK_ESCAPE, "path": str(candidate)}
    return {"ok": True, "path": str(resolved), "relative": rel}


def guard_broker_paths(workspace_root: str, paths: Iterable[str]) -> dict[str, Any]:
    checked = []
    for item in paths:
        decision = confine_realpath(workspace_root, item)
        if not decision.get("ok"):
            return decision
        checked.append(decision["path"])
    return {"ok": True, "paths": checked}
