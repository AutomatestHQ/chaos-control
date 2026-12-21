"""Fail-closed pre-wave shadow snapshot and rollback (CC-W2)."""
from __future__ import annotations

import hashlib
import os
import subprocess
from pathlib import Path
from typing import Any, Callable

MAX_BLOB_BYTES = 2 * 1024 * 1024
_RESERVED = frozenset(
    {"CON", "PRN", "AUX", "NUL", *(f"COM{i}" for i in range(1, 10)), *(f"LPT{i}" for i in range(1, 10))}
)


class WaveSnapshotError(RuntimeError):
    def __init__(self, code: str, detail: str = "") -> None:
        super().__init__(f"{code}: {detail}" if detail else code)
        self.code = code


def _git(args: list[str], cwd: Path, runner: Callable[..., Any]) -> subprocess.CompletedProcess[str] | Any:
    return runner(["git", *args], cwd=str(cwd), capture_output=True, text=True, check=False)


def _skip_name(name: str) -> bool:
    stem = Path(name).name.split(".", 1)[0].upper()
    return stem in _RESERVED


def snapshot_workspace(
    workspace: str | Path,
    *,
    runner: Callable[..., Any] = subprocess.run,
) -> dict[str, Any]:
    root = Path(workspace).resolve()
    add = _git(["add", "-A"], root, runner)
    if int(getattr(add, "returncode", 1)) != 0:
        raise WaveSnapshotError("WAVE_SNAPSHOT_GIT_ADD_FAILED", f"exit {getattr(add, 'returncode', '?')}")
    tree = _git(["write-tree"], root, runner)
    if int(getattr(tree, "returncode", 1)) != 0:
        raise WaveSnapshotError("WAVE_SNAPSHOT_WRITE_TREE_FAILED")
    oid = str(getattr(tree, "stdout", "")).strip()
    files: dict[str, str] = {}
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in {".git"}]
        for name in filenames:
            if _skip_name(name):
                continue
            path = Path(dirpath) / name
            try:
                if path.stat().st_size > MAX_BLOB_BYTES:
                    continue
                files[str(path.relative_to(root))] = hashlib.sha256(path.read_bytes()).hexdigest()
            except OSError:
                continue
    return {"ok": True, "pre_wave_tree_oid": oid, "files": files, "workspace": str(root)}


def rollback_workspace(
    snapshot: dict[str, Any],
    *,
    runner: Callable[..., Any] = subprocess.run,
) -> dict[str, Any]:
    root = Path(snapshot["workspace"])
    oid = str(snapshot["pre_wave_tree_oid"])
    restored = _git(["read-tree", "--reset", "-u", oid], root, runner)
    if int(getattr(restored, "returncode", 1)) != 0:
        raise WaveSnapshotError("WAVE_ROLLBACK_FAILED")
    digest = hashlib.sha256(oid.encode("ascii")).hexdigest()
    return {"ok": True, "rolled_back_to": oid, "rollback_digest": digest}
