"""Workstation-hosted read-only ChaosGraph serving with off-repo 0600 registry."""

from __future__ import annotations

import json
import os
import sqlite3
from pathlib import Path
from typing import Any

from core.safe_fs import atomic_write_regular_file, read_regular_file

DEFAULT_REGISTRY = Path.home() / ".config" / "chaos-control" / "codegraph-registry.json"


class CodeGraphRegistry:
    def __init__(self, registry_path: str | Path | None = None) -> None:
        self.path = Path(registry_path) if registry_path else DEFAULT_REGISTRY
        self._mtime_ns = -1
        self._data: dict[str, Any] = {"repos": {}}

    def write_registry(self, data: dict[str, Any]) -> None:
        payload = json.dumps(data, indent=2, sort_keys=True).encode("utf-8") + b"\n"
        atomic_write_regular_file(self.path, payload, mode=0o600)
        self._mtime_ns = -1
        self.reload_if_changed()

    def reload_if_changed(self) -> dict[str, Any]:
        if not os.path.lexists(self.path):
            self._data = {"repos": {}}
            self._mtime_ns = -1
            return self._data
        st = os.lstat(self.path)
        if st.st_mtime_ns == self._mtime_ns:
            return self._data
        raw = read_regular_file(self.path, limit=1024 * 1024)
        if raw is None:
            raise ValueError("codegraph registry unreadable")
        loaded = json.loads(raw.decode("utf-8"))
        if not isinstance(loaded, dict):
            raise ValueError("codegraph registry must be an object")
        self._data = loaded
        self._mtime_ns = st.st_mtime_ns
        if os.name == "posix":
            os.chmod(self.path, 0o600)
        return self._data

    def explore(self, query: str, *, repo_id: str = "") -> dict[str, Any]:
        data = self.reload_if_changed()
        repos = data.get("repos") if isinstance(data.get("repos"), dict) else {}
        hits: list[dict[str, Any]] = []
        needle = (query or "").strip().lower()
        for rid, meta in sorted(repos.items()):
            if repo_id and rid != repo_id:
                continue
            if not isinstance(meta, dict):
                continue
            db_path = Path(str(meta.get("sqlite_path") or ""))
            if not db_path.is_file():
                continue
            hits.extend(_query_sqlite(db_path, needle, rid))
        return {
            "ok": True,
            "phase0_readonly": True,
            "mutating": False,
            "query": query,
            "hits": hits[:64],
            "repo_count": len(repos),
        }


def _query_sqlite(db_path: Path, needle: str, repo_id: str) -> list[dict[str, Any]]:
    uri = f"file:{db_path.as_posix()}?mode=ro"
    conn = sqlite3.connect(uri, uri=True)
    try:
        conn.row_factory = sqlite3.Row
        tables = {
            row[0]
            for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")
        }
        if "symbols" not in tables:
            return []
        rows = conn.execute(
            "SELECT name, path, line FROM symbols WHERE lower(name) LIKE ? LIMIT 32",
            (f"%{needle}%",),
        ).fetchall()
        return [
            {
                "repo_id": repo_id,
                "name": row["name"],
                "path": row["path"],
                "line": row["line"],
            }
            for row in rows
        ]
    finally:
        conn.close()
