"""Safe roaming session resurrection (CC-W2). Spawn-time argv, suspended re-run gate."""
from __future__ import annotations

import json
import os
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any

SESSION_ACTIVE = "ACTIVE"
SESSION_SUSPENDED = "SUSPENDED_AWAITING_SEAL"


def _repo_imports() -> None:
    import sys

    here = Path(__file__).resolve().parent
    root = here.parent
    if str(root) not in sys.path:
        sys.path.insert(0, str(root))
    if str(here) not in sys.path:
        sys.path.insert(0, str(here))


_repo_imports()
from ipc_socket import normalize_session_id, session_socket_path  # noqa: E402


class SessionResurrectionError(ValueError):
    def __init__(self, code: str, detail: str = "") -> None:
        super().__init__(f"{code}: {detail}" if detail else code)
        self.code = code


class SessionIndex:
    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(str(self.path), check_same_thread=False)
        self._conn.execute(
            "CREATE TABLE IF NOT EXISTS sessions ("
            "session_id TEXT PRIMARY KEY, argv_json TEXT NOT NULL, cwd TEXT NOT NULL, "
            "env_profile_id TEXT NOT NULL, state TEXT NOT NULL, client_generation INTEGER NOT NULL, "
            "viewport BLOB, updated_ms INTEGER NOT NULL)"
        )
        self._conn.commit()
        os.chmod(self.path, 0o600)
        self._generation = 0

    def next_client_id(self) -> int:
        with self._lock:
            self._generation += 1
            return self._generation

    def record_spawn(
        self,
        session_name: str,
        *,
        argv: list[str],
        cwd: str,
        env_profile_id: str,
        runtime_dir: str | Path,
    ) -> dict[str, Any]:
        if not argv or not all(isinstance(a, str) and a for a in argv):
            raise SessionResurrectionError("SPAWN_ARGV_REQUIRED")
        sid = normalize_session_id(session_name)
        sock = session_socket_path(runtime_dir, sid)
        gen = self.next_client_id()
        now = int(time.time() * 1000)
        with self._lock:
            self._conn.execute(
                "INSERT OR REPLACE INTO sessions VALUES (?,?,?,?,?,?,?,?)",
                (sid, json.dumps(list(argv)), str(cwd), str(env_profile_id), SESSION_ACTIVE, gen, None, now),
            )
            self._conn.commit()
        return {
            "session_id": sid,
            "socket_path": str(sock),
            "state": SESSION_ACTIVE,
            "client_generation": gen,
            "argv": list(argv),
        }

    def resurrect(self, session_name: str) -> dict[str, Any]:
        sid = normalize_session_id(session_name)
        with self._lock:
            row = self._conn.execute(
                "SELECT argv_json, cwd, env_profile_id, client_generation FROM sessions WHERE session_id=?",
                (sid,),
            ).fetchone()
            if row is None:
                raise SessionResurrectionError("SESSION_UNKNOWN")
            gen = self.next_client_id()
            self._conn.execute(
                "UPDATE sessions SET state=?, client_generation=?, updated_ms=? WHERE session_id=?",
                (SESSION_SUSPENDED, gen, int(time.time() * 1000), sid),
            )
            self._conn.commit()
        return {
            "session_id": sid,
            "argv": json.loads(row[0]),
            "cwd": row[1],
            "env_profile_id": row[2],
            "state": SESSION_SUSPENDED,
            "client_generation": gen,
            "inherited_by_new_tabs": False,
        }

    def close(self) -> None:
        with self._lock:
            self._conn.close()
