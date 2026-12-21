"""Safe roaming session resurrection (CC-W2). Spawn-time argv, suspended re-run gate."""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any

SESSION_ACTIVE = "ACTIVE"
SESSION_SUSPENDED = "SUSPENDED_AWAITING_SEAL"
# Immutable isolation-tier pin (GHSA-h7m4-392w-vpjj, GHSA-f55r-3mcp-7vvh, #152): higher rank is
# stronger. A resumed session may never run at a weaker tier than the one bound at creation.
ISOLATION_TIERS = {"host": 0, "sandbox": 1, "kernel_sandbox": 2}
DEFAULT_ISOLATION_TIER = "sandbox"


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
        cols = {row[1] for row in self._conn.execute("PRAGMA table_info(sessions)")}
        if "isolation_tier" not in cols:
            self._conn.execute("ALTER TABLE sessions ADD COLUMN isolation_tier TEXT")
        if "tier_mac" not in cols:
            self._conn.execute("ALTER TABLE sessions ADD COLUMN tier_mac TEXT")
        self._conn.commit()
        os.chmod(self.path, 0o600)
        self._tier_key = self._load_tier_key()
        self._generation = 0

    def _load_tier_key(self) -> bytes:
        from core.safe_fs import atomic_write_regular_file
        from core.safe_settings_store import read_owner_settings_bytes

        key_path = self.path.with_name(self.path.name + ".tierkey")
        if not os.path.lexists(key_path):
            atomic_write_regular_file(key_path, secrets.token_hex(32).encode("ascii"), mode=0o600)
        raw = read_owner_settings_bytes(key_path, limit=128).strip()
        if len(raw) != 64:
            raise SessionResurrectionError("ISOLATION_TIER_KEY_INVALID")
        return bytes.fromhex(raw.decode("ascii"))

    def _tier_mac(self, sid: str, argv_json: str, cwd: str, tier: str) -> str:
        msg = json.dumps([sid, argv_json, cwd, tier], separators=(",", ":")).encode("utf-8")
        return hmac.new(self._tier_key, msg, hashlib.sha256).hexdigest()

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
        isolation_tier: str = DEFAULT_ISOLATION_TIER,
    ) -> dict[str, Any]:
        if not argv or not all(isinstance(a, str) and a for a in argv):
            raise SessionResurrectionError("SPAWN_ARGV_REQUIRED")
        if isolation_tier not in ISOLATION_TIERS:
            raise SessionResurrectionError("ISOLATION_TIER_INVALID", str(isolation_tier))
        sid = normalize_session_id(session_name)
        sock = session_socket_path(runtime_dir, sid)
        gen = self.next_client_id()
        now = int(time.time() * 1000)
        argv_json = json.dumps(list(argv))
        mac = self._tier_mac(sid, argv_json, str(cwd), isolation_tier)
        with self._lock:
            row = self._conn.execute(
                "SELECT argv_json, cwd, isolation_tier, tier_mac FROM sessions WHERE session_id=?", (sid,)
            ).fetchone()
            if row is not None:
                pinned = self._verified_tier(sid, row)
                if ISOLATION_TIERS[isolation_tier] < ISOLATION_TIERS[pinned]:
                    raise SessionResurrectionError("ISOLATION_TIER_DOWNGRADE", f"{pinned}->{isolation_tier}")
            self._conn.execute(
                "INSERT OR REPLACE INTO sessions "
                "(session_id, argv_json, cwd, env_profile_id, state, client_generation, viewport, updated_ms, "
                "isolation_tier, tier_mac) VALUES (?,?,?,?,?,?,?,?,?,?)",
                (sid, argv_json, str(cwd), str(env_profile_id), SESSION_ACTIVE, gen, None, now, isolation_tier, mac),
            )
            self._conn.commit()
        return {
            "session_id": sid,
            "socket_path": str(sock),
            "state": SESSION_ACTIVE,
            "client_generation": gen,
            "argv": list(argv),
            "isolation_tier": isolation_tier,
        }

    def _verified_tier(self, sid: str, row: Any) -> str:
        argv_json, cwd, tier, mac = row[0], row[1], row[2], row[3]
        if tier not in ISOLATION_TIERS or not isinstance(mac, str):
            raise SessionResurrectionError("ISOLATION_TIER_UNPINNED")
        if not hmac.compare_digest(mac, self._tier_mac(sid, argv_json, cwd, tier)):
            raise SessionResurrectionError("ISOLATION_TIER_TAMPERED")
        return tier

    def resurrect(self, session_name: str, *, isolation_tier: str | None = None) -> dict[str, Any]:
        sid = normalize_session_id(session_name)
        with self._lock:
            row = self._conn.execute(
                "SELECT argv_json, cwd, env_profile_id, client_generation, isolation_tier, tier_mac "
                "FROM sessions WHERE session_id=?",
                (sid,),
            ).fetchone()
            if row is None:
                raise SessionResurrectionError("SESSION_UNKNOWN")
            pinned = self._verified_tier(sid, (row[0], row[1], row[4], row[5]))
            if isolation_tier is not None and (
                isolation_tier not in ISOLATION_TIERS or ISOLATION_TIERS[isolation_tier] < ISOLATION_TIERS[pinned]
            ):
                raise SessionResurrectionError("ISOLATION_TIER_DOWNGRADE", f"{pinned}->{isolation_tier}")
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
            "isolation_tier": pinned,
        }

    def close(self) -> None:
        with self._lock:
            self._conn.close()
