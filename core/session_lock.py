"""Per-session exclusive coordinator lock (CC-W1, Crush#3785)."""
from __future__ import annotations

import json
import os
import threading
import time
from pathlib import Path
from typing import Any

from core.safe_fs import atomic_write_regular_file

SESSION_BUSY_EXCLUSIVE = "SESSION_BUSY_EXCLUSIVE"


class SessionLockError(RuntimeError):
    def __init__(self, code: str, detail: str = "") -> None:
        super().__init__(f"{code}: {detail}" if detail else code)
        self.code = code


class SessionLockTable:
    def __init__(self, root: str | Path | None = None) -> None:
        self.root = Path(root) if root is not None else None
        self._lock = threading.Lock()
        self._holders: dict[str, dict[str, Any]] = {}

    def acquire(
        self,
        session_id: str,
        *,
        pid: int | None = None,
        device_id: str = "",
        attach_mode: str = "exclusive",
        version: str = "4.0.0",
    ) -> dict[str, Any]:
        sid = str(session_id or "").strip()
        if not sid:
            raise SessionLockError("SESSION_ID_INVALID")
        mode = str(attach_mode or "exclusive")
        if mode not in {"exclusive", "mirror"}:
            raise SessionLockError("SESSION_MODE_INVALID")
        rec = {
            "pid": int(pid if pid is not None else os.getpid()),
            "version": version,
            "device_id": device_id,
            "started_at_ms": int(time.time() * 1000),
            "attach_mode": mode,
        }
        with self._lock:
            current = self._holders.get(sid)
            if current and current.get("attach_mode") == "exclusive" and mode == "exclusive":
                raise SessionLockError(SESSION_BUSY_EXCLUSIVE, sid)
            if current and mode == "exclusive" and current.get("attach_mode") == "mirror":
                raise SessionLockError(SESSION_BUSY_EXCLUSIVE, sid)
            if mode == "exclusive" or current is None:
                self._holders[sid] = rec
            if self.root is not None:
                self.root.mkdir(parents=True, exist_ok=True, mode=0o700)
                path = self.root / f"session-{sid}.lock"
                atomic_write_regular_file(path, json.dumps(rec, sort_keys=True).encode("utf-8"), mode=0o600)
        return {"ok": True, **self.telemetry(sid)}

    def release(self, session_id: str) -> None:
        with self._lock:
            self._holders.pop(str(session_id), None)

    def telemetry(self, session_id: str) -> dict[str, Any]:
        with self._lock:
            current = self._holders.get(str(session_id))
            busy = bool(current and current.get("attach_mode") == "exclusive")
            clients = 1 if current else 0
            return {"is_busy": busy, "attached_clients": clients, "session_id": session_id}
