"""Per-session exclusive coordinator lock (CC-W1, Crush#3785)."""
from __future__ import annotations

from core.version import APP_VERSION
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


def session_lock_id(slot: str = "", nickname: str = "") -> str:
    slot_s = str(slot or "session").strip().lower() or "session"
    nick = str(nickname or "default").strip() or "default"
    safe = "".join(ch if ch.isalnum() or ch in "._-" else "_" for ch in f"{slot_s}-{nick}")
    return safe[:128]


class SessionLockTable:
    def __init__(self, root: str | Path | None = None) -> None:
        self.root = Path(root) if root is not None else None
        self._lock = threading.Lock()
        self._holders: dict[str, dict[str, Any]] = {}
        self._fds: dict[str, int] = {}

    def _lock_path(self, sid: str) -> Path | None:
        if self.root is None:
            return None
        return self.root / f"session-{sid}.lock"

    def _pid_alive(self, pid: int) -> bool:
        if pid <= 0:
            return False
        try:
            os.kill(pid, 0)
        except OSError:
            return False
        return True

    def acquire(
        self,
        session_id: str,
        *,
        pid: int | None = None,
        device_id: str = "",
        attach_mode: str = "exclusive",
        version: str = APP_VERSION,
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
            path = self._lock_path(sid)
            fd = -1
            if path is not None:
                self.root.mkdir(parents=True, exist_ok=True, mode=0o700)
                if path.exists():
                    try:
                        existing = json.loads(path.read_text(encoding="utf-8"))
                    except (OSError, json.JSONDecodeError, UnicodeDecodeError):
                        existing = {}
                    other_pid = int(existing.get("pid") or 0)
                    if (
                        existing.get("attach_mode") == "exclusive"
                        and mode == "exclusive"
                        and other_pid
                        and other_pid != os.getpid()
                        and self._pid_alive(other_pid)
                    ):
                        raise SessionLockError(SESSION_BUSY_EXCLUSIVE, sid)
                flags = os.O_RDWR | os.O_CREAT
                fd = os.open(path, flags, 0o600)
                try:
                    if os.name != "nt":
                        import fcntl

                        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    os.fchmod(fd, 0o600)
                except OSError as exc:
                    os.close(fd)
                    raise SessionLockError(SESSION_BUSY_EXCLUSIVE, sid) from exc
                self._fds[sid] = fd
                atomic_write_regular_file(path, json.dumps(rec, sort_keys=True).encode("utf-8"), mode=0o600)
            if mode == "exclusive" or current is None:
                self._holders[sid] = rec
        return {"ok": True, **self.telemetry(sid)}

    def release(self, session_id: str) -> None:
        sid = str(session_id)
        with self._lock:
            self._holders.pop(sid, None)
            fd = self._fds.pop(sid, None)
            if fd is not None:
                try:
                    if os.name != "nt":
                        import fcntl

                        fcntl.flock(fd, fcntl.LOCK_UN)
                finally:
                    os.close(fd)
            path = self._lock_path(sid)
            if path is not None:
                try:
                    path.unlink()
                except FileNotFoundError:
                    pass

    def telemetry(self, session_id: str) -> dict[str, Any]:
        sid = str(session_id)
        with self._lock:
            current = self._holders.get(sid)
            if current is None and self.root is not None:
                path = self._lock_path(sid)
                if path is not None and path.exists():
                    try:
                        existing = json.loads(path.read_text(encoding="utf-8"))
                    except (OSError, json.JSONDecodeError, UnicodeDecodeError):
                        existing = {}
                    other_pid = int(existing.get("pid") or 0)
                    if existing.get("attach_mode") == "exclusive" and self._pid_alive(other_pid):
                        current = existing
            busy = bool(current and current.get("attach_mode") == "exclusive")
            clients = 1 if current else 0
            return {"is_busy": busy, "attached_clients": clients, "session_id": session_id}
