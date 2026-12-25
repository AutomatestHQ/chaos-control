"""Pipe-EOF browser process-group watchdog (#144)."""

from __future__ import annotations

import os
import signal
import time
from pathlib import Path
from typing import Any, Callable

WATCHDOG_REAP_S = 2.0


class BrowserWatchdog:
    def __init__(
        self,
        *,
        killpg: Callable[[int, int], None] = os.killpg,
        clock: Callable[[], float] = time.monotonic,
        sleeper: Callable[[float], None] = time.sleep,
    ) -> None:
        self._killpg = killpg
        self._clock = clock
        self._sleep = sleeper
        self.pgid: int | None = None
        self.pid: int | None = None
        self.profile_dir: Path | None = None

    def attach(self, pid: int, profile_dir: str | os.PathLike[str] | None = None) -> None:
        self.pid = int(pid)
        self.pgid = int(os.getpgid(pid))
        self.profile_dir = Path(profile_dir) if profile_dir else None

    def _group_alive(self) -> bool:
        if self.pid is not None:
            try:
                waited, _status = os.waitpid(self.pid, os.WNOHANG)
                if waited == self.pid:
                    return False
            except ChildProcessError:
                pass
            try:
                os.kill(self.pid, 0)
            except OSError:
                return False
            # Zombie leaders still answer kill(pid, 0); treat a missing /proc stat as gone.
            stat_path = Path(f"/proc/{self.pid}/stat")
            if stat_path.exists():
                try:
                    raw_stat = stat_path.read_text(encoding="utf-8")
                    rparen = raw_stat.rfind(")")
                    if rparen != -1:
                        tail = raw_stat[rparen + 2 :].split()
                        if tail and tail[0] == "Z":
                            return False
                except (OSError, IndexError):
                    pass
        if self.pgid is None:
            return False
        own_pgrp = os.getpgrp() if hasattr(os, "getpgrp") else None
        if own_pgrp is not None and self.pgid == own_pgrp:
            if self.pid is None:
                return False
            try:
                os.kill(self.pid, 0)
                return True
            except OSError:
                return False
        try:
            os.killpg(self.pgid, 0)
            return True
        except OSError:
            return False

    def _signal_target(self, sig: int) -> None:
        own_pgrp = os.getpgrp() if hasattr(os, "getpgrp") else None
        if own_pgrp is not None and self.pgid == own_pgrp:
            if self.pid is not None:
                os.kill(self.pid, sig)
            return
        if self.pgid is not None:
            self._killpg(self.pgid, sig)

    def reap(self, *, timeout_s: float = WATCHDOG_REAP_S) -> dict[str, Any]:
        if self.pgid is None:
            return {"ok": True, "reaped": False}
        deadline = self._clock() + float(timeout_s)
        try:
            self._signal_target(signal.SIGTERM)
        except OSError:
            pass
        while self._clock() < deadline:
            if not self._group_alive():
                self._cleanup_profile()
                return {"ok": True, "reaped": True, "pgid": self.pgid}
            self._sleep(0.05)
        try:
            self._signal_target(signal.SIGKILL)
        except OSError:
            pass
        self._cleanup_profile()
        alive = self._group_alive()
        return {"ok": not alive, "reaped": not alive, "pgid": self.pgid}

    def on_pipe_eof(self) -> dict[str, Any]:
        return self.reap()

    def _cleanup_profile(self) -> None:
        if self.profile_dir is None:
            return
        owner = self.profile_dir / ".owner"
        try:
            if owner.exists() and not owner.is_symlink():
                owner.unlink()
        except OSError:
            pass


def sweep_unlocked_profile(profile_dir: str | os.PathLike[str]) -> dict[str, Any]:
    path = Path(profile_dir)
    lock = path / "SingletonLock"
    owner = path / ".owner"
    stale = False
    if lock.exists() or lock.is_symlink():
        try:
            raw = os.readlink(lock) if lock.is_symlink() else lock.read_text(encoding="utf-8")[:64]
            pid = int(str(raw).strip().rsplit("-", 1)[-1])
            os.kill(pid, 0)
        except (OSError, ValueError):
            stale = True
    if stale:
        try:
            if lock.is_symlink() or lock.exists():
                lock.unlink()
        except OSError:
            pass
        try:
            if owner.exists():
                owner.unlink()
        except OSError:
            pass
    return {"ok": True, "stale": stale, "profile": str(path)}
