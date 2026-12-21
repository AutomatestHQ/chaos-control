"""LSP heap/lock lifecycle and healthy-uptime retry reset (#141)."""

from __future__ import annotations

import os
import time
from pathlib import Path
from typing import Any, Callable

LSP_HEAP_CAP = "-Xmx1024m"
POST_EXIT_GRACE_S = 3.0
HEALTHY_RETRY_RESET_S = 60.0
WORKSPACE_LOCK_BUSY = "WORKSPACE_LOCK_BUSY"


class StdioWorkerRetry:
    def __init__(self, *, clock: Callable[[], float] = time.monotonic) -> None:
        self._clock = clock
        self.failures = 0
        self._healthy_since: float | None = None

    def mark_failure(self) -> int:
        self.failures += 1
        self._healthy_since = None
        return self.failures

    def mark_healthy(self) -> int:
        now = self._clock()
        if self._healthy_since is None:
            self._healthy_since = now
        elif now - self._healthy_since >= HEALTHY_RETRY_RESET_S:
            self.failures = 0
        return self.failures


class LspWorkspaceLock:
    def __init__(self, data_dir: str | os.PathLike[str]) -> None:
        self.data_dir = Path(data_dir)
        self.lock_path = self.data_dir / ".chaos-lsp.lock"
        self._fd: int | None = None

    def acquire(self, *, blocking: bool = False) -> dict[str, Any]:
        self.data_dir.mkdir(parents=True, exist_ok=True)
        fd = os.open(self.lock_path, os.O_RDWR | os.O_CREAT, 0o600)
        try:
            import fcntl

            flags = fcntl.LOCK_EX if blocking else (fcntl.LOCK_EX | fcntl.LOCK_NB)
            fcntl.flock(fd, flags)
        except BlockingIOError:
            os.close(fd)
            return {"ok": False, "error_code": WORKSPACE_LOCK_BUSY}
        except ImportError:
            os.close(fd)
            return {"ok": False, "error_code": WORKSPACE_LOCK_BUSY, "reason": "fcntl_unavailable"}
        self._fd = fd
        return {"ok": True, "lock": str(self.lock_path)}

    def release(self) -> None:
        if self._fd is None:
            return
        try:
            import fcntl

            fcntl.flock(self._fd, fcntl.LOCK_UN)
        except (ImportError, OSError):
            pass
        os.close(self._fd)
        self._fd = None


def lsp_launch_env(base: dict[str, str] | None = None) -> dict[str, str]:
    env = dict(os.environ if base is None else base)
    env["BROWSER"] = "none"
    existing = str(env.get("JAVA_TOOL_OPTIONS") or "")
    if LSP_HEAP_CAP not in existing.split():
        env["JAVA_TOOL_OPTIONS"] = (existing + " " + LSP_HEAP_CAP).strip()
    return env


def wait_after_exit(
    proc: Any,
    *,
    grace_s: float = POST_EXIT_GRACE_S,
    clock: Callable[[], float] = time.monotonic,
    sleeper: Callable[[float], None] = time.sleep,
    terminate: Callable[[], None] | None = None,
) -> dict[str, Any]:
    """Wait up to 3.0s after exit before TerminateProcess so stdout can drain."""
    deadline = clock() + float(grace_s)
    while clock() < deadline:
        if proc.poll() is not None:
            return {"ok": True, "exited": True, "grace_s": grace_s, "terminated": False}
        sleeper(0.05)
    if proc.poll() is None and terminate is not None:
        terminate()
        return {"ok": True, "exited": proc.poll() is not None, "grace_s": grace_s, "terminated": True}
    return {"ok": proc.poll() is not None, "exited": proc.poll() is not None, "grace_s": grace_s, "terminated": False}
