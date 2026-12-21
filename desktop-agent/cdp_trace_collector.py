"""Zero-leak CDP trace collector (#149; chrome-devtools-mcp #3078, #3692; GHSA-3pvj-jv98-qhjq).

* Async call stacks are enabled only inside an active trace window and always reset with
  ``Debugger.setAsyncCallStackDepth {maxDepth: 0}`` on stop, error, or close.
* ``Tracing.dataCollected`` chunks are streamed straight to disk; nothing accumulates in RAM.
* Output lives in a ``0700`` owner-verified directory (never a shared ``/tmp`` fallback) and the
  file is created ``O_CREAT | O_EXCL | O_NOFOLLOW`` with mode ``0600``.
* Total bytes are bounded; overrun stops collection and marks the trace truncated.
"""

from __future__ import annotations

import json
import os
import stat
from pathlib import Path
from typing import Any, Callable

TRACE_DIR_INSECURE = "TRACE_DIR_INSECURE"
TRACE_NOT_ACTIVE = "TRACE_NOT_ACTIVE"
TRACE_ALREADY_ACTIVE = "TRACE_ALREADY_ACTIVE"
DEFAULT_MAX_BYTES = 512 * 1024 * 1024
ACTIVE_ASYNC_DEPTH = 32


class TraceCollectorError(RuntimeError):
    def __init__(self, code: str, detail: str = "") -> None:
        super().__init__(f"{code}: {detail}" if detail else code)
        self.code = code


def verify_private_dir(path: str | Path) -> Path:
    p = Path(path)
    st = os.lstat(p)
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        raise TraceCollectorError(TRACE_DIR_INSECURE, "trace dir must be a real directory")
    if hasattr(os, "geteuid") and st.st_uid != os.geteuid():
        raise TraceCollectorError(TRACE_DIR_INSECURE, "trace dir not owned by current user")
    if os.name != "nt" and stat.S_IMODE(st.st_mode) & 0o077:
        raise TraceCollectorError(TRACE_DIR_INSECURE, "trace dir must be 0700")
    return p


class CdpTraceCollector:
    """Drive one bounded trace window over an injected CDP ``send(method, params)`` callable."""

    def __init__(
        self,
        send: Callable[[str, dict[str, Any]], Any],
        out_dir: str | Path,
        *,
        max_bytes: int = DEFAULT_MAX_BYTES,
    ) -> None:
        self._send = send
        self.out_dir = verify_private_dir(out_dir)
        self.max_bytes = int(max_bytes)
        self._fd: int | None = None
        self.path: Path | None = None
        self.bytes_written = 0
        self.events_written = 0
        self.truncated = False
        self.async_depth = 0

    @property
    def active(self) -> bool:
        return self._fd is not None

    def start(self, name: str, *, categories: str = "devtools.timeline,v8.execute") -> Path:
        if self.active:
            raise TraceCollectorError(TRACE_ALREADY_ACTIVE)
        safe = "".join(ch for ch in str(name) if ch.isalnum() or ch in "-_")[:64] or "trace"
        verify_private_dir(self.out_dir)
        path = self.out_dir / f"{safe}.trace.json"
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
        fd = os.open(path, flags, 0o600)
        try:
            os.write(fd, b'{"traceEvents":[')
            self._fd = fd
            self.path = path
            self.bytes_written = 0
            self.events_written = 0
            self.truncated = False
            self._send("Debugger.setAsyncCallStackDepth", {"maxDepth": ACTIVE_ASYNC_DEPTH})
            self.async_depth = ACTIVE_ASYNC_DEPTH
            self._send("Tracing.start", {"categories": categories, "transferMode": "ReportEvents"})
        except BaseException:
            self._teardown(error=True)
            raise
        return path

    def on_data_collected(self, params: dict[str, Any]) -> None:
        """Handle one ``Tracing.dataCollected`` event: stream its values to disk, keep nothing."""
        if not self.active or self.truncated:
            return
        values = params.get("value") if isinstance(params, dict) else None
        if not isinstance(values, list):
            return
        assert self._fd is not None
        parts: list[bytes] = []
        for item in values:
            blob = json.dumps(item, separators=(",", ":")).encode("utf-8")
            prefix = b"," if self.events_written else b""
            if self.bytes_written + len(prefix) + len(blob) > self.max_bytes:
                self.truncated = True
                break
            parts.append(prefix + blob)
            self.bytes_written += len(prefix) + len(blob)
            self.events_written += 1
        if parts:
            data = memoryview(b"".join(parts))
            while data:
                n = os.write(self._fd, data)
                data = data[n:]

    def stop(self) -> dict[str, Any]:
        if not self.active:
            raise TraceCollectorError(TRACE_NOT_ACTIVE)
        try:
            self._send("Tracing.end", {})
        finally:
            self._teardown(error=False)
        return {
            "ok": True,
            "path": str(self.path),
            "bytes": self.bytes_written,
            "events": self.events_written,
            "truncated": self.truncated,
            "async_depth": self.async_depth,
        }

    def close(self) -> None:
        if self.active:
            self._teardown(error=True)

    def _teardown(self, *, error: bool) -> None:
        try:
            self._send("Debugger.setAsyncCallStackDepth", {"maxDepth": 0})
        except Exception:
            pass
        self.async_depth = 0
        fd, self._fd = self._fd, None
        if fd is not None:
            try:
                os.write(fd, b"]," + json.dumps({"truncated": self.truncated, "aborted": error}).encode()[1:])
                os.fsync(fd)
            finally:
                os.close(fd)

    def __enter__(self) -> "CdpTraceCollector":
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close()
