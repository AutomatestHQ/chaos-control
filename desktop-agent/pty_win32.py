"""Windows ConPTY resize debounce and ordered teardown (CC-W2)."""
from __future__ import annotations

import threading
import time
from typing import Any, Callable
from urllib.parse import urlsplit

DEBOUNCE_MS = 50


class ConPtyError(RuntimeError):
    def __init__(self, code: str, detail: str = "") -> None:
        super().__init__(f"{code}: {detail}" if detail else code)
        self.code = code


class ConPtySession:
    def __init__(
        self,
        *,
        resize_fn: Callable[[int, int], None] | None = None,
        close_fn: Callable[[], None] | None = None,
        clock_ms: Callable[[], float] | None = None,
    ) -> None:
        self._lock = threading.Lock()
        self._alive = True
        self._pending: tuple[int, int] | None = None
        self._last_resize_ms = 0.0
        self._resize_fn = resize_fn or (lambda cols, rows: None)
        self._close_fn = close_fn or (lambda: None)
        self._clock_ms = clock_ms or (lambda: time.monotonic() * 1000.0)
        self.resize_calls = 0
        self.closed = False

    def resize(self, cols: int, rows: int) -> dict[str, Any]:
        now = self._clock_ms()
        with self._lock:
            if not self._alive or self.closed:
                raise ConPtyError("CONPTY_HANDLE_CLOSED")
            self._pending = (int(cols), int(rows))
            if now - self._last_resize_ms < DEBOUNCE_MS:
                return {"ok": True, "debounced": True, "applied": False}
            cols_i, rows_i = self._pending
            self._pending = None
            self._resize_fn(cols_i, rows_i)
            self.resize_calls += 1
            self._last_resize_ms = now
            return {"ok": True, "debounced": False, "applied": True, "cols": cols_i, "rows": rows_i}

    def flush_resize(self) -> dict[str, Any]:
        with self._lock:
            if self._pending is None or not self._alive:
                return {"ok": True, "applied": False}
            cols_i, rows_i = self._pending
            self._pending = None
            self._resize_fn(cols_i, rows_i)
            self.resize_calls += 1
            self._last_resize_ms = self._clock_ms()
            return {"ok": True, "applied": True}

    def shutdown(self, *, close_stdin: Callable[[], None], wait_child: Callable[[], None], drain: Callable[[], None]) -> dict[str, Any]:
        with self._lock:
            if self.closed:
                return {"ok": True, "already_closed": True}
            self._alive = False
        close_stdin()
        wait_child()
        drain()
        with self._lock:
            self._close_fn()
            self.closed = True
        return {"ok": True, "order": ["close_stdin", "wait_child", "drain", "ClosePseudoConsole"]}


def validate_browser_open_url(url: str) -> str:
    raw = str(url or "")
    if any(ch in raw for ch in ("$", "`", ";", "|", "&", "\n", "\r")):
        raise ConPtyError("BROWSER_URL_REJECTED", "shell metacharacters")
    parts = urlsplit(raw)
    scheme = (parts.scheme or "").lower()
    host = (parts.hostname or "").lower()
    if scheme == "https" and host:
        return raw
    if scheme == "http" and host in {"127.0.0.1", "localhost"} and parts.port:
        return raw
    raise ConPtyError("BROWSER_URL_REJECTED", "https or loopback http only")
