"""Priority control-plane lane plus coalesced PTY streaming (CC-W2)."""
from __future__ import annotations

import collections
import threading
import time
from typing import Any

CONTROL_KINDS = frozenset({"STOP", "LEASE", "PING"})
OSC133_C = "\x1b]133;C"
OSC133_D = "\x1b]133;D;"
MAX_COMMAND_RECEIPTS = 512


class PtyBackpressureError(RuntimeError):
    def __init__(self, code: str, detail: str = "") -> None:
        super().__init__(f"{code}: {detail}" if detail else code)
        self.code = code


class PtyLane:
    def __init__(self, *, max_bytes: int = 1_048_576, coalesce_ms: float = 16.0) -> None:
        if max_bytes < 1024:
            raise ValueError("max_bytes too small")
        self.max_bytes = int(max_bytes)
        self.coalesce_ms = float(coalesce_ms)
        self._control: collections.deque[dict[str, Any]] = collections.deque()
        self._bulk = bytearray()
        self._lock = threading.Lock()
        self._cv = threading.Condition(self._lock)
        self.dropped_bulk_bytes = 0
        self._osc_buf = ""
        self.command_receipts: list[dict[str, Any]] = []
        self._cmd_started: float | None = None

    def push_control(self, kind: str, payload: dict[str, Any] | None = None) -> None:
        if kind not in CONTROL_KINDS:
            raise PtyBackpressureError("CONTROL_KIND_INVALID", kind)
        with self._cv:
            self._control.append({"kind": kind, "payload": payload or {}, "ts": time.perf_counter()})
            self._cv.notify_all()

    def push_pty(self, chunk: bytes) -> None:
        if not isinstance(chunk, (bytes, bytearray)):
            raise TypeError("chunk must be bytes")
        with self._cv:
            overflow = len(self._bulk) + len(chunk) - self.max_bytes
            if overflow > 0:
                drop = min(len(self._bulk), overflow)
                del self._bulk[:drop]
                self.dropped_bulk_bytes += drop
                overflow -= drop
                if overflow > 0:
                    chunk = chunk[overflow:]
                    self.dropped_bulk_bytes += overflow
            self._bulk.extend(chunk)
            self._harvest_osc(chunk.decode("utf-8", "replace"))
            self._cv.notify_all()

    def pop_control(self, timeout_s: float = 0.012) -> dict[str, Any] | None:
        deadline = time.perf_counter() + timeout_s
        with self._cv:
            while not self._control:
                remaining = deadline - time.perf_counter()
                if remaining <= 0:
                    return None
                self._cv.wait(remaining)
            return self._control.popleft()

    def drain_bulk(self) -> bytes:
        with self._lock:
            out = bytes(self._bulk)
            self._bulk.clear()
            return out

    def _harvest_osc(self, text: str) -> None:
        self._osc_buf += text
        while True:
            c_at = self._osc_buf.find(OSC133_C)
            d_at = self._osc_buf.find(OSC133_D)
            if c_at != -1 and (d_at == -1 or c_at < d_at):
                self._cmd_started = time.perf_counter()
                self._osc_buf = self._osc_buf[c_at + len(OSC133_C) :]
                continue
            if d_at != -1:
                rest = self._osc_buf[d_at + len(OSC133_D) :]
                code_txt = rest.split("\x07", 1)[0].split("\x1b", 1)[0]
                try:
                    exit_code = int(code_txt)
                except ValueError:
                    exit_code = None
                started = self._cmd_started
                self.command_receipts.append(
                    {
                        "exit_code": exit_code,
                        "duration_ms": None if started is None else (time.perf_counter() - started) * 1000.0,
                    }
                )
                if len(self.command_receipts) > MAX_COMMAND_RECEIPTS:
                    del self.command_receipts[:-MAX_COMMAND_RECEIPTS]
                self._cmd_started = None
                self._osc_buf = rest
                continue
            if len(self._osc_buf) > 4096:
                self._osc_buf = self._osc_buf[-64:]
            break
