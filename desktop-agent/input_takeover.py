"""Hardware vs synthetic input origin, calm guard, double-Esc kill switch."""

from __future__ import annotations

import threading
import time
from typing import Any, Callable

from security.chaos_crypto import GenerationEpochGuard

CALM_WINDOW_MS = 300
DOUBLE_ESC_MS = 350
RELEASE_BUDGET_MS = 12
MAX_TAKEOVER_EVENTS = 256
_TAKEOVER_EVENTS: list[dict[str, str]] = []
_TAKEOVER_EVENTS_LOCK = threading.Lock()


def emit_takeover_event(event: str) -> dict[str, str]:
    rec = {"event": str(event)}
    with _TAKEOVER_EVENTS_LOCK:
        _TAKEOVER_EVENTS.append(rec)
        if len(_TAKEOVER_EVENTS) > MAX_TAKEOVER_EVENTS:
            del _TAKEOVER_EVENTS[:-MAX_TAKEOVER_EVENTS]
    return rec


def help_requested(reason: str = "hardware_key") -> dict[str, str]:
    return emit_takeover_event("node.help_requested")


def control_released() -> dict[str, str]:
    return emit_takeover_event("node.control_released")


def classify_input_origin(event: dict[str, Any]) -> str:
    """Classify input. Injected events without the per-boot marker keep takeover authority."""
    source = str(event.get("source") or "").lower()
    marker = event.get("per_boot_marker")
    event_marker = event.get("event_marker")
    injected_flag = bool(event.get("injected"))
    xtest = bool(event.get("xtest_slave"))
    if source == "x11" and xtest:
        return "SYNTHETIC"
    if marker is not None and event_marker == marker and event.get("inflight_match"):
        return "SYNTHETIC"
    if source == "macos" and event_marker == marker:
        return "SYNTHETIC"
    # DeskDive#182: do not treat LLMHF_INJECTED / RDP / OSK as synthetic by default.
    if injected_flag and marker is not None and event_marker == marker:
        return "SYNTHETIC"
    return "PHYSICAL"


class CalmClickGuard:
    def __init__(self, *, jitter_px: float = 2.0, cancel_px: float = 3.0) -> None:
        self.jitter_px = jitter_px
        self.cancel_px = cancel_px

    def evaluate(self, samples: list[tuple[float, float]]) -> dict[str, Any]:
        if not samples:
            return {"ok": True, "cancel": False}
        x0, y0 = samples[0]
        max_delta = 0.0
        for x, y in samples[1:]:
            max_delta = max(max_delta, abs(x - x0), abs(y - y0))
        if max_delta >= self.cancel_px:
            return {"ok": False, "cancel": True, "state": "PAUSED_USER_TAKEOVER", "delta_px": max_delta}
        return {"ok": True, "cancel": False, "delta_px": max_delta}


class DoubleEscKillSwitch:
    def __init__(self, epoch_guard: GenerationEpochGuard | None = None) -> None:
        self.epoch_guard = epoch_guard or GenerationEpochGuard()
        self._last_esc_ms: float | None = None

    def on_escape(self, now_ms: float, *, release_hook: Callable[[], None] | None = None) -> dict[str, Any]:
        if self._last_esc_ms is not None and (now_ms - self._last_esc_ms) <= DOUBLE_ESC_MS:
            started = time.perf_counter()
            if release_hook:
                release_hook()
            elapsed_ms = (time.perf_counter() - started) * 1000.0
            self.epoch_guard.bump_takeover()
            self._last_esc_ms = None
            emit_takeover_event("node.control_taken")
            return {
                "ok": True,
                "swallow_second_escape": True,
                "released": True,
                "elapsed_ms": elapsed_ms,
                "within_budget": elapsed_ms <= RELEASE_BUDGET_MS,
            }
        self._last_esc_ms = now_ms
        return {"ok": True, "swallow_second_escape": False}
