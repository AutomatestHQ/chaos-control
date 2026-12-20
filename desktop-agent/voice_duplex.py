"""Full-duplex voice seams: silent-mic quota guard, barge-in, self-echo suppression."""

from __future__ import annotations

import time
from typing import Any, Callable


class VoiceDuplexSession:
    def __init__(
        self,
        *,
        offline_strict: bool = True,
        barge_in_budget_ms: float = 150.0,
        idle_mute_s: float = 45.0,
    ) -> None:
        self.offline_strict = offline_strict
        self.barge_in_budget_ms = barge_in_budget_ms
        self.idle_mute_s = idle_mute_s
        self.packets_sent = 0
        self.tts_active = False
        self.motor_queued = 0
        self._tts_started_at: float | None = None
        self._last_voice_at = time.monotonic()

    def maybe_transmit(self, *, mic_silent: bool, screen_unchanged: bool) -> dict[str, Any]:
        if mic_silent and screen_unchanged:
            return {"ok": True, "packets": 0, "reason": "silent_mic_and_unchanged_screen"}
        self.packets_sent += 1
        self._last_voice_at = time.monotonic()
        return {"ok": True, "packets": 1}

    def on_user_speech(self, abort_tts: Callable[[], None] | None = None, abort_motor: Callable[[], None] | None = None) -> dict[str, Any]:
        started = time.perf_counter()
        if abort_tts:
            abort_tts()
        if abort_motor:
            abort_motor()
        self.tts_active = False
        self.motor_queued = 0
        elapsed_ms = (time.perf_counter() - started) * 1000.0
        return {
            "ok": elapsed_ms <= self.barge_in_budget_ms,
            "barge_in_ms": elapsed_ms,
            "tts_aborted": True,
            "motor_aborted": True,
        }

    def suppress_self_echo(self, transcript: str, *, now: float | None = None) -> bool:
        if self._tts_started_at is None:
            return False
        ts = time.monotonic() if now is None else now
        return (ts - self._tts_started_at) <= 3.0 and bool(transcript)

    def start_tts(self) -> None:
        self.tts_active = True
        self._tts_started_at = time.monotonic()

    def idle_should_mute(self, now: float | None = None) -> bool:
        ts = time.monotonic() if now is None else now
        return (ts - self._last_voice_at) >= self.idle_mute_s
