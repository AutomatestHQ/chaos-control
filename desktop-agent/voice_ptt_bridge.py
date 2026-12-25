#!/usr/bin/env python3
"""0-VRAM Offline Push-to-Talk Voice Bridge (CC-1 / Wave RD-W11, Handy clean-room pattern).

Hard invariants:
  - 0 MiB GPU VRAM allocated (`device == "cpu"` enforced; CUDA/MPS/ROCm rejected).
  - Silero VAD v6.2 (MIT) + NVIDIA Parakeet TDT 0.6B v3 (CC-BY-4.0) CPU-pinned allowlist.
  - Legacy non-commercial Moonshine checkpoints fail closed (`MOONSHINE_NONCOMMERCIAL_BLOCKED`).
  - Hardware-origin physical push-to-talk keydown/release strictly required (`ADR-007`).
  - Confirmed text injection requires active `generation_epoch` and unchanged focused target window
    (halts immediately on Stop Guide / focus switch).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable, Sequence

PTT_HARDWARE_ORIGIN_REQUIRED = "PTT_HARDWARE_ORIGIN_REQUIRED"
GPU_VRAM_FORBIDDEN_FOR_PTT = "GPU_VRAM_FORBIDDEN_FOR_PTT"
MOONSHINE_NONCOMMERCIAL_BLOCKED = "MOONSHINE_NONCOMMERCIAL_BLOCKED"
STT_MODEL_NOT_ALLOWLISTED = "STT_MODEL_NOT_ALLOWLISTED"
USER_STOPPED_GUIDE = "USER_STOPPED_GUIDE"
FOCUS_SWITCH_HALT = "FOCUS_SWITCH_HALT"
GENERATION_EPOCH_STALE = "GENERATION_EPOCH_STALE"

ALLOWED_VAD_MODELS: frozenset[str] = frozenset({"silero-vad-v6.2"})
ALLOWED_STT_MODELS: frozenset[str] = frozenset({"nvidia/parakeet-tdt-0.6b-v3", "parakeet-tdt-0.6b-v3"})
FORBIDDEN_MODEL_SUBSTRINGS: tuple[str, ...] = ("moonshine",)
MAX_PTT_AUDIO_FRAMES = 4096
MAX_PTT_FRAME_BYTES = 64 * 1024
MAX_PTT_TOTAL_BYTES = 16 * 1024 * 1024


class VoicePttError(PermissionError):
    """Fail-closed PTT voice pipeline policy violation."""

    def __init__(self, code: str, detail: str = "") -> None:
        super().__init__(f"{code}: {detail}" if detail else code)
        self.code = code


@dataclass(frozen=True)
class HardwareKeyEvent:
    event_type: str  # "keydown" | "keyup"
    keycode: str
    hardware_origin: bool
    generation_epoch: int
    focused_window_id: str


def validate_ptt_model_manifest(
    *,
    vad_model: str = "silero-vad-v6.2",
    stt_model: str = "nvidia/parakeet-tdt-0.6b-v3",
    device: str = "cpu",
    estimated_vram_mib: int = 0,
) -> dict[str, Any]:
    """Enforce 0-VRAM CPU-pinned Silero VAD v6.2 + Parakeet TDT 0.6B v3 and block Moonshine."""
    dev = str(device or "").strip().lower()
    if (
        dev != "cpu"
        or isinstance(estimated_vram_mib, bool)
        or not isinstance(estimated_vram_mib, int)
        or estimated_vram_mib != 0
    ):
        raise VoicePttError(
            GPU_VRAM_FORBIDDEN_FOR_PTT,
            f"Push-to-talk must stay 0 MiB VRAM on CPU (got device={device!r}, vram={estimated_vram_mib!r})",
        )
    vad_norm = str(vad_model or "").strip().lower()
    stt_norm = str(stt_model or "").strip().lower()
    if any(tok in stt_norm or tok in vad_norm for tok in FORBIDDEN_MODEL_SUBSTRINGS):
        raise VoicePttError(
            MOONSHINE_NONCOMMERCIAL_BLOCKED,
            f"Legacy non-commercial Moonshine checkpoint blocked: {stt_model!r}",
        )
    if vad_norm not in ALLOWED_VAD_MODELS:
        raise VoicePttError(STT_MODEL_NOT_ALLOWLISTED, f"VAD model not allowlisted: {vad_model!r}")
    if stt_norm not in ALLOWED_STT_MODELS:
        raise VoicePttError(STT_MODEL_NOT_ALLOWLISTED, f"STT model not allowlisted: {stt_model!r}")
    return {
        "ok": True,
        "vad_model": vad_norm,
        "stt_model": stt_norm,
        "device": "cpu",
        "vram_allocated_mib": 0,
        "max_approvals": 1,
    }


def segment_speech_vad_cpu(
    pcm_frames: Sequence[bytes],
    *,
    vad_fn: Callable[[bytes], bool] | None = None,
    energy_threshold: int = 2,
) -> list[bytes]:
    """Segment active speech chunks on CPU (Silero VAD v6.2 callable or pure-stdlib fallback)."""
    speech: list[bytes] = []
    for frame in pcm_frames:
        if not frame:
            continue
        is_speech = bool(vad_fn(frame)) if vad_fn is not None else (max(frame) >= energy_threshold)
        if is_speech:
            speech.append(bytes(frame))
    return speech


class ZeroVramPttBridge:
    """Hardware-gated 0-VRAM offline push-to-talk bridge with Stop Guide & focus-switch halts."""

    def __init__(
        self,
        *,
        vad_model: str = "silero-vad-v6.2",
        stt_model: str = "nvidia/parakeet-tdt-0.6b-v3",
        device: str = "cpu",
        generation_epoch: int = 1,
        vad_fn: Callable[[bytes], bool] | None = None,
        transcribe_fn: Callable[[list[bytes]], str] | None = None,
        inject_fn: Callable[[str, str], None] | None = None,
    ) -> None:
        self.manifest = validate_ptt_model_manifest(
            vad_model=vad_model,
            stt_model=stt_model,
            device=device,
            estimated_vram_mib=0,
        )
        self.vram_allocated_mib = 0
        if isinstance(generation_epoch, bool) or not isinstance(generation_epoch, int):
            raise VoicePttError(GENERATION_EPOCH_STALE, "generation_epoch must be a non-bool integer")
        self.generation_epoch = generation_epoch
        self.stop_guide_active = False
        self._capturing = False
        self._bound_window_id: str | None = None
        self._audio_frames: list[bytes] = []
        self._total_audio_bytes: int = 0
        self._vad_fn = vad_fn
        self._transcribe_fn = transcribe_fn or (lambda chunks: "" if not chunks else "[cpu-parakeet-transcript]")
        self._inject_fn = inject_fn

    def _reset_capture_state(self) -> None:
        self._capturing = False
        self._bound_window_id = None
        self._audio_frames.clear()
        self._total_audio_bytes = 0

    def trigger_stop_guide(self) -> None:
        self.stop_guide_active = True
        self.generation_epoch += 1
        self._reset_capture_state()

    def on_keydown(self, event: HardwareKeyEvent) -> dict[str, Any]:
        if self.stop_guide_active:
            raise VoicePttError(USER_STOPPED_GUIDE, "Stop Guide active; PTT capture halted")
        if event.event_type != "keydown" or not event.hardware_origin:
            raise VoicePttError(PTT_HARDWARE_ORIGIN_REQUIRED, "Physical hardware-origin keydown required (ADR-007)")
        if event.generation_epoch != self.generation_epoch:
            raise VoicePttError(GENERATION_EPOCH_STALE, "Stale generation_epoch on PTT keydown")
        self._reset_capture_state()
        self._capturing = True
        self._bound_window_id = event.focused_window_id
        return {"ok": True, "capturing": True, "vram_allocated_mib": 0, "window_id": self._bound_window_id}

    def push_audio_frame(self, pcm_chunk: bytes) -> None:
        if self.stop_guide_active:
            raise VoicePttError(USER_STOPPED_GUIDE, "Stop Guide active; audio dropped")
        if not self._capturing:
            raise VoicePttError(PTT_HARDWARE_ORIGIN_REQUIRED, "Cannot capture audio without active hardware PTT keydown")
        if not isinstance(pcm_chunk, (bytes, bytearray, memoryview)):
            raise VoicePttError("PTT_AUDIO_FRAME_INVALID", "Audio frame must be bytes, bytearray, or memoryview")
        if len(pcm_chunk) > MAX_PTT_FRAME_BYTES:
            raise VoicePttError("PTT_AUDIO_FRAME_TOO_LARGE", f"Audio frame exceeds {MAX_PTT_FRAME_BYTES} bytes")
        if len(self._audio_frames) >= MAX_PTT_AUDIO_FRAMES:
            raise VoicePttError("PTT_AUDIO_BUFFER_CAP", f"PTT audio frame buffer cap ({MAX_PTT_AUDIO_FRAMES} frames) reached")
        if self._total_audio_bytes + len(pcm_chunk) > MAX_PTT_TOTAL_BYTES:
            raise VoicePttError("PTT_AUDIO_TOTAL_BYTES_CAP", f"PTT audio total bytes cap ({MAX_PTT_TOTAL_BYTES}) exceeded")
        chunk_bytes = bytes(pcm_chunk)
        self._audio_frames.append(chunk_bytes)
        self._total_audio_bytes += len(chunk_bytes)

    def on_keyup_and_inject(
        self,
        event: HardwareKeyEvent,
        *,
        current_focused_window_id: str,
    ) -> dict[str, Any]:
        try:
            if self.stop_guide_active:
                raise VoicePttError(USER_STOPPED_GUIDE, "Stop Guide active; injection aborted")
            if not self._capturing:
                raise VoicePttError(PTT_HARDWARE_ORIGIN_REQUIRED, "Keyup received without active hardware PTT capture")
            if event.event_type != "keyup" or not event.hardware_origin:
                raise VoicePttError(PTT_HARDWARE_ORIGIN_REQUIRED, "Physical hardware-origin keyup required (ADR-007)")
            if event.generation_epoch != self.generation_epoch:
                raise VoicePttError(GENERATION_EPOCH_STALE, "Stale generation_epoch on PTT release")
            if not self._bound_window_id or current_focused_window_id != self._bound_window_id:
                raise VoicePttError(
                    FOCUS_SWITCH_HALT,
                    f"Focused window changed ({self._bound_window_id!r} -> {current_focused_window_id!r}); injection halted",
                )
            frames = list(self._audio_frames)
        finally:
            self._reset_capture_state()
        speech = segment_speech_vad_cpu(frames, vad_fn=self._vad_fn)
        transcript = str(self._transcribe_fn(speech) or "").strip() if speech else ""
        if transcript and self._inject_fn is not None:
            self._inject_fn(current_focused_window_id, transcript)
        return {
            "ok": True,
            "injected": bool(transcript),
            "transcript": transcript,
            "speech_frames": len(speech),
            "window_id": current_focused_window_id,
            "vram_allocated_mib": 0,
            "max_approvals": 1,
        }
