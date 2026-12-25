#!/usr/bin/env python3
"""Unit tests for CC-1 0-VRAM Offline Push-to-Talk Voice Bridge (Silero VAD v6.2 + Parakeet v3)."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
for p in (REPO_ROOT, REPO_ROOT / "desktop-agent"):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

from voice_ptt_bridge import (  # noqa: E402
    FOCUS_SWITCH_HALT,
    GENERATION_EPOCH_STALE,
    GPU_VRAM_FORBIDDEN_FOR_PTT,
    MOONSHINE_NONCOMMERCIAL_BLOCKED,
    PTT_HARDWARE_ORIGIN_REQUIRED,
    USER_STOPPED_GUIDE,
    HardwareKeyEvent,
    VoicePttError,
    ZeroVramPttBridge,
    validate_ptt_model_manifest,
)


class VoicePttZeroVramTests(unittest.TestCase):
    def test_zero_vram_manifest_and_moonshine_block(self) -> None:
        ok = validate_ptt_model_manifest()
        self.assertTrue(ok["ok"])
        self.assertEqual(ok["vram_allocated_mib"], 0)
        self.assertEqual(ok["device"], "cpu")

        with self.assertRaises(VoicePttError) as gpu_err:
            validate_ptt_model_manifest(device="cuda:0", estimated_vram_mib=512)
        self.assertEqual(gpu_err.exception.code, GPU_VRAM_FORBIDDEN_FOR_PTT)

        with self.assertRaises(VoicePttError) as moon_err:
            validate_ptt_model_manifest(stt_model="usefulsensors/moonshine-base-es")
        self.assertEqual(moon_err.exception.code, MOONSHINE_NONCOMMERCIAL_BLOCKED)

    def test_hardware_origin_keydown_and_focus_switch_and_stop_guide_halts(self) -> None:
        injected: list[tuple[str, str]] = []
        bridge = ZeroVramPttBridge(
            generation_epoch=7,
            transcribe_fn=lambda chunks: f"words:{len(chunks)}",
            inject_fn=lambda wid, text: injected.append((wid, text)),
        )
        self.assertEqual(bridge.vram_allocated_mib, 0)

        # Synthetic keydown rejected (ADR-007)
        with self.assertRaises(VoicePttError) as syn:
            bridge.on_keydown(HardwareKeyEvent("keydown", "F13", False, 7, "win-editor"))
        self.assertEqual(syn.exception.code, PTT_HARDWARE_ORIGIN_REQUIRED)

        # Valid hardware keydown -> speech -> keyup into same focused window
        bridge.on_keydown(HardwareKeyEvent("keydown", "F13", True, 7, "win-editor"))
        bridge.push_audio_frame(b"\x00\x00")  # silence
        bridge.push_audio_frame(b"\x10\x20")  # speech
        res = bridge.on_keyup_and_inject(
            HardwareKeyEvent("keyup", "F13", True, 7, "win-editor"),
            current_focused_window_id="win-editor",
        )
        self.assertTrue(res["ok"])
        self.assertEqual(res["vram_allocated_mib"], 0)
        self.assertEqual(injected, [("win-editor", "words:1")])

        # Focus switch halts injection
        bridge.on_keydown(HardwareKeyEvent("keydown", "F13", True, 7, "win-editor"))
        bridge.push_audio_frame(b"\x20\x20")
        with self.assertRaises(VoicePttError) as focus_err:
            bridge.on_keyup_and_inject(
                HardwareKeyEvent("keyup", "F13", True, 7, "win-editor"),
                current_focused_window_id="win-bank-app",
            )
        self.assertEqual(focus_err.exception.code, FOCUS_SWITCH_HALT)

        # Stop Guide halts immediately
        bridge.trigger_stop_guide()
        with self.assertRaises(VoicePttError) as sg:
            bridge.on_keydown(HardwareKeyEvent("keydown", "F13", True, 8, "win-editor"))
        self.assertEqual(sg.exception.code, USER_STOPPED_GUIDE)

        # Stale epoch rejected
        bridge2 = ZeroVramPttBridge(generation_epoch=5)
        with self.assertRaises(VoicePttError) as stale:
            bridge2.on_keydown(HardwareKeyEvent("keydown", "F13", True, 4, "win-editor"))
        self.assertEqual(stale.exception.code, GENERATION_EPOCH_STALE)

    def test_p1_7_and_p2_6_frame_byte_caps_bool_vram_and_keyup_state_cleanup(self) -> None:
        # P2-6: bool estimated_vram_mib rejected
        with self.assertRaises(VoicePttError) as bool_vram:
            validate_ptt_model_manifest(estimated_vram_mib=False)  # type: ignore[arg-type]
        self.assertEqual(bool_vram.exception.code, GPU_VRAM_FORBIDDEN_FOR_PTT)

        bridge = ZeroVramPttBridge(generation_epoch=1)
        # P2-6: keyup without active capture rejected
        with self.assertRaises(VoicePttError) as no_cap:
            bridge.on_keyup_and_inject(
                HardwareKeyEvent("keyup", "F13", True, 1, "win-a"),
                current_focused_window_id="win-a",
            )
        self.assertEqual(no_cap.exception.code, PTT_HARDWARE_ORIGIN_REQUIRED)

        # P1-7 & P2-1: non-bytes rejected, per-frame 64 KiB cap (checked before copy) & cumulative 16 MiB cap
        bridge.on_keydown(HardwareKeyEvent("keydown", "F13", True, 1, "win-a"))
        for bad_chunk in ("not-bytes", 123, [1, 2, 3]):
            with self.assertRaises(VoicePttError) as inv_frame:
                bridge.push_audio_frame(bad_chunk)  # type: ignore[arg-type]
            self.assertEqual(inv_frame.exception.code, "PTT_AUDIO_FRAME_INVALID")
        with self.assertRaises(VoicePttError) as big_frame:
            bridge.push_audio_frame(bytearray(64 * 1024 + 1))
        self.assertEqual(big_frame.exception.code, "PTT_AUDIO_FRAME_TOO_LARGE")

        # Cumulative 16 MiB cap (256 * 64 KiB = 16 MiB -> 257th frame denied)
        chunk = b"\x01" * (64 * 1024)
        for _ in range(256):
            bridge.push_audio_frame(chunk)
        with self.assertRaises(VoicePttError) as total_cap:
            bridge.push_audio_frame(b"\x01")
        self.assertEqual(total_cap.exception.code, "PTT_AUDIO_TOTAL_BYTES_CAP")

        # P2-6: _bound_window_id cleared on keyup error
        with self.assertRaises(VoicePttError):
            bridge.on_keyup_and_inject(
                HardwareKeyEvent("keyup", "F13", True, 1, "win-a"),
                current_focused_window_id="win-other",
            )
        self.assertIsNone(bridge._bound_window_id)
        self.assertFalse(bridge._capturing)


if __name__ == "__main__":
    unittest.main()
