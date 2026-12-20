#!/usr/bin/env python3
"""#81 HUD capture self-exclusion."""

from __future__ import annotations

import importlib.util
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))


def _load(name: str, rel: str):
    spec = importlib.util.spec_from_file_location(name, REPO_ROOT / rel)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


capture_driver = _load("capture_driver", "desktop-agent/capture_driver.py")
guide_hud = _load("guide_hud", "desktop-agent/guide_hud.py")


class HudCaptureExclusionTests(unittest.TestCase):
    def test_zero_hud_pixel_leaks_and_fail_closed_incomplete_ids(self) -> None:
        driver = capture_driver.CaptureDriver(
            backend="x11-mit-shm",
            hud_window_ids=["hud-border", "hud-pill"],
            matched_hud_ids=["hud-border", "hud-pill"],
            frame_provider=lambda: b"clean-frame",
            hud_pixels=b"HUDPIXEL",
        )
        ok = driver.capture()
        self.assertTrue(ok["ok"])
        self.assertEqual(ok["hud_exclusion_pixel_leak_count"], 0)

        leaky = capture_driver.CaptureDriver(
            hud_window_ids=["hud-border"],
            matched_hud_ids=["hud-border"],
            frame_provider=lambda: b"xxHUDPIXELyy",
            hud_pixels=b"HUDPIXEL",
        )
        leaked = leaky.capture()
        self.assertFalse(leaked["ok"])
        self.assertEqual(leaked["error_code"], "HUD_PIXEL_LEAK")

        incomplete = capture_driver.CaptureDriver(
            hud_window_ids=["hud-border", "hud-pill"],
            matched_hud_ids=["hud-border"],
            frame_provider=lambda: b"clean",
        )
        closed = incomplete.capture()
        self.assertEqual(closed["error_code"], "HUD_EXCLUSION_INCOMPLETE")

    def test_guide_hud_generation_and_epoch_single_source(self) -> None:
        from security.chaos_crypto import GenerationEpochGuard

        hud = guide_hud.GuideHudController(enable_tk=False)
        self.assertIsInstance(hud.epoch_guard, GenerationEpochGuard)
        self.assertGreaterEqual(hud.hud_generation, 1)
        self.assertTrue(hud.hud_window_ids)
        hud.hide_around_capture()
        self.assertTrue(hud.hidden_for_capture)
        hud.restore_after_capture()
        self.assertFalse(hud.hidden_for_capture)
        overlay = (REPO_ROOT / "android-app/src/main/java/org/automatest/chaoscontrol/ChaosGuideOverlayManager.java").read_text(encoding="utf-8")
        self.assertIn("hideAroundObserve", overlay)
        self.assertIn("restoreAfterObserve", overlay)


if __name__ == "__main__":
    unittest.main()
