#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
from __future__ import annotations

from pathlib import Path
import sys
import unittest

_ROOT = Path(__file__).resolve().parents[1]
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from core import ios_replaykit_and_guide_hud_guard as irg  # noqa: E402


class IosReplayKitAndGuideHudGuardTests(unittest.TestCase):
    def test_nv12_720p_stays_well_under_32mib_replaykit_safety_ceiling(self) -> None:
        plan = irg.plan_ios_screen_broadcast(ios_major_version=18, subscribers_count=1)
        self.assertEqual(plan.capture_api, "ReplayKit.RPBroadcastSampleHandler")
        self.assertLessEqual(plan.estimated_working_bytes, irg.REPLAYKIT_SAFE_WORKING_CEILING_BYTES)
        self.assertEqual(plan.idle_fps_when_unsubscribed, 30)
        self.assertTrue(plan.zero_b_frames)

    def test_unsubscribed_stream_drops_to_zero_fps_idle_rest(self) -> None:
        idle = irg.plan_ios_screen_broadcast(ios_major_version=18, subscribers_count=0)
        self.assertEqual(idle.idle_fps_when_unsubscribed, 0)

    def test_rejects_bgra_or_oversized_4k_buffers_in_replaykit_extension(self) -> None:
        with self.assertRaises(ValueError):
            irg.plan_ios_screen_broadcast(ios_major_version=18, pixel_format="BGRA")
        with self.assertRaises(MemoryError):
            irg.plan_ios_screen_broadcast(
                ios_major_version=18, target_width=3840, target_height=2160, pool_depth=4
            )
        with self.assertRaises(ValueError):
            irg.plan_ios_screen_broadcast(ios_major_version=16)
        with self.assertRaises(ValueError):
            irg.plan_ios_screen_broadcast(ios_major_version=18, target_width=1281, target_height=720)
        with self.assertRaises(ValueError):
            irg.plan_ios_screen_broadcast(ios_major_version=18, subscribers_count=-1)

    def test_ios_27_automatically_selects_in_process_screencapturekit(self) -> None:
        plan27 = irg.plan_ios_screen_broadcast(ios_major_version=27, target_width=1920, target_height=1080)
        self.assertEqual(plan27.capture_api, "ScreenCaptureKit.SCStream")

    def test_activitykit_4kb_limit_and_stop_guide_epoch_revocation(self) -> None:
        used = irg.validate_live_activity_guide_payload(
            {"campaign": "camp-01"}, {"step": "Tap Continue", "idx": 2, "total": 5}
        )
        self.assertLess(used, 4096)
        # UTF-8 multi-byte Arabic labels should be measured in actual UTF-8 bytes, not \\uXXXX escapes.
        arabic_used = irg.validate_live_activity_guide_payload({"step": "ا" * 1000}, {})
        self.assertLess(arabic_used, 2500)
        with self.assertRaises(ValueError):
            irg.validate_live_activity_guide_payload({"blob": "x" * 4200}, {})
        with self.assertRaises(ValueError):
            irg.validate_live_activity_guide_payload({}, {}, banner_height_pt=161)
        with self.assertRaises(ValueError):
            irg.validate_live_activity_guide_payload({"nan": float("nan")}, {})
        revoked = irg.trigger_stop_guide_live_activity_killswitch(7)
        self.assertEqual(revoked["new_generation_epoch"], 8)
        self.assertEqual(revoked["halt_reason"], "USER_STOPPED_GUIDE")
        self.assertEqual(revoked["epoch_error_code"], "USER_TAKEOVER_EPOCH_REVOKED")
        with self.assertRaises(ValueError):
            irg.trigger_stop_guide_live_activity_killswitch(True)  # type: ignore[arg-type]


if __name__ == "__main__":
    unittest.main()
