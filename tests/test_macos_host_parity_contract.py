#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
from __future__ import annotations

from pathlib import Path
import sys
import unittest

_ROOT = Path(__file__).resolve().parents[1]
for p in (_ROOT, _ROOT / "desktop-agent"):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

import macos_host_parity_contract as mhpc  # noqa: E402


class MacOsHostParityContractTests(unittest.TestCase):
    def test_sck_profile_enforces_zero_b_frames_and_hud_exclusion(self) -> None:
        prof = mhpc.build_macos_sck_videotoolbox_profile(hud_window_ids=[412, 412, 519], prefer_hevc=True)
        self.assertEqual(prof.backend, "ScreenCaptureKit.SCStream")
        self.assertTrue(prof.zero_b_frames)
        self.assertFalse(prof.allow_frame_reordering)
        self.assertFalse(prof.uses_legacy_cgwindowlist)
        self.assertEqual(prof.exclude_hud_window_ids, (412, 519))
        self.assertFalse(prof.runtime_virtual_display_enabled)
        with self.assertRaises(ValueError):
            mhpc.build_macos_sck_videotoolbox_profile(hud_window_ids=[])

    def test_headless_virtual_display_blocked_on_app_store_builds(self) -> None:
        dev_headless = mhpc.build_macos_sck_videotoolbox_profile(
            hud_window_ids=[77], physical_display_count=0, app_store_distribution=False
        )
        self.assertTrue(dev_headless.runtime_virtual_display_enabled)
        mas_headless = mhpc.build_macos_sck_videotoolbox_profile(
            hud_window_ids=[77], physical_display_count=0, app_store_distribution=True
        )
        self.assertFalse(mas_headless.runtime_virtual_display_enabled)

    def test_cgevent_synthetic_tag_distinguishes_human_takeover(self) -> None:
        preempt, epoch, code = mhpc.classify_cgevent_human_takeover(mhpc.CHAOS_SYNTHETIC_CGEVENT_TAG, 10)
        self.assertFalse(preempt)
        self.assertEqual(epoch, 10)
        self.assertEqual(code, "SYNTHETIC_AGENT_INPUT")

        preempt2, epoch2, code2 = mhpc.classify_cgevent_human_takeover(0, 10)
        self.assertTrue(preempt2)
        self.assertEqual(epoch2, 11)
        self.assertEqual(code2, "USER_TAKEOVER_EPOCH_REVOKED")

        # Float or string coercion must not spoof the synthetic tag.
        preempt_flt, epoch_flt, code_flt = mhpc.classify_cgevent_human_takeover(
            float(mhpc.CHAOS_SYNTHETIC_CGEVENT_TAG), 10  # type: ignore[arg-type]
        )
        self.assertTrue(preempt_flt)
        self.assertEqual(epoch_flt, 11)
        self.assertEqual(code_flt, "USER_TAKEOVER_EPOCH_REVOKED")

    def test_modifier_remap_and_ioplatform_uuid_validation(self) -> None:
        self.assertEqual(
            mhpc.remap_modifier_for_macos_target(["ctrl", "shift"], source_platform="android"),
            ("cmd", "shift"),
        )
        self.assertEqual(
            mhpc.remap_modifier_for_macos_target(["cmd"], source_platform="ios"),
            ("cmd",),
        )
        valid = mhpc.validate_ioplatform_uuid_anchor("a1b2c3d4-e5f6-4789-abcd-0123456789ef")
        self.assertEqual(valid, "A1B2C3D4-E5F6-4789-ABCD-0123456789EF")
        with self.assertRaises(ValueError):
            mhpc.validate_ioplatform_uuid_anchor("00000000-0000-0000-0000-000000000000")
        with self.assertRaises(ValueError):
            mhpc.validate_ioplatform_uuid_anchor("FFFFFFFF-FFFF-FFFF-FFFF-FFFFFFFFFFFF")

    def test_seatbelt_profile_denies_network_and_rejects_traversal(self) -> None:
        sb = mhpc.compile_macos_seatbelt_scoped_profile("/private/tmp/chaos-scoped-01")
        self.assertIn("(deny network*)", sb)
        self.assertNotIn('(subpath "/Library")', sb)
        sb_tmp = mhpc.compile_macos_seatbelt_scoped_profile("/tmp/chaos-scoped-02")
        self.assertIn('(subpath "/private/tmp/chaos-scoped-02")', sb_tmp)
        sb_vf = mhpc.compile_macos_seatbelt_scoped_profile("/var/folders/ab/cdef1234/T/chaos-task-01")
        self.assertIn('(subpath "/var/folders/ab/cdef1234/T/chaos-task-01")', sb_vf)
        for unsafe_dir in (
            "/tmp/../etc",
            "/tmp//etc",
            "/tmp/.",
            "/private/tmp/.",
            "/var/folders/.",
            "/var/folders/ab",
            "/var/folders/ab/cdef1234",
            "/var/folders/ab/cdef1234/T",
            "/var/folders/ab/cdef1234/C/task1",
            "/tmp/scoped/",
        ):
            with self.assertRaises(ValueError, msg=unsafe_dir):
                mhpc.compile_macos_seatbelt_scoped_profile(unsafe_dir)

    def test_tcc_doctor_handles_hosted_macos15_sip_3801_cleanly(self) -> None:
        rep = mhpc.evaluate_macos_tcc_doctor(
            ax_trusted=False,
            screen_capture_granted=False,
            post_event_granted=False,
            last_sck_error_code=-3801,
            github_hosted_sip_ci=True,
        )
        self.assertEqual(rep.platform, "darwin")
        self.assertFalse(rep.healthy)
        self.assertTrue(rep.sip_ci_fallback_active)
        self.assertIn("TCC_SCREEN_CAPTURE_DECLINED_3801", rep.findings)


if __name__ == "__main__":
    unittest.main()
