#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Unit tests for ChaosControl Android ACTION_VIEW media-intent & GPU offload guard."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "core"))
from vr_cinema_intent_and_gpu_offload_guard import (  # noqa: E402
    evaluate_workstation_cinema_offload_budget,
    validate_android_media_open_intent,
)


class TestVrCinemaIntentAndGpuOffloadGuard(unittest.TestCase):
    def test_multi_dot_9_21_gb_mkv_octet_stream_intent_passes(self) -> None:
        uri = "content://com.sec.android.app.myfiles.FileProvider/device_storage/Download/Batman%20V%20Superman%20Dawn/Batman.V.Superman.Dawn.of.Justice.2016.UE.1080p.BluRay.x264.AAC5.1-%5BYTS.MX%5D.mkv"
        res = validate_android_media_open_intent(
            uri,
            "application/octet-stream",
            file_size_bytes=9_889_164_492,
            grant_read_uri_permission=True,
        )
        self.assertTrue(res["ok"], res["errors"])
        self.assertTrue(res["zero_copy_fd"])
        self.assertTrue(res["requires_64bit_lseek"])
        self.assertTrue(res["direct_cinema_mode"])

    def test_missing_read_grant_or_approval_overflow_fails_closed(self) -> None:
        res = validate_android_media_open_intent(
            "content://org.example.provider/video/42",
            "video/x-matroska",
            file_size_bytes=1024,
            grant_read_uri_permission=False,
            approvals_requested=2,
        )
        self.assertFalse(res["ok"])
        self.assertIn("APPROVAL_BUDGET_EXCEEDED", res["errors"])
        self.assertIn("missing_flag_grant_read_uri_permission", res["errors"])

    def test_workstation_vram_and_thermal_gate_falls_back_cleanly(self) -> None:
        ok_res = evaluate_workstation_cinema_offload_budget(resident_vram_mib=3100, gpu_temp_c=74.0)
        self.assertTrue(ok_res["ok"])
        self.assertEqual(ok_res["execution_target"], "workstation_pcvr_90hz")
        hot_res = evaluate_workstation_cinema_offload_budget(resident_vram_mib=4500, gpu_temp_c=91.5)
        self.assertFalse(hot_res["ok"])
        self.assertEqual(hot_res["execution_target"], "mobile_local_60hz_fallback")


if __name__ == "__main__":
    unittest.main()
