"""Unit tests for mobile Tap-Task reference-reel ingress & RENDER_OWNER_PID governor (HFW-CTL-E1)."""
from __future__ import annotations

import math
import unittest

from core.mobile_reel_task_governor import (
    FROZEN_APP_VERSION,
    FROZEN_APP_VERSION_CODE,
    MAX_APPROVALS,
    MID_RUN_APPROVALS_ALLOWED,
    POST_RUN_APPROVALS_ALLOWED,
    MobileReelGovernorError,
    admit_mobile_reel_task_campaign,
    sanitize_reference_reel_probe,
    should_reap_orphan_render_worker,
)


class MobileReelTaskGovernorTests(unittest.TestCase):
    def _sample_reels(self) -> list[dict[str, object]]:
        return [
            {
                "relative_path": "inbox/ref1.mp4",
                "width": 1080,
                "height": 1920,
                "duration_sec": 32.5,
                "format_tags": {
                    "GPSLatitude": "30.0444",
                    "EXIF:GPSLatitude": "30.0",
                    "XMP:GPSLongitude": "31.2",
                    "Composite:GPSPosition": "30 31",
                    "location_eng": "+30+031/",
                    "location:eng": "+30+031/",
                    "com.android.capture.location": "+30+031/",
                    "loci": "Cairo",
                    "latitude": "30",
                    "longitude": "31",
                    "nested": {"GPSLatitude": "30.0", "keep": "ok"},
                    "\uff27\uff30\uff33_pos": "30.0,31.0",
                    "\uff2c\uff2f\uff23\uff21\uff34\uff29\uff2f\uff2e": "Cairo",
                    "G\u200bPS_pos": "30.0,31.0",
                    "l\u200bocation": "Cairo",
                    "encoder": "Lavf61",
                },
                "stream_tags": [{"gps_pos": "30,31", "handler_name": "VideoHandler"}],
            },
            {
                "relative_path": "inbox/ref2.mp4",
                "width": 1080,
                "height": 1920,
                "duration_sec": 28.0,
                "format_tags": {
                    "com.apple.quicktime.location.ISO6709": "+30.04+031.23/",
                    "com.apple.quicktime.location.role": "shooting",
                    "\xa9xyz": "+30.04+031.23/",
                    "\xa9xyz-eng": "+30.04+031.23/",
                },
            },
        ]

    def test_strips_gps_metadata_nested_exif_and_stream_tags_and_preserves_v403(self) -> None:
        res = admit_mobile_reel_task_campaign(
            campaign_id="camp-hfw-01",
            approvals_consumed=1,
            reels=self._sample_reels(),
            egress_hosts=[],
            owner_pid=4210,
            worker_pid=4219,
            worker_ffmpeg_versions=["8.1.2", "8.1.2"],
            estimated_vram_mib=3_200,
            gpu_temp_c=68.0,
        )
        self.assertTrue(res["admitted"])
        self.assertEqual(res["app_version"], FROZEN_APP_VERSION)
        self.assertEqual(res["app_version_code"], FROZEN_APP_VERSION_CODE)
        self.assertEqual(res["max_approvals"], MAX_APPROVALS)
        self.assertEqual(res["mid_run_approvals_allowed"], MID_RUN_APPROVALS_ALLOWED)
        self.assertEqual(res["post_run_approvals_allowed"], POST_RUN_APPROVALS_ALLOWED)
        r0 = res["sanitized_reels"][0]
        self.assertEqual(r0["clean_tags"], {"encoder": "Lavf61", "nested": {"keep": "ok"}})
        self.assertEqual(r0["clean_stream_tags"], [{"handler_name": "VideoHandler"}])
        self.assertIn("nested.GPSLatitude", r0["gps_tags_stripped"])
        self.assertIn("stream[0].gps_pos", r0["gps_tags_stripped"])
        self.assertEqual(res["sanitized_reels"][1]["clean_tags"], {})

    def test_blocks_telemetry_egress_idna_encoding_control_chars_and_ffmpeg_mismatch(self) -> None:
        for bad_host in (
            "events.hyperframes.studio",
            "https://sub.heygen.com:443/v1",
            "api.elevenlabs.io.",
            "api.video-use.com",
            "events\uff0ehyperframes\uff0estudio",
            "events%2ehyperframes%2estudio",
            "\n169.254.169.254\n",
            "https://file:///etc/passwd",
            "localhost",
            "169.254.169.254",
            "127.0.0.1",
            "metadata.google.internal",
            "sub.metadata.google.internal",
            "localhost.localdomain",
            "127.1",
            "0177.0.0.1",
            "0x7f.0.0.1",
            "169.254.43518",
            "0251.0376.0251.0376",
            "0x7f.1",
            "127.0.1",
            "0.1",
        ):
            with self.subTest(bad_host=bad_host):
                with self.assertRaises(MobileReelGovernorError) as eg:
                    admit_mobile_reel_task_campaign(
                        campaign_id="camp-hfw-02",
                        approvals_consumed=1,
                        reels=self._sample_reels(),
                        egress_hosts=[bad_host],
                        owner_pid=100,
                        worker_pid=101,
                        worker_ffmpeg_versions=["8.1.2"],
                        estimated_vram_mib=2_000,
                        gpu_temp_c=60.0,
                    )
                self.assertEqual(eg.exception.code, "CLOUD_TELEMETRY_EGRESS_FORBIDDEN")

        for bad_vers in (["7.1.0", "8.1.2"], ["8.1.2", ""], []):
            with self.subTest(bad_vers=bad_vers):
                with self.assertRaises(MobileReelGovernorError) as fm:
                    admit_mobile_reel_task_campaign(
                        campaign_id="camp-hfw-03",
                        approvals_consumed=1,
                        reels=self._sample_reels(),
                        egress_hosts=[],
                        owner_pid=100,
                        worker_pid=101,
                        worker_ffmpeg_versions=bad_vers,
                        estimated_vram_mib=2_000,
                        gpu_temp_c=60.0,
                    )
                self.assertEqual(fm.exception.code, "CROSS_WORKER_FFMPEG_VERSION_MISMATCH")

    def test_reaps_orphans_on_owner_exit_exact_timeout_or_invalid_inputs(self) -> None:
        self.assertTrue(should_reap_orphan_render_worker(owner_pid_alive=False, worker_elapsed_ms=5_000))
        self.assertTrue(should_reap_orphan_render_worker(owner_pid_alive=True, worker_elapsed_ms=600_000))
        self.assertTrue(should_reap_orphan_render_worker(owner_pid_alive=True, worker_elapsed_ms=600_001))
        self.assertTrue(should_reap_orphan_render_worker(owner_pid_alive=True, worker_elapsed_ms=-1))
        self.assertTrue(should_reap_orphan_render_worker(owner_pid_alive=True, worker_elapsed_ms=10, hard_timeout_ms=0))
        self.assertFalse(should_reap_orphan_render_worker(owner_pid_alive=True, worker_elapsed_ms=5_000))

    def test_rejects_traversal_reserved_stems_dup_paths_nan_and_non_bool_video_present(self) -> None:
        for bad_path in (
            "../evil.mp4",
            "/abs/ref.mp4",
            "inbox/../ref.mp4",
            "a\\b.mp4",
            "C:ref.mp4",
            "a//b.mp4",
            "inbox/CON.mp4",
        ):
            with self.subTest(bad_path=bad_path):
                with self.assertRaises(MobileReelGovernorError) as exc:
                    sanitize_reference_reel_probe(
                        {"relative_path": bad_path, "width": 1080, "height": 1920, "duration_sec": 10.0}
                    )
                self.assertEqual(exc.exception.code, "REEL_PATH_TRAVERSAL_BLOCKED")

        for bad_probe in (
            {"relative_path": "inbox/ok.mp4", "width": True, "height": 1920, "duration_sec": 10.0},
            {"relative_path": "inbox/ok.mp4", "width": 1080, "height": 1920, "duration_sec": 10.0, "video_present": "false"},
            {"relative_path": "inbox/ok.mp4", "width": 1080, "height": 1920, "duration_sec": 1e-9},
            {"relative_path": "inbox/ok.mp4", "width": 1080, "height": 1920, "duration_sec": 10.0, "format_tags": {"x": float("nan")}},
            {"relative_path": "inbox/ok.mp4", "width": 1080, "height": 1920, "duration_sec": 10.0, "format_tags": {"x": object()}},
        ):
            with self.subTest(bad_probe=bad_probe):
                with self.assertRaises(MobileReelGovernorError) as exc:
                    sanitize_reference_reel_probe(bad_probe)
                self.assertEqual(exc.exception.code, "FFPROBE_PREFLIGHT_INVALID")

        dup_reels = [
            {"relative_path": "inbox/same.mp4", "width": 1080, "height": 1920, "duration_sec": 10.0},
            {"relative_path": "inbox/same.mp4", "width": 1080, "height": 1920, "duration_sec": 12.0},
        ]
        with self.assertRaises(MobileReelGovernorError) as dup:
            admit_mobile_reel_task_campaign(
                campaign_id="camp-dup",
                approvals_consumed=1,
                reels=dup_reels,
                egress_hosts=[],
                owner_pid=100,
                worker_pid=101,
                worker_ffmpeg_versions=["8.1.2"],
                estimated_vram_mib=1_000,
                gpu_temp_c=60.0,
            )
        self.assertEqual(dup.exception.code, "FFPROBE_PREFLIGHT_INVALID")

        with self.assertRaises(MobileReelGovernorError) as bad_cid:
            admit_mobile_reel_task_campaign(
                campaign_id="camp\u202e01",
                approvals_consumed=1,
                reels=self._sample_reels(),
                egress_hosts=[],
                owner_pid=100,
                worker_pid=101,
                worker_ffmpeg_versions=["8.1.2"],
                estimated_vram_mib=1_000,
                gpu_temp_c=60.0,
            )
        self.assertEqual(bad_cid.exception.code, "CAMPAIGN_ID_INVALID")

        with self.assertRaises(MobileReelGovernorError) as bad_temp:
            admit_mobile_reel_task_campaign(
                campaign_id="camp-nan",
                approvals_consumed=1,
                reels=self._sample_reels(),
                egress_hosts=[],
                owner_pid=100,
                worker_pid=101,
                worker_ffmpeg_versions=["8.1.2"],
                estimated_vram_mib=1_000,
                gpu_temp_c=math.nan,
            )
        self.assertEqual(bad_temp.exception.code, "THERMAL_CEILING_EXCEEDED")

        with self.assertRaises(MobileReelGovernorError) as bad_vram:
            admit_mobile_reel_task_campaign(
                campaign_id="camp-vram",
                approvals_consumed=1,
                reels=self._sample_reels(),
                egress_hosts=[],
                owner_pid=100,
                worker_pid=101,
                worker_ffmpeg_versions=["8.1.2"],
                estimated_vram_mib=4_741,
                gpu_temp_c=60.0,
            )
        self.assertEqual(bad_vram.exception.code, "VRAM_BUDGET_EXCEEDED")

        with self.assertRaises(MobileReelGovernorError) as bad_app:
            admit_mobile_reel_task_campaign(
                campaign_id="camp-app",
                approvals_consumed=0,
                reels=self._sample_reels(),
                egress_hosts=[],
                owner_pid=100,
                worker_pid=101,
                worker_ffmpeg_versions=["8.1.2"],
                estimated_vram_mib=1_000,
                gpu_temp_c=60.0,
            )
        self.assertEqual(bad_app.exception.code, "APPROVAL_BUDGET_EXCEEDED")

        with self.assertRaises(MobileReelGovernorError) as bad_mid:
            admit_mobile_reel_task_campaign(
                campaign_id="camp-mid",
                approvals_consumed=1,
                reels=self._sample_reels(),
                egress_hosts=[],
                owner_pid=100,
                worker_pid=101,
                worker_ffmpeg_versions=["8.1.2"],
                estimated_vram_mib=1_000,
                gpu_temp_c=60.0,
                mid_run_approvals=1,
            )
        self.assertEqual(bad_mid.exception.code, "MID_RUN_APPROVAL_FORBIDDEN")

        with self.assertRaises(MobileReelGovernorError) as bad_pid:
            admit_mobile_reel_task_campaign(
                campaign_id="camp-pid",
                approvals_consumed=1,
                reels=self._sample_reels(),
                egress_hosts=[],
                owner_pid=100,
                worker_pid=100,
                worker_ffmpeg_versions=["8.1.2"],
                estimated_vram_mib=1_000,
                gpu_temp_c=60.0,
            )
        self.assertEqual(bad_pid.exception.code, "RENDER_OWNER_PID_INVALID")

    def test_rejects_dict_sequences_circular_tags_and_control_ffmpeg_version(self) -> None:
        with self.assertRaises(MobileReelGovernorError) as dict_eg:
            admit_mobile_reel_task_campaign(
                campaign_id="camp-dict",
                approvals_consumed=1,
                reels=self._sample_reels(),
                egress_hosts={"safe.example.com": "events.hyperframes.studio"},  # type: ignore[arg-type]
                owner_pid=100,
                worker_pid=101,
                worker_ffmpeg_versions=["8.1.2"],
                estimated_vram_mib=1_000,
                gpu_temp_c=60.0,
            )
        self.assertEqual(dict_eg.exception.code, "CLOUD_TELEMETRY_EGRESS_FORBIDDEN")

        with self.assertRaises(MobileReelGovernorError) as ctrl_ff:
            admit_mobile_reel_task_campaign(
                campaign_id="camp-ff-ctrl",
                approvals_consumed=1,
                reels=self._sample_reels(),
                egress_hosts=[],
                owner_pid=100,
                worker_pid=101,
                worker_ffmpeg_versions=["8.1\x1b[31m"],
                estimated_vram_mib=1_000,
                gpu_temp_c=60.0,
            )
        self.assertEqual(ctrl_ff.exception.code, "CROSS_WORKER_FFMPEG_VERSION_MISMATCH")

        cyc: dict[str, object] = {}
        cyc["self"] = cyc
        with self.assertRaises(MobileReelGovernorError) as cyc_err:
            sanitize_reference_reel_probe(
                {"relative_path": "inbox/ok.mp4", "width": 1080, "height": 1920, "duration_sec": 10.0, "format_tags": cyc}
            )
        self.assertEqual(cyc_err.exception.code, "FFPROBE_PREFLIGHT_INVALID")


if __name__ == "__main__":
    unittest.main()
