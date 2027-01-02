# SPDX-License-Identifier: MIT
"""Unit tests for core.duplex_voice_barge_in_and_egress_guard (QA4-CTL-E1)."""

from __future__ import annotations

import unittest

from core.duplex_voice_barge_in_and_egress_guard import (
    APP_VERSION,
    APP_VERSION_CODE,
    MAX_APPROVALS,
    DualChannelSubtitleDeduplicator,
    evaluate_single_frame_barge_in,
    validate_duplex_transport_and_pcm_contract,
)


class TestDuplexVoiceBargeInAndEgressGuard(unittest.TestCase):
    def test_frozen_version_and_valid_asymmetric_16k_24k_contract(self) -> None:
        self.assertEqual(APP_VERSION, "4.0.3")
        self.assertEqual(APP_VERSION_CODE, 38)
        self.assertEqual(MAX_APPROVALS, 1)
        res = validate_duplex_transport_and_pcm_contract(
            device_alias="desktop",
            local_bind_host="127.0.0.1",
            has_bearer_or_spki=True,
            client_aec_enabled=True,
            client_ns_enabled=True,
            uplink_rate_hz=16000,
            uplink_frame_bytes=640,
            downlink_rate_hz=24000,
            downlink_frame_bytes=960,
            approvals_requested=1,
        )
        self.assertTrue(res["ok"], res)
        self.assertEqual(res["slot"], "desktop")

        mobile_res = validate_duplex_transport_and_pcm_contract(
            device_alias="phone",
            local_bind_host="::1",
            has_bearer_or_spki=True,
            client_aec_enabled=True,
            client_ns_enabled=True,
            uplink_rate_hz=16000,
            uplink_frame_bytes=3200,
            downlink_rate_hz=24000,
            downlink_frame_bytes=960,
            approvals_requested=0,
        )
        self.assertTrue(mobile_res["ok"], mobile_res)
        self.assertEqual(mobile_res["slot"], "mobile")

    def test_catches_24k_uplink_mismatch_retired_alias_missing_aec_and_voice_ref_leak(self) -> None:
        bad = validate_duplex_transport_and_pcm_contract(
            device_alias="legacy-phone",
            local_bind_host="0.0.0.0",
            has_bearer_or_spki=False,
            client_aec_enabled=False,
            client_ns_enabled=True,
            uplink_rate_hz=24000,
            uplink_frame_bytes=960,
            downlink_rate_hz=16000,
            downlink_frame_bytes=640,
            remote_ws_path="/api-ws/v1/realtime",
            uploaded_voice_ref="ab_test/ref_t3_c011.wav",
            approvals_requested=2,
        )
        self.assertFalse(bad["ok"])
        self.assertEqual(len(list(bad["violations"])), 9)

    def test_blocks_obfuscated_ws_paths_and_biometric_voice_refs(self) -> None:
        encoded_realtime = validate_duplex_transport_and_pcm_contract(
            device_alias="workstation",
            local_bind_host="127.0.0.1",
            has_bearer_or_spki=True,
            client_aec_enabled=True,
            client_ns_enabled=True,
            uplink_rate_hz=16000,
            uplink_frame_bytes=640,
            downlink_rate_hz=24000,
            downlink_frame_bytes=960,
            remote_ws_path="/api-ws/v1/%72ealtime",
            uploaded_voice_ref="clips/%76oice_ref_speaker_01.wav",
        )
        self.assertFalse(encoded_realtime["ok"])
        viols = list(encoded_realtime["violations"])
        self.assertIn("deprecated_realtime_endpoint_forbidden_use_v1_live", viols)
        self.assertTrue(any("biometric_voice_ref_cloud_egress_forbidden" in str(v) for v in viols))

        traversal_ws = validate_duplex_transport_and_pcm_contract(
            device_alias="desktop",
            local_bind_host="127.0.0.1",
            has_bearer_or_spki=True,
            client_aec_enabled=True,
            client_ns_enabled=True,
            uplink_rate_hz=16000,
            uplink_frame_bytes=640,
            downlink_rate_hz=24000,
            downlink_frame_bytes=960,
            remote_ws_path="/api-ws/v1/live/../realtime",
            uploaded_voice_ref="../ref_t3_c011.wav",
        )
        self.assertFalse(traversal_ws["ok"])
        self.assertIn("remote_ws_path_traversal_forbidden", list(traversal_ws["violations"]))

        for bad_ref in (
            "ab_test/ref_t3_c011.wav?v=1",
            "ab_test/ref_t3_c011.wav#frag",
            "ab_test/ref_t3_c011.wav.",
            "ab_test/ref_t3_c011.wav:stream",
        ):
            r = validate_duplex_transport_and_pcm_contract(
                device_alias="desktop",
                local_bind_host="127.0.0.1",
                has_bearer_or_spki=True,
                client_aec_enabled=True,
                client_ns_enabled=True,
                uplink_rate_hz=16000,
                uplink_frame_bytes=640,
                downlink_rate_hz=24000,
                downlink_frame_bytes=960,
                uploaded_voice_ref=bad_ref,
            )
            self.assertFalse(r["ok"], f"Expected biometric ref blocked: {bad_ref!r}")
            self.assertTrue(
                any("biometric_voice_ref_cloud_egress_forbidden" in str(v) for v in list(r["violations"]))
            )

        for bad_ws in (
            "/api-ws/v1/live?x=%0d%0aX-Injected:1",
            "/api-ws/v1/live?x=%00",
        ):
            r_ws = validate_duplex_transport_and_pcm_contract(
                device_alias="desktop",
                local_bind_host="127.0.0.1",
                has_bearer_or_spki=True,
                client_aec_enabled=True,
                client_ns_enabled=True,
                uplink_rate_hz=16000,
                uplink_frame_bytes=640,
                downlink_rate_hz=24000,
                downlink_frame_bytes=960,
                remote_ws_path=bad_ws,
            )
            self.assertFalse(r_ws["ok"], f"Expected bad ws path blocked: {bad_ws!r}")
            self.assertIn("invalid_remote_ws_path", list(r_ws["violations"]))

    def test_rejects_bool_and_non_finite_numeric_inputs(self) -> None:
        with self.assertRaises(ValueError):
            validate_duplex_transport_and_pcm_contract(
                device_alias="desktop",
                local_bind_host="127.0.0.1",
                has_bearer_or_spki=True,
                client_aec_enabled=True,
                client_ns_enabled=True,
                uplink_rate_hz=16000,
                uplink_frame_bytes=640,
                downlink_rate_hz=24000,
                downlink_frame_bytes=960,
                approvals_requested=True,  # type: ignore[arg-type]
            )
        with self.assertRaises(ValueError):
            evaluate_single_frame_barge_in(
                speech_energy_dbfs=float("nan"),
                direct_to_background_srr_db=10.0,
                tts_playing=True,
            )

    def test_single_frame_barge_in_vs_background_speech_rejection(self) -> None:
        fg = evaluate_single_frame_barge_in(
            speech_energy_dbfs=-22.0,
            direct_to_background_srr_db=11.5,
            tts_playing=True,
        )
        self.assertTrue(fg["cancel_tts"])
        self.assertEqual(fg["cancel_latency_ms"], 20)

        bg = evaluate_single_frame_barge_in(
            speech_energy_dbfs=-26.0,
            direct_to_background_srr_db=2.0,
            tts_playing=True,
        )
        self.assertFalse(bg["cancel_tts"])
        self.assertEqual(bg["reason"], "BACKGROUND_CHATTER_IGNORED")

    def test_stop_guide_epoch_halts_in_zero_ms(self) -> None:
        aborted = evaluate_single_frame_barge_in(
            speech_energy_dbfs=-60.0,
            direct_to_background_srr_db=0.0,
            tts_playing=True,
            control_state="USER_STOPPED_GUIDE",
        )
        self.assertTrue(aborted["cancel_tts"])
        self.assertTrue(aborted["halted_epoch"])
        self.assertEqual(aborted["cancel_latency_ms"], 0)

    def test_webrtc_ws_subtitle_event_id_deduplication(self) -> None:
        dedup = DualChannelSubtitleDeduplicator(max_seen=4)
        filtered = dedup.filter_events(
            [("ev-1", "Hello"), ("ev-1", "Hello"), ("ev-2", "World"), ("ev-2", "World")]
        )
        self.assertEqual(filtered, [("ev-1", "Hello"), ("ev-2", "World")])
        self.assertFalse(dedup.accept("ev\u200b-3"))
        with self.assertRaises(ValueError):
            DualChannelSubtitleDeduplicator(max_seen=True)  # type: ignore[arg-type]


if __name__ == "__main__":
    unittest.main()
