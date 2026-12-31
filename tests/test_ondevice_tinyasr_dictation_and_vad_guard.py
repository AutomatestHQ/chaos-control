"""Unit tests for core.ondevice_tinyasr_dictation_and_vad_guard."""

from __future__ import annotations

import math
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from core.ondevice_tinyasr_dictation_and_vad_guard import (
    MAX_APPROVALS,
    MID_RUN_APPROVALS_ALLOWED,
    POST_RUN_APPROVALS_ALLOWED,
    TARGET_APP_VERSION,
    TARGET_APP_VERSION_CODE,
    evaluate_vad_speech_only_lid_gate,
    guard_voice_intent_mutation_lease,
    scrub_spoken_pii_for_observation,
    select_mobile_litert_or_rust_pack,
)


class TestOndeviceTinyAsrDictationAndVadGuard(unittest.TestCase):
    def test_constants_match_contract(self) -> None:
        self.assertEqual(TARGET_APP_VERSION, "4.0.3")
        self.assertEqual(TARGET_APP_VERSION_CODE, 38)
        self.assertEqual(MAX_APPROVALS, 1)
        self.assertEqual(MID_RUN_APPROVALS_ALLOWED, 0)
        self.assertEqual(POST_RUN_APPROVALS_ALLOWED, 0)

    def test_excluded_package_blocks_voice_capture(self) -> None:
        frames = [{"speech_prob": 0.92, "tinylid": "en"}]
        res = evaluate_vad_speech_only_lid_gate(
            frames,
            "com.bitwarden.mobile.autofill",
        )
        self.assertFalse(res["allowed"])
        self.assertEqual(res["reason"], "EXCLUDED_PACKAGE_VOICE_CAPTURE_BLOCKED")
        self.assertFalse(res["outbound_cloud_egress"])

        empty_pkg = evaluate_vad_speech_only_lid_gate(frames, "   ")
        self.assertFalse(empty_pkg["allowed"])
        self.assertEqual(empty_pkg["reason"], "EXCLUDED_PACKAGE_VOICE_CAPTURE_BLOCKED")

    def test_vad_speech_only_lid_ignores_music_and_foley(self) -> None:
        frames = [
            {"speech_prob": 0.12, "tinylid": "ru"},
            {"speech_prob": 0.40, "tinylid": "ru"},
            {"speech_prob": 0.54, "tinylid": "ru"},
            {"speech_prob": math.nan, "tinylid": "ru"},
            {"speech_prob": 0.55, "tinylid": "ar"},
            {"speech_prob": 0.88, "tinylid": "ar"},
            {"speech_prob": 0.72, "tinylid": "en"},
        ]
        res = evaluate_vad_speech_only_lid_gate(frames, "org.automatest.notes")
        self.assertTrue(res["allowed"])
        self.assertEqual(res["speech_frame_count"], 3)
        self.assertEqual(res["dropped_frame_count"], 4)
        self.assertEqual(res["dominant_lang"], "ar")

    def test_scrub_spoken_pii_redacts_email_digits_and_tokens(self) -> None:
        raw = (
            "Send code 482910 to alice.smith@example.com "
            "or call 010-2345-6789 with sk-proj1234567890 and ghp_abcdefghij12345"
        )
        scrubbed = scrub_spoken_pii_for_observation(raw)
        self.assertNotIn("alice.smith@example.com", scrubbed)
        self.assertNotIn("482910", scrubbed)
        self.assertNotIn("010-2345-6789", scrubbed)
        self.assertNotIn("sk-proj1234567890", scrubbed)
        self.assertNotIn("ghp_abcdefghij12345", scrubbed)
        self.assertIn("[REDACTED_EMAIL]", scrubbed)
        self.assertIn("[REDACTED_DIGITS]", scrubbed)
        self.assertIn("[REDACTED_TOKEN]", scrubbed)

    def test_stop_guide_epoch_revocation_halts_immediately(self) -> None:
        res = guard_voice_intent_mutation_lease(
            transcript="delete item",
            eou_prob=0.95,
            mutability="MUTATING",
            has_campaign_lease=True,
            approvals_consumed=0,
            generation_epoch=3,
            active_takeover_epoch=4,
        )
        self.assertFalse(res["allowed"])
        self.assertEqual(res["reason"], "USER_TAKEOVER_EPOCH_REVOKED")

    def test_open_utterance_eou_hold_no_dispatch(self) -> None:
        for prob in (0.5, 0.0, math.nan, math.inf, -math.inf):
            res = guard_voice_intent_mutation_lease(
                transcript="replace subject with",
                eou_prob=prob,
                mutability="MUTATING",
                has_campaign_lease=True,
                approvals_consumed=0,
                generation_epoch=7,
                active_takeover_epoch=7,
            )
            self.assertFalse(res["allowed"])
            self.assertEqual(res["reason"], "OPEN_UTTERANCE_HOLD_NO_DISPATCH")

    def test_approval_budget_and_lease_enforcement(self) -> None:
        over_budget = guard_voice_intent_mutation_lease(
            transcript="update note",
            eou_prob=0.9,
            mutability="MUTATING",
            has_campaign_lease=True,
            approvals_consumed=2,
            generation_epoch=1,
            active_takeover_epoch=1,
        )
        self.assertFalse(over_budget["allowed"])
        self.assertEqual(over_budget["status_code"], 409)
        self.assertIn("APPROVAL_BUDGET_EXCEEDED", over_budget["reason"])

        neg_budget = guard_voice_intent_mutation_lease(
            transcript="update note",
            eou_prob=0.9,
            mutability="MUTATING",
            has_campaign_lease=True,
            approvals_consumed=-1,
            generation_epoch=1,
            active_takeover_epoch=1,
        )
        self.assertFalse(neg_budget["allowed"])
        self.assertEqual(neg_budget["status_code"], 409)

        read_only = guard_voice_intent_mutation_lease(
            transcript="read status",
            eou_prob=0.8,
            mutability="READ_ONLY",
            has_campaign_lease=False,
            approvals_consumed=0,
            generation_epoch=1,
            active_takeover_epoch=1,
        )
        self.assertTrue(read_only["allowed"])
        self.assertEqual(read_only["phase"], "INVESTIGATE")
        self.assertEqual(read_only["approvals_required"], 0)

        unleased = guard_voice_intent_mutation_lease(
            transcript="type password 123456",
            eou_prob=0.85,
            mutability="MUTATING",
            has_campaign_lease=False,
            approvals_consumed=1,
            generation_epoch=1,
            active_takeover_epoch=1,
        )
        self.assertFalse(unleased["allowed"])
        self.assertEqual(unleased["status_code"], 403)
        self.assertIn("UNLEASED_MUTATION_FORBIDDEN", unleased["reason"])

        leased = guard_voice_intent_mutation_lease(
            transcript="replace title with release 482910",
            eou_prob=0.9,
            mutability="MUTATING",
            has_campaign_lease=True,
            approvals_consumed=1,
            generation_epoch=1,
            active_takeover_epoch=1,
        )
        self.assertTrue(leased["allowed"])
        self.assertEqual(leased["action"], "ui.replace_text")
        self.assertIn("[REDACTED_DIGITS]", leased["transcript_scrubbed"])

    def test_select_mobile_litert_or_rust_pack_thermal_and_ram(self) -> None:
        gpu = select_mobile_litert_or_rust_pack(640, 38.5, True)
        self.assertTrue(gpu["allowed"])
        self.assertEqual(gpu["artifact"], "encoder_fp16.tflite")
        self.assertFalse(gpu["outbound_cloud_egress"])

        warm = select_mobile_litert_or_rust_pack(640, 42.0, True)
        self.assertTrue(warm["allowed"])
        self.assertEqual(warm["delegate"], "cpu_4_thread")
        self.assertLessEqual(warm["ram_budget_mib"], 120)

        nan_temp = select_mobile_litert_or_rust_pack(640, math.nan, True)
        self.assertTrue(nan_temp["allowed"])
        self.assertEqual(nan_temp["delegate"], "cpu_4_thread")

        low_ram = select_mobile_litert_or_rust_pack(120, 34.0, False)
        self.assertFalse(low_ram["allowed"])
        self.assertEqual(low_ram["reason"], "LOW_MEMORY_ASR_BACKPRESSURE")
        self.assertFalse(low_ram["outbound_cloud_egress"])


if __name__ == "__main__":
    unittest.main()
