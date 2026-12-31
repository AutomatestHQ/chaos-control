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
        for blocked_pkg in (
            "com.bitwarden.mobile.autofill",
            "com.bitwarden.mobile:autofill",
            "com.android.settings/.Settings",
            "com.bitwarden.mobile\x00",
            "com.onepassword.android",
            "   ",
        ):
            res = evaluate_vad_speech_only_lid_gate(frames, blocked_pkg)
            self.assertFalse(res["allowed"], blocked_pkg)
            self.assertEqual(res["reason"], "EXCLUDED_PACKAGE_VOICE_CAPTURE_BLOCKED")
            self.assertFalse(res["outbound_cloud_egress"])

        res_empty_ex = evaluate_vad_speech_only_lid_gate(frames, "com.bitwarden.mobile", excluded_packages=())
        self.assertFalse(res_empty_ex["allowed"])
        res_bad_ex = evaluate_vad_speech_only_lid_gate(
            frames, "org.automatest.notes", excluded_packages="com.bitwarden.mobile"  # type: ignore[arg-type]
        )
        self.assertFalse(res_bad_ex["allowed"])

    def test_vad_speech_only_lid_ignores_music_and_foley(self) -> None:
        frames = [
            {"speech_prob": 0.12, "tinylid": "ru"},
            {"speech_prob": 0.40, "tinylid": "ru"},
            {"speech_prob": 0.54, "tinylid": "ru"},
            {"speech_prob": math.nan, "tinylid": "ru"},
            {"speech_prob": 5.0, "tinylid": "ru"},
            {"speech_prob": 0.90, "tinylid": "\x1b[31mfr\n"},
            {"speech_prob": 0.55, "tinylid": "ar"},
            {"speech_prob": 0.88, "tinylid": "ar"},
            {"speech_prob": 0.72, "tinylid": "en"},
        ]
        res = evaluate_vad_speech_only_lid_gate(frames, "org.automatest.notes")
        self.assertTrue(res["allowed"])
        self.assertEqual(res["speech_frame_count"], 4)
        self.assertEqual(res["dropped_frame_count"], 5)
        self.assertEqual(res["dominant_lang"], "ar")
        self.assertNotIn("\x1b[31mfr\n", res["lang_counts"])

    def test_scrub_spoken_pii_redacts_email_digits_jwt_and_tokens(self) -> None:
        jwt_hdr = "eyJ" + "hbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9"
        jwt_pay = "eyJ" + "zdWIiOiIxMjM0NTY3ODkwIn0"
        jwt_sig = "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
        jwt = ".".join((jwt_hdr, jwt_pay, jwt_sig))
        tok_sk = "sk-" + "proj1234567890"
        tok_ghp = "ghp_" + "abcdefghij12345"
        tok_aws = "ASIA" + "IOSFODNN7EXAMPLE"
        raw = (
            "Send OTP482910 to alice.smith@example.com "
            "or call (555) 123-4567 / +1.555.987.6543 with bearer abcd1234+ef/gh== "
            f"and {tok_sk} {tok_ghp} {tok_aws} {jwt}"
        )
        scrubbed = scrub_spoken_pii_for_observation(raw)
        for leaked in (
            "alice.smith@example.com",
            "482910",
            "555",
            "123-4567",
            "987.6543",
            "abcd1234+ef/gh==",
            tok_sk,
            tok_ghp,
            tok_aws,
            jwt_hdr,
        ):
            self.assertNotIn(leaked, scrubbed)
        self.assertIn("[REDACTED_EMAIL]", scrubbed)
        self.assertIn("[REDACTED_DIGITS]", scrubbed)
        self.assertIn("[REDACTED_TOKEN]", scrubbed)
        self.assertGreaterEqual(scrubbed.count("[REDACTED_TOKEN]"), 5)

    def test_stop_guide_epoch_revocation_halts_immediately(self) -> None:
        for gen, active, tx in (
            (3, 4, "delete item"),
            (0, 0, "delete item"),
            (-1, -1, "delete item"),
            (1, 2, None),
        ):
            res = guard_voice_intent_mutation_lease(
                transcript=tx,  # type: ignore[arg-type]
                eou_prob=0.95,
                mutability="MUTATING",
                has_campaign_lease=True,
                approvals_consumed=0,
                generation_epoch=gen,
                active_takeover_epoch=active,
            )
            self.assertFalse(res["allowed"])
            self.assertEqual(res["reason"], "USER_TAKEOVER_EPOCH_REVOKED")

    def test_open_utterance_eou_hold_no_dispatch(self) -> None:
        for prob in (0.5, 0.0, -0.1, 1.5, math.nan, math.inf, -math.inf):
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

        for bad_mut in ("", "UNKNOWN", "READONLY", None):
            bad_m_res = guard_voice_intent_mutation_lease(
                transcript="update note",
                eou_prob=0.9,
                mutability=bad_mut,  # type: ignore[arg-type]
                has_campaign_lease=True,
                approvals_consumed=1,
                generation_epoch=1,
                active_takeover_epoch=1,
            )
            self.assertFalse(bad_m_res["allowed"])
            self.assertEqual(bad_m_res["status_code"], 403)

        for bad_lease in (False, "false", "0", 1, {"valid": False}):
            unleased = guard_voice_intent_mutation_lease(
                transcript="type password 123456",
                eou_prob=0.85,
                mutability="MUTATING",
                has_campaign_lease=bad_lease,  # type: ignore[arg-type]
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

        truthy_gpu = select_mobile_litert_or_rust_pack(640, 38.5, "false")  # type: ignore[arg-type]
        self.assertTrue(truthy_gpu["allowed"])
        self.assertEqual(truthy_gpu["delegate"], "cpu_4_thread")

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
