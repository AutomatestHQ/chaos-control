# SPDX-License-Identifier: MIT
"""Regression tests for live telemetry Luhn/hex/HTML-code exemptions, backup suffix tightening & 5-min wake guard."""

from __future__ import annotations

import unittest

from core.design_round_wake_guard import evaluate_design_round_wake_state
from core.learning_engine import _luhn_valid, scrub_sensitive_telemetry


class TestTelemetryUrlPanExemptionAndCardWakeGuard(unittest.TestCase):
    def test_preserves_hex_git_shas_social_media_urls_backup_filenames_and_html_code_tags(self) -> None:
        sha_text = "AutomatestHQ/docs main @ 9049596916c589514887419710ee94a74526cfec verified"
        self.assertEqual(scrub_sensitive_telemetry(sha_text), sha_text)

        # 16-digit Luhn-valid social media reel/video URL paths
        luhn16 = "4532015112830366"
        self.assertTrue(_luhn_valid(luhn16))
        reel_url = f"https://example.org/reel/{luhn16}/"
        video_url = f"https://example.org/designmotionhq/videos/settings/{luhn16}/"
        self.assertEqual(scrub_sensitive_telemetry(reel_url), reel_url)
        self.assertEqual(scrub_sensitive_telemetry(video_url), video_url)

        # Non-URL '/reel/' prefix and degenerate host ('https://./reel/...') must NOT exempt a real PAN
        self.assertIn("[REDACTED_PAN]", scrub_sensitive_telemetry(f"Card /reel/{luhn16}"))
        self.assertIn("[REDACTED_PAN]", scrub_sensitive_telemetry(f"https://./reel/{luhn16}/"))

        # Pre-edit issue backup filename (<issue_id>-<13_digit_epoch_ms>.json/.patch) matching Luhn
        base16 = "1523176722560000"
        chk = next(str(d) for d in range(10) if _luhn_valid(base16 + str(d)))
        fn_json = f"backup-AutomatestHQ-chaos-engine-issue-1523-176722560000{chk}.json"
        fn_patch = f"backup-AutomatestHQ-chaos-engine-issue-1523-176722560000{chk}.patch"
        self.assertEqual(scrub_sensitive_telemetry(fn_json), fn_json)
        self.assertEqual(scrub_sensitive_telemetry(fn_patch), fn_patch)
        # Quoted JSON / Markdown backup filenames must also survive intact (R1 P2-10)
        quoted_json = f'{{"file": "{fn_json}"}}'
        self.assertEqual(scrub_sensitive_telemetry(quoted_json), quoted_json)

        # CTL-2 P3 regression: chained extension (.json.txt) or suffix (.patch-bak) must still redact
        fn_chained = f"backup-AutomatestHQ-chaos-engine-issue-1523-176722560000{chk}.json.txt"
        fn_suffix = f"backup-AutomatestHQ-chaos-engine-issue-1523-176722560000{chk}.patch-bak"
        self.assertIn("[REDACTED_PAN]", scrub_sensitive_telemetry(fn_chained))
        self.assertIn("[REDACTED_PAN]", scrub_sensitive_telemetry(fn_suffix))

        # HTML </code> (<code>5119</code> bytes) must not trigger OTP redaction
        html_snip = "<code>05-UXE-CT-E1.patch</code> (<code>5119</code> bytes)"
        self.assertEqual(scrub_sensitive_telemetry(html_snip), html_snip)

    def test_still_redacts_real_payment_pans_and_real_otps_fail_closed(self) -> None:
        for sample in (
            "Card: 4532 0151 1283 0366",
            "Card: 4532-0151-1283-0366",
            "Card: 4532015112830366",
        ):
            self.assertIn("[REDACTED_PAN]", scrub_sensitive_telemetry(sample))
        self.assertIn("[REDACTED_OTP]", scrub_sensitive_telemetry("Your verification code: 511920"))
        self.assertIn("[REDACTED_OTP]", scrub_sensitive_telemetry("OTP 482910"))

    def test_five_minute_wake_timeout_and_host_sleep_fallback_zero_extra_popups(self) -> None:
        w_wait = evaluate_design_round_wake_state({"monotonic_elapsed_ms": 45_000, "wall_elapsed_ms": 45_200})
        self.assertEqual(w_wait["action"], "WAIT_WITHIN_BUDGET")
        self.assertEqual(w_wait["extra_approval_prompts"], 0)

        w_sleep = evaluate_design_round_wake_state({"monotonic_elapsed_ms": 20_000, "wall_elapsed_ms": 95_000})
        self.assertTrue(w_sleep["host_sleep_detected"])
        self.assertEqual(w_sleep["action"], "FALLBACK_ASYNC_QUEUE_RECEIPT")

        w_to = evaluate_design_round_wake_state({"monotonic_elapsed_ms": 300_500, "wall_elapsed_ms": 300_500})
        self.assertTrue(w_to["timed_out"])
        self.assertEqual(w_to["action"], "FALLBACK_ASYNC_QUEUE_RECEIPT")

        w_ack = evaluate_design_round_wake_state(
            {"monotonic_elapsed_ms": 10_000, "wall_elapsed_ms": 10_000, "card_acknowledged": True}
        )
        self.assertEqual(w_ack["action"], "PROCEED_ACKNOWLEDGED")

    def test_wake_guard_rejects_adr005_violation_bools_and_negative_clocks(self) -> None:
        with self.assertRaises(ValueError):
            evaluate_design_round_wake_state({"max_approval_budget": 2})
        with self.assertRaises(ValueError):
            evaluate_design_round_wake_state({"max_approval_budget": True})
        with self.assertRaises(ValueError):
            evaluate_design_round_wake_state({"monotonic_elapsed_ms": -1})
        with self.assertRaises(ValueError):
            evaluate_design_round_wake_state({"card_acknowledged": "false"})


if __name__ == "__main__":
    unittest.main()
