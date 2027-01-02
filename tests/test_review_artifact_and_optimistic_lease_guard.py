# SPDX-License-Identifier: MIT
"""Unit tests for core.review_artifact_and_optimistic_lease_guard."""

from __future__ import annotations

import unittest

from core import review_artifact_and_optimistic_lease_guard as mod


class TestReviewArtifactAndOptimisticLeaseGuard(unittest.TestCase):
    def test_optimistic_blocked_on_leased_and_destructive(self) -> None:
        res_leased = mod.guard_optimistic_mutation(
            "tap", requires_lease=True, idempotency_key="k1", has_rollback_snapshot=True
        )
        self.assertFalse(res_leased["allowed"])
        self.assertEqual(res_leased["error_code"], mod.FORBIDDEN_OPTIMISTIC_ERROR)

        res_destr = mod.guard_optimistic_mutation(
            "delete", requires_lease=False, lease_approved_count=1, idempotency_key="k2", has_rollback_snapshot=True
        )
        self.assertFalse(res_destr["allowed"])
        self.assertEqual(res_destr["error_code"], mod.FORBIDDEN_OPTIMISTIC_ERROR)

        # Cf-obfuscated destructive verb must still be blocked
        res_cf = mod.guard_optimistic_mutation(
            "de\u200blete", requires_lease=False, idempotency_key="k2b", has_rollback_snapshot=True
        )
        self.assertFalse(res_cf["allowed"])
        self.assertEqual(res_cf["error_code"], mod.FORBIDDEN_OPTIMISTIC_ERROR)

        # Exceeding MAX_APPROVALS=1 fails closed
        res_over = mod.guard_optimistic_mutation(
            "toggle_preview", requires_lease=False, lease_approved_count=2, idempotency_key="k3", has_rollback_snapshot=True
        )
        self.assertFalse(res_over["allowed"])

        res_ok = mod.guard_optimistic_mutation(
            "toggle_preview", requires_lease=False, idempotency_key="k3", has_rollback_snapshot=True
        )
        self.assertTrue(res_ok["allowed"])
        self.assertEqual(res_ok["mode"], "optimistic-0ms")

    def test_pii_scrub_and_artifact_manifest(self) -> None:
        actions = [
            mod.RecordedAction(
                action_id="a1",
                verb="tap",
                target="user@example.com +201234567890 token=abc123",
                before_state='{"email":"alice@example.com","screen":"home"}',
                after_state='{"email":"alice@example.com","screen":"confirm"}',
                requires_lease=True,
                idempotency_key="id-1",
            )
        ]
        manifest = mod.compile_review_artifact("batch-01", actions)
        self.assertTrue(manifest["pii_scrubbed"])
        self.assertEqual(manifest["max_approvals"], 1)
        self.assertNotIn("user@example.com", manifest["actions"][0]["target"])
        self.assertNotIn("+201234567890", manifest["actions"][0]["target"])
        self.assertNotIn("abc123", manifest["actions"][0]["target"])
        self.assertEqual(len(manifest["actions"][0]["before_digest"]), 64)

        # R1 P2-9: action_id, verb, and optimistic idempotency_key are also PII-scrubbed
        pii_act = mod.RecordedAction(
            action_id="act-user@example.com",
            verb="toggle_user@example.com",
            target="safe",
            before_state="{}",
            after_state="{}",
            requires_lease=False,
            idempotency_key="key-user@example.com",
        )
        m2 = mod.compile_review_artifact("batch-user@example.com", [pii_act])
        self.assertNotIn("user@example.com", m2["batch_id"])
        self.assertNotIn("user@example.com", m2["actions"][0]["action_id"])
        self.assertNotIn("user@example.com", m2["actions"][0]["verb"])
        self.assertNotIn("user@example.com", m2["actions"][0]["optimistic_guard"]["idempotency_key"])

    def test_touch_targets_and_window_insets(self) -> None:
        ok = mod.validate_touch_and_insets(
            48, 48, 8, {"top": 24, "bottom": 16, "left": 0, "right": 0}, (16, 40, 380, 700), (412, 915)
        )
        self.assertTrue(ok["compliant"])
        bad = mod.validate_touch_and_insets(
            36, 48, 4, {"top": 24, "bottom": 16, "left": 0, "right": 0}, (16, 10, 380, 700), (412, 915)
        )
        self.assertFalse(bad["touch_ok"])
        self.assertFalse(bad["insets_ok"])

        # Inverted control box fails insets check
        inv = mod.validate_touch_and_insets(
            48, 48, 8, {"top": 0, "bottom": 0, "left": 0, "right": 0}, (100, 100, 50, 200), (412, 915)
        )
        self.assertFalse(inv["insets_ok"])

    def test_stop_guide_c1_cancel(self) -> None:
        res = mod.validate_stop_guide_c1_cancel(x_pos=120.0, velocity=40.0, cancel_target=0.0)
        self.assertTrue(res["c1_continuous"])
        self.assertFalse(res["abrupt_reset"])
        self.assertEqual(res["preserved_t0_velocity"], 40.0)
        with self.assertRaises(ValueError):
            mod.validate_stop_guide_c1_cancel(x_pos=float("nan"), velocity=0.0)
        # R1 P2-11: float overflow producing +/-inf raises ValueError
        with self.assertRaises(ValueError):
            mod.validate_stop_guide_c1_cancel(x_pos=1e308, velocity=0.0, cancel_target=0.0, k=10_000.0)


if __name__ == "__main__":
    unittest.main()
