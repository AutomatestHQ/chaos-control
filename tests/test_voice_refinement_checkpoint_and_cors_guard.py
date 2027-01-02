"""Unit tests for voice refinement checkpoint and CORS/PIN rate-limit guard."""

from __future__ import annotations

import unittest

from core import voice_refinement_checkpoint_and_cors_guard as mod


class TestVoiceRefinementCheckpointAndCorsGuard(unittest.TestCase):
    def test_single_approval_law(self) -> None:
        self.assertEqual(mod.MAX_APPROVALS, 1)
        self.assertTrue(mod.verify_approval_budget(1))
        self.assertFalse(mod.verify_approval_budget(2))
        self.assertFalse(mod.verify_approval_budget(True))
        self.assertFalse(mod.verify_approval_budget(1.0))  # type: ignore[arg-type]

    def test_cors_auth_ordering(self) -> None:
        self.assertEqual(
            mod.evaluate_cors_and_auth_order("http://127.0.0.1", auth_middleware_outer=False, bearer_valid=True)[
                "status_code"
            ],
            500,
        )
        self.assertEqual(
            mod.evaluate_cors_and_auth_order("http://127.0.0.1", auth_middleware_outer=True, bearer_valid=False)[
                "status_code"
            ],
            401,
        )
        self.assertEqual(
            mod.evaluate_cors_and_auth_order("http://evil.example", auth_middleware_outer=True, bearer_valid=True)[
                "status_code"
            ],
            403,
        )
        self.assertTrue(
            mod.evaluate_cors_and_auth_order("http://127.0.0.1", auth_middleware_outer=True, bearer_valid=True)[
                "allowed"
            ]
        )

    def test_persistent_pin_lockout(self) -> None:
        state: dict[str, float | int] = {"failed_attempts": 0, "locked_until_s": 0.0}
        dec = None
        for i in range(5):
            dec, state = mod.evaluate_persistent_pin_attempt(state, pin_match=False, now_epoch_s=100.0 + i)
        assert dec is not None
        self.assertEqual(dec.status_code, 429)
        dec2, _ = mod.evaluate_persistent_pin_attempt(state, pin_match=True, now_epoch_s=200.0)
        self.assertFalse(dec2.allowed)
        dec_nan, _ = mod.evaluate_persistent_pin_attempt(state, pin_match=True, now_epoch_s=float("nan"))
        self.assertFalse(dec_nan.allowed)
        self.assertEqual(dec_nan.status_code, 400)
        dec3, state3 = mod.evaluate_persistent_pin_attempt(state, pin_match=True, now_epoch_s=500.0)
        self.assertTrue(dec3.allowed)
        self.assertEqual(state3["failed_attempts"], 0)

    def test_checkpoint_digest_and_resume(self) -> None:
        e = mod.compute_checkpoint_digest("p001", b"audio-bytes")
        self.assertFalse(mod.should_resume_piece(e, e.sha256_hex))
        self.assertTrue(mod.should_resume_piece(e, "0" * 64))
        self.assertTrue(mod.should_resume_piece(e, "\u00e9" * 64))
        self.assertTrue(mod.should_resume_piece(None, e.sha256_hex))

    def test_safe_speed_rate(self) -> None:
        self.assertTrue(mod.validate_safe_speed_rate(1.15))
        self.assertFalse(mod.validate_safe_speed_rate(1.8))
        self.assertFalse(mod.validate_safe_speed_rate(float("nan")))

    def test_zero_speed_below_floor(self) -> None:
        self.assertFalse(mod.validate_safe_speed_rate(0.5))


if __name__ == "__main__":
    unittest.main()
