# SPDX-License-Identifier: MIT
"""Unit tests for core.high_friction_gesture_and_undo_lease_guard (ATH-CTL-E1)."""

from __future__ import annotations

import unittest

from core import high_friction_gesture_and_undo_lease_guard as guard


class TestHighFrictionGestureGuard(unittest.TestCase):
    def test_slide_to_confirm_hysteresis_and_wcag_251_button_parity(self) -> None:
        self.assertFalse(guard.SlideToConfirmGate("desktop", 0.87).evaluate()["committed"])
        res = guard.SlideToConfirmGate("phone", 0.90, rtl_mode=True).evaluate()
        self.assertTrue(res["committed"])
        self.assertEqual(res["signed_vector"], -0.90)
        self.assertTrue(
            guard.SlideToConfirmGate("desktop", 0.0, explicit_single_pointer_confirm=True).evaluate()["committed"]
        )
        with self.assertRaises(ValueError):
            guard.SlideToConfirmGate("unregistered-device", 0.95).evaluate()
        with self.assertRaises(ValueError):
            guard.SlideToConfirmGate("desktop", float("nan")).evaluate()
        with self.assertRaises(ValueError):
            guard.SlideToConfirmGate("desktop", 1.5).evaluate()

    def test_undo_countdown_pause_on_focus_and_cancel(self) -> None:
        buf = guard.UndoCountdownCommitBuffer("prune-artifact", duration_ms=5_000)
        buf.set_focus_or_hover_pause(True)
        self.assertEqual(buf.tick(4_000), "PAUSED")
        self.assertEqual(buf.remaining_ms, 5_000)
        buf.set_focus_or_hover_pause(False)
        self.assertEqual(buf.tick(3_000), "PENDING")
        self.assertTrue(buf.undo())
        self.assertEqual(buf.tick(3_000), "UNDONE")

        # Once committed, undo() cannot retroactively uncommit
        buf2 = guard.UndoCountdownCommitBuffer("commit-artifact", duration_ms=3_000)
        self.assertEqual(buf2.tick(3_000), "READY_TO_COMMIT")
        self.assertFalse(buf2.undo())
        self.assertEqual(buf2.tick(100), "READY_TO_COMMIT")

        # R1 P2-11: contradictory cancelled=True & committed=True init rejected
        with self.assertRaises(ValueError):
            guard.UndoCountdownCommitBuffer("bad", duration_ms=5_000, cancelled=True, committed=True)

    def test_toast_stack_pii_scrub_and_3_card_cap(self) -> None:
        deck = guard.ToastStackDeck()
        synth_pat = "ghp" + "_12345678901234567890abcd"
        for i in range(4):
            deck.push(f"Build {i} Bearer secret_tok_{i} {synth_pat}")
        vis = deck.visible()
        self.assertEqual(len(vis), 3)
        self.assertTrue(all("[REDACTED]" in item for item in vis))
        self.assertTrue(all("secret_tok_" not in item and synth_pat not in item for item in vis))


if __name__ == "__main__":
    unittest.main()
