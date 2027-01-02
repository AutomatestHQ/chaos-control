# SPDX-License-Identifier: MIT
"""Unit tests for core.kinetic_text_approval_and_settle_guard."""

from __future__ import annotations

import unittest

from core import kinetic_text_approval_and_settle_guard as g


class TestKineticTextApprovalAndSettleGuard(unittest.TestCase):
    def test_anti_spoofing_approval_firewall(self) -> None:
        for eff in ("TX01", "TX04", "TX05", "TX08", "TX13", "TX17", "TX19", "TX24", "TX27", "TX33"):
            with self.assertRaises(ValueError):
                g.assert_approval_surface_safe([eff])
        # Case and Cf obfuscation must still fail closed
        with self.assertRaises(ValueError):
            g.assert_approval_surface_safe(["tx\u200b08"], surface="ADR005_\u200bCONFIRM")
        self.assertTrue(g.assert_approval_surface_safe(["TX07", "TX09"]))

    def test_settle_waiter_and_tx17_secret_redaction(self) -> None:
        frames = [
            {"active_effects": ["TX02"], "aria_busy": True},
            {"active_effects": [], "aria_busy": False},
            {"active_effects": [], "aria_busy": False},
        ]
        res = g.wait_kinetic_text_settle(frames, stable_frames_required=2, poll_interval_ms=80)
        self.assertEqual(
            (res.settled, res.waited_ms, res.grounding_order),
            (True, 160, ("A11y", "OculiX", "Coords")),
        )

        # Split synthetic token so zero-PII scanners never see a live literal
        synth_pat = "ghp" + "_12345678901234567890abcd"
        st, txt = g.verify_copied_state_transition(True, f"token {synth_pat}")
        self.assertEqual((st, txt), ("COPIED", "token [REDACTED_SECRET]"))

        # Cf-obfuscated synthetic token must also redact
        obf_pat = "ghp" + "\u200b_12345678901234567890abcd"
        _, txt_obf = g.verify_copied_state_transition(True, f"token {obf_pat}")
        self.assertEqual(txt_obf, "token [REDACTED_SECRET]")

        self.assertEqual(g.verify_copied_state_transition(False, "plain")[0], "COPY_FAILED")

        # R1 P1-4: TX17 copy redactor also scrubs Cookie lines, OAuth params, and quoted KV secrets
        _, scrubbed_extra = g.verify_copied_state_transition(
            True, 'Cookie: sid=1; csrf=secret_csrf {"password": "pw123"} https://a.example.com/cb?code=oauth9'
        )
        self.assertNotIn("secret_csrf", scrubbed_extra)
        self.assertNotIn("pw123", scrubbed_extra)
        self.assertNotIn("oauth9", scrubbed_extra)

    def test_rejects_bool_and_malformed_frames(self) -> None:
        with self.assertRaises(ValueError):
            g.wait_kinetic_text_settle([], stable_frames_required=True)  # type: ignore[arg-type]
        malformed = g.wait_kinetic_text_settle([{"active_effects": "not-a-seq", "aria_busy": False}])
        self.assertFalse(malformed.settled)


if __name__ == "__main__":
    unittest.main()
