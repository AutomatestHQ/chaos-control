# SPDX-License-Identifier: MIT
"""Unit tests for core.aib_guide_presence_hud."""

from __future__ import annotations

import unittest

from core import aib_guide_presence_hud as hud


class TestAibGuidePresenceHud(unittest.TestCase):
    def test_phases_and_invariants(self) -> None:
        for ph in hud.PHASES:
            s = hud.build_hud_state(ph, "think", approvals_used=1, reduced_motion=True)
            self.assertEqual(s["execution_surface"], "guide")
            self.assertFalse(s["focus_stolen"])
            self.assertEqual(s["max_approvals"], 1)
            self.assertFalse(s["border_beam"])
            self.assertTrue(s["aria_busy"])
            self.assertTrue(s["reduced_motion_static"])
            self.assertEqual(s["context_meter_compaction_threshold"], 0.90)
        self.assertEqual(len(hud.ORBS_STATES), 9)
        self.assertFalse(hud.build_hud_state("REPORT_ALL", "ok")["aria_busy"])
        with self.assertRaises(ValueError):
            hud.build_hud_state("APPROVE_ONCE", "plan", approvals_used=2)
        with self.assertRaises(ValueError):
            hud.build_hud_state("APPROVE_ONCE", "plan", approvals_used=True)  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            hud.build_hud_state("INVESTIGATE", "idle", spdx_id="CC-BY-NC-4.0")
        with self.assertRaises(ValueError):
            hud.build_hud_state("INVESTIGATE", "idle", spdx_id="cc-by-4.0")
        # R1 P2-8: compound SPDX expressions containing blocked licenses fail closed
        for bad_spdx in (
            "MIT OR GPL-3.0-or-later",
            "MIT/GPL-3.0-or-later",
            "Apache-2.0 WITH Commons-Clause",
            "(MIT AND CC-BY-4.0)",
        ):
            self.assertFalse(hud.check_spdx(bad_spdx), f"Expected blocked: {bad_spdx}")
            with self.assertRaises(ValueError):
                hud.build_hud_state("INVESTIGATE", "idle", spdx_id=bad_spdx)
        self.assertTrue(hud.check_spdx("MIT AND Apache-2.0"))

    def test_png_budget(self) -> None:
        self.assertTrue(hud.inline_png_budget_ok(b"x" * 49_152)["ok"])
        self.assertFalse(hud.inline_png_budget_ok(b"x" * 49_153)["ok"])
        self.assertFalse(hud.inline_png_budget_ok(b"x" * 10, scrub_len=65_537)["ok"])
        with self.assertRaises(ValueError):
            hud.inline_png_budget_ok(b"x", scrub_len=-1)


if __name__ == "__main__":
    unittest.main()
