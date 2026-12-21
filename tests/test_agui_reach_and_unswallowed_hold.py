#!/usr/bin/env python3
"""Reach-scoped allowedDecisions and unswallowed ApprovalHeldError."""
from __future__ import annotations

import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from core.agui_bridge import AguiInterruptBridge, ApprovalHeldError


class AguiReachTests(unittest.TestCase):
    def test_interrupt_carries_allowed_decisions_and_reach(self) -> None:
        bridge = AguiInterruptBridge()
        lease = {"max_approval_budget": 1, "approvals_consumed": 1}
        out = bridge.map_interrupt(campaign_id="c1", interrupt_id="i1", lease=lease)
        self.assertEqual(out["type"], "RUN_FINISHED")
        self.assertEqual(out["outcome"], "interrupt")
        self.assertIn("this_campaign", out["interrupt"]["allowedDecisions"])
        decided = bridge.apply_decision("i1", "allow_campaign")
        self.assertEqual(decided["reach"], "this_campaign")

    def test_approval_held_is_base_exception(self) -> None:
        self.assertTrue(issubclass(ApprovalHeldError, BaseException))
        self.assertFalse(issubclass(ApprovalHeldError, Exception))
        swallowed = False
        try:
            try:
                raise ApprovalHeldError("i1")
            except Exception:
                swallowed = True
        except ApprovalHeldError:
            pass
        self.assertFalse(swallowed)


if __name__ == "__main__":
    unittest.main()
