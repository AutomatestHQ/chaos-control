#!/usr/bin/env python3
"""#84 ADR-007 hardware-origin Reviewing Confirm gate."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from core.risk_gate import ReviewGateStateMachine
from security.chaos_crypto import MAX_APPROVALS


class Adr007ConfirmGateTests(unittest.TestCase):
    def test_campaign_batch_keeps_single_approval(self) -> None:
        self.assertEqual(MAX_APPROVALS, 1)
        gate = ReviewGateStateMachine()
        kept = gate.enter_review(execution_mode="campaign_batch", review_id="r1", now=0.0)
        self.assertFalse(kept["reviewing"])
        adr = (REPO_ROOT / "docs" / "ADR-007-hardware-origin-interactive-confirm.md").read_text(encoding="utf-8")
        self.assertIn("MAX_APPROVALS = 1", adr)
        self.assertIn("campaign_batch", adr)

    def test_timeout_mcp_headless_and_physical_mint(self) -> None:
        gate = ReviewGateStateMachine(timeout_s=30.0)
        gate.enter_review(execution_mode="live_interactive", review_id="r2", now=10.0)
        timed = gate.mint_approval(origin="PHYSICAL_HUD", source="hud", now=41.0)
        self.assertEqual(timed["error_code"], "REVIEW_TIMEOUT_DISCARDED")

        gate.enter_review(execution_mode="confirm_all", review_id="r3", now=0.0)
        mcp = gate.mint_approval(origin="PHYSICAL", source="mcp", now=1.0)
        self.assertEqual(mcp["status"], 403)
        self.assertEqual(mcp["error_code"], "INTERACTIVE_CONFIRM_UNAVAILABLE")
        headless = gate.mint_approval(origin="PHYSICAL_HUD", source="hud", headless=True, now=1.0)
        self.assertEqual(headless["error_code"], "INTERACTIVE_CONFIRM_UNAVAILABLE")
        ok = gate.mint_approval(origin="PAIRED_MOBILE_PHYSICAL", source="terminal", now=1.0)
        self.assertTrue(ok["ok"])
        self.assertEqual(ok["approval"], "ReviewApproval")


if __name__ == "__main__":
    unittest.main()
