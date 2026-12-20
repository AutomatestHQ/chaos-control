#!/usr/bin/env python3
"""#113 blast-radius digest sealing and Reviewing badge."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from core.campaign_runner import CampaignRunner
from core.risk_gate import build_dry_run_preview, format_blast_radius_badge


class BlastRadiusDigestTests(unittest.TestCase):
    def test_badge_and_digest_change_when_blast_present(self) -> None:
        blast = {
            "impacted_repos": ["chaos-control", "chaos-terminal"],
            "impacted_symbols_count": 14,
            "impacted_tests_count": 6,
            "dirty_overlay_files_count": 1,
            "scip_verified_pct": 94,
        }
        badge = format_blast_radius_badge(blast)
        self.assertIn("2 repos", badge)
        self.assertIn("14 callers", badge)
        self.assertIn("SCIP 94%", badge)
        plan = {
            "steps": [{"cmd": "ui.tree"}],
            "blast_radius_summary": blast,
        }
        preview = build_dry_run_preview(plan, slot="desktop")
        self.assertIn("blast_radius_badge", preview)
        runner = CampaignRunner()
        lease = runner.seal_lease(plan, campaign_id="blast-1", target_slot="desktop")
        plain = CampaignRunner().seal_lease({"steps": [{"cmd": "ui.tree"}]}, campaign_id="blast-2", target_slot="desktop")
        self.assertNotEqual(lease.plan_digest_sha256, plain.plan_digest_sha256)
        self.assertEqual(lease.max_approval_budget, 1)


if __name__ == "__main__":
    unittest.main()
