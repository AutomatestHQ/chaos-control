#!/usr/bin/env python3
"""#114 graph_revision + scene_revision co-fencing."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from core.campaign_runner import CampaignRunner
from core.graph_revision import compute_graph_revision, fence_graph_and_scene
from security.chaos_crypto import ChaosSecurityError


class GraphSceneCofenceTests(unittest.TestCase):
    def test_watermark_and_stale_execute_fail_closed(self) -> None:
        rev = compute_graph_revision(
            repo_id="chaos-control",
            head_sha="abc",
            wal_commit_seq=3,
            dirty_file_hashes=["b", "a"],
        )
        same = compute_graph_revision(
            repo_id="chaos-control",
            head_sha="abc",
            wal_commit_seq=3,
            dirty_file_hashes=["a", "b"],
        )
        self.assertEqual(rev, same)
        stale = fence_graph_and_scene(
            expected_graph_revision=rev,
            live_graph_revision="drift",
            expected_scene_revision=1,
            live_scene_revision=1,
        )
        self.assertEqual(stale["status"], 409)
        self.assertEqual(stale["error_code"], "graph_revision_stale")
        self.assertTrue(stale["invalidate_reviewing"])
        scene = fence_graph_and_scene(
            expected_graph_revision=rev,
            live_graph_revision=rev,
            expected_scene_revision=1,
            live_scene_revision=2,
        )
        self.assertEqual(scene["error_code"], "NACK_STALE_SCENE_REVISION")

        runner = CampaignRunner()
        plan = {
            "steps": [{"cmd": "ui.tree"}],
            "graph_revision": rev,
            "live_graph_revision": "drift",
        }
        lease = runner.seal_lease({"steps": [{"cmd": "ui.tree"}]}, campaign_id="g1", target_slot="desktop")
        # seal without graph fields keeps old digest path; execute checks live drift.
        plan_for_lease = {"steps": [{"cmd": "ui.tree"}]}
        lease = CampaignRunner().seal_lease(plan_for_lease, campaign_id="g2", target_slot="desktop")
        with self.assertRaises(ChaosSecurityError) as ctx:
            runner.run_preapproved_campaign(
                plan,
                lease,
                step_executor=lambda *_a: {"ok": True},
                stop_bg_fn=lambda: {"ok": True},
            )
        self.assertEqual(ctx.exception.code, "graph_revision_stale")


if __name__ == "__main__":
    unittest.main()
