#!/usr/bin/env python3
"""#78 AG-UI interrupt-to-lease bridge."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))
if str(REPO_ROOT / "relay-server") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "relay-server"))

from core.agui_bridge import AguiInterruptBridge
import chaos_control_relay as relay


class AguiInterruptBridgeTests(unittest.TestCase):
    def test_second_interrupt_rejected_and_takeover_supersedes_resume(self) -> None:
        bridge = AguiInterruptBridge()
        lease = {"max_approval_budget": 1, "approvals_consumed": 1}
        first = bridge.map_interrupt(campaign_id="camp-1", interrupt_id="int-1", lease=lease)
        self.assertTrue(first["ok"])
        second = bridge.map_interrupt(campaign_id="camp-1", interrupt_id="int-2", lease=lease)
        self.assertFalse(second["ok"])
        self.assertEqual(second["error_code"], "APPROVAL_BUDGET_EXCEEDED")
        epoch = first["interrupt"]["generation_epoch"]
        bridge.bump_takeover()
        resumed = bridge.resume("int-1", generation_epoch=epoch)
        self.assertFalse(resumed["ok"])
        self.assertEqual(resumed["code"], "EPOCH_SUPERSEDED")

    def test_state_delta_scrubbed_and_relay_mapping(self) -> None:
        bridge = AguiInterruptBridge()
        event = bridge.emit_state_delta(
            subagent_run_id="run-1",
            scene_revision=3,
            payload={"password": "hunter2", "note": "ok"},
        )
        blob = str(event)
        self.assertNotIn("hunter2", blob)
        mapped = relay.map_require_user_confirmation_to_agui("Pay now", {"cmd": "tap"})
        self.assertEqual(mapped["type"], "RUN_FINISHED")
        self.assertEqual(mapped["outcome"], "interrupt")
        self.assertEqual(mapped["interrupt"]["reason"], "REVIEWING")


if __name__ == "__main__":
    unittest.main()
