#!/usr/bin/env python3
"""#91 bounded playbook healing and block_hosts isolation."""

from __future__ import annotations

import importlib.util
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))
sys.path.insert(0, str(REPO_ROOT / "desktop-agent"))

from core.learning_engine import heal_playbook_bounded


def _load_bridge():
    spec = importlib.util.spec_from_file_location("shaft_mcp_bridge", REPO_ROOT / "desktop-agent" / "shaft_mcp_bridge.py")
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class L6HealingAndBlockHostsTests(unittest.TestCase):
    def test_k_limit_checkpoint_immutability_and_witness(self) -> None:
        playbook = {
            "steps": [{"cmd": "ui.tap", "text": "Save"}, {"cmd": "ui.tap", "text": "OK"}],
            "checkpoints": [{"known_defect_id": "kd-1"}],
        }
        too_many = heal_playbook_bounded(
            playbook,
            [{"index": 0, "step": {"cmd": "ui.tap", "text": "Save now"}}] * 3,
            witness_fn=lambda _r: {"ok": True},
        )
        self.assertEqual(too_many["error_code"], "HEAL_K_EXCEEDED")
        missing = heal_playbook_bounded(playbook, [{"index": 0, "step": {"cmd": "ui.tap", "text": "Save now"}}])
        self.assertEqual(missing["error_code"], "WITNESS_REQUIRED")
        tamper = heal_playbook_bounded(
            playbook,
            [{"index": 0, "step": {"cmd": "ui.tap"}, "checkpoints": []}],
            witness_fn=lambda _r: {"ok": True},
        )
        self.assertEqual(tamper["error_code"], "CHECKPOINTS_IMMUTABLE")
        healed = heal_playbook_bounded(
            playbook,
            [{"index": 0, "step": {"cmd": "ui.tap", "text": "Save now"}}],
            witness_fn=lambda _r: {"ok": True},
        )
        self.assertTrue(healed["ok"])
        self.assertEqual(healed["playbook"]["checkpoints"], playbook["checkpoints"])

    def test_block_hosts_drop_and_cross_origin_secret(self) -> None:
        bridge = _load_bridge()
        self.assertTrue(bridge.drop_blocked_host("https://ads.example/pixel", ["ads.example"]))
        self.assertFalse(bridge.drop_blocked_host("https://sut.example/app", ["ads.example"]))
        with self.assertRaises(Exception):
            bridge.assert_secret_origin_allowed("https://evil.example", ["https://sut.example"])
        bridge.assert_secret_origin_allowed("https://sut.example", ["https://sut.example"])


if __name__ == "__main__":
    unittest.main()
