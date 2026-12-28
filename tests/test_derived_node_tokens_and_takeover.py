#!/usr/bin/env python3
"""Per-node HMAC tokens and takeover WORM events."""
from __future__ import annotations

import importlib.util
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from security.node_tokens import derive_node_token, verify_node_token


def _load(name: str, rel: str):
    spec = importlib.util.spec_from_file_location(name, REPO_ROOT / rel)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


class NodeTokenTakeoverTests(unittest.TestCase):
    def test_sibling_token_cannot_authenticate(self) -> None:
        master = b"m" * 32
        tok = derive_node_token(master, "desktop", "workstation-1")
        self.assertTrue(verify_node_token(master, tok, "desktop", "workstation-1"))
        self.assertFalse(verify_node_token(master, tok, "desktop", "workstation-2"))
        self.assertFalse(verify_node_token(master, tok, "mobile", "workstation-1"))

    def test_takeover_events(self) -> None:
        takeover = _load("input_takeover", "desktop-agent/input_takeover.py")
        self.assertEqual(takeover.help_requested()["event"], "node.help_requested")
        self.assertEqual(takeover.control_released()["event"], "node.control_released")
        sw = takeover.DoubleEscKillSwitch()
        sw.on_escape(0)
        out = sw.on_escape(100)
        self.assertTrue(out["released"])
        self.assertEqual(takeover._TAKEOVER_EVENTS[-1]["event"], "node.control_taken")


if __name__ == "__main__":
    unittest.main()
