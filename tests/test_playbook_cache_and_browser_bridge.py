#!/usr/bin/env python3
"""Playbook actCache vault firewall, spatial selectors, quiescence, browser bridge."""
from __future__ import annotations

import importlib.util
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from core.playbook_cache import (
    CACHE_DISABLED,
    CACHE_HIT,
    PlaybookActCache,
    resolve_spatial,
    settle_tree,
)


def _load(name: str, rel: str):
    spec = importlib.util.spec_from_file_location(name, REPO_ROOT / rel)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


class PlaybookBrowserTests(unittest.TestCase):
    def test_cache_hit_and_vault_never(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cache = PlaybookActCache(Path(td) / "playbook_act_cache.sqlite3")
            step = {"intent": "tap login"}
            roots = [{"window_id": "w1", "nodes": [{"text": "Login", "bounds": [0, 0, 10, 10]}]}]
            first = cache.act(step, "app", "home", roots, lambda s, r: ["Login"])
            self.assertEqual(first["model_calls"], 1)
            second = cache.act(step, "app", "home", roots, lambda s, r: ["nope"])
            self.assertEqual(second["status"], CACHE_HIT)
            self.assertEqual(second["model_calls"], 0)
            vault = cache.act({"intent": "type", "vault_ref": "slot-1"}, "app", "home", roots, lambda s, r: ["x"])
            self.assertEqual(vault["status"], CACHE_DISABLED)
            cache.close()

    def test_spatial_and_settle(self) -> None:
        nodes = [
            {"id": "a", "role": "label", "bounds": [0, 0, 10, 10]},
            {"id": "b", "role": "button", "bounds": [0, 12, 10, 22]},
        ]
        hit = resolve_spatial(nodes, {"role": "button"}, "below", {"id": "a"})
        self.assertEqual(hit["id"], "b")
        trees = [[{"id": 1}], [{"id": 1}]]
        out = settle_tree(lambda: trees.pop(0) if trees else [{"id": 1}], sleep=lambda s: None, clock_ms=lambda: 0.0)
        self.assertTrue(out["settled"])

    def test_browser_bridge_lock_and_loopback(self) -> None:
        bridge = _load("browser_bridge", "desktop-agent/browser_bridge.py")
        with tempfile.TemporaryDirectory() as td:
            lock = Path(td) / "lockfile"
            lock.write_text(str(os_getpid()), encoding="utf-8")
            state = bridge.check_profile_lock(td)
            self.assertTrue(state["locked"])
        self.assertTrue(bridge.guard_bridge_request({"Host": "127.0.0.1:9222"}))
        self.assertFalse(bridge.guard_bridge_request({"Host": "evil.example"}))
        with self.assertRaises(bridge.BrowserBridgeError):
            bridge.build_version_request("8.8.8.8", 9222, "tok")


def os_getpid() -> int:
    import os

    return os.getpid()


if __name__ == "__main__":
    unittest.main()
