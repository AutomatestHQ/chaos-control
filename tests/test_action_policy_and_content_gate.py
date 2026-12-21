#!/usr/bin/env python3
"""Cedar forbid>permit, content scanner, annotation flush, override denial."""
from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from core.risk_gate import (
    cache_tool_annotation,
    cached_tool_annotation,
    confine_path,
    evaluate_action_policy,
    flush_annotation_cache,
    reject_caller_storage_overrides,
    scan_content_arguments,
)


class ActionPolicyContentGateTests(unittest.TestCase):
    def test_forbid_overrides_permit_and_empty_policy_fails_closed(self) -> None:
        ctx = {"tool.name": "ui.tap", "surface": "background", "initiator.kind": "agent"}
        rules = [
            {"effect": "permit", "actions": ["ui.tap"]},
            {"effect": "forbid", "actions": ["ui.tap"]},
        ]
        denied = evaluate_action_policy(rules, ctx, step={"cmd": "ui.tap"})
        self.assertFalse(denied["ok"])
        self.assertEqual(denied["reason"], "EXPLICIT_FORBID")
        empty = evaluate_action_policy([], ctx)
        self.assertFalse(empty["ok"])
        self.assertEqual(empty["reason"], "EMPTY_POLICY")

    def test_content_scanner_and_override_and_cache_flush(self) -> None:
        scan = scan_content_arguments({"note": "Authorization: Bearer abcdefghijklmnopqrstuvwxyz"})
        self.assertFalse(scan["ok"])
        with self.assertRaises(ValueError):
            reject_caller_storage_overrides({"storage_path": "/tmp/evil"})
        cache_tool_annotation("ui.tree", {"readOnlyHint": True})
        self.assertTrue(cached_tool_annotation("ui.tree")["readOnlyHint"])
        flush_annotation_cache(mode="MANUAL")
        self.assertIsNone(cached_tool_annotation("ui.tree"))
        with tempfile.TemporaryDirectory() as td:
            inside = Path(td) / "ok.txt"
            inside.write_text("x", encoding="utf-8")
            self.assertTrue(confine_path(td, str(inside)).endswith("ok.txt"))
            with self.assertRaises(ValueError):
                confine_path(td, "/etc/passwd")


if __name__ == "__main__":
    unittest.main()
