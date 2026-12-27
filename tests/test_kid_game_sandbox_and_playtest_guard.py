#!/usr/bin/env python3
"""Unit tests for kid_game_sandbox_and_playtest_guard.py."""
from __future__ import annotations

import ast
import os
from pathlib import Path
import stat
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "core"))
import kid_game_sandbox_and_playtest_guard as guard


class TestKidGameSandboxAndPlaytestGuard(unittest.TestCase):
    def test_blocks_external_urls_and_webrtc(self) -> None:
        src = Path(guard.__file__).read_text(encoding="utf-8")
        tree = ast.parse(src)
        imports: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imports.update(a.name.split(".")[0] for a in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module:
                imports.add(node.module.split(".")[0])
        self.assertEqual(
            imports & {"socket", "ssl", "http", "urllib", "ftplib", "smtplib", "subprocess", "asyncio", "ctypes", "xmlrpc", "urllib3", "requests", "httpx"},
            set(),
        )
        self.assertEqual(guard.scan_zero_egress_payload({"asset": "local://voxel/grass.bin"}), [])
        v1 = guard.scan_zero_egress_payload("https://cdn.example.com/tracker.js")
        self.assertTrue(any("EGRESS_URL_BLOCKED" in v for v in v1))
        v2 = guard.scan_zero_egress_payload({"iceServers": ["stun:stun.l.google.com:19302"]})
        self.assertTrue(any("EGRESS_CAPABILITY_BLOCKED" in v for v in v2))
        v3 = guard.scan_zero_egress_payload({"ice": ["stuns:stun.example.com", "turns:turn.example.com"]})
        self.assertTrue(any("stuns:" in v for v in v3))
        self.assertTrue(any("turns:" in v for v in v3))

    def test_blocks_analytics_ads_iap_chat(self) -> None:
        v = guard.scan_zero_egress_payload({"sdk": "mixpanel", "feature": "public_chat"})
        self.assertGreaterEqual(len(v), 2)

    def test_rejects_child_pii_keys(self) -> None:
        self.assertEqual(guard.validate_pii_free_progress({"avatar_slot": 1, "level": 3}), [])
        v = guard.validate_pii_free_progress({"child_name": "Alex", "dob": "2020-01-01"})
        self.assertEqual(len(v), 2)
        nested = guard.validate_pii_free_progress({"profile": [{"email": "kid@example.com"}]})
        self.assertEqual(nested, ["CHILD_PII_KEY_BLOCKED: email"])
        tup = guard.validate_pii_free_progress({"nested": ({"email": "kid@example.com"},)})
        self.assertEqual(tup, ["CHILD_PII_KEY_BLOCKED: email"])

    def test_writes_0600_and_rejects_symlink(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            target = Path(td) / "progress.json"
            target.write_text('{"keep":true}', encoding="utf-8")
            target.chmod(0o644)
            with self.assertRaises(TypeError):
                guard.write_pii_free_progress_0600(target, {"bad": {1, 2}})
            self.assertEqual(target.read_text(encoding="utf-8"), '{"keep":true}')
            guard.write_pii_free_progress_0600(target, {"avatar_slot": 2, "stars": 14})
            mode = stat.S_IMODE(os.stat(target).st_mode)
            self.assertEqual(mode, 0o600)
            link = Path(td) / "progress_link.json"
            os.symlink(target, link)
            with self.assertRaises(OSError):
                guard.write_pii_free_progress_0600(link, {"avatar_slot": 2})
            fifo = Path(td) / "progress.fifo"
            os.mkfifo(fifo)
            with self.assertRaises(OSError):
                guard.write_pii_free_progress_0600(fifo, {"avatar_slot": 2})

    def test_parental_gate_token(self) -> None:
        tok = guard.create_parental_gate_token("7x8", "56")
        self.assertTrue(guard.verify_parental_gate("7x8", "56", tok))
        self.assertFalse(guard.verify_parental_gate("7x8", "54", tok))
        self.assertFalse(guard.verify_parental_gate("7x8", "56", None))  # type: ignore[arg-type]
        self.assertFalse(guard.verify_parental_gate("7x8", "56", 123))  # type: ignore[arg-type]
        self.assertFalse(guard.verify_parental_gate("7x8", "56", "\u00e9"))

    def test_virtual_display_batch_invariants(self) -> None:
        batch = guard.build_virtual_display_playtest_batch(
            "org.automatest.kidvoxel",
            [{"cmd": "wait_ms", "ms": 200}],
        )
        self.assertEqual(batch["execution_surface"], "background")
        self.assertTrue(batch["stop_bg_on_complete"])
        self.assertEqual(batch["approval_contract"]["MAX_APPROVALS"], 1)
        self.assertEqual(batch["approval_contract"]["MID_RUN_APPROVALS_ALLOWED"], 0)
        self.assertEqual(batch["approval_contract"]["POST_RUN_APPROVALS_ALLOWED"], 0)
        self.assertEqual(batch["steps"][0]["cmd"], "start_bg")
        self.assertEqual(batch["steps"][-1]["cmd"], "stop_bg")
        with self.assertRaises(ValueError):
            guard.build_virtual_display_playtest_batch("org.automatest.kidvoxel", [{"cmd": "stop_bg"}])
        with self.assertRaises(ValueError):
            guard.build_virtual_display_playtest_batch("org.automatest.kidvoxel", [{"url": "https://evil.example"}])
        with self.assertRaises(ValueError):
            guard.build_virtual_display_playtest_batch("https://evil.example", [{"cmd": "wait_ms"}])


if __name__ == "__main__":
    unittest.main()
