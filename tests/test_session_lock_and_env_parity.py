#!/usr/bin/env python3
"""Exclusive session locks and allowlisted env_overlay parity."""
from __future__ import annotations

import importlib.util
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from core.session_lock import SESSION_BUSY_EXCLUSIVE, SessionLockError, SessionLockTable


def _load_bridge():
    spec = importlib.util.spec_from_file_location("shaft_mcp_bridge", REPO_ROOT / "desktop-agent" / "shaft_mcp_bridge.py")
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules["shaft_mcp_bridge"] = mod
    spec.loader.exec_module(mod)
    return mod


class SessionLockEnvParityTests(unittest.TestCase):
    def test_exclusive_lock_rejects_second_writer(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            table = SessionLockTable(td)
            first = table.acquire("sess1", attach_mode="exclusive")
            self.assertTrue(first["is_busy"])
            with self.assertRaises(SessionLockError) as ctx:
                table.acquire("sess1", attach_mode="exclusive")
            self.assertEqual(ctx.exception.code, SESSION_BUSY_EXCLUSIVE)
            table.release("sess1")
            again = table.acquire("sess1", attach_mode="exclusive")
            self.assertTrue(again["ok"])
            table.release("sess1")
            held = table.acquire("sess-xproc", attach_mode="exclusive")
            self.assertTrue(held["ok"])
            child = __import__("subprocess").run(
                [
                    sys.executable,
                    "-c",
                    "from core.session_lock import SessionLockTable, SessionLockError\n"
                    "import sys\n"
                    "try:\n"
                    "    SessionLockTable(sys.argv[1]).acquire('sess-xproc')\n"
                    "except SessionLockError as exc:\n"
                    "    raise SystemExit(0 if exc.code=='SESSION_BUSY_EXCLUSIVE' else 2)\n"
                    "raise SystemExit(3)\n",
                    td,
                ],
                cwd=str(REPO_ROOT),
                capture_output=True,
                text=True,
                timeout=10,
            )
            self.assertEqual(child.returncode, 0, child.stderr)
            table.release("sess-xproc")

    def test_env_overlay_blocks_preload_and_keeps_java_home(self) -> None:
        bridge = _load_bridge()
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            java = root / "jdk"
            java.mkdir()
            out = bridge.ScopedCliRunner.apply_env_overlay(
                {"PATH": "/usr/bin"},
                {"JAVA_HOME": str(java), "LD_PRELOAD": "/tmp/x.so", "CHAOS_FLAG": "1"},
                [root],
            )
            self.assertEqual(out["JAVA_HOME"], str(java))
            self.assertEqual(out["CHAOS_FLAG"], "1")
            self.assertNotIn("LD_PRELOAD", out)


if __name__ == "__main__":
    unittest.main()
