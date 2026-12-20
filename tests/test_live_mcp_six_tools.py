#!/usr/bin/env python3
"""#87 six-tool live MCP surface and non-destructive mcp config merge."""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

import mcp_server
from scripts import chaos_control as cli


class LiveMcpSixToolsTests(unittest.TestCase):
    def test_six_tools_stop_preempt_review_and_resume(self) -> None:
        disp = mcp_server.ChaosMcpDispatcher(slot="desktop")
        listed = disp.handle_message({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
        names = {t["name"] for t in listed["result"]["tools"]}
        for name in (
            "desktop.observe",
            "desktop.act",
            "overlay.annotate",
            "session.status",
            "session.resume",
            "session.stop",
        ):
            self.assertIn(name, names)
        disp._live_reviewing = True
        overlay = disp.handle_message({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {"name": "overlay.annotate", "arguments": {"label": "x"}},
        })
        self.assertTrue(overlay["result"]["isError"])
        self.assertIn("REVIEWING", json.dumps(overlay))
        resume = disp.handle_message({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {"name": "session.resume", "arguments": {}},
        })
        self.assertEqual(resume["result"]["structuredContent"]["error_code"], "RESUME_READONLY")
        stop = disp.handle_message({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {"name": "session.stop", "arguments": {}},
        })
        self.assertTrue(stop["result"]["structuredContent"]["preempted"])
        observe = disp.handle_message({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {"name": "desktop.observe", "arguments": {}},
        })
        self.assertEqual(observe["result"]["structuredContent"]["error_code"], "SESSION_STOPPED")
        act = mcp_server.ChaosMcpDispatcher(slot="desktop").handle_message({
            "jsonrpc": "2.0",
            "id": 6,
            "method": "tools/call",
            "params": {"name": "desktop.act", "arguments": {"action": "click"}},
        })
        self.assertEqual(act["result"]["structuredContent"]["error_code"], "UNLEASED_MUTATION_FORBIDDEN")

    def test_mcp_connect_preserves_unrelated_keys_and_0600_backup(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cfg = Path(td) / "mcp.json"
            cfg.write_text(json.dumps({"mcpServers": {"other": {"command": "keep"}}, "keep": True}), encoding="utf-8")
            args = SimpleNamespace(connect="cursor", print_config=False, headless=True, config_path=str(cfg))
            rc = cli.cmd_mcp(args)
            self.assertEqual(rc, 0)
            merged = json.loads(cfg.read_text(encoding="utf-8"))
            self.assertTrue(merged["keep"])
            self.assertIn("other", merged["mcpServers"])
            self.assertIn("chaos-control", merged["mcpServers"])
            backup = cfg.with_suffix(cfg.suffix + ".chaos-bak")
            self.assertTrue(backup.is_file())
            self.assertEqual(backup.stat().st_mode & 0o777, 0o600)


if __name__ == "__main__":
    unittest.main()
