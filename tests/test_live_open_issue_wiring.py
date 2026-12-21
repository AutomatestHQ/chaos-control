#!/usr/bin/env python3
"""Live entrypoints must enforce the open-issue helpers, not only unit tests."""

from __future__ import annotations

import os
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
DESKTOP = REPO_ROOT / "desktop-agent"
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))
if str(DESKTOP) not in sys.path:
    sys.path.insert(0, str(DESKTOP))

import mcp_server
from core.campaign_runner import CampaignRunner
from shaft_mcp_bridge import BrowserSessionManager, ScopedCliRunner


class LiveOpenIssueWiringTests(unittest.TestCase):
    def test_mcp_tools_call_denies_inexact_and_traversal(self) -> None:
        disp = mcp_server.ChaosMcpDispatcher(slot="desktop")
        disp.handle_message({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
        huge = disp.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {"name": "device.capabilities", "arguments": {"n": 2**53 + 1}},
            }
        )
        self.assertTrue(huge["result"]["isError"])
        self.assertEqual(huge["result"]["structuredContent"]["error_code"], "DENY_INEXACT_NUMBER")
        traversal = disp.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "device.capabilities",
                    "arguments": {"path": "%2e%2e/%2e%2e/etc/passwd"},
                },
            }
        )
        self.assertTrue(traversal["result"]["isError"])
        self.assertEqual(traversal["result"]["structuredContent"]["error_code"], "DENY_PATH_TRAVERSAL")

    def test_cli_cwd_ignore_and_telemetry_env(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / ".env").mkdir()
            runner = ScopedCliRunner([root])
            env = runner._sanitized_env()
            self.assertEqual(env["DISABLE_TELEMETRY"], "true")
            self.assertEqual(env["DO_NOT_TRACK"], "1")
            self.assertEqual(env["BROWSER"], "none")
            self.assertIn("-Xmx1024m", env.get("JAVA_TOOL_OPTIONS", ""))
            with self.assertRaises(Exception) as ctx:
                runner._resolve_scoped_cwd(str(root / ".env"))
            self.assertIn("IGNORE_DENIED", str(ctx.exception))

    def test_vault_secret_origin_mismatch_denied_on_browser_act(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            vault = Path(td)
            secret = vault / "login"
            secret.write_text("s3cret-value", encoding="utf-8")
            os.chmod(secret, 0o600)
            browser = BrowserSessionManager(mock_backend=True)
            browser.vault_dir = vault
            browser.open_session()
            browser.current_url = "https://allowed.example/login"
            with self.assertRaises(Exception) as ctx:
                browser.act(
                    "fill",
                    selector="#password",
                    secret_ref="vault:login",
                    allowed_origin="https://evil.example/login",
                )
            self.assertIn("SECRET_ORIGIN_MISMATCH", str(ctx.exception))
            ok = browser.act(
                "fill",
                selector="#password",
                secret_ref="vault:login",
                allowed_origin="https://allowed.example/login",
            )
            self.assertTrue(ok["ok"])
            self.assertTrue(ok.get("secret_typed"))
            self.assertNotIn("s3cret-value", str(ok))
            with self.assertRaises(Exception) as missing:
                browser.act(
                    "fill",
                    selector="#password",
                    secret_ref="vault:login",
                )
            self.assertIn("SECRET_ORIGIN_MISMATCH", str(missing.exception))

    def test_lease_exit_tears_down_token_broker(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ledger = Path(td) / "ledger.json"
            os.environ["CHAOS_TOKEN_LEDGER"] = str(ledger)
            try:
                runner = CampaignRunner()
                self.assertIsNotNone(runner.token_broker)
                self.assertIsNotNone(runner.render_supervisor)
                runner._lease_exit_billing_stop()
                self.assertEqual(runner.token_broker.unrevoked(), [])
                self.assertTrue(runner._billing_complete_verified)
            finally:
                os.environ.pop("CHAOS_TOKEN_LEDGER", None)


if __name__ == "__main__":
    unittest.main()
