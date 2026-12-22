#!/usr/bin/env python3
"""Live entrypoints must call the #156-#159 guards."""
from __future__ import annotations

import ast
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
DESKTOP = REPO_ROOT / "desktop-agent"
for p in (REPO_ROOT, DESKTOP):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

import mcp_server
from core.campaign_runner import CampaignRunner
from shaft_mcp_bridge import BrowserSessionManager, DesktopBatchExecutor


class LiveGuardWiringTests(unittest.TestCase):
    def test_campaign_runner_source_calls_new_guards(self) -> None:
        src = (REPO_ROOT / "core/campaign_runner.py").read_text(encoding="utf-8")
        self.assertIn("enforce_sub_action", src)
        self.assertIn("enforce_declared_write", src)
        self.assertIn("reject_dynamic_tool_source", src)

    def test_campaign_denies_unleased_sub_action(self) -> None:
        runner = CampaignRunner()
        plan = {
            "steps": [{"cmd": "ping"}],
            "allowed_sub_actions": ["desktop.observe"],
        }
        lease = runner.seal_lease(plan, campaign_id="camp-sub-action", target_slot="mobile")
        with self.assertRaises(Exception) as ctx:
            runner.run_preapproved_campaign(
                plan,
                lease,
                step_executor=lambda _s, _w, _i: {"ok": True},
                stop_bg_fn=lambda: True,
            )
        self.assertIn("SUB_ACTION_NOT_LEASED", str(ctx.exception))

    def test_mcp_rejects_dynamic_tool_source_and_path_image(self) -> None:
        disp = mcp_server.ChaosMcpDispatcher(slot="desktop")
        denied = disp.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {
                    "name": "device.capabilities",
                    "arguments": {"run_tool_from_source": "print(1)"},
                },
            }
        )
        self.assertTrue(denied["result"]["isError"])
        path_denied = disp.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "device.capabilities",
                    "arguments": {"image": "/etc/passwd"},
                },
            }
        )
        self.assertTrue(path_denied["result"]["isError"])

    def test_desktop_execute_step_enforces_sub_action_and_state_slice(self) -> None:
        executor = DesktopBatchExecutor(
            nickname="desk",
            device_spki_sha256="a" * 64,
            allowed_workspace_roots=[str(REPO_ROOT)],
            mock_backend=True,
        )

        class _Lease:
            allowed_sub_actions = ("desktop.observe",)

        executor._active_lease = _Lease()
        denied = executor.execute_step({"cmd": "ping"})
        self.assertEqual(denied.get("error_code"), "SUB_ACTION_NOT_LEASED")
        executor._active_lease = None
        executor._execute_step_uncached = lambda _step: {"ok": True, "state": {"a": 1, "b": 2}}  # type: ignore[method-assign]
        slice_denied = executor.execute_step({"cmd": "ping", "reads": ["a"], "writes": ["a"]})
        self.assertEqual(slice_denied.get("error_code"), "UNDECLARED_STATE_WRITE")

    def test_browser_navigate_blocks_wireserver(self) -> None:
        browser = BrowserSessionManager(mock_backend=True)
        browser.open_session()
        with self.assertRaises(Exception) as ctx:
            browser.navigate("http://168.63.129.16/")
        self.assertTrue(str(ctx.exception))

    def test_http_handler_calls_inspect_guard(self) -> None:
        src = (REPO_ROOT / "mcp_server.py").read_text(encoding="utf-8")
        tree = ast.parse(src)
        called = {n.func.id for n in ast.walk(tree) if isinstance(n, ast.Call) and isinstance(n.func, ast.Name)}
        self.assertIn("guard_inspect_request", called)
        self.assertIn("cap_inspect_response", called)
        self.assertIn("reject_unauthenticated_forwarded_user", called)

    def test_relay_batch_calls_sub_action_and_state_slice(self) -> None:
        src = (REPO_ROOT / "relay-server/chaos_control_relay.py").read_text(encoding="utf-8")
        self.assertIn("_relay_enforce_sub_action", src)
        self.assertIn("_relay_enforce_state_slice", src)
        self.assertIn("_relay_reject_unsafe_artifact", src)
        self.assertIn("x-forwarded-user", src)

    def test_sandbox_allows_kernel_bridge_and_rejects_other_proxy(self) -> None:
        import tempfile
        from sandbox_runner import SandboxError, SandboxProfileRunner

        with tempfile.TemporaryDirectory() as td:
            seen: dict[str, object] = {}

            def fake_popen(argv, **kwargs):
                seen["env"] = kwargs.get("env")
                class _P:
                    returncode = 0
                    pid = 1
                return _P()

            runner = SandboxProfileRunner(
                [td],
                platform="linux",
                which=lambda name: "/usr/bin/bwrap" if name == "bwrap" else None,
                read_text=lambda path: "0\n",
                popen=fake_popen,
                userns_probe=lambda _b: True,
            )
            runner.spawn(["true"], env={"HTTP_PROXY": "http://127.0.0.1:3128"})
            self.assertEqual(seen["env"]["HTTP_PROXY"], "http://127.0.0.1:3128")
            with self.assertRaises(SandboxError) as ctx:
                runner.spawn(["true"], env={"HTTP_PROXY": "http://evil.example:8080"})
            self.assertEqual(ctx.exception.code, "EGRESS_PROXY_UNSUPPORTED")
            with self.assertRaises(SandboxError) as localhost_ctx:
                runner.spawn(["true"], env={"HTTP_PROXY": "http://localhost:3128"})
            self.assertEqual(localhost_ctx.exception.code, "EGRESS_PROXY_UNSUPPORTED")
            with self.assertRaises(SandboxError) as meta_ctx:
                runner.spawn(["curl", "http://168.63.129.16/metadata"])
            self.assertEqual(meta_ctx.exception.code, "EGRESS_URL_BLOCKED")

    def test_sandbox_fails_closed_when_egress_classifier_missing(self) -> None:
        import builtins
        import tempfile
        from sandbox_runner import SandboxError, SandboxProfileRunner

        real_import = builtins.__import__

        def _blocked(name, globals=None, locals=None, fromlist=(), level=0):
            if name == "security.egress_url_classifier" or name.startswith("security.egress_url_classifier"):
                raise ImportError("forced missing classifier")
            return real_import(name, globals, locals, fromlist, level)

        with tempfile.TemporaryDirectory() as td:
            def fake_popen(argv, **kwargs):
                class _P:
                    returncode = 0
                    pid = 1
                return _P()

            runner = SandboxProfileRunner(
                [td],
                platform="linux",
                which=lambda name: "/usr/bin/bwrap" if name == "bwrap" else None,
                read_text=lambda path: "0\n",
                popen=fake_popen,
                userns_probe=lambda _b: True,
            )
            saved = sys.modules.pop("security.egress_url_classifier", None)
            builtins.__import__ = _blocked
            try:
                with self.assertRaises(SandboxError) as ctx:
                    runner.spawn(["curl", "http://168.63.129.16/metadata"])
                self.assertEqual(ctx.exception.code, "EGRESS_URL_BLOCKED")
            finally:
                builtins.__import__ = real_import
                if saved is not None:
                    sys.modules["security.egress_url_classifier"] = saved

    def test_relay_rejects_malformed_reads_schema(self) -> None:
        relay_dir = REPO_ROOT / "relay-server"
        if str(relay_dir) not in sys.path:
            sys.path.insert(0, str(relay_dir))
        import chaos_control_relay as relay

        with self.assertRaises(ValueError) as ctx:
            relay._relay_enforce_state_slice({"reads": "secret"}, {}, {})
        self.assertIn("STATE_SLICE_SCHEMA:reads", str(ctx.exception))


if __name__ == "__main__":
    unittest.main()
