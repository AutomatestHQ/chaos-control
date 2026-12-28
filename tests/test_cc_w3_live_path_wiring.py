#!/usr/bin/env python3
"""Named live-path proofs: campaign/desktop must construct helpers, not only call them."""
from __future__ import annotations

import ast
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[1]
DESKTOP = REPO_ROOT / "desktop-agent"
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))
if str(DESKTOP) not in sys.path:
    sys.path.insert(0, str(DESKTOP))

from core.campaign_runner import CampaignRunner
from core.learning_engine import LearningEngine
from core.mobile_streaming import MobileSlotArbiter
from shaft_mcp_bridge import BrowserSessionManager, DesktopBatchExecutor


PIN = {
    "device_model_codename": "phone",
    "sdk_int": 36,
    "display_group_isolated": True,
}
ROOTS = [{"window_id": "w1", "nodes": [{"text": "Save", "bounds": [0, 0, 8, 8]}]}]


class LivePathWiringTests(unittest.TestCase):
    def test_campaign_runner_source_constructs_mobile_streaming_session(self) -> None:
        src = (REPO_ROOT / "core/campaign_runner.py").read_text(encoding="utf-8")
        tree = ast.parse(src)
        constructed = False
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "MobileStreamingSession":
                constructed = True
        self.assertTrue(constructed, "campaign_runner must construct MobileStreamingSession on the live path")
        self.assertIn("probe_readiness", src)
        self.assertIn("forwarder_pids", src)

    def test_campaign_execute_opens_session_and_tears_down_forwarders(self) -> None:
        runner = CampaignRunner()
        runner.mobile_arbiter = MobileSlotArbiter()
        runner.mobile_clock_ms = lambda: 1_800_000_000_000
        killed: list[int] = []
        runner.mobile_kill = lambda pid, _sig: killed.append(pid)
        runner.mobile_readiness_runner = lambda _argv: "36\n"
        plan = {
            "steps": [{"cmd": "ping"}],
            "streaming_mode": True,
            "device_pin": dict(PIN),
            "forwarder_pids": [4242],
        }
        lease = runner.seal_lease(
            plan,
            campaign_id="camp-live-stream",
            target_slot="mobile",
            now_ms=1_800_000_000_000,
        )
        stops = {"n": 0}

        def stop_bg():
            stops["n"] += 1
            return True

        constructed: list[str] = []
        real_session = __import__("core.mobile_streaming", fromlist=["MobileStreamingSession"]).MobileStreamingSession

        class TrackingSession(real_session):
            def __init__(self, *args, **kwargs):
                constructed.append("MobileStreamingSession")
                super().__init__(*args, **kwargs)

        with mock.patch("core.mobile_streaming.MobileStreamingSession", TrackingSession):
            report = runner.run_preapproved_campaign(
                plan,
                lease,
                step_executor=lambda _step, _w, _s: {"ok": True},
                stop_bg_fn=stop_bg,
                now_ms=1_800_000_000_000,
            )
        self.assertEqual(constructed, ["MobileStreamingSession"])
        self.assertTrue(report["ok"], report)
        self.assertEqual(stops["n"], 1)
        self.assertEqual(killed, [4242])
        teardown = report["mobile_streaming"]
        self.assertIsInstance(teardown, dict)
        self.assertTrue(teardown["teardown_stop_bg_verified"])
        self.assertTrue(teardown["slot_released"])
        self.assertEqual(teardown["provenance"]["mobile"]["mode"], "interactive")
        cli_src = (REPO_ROOT / "scripts/chaos_control.py").read_text(encoding="utf-8")
        self.assertIn("runner._open_mobile_streaming_session(", cli_src)
        self.assertIn("mobile_session.close()", cli_src)
        self.assertIn("_cli_mobile_stop_bg", cli_src)
        self.assertIn('out_res.get("stop_bg_invoked") is True', cli_src)
        self.assertIn("if args.bus_root:\n                    return False", cli_src)

    def test_helper_only_pin_is_not_enough_for_streaming_campaign(self) -> None:
        src = (REPO_ROOT / "core/campaign_runner.py").read_text(encoding="utf-8")
        self.assertIn("MobileStreamingSession(", src)
        self.assertNotEqual(src.count("pin_device("), 0)
        runner = CampaignRunner()
        runner.mobile_arbiter = MobileSlotArbiter()
        plan = {"steps": [{"cmd": "ping"}], "streaming_mode": True}
        with self.assertRaises(Exception):
            runner.seal_lease(plan, campaign_id="camp-no-pin", target_slot="mobile", now_ms=1_800_000_000_000)

    def test_open_failure_terminates_registered_forwarders_without_double_stop(self) -> None:
        runner = CampaignRunner()
        runner.mobile_arbiter = MobileSlotArbiter()
        runner.mobile_clock_ms = lambda: 1_800_000_000_000
        killed: list[int] = []
        runner.mobile_kill = lambda pid, _sig: killed.append(pid)
        runner.mobile_readiness_runner = lambda _argv: "36\n"
        plan = {
            "steps": [{"cmd": "ping"}],
            "streaming_mode": True,
            "device_pin": dict(PIN),
            "forwarder_pids": [4242, 1],
        }
        lease = runner.seal_lease(
            plan,
            campaign_id="camp-bad-forwarder",
            target_slot="mobile",
            now_ms=1_800_000_000_000,
        )
        stops = {"n": 0}

        def stop_bg():
            stops["n"] += 1
            return True

        with self.assertRaises(Exception):
            runner.run_preapproved_campaign(
                plan,
                lease,
                step_executor=lambda _step, _w, _s: {"ok": True},
                stop_bg_fn=stop_bg,
                now_ms=1_800_000_000_000,
            )
        self.assertEqual(killed, [4242])
        self.assertEqual(stops["n"], 1)
        self.assertIsNone(runner.mobile_arbiter.holder)

    def test_desktop_execute_step_replays_playbook_cache(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            secrets = Path(td) / "secrets"
            secrets.mkdir()
            exe = DesktopBatchExecutor(
                nickname="desk",
                device_spki_sha256="a" * 64,
                allowed_workspace_roots=[td],
                mock_backend=True,
                secrets_dir=secrets,
            )
            locator = {
                "intent": "tap save",
                "app": "app",
                "route": "home",
                "roots": ROOTS,
                "selector_chain": ["Save"],
            }
            first = exe.execute_step({"cmd": "ping", "locator": locator, "selector": "ignored"})
            second = exe.execute_step(
                {
                    "cmd": "ping",
                    "locator": {**locator, "selector_chain": ["nope"]},
                    "selector": "poison",
                }
            )
            vault = exe.execute_step(
                {
                    "cmd": "ping",
                    "vault_ref": "slot-1",
                    "locator": {**locator, "intent": "type secret"},
                }
            )
            self.assertEqual(first["playbook_cache"]["model_calls"], 1)
            self.assertEqual(second["playbook_cache"]["status"], "HIT")
            self.assertEqual(second["playbook_cache"]["model_calls"], 0)
            self.assertEqual(second["playbook_cache"]["selector"], "Save")
            self.assertEqual(vault["playbook_cache"]["status"], "DISABLED")

            engine = LearningEngine(secrets / "learning")
            stored_after_hit = engine.act_cache().count()
            self.assertGreaterEqual(stored_after_hit, 1)
            vault_cases = (
                {"cmd": "ping", "otp_supplier_ref": "vault:otp", "locator": {**locator, "intent": "type otp"}},
                {"cmd": "ping", "vault_slots": ["slot-1"], "locator": {**locator, "intent": "type slots"}},
                {"cmd": "ping", "text": "%vault:slot-1%", "locator": {**locator, "intent": "type token"}},
            )
            for vault_step in vault_cases:
                vault_res = exe.execute_step(vault_step)
                self.assertEqual(vault_res["playbook_cache"]["status"], "DISABLED", vault_step)
                self.assertEqual(engine.act_cache().count(), stored_after_hit, vault_step)

            (secrets / "fresh").mkdir()
            fresh = DesktopBatchExecutor(
                nickname="desk-vault",
                device_spki_sha256="b" * 64,
                allowed_workspace_roots=[td],
                mock_backend=True,
                secrets_dir=secrets / "fresh",
            )
            for vault_step in vault_cases:
                vault_res = fresh.execute_step(vault_step)
                self.assertEqual(vault_res["playbook_cache"]["status"], "DISABLED", vault_step)
            fresh_engine = LearningEngine(secrets / "fresh" / "learning")
            self.assertEqual(fresh_engine.act_cache().count(), 0)

            engine.record_three_tier_locator(
                "desktop",
                "app",
                "abcdef0123456789",
                "tap save",
                tier1_a11y={"strategy": "ROLE_NAME", "value": "Save"},
            )
            cached = engine.lookup_three_tier_locator("desktop", "app", "abcdef0123456789", "tap save")
            self.assertIsNotNone(cached)
            daemon_src = (REPO_ROOT / "desktop-agent/chaos_desktop_daemon.py").read_text(encoding="utf-8")
            self.assertIn("replay_playbook_act(", daemon_src)
            self.assertIn("replay_step = dict(payload)", daemon_src)
            self.assertNotIn('{"intent": str(locator.get("intent") or task_id)}', daemon_src)
            self.assertIn('"playbook_cache" not in exec_res', daemon_src)
            bridge_src = (REPO_ROOT / "desktop-agent/shaft_mcp_bridge.py").read_text(encoding="utf-8")
            self.assertIn("replay_step = dict(step)", bridge_src)

    def test_browser_open_session_enforces_live_bridge_guards(self) -> None:
        browser = BrowserSessionManager(mock_backend=True)
        with self.assertRaises(Exception) as ctx:
            browser.open_session(attach_url="http://evil.example:9222")
        self.assertIn("BROWSER_SCHEME_FORBIDDEN", str(ctx.exception) + str(getattr(ctx.exception, "code", "")))

        with tempfile.TemporaryDirectory() as td:
            vault = Path(td)
            profile = vault / "browser-profile"
            profile.mkdir()
            (profile / "lockfile").write_text(str(os.getpid()), encoding="utf-8")
            locked = BrowserSessionManager(mock_backend=True)
            locked.vault_dir = vault
            with self.assertRaises(Exception) as locked_ctx:
                locked.open_session()
            self.assertIn("PROFILE_LOCKED", str(locked_ctx.exception) + str(getattr(locked_ctx.exception, "code", "")))


if __name__ == "__main__":
    unittest.main()
