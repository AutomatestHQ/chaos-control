#!/usr/bin/env python3
"""Wave 2/2 E2E contract suite: multi-device registry, iOS WDA companion, Display-0 live attach, 3-tier playbooks & ADR-006 (#76)."""

from __future__ import annotations

import base64
import hashlib
import importlib.util
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
DESKTOP_DIR = REPO_ROOT / "desktop-agent"
for _p in (str(REPO_ROOT), str(DESKTOP_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import core.device_registry as dr  # noqa: E402
import core.learning_engine as le  # noqa: E402
import core.nickname_router as nr  # noqa: E402
import ios_companion as ic  # noqa: E402
from security import chaos_crypto as cc  # noqa: E402
from tests._jdk_cache import compile_cached_java  # noqa: E402


class _MockWdaHandler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return

    def do_GET(self) -> None:  # noqa: N802
        if self.path == "/status":
            raw = json.dumps({"value": {"ready": True, "os": {"name": "iOS", "version": "18.2"}}}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)
            return
        self.send_response(404)
        self.end_headers()


class Wave2MultiDeviceAndIosTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp_dir = Path(self._tmp.name)
        self.server = HTTPServer(("127.0.0.1", 0), _MockWdaHandler)
        self.wda_port = int(self.server.server_address[1])
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2.0)
        self._tmp.cleanup()

    def test_multi_device_registry_ios_android_desktop_routing(self) -> None:
        priv_pem, spki_der = cc.generate_p256_keypair()
        owner_hash = hashlib.sha256(spki_der).hexdigest()
        vault = {
            "kid": owner_hash[:16],
            "owner_hash": owner_hash,
            "e2ee_master_key": b"\x11" * 32,
            "signing_priv_pem": priv_pem,
            "signing_pub_spki_der": spki_der,
            "signing_pub_spki_b64": base64.b64encode(spki_der).decode("ascii"),
            "secrets_dir": str(self.tmp_dir),
        }
        reg_path = self.tmp_dir / "registry.json"
        reg = dr.DeviceRegistry(vault, reg_path)
        _, dev1_spki = cc.generate_p256_keypair()
        _, dev2_spki = cc.generate_p256_keypair()
        _, dev3_spki = cc.generate_p256_keypair()
        reg.enroll_device(slot="mobile", nickname="android-1", platform="android", device_spki_b64=base64.b64encode(dev1_spki).decode("ascii"), device_profile="mobile-android")
        reg.enroll_device(slot="desktop", nickname="desk-linux", platform="linux", device_spki_b64=base64.b64encode(dev2_spki).decode("ascii"), device_profile="desktop-linux")
        reg.register_named_device(
            slot="mobile",
            nickname="iphone-lab",
            platform="ios",
            device_spki_b64=base64.b64encode(dev3_spki).decode("ascii"),
            device_profile="mobile-ios",
            subslot_device_id="ios-lab-01",
        )
        self.assertEqual(len(reg.list_named_devices(device_profile="mobile-ios")), 1)
        with self.assertRaises(cc.ChaosSecurityError):
            dr.validate_subslot_device_id("00008110-001234567890001E")

        routed_ios = nr.resolve_target_device(reg, capability="ios-ui", enforce_heartbeat=False)
        self.assertEqual(routed_ios["nickname"], "iphone-lab")
        self.assertEqual(routed_ios["device_profile"], "mobile-ios")
        self.assertEqual(routed_ios["subslot_device_id"], "ios-lab-01")

        routed_desk = nr.resolve_target_device(reg, task={"cmd": "shaft.find_tools"}, enforce_heartbeat=False)
        self.assertEqual(routed_desk["nickname"], "desk-linux")

        with self.assertRaisesRegex(cc.ChaosSecurityError, "SLOT_CMD_FORBIDDEN"):
            nr.resolve_target_device(
                reg,
                target="iphone-lab",
                task={"cmd": "desktop.window_list"},
                enforce_heartbeat=False,
            )

        # R1-I1: rejected same-SPKI rotation must NOT poison revoked_spkis
        with self.assertRaisesRegex(cc.ChaosSecurityError, "DEVICE_SPKI_REVOKED"):
            reg.register_named_device(
                slot="mobile",
                nickname="iphone-lab",
                platform="ios",
                device_spki_b64=base64.b64encode(dev3_spki).decode("ascii"),
                device_profile="mobile-ios",
                subslot_device_id="ios-lab-01",
                rotate=True,
            )
        self.assertNotIn(hashlib.sha256(dev3_spki).hexdigest(), reg._data["revoked_spkis"])

        # R1-I4: reserved slot names rejected for named_devices
        _, dev4_spki = cc.generate_p256_keypair()
        with self.assertRaisesRegex(cc.ChaosSecurityError, "NICKNAME_RESERVED"):
            reg.register_named_device(
                slot="mobile",
                nickname="mobile",
                platform="ios",
                device_spki_b64=base64.b64encode(dev4_spki).decode("ascii"),
                device_profile="mobile-ios",
            )

        # R1-I5: shared reverse-DNS bundle ID routes cleanly to explicit iOS target
        ios_bundle = nr.resolve_target_device(
            reg,
            target="iphone-lab",
            task={"cmd": "ui.tap", "package": "com.example.app"},
            enforce_heartbeat=False,
        )
        self.assertEqual(ios_bundle["nickname"], "iphone-lab")

    def test_ios_companion_live_attach_cert_warning_and_zero_xcodebuild(self) -> None:
        fake_udid = "00000000-000000000000TEST"
        bridge = ic.IosCompanionBridge(
            discovery_fn=lambda: [
                {"udid": fake_udid, "osVersion": "18.2", "wdaLocalPort": 8100, "wda_cert_days_remaining": 1.2}
            ],
            status_probe_fn=lambda port, timeout_s=2.0: {"ok": True, "ready": True, "port": port},
        )
        snap = bridge.readiness_snapshot()
        self.assertTrue(snap["ios_companion_ready"])
        self.assertEqual(snap["ios_device_count"], 1)
        self.assertTrue(snap["wda_cert_expiring_soon"])
        self.assertNotIn(fake_udid, json.dumps(snap))

        caps = bridge.build_live_attach_caps(fake_udid)
        self.assertEqual(caps["engine"], "MOBILE_NATIVE")
        self.assertEqual(caps["platformName"], "iOS")
        self.assertEqual(caps["attachMode"], "LIVE")
        self.assertTrue(caps["noReset"])
        self.assertFalse(caps["shouldTerminateApp"])
        self.assertFalse(caps["forceAppLaunch"])
        self.assertEqual(caps["webDriverAgentUrl"], "http://127.0.0.1:8100")

        with self.assertRaises(ValueError):
            ic.validate_wda_port(8099)
        with self.assertRaises(ValueError):
            ic.validate_wda_port(True)  # type: ignore[arg-type]

        calls: list[dict[str, Any]] = []

        class _FakeShaft:
            def call_tool(self, tool_name: str, args: dict[str, Any], **kwargs: Any) -> dict[str, Any]:
                calls.append({"tool": tool_name, "args": args, **kwargs})
                return {"ok": True}

        res = bridge.route_via_shaft(_FakeShaft(), "mobile_tap", {"device_id": fake_udid, "x": 1, "y": 2}, has_lease=True)
        self.assertTrue(res["ok"])
        self.assertEqual(calls[0]["args"]["capabilities"]["attachMode"], "LIVE")
        bad = bridge.route_via_shaft(_FakeShaft(), "xcodebuild_start", {"device_id": fake_udid}, has_lease=True)
        self.assertFalse(bad["ok"])

    def test_learning_engine_demotion_and_three_tier_pii_scrub_and_adr006(self) -> None:
        eng = le.LearningEngine(self.tmp_dir / "learning")
        # Initial verified primary strategy
        eng.record_execution_trace(
            nickname="mob-1",
            slot="mobile",
            app_or_domain="org.example.app",
            goal_key="submit_form",
            attempts=[{"ok": True, "cmd": "ui.tap", "locator": "old_id"}],
            verified_success=True,
            now_ms=1000,
        )
        # Recovery run where old primary failed and new strategy won -> old primary demoted
        pb = eng.record_execution_trace(
            nickname="mob-1",
            slot="mobile",
            app_or_domain="org.example.app",
            goal_key="submit_form",
            attempts=[
                {"ok": False, "cmd": "ui.tap", "locator": "old_id", "error": "not found"},
                {"ok": True, "cmd": "ui.tap", "locator": "new_id"},
            ],
            verified_success=True,
            now_ms=2000,
        )
        goal = pb["goals"]["submit_form"]
        self.assertEqual(goal["primary_strategy"]["strategy"]["locator"], "new_id")
        self.assertGreaterEqual(len(goal.get("demoted_strategies", [])), 1)
        self.assertEqual(goal["demoted_strategies"][0]["demoted_reason"], "failed_during_recovery")

        # 3-tier playbook PII scrubbing + 0600 file mode
        saved = eng.record_three_tier_locator(
            "android",
            "org.example.app",
            "abcdef0123456789",
            "login user@example.org",
            tier1_a11y={"strategy": "ACCESSIBILITY_ID", "value": "btn_submit"},
            tier2_oculix={"ocr_anchor": "Submit", "template_sha256": "a" * 64, "capture_backing_scale": 2.0, "similarity_floor": 0.86},
            tier3_norm_coords={"rx": 0.52, "ry": 0.88, "safe_bounds_ratio": [0.1, 0.2, 0.9, 0.95]},
            now_ms=3000,
        )
        loaded = eng.lookup_three_tier_locator("android", "org.example.app", "abcdef0123456789", "login user@example.org")
        self.assertIsNotNone(loaded)
        self.assertNotIn("user@example.org", json.dumps(saved))
        self.assertEqual(saved["tier1_a11y"]["hit_count"], 1)
        pb_file = next((self.tmp_dir / "learning" / "playbooks" / "three_tier").glob("*.json"))
        if os.name == "posix":
            self.assertEqual(stat.S_IMODE(pb_file.stat().st_mode), 0o600)

        adr006 = REPO_ROOT / "docs" / "ADR-006-chaos-terminal-handoff.md"
        self.assertTrue(adr006.is_file())
        self.assertIn("USER_TAKEOVER_EPOCH_REVOKED", adr006.read_text(encoding="utf-8"))

    def test_relay_sanitizers_accept_profiles_and_block_raw_udid(self) -> None:
        relay_path = REPO_ROOT / "relay-server" / "chaos_control_relay.py"
        spec = importlib.util.spec_from_file_location("w2_relay_mod", relay_path)
        assert spec is not None and spec.loader is not None
        relay = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(relay)
        self.assertEqual(relay._sanitize_device_profile("mobile-ios", "mobile"), "mobile-ios")
        self.assertEqual(relay._sanitize_subslot_device_id("ios-lab-01"), "ios-lab-01")
        self.assertFalse(relay._sanitize_subslot_device_id("00008110-001234567890001E"))
        self.assertEqual(relay._sanitize_wda_cert_days_remaining(1.5), 1.5)
        self.assertEqual(relay._sanitize_wda_cert_days_remaining(-0.5), -0.5)
        self.assertIsNone(relay._sanitize_wda_cert_days_remaining(True))

        # R1-I2: quoted KV secrets, Basic auth, and raw UDID scrubbed in 3-tier locators
        eng = le.LearningEngine(self.tmp_dir / "learning_r1")
        scrubbed = eng.record_three_tier_locator(
            "ios",
            "com.example.app",
            "0123456789abcdef",
            'tap password="secret-pw" Basic dXNlcjpwYXNz 00008110-001234567890001E',
            tier1_a11y={"strategy": "ACCESSIBILITY_ID", "value": "token='tok-val'"},
        )
        sdump = json.dumps(scrubbed)
        for leak in ("secret-pw", "dXNlcjpwYXNz", "00008110-001234567890001E", "tok-val"):
            self.assertNotIn(leak, sdump)

        # R1-I6: camelCase wdaLocalPort honored on non-8100 port
        probed_ports: list[int] = []
        b2 = ic.IosCompanionBridge(
            discovery_fn=lambda: [{"udid": "00000000-000000000000PORT", "wdaLocalPort": 8107}],
            status_probe_fn=lambda port: (probed_ports.append(port) or {"ok": True, "ready": True, "port": port}),
        )
        b2.readiness_snapshot()
        self.assertEqual(probed_ports, [8107])


@unittest.skipUnless(shutil.which("javac") and shutil.which("java"), "JDK 17 required")
class Wave2AndroidForegroundAttachJdk17Tests(unittest.TestCase):
    def test_foreground_attach_policy_and_wake_diagnostics(self) -> None:
        java_dir = REPO_ROOT / "android-app" / "src" / "main" / "java" / "org" / "automatest" / "chaoscontrol"
        a11y_src = (java_dir / "ChaosAccessibilityService.java").read_text(encoding="utf-8")
        bg_src = (java_dir / "ChaosBgUserService.java").read_text(encoding="utf-8")
        self.assertIn("evaluateForegroundAttachPolicy", a11y_src)
        self.assertIn("evaluateForegroundAttachPolicy", bg_src)
        self.assertIn("formatWakeDiagnostic", a11y_src)
        self.assertIn("attachForegroundWakeDiagnostics", bg_src)

        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            out = td_p / "classes"
            out.mkdir()
            harness = td_p / "Wave2FgCheck.java"
            harness.write_text(
                """
package org.automatest.chaoscontrol;
public final class Wave2FgCheck {
    public static void main(String[] args) {
        if (!"MAIN_DISPLAY_DISALLOWED".equals(ShaftMcpMobileAdapter.evaluateForegroundAttachPolicy("foreground", false, false))) {
            throw new AssertionError("Expected MAIN_DISPLAY_DISALLOWED");
        }
        if (!"BLOCKED_APP_VISIBLE".equals(ShaftMcpMobileAdapter.evaluateForegroundAttachPolicy("foreground", true, true))) {
            throw new AssertionError("Expected BLOCKED_APP_VISIBLE");
        }
        if (ShaftMcpMobileAdapter.evaluateForegroundAttachPolicy("foreground", true, false) != null) {
            throw new AssertionError("Expected null (allowed)");
        }
        if (ShaftMcpMobileAdapter.evaluateForegroundAttachPolicy("background", false, false) != null) {
            throw new AssertionError("Background must bypass foreground gate");
        }
        System.out.println("WAVE2_FG_JDK_OK");
    }
}
""",
                encoding="utf-8",
            )
            srcs = [
                str(java_dir / "ShaftMcpMobileAdapter.java"),
                str(java_dir / "SwipeValidator.java"),
                str(java_dir / "MobileCommandHints.java"),
                str(harness),
            ]
            out = compile_cached_java(srcs, extra_args=("-encoding", "UTF-8"))
            self.assertTrue((out / "org/automatest/chaoscontrol/Wave2FgCheck.class").is_file())
            run = subprocess.run(["java", "-cp", str(out), "org.automatest.chaoscontrol.Wave2FgCheck"], capture_output=True, text=True, check=False)
            self.assertEqual(run.returncode, 0, msg=run.stdout + run.stderr)
            self.assertIn("WAVE2_FG_JDK_OK", run.stdout)


if __name__ == "__main__":
    unittest.main()
