"""Regression & E2E tests for AutomatestHQ/chaos-control#432 (PDCA-2 RSI follow-ups)."""
from __future__ import annotations

import asyncio
import importlib.util
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))
if str(REPO / "relay-server") not in sys.path:
    sys.path.insert(0, str(REPO / "relay-server"))


def _load_mod(name: str, rel_path: str):
    spec = importlib.util.spec_from_file_location(name, str(REPO / rel_path))
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


class _DummyWriter:
    def __init__(self, *, closing: bool = False) -> None:
        self._closing = closing
        self.sent: list[bytes] = []

    def is_closing(self) -> bool:
        return self._closing

    def write(self, data: bytes) -> None:
        self.sent.append(data)

    async def drain(self) -> None:
        return None

    def close(self) -> None:
        self._closing = True

    async def wait_closed(self) -> None:
        return None


class TestPdca3432RsiRegressions(unittest.TestCase):
    def test_01_relay_app_version_persisted_and_emitted_on_devices_and_fleet(self) -> None:
        relay = _load_mod("cc_432_relay", "relay-server/chaos_control_relay.py")
        with tempfile.TemporaryDirectory(prefix="cc_432_rel_") as td:
            state = relay.RelayState("a" * 64, devices_state_path=Path(td) / "devices.json")
            w_mob = _DummyWriter()
            w_sec = _DummyWriter()
            state.phone_writer = w_mob
            state.mobile_writers["phone"] = w_mob
            state.mobile_writers["op13"] = w_sec

            relay._apply_ws_device_metadata(
                state,
                slot="mobile",
                candidate_nick="phone",
                platform="android",
                device_id="dev-android-111111111111",
                capabilities=None,
                nickname_override=False,
                hardware_model="Pixel 9",
                app_version="4.20261231.13",
                app_version_code=2026123113,
            )
            prim_sess = state._ensure_mobile_session("phone", primary=True)
            prim_sess["device_id"] = "dev-android-111111111111"
            prim_sess["app_version"] = "4.20261231.13"
            prim_sess["app_version_code"] = 2026123113

            sec_sess = state._ensure_mobile_session("op13", primary=False)
            sec_sess["device_id"] = "dev-android-222222222222"
            sec_sess["app_version"] = "4.20261231.13"
            sec_sess["app_version_code"] = 2026123113

            devices = state.snapshot_devices()
            mob_dev = [d for d in devices if d["slot"] == "mobile"][0]
            self.assertEqual(mob_dev.get("app_version"), "4.20261231.13")
            self.assertEqual(mob_dev.get("app_version_code"), 2026123113)

            named = {d["nickname"]: d for d in state.snapshot_named_mobile_devices()}
            self.assertEqual(named["op13"].get("app_version"), "4.20261231.13")
            self.assertEqual(named["op13"].get("app_version_code"), 2026123113)

            fleet_by_nick = {p["nickname"]: p for p in state.snapshot_fleet()["peers"]}
            self.assertEqual(fleet_by_nick["phone"].get("app_version"), "4.20261231.13")
            self.assertEqual(fleet_by_nick["phone"].get("app_version_code"), 2026123113)
            self.assertEqual(fleet_by_nick["op13"].get("app_version"), "4.20261231.13")
            self.assertEqual(fleet_by_nick["op13"].get("app_version_code"), 2026123113)

            # Reject control chars / non-positive / bool / Unicode superscript / oversized DoS version codes.
            self.assertIsNone(relay._sanitize_app_version("4.0\nBAD"))
            self.assertIsNone(relay._sanitize_app_version_code(True))
            self.assertIsNone(relay._sanitize_app_version_code(0))
            self.assertIsNone(relay._sanitize_app_version_code("²"))
            self.assertIsNone(relay._sanitize_app_version_code("9" * 5000))
            self.assertEqual(relay._sanitize_app_version_code("2026123113"), 2026123113)

            # Disk persistence roundtrip: app_version and app_version_code must survive reload.
            state.save_devices_state()
            reloaded = relay.RelayState("a" * 64, devices_state_path=Path(td) / "devices.json")
            r_mob = [d for d in reloaded.snapshot_devices() if d["slot"] == "mobile"][0]
            self.assertEqual(r_mob.get("app_version"), "4.20261231.13")
            self.assertEqual(r_mob.get("app_version_code"), 2026123113)
            r_named = {d["nickname"]: d for d in reloaded.snapshot_named_mobile_devices()}
            self.assertEqual(r_named["op13"].get("app_version"), "4.20261231.13")
            self.assertEqual(r_named["op13"].get("app_version_code"), 2026123113)

    def test_02_relay_r2_edge_cases_rekey_connections_rename_synthetic_and_legacy_writer_guard(self) -> None:
        relay = _load_mod("cc_432_relay_r2", "relay-server/chaos_control_relay.py")
        with tempfile.TemporaryDirectory(prefix="cc_432_r2_") as td:
            state = relay.RelayState("a" * 64, devices_state_path=Path(td) / "devices.json")
            w_peer = _DummyWriter()
            old_did = "slot:mobile:op13"
            new_did = "dev-android-abcdef123456"
            state.fleet_writers[old_did] = w_peer
            state.fleet_writer_identities[old_did] = {"slot": "mobile", "spki_sha256": "a" * 64, "pop_verified": True, "writer": w_peer}
            state.fleet_peers[old_did] = {"device_id": old_did, "slot": "mobile", "nickname": "op13", "platform": "android", "last_seen_ms": 100}
            state.fleet_connections[f"conn:viewer1->{old_did}:files"] = {
                "connection_id": f"conn:viewer1->{old_did}:files",
                "src_device_id": "viewer1",
                "dst_device_id": old_did,
                "active_writer_device_id": old_did,
                "kind": "files",
            }

            relay._rekey_fleet_peer_locked(
                state,
                old_did,
                new_did,
                w_peer,
                slot="mobile",
                nickname="op13",
                platform="android",
                spki_sha256="a" * 64,
                pop_verified=True,
                hardware_model="OnePlus 13",
                capabilities=None,
                now_ms=200,
            )
            self.assertNotIn(f"conn:viewer1->{old_did}:files", state.fleet_connections)
            migrated_cid = f"conn:viewer1->{new_did}:files"
            self.assertIn(migrated_cid, state.fleet_connections)
            self.assertEqual(state.fleet_connections[migrated_cid]["dst_device_id"], new_did)
            self.assertEqual(state.fleet_connections[migrated_cid]["active_writer_device_id"], new_did)

            # Renaming a synthetic slot:mobile:<old_nick> peer via device_id AND target_nickname
            # must rekey fleet_peers, fleet_writers, fleet_connections, and return updated device_id.
            w_syn = _DummyWriter()
            state.fleet_peers["slot:mobile:tab1"] = {"device_id": "slot:mobile:tab1", "slot": "mobile", "nickname": "tab1", "platform": "android", "last_seen_ms": 100}
            state.fleet_writers["slot:mobile:tab1"] = w_syn
            state.fleet_connections["conn:v1->slot:mobile:tab1:mirror"] = {
                "connection_id": "conn:v1->slot:mobile:tab1:mirror",
                "src_device_id": "v1",
                "dst_device_id": "slot:mobile:tab1",
                "kind": "mirror",
            }
            sess = state._ensure_mobile_session("tab1", primary=False)
            sess["device_id"] = "slot:mobile:tab1"
            state.mobile_writers["tab1"] = w_syn
            http_w = _DummyWriter()
            asyncio.run(
                relay._handle_devices_rename(
                    state,
                    {"device_id": "slot:mobile:tab1", "slot": "mobile", "new_nickname": "tab2"},
                    http_w,
                )
            )
            self.assertNotIn("slot:mobile:tab1", state.fleet_peers)
            self.assertIn("slot:mobile:tab2", state.fleet_peers)
            self.assertEqual(state.fleet_peers["slot:mobile:tab2"]["nickname"], "tab2")
            self.assertIs(state.fleet_writers.get("slot:mobile:tab2"), w_syn)
            self.assertEqual(state.mobile_sessions["tab2"]["device_id"], "slot:mobile:tab2")
            self.assertIn("conn:v1->slot:mobile:tab2:mirror", state.fleet_connections)
            self.assertEqual(state.fleet_connections["conn:v1->slot:mobile:tab2:mirror"]["dst_device_id"], "slot:mobile:tab2")

            # Rename again via target_nickname branch and assert HTTP JSON body device_id updates.
            http_w2 = _DummyWriter()
            asyncio.run(
                relay._handle_devices_rename(
                    state,
                    {"slot": "mobile", "target_nickname": "tab2", "new_nickname": "tab3"},
                    http_w2,
                )
            )
            raw_resp = b"".join(http_w2.sent).decode("utf-8", errors="replace")
            resp_json = json.loads(raw_resp.split("\r\n\r\n", 1)[1])
            self.assertTrue(resp_json.get("ok"))
            self.assertEqual(resp_json.get("device_id"), "slot:mobile:tab3")
            self.assertEqual(state.mobile_sessions["tab3"]["device_id"], "slot:mobile:tab3")
            self.assertIn("conn:v1->slot:mobile:tab3:mirror", state.fleet_connections)

            # Real dev-android-* peer with stale ghost slot:mobile:<old> must update real peer nickname.
            w_real = _DummyWriter()
            real_did = "dev-android-999999999999"
            state.fleet_peers["slot:mobile:real1"] = {"device_id": "slot:mobile:real1", "slot": "mobile", "nickname": "real1", "platform": "android", "last_seen_ms": 50}
            state.fleet_peers[real_did] = {"device_id": real_did, "slot": "mobile", "nickname": "real1", "platform": "android", "last_seen_ms": 200}
            real_sess = state._ensure_mobile_session("real1", primary=False)
            real_sess["device_id"] = real_did
            state.mobile_writers["real1"] = w_real
            http_w3 = _DummyWriter()
            asyncio.run(
                relay._handle_devices_rename(
                    state,
                    {"slot": "mobile", "target_nickname": "real1", "new_nickname": "real2"},
                    http_w3,
                )
            )
            self.assertEqual(state.fleet_peers[real_did]["nickname"], "real2")
            self.assertEqual(state.mobile_sessions["real2"]["device_id"], real_did)

            # Legacy key in ("mobile", "desktop") fallback must check is_closing() and disconnected_by_user.
            state.phone_writer = _DummyWriter(closing=True)
            state.desktop_writer = _DummyWriter(closing=False)
            state.devices["desktop"]["disconnected_by_user"] = True
            self.assertIsNone(state.resolve_writer_for_device("mobile"))
            self.assertIsNone(state.resolve_writer_for_device("desktop"))
            state.devices["desktop"]["disconnected_by_user"] = False
            self.assertIs(state.resolve_writer_for_device("desktop"), state.desktop_writer)

    def test_03_android_contracts_if_present_tap_fgs_recovery_mirror_doze_and_cert_corr(self) -> None:
        bg_src = (REPO / "android-app/src/main/java/org/automatest/chaoscontrol/ChaosBgUserService.java").read_text(encoding="utf-8")
        # assert-justified: exact boolean validation hardened to reject non-boolean values and matching logic moved to pure-JDK UiNodeMatcher.java
        self.assertIn('req.opt("exact")', bg_src)
        self.assertIn("UiNodeMatcher.findMatchingNode(", bg_src)
        matcher_src = (REPO / "android-app/src/main/java/org/automatest/chaoscontrol/UiNodeMatcher.java").read_text(encoding="utf-8")
        self.assertIn("boolean isClickable = Boolean.TRUE.equals(n.get(\"clickable\"));", matcher_src)
        self.assertIn("int score = (isExact ? 2 : 0) + (isClickable ? 1 : 0);", matcher_src)

        recv_src = (REPO / "android-app/src/main/java/org/automatest/chaoscontrol/PackageReplacedReceiver.java").read_text(encoding="utf-8")
        # assert-justified: reflective invocation keeps minimal JDK ChaosRelayService stubs compiling cleanly
        self.assertIn('"notifyPostUpdateRecovery"', recv_src)
        self.assertIn("cfg.markPostUpdateRecoveryPending(", recv_src)

        manifest = (REPO / "android-app/src/main/AndroidManifest.xml").read_text(encoding="utf-8")
        self.assertIn('android:name=".PostUpdateReconnectJobService"', manifest)
        self.assertIn('android:permission="android.permission.BIND_JOB_SERVICE"', manifest)

        mirror_src = (REPO / "android-app/src/main/java/org/automatest/chaoscontrol/LiveScreenMirrorActivity.java").read_text(encoding="utf-8")
        # assert-justified: split volatile fields consolidated into atomic PendingCertUpgrade and activeStreamCertReqId
        self.assertIn('!"MAIN_DISPLAY_FORBIDDEN".equals(effErrCode)', mirror_src)
        self.assertIn("topBar.setTouchDelegate(null);", mirror_src)
        self.assertIn("PendingCertUpgrade", mirror_src)
        self.assertIn("activeStreamCertReqId", mirror_src)
        self.assertIn("requestPeerStreamCertIfNeededWithId(", mirror_src)

        main_src = (REPO / "android-app/src/main/java/org/automatest/chaoscontrol/MainActivity.java").read_text(encoding="utf-8")
        self.assertIn("DozeExemptionPolicy.OemFamily.OXYGEN_COLOR_OS", main_src)
        self.assertIn("if (oemFrozen || (!ignoring && isOxygenOrColorOs))", main_src)
        self.assertIn("resumeCfg.isPostUpdateRecoveryPending()", main_src)

        ws05_src = (REPO / "tests/test_ws05_e2e_stream_and_codemirror_346_347_290_293.py").read_text(encoding="utf-8")
        self.assertIn('"--disable-dev-shm-usage"', ws05_src)
        self.assertIn("timeout=45", ws05_src)

    def test_04_ui_node_matcher_jdk17_samsung_oneui_and_exact_ranking(self) -> None:
        javac = shutil.which("javac")
        java = shutil.which("java")
        if not javac or not java:
            self.skipTest("JDK not installed in this environment")
        matcher_java = REPO / "android-app/src/main/java/org/automatest/chaoscontrol/UiNodeMatcher.java"
        driver = """
package org.automatest.chaoscontrol;
import java.util.*;
public final class UiNodeMatcherDriver {
    private static Map<String, Object> node(String ref, String text, String resId, boolean clickable) {
        Map<String, Object> m = new HashMap<>();
        m.put("ref", ref);
        m.put("text", text);
        m.put("resource_id", resId);
        m.put("clickable", clickable);
        m.put("enabled", true);
        return m;
    }
    public static void main(String[] args) {
        List<Map<String, Object>> nodes = Arrays.asList(
            node("n0", "Update this app?", "com.samsung.android.packageinstaller:id/alertTitle", false),
            node("n1", "Chaos Terminal", "com.samsung.android.packageinstaller:id/app_name", false),
            node("n2", "Cancel", "android:id/button2", true),
            node("n3", "Update", "android:id/button1", true)
        );
        Map<String, Object> hitDefault = UiNodeMatcher.findMatchingNode(nodes, "Update", "", "", "", "", true, false);
        if (hitDefault == null || !"n3".equals(hitDefault.get("ref"))) {
            throw new AssertionError("Expected exact+clickable n3 (Update), got: " + hitDefault);
        }
        Map<String, Object> hitExactMiss = UiNodeMatcher.findMatchingNode(nodes, "Update this", "", "", "", "", true, true);
        if (hitExactMiss != null) {
            throw new AssertionError("Expected null for exact=true substring miss, got: " + hitExactMiss);
        }
        Map<String, Object> hitExactOk = UiNodeMatcher.findMatchingNode(nodes, "Update", "", "", "", "", true, true);
        if (hitExactOk == null || !"n3".equals(hitExactOk.get("ref"))) {
            throw new AssertionError("Expected n3 for exact=true, got: " + hitExactOk);
        }
        List<Map<String, Object>> resNodes = Arrays.asList(
            node("r0", "Ok", "pkg:id/btn_ok_extra", true),
            node("r1", "Ok", "pkg:id/btn_ok", true)
        );
        Map<String, Object> hitRes = UiNodeMatcher.findMatchingNode(resNodes, "", "pkg:id/btn_ok", "", "", "", true, false);
        if (hitRes == null || !"r1".equals(hitRes.get("ref"))) {
            throw new AssertionError("Expected exact resource_id r1, got: " + hitRes);
        }
        System.out.println("UI_NODE_MATCHER_OK");
    }
}
"""
        with tempfile.TemporaryDirectory(prefix="cc_432_jdk_") as td:
            pkg_dir = Path(td) / "org/automatest/chaoscontrol"
            pkg_dir.mkdir(parents=True, exist_ok=True)
            shutil.copy2(matcher_java, pkg_dir / "UiNodeMatcher.java")
            (pkg_dir / "UiNodeMatcherDriver.java").write_text(driver, encoding="utf-8")
            cp = subprocess.run(
                [javac, "--release", "17", str(pkg_dir / "UiNodeMatcher.java"), str(pkg_dir / "UiNodeMatcherDriver.java")],
                capture_output=True,
                text=True,
                timeout=60,
            )
            self.assertEqual(cp.returncode, 0, msg=cp.stderr + cp.stdout)
            run = subprocess.run(
                [java, "-cp", td, "org.automatest.chaoscontrol.UiNodeMatcherDriver"],
                capture_output=True,
                text=True,
                timeout=60,
            )
            self.assertEqual(run.returncode, 0, msg=run.stderr + run.stdout)
            self.assertIn("UI_NODE_MATCHER_OK", run.stdout)


if __name__ == "__main__":
    unittest.main()
