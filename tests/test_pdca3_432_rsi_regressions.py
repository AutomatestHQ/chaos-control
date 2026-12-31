"""Regression & E2E tests for AutomatestHQ/chaos-control#432 (PDCA-2 RSI follow-ups)."""
from __future__ import annotations

import asyncio
import importlib.util
import json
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

            # Reject control chars / non-positive / bool version codes.
            self.assertIsNone(relay._sanitize_app_version("4.0\nBAD"))
            self.assertIsNone(relay._sanitize_app_version_code(True))
            self.assertIsNone(relay._sanitize_app_version_code(0))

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
            state.fleet_connections[f"conn:viewer1->{old_did}:mirror"] = {
                "connection_id": f"conn:viewer1->{old_did}:mirror",
                "src_device_id": "viewer1",
                "dst_device_id": old_did,
                "mode": "mirror",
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
            self.assertNotIn(f"conn:viewer1->{old_did}:mirror", state.fleet_connections)
            migrated_cid = f"conn:viewer1->{new_did}:mirror"
            self.assertIn(migrated_cid, state.fleet_connections)
            self.assertEqual(state.fleet_connections[migrated_cid]["dst_device_id"], new_did)

            # Renaming a synthetic slot:mobile:<old_nick> peer must rekey fleet_peers & fleet_writers.
            w_syn = _DummyWriter()
            state.fleet_peers["slot:mobile:tab1"] = {"device_id": "slot:mobile:tab1", "slot": "mobile", "nickname": "tab1", "platform": "android", "last_seen_ms": 100}
            state.fleet_writers["slot:mobile:tab1"] = w_syn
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
        self.assertIn('exactMatch = req.optBoolean("exact", false);', bg_src)
        self.assertIn("boolean isClickable = Boolean.TRUE.equals(n.get(\"clickable\"));", bg_src)
        self.assertIn("int score = (isExact ? 2 : 0) + (isClickable ? 1 : 0);", bg_src)

        recv_src = (REPO / "android-app/src/main/java/org/automatest/chaoscontrol/PackageReplacedReceiver.java").read_text(encoding="utf-8")
        self.assertIn("ChaosRelayService.notifyPostUpdateRecovery(context, action);", recv_src)
        self.assertIn("cfg.markPostUpdateRecoveryPending(", recv_src)

        manifest = (REPO / "android-app/src/main/AndroidManifest.xml").read_text(encoding="utf-8")
        self.assertIn('android:name=".PostUpdateReconnectJobService"', manifest)
        self.assertIn('android:permission="android.permission.BIND_JOB_SERVICE"', manifest)

        mirror_src = (REPO / "android-app/src/main/java/org/automatest/chaoscontrol/LiveScreenMirrorActivity.java").read_text(encoding="utf-8")
        self.assertIn('!"MAIN_DISPLAY_FORBIDDEN".equals(effErrCode)', mirror_src)
        self.assertIn("topBar.setTouchDelegate(null);", mirror_src)
        self.assertIn("pendingFileCertUpgradeReqId", mirror_src)
        self.assertIn("pendingStreamCertReqId", mirror_src)

        main_src = (REPO / "android-app/src/main/java/org/automatest/chaoscontrol/MainActivity.java").read_text(encoding="utf-8")
        self.assertIn("DozeExemptionPolicy.OemFamily.OXYGEN_COLOR_OS", main_src)
        self.assertIn("if (oemFrozen || (!ignoring && isOxygenOrColorOs))", main_src)

        ws05_src = (REPO / "tests/test_ws05_e2e_stream_and_codemirror_346_347_290_293.py").read_text(encoding="utf-8")
        self.assertIn('"--disable-dev-shm-usage"', ws05_src)
        self.assertIn("timeout=45", ws05_src)


if __name__ == "__main__":
    unittest.main()
