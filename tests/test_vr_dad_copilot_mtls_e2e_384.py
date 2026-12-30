# SPDX-License-Identifier: MIT
"""Real loopback mTLS E2E tests for Chaos Control Dad Co-Pilot Bridge (#384)."""

from __future__ import annotations

import copy
import json
import shutil
import ssl
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
DESKTOP_AGENT_DIR = REPO_ROOT / "desktop-agent"
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))
if str(DESKTOP_AGENT_DIR) not in sys.path:
    sys.path.insert(0, str(DESKTOP_AGENT_DIR))

from core import tool_registry as tr
from core import vr_dad_copilot_bridge as bridge
from security import chaos_crypto as cc
import vr_copilot_relay_bridge as desktop_bridge


def _make_owner_vault() -> tuple[dict[str, object], str]:
    priv_pem, spki_der = cc.generate_p256_keypair()
    import base64, hashlib, secrets

    spki_b64 = base64.b64encode(spki_der).decode("ascii")
    kid = cc.spki_sha256_hex(spki_der)
    owner_hash = hashlib.sha256(b"owner@example.org:copilot-e2e-384").hexdigest()
    e2ee_key = secrets.token_bytes(32)
    vault = {
        "kid": kid,
        "owner_hash": owner_hash,
        "e2ee_master_key": e2ee_key.hex(),
        "signing_priv_pem": priv_pem,
        "owner_pub_spki_b64": spki_b64,
    }
    return vault, spki_b64


class VrDadCopilotMtlsE2ETests(unittest.TestCase):
    """Real loopback TLSv1.3 dual-pin SPKI mTLS + ChaosEnvelope v3 E2E journey tests."""

    def setUp(self) -> None:
        self.vault, self.owner_spki_b64 = _make_owner_vault()
        self.server_id = bridge.generate_vr_peer_identity("dev-vr-000000000001")
        self.client_id = bridge.generate_vr_peer_identity("ctl-parent-01")
        self.client_next_id = bridge.generate_vr_peer_identity("ctl-parent-02")
        self.rogue_client_id = bridge.generate_vr_peer_identity("unpaired-attacker-01")
        self.ca_client_id = bridge.generate_vr_peer_identity("bad-ca-client", is_ca=True)

        self.client_verifier = bridge.DualPinSpkiVerifier(
            self.client_id.spki_sha256_hex,
            self.client_next_id.spki_sha256_hex,
        )
        self.server_verifier = bridge.DualPinSpkiVerifier(
            self.server_id.spki_sha256_hex,
            self.server_id.spki_sha256_hex,
        )
        self.state = bridge.VrCopilotSessionState(
            peer_id=self.server_id.peer_id,
            session_duration_s=840,
            session_cap_min=30,
            audio_dba=74.5,
            audio_cap_dba=82.0,
            paused=False,
            rest_mode="ACTIVE",
            rest_remaining_s=0,
        )
        self.server = bridge.VrDadCopilotBridgeServer(
            server_identity=self.server_id,
            pinned_client_certs_pem=(self.client_id.cert_pem, self.client_next_id.cert_pem),
            client_spki_verifier=self.client_verifier,
            owner_pub_spki_b64=self.owner_spki_b64,
            e2ee_key=str(self.vault["e2ee_master_key"]),
            expected_owner_hash=str(self.vault["owner_hash"]),
            target_nickname="chaos-vr-headset",
            state=self.state,
        )
        self.host, self.port = self.server.start()

    def tearDown(self) -> None:
        self.server.close()

    def _make_client(self, identity: bridge.VrPeerIdentity | None = None, *, session_id: str = "e2e-main") -> bridge.VrDadCopilotBridgeClient:
        return bridge.VrDadCopilotBridgeClient(
            host=self.host,
            port=self.port,
            client_identity=identity or self.client_id,
            pinned_server_certs_pem=(self.server_id.cert_pem,),
            server_spki_verifier=self.server_verifier,
            vault=self.vault,
            target_nickname="chaos-vr-headset",
            target_device_spki_sha256=self.server_id.spki_sha256_hex,
            session_id=session_id,
        )

    def test_full_loopback_mtls_journey_status_pause_rest_and_readback(self) -> None:
        with self._make_client() as cli:
            # 1. Phase 0 read-only status readback (0 approvals consumed)
            st0 = cli.get_status(peer_id=self.server_id.peer_id)
            self.assertTrue(st0["ok"], st0)
            self.assertEqual(st0["cmd"], "vr.copilot.status")
            self.assertEqual(st0["approvals_consumed"], 0)
            self.assertEqual(st0["max_approvals"], 1)
            self.assertEqual(st0["mid_run_approvals_allowed"], 0)
            self.assertEqual(st0["post_run_approvals_allowed"], 0)
            t0 = st0["telemetry"]
            self.assertEqual(t0["session_duration_s"], 840)
            self.assertEqual(t0["audio_dba"], 74.5)
            self.assertEqual(t0["audio_cap_dba"], 82.0)
            self.assertEqual(t0["audio_headroom_dba"], 7.5)
            self.assertTrue(t0["audio_within_82_dba_cap"])
            self.assertFalse(t0["paused"])
            self.assertEqual(t0["rest_mode"], "ACTIVE")
            self.assertEqual(t0["new_permissions_requested"], 0)

            # 2. Signed + leased remote pause (ADR-003 MAX_APPROVALS = 1)
            pause_step = {"cmd": "vr.copilot.pause", "paused": True, "reason": "dinner_break"}
            pause_lease = bridge.build_copilot_campaign_lease(
                campaign_id="camp-vr-pause-1",
                steps=[pause_step],
                target_nickname="chaos-vr-headset",
                target_device_spki_sha256=self.server_id.spki_sha256_hex,
                owner_kid=str(self.vault["kid"]),
            )
            res_pause = cli.set_pause(paused=True, reason="dinner_break", campaign_lease=pause_lease)
            self.assertTrue(res_pause["ok"], res_pause)
            self.assertEqual(res_pause["approvals_consumed"], 1)
            self.assertTrue(res_pause["telemetry"]["paused"])

            # Verify live readback reflects paused state
            st1 = cli.get_status()
            self.assertTrue(st1["ok"])
            self.assertTrue(st1["telemetry"]["paused"])

            # 3. Signed + leased 20-20-20 eye-rest sanctuary activation
            rest_step = {
                "cmd": "vr.copilot.rest_sanctuary",
                "duration_s": 25,
                "sanctuary_world": "09-zen-lantern-courtyard",
                "reason": "eye_rest_20_20_20",
            }
            rest_lease = bridge.build_copilot_campaign_lease(
                campaign_id="camp-vr-rest-1",
                steps=[rest_step],
                target_nickname="chaos-vr-headset",
                target_device_spki_sha256=self.server_id.spki_sha256_hex,
                owner_kid=str(self.vault["kid"]),
            )
            res_rest = cli.trigger_rest_sanctuary(
                duration_s=25,
                sanctuary_world="09-zen-lantern-courtyard",
                reason="eye_rest_20_20_20",
                campaign_lease=rest_lease,
            )
            self.assertTrue(res_rest["ok"], res_rest)
            self.assertEqual(res_rest["approvals_consumed"], 1)
            rt = res_rest["telemetry"]
            self.assertEqual(rt["rest_mode"], "REST_BREAK_20S")
            self.assertEqual(rt["rest_remaining_s"], 25)
            self.assertEqual(rt["sanctuary_world"], "09-zen-lantern-courtyard")
            self.assertEqual(rt["active_world"], "09-zen-lantern-courtyard")
            self.assertTrue(rt["paused"])
            self.assertLessEqual(rt["audio_dba"], 82.0)

            # Confirm persisted sanctuary readback over fresh status query
            st2 = cli.get_status()
            self.assertTrue(st2["ok"])
            self.assertEqual(st2["telemetry"]["rest_mode"], "REST_BREAK_20S")
            self.assertEqual(st2["telemetry"]["rest_remaining_s"], 25)

    def test_dual_pin_next_cert_rotation_succeeds_and_unpaired_or_ca_cert_rejected(self) -> None:
        # Next-pin rotation succeeds seamlessly over live TLSv1.3 mTLS
        with self._make_client(identity=self.client_next_id, session_id="e2e-next-pin") as cli_next:
            st = cli_next.get_status()
            self.assertTrue(st["ok"], st)
            self.assertEqual(st["telemetry"]["audio_headroom_dba"], 7.5)

        # Unpaired rogue client SPKI fails closed at TLSv1.3 mutual auth
        with self._make_client(identity=self.rogue_client_id, session_id="e2e-rogue") as cli_rogue:
            with self.assertRaises((ssl.SSLError, OSError, bridge.VrCopilotBridgeError)):
                cli_rogue.get_status()

        # CA:TRUE leaf cert fails closed in DualPinSpkiVerifier
        ca_verifier = bridge.DualPinSpkiVerifier(self.ca_client_id.spki_sha256_hex)
        with self.assertRaises(bridge.VrCopilotBridgeError) as ctx_ca:
            ca_verifier.verify_peer_cert_der(self.ca_client_id.cert_der, chain_length=1)
        self.assertEqual(ctx_ca.exception.code, "CA_CERT_FORBIDDEN")

        # Chain length != 1 fails closed
        with self.assertRaises(bridge.VrCopilotBridgeError) as ctx_chain:
            self.client_verifier.verify_peer_cert_der(self.client_id.cert_der, chain_length=2)
        self.assertEqual(ctx_chain.exception.code, "CERT_CHAIN_LEN_INVALID")

        # Wrong SPKI pin fails closed
        with self.assertRaises(bridge.VrCopilotBridgeError) as ctx_pin:
            self.client_verifier.verify_peer_cert_der(self.rogue_client_id.cert_der, chain_length=1)
        self.assertEqual(ctx_pin.exception.code, "SPKI_PIN_MISMATCH")

    def test_rejects_unsigned_unleased_tampered_replayed_and_out_of_scope_commands(self) -> None:
        with self._make_client(session_id="e2e-neg") as cli:
            # 1. Unsigned plaintext command over live mTLS -> rejected, state untouched
            unsigned_resp = cli.send_raw_envelope({"cmd": "vr.copilot.pause", "paused": True})
            self.assertFalse(unsigned_resp["ok"])
            self.assertEqual(unsigned_resp["error_code"], "UNSIGNED_ENVELOPE_FORBIDDEN")
            self.assertFalse(self.state.snapshot()["paused"])

            # 2. Unleased mutating command (client-side fail-closed)
            with self.assertRaises(bridge.VrCopilotBridgeError) as ctx_unleased:
                cli.set_pause(paused=True, campaign_lease=None)
            self.assertEqual(ctx_unleased.exception.code, "UNLEASED_MUTATION_FORBIDDEN")

            # 3. Signed EXECUTE_SILENTLY mutating envelope WITHOUT campaign_lease over live wire
            raw_unleased_env = cc.seal_task_envelope_v3(
                {"steps": [{"cmd": "vr.copilot.pause", "paused": True}]},
                self.vault,
                target_nickname="chaos-vr-headset",
                target_slot="mobile",
                target_device_spki_sha256=self.server_id.spki_sha256_hex,
                batch_preauthorized=True,
                session_id="e2e-neg-wire",
                seq=1,
                phase="EXECUTE_SILENTLY",
                campaign_lease=None,
            )
            unleased_wire_resp = cli.send_raw_envelope(raw_unleased_env)
            self.assertFalse(unleased_wire_resp["ok"])
            self.assertEqual(unleased_wire_resp["error_code"], "UNLEASED_MUTATION_FORBIDDEN")
            self.assertFalse(self.state.snapshot()["paused"])

            # 4. Signed envelope with tampered ciphertext -> SIGNATURE_INVALID before decrypt
            rest_step = {
                "cmd": "vr.copilot.rest_sanctuary",
                "duration_s": 20,
                "sanctuary_world": "09-zen-lantern-courtyard",
            }
            rest_lease = bridge.build_copilot_campaign_lease(
                campaign_id="camp-tamper-1",
                steps=[rest_step],
                target_nickname="chaos-vr-headset",
                target_device_spki_sha256=self.server_id.spki_sha256_hex,
            )
            good_env = bridge.seal_copilot_command(
                "vr.copilot.rest_sanctuary",
                {"duration_s": 20, "sanctuary_world": "09-zen-lantern-courtyard"},
                self.vault,
                target_nickname="chaos-vr-headset",
                target_device_spki_sha256=self.server_id.spki_sha256_hex,
                session_id="e2e-tamper",
                seq=1,
                campaign_lease=rest_lease,
            )
            tampered_env = copy.deepcopy(good_env)
            ct = str(tampered_env["ciphertext_b64"])
            tampered_env["ciphertext_b64"] = ("A" if ct[0] != "A" else "B") + ct[1:]
            tampered_resp = cli.send_raw_envelope(tampered_env)
            self.assertFalse(tampered_resp["ok"])
            self.assertIn("SIGNATURE", tampered_resp["error_code"])
            self.assertEqual(self.state.snapshot()["rest_mode"], "ACTIVE")

            # 5. Valid delivery followed by exact replay -> REPLAY rejected
            ok_resp = cli.send_raw_envelope(good_env)
            self.assertTrue(ok_resp["ok"], ok_resp)
            replay_resp = cli.send_raw_envelope(good_env)
            self.assertFalse(replay_resp["ok"])
            self.assertIn("REPLAY", replay_resp["error_code"])

            # 6. Lease scoped only to vr.copilot.pause rejects vr.copilot.rest_sanctuary
            narrow_lease = bridge.build_copilot_campaign_lease(
                campaign_id="camp-narrow-1",
                steps=[rest_step],
                target_nickname="chaos-vr-headset",
                target_device_spki_sha256=self.server_id.spki_sha256_hex,
                allowed_sub_actions=("vr.copilot.pause",),
            )
            narrow_env = bridge.seal_copilot_command(
                "vr.copilot.rest_sanctuary",
                {"duration_s": 20, "sanctuary_world": "09-zen-lantern-courtyard"},
                self.vault,
                target_nickname="chaos-vr-headset",
                target_device_spki_sha256=self.server_id.spki_sha256_hex,
                session_id="e2e-narrow",
                seq=1,
                campaign_lease=narrow_lease,
            )
            narrow_resp = cli.send_raw_envelope(narrow_env)
            self.assertFalse(narrow_resp["ok"])
            self.assertEqual(narrow_resp["error_code"], "LEASE_SCOPE_VIOLATION")

    def test_audio_82_dba_cap_and_non_loopback_fail_closed(self) -> None:
        with self.assertRaises(bridge.VrCopilotBridgeError) as ctx_audio:
            bridge.validate_vr_telemetry({"audio_dba": 82.5, "audio_cap_dba": 82.0})
        self.assertEqual(ctx_audio.exception.code, "AUDIO_CAP_82_DBA_EXCEEDED")

        with self.assertRaises(bridge.VrCopilotBridgeError) as ctx_cap:
            bridge.validate_vr_telemetry({"audio_dba": 75.0, "audio_cap_dba": 90.0})
        self.assertEqual(ctx_cap.exception.code, "AUDIO_CAP_82_DBA_EXCEEDED")

        with self.assertRaises(bridge.VrCopilotBridgeError) as ctx_bind:
            bridge._validate_loopback_host("0.0.0.0", bind_mode=True)
        self.assertEqual(ctx_bind.exception.code, "LOOPBACK_BIND_REQUIRED")

        # ADR-003 budget violation rejected
        with self.assertRaises(cc.ApprovalBudgetExceededError):
            cc.CampaignApprovalLease(
                campaign_id="bad-budget",
                plan_digest_sha256="a" * 64,
                steps_sha256="b" * 64,
                issued_at_ms=1000,
                expires_at_ms=61000,
                max_approval_budget=2,
            )

    def test_desktop_local_relay_bridge_loopback_e2e_and_caliber_surface(self) -> None:
        relay = desktop_bridge.VrCopilotLocalRelayBridge()
        peer = desktop_bridge.PairedVrPeer(
            peer_id=self.server_id.peer_id,
            nickname="chaos-vr-headset",
            host=self.host,
            port=self.port,
            spki_pin_current=self.server_id.spki_sha256_hex,
            spki_pin_next=self.server_id.spki_sha256_hex,
            pinned_server_certs_pem=(self.server_id.cert_pem,),
        )
        relay.register_peer(peer)

        # Secret-free fleet snapshot includes paired VR peer
        snap = relay.fleet_snapshot()
        self.assertEqual(len(snap), 1)
        self.assertEqual(snap[0]["slot"], "vr")
        self.assertTrue(snap[0]["paired"])
        self.assertNotIn("priv_pem", json.dumps(snap))

        # Status + leased rest-sanctuary through desktop local relay bridge
        r_status = relay.dispatch_command(
            peer.peer_id,
            "vr.copilot.status",
            {"include_audio_headroom": True},
            client_identity=self.client_id,
            vault=self.vault,
        )
        self.assertTrue(r_status["ok"], r_status)
        self.assertEqual(r_status["telemetry"]["audio_headroom_dba"], 7.5)

        card_dark = relay.build_vr_copilot_card_surface(peer.peer_id, theme="dark")
        self.assertIsNotNone(card_dark)
        assert card_dark is not None
        self.assertEqual(card_dark["card_bg"].upper(), "#162033")
        self.assertEqual(card_dark["page_bg"].upper(), "#0F172A")
        self.assertEqual(card_dark["focus_border"].upper(), "#64748B")
        self.assertEqual(card_dark["status_dot_dp"], 6)
        self.assertEqual(card_dark["primary_cta_count"], 1)
        self.assertEqual(card_dark["close_button_min_dp"], 48)
        self.assertNotIn("005596", json.dumps(card_dark).upper())

        # Dismiss hides card cleanly
        relay.dismiss_card(peer.peer_id)
        self.assertIsNone(relay.build_vr_copilot_card_surface(peer.peer_id, theme="dark"))


class VrCopilotAndroidCardAndCiParityTests(unittest.TestCase):
    """JDK 17 VrCopilotCardModel tests + MainActivity live wiring + CI registration checks."""

    def test_java_vr_copilot_card_model_compiles_and_enforces_caliber_v21(self) -> None:
        javac = shutil.which("javac")
        java = shutil.which("java")
        self.assertIsNotNone(javac, "javac required on PATH")
        self.assertIsNotNone(java, "java required on PATH")
        assert javac is not None and java is not None

        pkg_dir = REPO_ROOT / "android-app/src/main/java/org/automatest/chaoscontrol"
        harness_src = """
import org.automatest.chaoscontrol.ConnectionSnapshot;
import org.automatest.chaoscontrol.VrCopilotCardModel;
import java.util.Arrays;
import java.util.Collections;

public final class VrCopilotCardHarness {
    public static void main(String[] args) {
        if (VrCopilotCardModel.MAX_APPROVALS != 1
                || VrCopilotCardModel.MID_RUN_APPROVALS_ALLOWED != 0
                || VrCopilotCardModel.POST_RUN_APPROVALS_ALLOWED != 0) {
            throw new AssertionError("ADR-003 constants mismatch");
        }
        if (VrCopilotCardModel.DARK_CARD_BG_ARGB != 0xFF162033
                || VrCopilotCardModel.DARK_PAGE_BG_ARGB != 0xFF0F172A
                || VrCopilotCardModel.DARK_FOCUS_BORDER_ARGB != 0xFF64748B
                || VrCopilotCardModel.STATUS_DOT_DP != 6
                || VrCopilotCardModel.CLOSE_BUTTON_MIN_DP != 48
                || VrCopilotCardModel.MAX_PRIMARY_CTAS != 1) {
            throw new AssertionError("Caliber v2.1 card tokens/geometry mismatch");
        }
        ConnectionSnapshot.PeerView desktop = new ConnectionSnapshot.PeerView(
                "dev-linux-01", "workstation", "linux", "desktop", "relay_wss_e2ee",
                true, false, 1000L, false, false);
        if (VrCopilotCardModel.findPairedVrPeer(Collections.singletonList(desktop)) != null) {
            throw new AssertionError("Desktop peer falsely classified as VR");
        }
        ConnectionSnapshot.PeerView vrPeer = new ConnectionSnapshot.PeerView(
                "dev-vr-000000000001", "chaos-vr-headset", "android_vr", "vr", "mtls_loopback",
                true, false, 2000L, false, false);
        ConnectionSnapshot.PeerView found = VrCopilotCardModel.findPairedVrPeer(Arrays.asList(desktop, vrPeer));
        if (found == null || !"dev-vr-000000000001".equals(found.deviceId)) {
            throw new AssertionError("Failed to find paired VR peer in fleet snapshot");
        }
        // Audio above 82 dBA clamps to 82.0 dBA cap
        VrCopilotCardModel.TelemetrySnapshot telem = new VrCopilotCardModel.TelemetrySnapshot(
                840, 30, 74.5, 82.0, false, "ACTIVE", 0);
        if (Math.abs(telem.audioHeadroomDba() - 7.5) > 0.001 || !telem.isWithinAcousticSafetyCap()) {
            throw new AssertionError("Audio headroom mismatch: " + telem.audioHeadroomDba());
        }
        VrCopilotCardModel.TelemetrySnapshot clamped = new VrCopilotCardModel.TelemetrySnapshot(
                100, 30, 99.0, 95.0, false, "ACTIVE", 0);
        if (clamped.audioCapDba > 82.0 || clamped.audioDba > 82.0) {
            throw new AssertionError("82 dBA cap violated");
        }
        VrCopilotCardModel.CardPresentation pres = VrCopilotCardModel.buildPresentation(vrPeer, telem, true, "");
        if (pres == null || !pres.visible || !"Pause VR".equals(pres.primaryCtaLabel)
                || !pres.audioHeadroomText.contains("7.5 dBA headroom")
                || pres.primaryCtaCount != 1 || pres.closeButtonMinDp != 48 || pres.statusDotDp != 6) {
            throw new AssertionError("Unexpected card presentation");
        }
        VrCopilotCardModel.CardPresentation dismissed = VrCopilotCardModel.buildPresentation(
                vrPeer, telem, true, vrPeer.normalizedDeviceId());
        if (dismissed == null || dismissed.visible) {
            throw new AssertionError("Dismissed card remained visible");
        }
        System.out.println("VR_COPILOT_CARD_MODEL_OK");
    }
}
"""
        with tempfile.TemporaryDirectory(prefix="cc-vr-card-jdk-") as td:
            tmp = Path(td)
            harness_java = tmp / "VrCopilotCardHarness.java"
            harness_java.write_text(harness_src, encoding="utf-8")
            out_dir = tmp / "classes"
            out_dir.mkdir()
            comp = subprocess.run(
                [
                    javac,
                    "--release",
                    "17",
                    "-encoding",
                    "UTF-8",
                    "-d",
                    str(out_dir),
                    str(pkg_dir / "ConnectionSnapshot.java"),
                    str(pkg_dir / "VrCopilotCardModel.java"),
                    str(harness_java),
                ],
                capture_output=True,
                text=True,
                check=False,
                timeout=60,
            )
            self.assertEqual(comp.returncode, 0, msg=comp.stderr + comp.stdout)
            run = subprocess.run(
                [java, "-cp", str(out_dir), "VrCopilotCardHarness"],
                capture_output=True,
                text=True,
                check=False,
                timeout=30,
            )
            self.assertEqual(run.returncode, 0, msg=run.stderr + run.stdout)
            self.assertIn("VR_COPILOT_CARD_MODEL_OK", run.stdout)

    def test_main_activity_wires_caliber_v21_vr_card_and_ci_registrations_present(self) -> None:
        main_src = (
            REPO_ROOT / "android-app/src/main/java/org/automatest/chaoscontrol/MainActivity.java"
        ).read_text(encoding="utf-8")
        for token in (
            "renderVrCopilotControlCard(",
            "VrCopilotCardModel.findPairedVrPeer(",
            "VrCopilotCardModel.STATUS_DOT_DP",
            "Close VR Co-Pilot card",
            "dispatchVrCopilotSafetyCommand(",
        ):
            self.assertIn(token, main_src)

        for cmd in ("vr.copilot.status", "vr.copilot.pause", "vr.copilot.rest_sanctuary"):
            self.assertIn(cmd, tr.TOOLS_BY_NAME)
            self.assertIn(cmd, cc.SHARED_V3_COMMANDS)
        self.assertIn("vr.copilot.status", cc.MOBILE_PHASE0_READONLY_OPS)
        self.assertIn("vr.copilot.pause", cc.MUTATING_OPS)
        self.assertIn("vr.copilot.rest_sanctuary", cc.MUTATING_OPS)

        sal_src = (REPO_ROOT / "scripts/ci/check_single_approval_law.py").read_text(encoding="utf-8")
        bundle_src = (REPO_ROOT / "scripts/ci/verify_desktop_bundle.py").read_text(encoding="utf-8")
        for rel in ("core/vr_dad_copilot_bridge.py", "desktop-agent/vr_copilot_relay_bridge.py"):
            self.assertIn(f'"{rel}"', sal_src)
            self.assertIn(f'"{rel}"', bundle_src)


if __name__ == "__main__":
    unittest.main()
