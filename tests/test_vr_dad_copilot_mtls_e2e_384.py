# SPDX-License-Identifier: MIT
"""Real loopback mTLS E2E tests for Chaos Control Dad Co-Pilot Bridge (#384)."""

from __future__ import annotations

import base64
import copy
import datetime
import hashlib
import json
import secrets
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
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
        self._vault_enc_hex = str(self.vault["e2ee_master_key"])
        self.server_id = bridge.generate_vr_peer_identity("dev-vr-000000000001")
        self.server_next_id = bridge.generate_vr_peer_identity("dev-vr-000000000002")
        self.client_id = bridge.generate_vr_peer_identity("ctl-parent-01")
        self.client_next_id = bridge.generate_vr_peer_identity("ctl-parent-02")
        self.rogue_client_id = bridge.generate_vr_peer_identity("unpaired-attacker-01")
        self.ca_client_id = bridge.generate_vr_peer_identity("bad-ca-client", is_ca=True)
        past = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=5)
        self.expired_client_id = bridge.generate_vr_peer_identity(
            "expired-client-01",
            not_before_utc=past,
            not_after_utc=past + datetime.timedelta(days=1),
        )

        self.client_verifier = bridge.DualPinSpkiVerifier(
            self.client_id.spki_sha256_hex,
            self.client_next_id.spki_sha256_hex,
        )
        self.server_verifier = bridge.DualPinSpkiVerifier(
            self.server_id.spki_sha256_hex,
            self.server_next_id.spki_sha256_hex,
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
            e2ee_key=self._vault_enc_hex,
            expected_owner_hash=str(self.vault["owner_hash"]),
            target_nickname="chaos-vr-headset",
            state=self.state,
        )
        self.host, self.port = self.server.start()

    def tearDown(self) -> None:
        self.server.close()

    def _make_client(
        self,
        identity: bridge.VrPeerIdentity | None = None,
        *,
        session_id: str = "e2e-main",
        port: int | None = None,
        pinned_server_certs: tuple[str, ...] | None = None,
        server_verifier: bridge.DualPinSpkiVerifier | None = None,
    ) -> bridge.VrDadCopilotBridgeClient:
        return bridge.VrDadCopilotBridgeClient(
            host=self.host,
            port=self.port if port is None else port,
            client_identity=identity or self.client_id,
            pinned_server_certs_pem=pinned_server_certs or (self.server_id.cert_pem, self.server_next_id.cert_pem),
            server_spki_verifier=server_verifier or self.server_verifier,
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

    def test_live_mtls_negative_security_ca_revoked_tls12_expired_and_rotation(self) -> None:
        # 1. Next-pin client cert rotation succeeds over live TLSv1.3 mTLS
        with self._make_client(identity=self.client_next_id, session_id="e2e-next-pin") as cli_next:
            st = cli_next.get_status()
            self.assertTrue(st["ok"], st)
            self.assertEqual(st["telemetry"]["audio_headroom_dba"], 7.5)

        # 2. Unpaired rogue client SPKI fails closed at TLSv1.3 mutual auth
        with self._make_client(identity=self.rogue_client_id, session_id="e2e-rogue") as cli_rogue:
            with self.assertRaises((ssl.SSLError, OSError, bridge.VrCopilotBridgeError)):
                cli_rogue.get_status()

        # 3. Live TLSv1.2 downgrade attempt fails closed at handshake
        downgrade_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        downgrade_ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        downgrade_ctx.maximum_version = ssl.TLSVersion.TLSv1_2
        downgrade_ctx.check_hostname = False
        bridge._load_ephemeral_cert_chain(downgrade_ctx, "t12", self.client_id.cert_pem, self.client_id.priv_pem)
        downgrade_ctx.load_verify_locations(cadata=self.server_id.cert_pem)
        downgrade_ctx.verify_mode = ssl.CERT_REQUIRED
        with socket.create_connection((self.host, self.port), timeout=5.0) as raw:
            with self.assertRaises(ssl.SSLError):
                downgrade_ctx.wrap_socket(raw, server_hostname=self.host)

        # 4. Live CA:TRUE client cert rejected over real mTLS socket (server drops silently!)
        ca_srv_verifier = bridge.DualPinSpkiVerifier(self.ca_client_id.spki_sha256_hex)
        with bridge.VrDadCopilotBridgeServer(
            server_identity=self.server_id,
            pinned_client_certs_pem=(self.ca_client_id.cert_pem,),
            client_spki_verifier=ca_srv_verifier,
            owner_pub_spki_b64=self.owner_spki_b64,
            e2ee_key=self._vault_enc_hex,
            expected_owner_hash=str(self.vault["owner_hash"]),
            target_nickname="chaos-vr-headset",
        ) as ca_srv:
            with self._make_client(identity=self.ca_client_id, port=ca_srv.port, session_id="e2e-ca-live") as cli_ca:
                with self.assertRaises((ssl.SSLError, OSError, bridge.VrCopilotBridgeError)):
                    cli_ca.get_status()
            self.assertGreaterEqual(ca_srv.rejected_handshakes, 1)

        # 5. Live revoked client SPKI (still in pinned pair!) rejected fail-closed silently
        with bridge.VrDadCopilotBridgeServer(
            server_identity=self.server_id,
            pinned_client_certs_pem=(self.client_id.cert_pem, self.client_next_id.cert_pem),
            client_spki_verifier=self.client_verifier,
            owner_pub_spki_b64=self.owner_spki_b64,
            e2ee_key=self._vault_enc_hex,
            expected_owner_hash=str(self.vault["owner_hash"]),
            target_nickname="chaos-vr-headset",
            revoked_spkis={self.client_id.spki_sha256_hex},
        ) as rev_srv:
            with self._make_client(identity=self.client_id, port=rev_srv.port, session_id="e2e-revoked") as cli_rev:
                with self.assertRaises((ssl.SSLError, OSError, bridge.VrCopilotBridgeError)):
                    cli_rev.get_status()
            self.assertGreaterEqual(rev_srv.rejected_handshakes, 1)
            # Non-revoked next pin still works on the same server!
            with self._make_client(identity=self.client_next_id, port=rev_srv.port, session_id="e2e-rev-nxt") as cli_ok:
                self.assertTrue(cli_ok.get_status()["ok"])

        # 6. Expired client certificate rejected in parser AND over live TLSv1.3 mTLS socket
        exp_verifier = bridge.DualPinSpkiVerifier(self.expired_client_id.spki_sha256_hex)
        with self.assertRaises(bridge.VrCopilotBridgeError) as ctx_exp:
            exp_verifier.verify_peer_cert_der(self.expired_client_id.cert_der, chain_length=1)
        self.assertEqual(ctx_exp.exception.code, "CERT_EXPIRED_OR_NOT_YET_VALID")
        with bridge.VrDadCopilotBridgeServer(
            server_identity=self.server_id,
            pinned_client_certs_pem=(self.expired_client_id.cert_pem,),
            client_spki_verifier=exp_verifier,
            owner_pub_spki_b64=self.owner_spki_b64,
            e2ee_key=self._vault_enc_hex,
            expected_owner_hash=str(self.vault["owner_hash"]),
            target_nickname="chaos-vr-headset",
        ) as exp_srv:
            with self._make_client(identity=self.expired_client_id, port=exp_srv.port, session_id="e2e-exp") as cli_exp:
                with self.assertRaises((ssl.SSLError, OSError, bridge.VrCopilotBridgeError)):
                    cli_exp.get_status()
            self.assertGreaterEqual(exp_srv.rejected_handshakes, 1)

        # 7. Chain length != 1 & wrong pin fail closed
        with self.assertRaises(bridge.VrCopilotBridgeError) as ctx_chain:
            self.client_verifier.verify_peer_cert_der(self.client_id.cert_der, chain_length=2)
        self.assertEqual(ctx_chain.exception.code, "CERT_CHAIN_LEN_INVALID")
        with self.assertRaises(bridge.VrCopilotBridgeError) as ctx_pin:
            self.client_verifier.verify_peer_cert_der(self.rogue_client_id.cert_der, chain_length=1)
        self.assertEqual(ctx_pin.exception.code, "SPKI_PIN_MISMATCH")

    def test_rejects_unsigned_unleased_budget_drift_phase0_mutation_replay_and_session_cap_resume(self) -> None:
        with self._make_client(session_id="e2e-neg") as cli:
            # 1. Unsigned plaintext command over live mTLS -> rejected, state untouched
            unsigned_resp = cli.send_raw_envelope({"cmd": "vr.copilot.pause", "paused": True})
            self.assertFalse(unsigned_resp["ok"])
            self.assertEqual(unsigned_resp["error_code"], "UNSIGNED_ENVELOPE_FORBIDDEN")
            self.assertFalse(self.state.snapshot()["paused"])

            # 2. Float envelope version v=3.0 rejected fail-closed
            float_v = cli.send_raw_envelope({"v": 3.0, "sig_b64": base64.b64encode(b"bad").decode("ascii")})
            self.assertFalse(float_v["ok"])
            self.assertEqual(float_v["error_code"], "UNSIGNED_ENVELOPE_FORBIDDEN")

            # 3. Unleased mutating command (client-side fail-closed)
            with self.assertRaises(bridge.VrCopilotBridgeError) as ctx_unleased:
                cli.set_pause(paused=True, campaign_lease=None)
            self.assertEqual(ctx_unleased.exception.code, "UNLEASED_MUTATION_FORBIDDEN")

            # 4. Signed EXECUTE_SILENTLY mutating envelope WITHOUT campaign_lease over live wire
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

            # 5. Mutating vr.copilot.pause under Phase 0 INVESTIGATE rejected fail-closed
            with self.assertRaises(cc.ReadOnlyViolationError):
                cc.seal_task_envelope_v3(
                    {"steps": [{"cmd": "vr.copilot.pause", "paused": True}]},
                    self.vault,
                    target_nickname="chaos-vr-headset",
                    target_slot="mobile",
                    target_device_spki_sha256=self.server_id.spki_sha256_hex,
                    batch_preauthorized=False,
                    session_id="e2e-p0-mut",
                    seq=1,
                    phase="INVESTIGATE",
                )

            # 6. Signed envelope with tampered ciphertext -> SIGNATURE_INVALID before decrypt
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

            # 7. Valid delivery followed by exact replay -> REPLAY rejected
            ok_resp = cli.send_raw_envelope(good_env)
            self.assertTrue(ok_resp["ok"], ok_resp)
            replay_resp = cli.send_raw_envelope(good_env)
            self.assertFalse(replay_resp["ok"])
            self.assertIn("REPLAY", replay_resp["error_code"])

            # 8. Reusing locked campaign_id with a different plan_digest_sha256 -> APPROVAL_BUDGET_EXCEEDED
            drift_step = {"cmd": "vr.copilot.pause", "paused": False, "reason": "sneak_second_plan"}
            drift_lease = bridge.build_copilot_campaign_lease(
                campaign_id="camp-tamper-1",  # same campaign_id, different steps/plan digest!
                steps=[drift_step],
                target_nickname="chaos-vr-headset",
                target_device_spki_sha256=self.server_id.spki_sha256_hex,
            )
            drift_resp = cli.set_pause(paused=False, reason="sneak_second_plan", campaign_lease=drift_lease)
            self.assertFalse(drift_resp["ok"])
            self.assertEqual(drift_resp["error_code"], "APPROVAL_BUDGET_EXCEEDED")

            # 9. Lease scoped only to vr.copilot.pause rejects vr.copilot.rest_sanctuary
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

            # 10. Cannot resume VR past SESSION_CAP_REACHED directly OR via rest_sanctuary bypass
            self.state.rest_mode = "SESSION_CAP_REACHED"
            self.state.paused = True
            cap_rest_step = {
                "cmd": "vr.copilot.rest_sanctuary",
                "duration_s": 20,
                "sanctuary_world": "09-zen-lantern-courtyard",
                "reason": "try_cap_bypass",
            }
            cap_rest_lease = bridge.build_copilot_campaign_lease(
                campaign_id="camp-cap-rest-1",
                steps=[cap_rest_step],
                target_nickname="chaos-vr-headset",
                target_device_spki_sha256=self.server_id.spki_sha256_hex,
            )
            cap_rest_resp = cli.trigger_rest_sanctuary(
                duration_s=20,
                sanctuary_world="09-zen-lantern-courtyard",
                reason="try_cap_bypass",
                campaign_lease=cap_rest_lease,
            )
            self.assertFalse(cap_rest_resp["ok"])
            self.assertEqual(cap_rest_resp["error_code"], "SESSION_CAP_RESUME_FORBIDDEN")
            self.assertEqual(self.state.snapshot()["rest_mode"], "SESSION_CAP_REACHED")
            self.assertTrue(self.state.snapshot()["paused"])

            resume_step = {"cmd": "vr.copilot.pause", "paused": False, "reason": "try_resume"}
            resume_lease = bridge.build_copilot_campaign_lease(
                campaign_id="camp-cap-resume-1",
                steps=[resume_step],
                target_nickname="chaos-vr-headset",
                target_device_spki_sha256=self.server_id.spki_sha256_hex,
            )
            cap_resp = cli.set_pause(paused=False, reason="try_resume", campaign_lease=resume_lease)
            self.assertFalse(cap_resp["ok"])
            self.assertEqual(cap_resp["error_code"], "SESSION_CAP_RESUME_FORBIDDEN")

            # 11. Bool seq rejected fail-closed
            with self.assertRaises(bridge.VrCopilotBridgeError) as ctx_seq:
                cli.send_signed_command("vr.copilot.status", {}, seq=True)  # type: ignore[arg-type]
            self.assertEqual(ctx_seq.exception.code, "INVALID_COPILOT_PAYLOAD")

    def test_concurrent_mtls_clients_and_safety_bounds(self) -> None:
        errors: list[str] = []

        def _worker(idx: int) -> None:
            try:
                with self._make_client(session_id=f"conc-{idx}") as cli:
                    r = cli.get_status()
                    if not r.get("ok"):
                        errors.append(f"worker {idx}: {r}")
            except Exception as exc:
                errors.append(f"worker {idx}: {exc!r}")

        threads = [threading.Thread(target=_worker, args=(i,)) for i in range(6)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=15.0)
        self.assertEqual(errors, [])

        # Acoustic & COPPA & loopback bounds
        with self.assertRaises(bridge.VrCopilotBridgeError) as ctx_audio:
            bridge.validate_vr_telemetry({"audio_dba": 82.5, "audio_cap_dba": 82.0})
        self.assertEqual(ctx_audio.exception.code, "AUDIO_CAP_82_DBA_EXCEEDED")

        with self.assertRaises(bridge.VrCopilotBridgeError) as ctx_cap:
            bridge.validate_vr_telemetry({"audio_dba": 75.0, "audio_cap_dba": 90.0})
        self.assertEqual(ctx_cap.exception.code, "AUDIO_CAP_82_DBA_EXCEEDED")

        with self.assertRaises(bridge.VrCopilotBridgeError) as ctx_perm:
            bridge.validate_vr_telemetry({"audio_dba": 70.0, "new_permissions_requested": 1})
        self.assertEqual(ctx_perm.exception.code, "COPPA_NEW_PERMISSION_FORBIDDEN")

        with self.assertRaises(bridge.VrCopilotBridgeError) as ctx_dur:
            bridge.validate_copilot_command_payload("vr.copilot.rest_sanctuary", {"duration_s": 5})
        self.assertEqual(ctx_dur.exception.code, "INVALID_COPILOT_PAYLOAD")

        with self.assertRaises(bridge.VrCopilotBridgeError) as ctx_bind:
            bridge._validate_loopback_host("0.0.0.0", bind_mode=True)
        self.assertEqual(ctx_bind.exception.code, "LOOPBACK_BIND_REQUIRED")

        with self.assertRaises(cc.ApprovalBudgetExceededError):
            cc.CampaignApprovalLease(
                campaign_id="bad-budget",
                plan_digest_sha256="a" * 64,
                steps_sha256="b" * 64,
                issued_at_ms=1000,
                expires_at_ms=61000,
                max_approval_budget=2,
            )

        # Replay cache atomic capacity check + session expiry (zero leaked nonces, zero permanent lockout)
        rc = bridge.NonEvictingCopilotReplayCache(max_entries=16, nonce_ttl_ms=50)
        for i in range(16):
            rc.commit(f"n-{i}", f"s-{i}", 1)
        with self.assertRaises(cc.ChaosSecurityError) as ctx_full:
            rc.commit("n-overflow", "s-overflow", 1)
        self.assertEqual(ctx_full.exception.code, "ERR_COPILOT_REPLAY_CACHE_FULL")
        self.assertNotIn("n-overflow", rc._nonce_set)
        import time as _t
        _t.sleep(0.08)
        rc.commit("n-after-ttl", "s-after-ttl", 1)
        self.assertIn("n-after-ttl", rc._nonce_set)

    def test_desktop_local_relay_bridge_loopback_e2e_rotation_mutations_and_caliber_surfaces(self) -> None:
        # Start a rotated server presenting server_next_id to prove dual-pin rotation works end-to-end!
        rotated_state = bridge.VrCopilotSessionState(
            peer_id=self.server_next_id.peer_id,
            session_duration_s=600,
            audio_dba=72.0,
            audio_cap_dba=82.0,
        )
        with bridge.VrDadCopilotBridgeServer(
            server_identity=self.server_next_id,
            pinned_client_certs_pem=(self.client_id.cert_pem,),
            client_spki_verifier=self.client_verifier,
            owner_pub_spki_b64=self.owner_spki_b64,
            e2ee_key=self._vault_enc_hex,
            expected_owner_hash=str(self.vault["owner_hash"]),
            target_nickname="chaos-vr-headset",
            state=rotated_state,
        ) as rot_srv:
            relay = desktop_bridge.VrCopilotLocalRelayBridge()
            peer = desktop_bridge.PairedVrPeer(
                peer_id=self.server_next_id.peer_id,
                nickname="chaos-vr-headset",
                host=self.host,
                port=rot_srv.port,
                spki_pin_current=self.server_id.spki_sha256_hex,  # old pin
                spki_pin_next=self.server_next_id.spki_sha256_hex,  # rotated live server pin!
                pinned_server_certs_pem=(self.server_id.cert_pem, self.server_next_id.cert_pem),
            )
            relay.register_peer(peer)

            # Before first verified contact, peer is truthfully offline
            pre_snap = relay.fleet_snapshot()
            self.assertFalse(pre_snap[0]["online"])
            self.assertNotIn("priv_pem", json.dumps(pre_snap))

            # 1. Status over rotated server pin succeeds and marks peer online
            r_status = relay.dispatch_command(
                peer.peer_id,
                "vr.copilot.status",
                {"include_audio_headroom": True},
                client_identity=self.client_id,
                vault=self.vault,
            )
            self.assertTrue(r_status["ok"], r_status)
            self.assertEqual(r_status["telemetry"]["audio_headroom_dba"], 10.0)
            self.assertTrue(relay.fleet_snapshot()[0]["online"])

            # 2. Mutating pause + rest_sanctuary through desktop local relay bridge over rotated server pin
            pause_step = {"cmd": "vr.copilot.pause", "paused": True, "reason": "desktop_pause"}
            pause_lease = bridge.build_copilot_campaign_lease(
                campaign_id="camp-desk-pause",
                steps=[pause_step],
                target_nickname="chaos-vr-headset",
                target_device_spki_sha256=self.server_next_id.spki_sha256_hex,
            )
            r_pause = relay.dispatch_command(
                peer.peer_id,
                "vr.copilot.pause",
                {"paused": True, "reason": "desktop_pause"},
                client_identity=self.client_id,
                vault=self.vault,
                campaign_lease=pause_lease,
            )
            self.assertTrue(r_pause["ok"], r_pause)
            self.assertTrue(r_pause["telemetry"]["paused"])

            rest_step = {
                "cmd": "vr.copilot.rest_sanctuary",
                "duration_s": 30,
                "sanctuary_world": "09-zen-lantern-courtyard",
                "reason": "desktop_rest",
            }
            rest_lease = bridge.build_copilot_campaign_lease(
                campaign_id="camp-desk-rest",
                steps=[rest_step],
                target_nickname="chaos-vr-headset",
                target_device_spki_sha256=self.server_next_id.spki_sha256_hex,
            )
            r_rest = relay.dispatch_command(
                peer.peer_id,
                "vr.copilot.rest_sanctuary",
                {"duration_s": 30, "sanctuary_world": "09-zen-lantern-courtyard", "reason": "desktop_rest"},
                client_identity=self.client_id,
                vault=self.vault,
                campaign_lease=rest_lease,
            )
            self.assertTrue(r_rest["ok"], r_rest)
            self.assertEqual(r_rest["telemetry"]["rest_mode"], "REST_BREAK_20S")

            # Dark & Light Caliber v2.1 surface parity checks
            card_dark = relay.build_vr_copilot_card_surface(peer.peer_id, theme="dark")
            card_light = relay.build_vr_copilot_card_surface(peer.peer_id, theme="light")
            assert card_dark is not None and card_light is not None
            self.assertEqual(card_dark["card_bg"].upper(), "#162033")
            self.assertEqual(card_dark["page_bg"].upper(), "#0F172A")
            self.assertEqual(card_dark["focus_border"].upper(), "#64748B")
            self.assertEqual(card_light["card_bg"].upper(), "#F8FAFC")
            self.assertEqual(card_light["page_bg"].upper(), "#FFFFFF")
            self.assertEqual(card_dark["status_dot_dp"], 6)
            self.assertEqual(card_dark["primary_cta_count"], 1)
            self.assertEqual(card_dark["close_button_min_dp"], 48)
            self.assertNotIn("005596", json.dumps(card_dark).upper())
            self.assertNotIn("005596", json.dumps(card_light).upper())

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
                "dev-linux-01", "vr-build-box", "linux", "desktop", "relay_wss_e2ee",
                true, false, 1000L, false, false);
        if (VrCopilotCardModel.findPairedVrPeer(Collections.singletonList(desktop)) != null) {
            throw new AssertionError("Desktop peer with vr- nickname falsely classified as VR");
        }
        ConnectionSnapshot.PeerView vrPeer = new ConnectionSnapshot.PeerView(
                "dev-vr-000000000001", "chaos-vr-headset", "android_vr", "vr", "mtls_loopback",
                true, false, 2000L, false, false);
        ConnectionSnapshot.PeerView found = VrCopilotCardModel.findPairedVrPeer(Arrays.asList(desktop, vrPeer));
        if (found == null || !"dev-vr-000000000001".equals(found.deviceId)) {
            throw new AssertionError("Failed to find paired VR peer in fleet snapshot");
        }
        VrCopilotCardModel.TelemetrySnapshot telem = new VrCopilotCardModel.TelemetrySnapshot(
                840, 30, 74.5, 82.0, false, "ACTIVE", 0);
        if (Math.abs(telem.audioHeadroomDba() - 7.5) > 0.001 || !telem.isWithinAcousticSafetyCap()) {
            throw new AssertionError("Audio headroom mismatch: " + telem.audioHeadroomDba());
        }
        // > 82 dBA MUST raise acousticCapExceeded + StatusTone.ALERT (never masked as SAFE ACTIVE!)
        VrCopilotCardModel.TelemetrySnapshot loud = new VrCopilotCardModel.TelemetrySnapshot(
                100, 30, 99.0, 95.0, false, "ACTIVE", 0);
        if (!loud.acousticCapExceeded || loud.isWithinAcousticSafetyCap()) {
            throw new AssertionError("Expected acousticCapExceeded for 99.0 dBA");
        }
        VrCopilotCardModel.CardPresentation loudPres = VrCopilotCardModel.buildPresentation(
                vrPeer, loud, true, "", true);
        if (loudPres == null || loudPres.statusTone != VrCopilotCardModel.StatusTone.ALERT
                || !"AUDIO CAP EXCEEDED".equals(loudPres.statusLabel)
                || !loudPres.audioHeadroomText.contains("ALERT:")) {
            throw new AssertionError("Expected ALERT presentation on >82 dBA violation");
        }
        // SESSION_CAP_REACHED must disable Resume VR
        VrCopilotCardModel.TelemetrySnapshot capped = new VrCopilotCardModel.TelemetrySnapshot(
                1800, 30, 70.0, 82.0, true, "SESSION_CAP_REACHED", 0);
        VrCopilotCardModel.CardPresentation capPres = VrCopilotCardModel.buildPresentation(
                vrPeer, capped, true, "", true);
        if (capPres == null || capPres.primaryCtaEnabled || !"Session Cap Reached".equals(capPres.primaryCtaLabel)) {
            throw new AssertionError("SESSION_CAP_REACHED must disable primary Resume CTA");
        }
        // Mobile companion without owner signing lease uses Phase 0 Refresh VR Status + disabled mutations
        VrCopilotCardModel.CardPresentation mobilePres = VrCopilotCardModel.buildPresentation(
                vrPeer, telem, true, "", false);
        if (mobilePres == null || !mobilePres.visible || !"Refresh VR Status".equals(mobilePres.primaryCtaLabel)
                || !VrCopilotCardModel.CMD_STATUS.equals(mobilePres.primaryCommand)
                || !mobilePres.primaryCtaEnabled || mobilePres.secondaryCtaEnabled) {
            throw new AssertionError("Mobile read-only presentation contract mismatch");
        }
        VrCopilotCardModel.CardPresentation dismissed = VrCopilotCardModel.buildPresentation(
                vrPeer, telem, true, vrPeer.normalizedDeviceId(), false);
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
            "VrCopilotCardModel.CLOSE_BUTTON_MIN_DP",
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
