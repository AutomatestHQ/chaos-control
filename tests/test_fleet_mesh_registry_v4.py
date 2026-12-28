#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Unit tests for `[CC-FLEET-E1]` N-Device Zero-Trust Fleet Mesh Registry v4 & 4-Layer Admission."""
from __future__ import annotations

import base64
import hashlib
import unittest

from core.fleet_mesh_registry_v4 import (
    DualSpkiPinSet,
    FleetAdmissionError,
    FleetEnrollmentLease,
    FleetMeshRegistryV4,
    FleetPeerRecord,
    RELAY_V2_E2EE_ALG,
    derive_oidc_sub_digest,
    verify_pkce_s256,
    verify_same_owner_oidc_lock,
)

# Synthetic deterministic test anchors (zero real PII or device fingerprints).
SALT_HEX = "a1" * 32
OWNER_HASH = "09" * 32
WORKSTATION_SPKI = "11" * 32
PHONE_SPKI = "22" * 32
MAC_SPKI = "33" * 32
ANDROID_2_SPKI = "44" * 32
WIN_SPKI = "55" * 32
VALID_CT_B64 = base64.b64encode(b"synthetic-e2ee-ciphertext-payload-32b!").decode("ascii")
EXP_MS = 4_102_444_800_000
NOW_MS = 1_760_000_000_000


class FleetMeshRegistryV4Tests(unittest.TestCase):
    def setUp(self) -> None:
        self.owner_sub = "synthetic-owner-oidc-sub-0001"
        self.owner_digest = derive_oidc_sub_digest(self.owner_sub, SALT_HEX)

    def _lease(self, lease_id: str, approver: str, target: str, spki: str, *, expires: int = EXP_MS) -> FleetEnrollmentLease:
        return FleetEnrollmentLease(
            lease_id=lease_id,
            approver_device_id=approver,
            target_device_id=target,
            target_spki_sha256=spki,
            expires_at_ms=expires,
        )

    def _build_5_device_fleet(self) -> FleetMeshRegistryV4:
        v3 = {
            "owner_hash": OWNER_HASH,
            "slots": {
                "desktop": {"nickname": "workstation", "platform": "linux", "spki_sha256": WORKSTATION_SPKI, "capabilities": ["agent"]},
                "mobile": {"nickname": "phone", "platform": "android", "spki_sha256": PHONE_SPKI, "capabilities": ["shizuku"]},
            },
        }
        mesh = FleetMeshRegistryV4.migrate_from_v3_two_slot(v3, owner_sub_digest_hex=self.owner_digest)
        approver = f"dev-linux-{WORKSTATION_SPKI[:12]}"
        for idx, (nick, plat, ff, att, spki) in enumerate(
            [
                ("macbook", "macos", "desktop", "macos_secure_enclave", MAC_SPKI),
                ("tablet", "android", "tablet", "android_tee_fallback", ANDROID_2_SPKI),
                ("winbox", "windows", "desktop", "windows_tpm2_cng_dpapi", WIN_SPKI),
            ],
            start=3,
        ):
            did = f"dev-{plat}-{spki[:12]}"
            mesh.enroll_peer(
                FleetPeerRecord(
                    device_id=did,
                    nickname=nick,
                    platform=plat,
                    form_factor=ff,
                    attestation_tier=att,
                    key_storage_mode="hardware_keystore_sealed",
                    oidc_sub_digest_hex=self.owner_digest,
                    spki_pins=DualSpkiPinSet(current_sha256=spki),
                ),
                lease=self._lease(f"lease-{idx}", approver, did, spki),
                next_manifest_version=idx,
                now_ms=NOW_MS,
            )
        return mesh

    def test_scales_beyond_two_slots_and_blocks_personal_nick_and_newline_bypass(self) -> None:
        mesh = self._build_5_device_fleet()
        self.assertEqual(mesh.peer_count, 5)
        self.assertEqual(mesh.resolve_target(legacy_target_slot="desktop").nickname, "workstation")
        self.assertEqual(mesh.resolve_target(legacy_target_slot="mobile").nickname, "phone")
        self.assertEqual(mesh.resolve_target(target_nickname="macbook").platform, "macos")
        self.assertEqual(mesh.resolve_target(target_nickname="tablet").attestation_tier, "android_tee_fallback")
        self.assertEqual(mesh.resolve_target(target_nickname="winbox").platform, "windows")
        with self.assertRaises(FleetAdmissionError) as ctx:
            mesh.resolve_target(target_nickname="s" + "25")
        self.assertEqual(ctx.exception.code, "ERR_FORBIDDEN_PERSONAL_DEVICE_NICKNAME")

        approver = f"dev-linux-{WORKSTATION_SPKI[:12]}"
        bad_spki = "77" * 32
        did = f"dev-linux-{bad_spki[:12]}"
        with self.assertRaises(FleetAdmissionError) as nl_nick:
            mesh.enroll_peer(
                FleetPeerRecord(
                    device_id=did,
                    nickname="phone\n",
                    platform="linux",
                    form_factor="desktop",
                    attestation_tier="linux_tpm2_keyring",
                    key_storage_mode="os_keyring_sealed",
                    oidc_sub_digest_hex=self.owner_digest,
                    spki_pins=DualSpkiPinSet(current_sha256=bad_spki),
                ),
                lease=self._lease("lease-nl", approver, did, bad_spki),
                next_manifest_version=6,
            )
        self.assertEqual(nl_nick.exception.code, "ERR_INVALID_NICKNAME")

        with self.assertRaises(FleetAdmissionError) as nl_pin:
            DualSpkiPinSet(current_sha256=bad_spki + "\n")
        self.assertEqual(nl_pin.exception.code, "ERR_INVALID_SPKI_PIN")

        with self.assertRaises(FleetAdmissionError) as dup_pin:
            DualSpkiPinSet(current_sha256=bad_spki, next_sha256=bad_spki)
        self.assertEqual(dup_pin.exception.code, "ERR_DUPLICATE_SPKI_PIN")

    def test_v3_migration_preserves_revoked_spkis_and_handles_macos_and_ios(self) -> None:
        revoked_pin = "88" * 32
        v3 = {
            "owner_hash": OWNER_HASH,
            "revoked_spkis": [revoked_pin],
            "slots": {
                "desktop": {"nickname": "imac", "platform": "macos", "spki_sha256": MAC_SPKI, "capabilities": ["agent"]},
                "mobile": {"nickname": "ipad", "platform": "ios", "spki_sha256": PHONE_SPKI, "capabilities": ["wda"]},
            },
        }
        mesh = FleetMeshRegistryV4.migrate_from_v3_two_slot(v3, owner_sub_digest_hex=self.owner_digest)
        self.assertEqual(mesh.resolve_target(target_nickname="imac").attestation_tier, "macos_secure_enclave")
        self.assertEqual(mesh.resolve_target(target_nickname="ipad").platform, "ios")
        approver = f"dev-macos-{MAC_SPKI[:12]}"
        rev_id = f"dev-linux-{revoked_pin[:12]}"
        with self.assertRaises(FleetAdmissionError) as rev_err:
            mesh.enroll_peer(
                FleetPeerRecord(
                    device_id=rev_id,
                    nickname="old-box",
                    platform="linux",
                    form_factor="desktop",
                    attestation_tier="linux_tpm2_keyring",
                    key_storage_mode="os_keyring_sealed",
                    oidc_sub_digest_hex=self.owner_digest,
                    spki_pins=DualSpkiPinSet(current_sha256=revoked_pin),
                ),
                lease=self._lease("lease-rev", approver, rev_id, revoked_pin),
                next_manifest_version=3,
            )
        self.assertEqual(rev_err.exception.code, "ERR_REVOKED_SPKI_PIN")

        with self.assertRaises(FleetAdmissionError) as bad_caps:
            FleetMeshRegistryV4.migrate_from_v3_two_slot(
                {
                    "owner_hash": OWNER_HASH,
                    "slots": {"desktop": {"nickname": "pc", "platform": "linux", "spki_sha256": WORKSTATION_SPKI, "capabilities": "agent"}},
                },
                owner_sub_digest_hex=self.owner_digest,
            )
        self.assertEqual(bad_caps.exception.code, "ERR_INVALID_V3_REGISTRY")

    def test_gate1_oidc_lock_and_pkce_s256_verification(self) -> None:
        verifier = "v" * 48
        challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode("ascii")).digest()).rstrip(b"=").decode("ascii")
        self.assertTrue(verify_pkce_s256(verifier, challenge))
        self.assertTrue(
            verify_same_owner_oidc_lock(
                candidate_oidc_sub=self.owner_sub,
                owner_sub_digest_hex=self.owner_digest,
                owner_salt_hex=SALT_HEX,
                pkce_code_verifier=verifier,
                pkce_code_challenge=challenge,
            )
        )
        with self.assertRaises(FleetAdmissionError) as bad_pkce:
            verify_pkce_s256(verifier, "wrong-challenge")
        self.assertEqual(bad_pkce.exception.code, "ERR_PKCE_S256_MISMATCH")

        with self.assertRaises(FleetAdmissionError) as bad_pair:
            verify_same_owner_oidc_lock(
                candidate_oidc_sub=self.owner_sub,
                owner_sub_digest_hex=self.owner_digest,
                owner_salt_hex=SALT_HEX,
                pkce_code_verifier=verifier,
            )
        self.assertEqual(bad_pair.exception.code, "ERR_INCOMPLETE_PKCE_PAIR")

        with self.assertRaises(FleetAdmissionError) as bad_acct:
            verify_same_owner_oidc_lock(
                candidate_oidc_sub="synthetic-foreign-sub-9999",
                owner_sub_digest_hex=self.owner_digest,
                owner_salt_hex=SALT_HEX,
            )
        self.assertEqual(bad_acct.exception.code, "ERR_OIDC_OWNER_MISMATCH")

        with self.assertRaises(FleetAdmissionError) as bad_wv:
            verify_same_owner_oidc_lock(
                candidate_oidc_sub=self.owner_sub,
                owner_sub_digest_hex=self.owner_digest,
                owner_salt_hex=SALT_HEX,
                used_system_browser_pkce_s256=False,
            )
        self.assertEqual(bad_wv.exception.code, "ERR_EMBEDDED_WEBVIEW_FORBIDDEN")

    def test_gate2_and_gate3_reject_unsealed_modes_binding_replay_expiry_and_rollback(self) -> None:
        mesh = self._build_5_device_fleet()
        approver = f"dev-linux-{WORKSTATION_SPKI[:12]}"
        extra_spki = "bb" * 32
        extra_id = f"dev-linux-{extra_spki[:12]}"

        bad_linux = FleetPeerRecord(
            device_id=f"dev-linux-{'aa' * 6}",
            nickname="nas-box",
            platform="linux",
            form_factor="desktop",
            attestation_tier="linux_tpm2_keyring",
            key_storage_mode="unsealed_0600_raw",
            oidc_sub_digest_hex=self.owner_digest,
            spki_pins=DualSpkiPinSet(current_sha256="aa" * 32),
        )
        with self.assertRaises(FleetAdmissionError) as unsealed:
            mesh.enroll_peer(
                bad_linux,
                lease=self._lease("l6", approver, bad_linux.device_id, "aa" * 32),
                next_manifest_version=6,
            )
        self.assertEqual(unsealed.exception.code, "ERR_UNSEALED_KEY_AT_REST")

        valid_extra = FleetPeerRecord(
            device_id=extra_id,
            nickname="studio-rig",
            platform="linux",
            form_factor="desktop",
            attestation_tier="linux_tpm2_keyring",
            key_storage_mode="os_keyring_sealed",
            oidc_sub_digest_hex=self.owner_digest,
            spki_pins=DualSpkiPinSet(current_sha256=extra_spki),
        )
        with self.assertRaises(FleetAdmissionError) as no_lease:
            mesh.enroll_peer(valid_extra, lease=None, next_manifest_version=6)
        self.assertEqual(no_lease.exception.code, "ERR_UNLEASED_ENROLLMENT")

        with self.assertRaises(FleetAdmissionError) as replay_lease:
            mesh.enroll_peer(
                valid_extra,
                lease=self._lease("lease-3", approver, extra_id, extra_spki),
                next_manifest_version=6,
            )
        self.assertEqual(replay_lease.exception.code, "ERR_ENROLLMENT_LEASE_REPLAYED")

        with self.assertRaises(FleetAdmissionError) as wrong_target:
            mesh.enroll_peer(
                valid_extra,
                lease=self._lease("l6-bind", approver, f"dev-linux-{'aa' * 6}", extra_spki),
                next_manifest_version=6,
            )
        self.assertEqual(wrong_target.exception.code, "ERR_ENROLLMENT_LEASE_BINDING")

        with self.assertRaises(FleetAdmissionError) as expired:
            mesh.enroll_peer(
                valid_extra,
                lease=self._lease("l6-exp", approver, extra_id, extra_spki, expires=NOW_MS - 1),
                next_manifest_version=6,
                now_ms=NOW_MS,
            )
        self.assertEqual(expired.exception.code, "ERR_ENROLLMENT_LEASE_EXPIRED")

        with self.assertRaises(FleetAdmissionError) as rollback:
            mesh.enroll_peer(
                valid_extra,
                lease=self._lease("l6", approver, extra_id, extra_spki),
                next_manifest_version=5,
            )
        self.assertEqual(rollback.exception.code, "ERR_MANIFEST_ROLLBACK_DETECTED")

    def test_gate4a_mtls13_dual_pin_rotation_revocation_and_ca_chain_rejection(self) -> None:
        mesh = self._build_5_device_fleet()
        approver = f"dev-linux-{WORKSTATION_SPKI[:12]}"
        mac_id = f"dev-macos-{MAC_SPKI[:12]}"
        phone_id = f"dev-android-{PHONE_SPKI[:12]}"
        next_pin = "cc" * 32
        future_pin = "dd" * 32

        staged = FleetPeerRecord(
            device_id=mac_id,
            nickname="macbook",
            platform="macos",
            form_factor="desktop",
            attestation_tier="macos_secure_enclave",
            key_storage_mode="hardware_keystore_sealed",
            oidc_sub_digest_hex=self.owner_digest,
            spki_pins=DualSpkiPinSet(current_sha256=MAC_SPKI, next_sha256=next_pin),
        )
        mesh.enroll_peer(staged, lease=self._lease("rot-1", approver, mac_id, MAC_SPKI), next_manifest_version=6)
        ok = mesh.verify_mtls_direct_handshake(
            src_device_id=phone_id,
            dst_device_id=mac_id,
            src_presented_spki_sha256=PHONE_SPKI,
            dst_presented_spki_sha256=next_pin,
            tls_version="TLSv1.3",
            cert_chain_length=1,
            is_ca_cert=False,
        )
        self.assertEqual(ok["status"], "ADMITTED_MTLS_DIRECT")

        promoted = FleetPeerRecord(
            device_id=mac_id,
            nickname="macbook",
            platform="macos",
            form_factor="desktop",
            attestation_tier="macos_secure_enclave",
            key_storage_mode="hardware_keystore_sealed",
            oidc_sub_digest_hex=self.owner_digest,
            spki_pins=DualSpkiPinSet(current_sha256=next_pin, next_sha256=future_pin),
        )
        mesh.enroll_peer(promoted, lease=self._lease("rot-2", approver, mac_id, next_pin), next_manifest_version=7)
        with self.assertRaises(FleetAdmissionError) as revoked_old:
            mesh.verify_mtls_direct_handshake(
                src_device_id=phone_id,
                dst_device_id=mac_id,
                src_presented_spki_sha256=PHONE_SPKI,
                dst_presented_spki_sha256=MAC_SPKI,
                tls_version="TLSv1.3",
                cert_chain_length=1,
                is_ca_cert=False,
            )
        self.assertEqual(revoked_old.exception.code, "ERR_REVOKED_SPKI_PIN")

        with self.assertRaises(FleetAdmissionError) as self_loop:
            mesh.verify_mtls_direct_handshake(
                src_device_id=phone_id,
                dst_device_id=phone_id,
                src_presented_spki_sha256=PHONE_SPKI,
                dst_presented_spki_sha256=PHONE_SPKI,
                tls_version="TLSv1.3",
                cert_chain_length=1,
                is_ca_cert=False,
            )
        self.assertEqual(self_loop.exception.code, "ERR_SELF_LOOP_HANDSHAKE")

    def test_gate4b_blind_e2ee_relay_enforces_seq_nested_leaks_and_src_pin(self) -> None:
        mesh = self._build_5_device_fleet()
        src_id = f"dev-android-{ANDROID_2_SPKI[:12]}"
        routed = mesh.route_e2ee_relay_envelope(
            {
                "owner_hash": OWNER_HASH,
                "envelope_id": "env-001",
                "seq": 1,
                "sent_at_ms": NOW_MS,
                "e2ee_alg": RELAY_V2_E2EE_ALG,
                "src_device_id": src_id,
                "src_spki_sha256": ANDROID_2_SPKI,
                "dst_nickname": "macbook",
                "ciphertext_b64": VALID_CT_B64,
            },
            now_ms=NOW_MS,
        )
        self.assertTrue(routed["routed"])
        self.assertEqual(routed["dst_device_id"], f"dev-macos-{MAC_SPKI[:12]}")

        with self.assertRaises(FleetAdmissionError) as no_id:
            mesh.route_e2ee_relay_envelope({
                "owner_hash": OWNER_HASH,
                "seq": 2,
                "e2ee_alg": RELAY_V2_E2EE_ALG,
                "src_device_id": src_id,
                "src_spki_sha256": ANDROID_2_SPKI,
                "dst_nickname": "macbook",
                "ciphertext_b64": VALID_CT_B64,
            })
        self.assertEqual(no_id.exception.code, "ERR_INVALID_ENVELOPE_ID")

        with self.assertRaises(FleetAdmissionError) as old_seq:
            mesh.route_e2ee_relay_envelope({
                "owner_hash": OWNER_HASH,
                "envelope_id": "env-002",
                "seq": 1,
                "e2ee_alg": RELAY_V2_E2EE_ALG,
                "src_device_id": src_id,
                "src_spki_sha256": ANDROID_2_SPKI,
                "dst_nickname": "macbook",
                "ciphertext_b64": VALID_CT_B64,
            })
        self.assertEqual(old_seq.exception.code, "ERR_RELAY_ENVELOPE_REPLAY")

        with self.assertRaises(FleetAdmissionError) as nested_leak:
            mesh.route_e2ee_relay_envelope({
                "owner_hash": OWNER_HASH,
                "envelope_id": "env-003",
                "seq": 2,
                "e2ee_alg": RELAY_V2_E2EE_ALG,
                "src_device_id": src_id,
                "src_spki_sha256": ANDROID_2_SPKI,
                "dst_nickname": "workstation",
                "ciphertext_b64": VALID_CT_B64,
                "meta": {"nested": [{"password": "leak"}]},
            })
        self.assertEqual(nested_leak.exception.code, "ERR_PLAINTEXT_LEAK_TO_RELAY")

        with self.assertRaises(FleetAdmissionError) as spoof_pin:
            mesh.route_e2ee_relay_envelope({
                "owner_hash": OWNER_HASH,
                "envelope_id": "env-004",
                "seq": 2,
                "e2ee_alg": RELAY_V2_E2EE_ALG,
                "src_device_id": src_id,
                "src_spki_sha256": WORKSTATION_SPKI,
                "dst_nickname": "workstation",
                "ciphertext_b64": VALID_CT_B64,
            })
        self.assertEqual(spoof_pin.exception.code, "ERR_SRC_SPKI_PIN_MISMATCH")

    def test_cross_peer_spki_uniqueness_cap_scrub_pkce_ascii_genesis_lease_and_scoping(self) -> None:
        mesh = self._build_5_device_fleet()
        approver = f"dev-linux-{WORKSTATION_SPKI[:12]}"

        # Cross-peer duplicate SPKI across distinct platforms must be rejected.
        dup_id = f"dev-windows-{MAC_SPKI[:12]}"
        with self.assertRaises(FleetAdmissionError) as dup_spki:
            mesh.enroll_peer(
                FleetPeerRecord(
                    device_id=dup_id,
                    nickname="win-clone",
                    platform="windows",
                    form_factor="desktop",
                    attestation_tier="windows_tpm2_cng_dpapi",
                    key_storage_mode="dpapi_cng_sealed",
                    oidc_sub_digest_hex=self.owner_digest,
                    spki_pins=DualSpkiPinSet(current_sha256=MAC_SPKI),
                ),
                lease=self._lease("lease-dup-spki", approver, dup_id, MAC_SPKI),
                next_manifest_version=6,
            )
        self.assertEqual(dup_spki.exception.code, "ERR_DUPLICATE_SPKI_PIN")

        # Direct enroll rejects secret-like capability names.
        sec_spki = "99" * 32
        sec_id = f"dev-linux-{sec_spki[:12]}"
        with self.assertRaises(FleetAdmissionError) as bad_cap:
            mesh.enroll_peer(
                FleetPeerRecord(
                    device_id=sec_id,
                    nickname="cap-leak",
                    platform="linux",
                    form_factor="desktop",
                    attestation_tier="linux_tpm2_keyring",
                    key_storage_mode="os_keyring_sealed",
                    oidc_sub_digest_hex=self.owner_digest,
                    spki_pins=DualSpkiPinSet(current_sha256=sec_spki),
                    capabilities=frozenset({"api_key_leak"}),
                ),
                lease=self._lease("lease-cap", approver, sec_id, sec_spki),
                next_manifest_version=6,
            )
        self.assertEqual(bad_cap.exception.code, "ERR_PLAINTEXT_LEAK_TO_RELAY")

        # Non-ASCII PKCE challenge raises typed FleetAdmissionError instead of TypeError.
        with self.assertRaises(FleetAdmissionError) as non_ascii:
            verify_pkce_s256("v" * 48, "é" * 43)
        self.assertEqual(non_ascii.exception.code, "ERR_INVALID_PKCE_CHALLENGE")

        # Conflicting selectors in resolve_target fail closed.
        with self.assertRaises(FleetAdmissionError) as ambig:
            mesh.resolve_target(target_device_id=approver, target_nickname="macbook")
        self.assertEqual(ambig.exception.code, "ERR_AMBIGUOUS_FLEET_TARGET")

        # Genesis peer validates non-None lease.
        empty_mesh = FleetMeshRegistryV4(owner_hash=OWNER_HASH, owner_sub_digest_hex=self.owner_digest)
        with self.assertRaises(FleetAdmissionError) as bad_gen_lease:
            empty_mesh.enroll_peer(
                FleetPeerRecord(
                    device_id=approver,
                    nickname="workstation",
                    platform="linux",
                    form_factor="desktop",
                    attestation_tier="linux_tpm2_keyring",
                    key_storage_mode="os_keyring_sealed",
                    oidc_sub_digest_hex=self.owner_digest,
                    spki_pins=DualSpkiPinSet(current_sha256=WORKSTATION_SPKI),
                ),
                lease="bogus",  # type: ignore[arg-type]
                next_manifest_version=1,
            )
        self.assertEqual(bad_gen_lease.exception.code, "ERR_INVALID_ENROLLMENT_LEASE")

        # Padded forbidden relay key rejected; same envelope_id allowed across distinct sources.
        src_a = f"dev-android-{ANDROID_2_SPKI[:12]}"
        src_b = f"dev-windows-{WIN_SPKI[:12]}"
        with self.assertRaises(FleetAdmissionError) as padded_leak:
            mesh.route_e2ee_relay_envelope({
                "owner_hash": OWNER_HASH,
                "envelope_id": "shared-id",
                "seq": 1,
                "e2ee_alg": RELAY_V2_E2EE_ALG,
                "src_device_id": src_a,
                "src_spki_sha256": ANDROID_2_SPKI,
                "dst_nickname": "workstation",
                "ciphertext_b64": VALID_CT_B64,
                "meta": {" password ": "leak"},
            })
        self.assertEqual(padded_leak.exception.code, "ERR_PLAINTEXT_LEAK_TO_RELAY")
        self.assertTrue(
            mesh.route_e2ee_relay_envelope({
                "owner_hash": OWNER_HASH,
                "envelope_id": "shared-id",
                "seq": 1,
                "e2ee_alg": RELAY_V2_E2EE_ALG,
                "src_device_id": src_a,
                "src_spki_sha256": ANDROID_2_SPKI,
                "dst_nickname": "workstation",
                "ciphertext_b64": VALID_CT_B64,
            })["routed"]
        )
        self.assertTrue(
            mesh.route_e2ee_relay_envelope({
                "owner_hash": OWNER_HASH,
                "envelope_id": "shared-id",
                "seq": 1,
                "e2ee_alg": RELAY_V2_E2EE_ALG,
                "src_device_id": src_b,
                "src_spki_sha256": WIN_SPKI,
                "dst_nickname": "workstation",
                "ciphertext_b64": VALID_CT_B64,
            })["routed"]
        )

    def test_device_registry_v4_integration_and_relay_mn_fleet_endpoints(self) -> None:
        import asyncio
        import importlib.util
        import json
        import tempfile
        import urllib.request
        from pathlib import Path
        from core.device_registry import DeviceRegistry, FLEET_REGISTRY_SCHEMA
        from security import chaos_crypto as cc

        with tempfile.TemporaryDirectory(prefix="cc_fleet_mn_") as td:
            sec_dir = Path(td)
            vault = cc.generate_owner_vault(sec_dir, owner_identifier="owner@example.com")
            reg = DeviceRegistry(vault, registry_path=sec_dir / "registry.json")
            _, mob_spki = cc.generate_p256_keypair()
            _, desk_spki = cc.generate_p256_keypair()
            _, ios_spki = cc.generate_p256_keypair()
            mob = reg.enroll_device(
                slot="mobile",
                nickname="phone",
                platform="android",
                device_spki_b64=base64.b64encode(mob_spki).decode("ascii"),
            )
            desk = reg.enroll_device(
                slot="desktop",
                nickname="workstation",
                platform="linux",
                device_spki_b64=base64.b64encode(desk_spki).decode("ascii"),
            )
            ios = reg.register_named_device(
                slot="mobile",
                nickname="iphone",
                platform="ios",
                device_spki_b64=base64.b64encode(ios_spki).decode("ascii"),
            )
            v4 = reg.upgrade_to_v4()
            self.assertEqual(v4["schema"], FLEET_REGISTRY_SCHEMA)
            self.assertEqual(len(v4["peers"]), 3)
            self.assertEqual(v4["slots"]["mobile"]["nickname"], "phone")
            self.assertEqual(v4["slots"]["desktop"]["nickname"], "workstation")

            conn = reg.record_connection(
                src_device_id=mob["device_id"],
                dst_device_id=desk["device_id"],
                kind="mirror",
                transport="relay_wss_e2ee",
                generation_epoch=2,
            )
            self.assertEqual(conn["kind"], "mirror")
            self.assertEqual(len(reg.list_connections()), 1)
            reloaded = DeviceRegistry(vault, registry_path=sec_dir / "registry.json")
            self.assertEqual(len(reloaded.list_peers()), 3)
            self.assertEqual(len(reloaded.list_connections()), 1)
            self.assertTrue(reloaded.close_connection(conn["connection_id"]))
            self.assertEqual(len(reloaded.list_connections()), 0)

            # P2-8: DeviceRegistry.record_connection rejects unknown peers, bad kind/transport/state, bool epoch
            with self.assertRaises(cc.ChaosSecurityError):
                reloaded.record_connection(src_device_id="unknown-a", dst_device_id=desk["device_id"])
            with self.assertRaises(cc.ChaosSecurityError):
                reloaded.record_connection(src_device_id=mob["device_id"], dst_device_id=desk["device_id"], kind="bad\nkind")
            with self.assertRaises(cc.ChaosSecurityError):
                reloaded.record_connection(src_device_id=mob["device_id"], dst_device_id=desk["device_id"], generation_epoch=True)  # type: ignore[arg-type]

            # Live relay M:N endpoints + P1-2/P1-3/P2-7 guards
            import os
            import urllib.error

            relay_path = Path(__file__).resolve().parents[1] / "relay-server" / "chaos_control_relay.py"
            spec = importlib.util.spec_from_file_location("chaos_relay_mn_test", relay_path)
            assert spec and spec.loader
            relay = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(relay)

            secret = "a" * 64
            owner_priv = vault["signing_priv_pem"]
            owner_spki_b64 = vault["owner_pub_spki_b64"]

            def _sign_proof(action: str, fields: dict, nonce: str, expires_at_ms: int) -> dict:
                canonical = {"action": action, "expires_at_ms": expires_at_ms, "nonce": nonce, **fields}
                raw = json.dumps(canonical, sort_keys=True, separators=(",", ":")).encode("utf-8")
                sig = cc.ecdsa_p256_sign(owner_priv, raw)
                return {
                    "nonce": nonce,
                    "expires_at_ms": expires_at_ms,
                    "sig_b64": base64.b64encode(sig).decode("ascii"),
                    **fields,
                }

            async def _exercise() -> None:
                old_env = os.environ.get("OWNER_ECDSA_SPKI_B64")
                os.environ["OWNER_ECDSA_SPKI_B64"] = owner_spki_b64
                state = relay.RelayState(secret, devices_state_path=sec_dir / "relay_devices.json")
                server = await asyncio.start_server(
                    lambda r, w: relay.handle_client(state, r, w), "127.0.0.1", 0
                )
                port = server.sockets[0].getsockname()[1]
                base = f"http://127.0.0.1:{port}"

                def _req_status(method: str, path: str, body: dict | None = None) -> tuple[int, dict]:
                    data = json.dumps(body).encode("utf-8") if body is not None else None
                    req = urllib.request.Request(
                        base + path,
                        data=data,
                        method=method,
                        headers={
                            "Authorization": f"Bearer {secret}",
                            "Content-Type": "application/json",
                        },
                    )
                    try:
                        with urllib.request.urlopen(req, timeout=5) as resp:
                            return resp.status, json.loads(resp.read().decode("utf-8"))
                    except urllib.error.HTTPError as he:
                        return he.code, json.loads(he.read().decode("utf-8"))

                try:
                    exp_ms = state.now_ms() + 60_000
                    mac_did = f"dev-macos-{MAC_SPKI[:12]}"
                    ipad_did = f"dev-ios-{PHONE_SPKI[:12]}"

                    # P1-3: Missing spki_sha256 rejected (400), missing lease rejected (403), personal nick rejected (400)
                    st_no_spki, r_no_spki = await asyncio.to_thread(_req_status, "POST", "/devices/pair", {"nickname": "macbook", "platform": "macos"})
                    self.assertEqual(st_no_spki, 400)
                    self.assertEqual(r_no_spki.get("error_code"), "ERR_INVALID_SPKI_PIN")

                    st_no_lease, _ = await asyncio.to_thread(
                        _req_status, "POST", "/devices/pair", {"nickname": "macbook", "platform": "macos", "spki_sha256": MAC_SPKI}
                    )
                    self.assertEqual(st_no_lease, 403)

                    st_bad_nick, _ = await asyncio.to_thread(
                        _req_status, "POST", "/devices/pair", {"nickname": "s" + "25", "platform": "android", "spki_sha256": PHONE_SPKI}
                    )
                    self.assertEqual(st_bad_nick, 400)

                    # Valid owner-signed enrollment lease pairs peer 1
                    mac_lease = _sign_proof(
                        "pair",
                        {"device_id": mac_did, "nickname": "macbook", "platform": "macos", "target_spki_sha256": MAC_SPKI},
                        "nonce-pair-mac-0001",
                        exp_ms,
                    )
                    st1, p1 = await asyncio.to_thread(
                        _req_status, "POST", "/devices/pair",
                        {"nickname": "macbook", "platform": "macos", "spki_sha256": MAC_SPKI, "enrollment_lease": mac_lease},
                    )
                    self.assertEqual(st1, 200, p1)
                    mac_id = p1["peer"]["device_id"]
                    self.assertEqual(mac_id, mac_did)

                    # Duplicate device_id without rotation_proof -> 409 Conflict
                    st_dup, r_dup = await asyncio.to_thread(
                        _req_status, "POST", "/devices/pair",
                        {"device_id": mac_id, "nickname": "macbook2", "platform": "macos", "spki_sha256": WIN_SPKI, "enrollment_lease": mac_lease},
                    )
                    self.assertEqual(st_dup, 409)
                    self.assertEqual(r_dup.get("error_code"), "ERR_DEVICE_ID_EXISTS")

                    # Valid owner-signed enrollment lease pairs peer 2
                    ipad_lease = _sign_proof(
                        "pair",
                        {"device_id": ipad_did, "nickname": "ipad", "platform": "ios", "target_spki_sha256": PHONE_SPKI},
                        "nonce-pair-ipad-0002",
                        exp_ms,
                    )
                    st2, p2 = await asyncio.to_thread(
                        _req_status, "POST", "/devices/pair",
                        {"nickname": "ipad", "platform": "ios", "spki_sha256": PHONE_SPKI, "enrollment_lease": ipad_lease},
                    )
                    self.assertEqual(st2, 200, p2)
                    ipad_id = p2["peer"]["device_id"]

                    # P2-7: device_id takes priority even when slot is also provided in heartbeat/rename/disconnect
                    st_hb, hb = await asyncio.to_thread(
                        _req_status, "POST", "/devices/heartbeat", {"device_id": ipad_id, "slot": "mobile", "transport": "lan_mtls"}
                    )
                    self.assertEqual(st_hb, 200)
                    self.assertTrue(hb["ok"] and hb["online"] and hb["device_id"] == ipad_id)

                    st_ren, ren = await asyncio.to_thread(
                        _req_status, "POST", "/devices/rename", {"device_id": ipad_id, "slot": "mobile", "new_nickname": "ipad_pro"}
                    )
                    self.assertEqual(st_ren, 200)
                    self.assertTrue(ren["ok"] and ren["nickname"] == "ipad_pro")

                    # P1-3: /devices/connections rejects unknown peers (404) & bool fps (400)
                    st_unk, _ = await asyncio.to_thread(
                        _req_status, "POST", "/devices/connections",
                        {"action": "open", "src_device_id": "dev-unknown-1", "dst_device_id": mac_id, "kind": "mirror"},
                    )
                    self.assertEqual(st_unk, 404)

                    st_bfps, _ = await asyncio.to_thread(
                        _req_status, "POST", "/devices/connections",
                        {"action": "open", "src_device_id": ipad_id, "dst_device_id": mac_id, "kind": "mirror", "fps": True},
                    )
                    self.assertEqual(st_bfps, 400)

                    st_c, c_open = await asyncio.to_thread(
                        _req_status, "POST", "/devices/connections",
                        {"action": "open", "src_device_id": ipad_id, "dst_device_id": mac_id, "kind": "mirror", "fps": 60},
                    )
                    self.assertEqual(st_c, 200, c_open)
                    self.assertEqual(len(c_open["connections"]), 1)

                    st_d, devs = await asyncio.to_thread(_req_status, "GET", "/devices")
                    self.assertEqual(st_d, 200)
                    self.assertEqual(devs["fleet"]["schema"], "chaos-fleet-registry/v4")
                    peer_ids = {p["device_id"] for p in devs["fleet"]["peers"]}
                    self.assertTrue({mac_id, ipad_id}.issubset(peer_ids))
                    self.assertEqual(len(devs["fleet"]["connections"]), 1)

                    st_disc, disc = await asyncio.to_thread(
                        _req_status, "POST", "/devices/disconnect", {"device_id": ipad_id, "slot": "mobile", "action": "disconnect"}
                    )
                    self.assertEqual(st_disc, 200)
                    self.assertTrue(disc["ok"] and disc["disconnected_by_user"])

                    # P1-3: /devices/unpair requires owner_proof (403 without; 200 with signed proof)
                    st_unp_no, _ = await asyncio.to_thread(_req_status, "POST", "/devices/unpair", {"device_id": ipad_id})
                    self.assertEqual(st_unp_no, 403)

                    unp_proof = _sign_proof("unpair", {"target_device_id": ipad_id}, "nonce-unpair-ipad-0003", exp_ms)
                    st_unp, unp = await asyncio.to_thread(
                        _req_status, "POST", "/devices/unpair", {"device_id": ipad_id, "owner_proof": unp_proof}
                    )
                    self.assertEqual(st_unp, 200, unp)
                    self.assertEqual(unp["unpaired_device_id"], ipad_id)

                    # P1-2: Multi-desktop WS concurrency (desktop B does NOT evict desktop A) & device_id collision rejection
                    import hmac as _hmac
                    import struct as _struct

                    async def _ws_client_send(w: asyncio.StreamWriter, payload: bytes) -> None:
                        mkey = b"\x11\x22\x33\x44"
                        ln = len(payload)
                        hdr = bytearray([0x81])
                        if ln < 126:
                            hdr.append(0x80 | ln)
                        elif ln < 65536:
                            hdr.append(0x80 | 126)
                            hdr.extend(_struct.pack("!H", ln))
                        else:
                            hdr.append(0x80 | 127)
                            hdr.extend(_struct.pack("!Q", ln))
                        hdr.extend(mkey)
                        masked = bytes(b ^ mkey[i % 4] for i, b in enumerate(payload))
                        w.write(bytes(hdr) + masked)
                        await w.drain()

                    desk_a_priv, desk_a_spki_der = cc.generate_p256_keypair()
                    desk_a_spki_b64 = base64.b64encode(desk_a_spki_der).decode("ascii")
                    desk_a_spki_hex = cc.spki_sha256_hex(desk_a_spki_der)
                    desk_b_priv, desk_b_spki_der = cc.generate_p256_keypair()
                    desk_b_spki_b64 = base64.b64encode(desk_b_spki_der).decode("ascii")
                    desk_b_spki_hex = cc.spki_sha256_hex(desk_b_spki_der)
                    hijack_priv, hijack_spki_der = cc.generate_p256_keypair()
                    hijack_spki_b64 = base64.b64encode(hijack_spki_der).decode("ascii")
                    hijack_spki_hex = cc.spki_sha256_hex(hijack_spki_der)

                    async def _ws_connect(
                        slot: str,
                        did: str,
                        nick: str,
                        spki_pin: str = "",
                        peer_priv_pem: bytes | None = None,
                        peer_spki_b64: str = "",
                    ) -> tuple[asyncio.StreamReader, asyncio.StreamWriter, dict]:
                        r, w = await asyncio.open_connection("127.0.0.1", port)
                        key = base64.b64encode(b"0123456789abcdef").decode("ascii")
                        req_raw = (
                            f"GET /ws?slot={slot}&nickname={nick}&device_id={did} HTTP/1.1\r\n"
                            f"Host: 127.0.0.1:{port}\r\n"
                            "Upgrade: websocket\r\nConnection: Upgrade\r\n"
                            f"Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n"
                        )
                        w.write(req_raw.encode("ascii"))
                        await w.drain()
                        hdr = await r.readuntil(b"\r\n\r\n")
                        self.assertIn(b"101 Switching Protocols", hdr)
                        _, _, ch_payload = await relay._ws_read_frame(r)
                        ch = json.loads(ch_payload.decode("utf-8"))
                        mac = _hmac.new(secret.encode("utf-8"), ch["nonce"].encode("utf-8"), hashlib.sha256).hexdigest()
                        auth_msg = {"type": "auth", "hmac": mac, "slot": slot, "nickname": nick, "platform": "linux", "device_id": did}
                        if spki_pin:
                            auth_msg["spki_sha256"] = spki_pin
                        if peer_priv_pem is not None and peer_spki_b64:
                            pop_transcript = relay._ws_peer_pop_transcript(
                                ch["nonce"], slot, did, spki_pin or cc.spki_sha256_hex(peer_spki_b64)
                            )
                            auth_msg["peer_spki_b64"] = peer_spki_b64
                            auth_msg["peer_pop_sig_b64"] = base64.b64encode(
                                cc.ecdsa_p256_sign(peer_priv_pem, pop_transcript)
                            ).decode("ascii")
                        await _ws_client_send(w, json.dumps(auth_msg).encode("utf-8"))
                        _, _, resp_payload = await relay._ws_read_frame(r)
                        return r, w, json.loads(resp_payload.decode("utf-8"))

                    rA, wA, authA = await _ws_connect(
                        "desktop", "dev-linux-aaaa11111111", "desk_a", desk_a_spki_hex, desk_a_priv, desk_a_spki_b64
                    )
                    rB, wB, authB = await _ws_connect(
                        "desktop", "dev-linux-bbbb22222222", "desk_b", desk_b_spki_hex, desk_b_priv, desk_b_spki_b64
                    )
                    try:
                        self.assertEqual(authA.get("type"), "authed")
                        self.assertEqual(authB.get("type"), "authed")
                        # Both desktop A and desktop B remain simultaneously connected!
                        self.assertIn("dev-linux-aaaa11111111", state.fleet_writers)
                        self.assertIn("dev-linux-bbbb22222222", state.fleet_writers)
                        self.assertFalse(state.fleet_writers["dev-linux-aaaa11111111"].is_closing())
                        self.assertFalse(state.fleet_writers["dev-linux-bbbb22222222"].is_closing())

                        # Hijack attempt with only public spki_sha256 (no private-key PoP) -> ERR_PEER_POP_REQUIRED
                        rNoPop, wNoPop, authNoPop = await _ws_connect(
                            "desktop", "dev-linux-aaaa11111111", "hijack_nopop", desk_a_spki_hex
                        )
                        try:
                            self.assertEqual(authNoPop.get("type"), "error")
                            self.assertEqual(authNoPop.get("error_code"), "ERR_PEER_POP_REQUIRED")
                            self.assertFalse(state.fleet_writers["dev-linux-aaaa11111111"].is_closing())
                        finally:
                            wNoPop.close()

                        # Hijack attempt on desk_a's device_id with wrong keypair PoP -> ERR_DEVICE_ID_COLLISION, desk_a stays alive
                        rH, wH, authH = await _ws_connect(
                            "desktop", "dev-linux-aaaa11111111", "hijack", hijack_spki_hex, hijack_priv, hijack_spki_b64
                        )
                        try:
                            self.assertEqual(authH.get("type"), "error")
                            self.assertEqual(authH.get("error_code"), "ERR_DEVICE_ID_COLLISION")
                            self.assertIn("dev-linux-aaaa11111111", state.fleet_writers)
                            self.assertFalse(state.fleet_writers["dev-linux-aaaa11111111"].is_closing())
                        finally:
                            wH.close()
                    finally:
                        wA.close()
                        wB.close()
                finally:
                    if old_env is None:
                        os.environ.pop("OWNER_ECDSA_SPKI_B64", None)
                    else:
                        os.environ["OWNER_ECDSA_SPKI_B64"] = old_env
                    server.close()
                    await server.wait_closed()

            asyncio.run(_exercise())


if __name__ == "__main__":
    unittest.main()
