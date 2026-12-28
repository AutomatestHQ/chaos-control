#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Unit tests for `[CC-SYNC-VAULT-E5]` Clipboard Privacy, Blind Vault Injector, Chunk Credits & Terminal Handoff."""
from __future__ import annotations

import hashlib
import unittest

from core.fleet_sync_clipboard_and_vault_plane import (
    CreditControlledChunkQueue,
    FleetSyncPlaneError,
    MAX_IN_FLIGHT_FILE_CHUNKS,
    PrivacyGuardedClipboardSync,
    build_blind_vault_inject_command,
    build_chaos_terminal_handoff_intent,
)

ANDROID_ID = "dev-android-222222222222"
LINUX_ID = "dev-linux-111111111111"
SYNTH_SPKI = "11" * 32


class FleetSyncClipboardAndVaultPlaneTests(unittest.TestCase):
    def test_clipboard_strict_flags_word_boundary_otp_and_keyed_history(self) -> None:
        with self.assertRaises(FleetSyncPlaneError):
            PrivacyGuardedClipboardSync(allow_sensitive_passwords="false")  # type: ignore[arg-type]

        clip = PrivacyGuardedClipboardSync()
        blocked_pw = clip.prepare_outbound_clip("synthetic-secret-value", is_sensitive_extra=True)
        self.assertFalse(blocked_pw["allowed"])
        self.assertEqual(blocked_pw["reason"], "SENSITIVE_PASSWORD_MANAGER_EXCLUDED")

        # Even if sensitive passwords are allowed explicitly, never persist them to history.
        clip_allow = PrivacyGuardedClipboardSync(allow_sensitive_passwords=True)
        pw_ok = clip_allow.prepare_outbound_clip("synthetic-secret-value", is_sensitive_extra=True)
        self.assertTrue(pw_ok["allowed"])
        self.assertFalse(pw_ok["persist_history"])
        self.assertIsNone(pw_ok["payload_sha256"])
        self.assertEqual(len(clip_allow.encrypted_history_digests), 0)

        otp = clip.prepare_outbound_clip("Your verification code is 482910.")
        self.assertTrue(otp["allowed"])
        self.assertTrue(otp["is_ephemeral_otp"])
        self.assertEqual(otp["extracted_otp"], "482910")
        self.assertFalse(otp["persist_history"])
        self.assertIsNone(otp["payload_sha256"])

        otp_hyphen = clip.prepare_outbound_clip("PIN: 1234-5678")
        self.assertTrue(otp_hyphen["is_ephemeral_otp"])
        self.assertEqual(otp_hyphen["extracted_otp"], "12345678")

        non_otp = clip.prepare_outbound_clip("postcode 12345")
        self.assertFalse(non_otp["is_ephemeral_otp"])
        self.assertTrue(non_otp["persist_history"])
        self.assertEqual(len(clip.encrypted_history_digests), 1)
        self.assertNotEqual(non_otp["payload_sha256"], hashlib.sha256(b"postcode 12345").hexdigest())

    def test_blind_vault_injector_enforces_origin_kind_lease_and_newline_rejection(self) -> None:
        cmd = build_blind_vault_inject_command(
            target_device_id=ANDROID_ID,
            secret_ref_id="vault:prod/example_pin",
            focused_origin="https://login.example.com:443",
            generation_epoch=3,
            session_leased=True,
            expected_kind="pin",
        )
        self.assertEqual(cmd["focused_origin"], "https://login.example.com")
        self.assertEqual(cmd["expected_kind"], "pin")
        self.assertFalse(cmd["uses_clipboard"])
        self.assertFalse(cmd["echo_plaintext_in_receipt"])
        self.assertEqual(cmd["cache_policy"], "NEVER")

        with self.assertRaises(FleetSyncPlaneError) as bad_origin:
            build_blind_vault_inject_command(
                target_device_id=ANDROID_ID,
                secret_ref_id="vault:prod/example_pin",
                focused_origin="https://user:pass@login.example.com",
                generation_epoch=3,
                session_leased=True,
            )
        self.assertEqual(bad_origin.exception.code, "ERR_INVALID_VAULT_ORIGIN")

        with self.assertRaises(FleetSyncPlaneError) as nl_ref:
            build_blind_vault_inject_command(
                target_device_id=ANDROID_ID,
                secret_ref_id="vault:prod/example_pin\n",
                focused_origin="https://login.example.com",
                generation_epoch=3,
                session_leased=True,
            )
        self.assertEqual(nl_ref.exception.code, "ERR_INVALID_VAULT_REF")

    def test_credit_controlled_chunk_queue_mandatory_digest_ack_and_nack_retry(self) -> None:
        q = CreditControlledChunkQueue(transfer_id="xfer-01", total_chunks=100)
        for i in range(MAX_IN_FLIGHT_FILE_CHUNKS):
            q.dispatch_chunk(i, b"chunk-payload")
        self.assertFalse(q.can_send_next_chunk())
        with self.assertRaises(FleetSyncPlaneError) as full:
            q.dispatch_chunk(MAX_IN_FLIGHT_FILE_CHUNKS, b"overflow")
        self.assertEqual(full.exception.code, "ERR_CREDIT_WINDOW_FULL")

        with self.assertRaises(FleetSyncPlaneError) as bad_ack:
            q.ack_chunk(0, expected_sha256="0" * 64)
        self.assertEqual(bad_ack.exception.code, "ERR_CHUNK_DIGEST_MISMATCH")

        expected = hashlib.sha256(b"chunk-payload").hexdigest()
        progress = q.ack_chunk(0, expected_sha256=expected)
        self.assertAlmostEqual(progress, 0.01)
        self.assertTrue(q.can_send_next_chunk())

        # NACK releases dropped chunk for retry without credit-window leak.
        self.assertTrue(q.nack_chunk(1))
        retried = q.dispatch_chunk(1, b"retry-payload")
        self.assertEqual(retried["chunk_index"], 1)

    def test_chaos_terminal_handoff_full_spki_epoch_and_rejects_personal_newline(self) -> None:
        h = build_chaos_terminal_handoff_intent(
            target_device_id=LINUX_ID,
            target_nickname="workstation",
            spki_sha256=SYNTH_SPKI,
            generation_epoch=4,
        )
        self.assertEqual(h["primary_package"], "io.shafthq.chaosterm.android")
        self.assertEqual(h["uri_scheme_status"], "planned_target_spec")
        self.assertEqual(h["generation_epoch"], 4)
        self.assertIn(f"spki={SYNTH_SPKI}", h["uri"])
        self.assertIn("epoch=4", h["uri"])
        self.assertTrue(h["preserves_systemd"])
        self.assertTrue(h["non_destructive_detach"])

        with self.assertRaises(FleetSyncPlaneError):
            build_chaos_terminal_handoff_intent(
                target_device_id=ANDROID_ID, target_nickname="phone\n", spki_sha256=SYNTH_SPKI, generation_epoch=4
            )
        with self.assertRaises(FleetSyncPlaneError):
            build_chaos_terminal_handoff_intent(
                target_device_id="dev-custom-111111111111", target_nickname="workstation", spki_sha256=SYNTH_SPKI, generation_epoch=4
            )

    def test_origin_double_dot_rejected_and_otp_nearest_keyword_plus_arabic_definite(self) -> None:
        with self.assertRaises(FleetSyncPlaneError) as bad_dot:
            build_blind_vault_inject_command(
                target_device_id=ANDROID_ID,
                secret_ref_id="vault:prod/example_pin",
                focused_origin="https://login.example.com..",
                generation_epoch=3,
                session_leased=True,
            )
        self.assertEqual(bad_dot.exception.code, "ERR_INVALID_VAULT_ORIGIN")

        clip = PrivacyGuardedClipboardSync()
        order_otp = clip.prepare_outbound_clip("Order 2026: enter OTP 482910")
        self.assertTrue(order_otp["is_ephemeral_otp"])
        self.assertEqual(order_otp["extracted_otp"], "482910")
        self.assertFalse(order_otp["persist_history"])

        ar_otp = clip.prepare_outbound_clip("رمز التحقق 739104")
        self.assertTrue(ar_otp["is_ephemeral_otp"])
        self.assertEqual(ar_otp["extracted_otp"], "739104")
        self.assertFalse(ar_otp["persist_history"])


if __name__ == "__main__":
    unittest.main()
