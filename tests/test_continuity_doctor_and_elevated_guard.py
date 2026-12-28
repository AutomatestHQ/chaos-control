#!/usr/bin/env python3
"""Unit and regression tests for continuity_doctor_and_elevated_guard.py (NKL-CTL-E1)."""
from __future__ import annotations

import unittest

from core import continuity_doctor_and_elevated_guard as MOD
from core.version import APP_VERSION, APP_VERSION_CODE


class TestContinuityDoctorAndElevatedGuard(unittest.TestCase):
    def test_single_approval_lease_and_fail_closed_actions(self) -> None:
        self.assertEqual(MOD.APP_VERSION, APP_VERSION)
        self.assertEqual(MOD.VERSION_CODE, APP_VERSION_CODE)
        self.assertEqual(MOD.APP_VERSION, "4.0.3")
        self.assertEqual(MOD.VERSION_CODE, 38)
        self.assertEqual(MOD.MAX_APPROVALS, 1)
        self.assertEqual(MOD.MID_RUN_APPROVALS_ALLOWED, 0)
        self.assertEqual(MOD.POST_RUN_APPROVALS_ALLOWED, 0)

        for bad_approvals in (0, -1, 2, True):
            with self.subTest(bad_approvals=bad_approvals):
                with self.assertRaises(ValueError):
                    MOD.ContinuitySessionLease("lease-bad", approvals_consumed=bad_approvals)  # type: ignore[arg-type]

        with self.assertRaises(ValueError):
            MOD.ContinuitySessionLease("lease-bad-peers", paired_peers="workstation")  # type: ignore[arg-type]

        # Mutable set input is snapshotted into immutable frozenset; dataclass is frozen
        mutable_peers = {"workstation"}
        snap_lease = MOD.ContinuitySessionLease(lease_id="lease-snap", paired_peers=mutable_peers)  # type: ignore[arg-type]
        mutable_peers.add("evil")
        self.assertEqual(
            snap_lease.authorize_action("virtual_display", peer_id="evil"),
            (False, "UNPAIRED_VIRTUAL_DISPLAY_DENIED"),
        )
        with self.assertRaises(Exception):
            snap_lease.remote_files_over_relay_allowed = True  # type: ignore[misc]

        lease = MOD.ContinuitySessionLease(
            lease_id="lease-ok",
            approvals_consumed=1,
            remote_files_over_relay_allowed=False,
            paired_peers=frozenset({"workstation", "pixel9"}),
        )
        self.assertEqual(lease.request_additional_approval(), (False, "MID_RUN_APPROVAL_FORBIDDEN"))
        self.assertEqual(
            lease.authorize_action("localsend_write", peer_id="stranger", port=53317, authenticated=False),
            (False, "UNPAIRED_LOCALSEND_AUTOWRITE_FORBIDDEN"),
        )
        self.assertEqual(
            lease.authorize_action("localsend_write", peer_id="stranger", port=53317, authenticated=True),
            (False, "UNPAIRED_LOCALSEND_AUTOWRITE_FORBIDDEN"),
        )
        self.assertEqual(
            lease.authorize_action("localsend_write", peer_id="workstation", connection_path="relay", port=53317),
            (False, "LOCALSEND_PATH_FORBIDDEN"),
        )
        self.assertEqual(
            lease.authorize_action("localsend_write", peer_id="workstation", port=-1),
            (False, "INVALID_PORT"),
        )
        self.assertEqual(
            lease.authorize_action("localsend_write", peer_id="workstation", port=53317),
            (True, "LOCALSEND_WRITE_ALLOWED"),
        )
        # port=53317 must NOT short-circuit authorization for other actions
        self.assertEqual(
            lease.authorize_action("storage_access", peer_id="workstation", connection_path="relay", port=53317),
            (False, "STORAGE_OVER_RELAY_DENIED"),
        )
        self.assertEqual(
            lease.authorize_action("arbitrary_shell", peer_id="workstation", port=53317),
            (False, "UNKNOWN_CONTINUITY_ACTION_DENIED"),
        )
        self.assertEqual(
            lease.authorize_action("handoff", peer_id="workstation", handoff_scheme="javascript", port=53317),
            (False, "HANDOFF_SCHEME_BLOCKED"),
        )
        self.assertEqual(
            lease.authorize_action("handoff", peer_id="stranger", handoff_scheme="https"),
            (False, "UNPAIRED_HANDOFF_DENIED"),
        )
        self.assertEqual(
            lease.authorize_action("handoff", media_timestamp_s=10**400),
            (False, "INVALID_MEDIA_TIMESTAMP"),
        )
        self.assertEqual(
            lease.authorize_action("storage_access", peer_id="workstation", connection_path="relay"),
            (False, "STORAGE_OVER_RELAY_DENIED"),
        )
        self.assertEqual(
            lease.authorize_action("storage_access", peer_id="workstation", connection_path="derp"),
            (False, "STORAGE_OVER_RELAY_DENIED"),
        )
        self.assertEqual(
            lease.authorize_action("handoff", handoff_scheme="https"),
            (True, "HANDOFF_SCHEME_ALLOWED"),
        )
        self.assertEqual(
            lease.authorize_action("handoff", handoff_scheme="javascript", media_timestamp_s=12.0),
            (False, "HANDOFF_SCHEME_BLOCKED"),
        )
        self.assertEqual(
            lease.authorize_action("handoff", media_timestamp_s=42.5),
            (True, "HANDOFF_MEDIA_TIMESTAMP_ALLOWED"),
        )
        self.assertEqual(
            lease.authorize_action("handoff", media_timestamp_s=float("nan")),
            (False, "INVALID_MEDIA_TIMESTAMP"),
        )
        self.assertEqual(
            lease.authorize_action("virtual_display", peer_id="workstation"),
            (True, "VIRTUAL_DISPLAY_ALLOWED"),
        )
        self.assertEqual(
            lease.authorize_action("virtual_display", peer_id="workstation", authenticated=False),
            (False, "UNPAIRED_VIRTUAL_DISPLAY_DENIED"),
        )
        self.assertEqual(
            lease.authorize_action("telemetry_ping"),
            (False, "TELEMETRY_PING_FORBIDDEN"),
        )
        self.assertEqual(
            lease.authorize_action("unsigned_updater"),
            (False, "UNSIGNED_UPDATER_FORBIDDEN"),
        )
        self.assertEqual(
            lease.authorize_action("arbitrary_shell"),
            (False, "UNKNOWN_CONTINUITY_ACTION_DENIED"),
        )

        # Empty paired_peers fails closed even when authenticated=True
        empty_lease = MOD.ContinuitySessionLease(lease_id="lease-empty", paired_peers=frozenset())
        self.assertEqual(
            empty_lease.authorize_action("localsend_write", peer_id="workstation", authenticated=True),
            (False, "UNPAIRED_LOCALSEND_AUTOWRITE_FORBIDDEN"),
        )
        self.assertEqual(
            empty_lease.authorize_action("virtual_display", peer_id="workstation", authenticated=True),
            (False, "UNPAIRED_VIRTUAL_DISPLAY_DENIED"),
        )

    def test_elevated_helper_lifecycle_leak_hyperos4_and_unicode_token(self) -> None:
        leaked = MOD.audit_elevated_helper_lifecycle(
            helper_pids=[101, 202, 303],
            uid=2000,
            bind_host="127.0.0.1",
            provided_token="tok-abc",
            expected_token="tok-abc",
            usb_window_idle_s=65.0,
            hyperos_major=4,
            target_display_id=0,
            virtual_display_id=7,
        )
        self.assertFalse(leaked.ok)
        self.assertEqual(leaked.stale_pids_to_reap, (101, 202))
        self.assertEqual(leaked.active_pid, 303)
        self.assertIn("UID2000_HELPER_PROCESS_LEAK_DETECTED", leaked.violations)
        self.assertIn("USB_APP_WINDOW_DROP_RISK_60S", leaked.violations)
        self.assertIn("HYPEROS4_VIRTUAL_DISPLAY_ID_MISMATCH", leaked.violations)

        clean = MOD.audit_elevated_helper_lifecycle(
            helper_pids=[303],
            uid=2000,
            bind_host="::1",
            provided_token="tok-abc",
            expected_token="tok-abc",
            usb_window_idle_s=10.0,
            hyperos_major=4,
            target_display_id=7,
            virtual_display_id=7,
        )
        self.assertTrue(clean.ok)
        self.assertTrue(clean.loopback_token_verified)

        # Non-ASCII token does not raise TypeError in hmac.compare_digest
        bad_tok = MOD.audit_elevated_helper_lifecycle(
            helper_pids=[303],
            uid=2000,
            bind_host="127.0.0.1",
            provided_token="tok-\u00e9",
            expected_token="tok-abc",
        )
        self.assertFalse(bad_tok.ok)
        self.assertIn("HELPER_LOOPBACK_HMAC_TOKEN_INVALID", bad_tok.violations)

        # Lone surrogate token and huge int usb_window_idle_s fail closed without crashing
        crash_safe = MOD.audit_elevated_helper_lifecycle(
            helper_pids=[303],
            uid=2000,
            bind_host="127.0.0.1",
            provided_token="\ud800",
            expected_token="tok-abc",
            usb_window_idle_s=10**400,
        )
        self.assertFalse(crash_safe.ok)
        self.assertIn("HELPER_LOOPBACK_HMAC_TOKEN_INVALID", crash_safe.violations)
        self.assertIn("INVALID_USB_IDLE_DURATION", crash_safe.violations)

        ws_tok = MOD.audit_elevated_helper_lifecycle(
            helper_pids=[303],
            uid=2000,
            bind_host="0.0.0.0",
            provided_token="   ",
            expected_token="   ",
        )
        self.assertFalse(ws_tok.ok)
        self.assertIn("HELPER_LOOPBACK_HMAC_TOKEN_INVALID", ws_tok.violations)
        self.assertIn("HELPER_MUST_BIND_LOOPBACK_ONLY", ws_tok.violations)

        bad_inputs = MOD.audit_elevated_helper_lifecycle(
            helper_pids=[-1, True],  # type: ignore[list-item]
            uid=True,  # type: ignore[arg-type]
            bind_host="0.0.0.0",
            provided_token="tok-abc",
            expected_token="tok-abc",
            usb_window_idle_s=float("nan"),
            hyperos_major=4,
            target_display_id=-1,
            virtual_display_id=7,
        )
        self.assertFalse(bad_inputs.ok)
        self.assertIn("INVALID_HELPER_PID", bad_inputs.violations)
        self.assertIn("UNEXPECTED_HELPER_UID", bad_inputs.violations)
        self.assertIn("HELPER_MUST_BIND_LOOPBACK_ONLY", bad_inputs.violations)
        self.assertIn("INVALID_USB_IDLE_DURATION", bad_inputs.violations)
        self.assertIn("HYPEROS4_VIRTUAL_DISPLAY_ID_MISMATCH", bad_inputs.violations)

    def test_clipboard_firewall_blocks_sensitive_and_unicode_grouped_otps(self) -> None:
        sens = MOD.scrub_continuity_clipboard("hunter2", extra_is_sensitive=True)
        self.assertFalse(sens.allow_sync)
        self.assertFalse(sens.persist_in_history)
        self.assertEqual(sens.reason_code, "SENSITIVE_CLIPBOARD_SYNC_BLOCKED")

        excl = MOD.scrub_continuity_clipboard("secret", exclude_from_monitor_processing=True)
        self.assertFalse(excl.allow_sync)
        self.assertEqual(excl.reason_code, "SENSITIVE_CLIPBOARD_SYNC_BLOCKED")

        for otp_text in (
            "  482910  ",
            "482-910",
            "482 910",
            "1 2 3 4 5 6",
            "1 23 456",
            "12345 6",
            "123 45678",
            "482\n910",
            "482\r\n910",
            "482\x0b910",
            "482\x0c910",
            "482\u1680910",
            "482\u1806910",
            "482\u2013910",
            "482\u2011910",
            "482\u2212910",
            "482\t910",
            "4\u034f82910",
            "4\u180e82910",
            "4\ufe0f82910",
            "G-482910",
            "G-482-910",
            "G 482910",
            "OTP: 482910",
            "4\u200b82910",
            "\u0664\u0668\u0662\u0669\u0661\u0660",
            "\uff14\uff18\uff12\uff19\uff11\uff10",
        ):
            with self.subTest(otp_text=otp_text):
                otp = MOD.scrub_continuity_clipboard(otp_text)
                self.assertFalse(otp.allow_sync)
                self.assertFalse(otp.persist_in_history)
                self.assertEqual(otp.reason_code, "OTP_HISTORY_PERSISTENCE_FORBIDDEN")

        for bad_clip in (("\ud800", False), ("ok", 0), ("ok", "")):
            with self.subTest(bad_clip=bad_clip):
                res = MOD.scrub_continuity_clipboard(bad_clip[0], extra_is_sensitive=bad_clip[1])  # type: ignore[arg-type]
                self.assertFalse(res.allow_sync)
                self.assertEqual(res.reason_code, "SENSITIVE_CLIPBOARD_SYNC_BLOCKED")

        ok = MOD.scrub_continuity_clipboard("hello continuity")
        self.assertTrue(ok.allow_sync)
        self.assertTrue(ok.persist_in_history)

    def test_keystore_posture_linux_modes_strongbox_and_unknown_platform(self) -> None:
        unsealed = MOD.audit_identity_keystore_posture("linux", linux_key_sealed=False, linux_file_mode_octal="0600")
        self.assertFalse(unsealed.ok)
        self.assertIn("UNSEALED_LINUX_IDENTITY_KEY_FORBIDDEN", unsealed.violations)

        world_readable = MOD.audit_identity_keystore_posture("linux", linux_key_sealed=True, linux_file_mode_octal="0644")
        self.assertFalse(world_readable.ok)
        self.assertIn("INSECURE_LINUX_KEY_FILE_MODE", world_readable.violations)

        for bad_mode in ("0000", "0700"):
            with self.subTest(bad_mode=bad_mode):
                verdict = MOD.audit_identity_keystore_posture("linux", linux_key_sealed=True, linux_file_mode_octal=bad_mode)
                self.assertFalse(verdict.ok)
                self.assertIn("INSECURE_LINUX_KEY_FILE_MODE", verdict.violations)

        sb_fallback = MOD.audit_identity_keystore_posture("android", strongbox_error_code=-30)
        self.assertTrue(sb_fallback.ok)
        self.assertEqual(sb_fallback.effective_backend, "android_keystore_software_fallback")

        sb_err = MOD.audit_identity_keystore_posture("android", strongbox_error_code=-42)
        self.assertFalse(sb_err.ok)
        self.assertIn("STRONGBOX_KEYSTORE_ERROR", sb_err.violations)

        unknown_plat = MOD.audit_identity_keystore_posture("freebsd")
        self.assertFalse(unknown_plat.ok)
        self.assertIn("UNSUPPORTED_KEYSTORE_PLATFORM", unknown_plat.violations)

        unsealed_win = MOD.audit_identity_keystore_posture("windows", desktop_key_sealed=False)
        self.assertFalse(unsealed_win.ok)
        self.assertIn("UNSEALED_DESKTOP_IDENTITY_KEY_FORBIDDEN", unsealed_win.violations)

    def test_connection_doctor_classifies_all_blockers_and_rejects_string_false(self) -> None:
        diag = MOD.diagnose_connection_blockers(
            {
                "windows_firewall_profile": "Public",
                "udp_addr_in_use_10048": True,
                "ap_isolation_detected": True,
                "tailscale_state": "derp_only",
                "android_restricted_settings": True,
                "oem_battery_killer_active": True,
                "play_protect_efp_blocked": True,
            }
        )
        codes = {item["code"] for item in diag["blockers"]}
        self.assertEqual(
            codes,
            {
                "WINDOWS_PUBLIC_FIREWALL_BLOCK",
                "UDP_REBIND_ADDR_IN_USE_10048",
                "WIFI_AP_ISOLATION_ACTIVE",
                "TAILSCALE_NOT_DIRECT",
                "ANDROID_13_RESTRICTED_SETTINGS",
                "OEM_BATTERY_KILLER_ACTIVE",
                "PLAY_PROTECT_EFP_SIDELOAD_BLOCK",
            },
        )
        clean = MOD.diagnose_connection_blockers(
            {
                "windows_firewall_profile": "Private",
                "udp_addr_in_use_10048": "false",
                "tailscale_state": "direct",
            }
        )
        self.assertEqual(clean["blockers"], [])

        for sig in (
            {"windows_firewall_profile": "Public, Private", "tailscale_state": "derp"},
            {"windows_firewall_profile": "Public; Private", "tailscale_state": "DERP-only"},
            {"windows_firewall_profile": ["Public"], "tailscale_state": ["relay"]},
        ):
            with self.subTest(sig=sig):
                multi = MOD.diagnose_connection_blockers(sig)
                self.assertEqual(
                    {b["code"] for b in multi["blockers"]},
                    {"WINDOWS_PUBLIC_FIREWALL_BLOCK", "TAILSCALE_NOT_DIRECT"},
                )

    def test_non_loopback_helper_rejected(self) -> None:
        res = MOD.audit_elevated_helper_lifecycle(
            helper_pids=[404],
            uid=2000,
            bind_host="0.0.0.0",
            provided_token="tok-abc",
            expected_token="tok-abc",
        )
        self.assertFalse(res.ok)
        self.assertFalse(res.loopback_token_verified)
        self.assertIn("HELPER_MUST_BIND_LOOPBACK_ONLY", res.violations)


if __name__ == "__main__":
    unittest.main()
