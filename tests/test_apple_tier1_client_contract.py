#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
from __future__ import annotations

from pathlib import Path
import sys
import unittest

_ROOT = Path(__file__).resolve().parents[1]
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from core import apple_tier1_client_contract as atc  # noqa: E402


class AppleTier1ClientContractTests(unittest.TestCase):
    def test_enrolls_ios_and_macos_with_secure_enclave_and_oidc_lock(self) -> None:
        spki = "a" * 64
        sub = "b" * 64
        node = atc.enroll_apple_fleet_node(
            platform="ios",
            form_factor="mobile",
            spki_sha256_hex=spki,
            owner_sub_pbkdf2_hex=sub,
            candidate_sub_pbkdf2_hex=sub,
            pbkdf2_iterations=210_000,
            secure_enclave_backed=True,
            app_attest_verified=True,
        )
        self.assertEqual(node.device_id, "dev-ios-aaaaaaaaaaaa")
        self.assertEqual(node.attestation_tier, "secure_enclave_app_attest")
        self.assertTrue(node.promotion_120hz_enabled)
        self.assertTrue(node.paste_control_prompt_free)

        mac = atc.enroll_apple_fleet_node(
            platform="macos",
            form_factor="desktop",
            spki_sha256_hex="c" * 64,
            owner_sub_pbkdf2_hex=sub,
            candidate_sub_pbkdf2_hex=sub,
            pbkdf2_iterations=210_000,
            secure_enclave_backed=True,
            app_attest_verified=False,
        )
        self.assertEqual(mac.device_id, "dev-macos-cccccccccccc")
        self.assertEqual(mac.attestation_tier, "secure_enclave_macos")

    def test_rejects_mismatched_oidc_sub_or_missing_secure_enclave_on_device(self) -> None:
        with self.assertRaises(PermissionError):
            atc.enroll_apple_fleet_node(
                platform="ios",
                form_factor="mobile",
                spki_sha256_hex="a" * 64,
                owner_sub_pbkdf2_hex="b" * 64,
                candidate_sub_pbkdf2_hex="c" * 64,
                pbkdf2_iterations=210_000,
                secure_enclave_backed=True,
                app_attest_verified=True,
            )
        with self.assertRaises(PermissionError):
            atc.enroll_apple_fleet_node(
                platform="ios",
                form_factor="mobile",
                spki_sha256_hex="a" * 64,
                owner_sub_pbkdf2_hex="b" * 64,
                candidate_sub_pbkdf2_hex="b" * 64,
                pbkdf2_iterations=210_000,
                secure_enclave_backed=False,
                app_attest_verified=False,
                is_simulator_test_build=False,
            )
        with self.assertRaises(PermissionError):
            atc.enroll_apple_fleet_node(
                platform="ios",
                form_factor="mobile",
                spki_sha256_hex="a" * 64,
                owner_sub_pbkdf2_hex="b" * 64,
                candidate_sub_pbkdf2_hex="b" * 64,
                pbkdf2_iterations=209_999,
                secure_enclave_backed=True,
                app_attest_verified=True,
            )
        with self.assertRaises(ValueError):
            atc.enroll_apple_fleet_node(
                platform="ios",
                form_factor="mobile",
                spki_sha256_hex="a" * 64,
                owner_sub_pbkdf2_hex="b" * 64,
                candidate_sub_pbkdf2_hex="b" * 64,
                pbkdf2_iterations=210_000,
                secure_enclave_backed=True,
                app_attest_verified=True,
                promotion_info_plist_flag=False,
            )
        with self.assertRaises(ValueError):
            atc.enroll_apple_fleet_node(
                platform="macos",
                form_factor="mobile",
                spki_sha256_hex="a" * 64,
                owner_sub_pbkdf2_hex="b" * 64,
                candidate_sub_pbkdf2_hex="b" * 64,
                pbkdf2_iterations=210_000,
                secure_enclave_backed=True,
                app_attest_verified=True,
            )

    def test_allows_simulator_software_tee_only_for_ci_simulator_builds(self) -> None:
        sim = atc.enroll_apple_fleet_node(
            platform="ios",
            form_factor="mobile",
            spki_sha256_hex="d" * 64,
            owner_sub_pbkdf2_hex="e" * 64,
            candidate_sub_pbkdf2_hex="e" * 64,
            pbkdf2_iterations=210_000,
            secure_enclave_backed=False,
            app_attest_verified=False,
            is_simulator_test_build=True,
        )
        self.assertEqual(sim.attestation_tier, "simulator_software_tee")

        with self.assertRaises(PermissionError):
            atc.enroll_apple_fleet_node(
                platform="macos",
                form_factor="desktop",
                spki_sha256_hex="d" * 64,
                owner_sub_pbkdf2_hex="e" * 64,
                candidate_sub_pbkdf2_hex="e" * 64,
                pbkdf2_iterations=210_000,
                secure_enclave_backed=False,
                app_attest_verified=False,
                is_simulator_test_build=True,
            )
        with self.assertRaises(ValueError):
            atc.enroll_apple_fleet_node(
                platform="macos",
                form_factor="desktop",
                spki_sha256_hex="d" * 64,
                owner_sub_pbkdf2_hex="e" * 64,
                candidate_sub_pbkdf2_hex="e" * 64,
                pbkdf2_iterations=210_000,
                secure_enclave_backed=True,
                app_attest_verified=False,
                promotion_info_plist_flag="false",  # type: ignore[arg-type]
            )

    def test_enforces_direct_physical_touch_and_max_approvals_one(self) -> None:
        self.assertTrue(atc.verify_ios_physical_touch_approval("direct", False, 0))
        with self.assertRaises(PermissionError):
            atc.verify_ios_physical_touch_approval("indirect", False, 0)
        with self.assertRaises(PermissionError):
            atc.verify_ios_physical_touch_approval("direct", True, 0)
        with self.assertRaises(PermissionError):
            atc.verify_ios_physical_touch_approval("direct", False, 1)
        with self.assertRaises(ValueError):
            atc.verify_ios_physical_touch_approval("direct", False, -1)
        with self.assertRaises(ValueError):
            atc.verify_ios_physical_touch_approval("direct", False, True)  # type: ignore[arg-type]

    def test_validates_wkwebview_isolated_world_batch_and_teardown(self) -> None:
        res = atc.validate_ios_tier1_wkwebview_batch(
            [{"cmd": "start_bg"}, {"cmd": "deeplink"}, {"cmd": "ui.tree"}, {"cmd": "stop_bg"}]
        )
        self.assertTrue(res["teardown_stop_bg_verified"])
        self.assertEqual(res["content_world"], "WKContentWorld.defaultClient")
        with self.assertRaises(PermissionError):
            atc.validate_ios_tier1_wkwebview_batch([{"cmd": "desktop.window_list"}, {"cmd": "stop_bg"}])
        with self.assertRaises(ValueError):
            atc.validate_ios_tier1_wkwebview_batch([{"cmd": "start_bg"}, {"cmd": "ui.tree"}])
        with self.assertRaises(ValueError):
            atc.validate_ios_tier1_wkwebview_batch([{"cmd": "start_bg"}, {"cmd": "stop_bg"}, {"cmd": "stop_bg"}])


if __name__ == "__main__":
    unittest.main()
