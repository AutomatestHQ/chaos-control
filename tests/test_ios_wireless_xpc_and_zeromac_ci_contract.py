#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
from __future__ import annotations

from pathlib import Path
import sys
import unittest

_ROOT = Path(__file__).resolve().parents[1]
for p in (_ROOT, _ROOT / "desktop-agent"):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

import ios_wireless_xpc_and_zeromac_ci_contract as iwx  # noqa: E402


class IosWirelessXpcAndZeroMacCiContractTests(unittest.TestCase):
    def test_linux_workstation_uses_mit_go_ios_and_blocks_gpl_pymobiledevice3(self) -> None:
        plan = iwx.build_tier2_wireless_tunnel_plan(
            host_platform="linux",
            device_udid="00008130-001A2B3C4D5E6F70",
            tunnel_tool_name="go-ios",
            local_port=8100,
        )
        self.assertEqual(plan.tunnel_provider, "go-ios.RemoteXPC")
        self.assertEqual(plan.wda_loopback_url, "http://127.0.0.1:8100")
        self.assertEqual(plan.fallback_on_roam_drop, "SKIP_AND_DEFER_TO_END_REPORT")
        self.assertEqual(
            plan.port_forward_argv,
            ("ios", "forward", "8100", "8100", "--udid=00008130-001A2B3C4D5E6F70"),
        )

        linux_custom_port = iwx.build_tier2_wireless_tunnel_plan(
            host_platform="linux",
            device_udid="00008130-001A2B3C4D5E6F70",
            tunnel_tool_name="go-ios",
            local_port=8123,
        )
        self.assertEqual(
            linux_custom_port.port_forward_argv,
            ("ios", "forward", "8123", "8100", "--udid=00008130-001A2B3C4D5E6F70"),
        )

        mac_plan = iwx.build_tier2_wireless_tunnel_plan(
            host_platform="darwin",
            device_udid="00008130-001A2B3C4D5E6F70",
            local_port=8150,
        )
        self.assertEqual(mac_plan.tunnel_provider, "macOS.remoted")
        self.assertEqual(mac_plan.wda_loopback_url, "http://127.0.0.1:8150")
        self.assertEqual(mac_plan.port_forward_argv, ())

        with self.assertRaises(PermissionError):
            iwx.build_tier2_wireless_tunnel_plan(
                host_platform="linux",
                device_udid="00008130-001A2B3C4D5E6F70",
                tunnel_tool_name="pymobiledevice3",
            )
        with self.assertRaises(PermissionError):
            iwx.build_tier2_wireless_tunnel_plan(
                host_platform="linux",
                device_udid="00008130-001A2B3C4D5E6F70",
                tunnel_tool_name="/usr/local/bin/pymobiledevice3",
            )
        with self.assertRaises(ValueError):
            iwx.build_tier2_wireless_tunnel_plan(
                host_platform="linux",
                device_udid="00008130-001A2B3C4D5E6F70",
                local_port=8200,
            )
        with self.assertRaises(ValueError):
            iwx.build_tier2_wireless_tunnel_plan(
                host_platform="darwin",
                device_udid="00008130-001A2B3C4D5E6F70",
                tunnel_tool_name="custom-wrapper",
            )
        with self.assertRaises(ValueError):
            iwx.build_tier2_wireless_tunnel_plan(
                host_platform="linux",
                device_udid="00008130-001A2B3C4D5E6F70",
                wda_runner_bundle_id="-evil.--bad",
            )

    def test_redacts_excluded_ios_password_manager_bundles(self) -> None:
        red = iwx.filter_tier2_ios_observation("com.apple.Passwords", [{"label": "secret"}])
        self.assertTrue(red["redacted"])
        self.assertEqual(red["nodes"], [])

        red_case = iwx.filter_tier2_ios_observation("COM.APPLE.PASSWORDS", [{"label": "secret"}])
        self.assertTrue(red_case["redacted"])
        self.assertEqual(red_case["nodes"], [])

        red_empty = iwx.filter_tier2_ios_observation("", [{"label": "secret"}])
        self.assertTrue(red_empty["redacted"])
        self.assertEqual(red_empty["nodes"], [])

        ok = iwx.filter_tier2_ios_observation("com.apple.Preferences", [{"label": "Wi-Fi"}])
        self.assertFalse(ok["redacted"])
        self.assertEqual(len(ok["nodes"]), 1)

        with self.assertRaises(ValueError):
            iwx.filter_tier2_ios_observation(
                "com.example.vault",
                [{"label": "secret"}],
                extra_excluded_bundles="com.example.vault",  # type: ignore[arg-type]
            )

    def test_enforces_40sha_pins_linux_gate_and_itms90186_parity(self) -> None:
        # Mirrors CT#261 MacOsDaemonParityAndGoldenVectors CalVer golden vector (4.20261227.0 <-> 400360000).
        self.assertTrue(
            iwx.validate_zeromac_ci_workflow_contract(
                action_pins={"actions/checkout": "a" * 40, "actions/upload-artifact": "b" * 40},
                needs_linux_fast_gate=True,
                macos_timeout_minutes=12,
                calver_marketing="4.20261227.0",
                calver_build_int=400_360_000,
                extension_versions={
                    "ChaosBroadcastUploadExt": ("4.20261227.0", 400_360_000),
                    "ChaosLiveActivityExt": ("4.20261227.0", 400_360_000),
                },
            )
        )
        with self.assertRaises(ValueError):
            iwx.validate_zeromac_ci_workflow_contract(
                action_pins={"actions/checkout": "v4"},
                needs_linux_fast_gate=True,
                macos_timeout_minutes=12,
                calver_marketing="4.20261227.0",
                calver_build_int=400_360_000,
                extension_versions={},
            )
        with self.assertRaises(ValueError):
            iwx.validate_zeromac_ci_workflow_contract(
                action_pins={"actions/checkout": "a" * 40},
                needs_linux_fast_gate=True,
                macos_timeout_minutes=12,
                calver_marketing="4.20261227.0",
                calver_build_int=400_360_001,
                extension_versions={},
            )
        with self.assertRaises(ValueError):
            iwx.validate_zeromac_ci_workflow_contract(
                action_pins={"actions/checkout": "a" * 40},
                needs_linux_fast_gate=True,
                macos_timeout_minutes=12,
                calver_marketing="v4.20261227.0",
                calver_build_int=400_360_000,
                extension_versions={},
            )
        with self.assertRaises(ValueError):
            iwx.validate_zeromac_ci_workflow_contract(
                action_pins={"actions/checkout": "a" * 40},
                needs_linux_fast_gate=True,
                macos_timeout_minutes=12,
                calver_marketing="4.20261227.0",
                calver_build_int=400_360_000,
                extension_versions={"ChaosBroadcastUploadExt": ("4.20261227.0", 400_360_001)},
            )


if __name__ == "__main__":
    unittest.main()
