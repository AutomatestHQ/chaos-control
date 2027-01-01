"""Unit tests for Phase-0 device-farm readiness bridge (#413 / SDB-CTL-E1)."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from core.dashboard_device_farm_telemetry_bridge import (  # noqa: E402
    CHAOS_CONTROL_VERSION,
    CHAOS_CONTROL_VERSION_CODE,
    MAX_APPROVALS,
    WORKSTATION_SHARED_VRAM_CEILING_MIB,
    build_device_farm_snapshot,
    build_phase0_device_farm_snapshot,
    merge_environment_metadata,
    scrub_pii_and_tokens,
    scrub_timeline_frame_metadata,
    validate_dashboard_lease_budget,
)


class TestDashboardDeviceFarmTelemetryBridge(unittest.TestCase):
    def test_phone_ready_snapshot_preserves_version_and_slot(self) -> None:
        snap = build_phase0_device_farm_snapshot(
            "phone",
            approvals_requested=1,
            virtual_display_ready=True,
            raw_frame_caption="Home screen verified",
        )
        self.assertEqual(snap["chaosControlVersion"], CHAOS_CONTROL_VERSION)
        self.assertEqual(snap["versionCode"], CHAOS_CONTROL_VERSION_CODE)
        self.assertEqual(snap["environment"]["slot"], "mobile")
        self.assertTrue(snap["environment"]["ready"])
        self.assertEqual(snap["maxApprovals"], MAX_APPROVALS)

    def test_rejects_retired_legacy_mobile_alias_fail_closed(self) -> None:
        retired_alias = "s" + "2" + "5"
        with self.assertRaises(ValueError):
            build_phase0_device_farm_snapshot(
                retired_alias,
                approvals_requested=0,
                virtual_display_ready=True,
            )

    def test_enforces_max_approvals_one(self) -> None:
        self.assertEqual(validate_dashboard_lease_budget(1), 1)
        with self.assertRaises(ValueError):
            build_phase0_device_farm_snapshot("workstation", approvals_requested=2, vram_used_mib=2000)
        with self.assertRaises(ValueError):
            validate_dashboard_lease_budget(True)  # type: ignore[arg-type]

    def test_workstation_vram_ceiling_and_thermal_guard(self) -> None:
        snap = build_phase0_device_farm_snapshot(
            "workstation",
            approvals_requested=1,
            vram_used_mib=WORKSTATION_SHARED_VRAM_CEILING_MIB + 100,
            thermal_headroom_c=6.5,
        )
        self.assertFalse(snap["environment"]["ready"])
        blockers = snap["environment"]["blockers"]
        self.assertTrue(any("workstation_vram_ceiling_exceeded" in b for b in blockers))
        self.assertTrue(any("workstation_thermal_headroom_low" in b for b in blockers))

    def test_scrubs_pii_and_tokens_in_frame_metadata(self) -> None:
        raw = (
            'User alice@example.com Bearer eyJhbGciOi+/== Authorization: Basic dXNlcjpwYXNz '
            'token="abc123" api_secret=topval99 +1-555-234-5678 ts=1735689600123'
        )
        cleaned = scrub_pii_and_tokens(raw)
        self.assertNotIn("alice@example.com", cleaned)
        self.assertNotIn("eyJhbGciOi+/==", cleaned)
        self.assertNotIn("dXNlcjpwYXNz", cleaned)
        self.assertNotIn("abc123", cleaned)
        self.assertNotIn("topval99", cleaned)
        self.assertNotIn("555-234-5678", cleaned)
        self.assertIn("1735689600123", cleaned)
        frame = scrub_timeline_frame_metadata(raw, slot="mobile")
        self.assertTrue(frame["piiScrubbed"])
        snap = build_phase0_device_farm_snapshot(
            "phone",
            approvals_requested=0,
            virtual_display_ready=True,
            raw_frame_caption=raw,
        )
        self.assertTrue(snap["liveTimelineFrame"]["piiScrubbed"])

    def test_typed_dataclass_and_merge_environment_metadata(self) -> None:
        typed = build_device_farm_snapshot(
            "desktop",
            approvals_requested=0,
            vram_used_mib=3200,
            thermal_headroom_c=18.0,
        )
        self.assertTrue(typed.ready)
        self.assertEqual(typed.slot, "desktop")
        p = build_phase0_device_farm_snapshot("phone", approvals_requested=1, virtual_display_ready=True)
        w = build_phase0_device_farm_snapshot("workstation", approvals_requested=0, vram_used_mib=3200, thermal_headroom_c=18.0)
        merged = merge_environment_metadata([p, w])
        self.assertTrue(merged["allReady"])
        self.assertEqual(len(merged["devices"]), 2)
        self.assertEqual(merged["versionCode"], CHAOS_CONTROL_VERSION_CODE)


if __name__ == "__main__":
    unittest.main()
