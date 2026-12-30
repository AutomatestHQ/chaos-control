# SPDX-License-Identifier: MIT
"""Unit tests for core.mobile_back_gesture_and_diagnostics_contract."""

from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from core.mobile_back_gesture_and_diagnostics_contract import (
    build_immersive_edge_back_swipe,
    normalize_harvested_diagnostics_bundle,
    scrub_diagnostic_text,
)


class MobileBackGestureAndDiagnosticsContractTest(unittest.TestCase):
    def test_edge_swipe_respects_gutter_distance_and_duration_floors(self) -> None:
        left = build_immersive_edge_back_swipe(2400, 1080, density=3.0, edge="left", duration_ms=220)
        self.assertLessEqual(left.x1, 78)
        self.assertGreaterEqual(left.x2 - left.x1, 120)
        self.assertEqual(left.to_step_dict()["cmd"], "ui.swipe")
        right = build_immersive_edge_back_swipe(2400, 1080, density=3.0, edge="right", duration_ms=220)
        self.assertGreaterEqual(right.x1 - right.x2, 120)
        with self.assertRaises(ValueError):
            build_immersive_edge_back_swipe(2400, 1080, duration_ms=100)

    def test_zero_pii_scrubber_covers_compressed_ipv6_tokens_and_paths(self) -> None:
        dirty = (
            "Bearer eyJhbGci.123 "
            "wss://relay.example.invalid/ws?token=abc123 "
            "fe80::1 192.168.1.44:8443 /storage/emulated/0/Movies/a.mkv dev@example.com"
        )
        clean = scrub_diagnostic_text(dirty)
        self.assertNotIn("eyJhbGci", clean)
        self.assertNotIn("abc123", clean)
        self.assertNotIn("fe80::1", clean)
        self.assertNotIn("[REDACTED_IPV6]1", clean)
        self.assertNotIn("192.168.1.44", clean)
        self.assertNotIn("/storage/emulated/0", clean)
        self.assertNotIn("dev@example.com", clean)

    def test_harvest_bundle_folds_sigkill_9_and_ignores_user_requested(self) -> None:
        lines = "\n".join([
            json.dumps({"kind": "exit_info", "exit_reason": "REASON_USER_REQUESTED", "status": 0}),
            json.dumps({"kind": "exit_info", "exit_reason": "REASON_SIGNALED", "status": 9}),
            json.dumps({"kind": "exception", "exit_reason": "REASON_ANR", "status": 0, "msg": "token: secret99"}),
        ])
        bundle = normalize_harvested_diagnostics_bundle(lines)
        self.assertEqual(bundle["record_count"], 3)
        self.assertEqual(bundle["actionable_exits"], 2)
        self.assertEqual(bundle["records"][1]["classified_bucket"], "OOM_OR_SIGKILL_9")
        self.assertNotIn("secret99", json.dumps(bundle))


if __name__ == "__main__":
    unittest.main()
