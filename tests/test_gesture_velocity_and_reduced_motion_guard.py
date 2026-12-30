"""Unit tests for gesture_velocity_and_reduced_motion_guard."""

from __future__ import annotations

import importlib.util
import math
import pathlib
import unittest

_MODULE_PATH = (
    pathlib.Path(__file__).resolve().parents[1]
    / "core"
    / "gesture_velocity_and_reduced_motion_guard.py"
)
_SPEC = importlib.util.spec_from_file_location("gesture_velocity_and_reduced_motion_guard", _MODULE_PATH)
assert _SPEC is not None and _SPEC.loader is not None
guard = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(guard)


class TestGestureVelocityAndReducedMotionGuard(unittest.TestCase):
    def test_constants_preserved(self) -> None:
        self.assertEqual(guard.APP_VERSION, "4.0.3")
        self.assertEqual(guard.APP_VERSION_CODE, 38)
        self.assertEqual(guard.MAX_APPROVALS, 1)

    def test_momentum_snap_target_resolver(self) -> None:
        res = guard.resolve_momentum_snap_target(
            current_px=100.0,
            samples_ms_px=((0.0, 0.0), (50.0, 10.0), (100.0, 110.0)),
            snap_targets_px=(0.0, 300.0, 700.0),
            deceleration=0.998,
        )
        self.assertAlmostEqual(res["velocity_px_s"], 1100.0, places=2)
        self.assertEqual(res["snap_target_px"], 700.0)

    def test_rubber_band_bounded(self) -> None:
        container = 360.0
        for overshoot in (-5000.0, -100.0, 0.0, 100.0, 5000.0):
            clamped = guard.clamp_rubber_band(overshoot, container)
            self.assertLess(abs(clamped), container)

    def test_swipe_contract_rejects_bool_and_short(self) -> None:
        self.assertTrue(guard.validate_swipe_contract(120.0, 180)["ok"])
        self.assertIn("SWIPE_DISTANCE_TOO_SHORT", guard.validate_swipe_contract(119.9, 200)["violations"])
        self.assertIn("SWIPE_DURATION_INVALID", guard.validate_swipe_contract(150.0, True)["violations"])
        self.assertIn("SWIPE_DURATION_INVALID", guard.validate_swipe_contract(150.0, 180.0)["violations"])
        self.assertIn("SWIPE_DURATION_INVALID", guard.validate_swipe_contract(150.0, 179)["violations"])

    def test_reduced_motion_devtools_and_instant_abort(self) -> None:
        rm = guard.apply_reduced_motion_and_guard(
            reduced_motion=True,
            scale_delta=0.25,
            translation_px=48.0,
            autoplay=True,
            opacity_progress=0.75,
            prod_devtools_exposed=True,
        )
        self.assertEqual(rm["scale_delta"], 0.0)
        self.assertEqual(rm["translation_px"], 0.0)
        self.assertFalse(rm["autoplay"])
        self.assertAlmostEqual(rm["opacity_progress"], 0.75)
        self.assertIn("PROD_DEVTOOLS_STRIP", rm["violations"])

        for state in ("USER_STOPPED_GUIDE", "USER_TAKEOVER_EPOCH_REVOKED"):
            abort = guard.apply_reduced_motion_and_guard(
                reduced_motion=False,
                scale_delta=0.2,
                translation_px=20.0,
                autoplay=True,
                opacity_progress=0.5,
                control_state=state,
            )
            self.assertTrue(abort["aborted"])
            self.assertEqual(abort["abort_latency_ms"], 0)
            self.assertEqual(abort["scale_delta"], 0.0)

    def test_velocity_edge_cases_and_non_finite_samples(self) -> None:
        self.assertEqual(guard.estimate_window_velocity_px_s(()), 0.0)
        self.assertEqual(guard.estimate_window_velocity_px_s(((0.0, 10.0),)), 0.0)
        self.assertEqual(
            guard.estimate_window_velocity_px_s(((10.0, 0.0), (10.0, 50.0))),
            0.0,
        )
        self.assertEqual(
            guard.estimate_window_velocity_px_s(((0.0, 0.0), (100.0, 50.0)), window_ms=0.0),
            0.0,
        )
        self.assertEqual(
            guard.estimate_window_velocity_px_s(((0.0, 0.0), (100.0, 50.0)), window_ms=-10.0),
            0.0,
        )
        self.assertEqual(
            guard.estimate_window_velocity_px_s(((0.0, 0.0), (100.0, 50.0)), window_ms=math.nan),
            0.0,
        )
        self.assertEqual(
            guard.estimate_window_velocity_px_s(((0.0, 0.0), (100.0, 50.0)), window_ms=math.inf),
            0.0,
        )
        self.assertEqual(
            guard.estimate_window_velocity_px_s(((0.0, 0.0), (100.0, 50.0)), window_ms=True),
            0.0,
        )
        # Non-finite sample values are ignored cleanly; fewer than 2 valid returns 0.0.
        self.assertEqual(
            guard.estimate_window_velocity_px_s(((0.0, 0.0), (100.0, math.nan))),
            0.0,
        )
        self.assertEqual(
            guard.estimate_window_velocity_px_s(((math.inf, 0.0), (100.0, 50.0))),
            0.0,
        )
        self.assertEqual(
            guard.estimate_window_velocity_px_s(((True, 0.0), (100.0, 50.0))),
            0.0,
        )
        # Valid trailing samples still produce finite velocity when a bad sample is present.
        vel = guard.estimate_window_velocity_px_s(
            ((0.0, 0.0), (50.0, math.inf), (100.0, 100.0)),
            window_ms=100.0,
        )
        self.assertAlmostEqual(vel, 1000.0, places=4)
        # Unsorted samples and trailing window clamping.
        vel_unsorted = guard.estimate_window_velocity_px_s(
            ((200.0, 100.0), (0.0, 0.0), (100.0, 50.0)),
            window_ms=100.0,
        )
        self.assertAlmostEqual(vel_unsorted, 500.0, places=4)
        # Fallback to last 2 samples when only 1 sample falls inside window_ms.
        vel_fallback = guard.estimate_window_velocity_px_s(
            ((0.0, 0.0), (200.0, 100.0)),
            window_ms=50.0,
        )
        self.assertAlmostEqual(vel_fallback, 500.0, places=4)

    def test_rubber_band_symmetry_negative_overshoot_and_validation(self) -> None:
        container = 400.0
        pos = guard.clamp_rubber_band(250.0, container)
        neg = guard.clamp_rubber_band(-250.0, container)
        self.assertEqual(guard.clamp_rubber_band(0.0, container), 0.0)
        self.assertGreater(pos, 0.0)
        self.assertLess(neg, 0.0)
        self.assertAlmostEqual(pos, -neg, places=9)
        self.assertLess(abs(neg), container)
        self.assertLess(abs(guard.clamp_rubber_band(-1e9, container)), container)
        # Extreme finite inputs must still strictly satisfy |result| < container (no binary64 rounding to container)
        for extreme_offset, extreme_container in ((1e20, 400.0), (-1e20, 400.0), (1e308, 1e-308)):
            clamped_ext = guard.clamp_rubber_band(extreme_offset, extreme_container)
            self.assertTrue(math.isfinite(clamped_ext))
            self.assertLess(abs(clamped_ext), extreme_container)

        for bad_container in (0.0, -10.0, math.nan, math.inf, -math.inf, True, False):
            with self.assertRaises(ValueError):
                guard.clamp_rubber_band(10.0, bad_container)

        for bad_offset in (math.nan, math.inf, -math.inf, True, False, 10**400):
            with self.assertRaises(ValueError):
                guard.clamp_rubber_band(bad_offset, container)

    def test_swipe_contract_rejects_bool_and_non_finite_distance(self) -> None:
        for bad_distance in (True, False, math.nan, math.inf, -math.inf, 10**400):
            res = guard.validate_swipe_contract(bad_distance, 200)
            self.assertFalse(res["ok"])
            self.assertIn("SWIPE_DISTANCE_INVALID", res["violations"])
        res_both = guard.validate_swipe_contract(math.nan, False)
        self.assertFalse(res_both["ok"])
        self.assertIn("SWIPE_DISTANCE_INVALID", res_both["violations"])
        self.assertIn("SWIPE_DURATION_INVALID", res_both["violations"])

    def test_momentum_snap_edge_cases(self) -> None:
        with self.assertRaises(ValueError):
            guard.resolve_momentum_snap_target(
                current_px=math.nan,
                samples_ms_px=((0.0, 0.0), (100.0, 50.0)),
                snap_targets_px=(0.0, 100.0),
            )
        with self.assertRaises(ValueError):
            guard.resolve_momentum_snap_target(
                current_px=True,
                samples_ms_px=((0.0, 0.0), (100.0, 50.0)),
                snap_targets_px=(0.0, 100.0),
            )
        # Non-finite or out-of-range deceleration keeps projected at current_px.
        res_decel = guard.resolve_momentum_snap_target(
            current_px=120.0,
            samples_ms_px=((0.0, 0.0), (100.0, 100.0)),
            snap_targets_px=(0.0, 100.0, 300.0),
            deceleration=1.0,
        )
        self.assertEqual(res_decel["projected_px"], 120.0)
        self.assertEqual(res_decel["snap_target_px"], 100.0)
        # Empty snap targets returns projected position directly.
        res_empty = guard.resolve_momentum_snap_target(
            current_px=50.0,
            samples_ms_px=((0.0, 0.0), (100.0, 100.0)),
            snap_targets_px=(),
            deceleration=0.0,
        )
        self.assertEqual(res_empty["snap_target_px"], 50.0)
        # Non-finite snap target candidates are skipped.
        res_targets = guard.resolve_momentum_snap_target(
            current_px=50.0,
            samples_ms_px=((0.0, 0.0), (100.0, 0.0)),
            snap_targets_px=(math.nan, math.inf, 60.0),
        )
        self.assertEqual(res_targets["snap_target_px"], 60.0)

    def test_active_state_passes_through_motion(self) -> None:
        res = guard.apply_reduced_motion_and_guard(
            reduced_motion=False,
            scale_delta=0.15,
            translation_px=24.0,
            autoplay=True,
            opacity_progress=1.0,
            prod_devtools_exposed=False,
            control_state="ACTIVE",
        )
        self.assertTrue(res["ok"])
        self.assertFalse(res["aborted"])
        self.assertIsNone(res["abort_latency_ms"])
        self.assertEqual(res["scale_delta"], 0.15)
        self.assertEqual(res["translation_px"], 24.0)
        self.assertTrue(res["autoplay"])
        self.assertEqual(res["opacity_progress"], 1.0)
        self.assertEqual(res["violations"], [])


if __name__ == "__main__":
    unittest.main()
