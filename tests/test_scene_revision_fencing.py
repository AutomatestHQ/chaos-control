#!/usr/bin/env python3
"""#82 scene_revision fencing and unchanged-frame short-circuit."""

from __future__ import annotations

import sys
import time
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from security.chaos_crypto import ChaosSecurityError, SceneRevisionFence, SentViewCache


class SceneRevisionFencingTests(unittest.TestCase):
    def test_stale_scene_revision_nacks_before_dispatch(self) -> None:
        fence = SceneRevisionFence(initial_revision=4, generation_epoch=2)
        fence.validate_action({"scene_revision": 4, "generation_epoch": 2})
        with self.assertRaises(ChaosSecurityError) as ctx:
            fence.validate_action({"scene_revision": 3, "generation_epoch": 2})
        self.assertEqual(ctx.exception.code, "NACK_STALE_SCENE_REVISION")
        fence.bump(geometry={"width": 100, "height": 50, "dpi": 96})
        with self.assertRaises(ChaosSecurityError):
            fence.validate_action({"scene_revision": 4, "geometry": {"width": 100, "height": 50, "dpi": 96}})

    def test_unchanged_frame_shortcircuit_and_roi_anchor(self) -> None:
        cache = SentViewCache(max_entries=2)
        frame = b"frame-bytes"
        first = cache.observe("win", frame, if_changed=True)
        self.assertEqual(first["status"], "changed")
        started = time.perf_counter()
        second = cache.observe("win", frame, if_changed=True)
        elapsed_ms = (time.perf_counter() - started) * 1000.0
        self.assertEqual(second["status"], "unchanged")
        self.assertEqual(second["image_bytes"], 0)
        self.assertLess(elapsed_ms, 1.0)
        cache.observe("a", b"1")
        cache.observe("b", b"2")
        cache.observe("c", b"3")
        roi = cache.crop_roi_before_scale(frame, full_bounds=(0, 0, 100, 80), roi=(10, 10, 20, 20))
        self.assertTrue(roi["anchored"])
        self.assertEqual(roi["full_bounds"], [0, 0, 100, 80])
        with self.assertRaises(ChaosSecurityError):
            cache.crop_roi_before_scale(frame, full_bounds=(0, 0, 10, 10), roi=(0, 0, 11, 10))


if __name__ == "__main__":
    unittest.main()
