#!/usr/bin/env python3
"""#108 visual preflight and RFC 8785 Own/Join/Replay idempotency."""

from __future__ import annotations

import importlib.util
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from core.rfc8785 import canonicalize
from core.state_store import ObservationStore


def _load_preflight():
    spec = importlib.util.spec_from_file_location("visual_preflight", REPO_ROOT / "desktop-agent" / "visual_preflight.py")
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


preflight = _load_preflight()


class VisualPreflightIdempotencyTests(unittest.TestCase):
    def test_occlusion_and_focus_fail_closed_without_raising(self) -> None:
        blocked = preflight.preflight_pointer(
            root_exists=True,
            root_visible=True,
            root_minimized=False,
            current_bounds=(0, 0, 100, 100),
            expected_bounds=(0, 0, 100, 100),
            point=(10, 10),
            topmost_root_id="other",
            expected_root_id="root",
            occluded=False,
        )
        self.assertEqual(blocked["error_code"], "visual_target_occluded")
        self.assertFalse(blocked["raised"])
        gone = preflight.preflight_focus(root_exists=False, focus_owner="root", expected_root_id="root")
        self.assertEqual(gone["status"], 410)
        focus = preflight.preflight_focus(root_exists=True, focus_owner="other", expected_root_id="root")
        self.assertEqual(focus["error_code"], "visual_focus_precondition_failed")

    def test_readable_actionable_and_rfc8785_roles(self) -> None:
        store = ObservationStore(ttl_s=30.0)
        store.record_observation("obs-1", {"x": 1}, now=0.0)
        store.hold_retention("obs-1")
        self.assertTrue(store.actionable("obs-1", now=1.0)["ok"])
        expired = store.actionable("obs-1", now=40.0)
        self.assertEqual(expired["error_code"], "state_expired")
        self.assertIsNotNone(store.readable("obs-1"))
        req_a = {"b": 1, "a": 2}
        req_b = {"a": 2, "b": 1}
        self.assertEqual(canonicalize(req_a), canonicalize(req_b))
        own = store.resolve_idempotency(req_a, owner="alice")
        self.assertEqual(own["role"], "Own")
        join = store.resolve_idempotency(req_b, owner="bob")
        self.assertEqual(join["role"], "Join")
        store.complete_idempotency(own["digest"], {"ok": True})
        replay = store.resolve_idempotency(req_a, owner="carol")
        self.assertEqual(replay["role"], "Replay")


if __name__ == "__main__":
    unittest.main()
