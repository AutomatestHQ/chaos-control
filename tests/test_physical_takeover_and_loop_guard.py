#!/usr/bin/env python3
"""#83 physical takeover, calm guard, double-Esc, and repeat loop breaker."""

from __future__ import annotations

import importlib.util
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from core.risk_gate import RepeatActionLoopGuard


def _load():
    spec = importlib.util.spec_from_file_location("input_takeover", REPO_ROOT / "desktop-agent" / "input_takeover.py")
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


takeover = _load()


class PhysicalTakeoverTests(unittest.TestCase):
    def test_rdp_osk_injected_events_keep_takeover_authority(self) -> None:
        self.assertEqual(takeover.classify_input_origin({"source": "windows", "injected": True}), "PHYSICAL")
        self.assertEqual(takeover.classify_input_origin({"source": "x11", "xtest_slave": True}), "SYNTHETIC")
        self.assertEqual(
            takeover.classify_input_origin({
                "source": "windows",
                "injected": True,
                "per_boot_marker": 7,
                "event_marker": 7,
            }),
            "SYNTHETIC",
        )

    def test_calm_guard_double_esc_and_loop_breaker(self) -> None:
        guard = takeover.CalmClickGuard()
        cancelled = guard.evaluate([(10.0, 10.0), (14.0, 10.0)])
        self.assertTrue(cancelled["cancel"])
        self.assertEqual(cancelled["state"], "PAUSED_USER_TAKEOVER")
        released = []
        killer = takeover.DoubleEscKillSwitch()
        first = killer.on_escape(1000.0)
        self.assertFalse(first["swallow_second_escape"])
        second = killer.on_escape(1200.0, release_hook=lambda: released.append(True))
        self.assertTrue(second["swallow_second_escape"])
        self.assertTrue(second["within_budget"])
        self.assertEqual(released, [True])
        loop = RepeatActionLoopGuard(max_repeats=4, radius=0.008)
        last = {"ok": True}
        for _ in range(5):
            last = loop.observe("tap", 0.5, 0.5)
        self.assertFalse(last["ok"])
        self.assertEqual(last["error_code"], "REPEAT_ACTION_LOOP")


if __name__ == "__main__":
    unittest.main()
