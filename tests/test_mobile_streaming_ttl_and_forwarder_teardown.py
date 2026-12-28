#!/usr/bin/env python3
"""Mobile batch-vs-interactive slot, pin, TTL cap, and forwarder teardown."""
from __future__ import annotations

import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from core.mobile_streaming import (
    DEVICE_PIN_REQUIRED,
    MOBILE_SLOT_BUSY,
    MobileSlotArbiter,
    MobileStreamingError,
    MobileStreamingSession,
    pin_device,
    probe_readiness,
    renew_ttl,
)


class MobileStreamingTests(unittest.TestCase):
    def test_pin_slot_ttl_and_teardown(self) -> None:
        pin = pin_device(
            {"device_model_codename": "phone", "sdk_int": 36, "display_group_isolated": True}
        )
        with self.assertRaises(MobileStreamingError) as ctx:
            pin_device({"device_model_codename": "unknown", "sdk_int": 36, "display_group_isolated": True})
        self.assertEqual(ctx.exception.error_code, DEVICE_PIN_REQUIRED)
        ready = probe_readiness(lambda argv: "36\n", pin=pin)
        self.assertTrue(ready["ready"])
        lease = {"expires_at_ms": 5_000}
        capped = renew_ttl(lease, 10_000, now_ms=1_000)
        self.assertEqual(capped["expires_at_ms"], 5_000)
        arbiter = MobileSlotArbiter()
        killed: list[int] = []
        stops = {"n": 0}

        def stop_bg():
            stops["n"] += 1
            return True

        session = MobileStreamingSession(
            arbiter=arbiter,
            mode="interactive",
            run_id="run-1",
            pin=pin,
            lease=lease,
            stop_bg=stop_bg,
            kill=lambda pid, sig: killed.append(pid),
            clock_ms=lambda: 1_000,
        )
        with session:
            session.register_forwarder(4242)
            with self.assertRaises(MobileStreamingError) as busy:
                arbiter.acquire("batch", "run-2")
            self.assertEqual(busy.exception.error_code, MOBILE_SLOT_BUSY)
        self.assertEqual(killed, [4242])
        self.assertEqual(stops["n"], 1)
        self.assertTrue(session.teardown["teardown_stop_bg_verified"])


if __name__ == "__main__":
    unittest.main()
