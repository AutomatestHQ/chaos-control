#!/usr/bin/env python3
"""#151 O(N) JWT scrubber (GHSA-5m5q-5qj4-gx9h)."""
from __future__ import annotations

import base64
import json
import sys
import time
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from core import learning_engine  # noqa: E402
from core.linear_jwt_scrubber import REDACTION, scrub_jwts_linear  # noqa: E402


def _b64(obj: object) -> str:
    return base64.urlsafe_b64encode(json.dumps(obj).encode()).decode().rstrip("=")


# Synthetic, unsigned test token built at runtime (no real credential).
JWT = ".".join([_b64({"alg": "none", "typ": "JWT"}), _b64({"sub": "unit-test-subject"}), "sig" + "Q" * 20])


class LinearJwtScrubberTests(unittest.TestCase):
    def test_redacts_jwt_and_keeps_context(self) -> None:
        out = scrub_jwts_linear(f"header: {JWT}; next")
        self.assertEqual(out, f"header: {REDACTION}; next")

    def test_short_segments_and_plain_text_untouched(self) -> None:
        for raw in ("eyJabc.def.ghi", "hello world", "a.b.c", "eyJ" + "x" * 20 + ".short.tooshort"):
            self.assertEqual(scrub_jwts_linear(raw), raw)

    def test_multiple_tokens_in_one_run(self) -> None:
        out = scrub_jwts_linear(f"{JWT}.{JWT}")
        self.assertEqual(out.count(REDACTION), 2)

    def test_quadratic_payload_is_linear(self) -> None:
        payload = "eyJ" * 200_000
        start = time.perf_counter()
        scrub_jwts_linear(payload)
        learning_engine.scrub_sensitive_telemetry({"stdout": payload})
        self.assertLess(time.perf_counter() - start, 3.0)

    def test_learning_engine_uses_linear_scrubber(self) -> None:
        self.assertNotIn("eyJ", learning_engine._INLINE_SECRET_RE.pattern)
        out = learning_engine.scrub_sensitive_telemetry({"stdout": f"token {JWT}"})
        self.assertNotIn(JWT.split(".")[2], out["stdout"])

    def test_relay_readiness_redacts_jwt_without_quadratic_eyj(self) -> None:
        relay_dir = REPO_ROOT / "relay-server"
        if str(relay_dir) not in sys.path:
            sys.path.insert(0, str(relay_dir))
        import chaos_control_relay as relay

        self.assertNotIn("eyJ", relay._READINESS_SECRET_VAL_RE.pattern)
        redacted = relay._sanitize_readiness({"note": f"token {JWT}"})
        self.assertEqual(redacted["note"], "[REDACTED]")
        payload = "eyJ" * 200_000
        start = time.perf_counter()
        trimmed = relay._sanitize_readiness(payload)
        self.assertLess(time.perf_counter() - start, 1.0)
        self.assertEqual(trimmed, payload[:256])
        self.assertNotEqual(trimmed, "[REDACTED]")


if __name__ == "__main__":
    unittest.main()
