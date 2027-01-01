#!/usr/bin/env python3
"""ReDoS wall-time and input-bound guards for telemetry and discovery regexes (#102)."""

from __future__ import annotations

import sys
import time
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
DESKTOP_DIR = REPO_ROOT / "desktop-agent"
for _p in (str(REPO_ROOT), str(DESKTOP_DIR), str(REPO_ROOT / "relay-server")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from core import audit_log  # noqa: E402
from core import learning_engine as le  # noqa: E402
from core import planner_adapter as pa  # noqa: E402
from core import risk_gate  # noqa: E402
from scripts.ci import check_zero_pii as zp  # noqa: E402
import chaos_control_relay as relay  # noqa: E402
import ios_companion as ic  # noqa: E402

BUDGET_S = 0.500
LONG = 50_000


def _elapsed(fn) -> float:
    started = time.perf_counter()
    fn()
    return time.perf_counter() - started


class RedactionReDoSBoundsTests(unittest.TestCase):
    def _assert_budget(self, label: str, fn) -> None:
        elapsed = _elapsed(fn)
        if elapsed >= BUDGET_S:
            # Median of 3 avoids transient CPU scheduler contention under parallel CI shards (#443).
            samples = sorted((elapsed, _elapsed(fn), _elapsed(fn)))
            elapsed = samples[1]
        self.assertLess(elapsed, BUDGET_S, msg=f"{label} took {elapsed:.3f}s")

    def test_learning_engine_patterns_and_scrub_stay_within_budget(self) -> None:
        cases = {
            "pem": "-----BEGIN " + "PRIVATE KEY-----" + ("A" * LONG),
            "inline": "Bearer " + ("A" * LONG),
            "otp": "otp " + ("x" * LONG) + " 123456",
            "card": "1" * LONG,
            "card_sep": ("1 " * (LONG // 2)),
            "kv_unclosed": 'password="' + ("a" * LONG),
            "basic": "Basic " + ("A" * LONG) + "!",
            "udid": "a" * LONG,
            "email": ("a" * LONG) + "@example.com",
        }
        patterns = (
            le._PEM_BLOCK_RE,
            le._INLINE_SECRET_RE,
            le._OTP_CONTEXT_RE,
            le._CARD_DIGITS_RE,
            le._TIMESTAMP_KEY_PREFIX_RE,
            le._INLINE_KV_SECRET_RE,
            le._BASIC_AUTH_RE,
            le._RAW_UDID_RE,
            le._EMAIL_RE,
        )
        for name, text in cases.items():
            for idx, pat in enumerate(patterns):
                self._assert_budget(f"learning:{name}:{idx}", lambda pat=pat, text=text: pat.search(text))
            redacted = le.scrub_sensitive_telemetry(text)
            self.assertIsInstance(redacted, str)
        secret = "Bearer abcdefghijklmnop"
        self.assertIn("[REDACTED_TOKEN]", le.scrub_sensitive_telemetry(secret))
        oversized = "password=super-secret-value " + ("Z" * (le._MAX_SCRUB_CHARS + 10))
        self.assertEqual(le.scrub_sensitive_telemetry(oversized), "[REDACTED]")
        nested: dict = {"password": "leak-me", "note": "Bearer abcdefghijklmnop"}
        for _ in range(2000):
            nested = {"child": nested}
        scrubbed = le.scrub_sensitive_telemetry(nested)
        dumped = str(scrubbed)
        self.assertNotIn("leak-me", dumped)
        self.assertNotIn("abcdefghijklmnop", dumped)

    def test_ios_companion_patterns_stay_within_budget(self) -> None:
        samples = (
            " " * LONG,
            "name (1)" + (" " * LONG),
            "A" * LONG,
            "iPhone (17.2) (00008030-001A2B3C4D5E6F70)",
        )
        for text in samples:
            self._assert_budget("udid-line", lambda text=text: ic._UDID_LINE_RE.fullmatch(text.strip()[:LONG]))
            self._assert_budget("xctrace", lambda text=text: ic._XCTRACE_DEVICE_RE.fullmatch(text))
            self._assert_budget("mac-host", lambda text=text: ic._XCTRACE_MAC_HOST_RE.search(text))
        parsed = ic._parse_xctrace_devices(
            "== Devices ==\nMohab iPhone (17.2) (00008030-001A2B3C4D5E6F70)\n"
        )
        self.assertEqual(parsed[0]["udid"], "00008030-001A2B3C4D5E6F70")

    def test_audit_planner_risk_relay_and_pii_patterns_stay_within_budget(self) -> None:
        blob = "authorization: " + ("A" * LONG)
        for idx, pat in enumerate(pa._REDACT_PATTERNS):
            self._assert_budget(f"planner:{idx}", lambda pat=pat: pat.search(blob))
        redacted = pa.redact_secrets("Authorization: Bearer abcdefghijklmnop")
        self.assertNotIn("abcdefghijklmnop", redacted)

        for name in (
            "_EVENT_SLUG_RE",
            "_CAMEL_BOUNDARY_RE",
            "_ACRONYM_BOUNDARY_RE",
            "_KEY_SEP_RE",
            "_AUDIT_SECRET_KEY_RE",
        ):
            pat = getattr(audit_log, name)
            self._assert_budget(name, lambda pat=pat: pat.search("password_" + ("A" * LONG)))

        for name in (
            "_AR_DIACRITICS_RE",
            "_WHITESPACE_RE",
            "_SAFE_ORIGIN_RE",
            "_VERSION_SUFFIX_RE",
            "_BIN_EXT_RE",
        ):
            pat = getattr(risk_gate, name)
            self._assert_budget(name, lambda pat=pat: pat.search("bin" + ("/" * 200) + ("a" * 1000)))

        for name in (
            "_READINESS_SECRET_VAL_RE",
            "DEVICE_NICKNAME_RE",
            "_SUBSLOT_DEVICE_ID_RE",
            "_RAW_UDID_RE",
        ):
            pat = getattr(relay, name)
            self._assert_budget(f"relay:{name}", lambda pat=pat: pat.search("basic " + ("A" * LONG)))

        for name in (
            "PRIV_KEY_RE",
            "TOKEN_RE",
            "EMAIL_RE",
            "DRIVE_ID_RE",
            "PERSONAL_HOME_RE",
            "PERSONAL_DEVICE_ID_RE",
        ):
            pat = getattr(zp, name)
            self._assert_budget(f"pii:{name}", lambda pat=pat: pat.search("token " + ("A" * LONG)))


if __name__ == "__main__":
    unittest.main()
