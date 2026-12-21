#!/usr/bin/env python3
"""#143 ephemeral token broker, billing-stop teardown, background poller."""
from __future__ import annotations

import io
import json
import os
import stat
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from core.ephemeral_token_broker import (
    MAX_TOKEN_TTL_MS,
    EphemeralTokenBroker,
    poll_background_run,
    scrub_provider_error,
)


class _Resp:
    def __init__(self, payload: dict) -> None:
        self._payload = payload

    def read(self) -> bytes:
        return json.dumps(self._payload).encode("utf-8")

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


class EphemeralTokenBrokerTests(unittest.TestCase):
    def test_ttl_clamp_ledger_mode_and_revoke(self) -> None:
        calls: list[str] = []

        def opener(req, timeout=10):
            calls.append(req.get_method())
            self.assertEqual(req.get_header("X-goog-api-key"), "gem-test-key")
            self.assertNotIn("key=", req.full_url)
            if req.get_method() == "POST":
                body = json.loads(req.data.decode("utf-8"))
                self.assertLessEqual(body["ttl_ms"], MAX_TOKEN_TTL_MS)
                self.assertIn("/auth_tokens", req.full_url)
                return _Resp({"token": "tok-1"})
            return _Resp({"ok": True})

        with tempfile.TemporaryDirectory() as td:
            ledger = Path(td) / "tokens.json"
            broker = EphemeralTokenBroker(ledger, opener=opener, clock_ms=lambda: 1_000, api_key="gem-test-key")
            minted = broker.mint(lease_ttl_ms=2_000_000, interaction_id="ix-1")
            self.assertEqual(minted["ttl_ms"], MAX_TOKEN_TTL_MS)
            mode = stat.S_IMODE(ledger.stat().st_mode)
            self.assertEqual(mode, 0o600)
            self.assertEqual(broker.unrevoked(), ["tok-1"])
            broker.teardown_all()
            self.assertEqual(broker.unrevoked(), [])
            self.assertIn("DELETE", calls)

    def test_requires_action_skips_without_prompt(self) -> None:
        decision = poll_background_run("requires_action")
        self.assertEqual(decision["action"], "SKIPPED_LEFT_UNTOUCHED")
        self.assertFalse(decision["mid_run_prompt"])
        self.assertEqual(decision["max_approvals"], 1)

    def test_error_scrubber_redacts_key(self) -> None:
        scrubbed = scrub_provider_error("401 unauthorized live-secret-value-0001", secrets=("live-secret-value-0001",))
        self.assertEqual(scrubbed["class"], "auth")
        self.assertNotIn("live-secret-value-0001", scrubbed["message"])
        self.assertIn("[REDACTED]", scrubbed["message"])
