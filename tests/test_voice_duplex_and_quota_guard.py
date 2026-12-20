#!/usr/bin/env python3
"""#85 voice duplex silent-mic quota guard and offline_strict egress."""

from __future__ import annotations

import importlib.util
import os
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from core.live_router import LiveRouter, assert_egress_allowed, load_env_file


def _load_voice():
    spec = importlib.util.spec_from_file_location("voice_duplex", REPO_ROOT / "desktop-agent" / "voice_duplex.py")
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


voice = _load_voice()


class VoiceDuplexTests(unittest.TestCase):
    def test_silent_mic_sends_zero_packets_and_barge_in(self) -> None:
        session = voice.VoiceDuplexSession()
        quiet = session.maybe_transmit(mic_silent=True, screen_unchanged=True)
        self.assertEqual(quiet["packets"], 0)
        session.start_tts()
        self.assertTrue(session.suppress_self_echo("echo"))
        aborted = session.on_user_speech()
        self.assertTrue(aborted["ok"])
        self.assertLessEqual(aborted["barge_in_ms"], 150.0)

    def test_offline_strict_and_0600_env(self) -> None:
        with self.assertRaises(PermissionError):
            assert_egress_allowed("https://example.com/live", offline_strict=True)
        assert_egress_allowed("http://127.0.0.1:9/live", offline_strict=True)
        with tempfile.TemporaryDirectory() as td:
            env_path = Path(td) / "env"
            env_path.write_text("CHAOS_LIVE_KEY=secret\n", encoding="utf-8")
            os.chmod(env_path, 0o644)
            with self.assertRaises(PermissionError):
                load_env_file(env_path)
            os.chmod(env_path, 0o600)
            loaded = load_env_file(env_path)
            self.assertIn("CHAOS_LIVE_KEY", loaded)
            router = LiveRouter(env_path=env_path, offline_strict=True)
            routed = router.route("speech", url="http://localhost:9")
            self.assertTrue(routed["ok"])


if __name__ == "__main__":
    unittest.main()
