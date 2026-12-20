#!/usr/bin/env python3
"""#121 loopback OBS capture and StopRecord teardown."""

from __future__ import annotations

import importlib.util
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]


def _load():
    spec = importlib.util.spec_from_file_location("obs_capture_bridge", REPO_ROOT / "desktop-agent" / "obs_capture_bridge.py")
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    if str(REPO_ROOT) not in sys.path:
        sys.path.insert(0, str(REPO_ROOT))
    spec.loader.exec_module(mod)
    return mod


obs = _load()


class ObsLoopbackCaptureTests(unittest.TestCase):
    def test_non_loopback_rejected_and_leased_teardown(self) -> None:
        with self.assertRaises(obs.ObsCaptureError):
            obs.assert_loopback_url("ws://8.8.8.8:4455")
        calls = []

        def rpc(request_type, data):
            calls.append(request_type)
            if request_type == "GetCurrentProgramScene":
                return {"sceneName": "Main"}
            if request_type == "GetRecordStatus":
                return {"outputActive": True, "outputPath": "session.mkv"}
            if request_type == "GetInputMute":
                return {"inputMuted": False}
            if request_type == "StopRecord":
                return {"outputPath": "session.mkv"}
            return {"ok": True}

        bridge = obs.ObsCaptureBridge(url="ws://127.0.0.1:4455", password="x")
        bridge.attach_rpc(rpc)
        status = bridge.capture_status(free_bytes=1024)
        self.assertTrue(status["phase0_readonly"])
        self.assertTrue(status["mkv_crash_safe"])
        with tempfile.TemporaryDirectory() as td:
            mkv = Path(td) / "session.mkv"
            edl = Path(td) / "edl.json"
            result = bridge.run_leased_capture(mkv_path=mkv, edl_path=edl, marks=["step-1"])
            self.assertTrue(result["teardown_stop_bg_verified"])
            self.assertTrue(edl.is_file())
            self.assertEqual(edl.stat().st_mode & 0o777, 0o600)
        self.assertIn("StopRecord", calls)
        self.assertFalse(bridge.recording)


if __name__ == "__main__":
    unittest.main()
