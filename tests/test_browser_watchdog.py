#!/usr/bin/env python3
"""#144 pipe-EOF browser process-group watchdog."""
from __future__ import annotations

import importlib.util
import os
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))


def _load():
    spec = importlib.util.spec_from_file_location(
        "browser_watchdog", REPO_ROOT / "desktop-agent" / "browser_watchdog.py"
    )
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


watchdog_mod = _load()


class BrowserWatchdogTests(unittest.TestCase):
    def test_reaps_process_group_within_two_seconds(self) -> None:
        proc = subprocess.Popen(
            [sys.executable, "-c", "import time; time.sleep(30)"],
            start_new_session=True,
        )
        dog = watchdog_mod.BrowserWatchdog()
        dog.attach(proc.pid)
        started = time.monotonic()
        result = dog.on_pipe_eof()
        elapsed = time.monotonic() - started
        proc.wait(timeout=2)
        self.assertLessEqual(elapsed, 2.0)
        self.assertTrue(result["ok"], result)
        self.assertIsNotNone(proc.poll())

    def test_sweeps_stale_unlocked_profile(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            profile = Path(td)
            lock = profile / "SingletonLock"
            lock.symlink_to("host-999999")
            (profile / ".owner").write_text("stale", encoding="utf-8")
            result = watchdog_mod.sweep_unlocked_profile(profile)
            self.assertTrue(result["stale"])
            self.assertFalse(lock.exists() or lock.is_symlink())
