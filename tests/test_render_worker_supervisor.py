#!/usr/bin/env python3
"""#140 render-worker pgid teardown, loopback bind, telemetry defaults."""
from __future__ import annotations

import os
import subprocess
import sys
import time
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from core.campaign_runner import enforce_upfront_lease_admission
from core.render_worker_supervisor import (
    DENY_RENDER_BIND,
    RenderWorkerGroupSupervisor,
    reject_unauthenticated_render_bind,
    scoped_render_env,
)
from security.chaos_crypto import ChaosSecurityError


class RenderWorkerSupervisorTests(unittest.TestCase):
    def test_telemetry_defaults(self) -> None:
        env = scoped_render_env({"PATH": "/usr/bin"})
        self.assertEqual(env["DISABLE_TELEMETRY"], "true")
        self.assertEqual(env["DO_NOT_TRACK"], "1")

    def test_unauthenticated_all_interface_bind_denied(self) -> None:
        denied = reject_unauthenticated_render_bind(
            {"command": "revideo", "args": ["serve", "--host", "0.0.0.0"], "host": "0.0.0.0"}
        )
        self.assertFalse(denied["ok"])
        self.assertEqual(denied["error_code"], DENY_RENDER_BIND)
        ipv6 = reject_unauthenticated_render_bind({"command": "revideo serve", "host": "::"})
        self.assertEqual(ipv6["error_code"], DENY_RENDER_BIND)
        ok = reject_unauthenticated_render_bind({"command": "revideo serve", "host": "127.0.0.1"})
        self.assertTrue(ok["ok"])

    def test_admission_rejects_render_bind_before_seal(self) -> None:
        with self.assertRaises(ChaosSecurityError) as ctx:
            enforce_upfront_lease_admission(
                {"item_groups": [{"command": "revideo serve", "host": "0.0.0.0"}]}
            )
        self.assertIn(DENY_RENDER_BIND, str(ctx.exception))

    def test_sibling_failure_reaps_children_within_500ms(self) -> None:
        supervisor = RenderWorkerGroupSupervisor()
        child = (
            "import os, time, subprocess, sys\n"
            "subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(30)'])\n"
            "time.sleep(30)\n"
        )
        first = supervisor.spawn([sys.executable, "-c", child])
        second = supervisor.spawn([sys.executable, "-c", "import time; time.sleep(30)"])
        time.sleep(0.1)
        first.kill()
        started = time.monotonic()
        result = supervisor.on_worker_failure(first)
        elapsed = time.monotonic() - started
        self.assertLessEqual(elapsed, 0.5)
        self.assertEqual(result["surviving_pids"], [])
        leftover = [proc.pid for proc in (first, second) if proc.poll() is None]
        self.assertEqual(leftover, [])
