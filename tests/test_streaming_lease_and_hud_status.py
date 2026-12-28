"""Live streaming lease file and Terminal HUD status fields."""
from __future__ import annotations

import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from core.mobile_streaming import (  # noqa: E402
    MobileSlotArbiter,
    MobileStreamingSession,
    pin_device,
)
from core.streaming_lease_status import ENV_STATUS_FILE, clear, publish  # noqa: E402
from core.terminal_hud_status import (  # noqa: E402
    ENV_STATUS_FILE as HUD_ENV,
    note_cwv,
    note_isolation_tier,
    note_sandbox_violation,
    note_stuck,
    note_usage_pct,
    snapshot,
)


class StreamingLeaseStatusTests(unittest.TestCase):
    def test_live_session_publishes_updates_and_deletes(self) -> None:
        pin = pin_device(
            {"device_model_codename": "phone", "sdk_int": 36, "display_group_isolated": True}
        )
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "lease.json"
            hud = Path(td) / "hud.json"
            env = os.environ.copy()
            env[ENV_STATUS_FILE] = str(path)
            env[HUD_ENV] = str(hud)
            old_lease = os.environ.get(ENV_STATUS_FILE)
            old_hud = os.environ.get(HUD_ENV)
            os.environ[ENV_STATUS_FILE] = str(path)
            os.environ[HUD_ENV] = str(hud)
            now = {"ms": 1_000}
            try:
                session = MobileStreamingSession(
                    arbiter=MobileSlotArbiter(),
                    mode="interactive",
                    run_id="run-lease",
                    pin=pin,
                    lease={"expires_at_ms": 5_000},
                    stop_bg=lambda: True,
                    kill=lambda pid, sig: None,
                    clock_ms=lambda: now["ms"],
                )
                session.__enter__()
                body = json.loads(path.read_text(encoding="utf-8"))
                self.assertEqual(body["expires_at_ms"], 5_000)
                self.assertEqual(body["remainingTtlMs"], 4_000)
                self.assertEqual(body["denial_layer"], "")
                self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
                self.assertLessEqual(path.stat().st_size, 4096)
                now["ms"] = 2_000
                session.renew(1_000)
                renewed = json.loads(path.read_text(encoding="utf-8"))
                self.assertEqual(renewed["expires_at_ms"], 3_000)
                self.assertEqual(renewed["remainingTtlMs"], 1_000)
                session.note_denial("CONTENT_SCANNER")
                denied = json.loads(path.read_text(encoding="utf-8"))
                self.assertEqual(denied["denial_layer"], "CONTENT_SCANNER")
                session.note_denial("not-a-layer")
                self.assertEqual(json.loads(path.read_text(encoding="utf-8"))["denial_layer"], "")
                bridge = snapshot()["mobile_bridge"]
                self.assertIsInstance(bridge, dict)
                self.assertTrue(bridge["vd_active"])
                session.close()
                self.assertFalse(path.exists())
                self.assertFalse(snapshot()["mobile_bridge"]["vd_active"])  # type: ignore[index]
            finally:
                if old_lease is None:
                    os.environ.pop(ENV_STATUS_FILE, None)
                else:
                    os.environ[ENV_STATUS_FILE] = old_lease
                if old_hud is None:
                    os.environ.pop(HUD_ENV, None)
                else:
                    os.environ[HUD_ENV] = old_hud

    def test_unset_env_writes_nothing_and_symlink_is_not_followed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            secret = root / "secret.txt"
            secret.write_text("keep-me", encoding="utf-8")
            link = root / "status.json"
            link.symlink_to(secret)
            old = os.environ.pop(ENV_STATUS_FILE, None)
            try:
                self.assertFalse(publish(9, "LEASE_POLICY", now_ms=1))
            finally:
                if old is None:
                    os.environ.pop(ENV_STATUS_FILE, None)
                else:
                    os.environ[ENV_STATUS_FILE] = old
            os.environ[ENV_STATUS_FILE] = str(link)
            try:
                self.assertFalse(publish(9, "LEASE_POLICY", now_ms=1))
                self.assertEqual(secret.read_text(encoding="utf-8"), "keep-me")
                self.assertTrue(link.is_symlink())
                self.assertTrue(clear())
                self.assertFalse(link.exists())
                self.assertEqual(secret.read_text(encoding="utf-8"), "keep-me")
            finally:
                if old is None:
                    os.environ.pop(ENV_STATUS_FILE, None)
                else:
                    os.environ[ENV_STATUS_FILE] = old


class TerminalHudStatusTests(unittest.TestCase):
    def test_status_json_emits_terminal_fields(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            hud = Path(td) / "hud.json"
            old = os.environ.get(HUD_ENV)
            os.environ[HUD_ENV] = str(hud)
            try:
                note_sandbox_violation()
                note_cwv(cls_milli=20, lcp_ms=400)
                note_usage_pct(150)
                note_stuck("ui.type")
                note_isolation_tier("kernel_sandbox")
                snap = snapshot()
                self.assertEqual(snap["sandbox_violations"], 1)
                self.assertEqual(snap["kernel_sandbox"]["violations"], 1)  # type: ignore[index]
                self.assertTrue(snap["cwv_last"]["passed"])  # type: ignore[index]
                self.assertEqual(snap["cwv_gate"]["lcp_ms"], 400)  # type: ignore[index]
                self.assertEqual(snap["usage_budget"]["pct"], 100)  # type: ignore[index]
                self.assertEqual(snap["stuck_detector"]["pattern"], "ui.type")  # type: ignore[index]
                self.assertEqual(snap["isolation_tier"], "kernel_sandbox")
                self.assertIn("dead_letters", snap["durable_queue"])  # type: ignore[operator]
                self.assertIn("binder_alive", snap["mobile_bridge"])  # type: ignore[operator]
                proc = subprocess.run(
                    [
                        sys.executable,
                        str(REPO_ROOT / "desktop-agent" / "chaos_desktop_daemon.py"),
                        "--status-json",
                        "--simulate-mobile-peer",
                    ],
                    capture_output=True,
                    text=True,
                    timeout=5,
                    check=False,
                    env={**os.environ, HUD_ENV: str(hud)},
                )
            finally:
                if old is None:
                    os.environ.pop(HUD_ENV, None)
                else:
                    os.environ[HUD_ENV] = old
        self.assertEqual(proc.returncode, 0, msg=proc.stdout + proc.stderr)
        report = json.loads(proc.stdout)
        self.assertTrue(report["within_500ms"])
        self.assertEqual(report["sandbox_violations"], 1)
        self.assertEqual(report["cwv_last"]["cls_milli"], 20)
        self.assertEqual(report["usage_budget"]["pct"], 100)
        self.assertEqual(report["stuck_detector"]["alert"], True)
        self.assertIn(report["isolation_tier"], ("kernel_sandbox", "sandbox", "host"))
        blob = json.dumps(report).lower()
        self.assertNotIn("private key", blob)
        self.assertNotIn(str(hud), blob)


if __name__ == "__main__":
    unittest.main()
