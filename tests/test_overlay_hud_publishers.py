"""Live overlay HUD publishers and fail-closed handlers for Terminal 147-150."""
from __future__ import annotations

import json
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
DESKTOP = REPO_ROOT / "desktop-agent"
if str(DESKTOP) not in sys.path:
    sys.path.insert(0, str(DESKTOP))

from core.overlay_runtime import (  # noqa: E402
    capture_shadow,
    note_diff,
    put_memfs,
    register_child,
)
from core.terminal_hud_status import ENV_STATUS_FILE as HUD_ENV  # noqa: E402
from core.terminal_hud_status import snapshot  # noqa: E402


class OverlayHudPublisherTests(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory()
        self.root = Path(self._td.name)
        self.overlay = self.root / "overlay"
        self.workspace = self.root / "ws"
        self.hud = self.root / "hud.json"
        self.workspace.mkdir()
        self._old = {
            "CHAOS_CONTROL_OVERLAY_DIR": os.environ.get("CHAOS_CONTROL_OVERLAY_DIR"),
            "CHAOS_CONTROL_OVERLAY_WORKSPACE": os.environ.get("CHAOS_CONTROL_OVERLAY_WORKSPACE"),
            HUD_ENV: os.environ.get(HUD_ENV),
        }
        os.environ["CHAOS_CONTROL_OVERLAY_DIR"] = str(self.overlay)
        os.environ["CHAOS_CONTROL_OVERLAY_WORKSPACE"] = str(self.workspace)
        os.environ[HUD_ENV] = str(self.hud)

    def tearDown(self) -> None:
        for key, value in self._old.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value
        self._td.cleanup()

    def _executor(self):
        import shaft_mcp_bridge as bridge

        return bridge.DesktopBatchExecutor(
            nickname="workstation",
            device_spki_sha256="a" * 64,
            allowed_workspace_roots=[self.workspace],
            platform_name="linux",
        )

    def test_status_json_publishes_redacted_overlay_fields(self) -> None:
        secret = "BEGIN " + "PRIVATE KEY\n" + ("A" * 80)
        note_diff(
            added=2,
            changed=1,
            removed=0,
            preview=("step " + secret + " " + ("x" * 2500)),
            recovery_note="retry child",
        )
        put_memfs("block-one")
        snap = snapshot()
        self.assertEqual(snap["diff_state"]["added"], 2)  # type: ignore[index]
        self.assertLessEqual(len(snap["diff_state"]["preview"]), 2000)  # type: ignore[index]
        self.assertNotIn("PRIVATE KEY", snap["diff_state"]["preview"])  # type: ignore[index]
        self.assertGreaterEqual(snap["memfs"]["max_chars"], 1)  # type: ignore[index]
        self.assertIn("used_chars", snap["memfs"])  # type: ignore[operator]
        self.assertIn("recompile_needed", snap["memfs"])  # type: ignore[operator]
        self.assertIn("tool_calls", snap["otel"])  # type: ignore[operator]
        self.assertTrue(self.hud.is_file())
        self.assertLessEqual(self.hud.stat().st_size, 4096)
        published = json.loads(self.hud.read_text(encoding="utf-8"))
        self.assertIn("diff_state", published)
        self.assertIn("memfs", published)
        self.assertIn("otel", published)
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
            env=os.environ.copy(),
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stdout + proc.stderr)
        report = json.loads(proc.stdout)
        self.assertEqual(report["diff_state"]["added"], 2)
        self.assertLessEqual(len(report["diff_state"]["preview"]), 2000)
        self.assertNotIn("PRIVATE KEY", json.dumps(report))
        self.assertIn("memfs", report)
        self.assertIn("otel", report)

    def test_live_workspace_diff_publishes_without_stored_note(self) -> None:
        (self.workspace / "added.txt").write_text("one", encoding="utf-8")
        snap = snapshot()
        self.assertGreaterEqual(snap["diff_state"]["added"], 1)  # type: ignore[index]
        self.assertIn("added.txt", snap["diff_state"]["preview"])  # type: ignore[index]
        self.assertLessEqual(len(snap["diff_state"]["preview"]), 2000)  # type: ignore[index]

    def test_missing_transport_pin_fails_closed(self) -> None:
        exe = self._executor()
        refused = exe.execute_step({"cmd": "otel.loop_halt"})
        self.assertEqual(refused["error_code"], "TRANSPORT_PIN_REQUIRED")
        self.assertFalse(snapshot()["otel"]["loop_warning"])  # type: ignore[index]

    def test_symlink_overlay_state_fails_closed(self) -> None:
        self.overlay.mkdir()
        secret = self.root / "secret.txt"
        secret.write_text("keep-me", encoding="utf-8")
        (self.overlay / "state.json").symlink_to(secret)
        snap = snapshot()
        self.assertEqual(snap["diff_state"]["added"], 0)  # type: ignore[index]
        self.assertEqual(secret.read_text(encoding="utf-8"), "keep-me")

    def test_live_cancel_restore_recompile_and_halt(self) -> None:
        target = self.workspace / "note.txt"
        target.write_text("before", encoding="utf-8")
        snapshot_id = capture_shadow()
        self.assertTrue(snapshot_id)
        target.write_text("after", encoding="utf-8")
        child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
        try:
            register_child("child-1", pid=child.pid, parent_session_id="parent-1")
            exe = self._executor()
            refused = exe.execute_step(
                {
                    "op": "subordinate.cancel",
                    "child_id": "child-1",
                    "parent_session_id": "parent-1",
                    "transport": "mtls-1.3-spki",
                    "parent_stop": True,
                }
            )
            self.assertEqual(refused["error_code"], "PARENT_STOP_FORBIDDEN")
            self.assertIsNone(child.poll())
            cancelled = exe.execute_step(
                {
                    "cmd": "subordinate.cancel",
                    "child_id": "child-1",
                    "parent_session_id": "parent-1",
                    "transport": "mtls-1.3-spki",
                    "parent_stop": False,
                }
            )
            self.assertTrue(cancelled["ok"], cancelled)
            self.assertTrue(cancelled["parent_alive"])
            deadline = time.time() + 3
            while child.poll() is None and time.time() < deadline:
                time.sleep(0.05)
            self.assertIsNotNone(child.poll())
            bad_transport = exe.execute_step(
                {
                    "cmd": "workspace.shadow_restore",
                    "snapshot_id": snapshot_id,
                    "transport": "https",
                }
            )
            self.assertEqual(bad_transport["error_code"], "TRANSPORT_PIN_REQUIRED")
            restored = exe.execute_step(
                {
                    "cmd": "workspace.shadow_restore",
                    "snapshot_id": snapshot_id,
                    "transport": "mtls-1.3-spki",
                }
            )
            self.assertTrue(restored["ok"], restored)
            self.assertEqual(target.read_text(encoding="utf-8"), "before")
            self.assertEqual(len(restored["readback_sha256"]), 64)
            put_memfs("needs-recompile")
            recompiled = exe.execute_step(
                {"cmd": "memfs.recompile", "transport": "mtls-1.3-spki", "cloud_key_upload": False}
            )
            self.assertTrue(recompiled["ok"], recompiled)
            self.assertFalse(recompiled["cloud_key_upload"])
            self.assertFalse(snapshot()["memfs"]["recompile_needed"])  # type: ignore[index]
            halted = exe.execute_step(
                {"cmd": "otel.loop_halt", "transport": "mtls-1.3-spki", "remote_tunnel": False}
            )
            self.assertTrue(halted["ok"], halted)
            blocked = exe.execute_step({"cmd": "desktop.window_list"})
            self.assertEqual(blocked["error_code"], "LOOP_HALTED")
            self.assertTrue(snapshot()["otel"]["loop_warning"])  # type: ignore[index]
            hud = snapshot()
            self.assertTrue(hud["subordinate"]["action_capability"])  # type: ignore[index]
            self.assertEqual(hud["subordinate"]["snapshot_id"], snapshot_id)  # type: ignore[index]
        finally:
            if child.poll() is None:
                child.kill()
                child.wait(timeout=3)

    def test_overlay_dir_symlink_fails_closed(self) -> None:
        real = self.root / "real-overlay"
        real.mkdir()
        (real / "state.json").write_text(
            '{"diff_state":{"added":3,"changed":0,"removed":0,"preview":"FROMREAL","recovery_note":""}}',
            encoding="utf-8",
        )
        link = self.root / "overlay-link"
        link.symlink_to(real)
        os.environ["CHAOS_CONTROL_OVERLAY_DIR"] = str(link)
        snap = snapshot()
        self.assertEqual(snap["diff_state"]["added"], 0)  # type: ignore[index]
        self.assertNotIn("FROMREAL", snap["diff_state"]["preview"])  # type: ignore[index]

    def test_hud_redacts_password_and_personal_path(self) -> None:
        note_diff(preview="password=hunter2 path=/home/example/secret.txt", recovery_note="")
        snap = snapshot()
        blob = json.dumps(snap)
        self.assertNotIn("hunter2", blob)
        self.assertNotIn("/home/example/secret.txt", blob)
        published = json.loads(self.hud.read_text(encoding="utf-8"))
        published_blob = json.dumps(published)
        self.assertNotIn("hunter2", published_blob)
        self.assertNotIn("/home/example/secret.txt", published_blob)

    def test_hud_redacts_password_words_and_root_tilde_paths(self) -> None:
        note_diff(preview="the password is hunter2 /root/.ssh/id_rsa ~/secret", recovery_note="")
        snap = snapshot()
        blob = json.dumps(snap)
        self.assertNotIn("hunter2", blob)
        self.assertNotIn("/root/.ssh/id_rsa", blob)
        self.assertNotIn("~/secret", blob)
        published = json.loads(self.hud.read_text(encoding="utf-8"))
        published_blob = json.dumps(published)
        self.assertNotIn("hunter2", published_blob)
        self.assertNotIn("/root/.ssh/id_rsa", published_blob)
        self.assertNotIn("~/secret", published_blob)

    def test_live_status_captures_shadow_for_restore(self) -> None:
        target = self.workspace / "note.txt"
        target.write_text("before", encoding="utf-8")
        hud = snapshot()
        snapshot_id = hud["subordinate"]["snapshot_id"]  # type: ignore[index]
        self.assertTrue(snapshot_id)
        target.write_text("after", encoding="utf-8")
        restored = self._executor().execute_step(
            {
                "cmd": "workspace.shadow_restore",
                "snapshot_id": snapshot_id,
                "transport": "mtls-1.3-spki",
            }
        )
        self.assertTrue(restored["ok"], restored)
        self.assertEqual(target.read_text(encoding="utf-8"), "before")

    def test_live_status_json_snapshots_cwd_without_workspace_env(self) -> None:
        target = self.workspace / "cwd.txt"
        target.write_text("before", encoding="utf-8")
        env = os.environ.copy()
        env.pop("CHAOS_CONTROL_OVERLAY_WORKSPACE", None)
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
            cwd=str(self.workspace),
            env=env,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stdout + proc.stderr)
        report = json.loads(proc.stdout)
        snapshot_id = report["subordinate"]["snapshot_id"]
        self.assertTrue(snapshot_id)
        self.assertTrue((self.overlay / "shadow" / snapshot_id).is_dir())
        target.write_text("after", encoding="utf-8")
        restored = self._executor().execute_step(
            {
                "cmd": "workspace.shadow_restore",
                "snapshot_id": snapshot_id,
                "transport": "mtls-1.3-spki",
            }
        )
        self.assertTrue(restored["ok"], restored)
        self.assertEqual(target.read_text(encoding="utf-8"), "before")

    def test_overlay_dir_symlink_restore_and_halt_fail_closed(self) -> None:
        target = self.workspace / "note.txt"
        target.write_text("before", encoding="utf-8")
        snapshot_id = capture_shadow()
        self.assertTrue(snapshot_id)
        target.write_text("after", encoding="utf-8")
        real = self.overlay
        self.assertTrue(real.is_dir())
        link = self.root / "overlay-link"
        link.symlink_to(real)
        os.environ["CHAOS_CONTROL_OVERLAY_DIR"] = str(link)
        restored = self._executor().execute_step(
            {
                "cmd": "workspace.shadow_restore",
                "snapshot_id": snapshot_id,
                "transport": "mtls-1.3-spki",
            }
        )
        self.assertEqual(restored["error_code"], "SYMLINK_REFUSED")
        self.assertEqual(target.read_text(encoding="utf-8"), "after")
        halted = self._executor().execute_step(
            {"cmd": "otel.loop_halt", "transport": "mtls-1.3-spki", "remote_tunnel": False}
        )
        self.assertEqual(halted["error_code"], "SYMLINK_REFUSED")
        os.environ["CHAOS_CONTROL_OVERLAY_DIR"] = str(real)
        self.assertFalse(snapshot()["otel"]["loop_warning"])  # type: ignore[index]

    def test_cancel_does_not_claim_stop_while_child_ignores_sigterm(self) -> None:
        child = subprocess.Popen(
            [sys.executable, "-c", "import signal,time; signal.signal(signal.SIGTERM, signal.SIG_IGN); time.sleep(30)"]
        )
        try:
            time.sleep(0.2)
            register_child("stubborn", pid=child.pid, parent_session_id="parent-1")
            cancelled = self._executor().execute_step(
                {
                    "cmd": "subordinate.cancel",
                    "child_id": "stubborn",
                    "parent_session_id": "parent-1",
                    "transport": "mtls-1.3-spki",
                    "parent_stop": False,
                }
            )
            self.assertTrue(cancelled["ok"], cancelled)
            self.assertTrue(cancelled["child_stopped"])
            self.assertIsNotNone(child.poll())
        finally:
            if child.poll() is None:
                child.kill()
                child.wait(timeout=3)

    def test_live_acp_cancel_stops_worker_pid(self) -> None:
        child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
        try:
            class _Proc:
                pid = child.pid

            class _Transport:
                proc = _Proc()

            class _State:
                status = "ACTIVE"
                pid = child.pid

            class _Mux:
                transport = _Transport()
                state = _State()

                def start(self, cwd: str) -> str:
                    return "sess-live"

            class _Runtime:
                def open_acp_worker(self, profile, lease, *, transport=None):
                    return _Mux()

            exe = self._executor()
            exe.acp_runtime = _Runtime()
            started = exe._run_acp_worker("opencode", {"cwd": str(self.workspace)})
            self.assertTrue(started["ok"], started)
            hud = snapshot()
            self.assertEqual(hud["subordinate"]["child_id"], "sess-live")  # type: ignore[index]
            cancelled = exe.execute_step(
                {
                    "cmd": "subordinate.cancel",
                    "child_id": "sess-live",
                    "parent_session_id": "workstation",
                    "transport": "mtls-1.3-spki",
                    "parent_stop": False,
                }
            )
            self.assertTrue(cancelled["ok"], cancelled)
            deadline = time.time() + 3
            while child.poll() is None and time.time() < deadline:
                time.sleep(0.05)
            self.assertIsNotNone(child.poll())
        finally:
            if child.poll() is None:
                child.kill()
                child.wait(timeout=3)


if __name__ == "__main__":
    unittest.main()
