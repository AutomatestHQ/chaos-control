"""Unit tests for v4.0.1 monotonic versioning, #186 version drift, and #187 WS keepalive."""
from __future__ import annotations

import asyncio
import importlib.util
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))
if str(REPO_ROOT / "scripts" / "release") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "scripts" / "release"))
if str(REPO_ROOT / "desktop-agent") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "desktop-agent"))

import bump_version
from core.session_lock import SessionLockTable
from core.version import APP_VERSION, APP_VERSION_CODE, RELEASE_HISTORY


class TestV401Versioning(unittest.TestCase):
    def test_current_version_and_history_monotonicity(self) -> None:
        self.assertGreaterEqual(bump_version.parse_semver(APP_VERSION), (4, 0, 1))
        self.assertGreaterEqual(APP_VERSION_CODE, 36)
        self.assertGreaterEqual(len(RELEASE_HISTORY), 2)
        self.assertIn(("4.0.0", 35), RELEASE_HISTORY)

    def test_check_version_parity_repo_passes(self) -> None:
        errors = bump_version.check_version_parity(REPO_ROOT, require_unreleased=False, check_git_tags=True)
        self.assertEqual(errors, [])

    def test_parse_semver(self) -> None:
        self.assertEqual(bump_version.parse_semver("4.0.1"), (4, 0, 1))
        with self.assertRaises(ValueError):
            bump_version.parse_semver("4.0")
        with self.assertRaises(ValueError):
            bump_version.parse_semver("v4.0.1")

    def test_bump_release_version_and_duplicate_tag_rejection(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "core").mkdir(parents=True)
            (root / "android-app" / "src" / "main").mkdir(parents=True)
            (root / "core" / "version.py").write_text(
                'APP_VERSION = "4.0.1"\n'
                "APP_VERSION_CODE = 36\n"
                "RELEASE_HISTORY: tuple[tuple[str, int], ...] = (\n"
                '    ("3.2.0", 34),\n'
                '    ("4.0.0", 35),\n'
                ")\n",
                encoding="utf-8",
            )
            (root / "android-app" / "src" / "main" / "AndroidManifest.xml").write_text(
                '<manifest android:versionCode="36" android:versionName="4.0.1"></manifest>\n',
                encoding="utf-8",
            )
            subprocess.run(["git", "init"], cwd=str(root), check=True, capture_output=True)
            subprocess.run(["git", "config", "user.email", "test@example.com"], cwd=str(root), check=True)
            subprocess.run(["git", "config", "user.name", "Test"], cwd=str(root), check=True)
            subprocess.run(["git", "add", "-A"], cwd=str(root), check=True)
            subprocess.run(["git", "commit", "-m", "init"], cwd=str(root), check=True, capture_output=True)
            subprocess.run(["git", "tag", "v4.0.0"], cwd=str(root), check=True)

            # Before tagging v4.0.1, require_unreleased passes
            self.assertEqual(bump_version.check_version_parity(root, require_unreleased=True), [])

            # Once v4.0.1 tag exists, require_unreleased fails closed
            subprocess.run(["git", "tag", "v4.0.1"], cwd=str(root), check=True)
            errs_tagged = bump_version.check_version_parity(root, require_unreleased=True)
            self.assertTrue(any("v4.0.1 already exists" in e for e in errs_tagged), errs_tagged)

            # Bumping patch advances cleanly to 4.0.2 / 37 and passes require_unreleased again
            res = bump_version.bump_release_version(root, bump="patch")
            self.assertEqual(res["app_version"], "4.0.2")
            self.assertEqual(res["app_version_code"], 37)
            self.assertEqual(bump_version.check_version_parity(root, require_unreleased=True), [])

            res2 = bump_version.bump_release_version(root, bump="minor")
            self.assertEqual(res2["app_version"], "4.1.0")
            self.assertEqual(res2["app_version_code"], 38)
            self.assertEqual(bump_version.check_version_parity(root, require_unreleased=True), [])

    def test_stale_hardcoded_version_and_manifest_drift_detected(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "core").mkdir(parents=True)
            (root / "scripts").mkdir(parents=True)
            (root / "android-app" / "src" / "main").mkdir(parents=True)
            (root / "core" / "version.py").write_text(
                'APP_VERSION = "4.0.1"\n'
                "APP_VERSION_CODE = 36\n"
                'RELEASE_HISTORY: tuple[tuple[str, int], ...] = (("4.0.0", 35),)\n',
                encoding="utf-8",
            )
            (root / "android-app" / "src" / "main" / "AndroidManifest.xml").write_text(
                '<manifest android:versionCode="35" android:versionName="4.0.0"></manifest>\n',
                encoding="utf-8",
            )
            (root / "scripts" / "chaos_control.py").write_text('"version": "3.2",\n', encoding="utf-8")
            (root / "core" / "session_lock.py").write_text('def acquire(version: str = "4.0.0"): pass\n', encoding="utf-8")
            errs = bump_version.check_version_parity(root, check_git_tags=False)
            self.assertTrue(any("versionName" in e for e in errs), errs)
            self.assertTrue(any("versionCode" in e for e in errs), errs)
            self.assertTrue(any("3.2" in e for e in errs), errs)
            self.assertTrue(any("4.0.0" in e for e in errs), errs)

    def test_session_lock_uses_app_version(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            table = SessionLockTable(root=td)
            table.acquire("desktop-workstation")
            try:
                on_disk = json.loads((Path(td) / "session-desktop-workstation.lock").read_text(encoding="utf-8"))
                self.assertEqual(on_disk["version"], APP_VERSION)
            finally:
                table.release("desktop-workstation")


class TestV401DaemonKeepalive(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        spec = importlib.util.spec_from_file_location(
            "chaos_desktop_daemon_v401_test",
            str(REPO_ROOT / "desktop-agent" / "chaos_desktop_daemon.py"),
        )
        assert spec and spec.loader
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        cls.daemon_mod = mod

    def test_constants(self) -> None:
        self.assertEqual(self.daemon_mod.WS_HTTP_KEEPALIVE_INTERVAL_S, 600.0)
        self.assertEqual(self.daemon_mod.COLD_WAKE_HEARTBEAT_TIMEOUT_S, 35.0)

    def test_read_message_clean_eof_at_frame_boundary(self) -> None:
        client = object.__new__(self.daemon_mod.DesktopRelayWsClient)
        client.read_timeout_s = 10.0

        async def _fake_read(_reader):
            raise asyncio.IncompleteReadError(partial=b"", expected=2)

        with mock.patch.object(self.daemon_mod, "_ws_read_server_frame", _fake_read):
            result = asyncio.run(client._read_message(mock.MagicMock(), mock.MagicMock()))
        self.assertIsNone(result)

    def test_read_message_truncated_frame_raises(self) -> None:
        client = object.__new__(self.daemon_mod.DesktopRelayWsClient)
        client.read_timeout_s = 10.0

        async def _fake_read(_reader):
            raise asyncio.IncompleteReadError(partial=b"\x81", expected=2)

        with mock.patch.object(self.daemon_mod, "_ws_read_server_frame", _fake_read):
            with self.assertRaises(asyncio.IncompleteReadError):
                asyncio.run(client._read_message(mock.MagicMock(), mock.MagicMock()))

    def test_ws_connected_periodic_http_keepalive_and_cold_wake_timeout(self) -> None:
        daemon = object.__new__(self.daemon_mod.StandaloneDesktopDaemon)
        daemon.relay_url = "https://relay.example.invalid"
        daemon.relay_secret = "a" * 32
        daemon.nickname = "workstation"
        daemon.device_entry = {"platform": "linux", "device_id": "dev-1", "capabilities": [], "spki_sha256": "0" * 64}
        daemon.executor = mock.MagicMock()
        daemon.executor.get_readiness.return_value = {"background_ready": True}
        daemon.heartbeat_interval_s = 15.0
        daemon.ws_http_keepalive_s = 600.0
        daemon.heartbeat_timeout_s = 10.0
        daemon.idle_timeout_s = 120.0
        daemon._ws_connected = False
        daemon._last_heartbeat_mono = 0.0
        daemon._pending_reconnect = False
        daemon.disconnected_by_user = False
        daemon._disconnect_epoch = 0
        daemon._state_lock = mock.MagicMock()
        daemon._state_lock.__enter__.return_value = None
        daemon._state_lock.__exit__.return_value = False
        daemon.registry = mock.MagicMock()
        daemon.registry.get_active_device.return_value = {"nickname": "workstation"}
        daemon.registry.is_spki_revoked.return_value = False
        daemon._list_pending_task_files = lambda: []

        seen_timeouts: list[float] = []

        class _FakeResp:
            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

            def read(self) -> bytes:
                return json.dumps({"ok": True, "nickname": "workstation", "disconnected_by_user": False}).encode("utf-8")

        def _fake_urlopen(_req, timeout=None):
            seen_timeouts.append(timeout)
            return _FakeResp()

        with mock.patch("urllib.request.urlopen", side_effect=_fake_urlopen):
            # Cold wake (_ws_connected=False) uses 35.0s
            daemon.send_heartbeat_once()
            self.assertEqual(seen_timeouts[-1], 35.0)

            # Warm WS keepalive (_ws_connected=True) uses 10.0s
            daemon._ws_connected = True
            daemon.send_heartbeat_once()
            self.assertEqual(seen_timeouts[-1], 10.0)

            # Tick 1 with _last_heartbeat_mono == 0.0 initializes timer without probing
            seen_timeouts.clear()
            daemon._last_heartbeat_mono = 0.0
            daemon.process_queue_once()
            self.assertEqual(seen_timeouts, [])
            self.assertGreater(daemon._last_heartbeat_mono, 0.0)

            # After 601s elapsed while _ws_connected=True, periodic HTTP keepalive fires
            daemon._last_heartbeat_mono -= 601.0
            daemon.process_queue_once()
            self.assertEqual(seen_timeouts, [10.0])


if __name__ == "__main__":
    unittest.main()
