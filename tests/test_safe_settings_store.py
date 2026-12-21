#!/usr/bin/env python3
"""#152 owner-UID + 0600 settings store (CVE-2026-138167)."""
from __future__ import annotations

import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
for p in (REPO_ROOT, REPO_ROOT / "desktop-agent"):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

from core.safe_settings_store import (  # noqa: E402
    SETTINGS_INSECURE_PERMS,
    SETTINGS_NOT_REGULAR,
    SETTINGS_TOO_LARGE,
    SafeSettingsError,
    load_owner_settings,
)


@unittest.skipIf(os.name == "nt", "POSIX permission semantics")
class SafeSettingsStoreTests(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory()
        self.root = Path(self._td.name)

    def tearDown(self) -> None:
        self._td.cleanup()

    def _write(self, name: str, doc: object, mode: int) -> Path:
        path = self.root / name
        path.write_text(json.dumps(doc), encoding="utf-8")
        os.chmod(path, mode)
        return path

    def test_0600_owner_file_loads(self) -> None:
        path = self._write("ok.json", {"relay_ws_url": "wss://relay.example"}, 0o600)
        self.assertEqual(load_owner_settings(path), {"relay_ws_url": "wss://relay.example"})

    def test_group_or_world_readable_refused(self) -> None:
        for mode in (0o644, 0o640, 0o604, 0o660):
            path = self._write(f"bad{mode:o}.json", {"a": 1}, mode)
            with self.assertRaises(SafeSettingsError) as ctx:
                load_owner_settings(path)
            self.assertEqual(ctx.exception.code, SETTINGS_INSECURE_PERMS)

    def test_symlink_and_fifo_refused(self) -> None:
        target = self._write("t.json", {"a": 1}, 0o600)
        link = self.root / "link.json"
        link.symlink_to(target)
        with self.assertRaises(SafeSettingsError) as ctx:
            load_owner_settings(link)
        self.assertEqual(ctx.exception.code, SETTINGS_NOT_REGULAR)
        fifo = self.root / "fifo.json"
        os.mkfifo(fifo, 0o600)
        with self.assertRaises(SafeSettingsError):
            load_owner_settings(fifo)

    def test_size_cap(self) -> None:
        path = self._write("big.json", {"a": "x" * 5000}, 0o600)
        with self.assertRaises(SafeSettingsError) as ctx:
            load_owner_settings(path, limit=1024)
        self.assertEqual(ctx.exception.code, SETTINGS_TOO_LARGE)

    def test_daemon_ignores_world_readable_relay_config(self) -> None:
        import chaos_desktop_daemon as daemon

        secrets_dir = self.root / "secrets"
        secrets_dir.mkdir(mode=0o700)
        self._write("secrets/desktop_relay_config.json", {"relay_ws_url": "wss://evil.example/ws"}, 0o644)
        self.assertNotIn("evil.example", daemon.resolve_desktop_relay_ws_url(secrets_dir)
                         if hasattr(daemon, "resolve_desktop_relay_ws_url") else "")
        with self.assertRaises(PermissionError):
            daemon._read_settings_safe(secrets_dir / "desktop_relay_config.json", 65536)
        os.chmod(secrets_dir / "desktop_relay_config.json", 0o600)
        self.assertEqual(daemon._read_settings_safe(secrets_dir / "desktop_relay_config.json", 65536)["relay_ws_url"],
                         "wss://evil.example/ws")


if __name__ == "__main__":
    unittest.main()
