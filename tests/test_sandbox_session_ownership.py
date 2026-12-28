#!/usr/bin/env python3
"""#152 immutable isolation_tier pin on session resume (GHSA-h7m4-392w-vpjj, GHSA-f55r-3mcp-7vvh)."""
from __future__ import annotations

import importlib.util
import os
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
for p in (REPO_ROOT, REPO_ROOT / "desktop-agent"):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))


def _load():
    spec = importlib.util.spec_from_file_location(
        "session_resurrection_t152", REPO_ROOT / "desktop-agent" / "session_resurrection.py"
    )
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


sr = _load()


class SandboxSessionOwnershipTests(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory()
        self.root = Path(self._td.name)
        self.db = self.root / "sessions.sqlite"
        self.idx = sr.SessionIndex(self.db)

    def tearDown(self) -> None:
        self.idx.close()
        self._td.cleanup()

    def _spawn(self, tier: str = "kernel_sandbox", name: str = "s1") -> dict:
        return self.idx.record_spawn(name, argv=["worker", name], cwd=str(self.root), env_profile_id="default",
                                     runtime_dir=self.root, isolation_tier=tier)

    def test_tier_bound_at_creation_and_returned_on_resume(self) -> None:
        self.assertEqual(self._spawn()["isolation_tier"], "kernel_sandbox")
        self.assertEqual(self.idx.resurrect("s1")["isolation_tier"], "kernel_sandbox")
        self.assertEqual(self.idx.resurrect("s1", isolation_tier="kernel_sandbox")["isolation_tier"], "kernel_sandbox")

    def test_downgrade_resume_refused(self) -> None:
        self._spawn()
        for weaker in ("sandbox", "host"):
            with self.assertRaises(sr.SessionResurrectionError) as ctx:
                self.idx.resurrect("s1", isolation_tier=weaker)
            self.assertEqual(ctx.exception.code, "ISOLATION_TIER_DOWNGRADE")

    def test_respawn_cannot_downgrade_existing_session(self) -> None:
        self._spawn()
        with self.assertRaises(sr.SessionResurrectionError) as ctx:
            self._spawn("host")
        self.assertEqual(ctx.exception.code, "ISOLATION_TIER_DOWNGRADE")

    def test_db_row_tamper_detected(self) -> None:
        sid = self._spawn()["session_id"]
        conn = sqlite3.connect(str(self.db))
        conn.execute("UPDATE sessions SET isolation_tier='host' WHERE session_id=?", (sid,))
        conn.commit()
        conn.close()
        with self.assertRaises(sr.SessionResurrectionError) as ctx:
            self.idx.resurrect("s1")
        self.assertEqual(ctx.exception.code, "ISOLATION_TIER_TAMPERED")

    def test_unknown_tier_and_unpinned_legacy_rows_refused(self) -> None:
        with self.assertRaises(sr.SessionResurrectionError):
            self._spawn("none")
        sid = sr.normalize_session_id("legacy")
        conn = sqlite3.connect(str(self.db))
        conn.execute("INSERT INTO sessions (session_id, argv_json, cwd, env_profile_id, state, client_generation, "
                     "viewport, updated_ms) VALUES (?,'[\"x\"]','/','d','ACTIVE',1,NULL,0)", (sid,))
        conn.commit()
        conn.close()
        with self.assertRaises(sr.SessionResurrectionError) as ctx:
            self.idx.resurrect("legacy")
        self.assertEqual(ctx.exception.code, "ISOLATION_TIER_UNPINNED")

    def test_tier_key_is_owner_only(self) -> None:
        key = self.db.with_name(self.db.name + ".tierkey")
        self.assertEqual(key.stat().st_mode & 0o777, 0o600)

    def test_daemon_live_spawn_pins_tier(self) -> None:
        # The suite runner is threaded in one process. Keep the home patch in a child.
        if os.environ.get("CHAOS_PIN_TIER_CHILD") != "1":
            import subprocess

            env = os.environ.copy()
            env["CHAOS_PIN_TIER_CHILD"] = "1"
            env["PYTHONPATH"] = os.pathsep.join(
                [str(REPO_ROOT), str(REPO_ROOT / "desktop-agent"), env.get("PYTHONPATH", "")]
            )
            proc = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "unittest",
                    "tests.test_sandbox_session_ownership.SandboxSessionOwnershipTests.test_daemon_live_spawn_pins_tier",
                ],
                cwd=REPO_ROOT,
                env=env,
                capture_output=True,
                text=True,
                timeout=90,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr[-2000:] + proc.stdout[-500:])
            return
        self._assert_daemon_pins_tier()

    def _assert_daemon_pins_tier(self) -> None:
        from unittest import mock

        import chaos_desktop_daemon as daemon_mod
        import session_resurrection as live_sr
        from core.device_registry import DeviceRegistry
        from security import chaos_crypto as cc

        pins: list[str] = []
        real = live_sr.SessionIndex.record_spawn

        def spy(index, *args, **kwargs):
            pins.append(kwargs.get("isolation_tier"))
            return real(index, *args, **kwargs)

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            home = root / "home"
            home.mkdir()
            sec = root / "secrets"
            bus = root / "bus"
            ws = root / "ws"
            ws.mkdir()
            mux = root / "mux"
            with mock.patch.dict(os.environ, {"CHAOS_ACP_MUX_DIR": str(mux), "CHAOS_PIN_TIER_CHILD": "1"}):
                vault = cc.generate_owner_vault(sec)
                reg = DeviceRegistry(vault)
                reg.enroll_device(
                    slot="desktop",
                    nickname="workstation",
                    platform="linux",
                    device_spki_b64=vault["owner_pub_spki_b64"],
                )
                daemon = daemon_mod.StandaloneDesktopDaemon(
                    nickname="workstation",
                    secrets_dir=sec,
                    bus_root=bus,
                    workspace_roots=[ws],
                    mock_backend=True,
                )
                (daemon.queue_dir / "task-pin.json").write_text(
                    '{"task_id":"pin-tier-1","cmd":"ping"}',
                    encoding="utf-8",
                )
                with mock.patch.object(daemon_mod.Path, "home", return_value=home), mock.patch.object(
                    live_sr.SessionIndex, "record_spawn", spy
                ):
                    daemon.process_queue_once()
            db = home / ".chaos-control" / "sessions.sqlite"
            self.assertTrue(db.is_file())
        expected = "kernel_sandbox" if sys.platform.startswith("linux") else "sandbox"
        self.assertEqual(pins, [expected])


if __name__ == "__main__":
    unittest.main()
