#!/usr/bin/env python3
"""#152 immutable isolation_tier pin on session resume (GHSA-h7m4-392w-vpjj, GHSA-f55r-3mcp-7vvh)."""
from __future__ import annotations

import importlib.util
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
        src = (REPO_ROOT / "desktop-agent" / "chaos_desktop_daemon.py").read_text(encoding="utf-8")
        self.assertIn('isolation_tier="kernel_sandbox" if sys.platform.startswith("linux") else "sandbox"', src)


if __name__ == "__main__":
    unittest.main()
