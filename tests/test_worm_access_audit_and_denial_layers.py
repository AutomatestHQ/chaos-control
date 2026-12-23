#!/usr/bin/env python3
"""WORM hash-chained audit records and denial-layer separation."""
from __future__ import annotations

import asyncio
from unittest import mock
import json
import os
import stat
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from core.audit_log import CampaignAuditLog


class WormAccessAuditTests(unittest.TestCase):
    def test_hash_chain_mode_and_denial_layers(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "audit.jsonl"
            log = CampaignAuditLog(path)
            first = log.append("access", {"decision": "DENY", "denial_layer": "PERIMETER_TRANSPORT"})
            second = log.append("access", {"decision": "DENY", "denial_layer": "LEASE_POLICY"})
            third = log.append("access", {"decision": "DENY", "denial_layer": "CONTENT_SCANNER"})
            self.assertEqual(first["prev_record_sha256"], "0" * 64)
            self.assertEqual(second["prev_record_sha256"], first["record_sha256"])
            self.assertEqual(third["prev_record_sha256"], second["record_sha256"])
            self.assertEqual(first["denial_layer"], "PERIMETER_TRANSPORT")
            mode = stat.S_IMODE(os.lstat(path).st_mode)
            self.assertEqual(mode, 0o600)
            lines = path.read_text(encoding="utf-8").splitlines()
            self.assertEqual(len(lines), 3)
            rec = json.loads(lines[1])
            self.assertEqual(rec["prev_record_sha256"], first["record_sha256"])
            resumed = CampaignAuditLog(path)
            fourth = resumed.append("access", {"decision": "DENY", "denial_layer": "LEASE_POLICY"})
            self.assertEqual(fourth["prev_record_sha256"], third["record_sha256"])

    def test_relay_401_writes_perimeter_worm_deny(self) -> None:
        relay_dir = str(REPO_ROOT / "relay-server")
        if relay_dir not in sys.path:
            sys.path.insert(0, relay_dir)
        import chaos_control_relay as relay

        with tempfile.TemporaryDirectory() as td:
            audit_path = Path(td) / "relay-access.jsonl"
            previous = os.environ.get("CHAOS_RELAY_AUDIT_PATH")
            os.environ["CHAOS_RELAY_AUDIT_PATH"] = str(audit_path)
            try:
                relay._audit_access_deny(error="Unauthorized", path="/rpc")
            finally:
                if previous is None:
                    os.environ.pop("CHAOS_RELAY_AUDIT_PATH", None)
                else:
                    os.environ["CHAOS_RELAY_AUDIT_PATH"] = previous
            self.assertTrue(audit_path.is_file())
            mode = stat.S_IMODE(os.lstat(audit_path).st_mode)
            self.assertEqual(mode, 0o600)
            rec = json.loads(audit_path.read_text(encoding="utf-8").splitlines()[0])
            payload = rec.get("data") if isinstance(rec.get("data"), dict) else rec
            self.assertEqual(payload["decision"], "DENY")
            self.assertEqual(payload["denial_layer"], "PERIMETER_TRANSPORT")
            self.assertEqual(payload["error"], "Unauthorized")
            self.assertEqual(payload["path"], "/rpc")

    def test_relay_401_default_path_writes_when_core_imports(self) -> None:
        from unittest import mock

        relay_dir = str(REPO_ROOT / "relay-server")
        if relay_dir not in sys.path:
            sys.path.insert(0, relay_dir)
        import chaos_control_relay as relay

        with tempfile.TemporaryDirectory() as td:
            previous = os.environ.pop("CHAOS_RELAY_AUDIT_PATH", None)
            try:
                with mock.patch.object(relay.tempfile, "gettempdir", return_value=td):
                    self.assertIsNotNone(relay._CampaignAuditLog)
                    relay._audit_access_deny(error="Unauthorized", path="/rpc")
                    audit_path = Path(td) / "chaos-control-relay" / "access.jsonl"
                    self.assertTrue(audit_path.is_file())
                    rec = json.loads(audit_path.read_text(encoding="utf-8").splitlines()[0])
                    payload = rec.get("data") if isinstance(rec.get("data"), dict) else rec
                    self.assertEqual(payload["denial_layer"], "PERIMETER_TRANSPORT")
                    self.assertEqual(stat.S_IMODE(os.lstat(audit_path).st_mode), 0o600)
            finally:
                if previous is not None:
                    os.environ["CHAOS_RELAY_AUDIT_PATH"] = previous

    def test_relay_audit_write_failure_is_not_silent(self) -> None:
        relay_dir = str(REPO_ROOT / "relay-server")
        if relay_dir not in sys.path:
            sys.path.insert(0, relay_dir)
        import chaos_control_relay as relay

        with tempfile.TemporaryDirectory() as td:
            blocker = Path(td) / "not-a-dir"
            blocker.write_text("x", encoding="utf-8")
            previous = os.environ.get("CHAOS_RELAY_AUDIT_PATH")
            os.environ["CHAOS_RELAY_AUDIT_PATH"] = str(blocker / "access.jsonl")
            try:
                with self.assertRaises(OSError):
                    relay._audit_access_deny(error="Unauthorized", path="/rpc")
            finally:
                if previous is None:
                    os.environ.pop("CHAOS_RELAY_AUDIT_PATH", None)
                else:
                    os.environ["CHAOS_RELAY_AUDIT_PATH"] = previous



    def test_ephemeral_relay_401_isolates_audit_from_global_tmpdir(self) -> None:
        import chaos_control_relay as relay

        async def _run() -> None:
            with tempfile.TemporaryDirectory() as td:
                global_audit = Path(td) / "chaos-control-relay" / "access.jsonl"
                env_backup = os.environ.pop("CHAOS_RELAY_AUDIT_PATH", None)
                try:
                    with mock.patch.object(relay.tempfile, "gettempdir", return_value=td):
                        state = relay.RelayState("a" * 64)
                        self.assertIsNotNone(state.access_audit_path)
                        audit_path = Path(state.access_audit_path)
                        self.assertNotEqual(audit_path, global_audit)
                        server = await asyncio.start_server(
                            lambda r, w: relay.handle_client(state, r, w),
                            "127.0.0.1",
                            0,
                        )
                        try:
                            port = server.sockets[0].getsockname()[1]
                            reader, writer = await asyncio.open_connection("127.0.0.1", port)
                            writer.write(
                                b"GET /devices HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n"
                            )
                            await writer.drain()
                            resp = await reader.read()
                            writer.close()
                            await writer.wait_closed()
                            self.assertIn(b"HTTP/1.1 401", resp)
                        finally:
                            server.close()
                            await server.wait_closed()

                        self.assertFalse(global_audit.exists())
                        self.assertTrue(audit_path.exists())
                        lines = [ln for ln in audit_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
                        self.assertTrue(lines)
                        rec = json.loads(lines[-1])
                        self.assertEqual(rec.get("event"), "access")
                        self.assertEqual(rec.get("data", {}).get("decision"), "DENY")
                        self.assertEqual(rec.get("denial_layer"), "PERIMETER_TRANSPORT")

                        await relay._shutdown_relay_state(state)
                        self.assertFalse(audit_path.exists())
                finally:
                    if env_backup is not None:
                        os.environ["CHAOS_RELAY_AUDIT_PATH"] = env_backup

        asyncio.run(_run())

if __name__ == "__main__":
    unittest.main()
