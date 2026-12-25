#!/usr/bin/env python3
"""Unit tests for CC-4 Zero-Port 0600 SSH Stdio Worker Handshake (Orca clean-room pattern)."""

from __future__ import annotations

import io
import os
import socket
import stat
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
for p in (REPO_ROOT, REPO_ROOT / "desktop-agent"):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

import ssh_stdio_worker as worker  # noqa: E402


class SshStdioWorkerTests(unittest.TestCase):
    def test_ready_sentinel_and_stdio_length_prefixed_framing(self) -> None:
        buf = io.StringIO()
        sentinel = worker.emit_ready_sentinel(buf)
        self.assertEqual(sentinel, "CHAOS-STDIO-WORKER v1 READY\n")
        self.assertEqual(buf.getvalue(), "CHAOS-STDIO-WORKER v1 READY\n")

        msg = {"jsonrpc": "2.0", "id": 1, "method": "ping", "params": {"ok": True}}
        raw = worker.encode_stdio_frame(msg)
        decoded = worker.read_stdio_frame(io.BytesIO(raw))
        self.assertEqual(decoded, msg)
        self.assertIsNone(worker.read_stdio_frame(io.BytesIO(b"")))

        with self.assertRaises(worker.SshStdioWorkerError):
            worker.read_stdio_frame(io.BytesIO(b"\x00\x00"))

    def test_third_party_splice_relay_and_wildcard_tcp_forbidden(self) -> None:
        for bad in ("wss://relay.onorca.dev/s/123", "onorca.dev", "0.0.0.0:9999", "tcp://127.0.0.1:8080"):
            with self.assertRaises(worker.SshStdioWorkerError, msg=bad):
                worker.assert_no_third_party_splice_relay(bad)

    @unittest.skipUnless(hasattr(socket, "AF_UNIX") and os.name == "posix", "POSIX AF_UNIX required")
    def test_bind_private_unix_socket_0600_and_restores_umask(self) -> None:
        before = os.umask(0o022)
        os.umask(before)
        with tempfile.TemporaryDirectory(prefix="ccw-") as td:
            srv, sock_path = worker.bind_private_unix_socket(td, "session-alpha")
            try:
                self.assertEqual(srv.family, socket.AF_UNIX)
                st = os.lstat(sock_path)
                self.assertEqual(stat.S_IMODE(st.st_mode), 0o600)
                after = os.umask(before)
                os.umask(before)
                self.assertEqual(after, before)
            finally:
                srv.close()
                sock_path.unlink(missing_ok=True)


if __name__ == "__main__":
    unittest.main()
