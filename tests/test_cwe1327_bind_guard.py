#!/usr/bin/env python3
"""#152 CWE-1327 bind refusal (CVE-2026-112346 / GHSA-rp7h-crm7-h5qj)."""
from __future__ import annotations

import asyncio
import importlib.util
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
for p in (REPO_ROOT, REPO_ROOT / "relay-server"):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

from core.bind_guard import CWE1327_UNAUTHENTICATED_BIND, BindRefused, preflight_bind  # noqa: E402

WILDCARD_V4 = ".".join(["0"] * 4)
EXPOSED = (WILDCARD_V4, "", "::", "[::]", "*", "192.168.1.10", "10.0.0.5", "example.org", "fe80::1%eth0")


class Cwe1327BindGuardTests(unittest.TestCase):
    def test_unauthenticated_exposed_binds_refused(self) -> None:
        for host in EXPOSED:
            with self.assertRaises(BindRefused, msg=host) as ctx:
                preflight_bind(host, authenticated=False)
            self.assertEqual(ctx.exception.code, CWE1327_UNAUTHENTICATED_BIND)

    def test_loopback_always_allowed_and_authenticated_exposed_allowed(self) -> None:
        for host in ("127.0.0.1", "::1", "localhost", "127.0.0.2"):
            self.assertEqual(preflight_bind(host, authenticated=False), host)
        self.assertEqual(preflight_bind(WILDCARD_V4, authenticated=True), WILDCARD_V4)

    def test_mcp_http_server_refuses_before_socket(self) -> None:
        import mcp_server

        with self.assertRaises(BindRefused):
            mcp_server.create_http_server(None, host=WILDCARD_V4, bearer_token=None) if hasattr(
                mcp_server, "create_http_server") else self._call_mcp_factory(mcp_server)

    def _call_mcp_factory(self, mcp_server) -> None:
        import inspect

        for name, fn in vars(mcp_server).items():
            if callable(fn) and inspect.isfunction(fn):
                params = inspect.signature(fn).parameters
                if {"host", "port", "bearer_token"} <= set(params) and "dispatcher" in params:
                    fn(None, host=WILDCARD_V4, port=0, bearer_token=None)
                    return
        self.fail("no MCP HTTP server factory found")

    def test_relay_refuses_exposed_bind_without_secret(self) -> None:
        spec = importlib.util.spec_from_file_location("relay_t152", REPO_ROOT / "relay-server" / "chaos_control_relay.py")
        assert spec and spec.loader
        relay = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(relay)
        with self.assertRaises(PermissionError):
            relay._refuse_unauthenticated_bind(WILDCARD_V4, "")
        with self.assertRaises(PermissionError):
            asyncio.run(relay.serve(WILDCARD_V4, 0, "short"))
        relay._refuse_unauthenticated_bind("127.0.0.1", "")
        relay._refuse_unauthenticated_bind(WILDCARD_V4, "x" * 32)


if __name__ == "__main__":
    unittest.main()
