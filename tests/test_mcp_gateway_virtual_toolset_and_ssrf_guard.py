# SPDX-License-Identifier: MIT
"""Unit tests for mcp_gateway_virtual_toolset_and_ssrf_guard (AMX-CTL-E1 / #418)."""
from __future__ import annotations

import os
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from core import mcp_gateway_virtual_toolset_and_ssrf_guard as guard  # noqa: E402
from core import version as core_version  # noqa: E402


class TestMcpGatewayGuard(unittest.TestCase):
    def test_ipv6_embedded_ipv4_ssrf_decoding(self) -> None:
        blocked = [
            "127.0.0.1",
            "169.254.169.254",
            "168.63.129.16",
            "100.64.0.1",
            "192.0.2.1",
            "::ffff:127.0.0.1",
            "::ffff:0:127.0.0.1",
            "64:ff9b::10.0.0.1",
            "64:ff9b:1::1",
            "2002:7f00:0001::",
            "2001:0000:4136:e378:8000:63bf:80ff:fffe",  # Teredo encoding 127.0.0.1
            "::127.0.0.1",
            "fe80::1%eth0",
        ]
        for addr in blocked:
            self.assertTrue(guard.is_ssrf_blocked_ip(addr), f"Expected blocked: {addr}")
        self.assertFalse(guard.is_ssrf_blocked_ip("93.184.216.34"))

    def test_loopback_proxy_origin_and_bearer_guard(self) -> None:
        tok = "a" * 24
        self.assertTrue(guard.validate_loopback_proxy_request("127.0.0.1", "http://127.0.0.1:6274", tok))
        self.assertTrue(guard.validate_loopback_proxy_request("localhost", "http://localhost:6274", tok))
        self.assertTrue(guard.validate_loopback_proxy_request("::1", "http://[::1]:6274", tok))
        self.assertTrue(guard.validate_loopback_proxy_request("127.0.0.1", None, tok))
        # Reject 0.0.0.0 bind, untrusted origins, prefix-spoofed origins, userinfo, and weak tokens
        self.assertFalse(guard.validate_loopback_proxy_request("0.0.0.0", "http://127.0.0.1:6274", tok))
        self.assertFalse(guard.validate_loopback_proxy_request("127.0.0.1", "https://evil.example", tok))
        self.assertFalse(guard.validate_loopback_proxy_request("127.0.0.1", "http://127.0.0.1.evil.example", tok))
        self.assertFalse(guard.validate_loopback_proxy_request("127.0.0.1", "http://localhost.evil.example", tok))
        self.assertFalse(guard.validate_loopback_proxy_request("127.0.0.1", "http://user@127.0.0.1:6274", tok))
        self.assertFalse(guard.validate_loopback_proxy_request("127.0.0.1", "http://127.0.0.1:99999", tok))
        self.assertFalse(guard.validate_loopback_proxy_request("127.0.0.1", "http://127.0.0.1:6274\r\n", tok))
        self.assertFalse(guard.validate_loopback_proxy_request("127.0.0.1", "http://127.0.0.1:6274", tok + "\r\n"))
        self.assertFalse(guard.validate_loopback_proxy_request("127.0.0.1", "http://127.0.0.1:6274", "short"))

    def test_confined_root_prefix_collision_and_symlink(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            allow = Path(tmp) / "allow"
            evil = Path(tmp) / "allow_evil"
            allow.mkdir()
            evil.mkdir()
            good_file = allow / "ok.txt"
            evil_file = evil / "nope.txt"
            good_file.write_text("ok", encoding="utf-8")
            evil_file.write_text("no", encoding="utf-8")
            link = allow / "escape.txt"
            os.symlink(evil_file, link)
            self.assertTrue(guard.is_path_within_confined_roots(str(good_file), [str(allow)]))
            self.assertFalse(guard.is_path_within_confined_roots(str(evil_file), [str(allow)]))
            self.assertFalse(guard.is_path_within_confined_roots(str(link), [str(allow)]))
            self.assertFalse(guard.is_path_within_confined_roots(str(good_file) + "\x00", [str(allow)]))
            # Bare str allowed_roots must fail closed (never iterate '/')
            self.assertFalse(guard.is_path_within_confined_roots("/etc/passwd", str(allow)))

    def test_jti_replay_cache_full_crlf_and_propagate_identity_default_false(self) -> None:
        g = guard.IdentityAndJtiGuard(max_entries=2)
        hdrs = g.build_upstream_headers(
            incoming_headers={"Authorization": "Bearer opaque-test-token"},
            jti="jti-1",
            expires_at_ms=9999,
            now_ms=1000,
        )
        self.assertNotIn("Authorization", hdrs)
        with self.assertRaises(ValueError):
            g.build_upstream_headers(
                incoming_headers={"Authorization": "Bearer opaque-test-token"},
                jti="jti-1",
                expires_at_ms=9999,
                now_ms=2000,
            )
        # Explicit opt-in propagates Authorization for a fresh JTI
        hdrs_opt = g.build_upstream_headers(
            incoming_headers={"authorization": "Bearer opaque-test-token"},
            propagate_identity=True,
            jti="jti-2",
            expires_at_ms=9999,
            now_ms=2000,
        )
        self.assertEqual(hdrs_opt["Authorization"], "Bearer opaque-test-token")
        # Cache full with unexpired entries must fail closed (no FIFO eviction replay!)
        with self.assertRaises(ValueError):
            g.build_upstream_headers(
                incoming_headers={},
                jti="jti-3",
                expires_at_ms=9999,
                now_ms=2000,
            )
        # Once expired, old entries purge and fresh JTI succeeds; CRLF headers/JTIs rejected
        g.build_upstream_headers(incoming_headers={}, jti="jti-3", expires_at_ms=20000, now_ms=10000)
        with self.assertRaises(ValueError):
            g.build_upstream_headers(incoming_headers={}, jti="bad\r\njti", expires_at_ms=20000, now_ms=10000)
        with self.assertRaises(ValueError):
            g.build_upstream_headers(
                incoming_headers={"Authorization": "Bearer bad\r\nX-Injected: 1"},
                propagate_identity=True,
                jti="jti-4",
                expires_at_ms=20000,
                now_ms=10000,
            )
        # Rejected Authorization must NOT have consumed cache slot for jti-4; duplicate auth headers rejected
        with self.assertRaises(ValueError):
            g.build_upstream_headers(
                incoming_headers={"Authorization": "Bearer ok1", "authorization": "Bearer ok2"},
                propagate_identity=True,
                jti="jti-4",
                expires_at_ms=20000,
                now_ms=10000,
            )
        g.build_upstream_headers(incoming_headers={}, jti="jti-4", expires_at_ms=20000, now_ms=10000)
        # Default now_ms=None must reject expired low-timestamp tokens (no epoch-threshold bypass)
        with self.assertRaises(ValueError):
            g.build_upstream_headers(incoming_headers={}, jti="jti-ancient", expires_at_ms=1)

    def test_virtual_toolset_locks_constants_and_aliases(self) -> None:
        res = guard.compose_virtual_toolset(
            target_alias="desktop",
            requested_tools=["shaft.list_toolsets", "shaft.list_toolsets", "blocked.tool"],
            allowed_tools=["shaft.list_toolsets"],
        )
        self.assertEqual(res["app_version"], core_version.APP_VERSION)
        self.assertEqual(res["app_version_code"], core_version.APP_VERSION_CODE)
        self.assertEqual(res["max_approvals"], 1)
        self.assertEqual(res["target_alias"], "desktop")
        self.assertEqual(res["tools"], ["shaft.list_toolsets"])
        with self.assertRaises(ValueError):
            guard.compose_virtual_toolset(target_alias="legacy-alias", requested_tools=[], allowed_tools=[])
        with self.assertRaises(ValueError):
            guard.compose_virtual_toolset(target_alias="desktop", requested_tools="shaft.list_toolsets", allowed_tools=["shaft.list_toolsets"])  # type: ignore[arg-type]


if __name__ == "__main__":
    unittest.main()
