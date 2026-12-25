#!/usr/bin/env python3
"""Unit tests for CC-5 Egress SSRF Private/CGNAT Blocker & OAuth Callback State/PKCE Guard."""

from __future__ import annotations

import socket
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
for p in (REPO_ROOT, REPO_ROOT / "relay-server"):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

import ssrf_and_oauth_guard as guard  # noqa: E402


def _fake_resolver(ip: str):
    family = socket.AF_INET6 if ":" in ip else socket.AF_INET
    addr = (ip, 443, 0, 0) if family == socket.AF_INET6 else (ip, 443)
    return lambda host, port, type=0: [(family, socket.SOCK_STREAM, 6, "", addr)]


class SsrfAndOauthGuardTests(unittest.TestCase):
    def test_blocks_private_loopback_imds_cgnat_wireserver_and_onorca(self) -> None:
        for ip in (
            "127.0.0.1",
            "10.0.0.1",
            "172.16.5.1",
            "192.168.1.10",
            "169.254.169.254",
            "100.64.0.1",
            "168.63.129.16",
            "0.0.0.1",
            "::1",
            "fe80::1",
            "fc00::1",
            "::ffff:10.0.0.1",
        ):
            with self.assertRaises(PermissionError, msg=ip):
                guard.assert_public_egress_url("https://api.example.com/hook", resolver=_fake_resolver(ip))

        with self.assertRaises(PermissionError):
            guard.assert_public_egress_url("http://api.example.com/hook", resolver=_fake_resolver("93.184.216.34"))
        with self.assertRaises(PermissionError):
            guard.assert_public_egress_url("https://relay.onorca.dev/ws", resolver=_fake_resolver("93.184.216.34"))
        with self.assertRaises(PermissionError):
            guard.assert_public_egress_url("https://[fe80::1%25eth0]/hook", resolver=_fake_resolver("93.184.216.34"))

        # Valid global HTTPS endpoint passes
        guard.assert_public_egress_url("https://api.example.com/hook", resolver=_fake_resolver("93.184.216.34"))

    def test_oauth_callback_state_pkce_and_single_use_replay_denial(self) -> None:
        with self.assertRaises(PermissionError):
            guard.verify_oauth_callback_state("nonce_0123456789abcdef", "wrong_nonce_0123456789")
        guard.verify_oauth_callback_state("nonce_0123456789abcdef", "nonce_0123456789abcdef")

        cb = guard.OauthCallbackGuard(ttl_s=120.0)
        issued = cb.issue(expected_port=43123, now=1000.0)

        # Wrong origin fails closed (CSRF)
        with self.assertRaises(PermissionError):
            guard.verify_oauth_loopback_origin(
                host_header="127.0.0.1:43123",
                origin_header="https://evil.example.com",
                expected_port=43123,
            )

        res = cb.consume_and_verify(
            received_state=issued["state"],
            code_verifier=issued["code_verifier"],
            host_header="127.0.0.1:43123",
            origin_header="http://127.0.0.1:43123",
            now=1010.0,
        )
        self.assertTrue(res["ok"])

        # Replay of single-use state fails closed
        with self.assertRaises(PermissionError):
            cb.consume_and_verify(
                received_state=issued["state"],
                code_verifier=issued["code_verifier"],
                host_header="127.0.0.1:43123",
                now=1011.0,
            )


if __name__ == "__main__":
    unittest.main()
