# SPDX-License-Identifier: MIT
"""Unit tests for core.ssrf_fenced_dom_unslop_snapshot_guard."""

from __future__ import annotations

import unittest

from core.ssrf_fenced_dom_unslop_snapshot_guard import (
    MAX_APPROVALS,
    SnapshotGuardError,
    build_readonly_snapshot_request,
    scrub_dom_pii,
    validate_snapshot_url,
)


class TestSsrfFencedDomUnslopSnapshotGuard(unittest.TestCase):
    def test_blocks_non_http_schemes_and_whitespace_userinfo(self) -> None:
        for bad in (
            "file:///etc/passwd",
            "javascript:alert(1)",
            "data:text/html,<h1>x</h1>",
            "ftp://example.com",
            " https://example.com/",
            "https://example.com /path",
            "https://user:pass@example.com/",
            "https://example.com\\path",
            "https://example.com:0/",
            "https://example.com:/",
            "https://169\u3002254\u3002169\u3002254/",
            "https://\uff11\uff12\uff17.\uff10.\uff10.\uff11/",
            "https://local\u00adhost/",
            "https://svc.intern\u200bal/",
        ):
            with self.assertRaises(SnapshotGuardError, msg=f"Expected blocked: {bad!r}"):
                validate_snapshot_url(bad)

    def test_blocks_rfc1918_imds_loopback_cgnat_octal_nat64_siit_and_v6_link_local(self) -> None:
        for bad in (
            "http://10.0.0.1/",
            "http://172.16.5.10/",
            "http://192.168.1.20/",
            "http://127.0.0.1:3000/",
            "http://localhost:8080/",
            "http://169.254.169.254/latest/meta-data/",
            "http://168.63.129.16/",
            "http://100.64.0.12/",
            "http://[::1]:5173/",
            "http://[fe80::1]/",
            "http://0251.0376.0251.0376/",
            "http://0177.0.0.1/",
            "http://017700000001/",
            "http://[64:ff9b::169.254.169.254]/",
            "http://[::ffff:0:169.254.169.254]/",
            "http://[::127.0.0.1]/",
            "http://[::ffff:127.0.0.1]/",
            "http://[fec0::1]/",
            "http://192.88.99.1/",
        ):
            with self.assertRaises(SnapshotGuardError, msg=f"Expected blocked: {bad!r}"):
                validate_snapshot_url(bad)

    def test_loopback_allowed_only_with_explicit_dev_lease(self) -> None:
        res = validate_snapshot_url("http://127.0.0.1:5173/preview", allow_loopback_dev_lease=True)
        self.assertTrue(res["ok"])
        self.assertEqual(res["approvals_required"], 0)
        self.assertEqual(res["max_approvals"], MAX_APPROVALS)

        # Even with loopback dev lease, octal smuggling and IMDS/SIIT stay blocked
        for bad in (
            "http://0177.0.0.1:5173/",
            "http://169.254.169.254/",
            "http://[::ffff:0:127.0.0.1]/",
        ):
            with self.assertRaises(SnapshotGuardError):
                validate_snapshot_url(bad, allow_loopback_dev_lease=True)

    def test_dns_rebinding_mismatch_and_unverified_expected_ips_blocked(self) -> None:
        with self.assertRaises(SnapshotGuardError) as ctx:
            validate_snapshot_url(
                "https://public.example.com/",
                resolver=lambda _h: ["93.184.216.34"],
                expected_ips=["198.51.100.10"],
            )
        self.assertIn("dns_rebinding_mismatch", str(ctx.exception))

        # Passing expected_ips without a resolver on a hostname must fail closed
        with self.assertRaises(SnapshotGuardError) as ctx_unv:
            validate_snapshot_url(
                "https://public.example.com/",
                resolver=None,
                expected_ips=["93.184.216.34"],
            )
        self.assertIn("dns_rebinding_unverified", str(ctx_unv.exception))

    def test_resolver_private_ip_blocked(self) -> None:
        with self.assertRaises(SnapshotGuardError) as ctx:
            validate_snapshot_url(
                "https://evil-rebind.example.com/",
                resolver=lambda _h: ["10.1.2.3"],
            )
        self.assertIn("private_rfc1918_forbidden", str(ctx.exception))

    def test_scrub_dom_pii_and_readonly_request_envelope(self) -> None:
        raw = (
            'Contact user@example.org Authorization: Basic dXNlcjpwYXNzMTIz '
            'Authorization: Bearer abc.def_123 '
            'Cookie: a=1; session=secret999; csrf=tok888 '
            'https://auth.example.org/cb?code=oauth_c1&state=st2&access_token=at3#id_token=id4 '
            '{"password": "pw_secret", "refresh_token": "rt5"}'
        )
        cleaned = scrub_dom_pii(raw)
        for leaked in (
            "user@example.org",
            "dXNlcjpwYXNzMTIz",
            "abc.def_123",
            "secret999",
            "tok888",
            "oauth_c1",
            "st2",
            "at3",
            "id4",
            "pw_secret",
            "rt5",
        ):
            self.assertNotIn(leaked, cleaned, f"Leaked {leaked!r} in {cleaned!r}")
        self.assertNotIn("]]", cleaned)
        req = build_readonly_snapshot_request(
            "https://example.org/",
            raw,
            resolver=lambda _h: ["93.184.216.34"],
            expected_ips=["93.184.216.34"],
        )
        self.assertEqual(req["mode"], "READ_ONLY")
        self.assertEqual(req["approvals_required"], 0)
        self.assertEqual(req["max_approvals"], 1)
        self.assertIn("[REDACTED_EMAIL]", req["scrubbed_dom_text"])


if __name__ == "__main__":
    unittest.main()
