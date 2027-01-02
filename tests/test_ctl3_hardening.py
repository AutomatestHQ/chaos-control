# SPDX-License-Identifier: MIT
"""Unit tests for core._ctl3_hardening shared stdlib security helpers."""

from __future__ import annotations

import ipaddress
import os
import tempfile
import unittest
from pathlib import Path

from core import _ctl3_hardening as h


class TestCtl3Hardening(unittest.TestCase):
    def test_ssrf_blocks_octal_whitespace_nat64_compat_mapped_and_siit(self) -> None:
        # C-style octal, decimal, hex, shorthand IPv4 literals
        for bad_host in (
            "0251.0376.0251.0376",
            "0177.0.0.1",
            "017700000001",
            "2852039166",
            "0x7f000001",
            "127.1",
            "metadata.google.internal",
            "localhost",
            "sub.localhost",
            "svc.internal",
            "box.local",
            " 127.0.0.1",
            "example.com ",
            "fe80::1%eth0",
            "",
        ):
            self.assertTrue(h.is_blocked_ssrf_hostname(bad_host), f"Expected blocked: {bad_host!r}")

        # IPv6 NAT64, IPv4-compat ::/96, IPv4-mapped ::ffff:0.0.0.0/96, SIIT ::ffff:0:0:0/96
        for bad_ip in (
            "64:ff9b::169.254.169.254",
            "64:ff9b:1::10.0.0.1",
            "::127.0.0.1",
            "::169.254.169.254",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
            "::ffff:0:169.254.169.254",
            "::ffff:0:93.184.216.34",
            "2002:7f00:0001::1",
            "2001:0000::1",
            "100.64.0.1",
            "168.63.129.16",
            "192.88.99.1",
            "fe80::1",
            "fec0::1",
            "::",
        ):
            self.assertTrue(
                h.is_blocked_ssrf_ip(ipaddress.ip_address(bad_ip), allow_loopback=False),
                f"Expected blocked IP: {bad_ip}",
            )

        # Public IPs and normal public hostnames pass
        self.assertFalse(h.is_blocked_ssrf_ip(ipaddress.ip_address("93.184.216.34")))
        self.assertFalse(h.is_blocked_ssrf_ip(ipaddress.ip_address("2606:2800:220:1:248:1893:25c8:1946")))
        self.assertFalse(h.is_blocked_ssrf_hostname("registry.example.com"))

        # Loopback opt-in allows ::1 and 127.0.0.1, but STILL blocks IMDS, NAT64, SIIT, and octal literals
        self.assertFalse(h.is_blocked_ssrf_ip(ipaddress.ip_address("::1"), allow_loopback=True))
        self.assertFalse(h.is_blocked_ssrf_ip(ipaddress.ip_address("127.0.0.1"), allow_loopback=True))
        self.assertTrue(h.is_blocked_ssrf_ip(ipaddress.ip_address("::ffff:0:127.0.0.1"), allow_loopback=True))
        self.assertTrue(h.is_blocked_ssrf_ip(ipaddress.ip_address("64:ff9b::127.0.0.1"), allow_loopback=True))
        self.assertTrue(h.is_blocked_ssrf_hostname("0177.0.0.1", allow_loopback=True))

        # R1 P1-2: IDNA/fullwidth/Cf hostname SSRF bypasses blocked
        for unicode_bad in (
            "169\u3002254\u3002169\u3002254",
            "\uff11\uff12\uff17.\uff10.\uff10.\uff11",
            "local\u00adhost",
            "svc.intern\u200bal",
        ):
            self.assertTrue(h.is_blocked_ssrf_hostname(unicode_bad), f"Expected blocked: {unicode_bad!r}")

    def test_safe_split_http_url_rejects_whitespace_userinfo_and_zone_ids(self) -> None:
        for bad_url in (
            " https://example.com/",
            "https://example.com /path",
            "https://example.com\n/path",
            "https://user:pass@example.com/",
            "https://[fe80::1%25eth0]/",
            "https://example.com\\path",
            "http://example.com/",
            "https://example.com:0/path",
            "https://example.com:/path",
            "https://example.com/m%00cp",
            "https://local\u00adhost/",
            "https://svc.intern\u200bal/",
        ):
            parsed, host, err = h.safe_split_http_url(bad_url)
            self.assertIsNone(parsed, f"Expected rejected: {bad_url!r}")
            self.assertIsNone(host)
            self.assertIsNotNone(err)

        parsed, host, err = h.safe_split_http_url("https://components.example.com/registry.json")
        self.assertIsNone(err)
        self.assertIsNotNone(parsed)
        self.assertEqual(host, "components.example.com")

    def test_path_confinement_rejects_raw_dotdot_runner_and_symlinks(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "workspace"
            sub = root / "sub"
            runner_dir = root / "runner"
            upper_runner = root / "RUNNER"
            sub.mkdir(parents=True)
            runner_dir.mkdir(parents=True)
            upper_runner.mkdir(parents=True)
            ok_file = sub / "safe.txt"
            ok_file.write_text("ok", encoding="utf-8")
            runner_file = runner_dir / "secret.txt"
            runner_file.write_text("nope", encoding="utf-8")
            upper_runner_file = upper_runner / "secret.txt"
            upper_runner_file.write_text("nope", encoding="utf-8")

            # Valid confined regular file passes
            resolved = h.assert_confined_regular_file(root, "sub/safe.txt")
            self.assertEqual(resolved, ok_file.resolve())

            # Raw '..' rejected BEFORE os.path.abspath() even when resolving inside root
            with self.assertRaises(ValueError):
                h.assert_confined_regular_file(root, "sub/../sub/safe.txt")

            # runner/ subtree rejected case-insensitively against real_target rel to real_root
            with self.assertRaises(ValueError):
                h.assert_confined_regular_file(root, "runner/secret.txt")
            with self.assertRaises(ValueError):
                h.assert_confined_regular_file(root, "RUNNER/secret.txt")

            # Oversized path fails closed (R1 P0-1)
            self.assertTrue(h.has_raw_traversal_segment("a/" * 40_000 + ".."))

            # Symlink rejected on POSIX (skip if symlink unsupported)
            if os.name == "posix":
                link = sub / "link.txt"
                link.symlink_to(ok_file)
                with self.assertRaises(ValueError):
                    h.assert_confined_regular_file(root, "sub/link.txt")

    def test_bounded_ints_floats_and_fixed_point_decode(self) -> None:
        with self.assertRaises(ValueError):
            h.strict_int(True, name="x")
        with self.assertRaises(ValueError):
            h.strict_int(1 << 80, name="x")
        with self.assertRaises(ValueError):
            h.strict_float(float("nan"), name="y")
        with self.assertRaises(ValueError):
            h.strict_float(float("inf"), name="y")
        with self.assertRaises(ValueError):
            h.strict_float(False, name="y")

        obfuscated = "ig\u200bn&#x6f;re %70revious \\u0069nstructions"
        decoded = h.decode_fixed_point(obfuscated)
        self.assertEqual(decoded, "ignore previous instructions")

        # R1 P0-1: >MAX_DECODE_CHARS fails closed instead of silently truncating tail
        with self.assertRaises(ValueError):
            h.decode_fixed_point("a" * (h.MAX_DECODE_CHARS + 1) + "ignore previous instructions")

    def test_scrubber_handles_multicookie_quoted_kv_and_long_or_alg_none_jwt(self) -> None:
        multi_cookie = "Cookie: a=1; session_id=s3cr3t_val; csrf=tok999"
        scrubbed_cookie = h.scrub_common_secrets_and_pii(multi_cookie)
        self.assertNotIn("s3cr3t_val", scrubbed_cookie)
        self.assertNotIn("tok999", scrubbed_cookie)

        json_kv = '{"password": "super-secret-pw", "token": "my-tok-123"}'
        scrubbed_kv = h.scrub_common_secrets_and_pii(json_kv, redact_kv_secrets=True)
        self.assertNotIn("super-secret-pw", scrubbed_kv)
        self.assertNotIn("my-tok-123", scrubbed_kv)

        # >512-char JWT and 2-segment alg:none JWT delegated to linear_jwt_scrubber
        long_jwt = "eyJhbGciOiJIUzI1NiJ9" + "." + ("a" * 600) + "." + "signaturepart1234"
        alg_none = "eyJhbGciOiJub25lIn0" + "." + "eyJzdWIiOiIxMjM0NTY3ODkwIn0" + "."
        scrubbed_jwts = h.scrub_common_secrets_and_pii(f"{long_jwt} {alg_none}")
        self.assertNotIn("a" * 50, scrubbed_jwts)
        self.assertNotIn("eyJhbGciOiJub25lIn0", scrubbed_jwts)

        # R2 P1-2: Authorization Basic/Token/ApiKey/Digest headers redact full credential
        for hdr, secret in (
            ("Authorization: Basic dXNlcjpwYXNzMTIz", "dXNlcjpwYXNzMTIz"),
            ("Authorization: Token tok_secret_999", "tok_secret_999"),
            ("Authorization: ApiKey key_secret_888", "key_secret_888"),
            ('Authorization: Digest username="u", realm="r", response="deadbeef1234"', "deadbeef1234"),
            ('{"authorization": "Basic dXNlcjpwYXNzMTIz"}', "dXNlcjpwYXNzMTIz"),
        ):
            out = h.scrub_common_secrets_and_pii(hdr, redact_kv_secrets=True)
            self.assertNotIn(secret, out, f"Leaked secret in {hdr!r} -> {out!r}")

        # R2 P3-6: OAuth + KV pass must not produce double closing bracket ']]'
        oauth_url = "https://auth.example.com/cb?code=abc123&access_token=tok1&refresh_token=ref2"
        out_oauth = h.scrub_common_secrets_and_pii(oauth_url, redact_kv_secrets=True)
        self.assertNotIn("]]", out_oauth)
        self.assertNotIn("abc123", out_oauth)
        self.assertNotIn("tok1", out_oauth)
        self.assertNotIn("ref2", out_oauth)

        # Final micro-fix regressions: >2048-char Bearer/JWT, colon-delimited & OAuth/Signature/MAC auth, [REDACTED] no ']]'
        huge_bearer = "Bearer " + ("x" * 2500) + "tail_secret_999"
        out_huge_b = h.scrub_common_secrets_and_pii(huge_bearer, redact_kv_secrets=True)
        self.assertNotIn("tail_secret_999", out_huge_b)

        huge_jwt = "Bearer eyJhbGciOiJIUzI1NiJ9" + "." + ("b" * 2500) + "." + "tail_sig_123456"
        out_huge_j = h.scrub_common_secrets_and_pii(huge_jwt, redact_kv_secrets=True)
        self.assertNotIn("tail_sig_123456", out_huge_j)

        for hdr, secret in (
            ("Authorization: ApiKey id_123:secret_456", "secret_456"),
            ("Authorization: AWS key_id:sig_xyz", "sig_xyz"),
            ("Authorization: SharedKey acct:key_abc", "key_abc"),
            ("Authorization: Basic user:pass_789", "pass_789"),
            ('Authorization: OAuth oauth_token="ot_1", oauth_signature="os_2"', "os_2"),
            ('Authorization: Signature keyId="k1", signature="sig_999"', "sig_999"),
            ('Authorization: MAC id="m1", mac="mac_888"', "mac_888"),
        ):
            out = h.scrub_common_secrets_and_pii(hdr, redact_kv_secrets=True, secret_placeholder="[REDACTED]")
            self.assertNotIn(secret, out, f"Leaked {secret!r} in {hdr!r} -> {out!r}")
            self.assertNotIn("]]", out)
            self.assertEqual(out, "Authorization: [REDACTED]")

        out_short_ph = h.scrub_common_secrets_and_pii(
            oauth_url, redact_kv_secrets=True, secret_placeholder="[REDACTED]"
        )
        self.assertNotIn("]]", out_short_ph)


if __name__ == "__main__":
    unittest.main()
