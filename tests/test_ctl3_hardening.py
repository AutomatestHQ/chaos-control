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
            "fe80::1",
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

    def test_safe_split_http_url_rejects_whitespace_userinfo_and_zone_ids(self) -> None:
        for bad_url in (
            " https://example.com/",
            "https://example.com /path",
            "https://example.com\n/path",
            "https://user:pass@example.com/",
            "https://[fe80::1%25eth0]/",
            "https://example.com\\path",
            "http://example.com/",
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
            sub.mkdir(parents=True)
            runner_dir.mkdir(parents=True)
            ok_file = sub / "safe.txt"
            ok_file.write_text("ok", encoding="utf-8")
            runner_file = runner_dir / "secret.txt"
            runner_file.write_text("nope", encoding="utf-8")

            # Valid confined regular file passes
            resolved = h.assert_confined_regular_file(root, "sub/safe.txt")
            self.assertEqual(resolved, ok_file.resolve())

            # Raw '..' rejected BEFORE os.path.abspath() even when resolving inside root
            with self.assertRaises(ValueError):
                h.assert_confined_regular_file(root, "sub/../sub/safe.txt")

            # runner/ subtree rejected against real_target rel to real_root
            with self.assertRaises(ValueError):
                h.assert_confined_regular_file(root, "runner/secret.txt")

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


if __name__ == "__main__":
    unittest.main()
