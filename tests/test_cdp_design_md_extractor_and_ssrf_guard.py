# SPDX-License-Identifier: MIT
"""Unit tests for cdp_design_md_extractor_and_ssrf_guard (#426)."""
from __future__ import annotations

import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
from core import cdp_design_md_extractor_and_ssrf_guard as guard  # noqa: E402


class TestCdpExtractorGuard(unittest.TestCase):
    def test_reject_file_metadata_userinfo_and_localhost(self) -> None:
        for bad_url in (
            "file:///etc/passwd",
            "http://169.254.169.254/latest/meta-data/",
            "http://metadata.google.internal/computeMetadata/v1/",
            "http://localhost:9222/json",
            "http://sub.localhost/test",
            "https://user:pass@example.com/",
        ):
            with self.assertRaises(ValueError, msg=f"Expected blocked: {bad_url}"):
                guard.validate_extraction_target(bad_url)

    def test_reject_rfc1918_loopback_and_ipv6_mapped_ssrf(self) -> None:
        for bad_url in (
            "http://10.0.0.5/",
            "http://127.0.0.1:8080/",
            "http://[::1]:8080/",
            "http://[::ffff:127.0.0.1]/",
            "http://[::ffff:169.254.169.254]/",
            "http://[64:ff9b::10.0.0.1]/",
            "http://100.64.0.1/",
        ):
            with self.assertRaises(ValueError, msg=f"Expected blocked: {bad_url}"):
                guard.validate_extraction_target(bad_url)

        # Explicit allow_rfc1918 allows pure RFC1918 IPv4 but still blocks loopback/metadata
        ok_lan = guard.validate_extraction_target("http://10.0.0.5:3000/", allow_rfc1918=True)
        self.assertTrue(ok_lan["ok"])
        with self.assertRaises(ValueError):
            guard.validate_extraction_target("http://127.0.0.1:3000/", allow_rfc1918=True)

    def test_reject_unsafe_flags(self) -> None:
        for flag in (
            "--cookie-file /tmp/c",
            "--key token-val",
            "wss://evil.example/mcp",
            "npx evil-pkg",
            "npx",
            "--remote-debugging-address=0.0.0.0",
        ):
            with self.assertRaises(ValueError, msg=f"Expected blocked flag: {flag}"):
                guard.validate_extraction_target("https://example.com", [flag])

    def test_allow_public_https_and_max_approvals(self) -> None:
        res = guard.validate_extraction_target("https://docs.automatest.org/")
        self.assertTrue(res["ok"])
        self.assertEqual(res["max_approvals"], 1)

    def test_cluster_60_30_10_deterministic_and_extract_wrapper(self) -> None:
        samples = [
            {"color": "#0F172A", "area_ratio": 0.60, "font_family": "Caliber Text", "viewport": "1920x1080"},
            {"color": "#1E293B", "area_ratio": 0.30, "viewport": "390x844"},
            {"color": "#3C8527", "area_ratio": 0.10, "viewport": "390x844"},
            {"color": "#GGGGGG", "area_ratio": 0.99},
            {"color": "#FFFFFF", "area_ratio": float("nan")},
            {"color": "#000000", "area_ratio": True},
        ]
        out = guard.extract_first_party_design_md("https://docs.automatest.org/", samples)
        self.assertTrue(out["target"]["ok"])
        self.assertEqual(out["dtcg_tokens"]["color"]["surface_60"]["$value"], "#0F172A")
        self.assertEqual(out["dtcg_tokens"]["color"]["structure_30"]["$value"], "#1E293B")
        self.assertEqual(out["dtcg_tokens"]["color"]["accent_10"]["$value"], "#3C8527")
        self.assertIn("## Agent Prompt Guide", out["design_md"])
        self.assertEqual(out["max_approvals"], 1)

    def test_omit_unverified_fields(self) -> None:
        out = guard.cluster_60_30_10_css_samples([{"color": "#0F172A", "area_ratio": 1.0}])
        self.assertNotIn("accent_10", out["dtcg_tokens"]["color"])
        self.assertIn("Omitted (no verified font)", out["design_md"])
        self.assertIn("Omitted (no viewport data)", out["design_md"])


if __name__ == "__main__":
    unittest.main()
