#!/usr/bin/env python3
"""#151 RFC-4007 IPv6 %zone_id SSRF block (CVE-2026-107289)."""
from __future__ import annotations

import importlib.util
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
for p in (REPO_ROOT, REPO_ROOT / "desktop-agent"):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

from core.host_gateway_egress import IPV6_ZONE_DENIED, deny_host_gateway_egress, has_ipv6_zone  # noqa: E402


def _load(name: str):
    spec = importlib.util.spec_from_file_location(name, REPO_ROOT / "desktop-agent" / f"{name}.py")
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


guard = _load("browser_domain_guard")
sandbox = _load("sandbox_runner")

ZONED = (
    "http://[fe80::1%25eth0]/",
    "http://[fe80::1%eth0]:8080/x",
    "https://[::1%25lo]/admin",
    "http://[fe80::a00:27ff:fe4e:66a1%2525eth0]/",
    "[fe80::1%eth0]",
    "fe80::1%eth0",
    "fe80::1%25lo",
)


class Ipv6ZoneSsrfTests(unittest.TestCase):
    def test_zone_detector_matrix(self) -> None:
        for raw in ZONED:
            self.assertTrue(has_ipv6_zone(raw), raw)
        for raw in ("https://example.com/a%20b", "100%", "http://[::1]:8080/", "--bind", "x%y"):
            self.assertFalse(has_ipv6_zone(raw), raw)

    def test_host_gateway_egress_rejects_zone(self) -> None:
        for raw in ZONED:
            res = deny_host_gateway_egress(raw)
            self.assertFalse(res["ok"], raw)
            self.assertEqual(res["error_code"], IPV6_ZONE_DENIED)
        self.assertTrue(deny_host_gateway_egress("http://[::1]:9/")["ok"])

    def test_browser_guard_rejects_zone_even_when_allowlisted(self) -> None:
        for raw in ZONED[:4]:
            res = guard.authorize_browser_url(raw, allowed_domains=["::1", "fe80::1", "fe80::a00:27ff:fe4e:66a1"])
            self.assertFalse(res["ok"], raw)
            self.assertEqual(res["reason"], "ipv6_zone")
        self.assertTrue(guard.authorize_browser_url("http://[::1]:8080/")["ok"])

    def test_browser_guard_redirect_to_zone_blocked(self) -> None:
        res = guard.intercept_redirect("https://allowed.com/", "http://[fe80::1%25eth0]/", allowed_domains=["allowed.com"])
        self.assertFalse(res["ok"])

    def test_system_browser_open_rejects_zone(self) -> None:
        with self.assertRaises(sandbox.SandboxError):
            sandbox.validate_browser_open_url("https://[fe80::1%25eth0]/")

    def test_sandbox_spawn_refuses_zone_token(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            runner = sandbox.SandboxProfileRunner(
                [td], platform="linux", which=lambda _n: "/usr/bin/bwrap",
                read_text=lambda _p: "0", popen=lambda *a, **k: None,
            )
            with self.assertRaises(sandbox.SandboxError) as ctx:
                runner.spawn(["curl", "http://[fe80::1%25eth0]/"])
            self.assertEqual(ctx.exception.code, IPV6_ZONE_DENIED)


if __name__ == "__main__":
    unittest.main()
