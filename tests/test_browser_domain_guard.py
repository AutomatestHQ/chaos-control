#!/usr/bin/env python3
"""#144 RFC-3986 canonical domain guard."""
from __future__ import annotations

import importlib.util
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))


def _load():
    spec = importlib.util.spec_from_file_location(
        "browser_domain_guard", REPO_ROOT / "desktop-agent" / "browser_domain_guard.py"
    )
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


guard = _load()


class BrowserDomainGuardTests(unittest.TestCase):
    def test_adversarial_url_matrix_blocked(self) -> None:
        allowed = ["allowed.com"]
        vectors = [
            "https://allowed.com@127.0.0.1/",
            "https://allowed.com.evil.tld/",
            "file://localhost/etc/passwd",
            "https://[::ffff:127.0.0.1]/",
        ]
        for url in vectors:
            decision = guard.authorize_browser_url(url, allowed_domains=allowed)
            self.assertFalse(decision["ok"], url)

    def test_trailing_dot_and_default_port_canonicalize(self) -> None:
        decision = guard.authorize_browser_url(
            "https://allowed.com.:443/",
            allowed_domains=["allowed.com"],
        )
        self.assertTrue(decision["ok"], decision)
        self.assertEqual(decision["host"], "allowed.com")

    def test_prohibited_wins_over_allowed(self) -> None:
        decision = guard.authorize_browser_url(
            "https://evil.allowed.com/",
            allowed_domains=["allowed.com"],
            prohibited_domains=["evil.allowed.com"],
        )
        self.assertFalse(decision["ok"])
        self.assertEqual(decision["reason"], "prohibited")

    def test_relative_redirect_is_joined_and_rechecked(self) -> None:
        denied = guard.intercept_redirect(
            "https://allowed.com/app",
            "https://evil.example/steal",
            allowed_domains=["allowed.com"],
        )
        self.assertFalse(denied["ok"])
        ok = guard.intercept_redirect(
            "https://allowed.com/app",
            "/next",
            allowed_domains=["allowed.com"],
        )
        self.assertTrue(ok["ok"], ok)
