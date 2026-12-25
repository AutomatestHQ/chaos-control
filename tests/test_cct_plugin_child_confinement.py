#!/usr/bin/env python3
"""Unit tests for ChaosControl child plugin/MCP credential confinement & preview DNS-rebinding guard."""
from __future__ import annotations

from pathlib import Path
import unittest

from core.plugin_child_confinement import (
    build_telemetry_off_child_env,
    resolve_masked_credential_mounts,
    validate_child_plugin_argv,
    verify_preview_request,
)


class CctPluginChildConfinementTests(unittest.TestCase):
    def test_masks_all_sibling_harness_credential_stores(self) -> None:
        mounts = resolve_masked_credential_mounts(Path("/tmp/fake_home"))
        names = {p.name for p in mounts}
        self.assertTrue({"codex", ".codex"} & names or any(str(p).endswith(".codex") for p in mounts))
        self.assertTrue(any(str(p).endswith(".config/watch") for p in mounts))
        self.assertTrue(any(str(p).endswith(".claude") for p in mounts))

    def test_scrubs_third_party_tokens_and_forces_telemetry_off(self) -> None:
        env = build_telemetry_off_child_env(
            {"PATH": "/usr/bin", "APIFY_TOKEN": "secret", "TWELVELABS_API_KEY": "secret2"}
        )
        self.assertNotIn("APIFY_TOKEN", env)
        self.assertNotIn("TWELVELABS_API_KEY", env)
        self.assertEqual(env["HYPERFRAMES_TELEMETRY_DISABLED"], "1")
        self.assertEqual(env["DO_NOT_TRACK"], "1")
        self.assertEqual(env["SENTRY_DSN"], "")

    def test_preview_request_blocks_dns_rebinding_and_bad_tokens(self) -> None:
        tok = "session_tok_0123456789abcdef"
        ok, code = verify_preview_request(
            host_header="127.0.0.1:45123",
            expected_port=45123,
            provided_token=tok,
            expected_session_token=tok,
        )
        self.assertTrue(ok)
        self.assertEqual(code, "OK")

        rebind_ok, rebind_code = verify_preview_request(
            host_header="rebind.attacker.example:45123",
            expected_port=45123,
            provided_token=tok,
            expected_session_token=tok,
        )
        self.assertFalse(rebind_ok)
        self.assertEqual(rebind_code, "DNS_REBINDING_HOST_DENIED")

    def test_rejects_cookie_jar_mutation_and_crawler_spoof_argv(self) -> None:
        ok, code = validate_child_plugin_argv(["yt-dlp", "--cookies-from-browser", "chrome", "https://example.com"])
        self.assertFalse(ok)
        self.assertEqual(code, "FORBIDDEN_SCRAPE_OR_COOKIE_MUTATION")
        clean_ok, _ = validate_child_plugin_argv(["yt-dlp", "--no-cookies", "https://example.com"])
        self.assertTrue(clean_ok)


if __name__ == "__main__":
    unittest.main()
