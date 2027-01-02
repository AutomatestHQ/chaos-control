# SPDX-License-Identifier: MIT
"""Unit tests for core.auth_transition_observation_and_overlay_guard."""

from __future__ import annotations

import unittest

from core import auth_transition_observation_and_overlay_guard as guard


class TestAuthTransitionObservationAndOverlayGuard(unittest.TestCase):
    def test_redacts_secrets_oauth_jwt_and_email(self) -> None:
        jwt_tok = "eyJhbGciOiJIUzI1NiJ9" + "." + "eyJzdWIiOiIxMjM0NSJ9" + "." + "signaturepart"
        obs = {
            "password": "example-password-value",
            "url": "https://auth.example.com/cb?code=abc123&state=xyz789&access_token=tok1",
            "header": f"Bearer {jwt_tok}",
            "user": "user@example.com",
        }
        redacted = guard.redact_auth_observation(obs)
        self.assertEqual(redacted["password"], "[REDACTED_SECRET]")
        self.assertEqual(redacted["approvals_required"], 0)
        self.assertEqual(redacted["max_approvals"], 1)
        self.assertEqual(redacted["observation_ladder"], ["A11y", "OculiX", "Coords"])
        self.assertNotIn("abc123", redacted["url"])
        self.assertNotIn("xyz789", redacted["url"])
        self.assertNotIn("tok1", redacted["url"])
        self.assertIn("[REDACTED_SECRET]", redacted["header"])
        self.assertEqual(redacted["user"], "[REDACTED_EMAIL]")

    def test_snapshot_memory_budget(self) -> None:
        ok = guard.check_snapshot_memory_budget([2_000_000, 2_000_000, 2_000_000])
        self.assertTrue(ok.ok)
        self.assertEqual(ok.total_bytes, 6_000_000)

        per_asset_fail = guard.check_snapshot_memory_budget([3_000_001])
        self.assertFalse(per_asset_fail.ok)
        self.assertEqual(per_asset_fail.rejected_asset_index, 0)

        total_fail = guard.check_snapshot_memory_budget([3_000_000] * 5)
        self.assertFalse(total_fail.ok)
        self.assertEqual(total_fail.rejected_asset_index, 4)

        bool_fail = guard.check_snapshot_memory_budget([True])  # type: ignore[list-item]
        self.assertFalse(bool_fail.ok)

    def test_render_safe_diagnostic_chip_escapes_xss(self) -> None:
        chip = guard.render_safe_diagnostic_chip(
            '"><script>alert(1)</script>',
            metric="<b>32px</b>",
            severity="warn",
        )
        self.assertNotIn("<script>", chip)
        self.assertNotIn("<b>", chip)
        self.assertIn("&lt;script&gt;", chip)
        self.assertIn("&quot;", chip)
        self.assertIn('data-severity="warn"', chip)

        bad_sev = guard.render_safe_diagnostic_chip("x", severity='" onclick="evil()')
        self.assertIn('data-severity="info"', bad_sev)

    def test_validate_eval_argv(self) -> None:
        ok = guard.validate_eval_argv(["python3", "-m", "unittest"])
        self.assertTrue(ok["ok"])
        self.assertFalse(ok["shell"])

        self.assertFalse(guard.validate_eval_argv("python3 -m unittest")["ok"])  # type: ignore[arg-type]
        self.assertFalse(guard.validate_eval_argv(["/bin/sh", "-c", "id"])["ok"])
        self.assertFalse(guard.validate_eval_argv(["python3", "x;id"])["ok"])
        self.assertFalse(guard.validate_eval_argv(["python3", "-c", "import os"])["ok"])
        self.assertFalse(guard.validate_eval_argv(["node", "-e", "process.exit(1)"])["ok"])
        self.assertFalse(guard.validate_eval_argv(["git", "-c", "core.sshCommand=id", "status"])["ok"])
        self.assertTrue(guard.validate_eval_argv(["git", "status", "--short"])["ok"])
        self.assertTrue(guard.validate_eval_argv(["node", "--version"])["ok"])
        for bad_argv in (
            ["python3", "-uc", "import os"],
            ["python3", "-m", "http.server"],
            ["python3", "-m", "timeit", "1+1"],
            ["python3", "-m", "pdb", "script.py"],
            ["node", "-pe", "process.env"],
            ["node", "--import", "data:text/javascript,console.log(1)"],
            ["git", "-ccore.sshCommand=id", "status"],
            ["git", "--config-env=core.sshCommand=EV", "status"],
            ["git", "apply", "evil.patch"],
            ["git", "apply", "-R", "evil.patch"],
        ):
            self.assertFalse(guard.validate_eval_argv(bad_argv)["ok"], f"Expected blocked: {bad_argv!r}")

    def test_adr005_anti_spoofing_fence_and_concentric_floor(self) -> None:
        self.assertTrue(guard.assert_adr005_surface_unoccluded("adr005_confirm")["ok"])
        blocked_morph = guard.assert_adr005_surface_unoccluded("adr005_confirm", morph_active=True)
        self.assertFalse(blocked_morph["ok"])
        self.assertEqual(blocked_morph["error_code"], guard.ADR005_VIOLATION_CODE)
        blocked_shade = guard.assert_adr005_surface_unoccluded("adr005_confirm", shade_occlusion=0.2)
        self.assertFalse(blocked_shade["ok"])
        self.assertEqual(blocked_shade["error_code"], guard.ADR005_VIOLATION_CODE)
        blocked_nan = guard.assert_adr005_surface_unoccluded("adr005_confirm", shade_occlusion=float("nan"))
        self.assertFalse(blocked_nan["ok"])
        blocked_cf = guard.assert_adr005_surface_unoccluded("adr005_\u200bconfirm", morph_active=True)
        self.assertFalse(blocked_cf["ok"])

        floor_ok = guard.check_concentric_input_floor(
            input_font_size_px=16.0, outer_radius_px=32.0, inner_radius_px=24.0, padding_px=8.0
        )
        self.assertTrue(floor_ok["ok"])
        floor_bad = guard.check_concentric_input_floor(
            input_font_size_px=14.0, outer_radius_px=32.0, inner_radius_px=24.0, padding_px=8.0
        )
        self.assertFalse(floor_bad["ok"])


if __name__ == "__main__":
    unittest.main()
