"""Unit tests for pre-sign release lifecycle mutation gate and SPKI-pinned attestation."""

from __future__ import annotations

import unittest

from core.release_presign_exposure_and_attestation_guard import (
    LIFECYCLE,
    MAX_APPROVALS,
    evaluate_presign_mutation_gate,
    verify_pinned_attestation,
)


class TestReleasePresignExposureAndAttestationGuard(unittest.TestCase):
    def test_valid_presign_build_passes(self) -> None:
        self.assertEqual(MAX_APPROVALS, 1)
        self.assertEqual(LIFECYCLE, ("BUILD", "AUDIT_STRIP", "VERIFY", "SIGN", "ATTEST"))
        res = evaluate_presign_mutation_gate("BUILD", False, ["release.apk"], [], 1)
        self.assertTrue(res["allow"])
        self.assertEqual(res["reasons"], [])

    def test_post_sign_mutation_is_hard_blocked(self) -> None:
        res = evaluate_presign_mutation_gate("SIGN", True, [], [], 1)
        self.assertFalse(res["allow"])
        self.assertEqual(res["reasons"], ["POST_SIGN_MUTATION_FORBIDDEN"])

    def test_blocks_invalid_stage_exposed_files_debug_flags_and_excess_approvals(self) -> None:
        res = evaluate_presign_mutation_gate("UNKNOWN", False, ["a.map", ".env", "k.keystore"], ["-d"], 2)
        self.assertFalse(res["allow"])
        self.assertEqual(set(res["reasons"]), {"STAGE", "APPROVALS", "EXPOSED", "DEBUG"})

        env_variant = evaluate_presign_mutation_gate("VERIFY", False, ["config/.env.production"], [], 1)
        self.assertFalse(env_variant["allow"])
        self.assertEqual(env_variant["reasons"], ["EXPOSED"])

        bool_approval = evaluate_presign_mutation_gate("VERIFY", False, ["app.apk"], [], True)
        self.assertFalse(bool_approval["allow"])
        self.assertEqual(bool_approval["reasons"], ["APPROVALS"])

        float_and_str = evaluate_presign_mutation_gate("VERIFY", False, "secret.env", [], 1.0)  # type: ignore[arg-type]
        self.assertFalse(float_and_str["allow"])
        self.assertEqual(set(float_and_str["reasons"]), {"APPROVALS", "EXPOSED"})

        bytes_exposed = evaluate_presign_mutation_gate("VERIFY", False, b".env", [], 1)  # type: ignore[arg-type]
        self.assertFalse(bytes_exposed["allow"])
        self.assertEqual(bytes_exposed["reasons"], ["EXPOSED"])
        bytes_list_exposed = evaluate_presign_mutation_gate("VERIFY", False, [b"bundle.js.map"], [], 1)
        self.assertFalse(bytes_list_exposed["allow"])
        self.assertEqual(bytes_list_exposed["reasons"], ["EXPOSED"])

    def test_separates_digest_integrity_from_pinned_spki_auth(self) -> None:
        self.assertEqual(
            verify_pinned_attestation("aa", "AA", "bb", ["cc"]),
            {"integrity_ok": True, "authenticated_pinned": False},
        )
        self.assertEqual(
            verify_pinned_attestation("aa", "aa", "BB", ["cc", "bb"]),
            {"integrity_ok": True, "authenticated_pinned": True},
        )
        self.assertEqual(
            verify_pinned_attestation("aa", "ab", "bb", ["bb"]),
            {"integrity_ok": False, "authenticated_pinned": False},
        )
        self.assertEqual(
            verify_pinned_attestation("", "", "bb", ["bb"]),
            {"integrity_ok": False, "authenticated_pinned": False},
        )
        # Non-ASCII values must fail closed cleanly without raising TypeError
        self.assertEqual(
            verify_pinned_attestation("aa", "\u00e9", "\u00e9", ["\u00e9"]),
            {"integrity_ok": False, "authenticated_pinned": False},
        )


if __name__ == "__main__":
    unittest.main()
