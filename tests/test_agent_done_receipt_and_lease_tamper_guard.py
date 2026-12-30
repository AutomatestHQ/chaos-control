"""Unit tests for agent_done_receipt_and_lease_tamper_guard (Wave SKY, Slot 03/10: SKY-CTL-E1)."""

from __future__ import annotations

import os
import tempfile
import unittest

from core import agent_done_receipt_and_lease_tamper_guard as MOD


class TestAgentDoneReceiptAndLeaseTamperGuard(unittest.TestCase):
    def test_frozen_version_constants(self) -> None:
        self.assertEqual(MOD.APP_VERSION, "4.0.3")
        self.assertEqual(MOD.APP_VERSION_CODE, 38)
        self.assertEqual(MOD.MAX_APPROVALS, 1)

    def test_validate_base_done_gate_policy(self) -> None:
        base = {
            "max_approvals": 1,
            "zero_pii_required": True,
            "safe_fs_o_nofollow_required": True,
            "test_budget_seconds": 60,
        }
        self.assertTrue(MOD.validate_base_done_gate_policy(base, dict(base))["passed"])

        bad = dict(base)
        bad["max_approvals"] = 2
        bad["zero_pii_required"] = False
        bad["safe_fs_o_nofollow_required"] = False
        bad["test_budget_seconds"] = 600
        res = MOD.validate_base_done_gate_policy(base, bad)
        self.assertFalse(res["passed"])
        self.assertIn("MAX_APPROVALS_VIOLATION:2", res["violations"])
        self.assertIn("ZERO_PII_REQUIRED_DISABLED", res["violations"])
        self.assertIn("SAFE_FS_O_NOFOLLOW_REQUIRED_DISABLED", res["violations"])
        self.assertIn("BASE_POLICY_MUTATED:test_budget_seconds", res["violations"])

    def test_verify_done_receipt_sha_and_timeout(self) -> None:
        payload = {
            "head_sha": "abc123",
            "status": "PASS",
            "test_budget_seconds": 30,
            "elapsed_seconds": 12,
        }
        payload["sha256"] = MOD.compute_receipt_digest(payload)
        ok = MOD.verify_done_receipt(payload, "abc123")
        self.assertTrue(ok["passed"])
        self.assertEqual(ok["effective_status"], "PASS")

        tampered = dict(payload, elapsed_seconds=45)
        tampered["sha256"] = MOD.compute_receipt_digest(tampered)
        timed_out = MOD.verify_done_receipt(tampered, "abc123")
        self.assertFalse(timed_out["passed"])
        self.assertEqual(timed_out["effective_status"], "UNFINISHED")
        self.assertIn("TIMEOUT_MASKED_AS_PASS", timed_out["violations"])

        bad_sha = MOD.verify_done_receipt(dict(payload, status="FAIL"), "abc123")
        self.assertFalse(bad_sha["passed"])
        self.assertIn("RECEIPT_SHA256_INVALID", bad_sha["violations"])

    def test_detect_ci_law_script_tampering(self) -> None:
        self.assertTrue(MOD.detect_ci_law_script_tampering(["core/foo.py"], "")["passed"])
        bad = MOD.detect_ci_law_script_tampering(
            ["scripts/ci/check_single_approval_law.py"],
            "+ MAX_APPROVALS = 2",
        )
        self.assertFalse(bad["passed"])
        self.assertEqual(bad["touched_protected_scripts"], ["scripts/ci/check_single_approval_law.py"])
        self.assertIn("MAX_APPROVALS = 2", bad["weakening_markers"])

    def test_check_receipt_file_invariants(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            f = os.path.join(td, "receipt.json")
            with open(f, "w", encoding="utf-8") as fh:
                fh.write("{}")
            os.chmod(f, 0o600)
            self.assertTrue(MOD.check_receipt_file_invariants(f)["passed"])

            os.chmod(f, 0o644)
            bad_mode = MOD.check_receipt_file_invariants(f)
            self.assertFalse(bad_mode["passed"])
            self.assertTrue(any("BAD_PERMISSIONS" in v for v in bad_mode["violations"]))

            link = os.path.join(td, "link.json")
            os.symlink(f, link)
            bad_sym = MOD.check_receipt_file_invariants(link)
            self.assertFalse(bad_sym["passed"])
            self.assertIn("SYMLINK_FORBIDDEN", bad_sym["violations"])


if __name__ == "__main__":
    unittest.main()
