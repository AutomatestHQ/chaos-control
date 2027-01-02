"""Unit tests for ADR-CFC-CTL-003 centralized approval and CodeAct sandbox fence."""

from __future__ import annotations

import unittest

from core.centralized_approval_and_codeact_sandbox_fence import (
    MAX_APPROVALS,
    audit_codeact_and_slm_preflight,
    evaluate_action_approval_fence,
)


class TestCentralizedApprovalAndCodeactSandboxFence(unittest.TestCase):
    def test_allows_valid_leased_mutating_action(self) -> None:
        self.assertEqual(MAX_APPROVALS, 1)
        digest = "b" * 64
        res = evaluate_action_approval_fence(
            action="apply_approved_patch",
            requester="agent-runner",
            approver="owner-human",
            approval_mode="require_lease",
            lease_digest=digest,
            pending_lease_digests=[digest],
            approvals_used_in_campaign=0,
            max_approvals=1,
        )
        self.assertTrue(res["allowed"])
        self.assertEqual(res["violations"], [])

    def test_blocks_self_approval_unknown_action_and_never_require(self) -> None:
        res = evaluate_action_approval_fence(
            action="unregistered_shell_exec",
            requester="bot",
            approver="bot",
            approval_mode="never_require",
            lease_digest=None,
            pending_lease_digests=[],
            approvals_used_in_campaign=1,
            max_approvals=1,
        )
        self.assertFalse(res["allowed"])
        self.assertIn("unknown_action_blocked:unregistered_shell_exec", res["violations"])
        self.assertIn("self_approval_blocked", res["violations"])
        self.assertIn("never_require_blocked_on_mutating_or_remote_tool", res["violations"])
        self.assertIn("missing_or_invalid_lease_digest", res["violations"])

    def test_blocks_exhausted_approval_budget_and_invalid_max_approvals(self) -> None:
        digest = "c" * 64
        res = evaluate_action_approval_fence(
            action="restart_local_daemon",
            requester="agent",
            approver="owner",
            approval_mode="require_lease",
            lease_digest=digest,
            pending_lease_digests=[digest],
            approvals_used_in_campaign=1,
            max_approvals=1,
        )
        self.assertFalse(res["allowed"])
        self.assertIn("approval_budget_exhausted:1>=1", res["violations"])

        res_bad_cap = evaluate_action_approval_fence(
            action="apply_approved_patch",
            requester="agent",
            approver="owner",
            approval_mode="require_lease",
            lease_digest=digest,
            pending_lease_digests=[digest],
            approvals_used_in_campaign=0,
            max_approvals=2,
        )
        self.assertFalse(res_bad_cap["allowed"])
        self.assertIn("invalid_max_approvals:2", res_bad_cap["violations"])

        # NaN approvals_used_in_campaign, float max_approvals, and non-ASCII pending digests must fail closed cleanly
        res_nan = evaluate_action_approval_fence(
            action="apply_approved_patch",
            requester="agent",
            approver="owner",
            approval_mode="require_lease",
            lease_digest=digest,
            pending_lease_digests=["\u00e9" * 64],
            approvals_used_in_campaign=float("nan"),  # type: ignore[arg-type]
            max_approvals=1.0,  # type: ignore[arg-type]
        )
        self.assertFalse(res_nan["allowed"])
        self.assertIn("invalid_max_approvals:1.0", res_nan["violations"])
        self.assertIn("invalid_approvals_used:nan", res_nan["violations"])
        self.assertIn("lease_digest_not_pending", res_nan["violations"])

    def test_allows_isolated_codeact_and_cached_loopback_slm(self) -> None:
        res = audit_codeact_and_slm_preflight(
            code_snippet="result = 2 + 2\nprint(result)",
            subprocess_argv=["python3", "-I", "-S", "-"],
            subprocess_env={},
            timeout_s=10.0,
            trust_remote_code=False,
            denylist_only_guard=False,
            slm_url="http://127.0.0.1:49210/v1",
            slm_cached=True,
            model_id="local-qwen-instruct",
            model_retirement_iso="2027-09-01",
        )
        self.assertTrue(res["safe"])
        self.assertTrue(res["isolated_argv"])
        self.assertTrue(res["empty_env"])
        self.assertTrue(res["slm_loopback_ok"])

    def test_blocks_exec_argv_secret_and_public_slm_bind(self) -> None:
        res = audit_codeact_and_slm_preflight(
            code_snippet="exec('import os')",
            subprocess_argv=["python3", "run.py", "--api_key=redacted-test-val"],
            subprocess_env={"PATH": "/usr/bin"},
            timeout_s=120.0,
            trust_remote_code=True,
            denylist_only_guard=True,
            slm_url="http://0.0.0.0:8080/v1",
            slm_cached=False,
            model_id="phi-4-hosted",
            model_retirement_iso="2027-01-17",
        )
        self.assertFalse(res["safe"])
        self.assertIn("in_process_exec_or_eval_blocked", res["violations"])
        self.assertIn("trust_remote_code_blocked", res["violations"])
        self.assertIn("denylist_only_guard_blocked", res["violations"])
        self.assertIn("secret_cli_argv_leak:--api_key", res["violations"])
        self.assertIn("non_empty_subprocess_env", res["violations"])
        self.assertIn("slm_not_cached_locally", res["violations"])
        self.assertTrue(any(v.startswith("flagged_model_retirement:") for v in res["violations"]))

    def test_blocks_github_models_retirement(self) -> None:
        res = audit_codeact_and_slm_preflight(
            code_snippet="print('ok')",
            subprocess_argv=["python3", "-I", "-S", "-"],
            subprocess_env={},
            timeout_s=5.0,
            trust_remote_code=False,
            denylist_only_guard=False,
            slm_url="http://127.0.0.1:50000/v1",
            slm_cached=True,
            model_id="github-models",
            model_retirement_iso="2026-07-30",
        )
        self.assertFalse(res["safe"])
        self.assertTrue(any(v.startswith("model_retirement_too_soon:") for v in res["violations"]))


if __name__ == "__main__":
    unittest.main()
