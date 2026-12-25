"""Unit tests for core/verification_harness_guard.py."""
from __future__ import annotations

import unittest

from core.verification_harness_guard import (
    check_shared_instance_isolation,
    check_skill_trigger_firewall,
    check_teardown_safety,
    verify_dry_run_purity,
)


class TestVerificationHarnessGuard(unittest.TestCase):
    def test_trigger_firewall_blocks_autonomous_modes_for_manual_skill(self) -> None:
        fm = "---\nname: verify-app\ndisable-model-invocation: true\n---\n"
        for mode in ("autonomous", "scheduled", "subagent_batch"):
            res = check_skill_trigger_firewall(fm, mode)
            self.assertFalse(res.allowed)
            self.assertIn("MANUAL_ONLY_SKILL_AUTONOMOUS_FORBIDDEN", res.violations)

        allowed = check_skill_trigger_firewall(fm, "manual")
        self.assertTrue(allowed.allowed)

    def test_trigger_firewall_rejects_quoted_booleans(self) -> None:
        for bad_fm in (
            '---\nname: a\ndisable-model-invocation: "true"\n---\n',
            "---\nname: b\ndisable-model-invocation: 'false'\n---\n",
            '---\nname: c\ndisable-model-invocation: "yes"\n---\n',
            "---\nname: d\ndisable-model-invocation: 'no'\n---\n",
            {"disable-model-invocation": "true"},
            {"disable-model-invocation": "false"},
            {"disable-model-invocation": "yes"},
        ):
            res = check_skill_trigger_firewall(bad_fm, "manual")
            self.assertFalse(res.allowed)
            self.assertIn("INVALID_DISABLE_MODEL_INVOCATION_TYPE", res.violations)

    def test_trigger_firewall_allows_bare_false_in_autonomous(self) -> None:
        res = check_skill_trigger_firewall(
            {"disable-model-invocation": False}, "scheduled"
        )
        self.assertTrue(res.allowed)

    def test_teardown_safety(self) -> None:
        safe = check_teardown_safety(
            ["kill $PID"],
            proof_artifact_paths=["/artifacts/run1/report.xml"],
            scratch_dirs=["/tmp/scratch-run1"],
        )
        self.assertTrue(safe.allowed)

        for bad_cmd in (
            "pkill chrome",
            "killall java",
            "taskkill /IM chrome.exe /F",
            "taskkill /F /IM chrome.exe",
            "taskkill /T /F /IM node.exe",
        ):
            res = check_teardown_safety([bad_cmd])
            self.assertFalse(res.allowed)
            self.assertIn("UNSAFE_PROCESS_NAME_KILL_FORBIDDEN", res.violations)

        bad_proof = check_teardown_safety(
            ["kill 12345"],
            proof_artifact_paths=["/tmp/scratch-run1/evidence/shot.png"],
            scratch_dirs=["/tmp/scratch-run1"],
        )
        self.assertFalse(bad_proof.allowed)
        self.assertIn("PROOF_ARTIFACT_INSIDE_SCRATCH_DIR", bad_proof.violations)

    def test_shared_instance_isolation(self) -> None:
        for res_id in ("port:9222", "profile:default", "display:0"):
            blocked = check_shared_instance_isolation([res_id], [res_id])
            self.assertFalse(blocked.allowed)
            self.assertIn("SHARED_INSTANCE_DOUBLE_DRIVE_FORBIDDEN", blocked.violations)

            allowed_attach = check_shared_instance_isolation(
                [res_id], [res_id], explicit_live_attach=True
            )
            self.assertTrue(allowed_attach.allowed)

        disjoint = check_shared_instance_isolation(["port:9223"], ["port:9222"])
        self.assertTrue(disjoint.allowed)

    def test_dry_run_purity(self) -> None:
        clean = verify_dry_run_purity({"files": ["a.txt"]}, {"files": ["a.txt"]})
        self.assertTrue(clean.allowed)

        mutated = verify_dry_run_purity({"files": ["a.txt"]}, {"files": ["a.txt", "b.txt"]})
        self.assertFalse(mutated.allowed)
        self.assertIn("DRY_RUN_SIDE_EFFECT_DETECTED", mutated.violations)

        explicit = verify_dry_run_purity({}, {}, side_effects=["wrote /tmp/foo"])
        self.assertFalse(explicit.allowed)
        self.assertIn("DRY_RUN_SIDE_EFFECT_DETECTED", explicit.violations)


if __name__ == "__main__":
    unittest.main()
