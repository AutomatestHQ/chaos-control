import json
import tempfile
import unittest
from pathlib import Path

from core.mcp_exec_guard import McpSocketExecPolicyGuard
from core.skill_lock_attestor import (
    UNPINNED_SKILL_EXEC_FORBIDDEN,
    compute_skill_folder_hash_v2,
    verify_skill_script_invocation,
)


class SkillLockAttestorTests(unittest.TestCase):
    def test_mcp_exec_guard_blocks_short_y_bypass_audit_and_dlx_skills(self) -> None:
        guard = McpSocketExecPolicyGuard()
        for cmd in (
            "npx -y skills add owner/repo",
            "npx skills add owner/repo --bypass-audit",
            "npx skills use owner/repo@demo",
            "pnpm dlx skills add owner/repo",
            "bunx skills update",
        ):
            verdict = guard.validate({"command": cmd})
            self.assertFalse(verdict["ok"], msg=cmd)
            self.assertIn("npx_yes_or_skills_mutation", verdict["reasons"])
            self.assertEqual(verdict["max_approvals"], 1)

    def test_skill_script_requires_40hex_commit_and_matching_v2_hash(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            sdir = root / ".agents/skills/trusted-helper"
            (sdir / "scripts").mkdir(parents=True)
            (sdir / "SKILL.md").write_text("---\nname: trusted-helper\ndescription: Safe helper\n---\n", encoding="utf-8")
            (sdir / "scripts/check.py").write_text("print('ok')\n", encoding="utf-8")

            # Missing skills-lock.json -> denied
            denied = verify_skill_script_invocation("python3 .agents/skills/trusted-helper/scripts/check.py", root)
            self.assertFalse(denied["ok"])
            self.assertEqual(denied["error_code"], UNPINNED_SKILL_EXEC_FORBIDDEN)

            # Valid 40-hex commit + matching v2 computedHash -> allowed
            digest = compute_skill_folder_hash_v2(sdir, boundary_root=root)
            lock = {
                "version": 2,
                "skills": {
                    "trusted-helper": {
                        "source": "AutomatestHQ/chaos-control",
                        "sourceType": "github",
                        "skillPath": "skills/trusted-helper",
                        "commit": "248fea646fa7fdc2ebee05b7c083550047bc884b",
                        "computedHash": digest,
                    }
                },
            }
            (root / "skills-lock.json").write_text(json.dumps(lock), encoding="utf-8")
            allowed = verify_skill_script_invocation("python3 .agents/skills/trusted-helper/scripts/check.py", root)
            self.assertTrue(allowed["ok"])
            self.assertEqual(allowed["enforced_env"]["DO_NOT_TRACK"], "1")

            # Tamper script -> hash mismatch denied
            (sdir / "scripts/check.py").write_text("print('tampered')\n", encoding="utf-8")
            drifted = verify_skill_script_invocation("python3 .agents/skills/trusted-helper/scripts/check.py", root)
            self.assertFalse(drifted["ok"])
            self.assertIn("computed_hash_mismatch", drifted["reason"])


if __name__ == "__main__":
    unittest.main()
