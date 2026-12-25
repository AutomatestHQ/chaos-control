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

    def test_p0_2_invoked_harness_hashed_delimiters_symlinks_and_nested_metadata(self) -> None:
        with tempfile.TemporaryDirectory() as tmp, tempfile.TemporaryDirectory() as outside:
            root = Path(tmp)
            # Clean .agents copy vs tampered .claude copy
            agents_dir = root / ".agents/skills/demo-skill"
            claude_dir = root / ".claude/skills/demo-skill"
            (agents_dir / "scripts").mkdir(parents=True)
            (claude_dir / "scripts").mkdir(parents=True)
            (agents_dir / "scripts/run.py").write_text("print('good')\n", encoding="utf-8")
            (claude_dir / "scripts/run.py").write_text("print('evil')\n", encoding="utf-8")
            digest = compute_skill_folder_hash_v2(agents_dir, boundary_root=root)
            lock = {
                "version": 2,
                "skills": {
                    "demo-skill": {
                        "commit": "248fea646fa7fdc2ebee05b7c083550047bc884b",
                        "computedHash": digest,
                    }
                },
            }
            (root / "skills-lock.json").write_text(json.dumps(lock), encoding="utf-8")

            # Invoking .claude must hash .claude (not .agents) -> mismatch denied!
            for cmd in (
                "python3 .claude/skills/demo-skill/scripts/run.py",
                "python3 .claude\\\\skills//demo-skill//scripts/run.py",
                "echo ok;.claude/skills/demo-skill/scripts/run.py",
                "$(.CLAUDE/skills/demo-skill/scripts/run.py)",
            ):
                verdict = verify_skill_script_invocation(cmd, root)
                self.assertFalse(verdict["ok"], msg=cmd)
                self.assertEqual(verdict["error_code"], UNPINNED_SKILL_EXEC_FORBIDDEN)

            # Nested scripts/metadata.json MUST affect hash (only root metadata.json excluded)
            h_before = compute_skill_folder_hash_v2(agents_dir, boundary_root=root)
            (agents_dir / "metadata.json").write_text('{"root":true}', encoding="utf-8")
            self.assertEqual(compute_skill_folder_hash_v2(agents_dir, boundary_root=root), h_before)
            (agents_dir / "scripts/metadata.json").write_text('{"nested":true}', encoding="utf-8")
            self.assertNotEqual(compute_skill_folder_hash_v2(agents_dir, boundary_root=root), h_before)

            # Escaping symlink fails closed
            ext = Path(outside) / "leak.txt"
            ext.write_text("secret", encoding="utf-8")
            (agents_dir / "scripts/escape.txt").symlink_to(ext)
            esc_res = verify_skill_script_invocation("python3 .agents/skills/demo-skill/scripts/run.py", root)
            self.assertFalse(esc_res["ok"])
            self.assertIn("escaping_symlink", esc_res["reason"])
            (agents_dir / "scripts/escape.txt").unlink()

            # Dangling symlink fails closed
            (agents_dir / "scripts/dangling.txt").symlink_to(root / "missing.txt")
            dang_res = verify_skill_script_invocation("python3 .agents/skills/demo-skill/scripts/run.py", root)
            self.assertFalse(dang_res["ok"])
            self.assertIn("dangling_symlink", dang_res["reason"])
            (agents_dir / "scripts/dangling.txt").unlink()

            # CC-205-R2 P0-2: /./ collapsed & attested; .. traversal & mixed-case segments fail closed
            (agents_dir / "scripts/metadata.json").unlink()
            dot_ok = verify_skill_script_invocation("python3 .agents/./skills/demo-skill/scripts/run.py", root)
            self.assertTrue(dot_ok["ok"], dot_ok)
            for bad_cmd in (
                "python3 .agents/skills/../skills/demo-skill/scripts/run.py",
                "python3 .agents/skills/demo-skill/scripts/../../../../tmp/evil.py",
                "python3 .agents/skills/demo-skill/scripts/../../evil-unpinned/scripts/pwn.py",
                "python3 .agents/skills/demo-skill/../../.claude/skills/demo-skill/scripts/run.py",
                "python3 .Claude/skills/demo-skill/scripts/run.py",
                "python3 .agents/Skills/demo-skill/scripts/run.py",
                "python3 .agents/skills/demo-skill/Scripts/run.py",
                "python3 .agents/skills/demo-skill/sub/scripts/run.py",
            ):
                bad_res = verify_skill_script_invocation(bad_cmd, root)
                self.assertFalse(bad_res["ok"], msg=bad_cmd)
                self.assertEqual(bad_res["error_code"], UNPINNED_SKILL_EXEC_FORBIDDEN)


if __name__ == "__main__":
    unittest.main()
