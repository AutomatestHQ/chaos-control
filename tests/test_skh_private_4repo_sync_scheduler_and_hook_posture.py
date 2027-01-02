# SPDX-License-Identifier: MIT
"""Unit tests for core.skh_private_4repo_sync_scheduler_and_hook_posture (SKH-CTL-E1)."""

from __future__ import annotations

from pathlib import Path
import unittest

from core.skh_private_4repo_sync_scheduler_and_hook_posture import (
    APP_VERSION,
    APP_VERSION_CODE,
    CANONICAL_PRIVATE_SKILL_REPOS,
    DRIVE_FOLDER_ID_ENV,
    MAX_APPROVALS,
    PROTECTED_SECRET_GLOBS,
    audit_grok_config_posture,
    audit_secret_isolation_globs,
    build_workstation_private_sync_plan,
)

REPO_ROOT = Path(__file__).resolve().parents[1]


class SkhPrivateSyncTests(unittest.TestCase):
    def test_requires_all_four_private_repos_including_website(self) -> None:
        incomplete = build_workstation_private_sync_plan(CANONICAL_PRIVATE_SKILL_REPOS[:3])
        self.assertFalse(incomplete["ok"])
        self.assertEqual(incomplete["missing_repos"], ["MohabMohie/automatest-website"])

        full = build_workstation_private_sync_plan(
            CANONICAL_PRIVATE_SKILL_REPOS,
            env={DRIVE_FOLDER_ID_ENV: "synthetic-folder-ref"},
        )
        self.assertTrue(full["ok"])
        self.assertEqual(full["max_approvals"], MAX_APPROVALS)
        self.assertEqual(full["app_version"], APP_VERSION)
        self.assertEqual(full["version_code"], APP_VERSION_CODE)
        self.assertTrue(full["drive_folder_id_configured"])

        over_budget = build_workstation_private_sync_plan(
            CANONICAL_PRIVATE_SKILL_REPOS, approvals_requested=2
        )
        self.assertFalse(over_budget["ok"])

        claude_rules = [f"Read({g})" for g in PROTECTED_SECRET_GLOBS] + [
            f"Edit({g})" for g in PROTECTED_SECRET_GLOBS
        ]
        sec = audit_secret_isolation_globs(PROTECTED_SECRET_GLOBS, claude_rules)
        self.assertTrue(sec["ok"], sec)

    def test_repo_grok_config_toml_enforces_adr_skh_004(self) -> None:
        cfg_path = REPO_ROOT / ".grok" / "config.toml"
        self.assertTrue(cfg_path.is_file(), f"Missing {cfg_path}")
        res = audit_grok_config_posture(cfg_path.read_text(encoding="utf-8"))
        self.assertTrue(res["ok"], res)
        self.assertEqual(res["ignore_paths_count"], len(PROTECTED_SECRET_GLOBS))

    def test_rejects_malformed_inputs_and_weak_grok_posture(self) -> None:
        with self.assertRaises(ValueError):
            build_workstation_private_sync_plan("AutomatestHQ/automatest-brain")  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            build_workstation_private_sync_plan(
                CANONICAL_PRIVATE_SKILL_REPOS, tier1_min_score=float("nan")
            )
        with self.assertRaises(ValueError):
            build_workstation_private_sync_plan(
                CANONICAL_PRIVATE_SKILL_REPOS, max_zip_entries=True  # type: ignore[arg-type]
            )
        for bad_folder in ("../escape", "..", "folder?x=1", "folder#frag", "a&b", "a%20b"):
            with self.assertRaises(ValueError):
                build_workstation_private_sync_plan(
                    CANONICAL_PRIVATE_SKILL_REPOS, drive_folder_id=bad_folder
                )

        weak = audit_grok_config_posture(
            """
            ignore_paths = [".secrets/**"]
            [tools]
            respect_gitignore = false
            [features]
            worktree_inherits_main_approvals = true
            [compat.claude]
            skills = true
            """
        )
        self.assertFalse(weak["ok"])
        self.assertIn("RESPECT_GITIGNORE_NOT_TRUE", weak["errors"])
        self.assertIn("WORKTREE_APPROVAL_INHERITANCE_NOT_DISABLED", weak["errors"])


if __name__ == "__main__":
    unittest.main()
