# SPDX-License-Identifier: MIT
"""Unit tests for private_skill_bundle_exporter pre-seal hook (ADR-SKE-004 & ADR-SKE-005 / #420)."""
from __future__ import annotations

import importlib.util
import pathlib
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT))
from core import private_bundle_preseal_hook as hook  # noqa: E402
from core import skill_evaluator_bundle_guard as guard  # noqa: E402


def _load_exporter():
    spec = importlib.util.spec_from_file_location(
        "cc_private_skill_bundle_exporter_test",
        REPO_ROOT / "desktop-agent" / "private_skill_bundle_exporter.py",
    )
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class PrivateBundlePresealHookTest(unittest.TestCase):
    def test_rejects_automatest_brain_export_missing_motion_graphics(self) -> None:
        bundle = {
            "schema": guard.SCHEMA_ID,
            "target_nickname": "desktop",
            "entries": [
                {
                    "name": "automatest-shorts",
                    "path": "brand/automatest/skills/automatest-shorts/SKILL.md",
                    "description": "Produce Automatest 9:16 Shorts.",
                    "content": "ok",
                    "tier1_score": 92.0,
                }
            ],
        }
        verdict = hook.verify_private_repo_export_preseal("AutomatestHQ/automatest-brain", bundle)
        self.assertFalse(verdict["allow_seal"])
        self.assertIn(
            "MISSING_REQUIRED_UPSTREAM_SKILL:brand/automatest/skills/automatest-motion-graphics/SKILL.md",
            verdict["errors"],
        )

    def test_allows_clean_automatest_brain_export_with_motion_graphics(self) -> None:
        bundle = {
            "schema": guard.SCHEMA_ID,
            "target_nickname": "desktop",
            "entries": [
                {
                    "name": "automatest-motion-graphics",
                    "path": "brand/automatest/skills/automatest-motion-graphics/SKILL.md",
                    "description": "Produce Caliber v2.1 Automatest motion-graphics videos. Do not use for OMG gaming Shorts.",
                    "content": "# Automatest Motion Graphics",
                    "tier1_score": 95.0,
                }
            ],
        }
        verdict = hook.verify_private_repo_export_preseal("AutomatestHQ/automatest-brain", bundle)
        self.assertTrue(verdict["allow_seal"])
        self.assertEqual(verdict["errors"], [])

    def test_rejects_low_score_and_host_compat_failures(self) -> None:
        bundle = {
            "schema": guard.SCHEMA_ID,
            "target_nickname": "desktop",
            "entries": [
                {
                    "name": "omg-shorts",
                    "path": "skills/omg-shorts/SKILL.md",
                    "description": "Valid description",
                    "content": "# OMG",
                    "tier1_score": 72.5,
                    "not_loaded_hosts": 1,
                }
            ],
        }
        verdict = hook.verify_private_repo_export_preseal("AutomatestHQ/omg-brain", bundle)
        self.assertFalse(verdict["allow_seal"])
        self.assertIn("SCORE_BELOW_FLOOR:omg-shorts:72.5", verdict["errors"])
        self.assertIn("HOST_COMPAT_FAILED:omg-shorts", verdict["errors"])

    def test_exporter_opt_in_verify_preseal_blocks_missing_required_skill_and_passes_complete_repo(self) -> None:
        exporter = _load_exporter()
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            repo = root / "repo"
            repo.mkdir()
            subprocess.run(["git", "init", "-q"], cwd=str(repo), check=True)
            subprocess.run(["git", "config", "user.email", "ci@example.com"], cwd=str(repo), check=True)
            subprocess.run(["git", "config", "user.name", "CI"], cwd=str(repo), check=True)
            s1 = repo / "brand" / "automatest" / "skills" / "automatest-shorts"
            s1.mkdir(parents=True)
            (s1 / "SKILL.md").write_text(
                "---\nname: automatest-shorts\ndescription: Produce Automatest Shorts.\n---\n# Body\n",
                encoding="utf-8",
            )
            subprocess.run(["git", "add", "."], cwd=str(repo), check=True)
            subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=str(repo), check=True)

            state_file = root / "state.json"
            out_file = root / "out.json"
            with self.assertRaises(exporter.SkillBundleError) as ctx:
                exporter.export_skill_bundle(
                    repo_slug="AutomatestHQ/automatest-brain",
                    repo_dir=repo,
                    state_file=state_file,
                    out_file=out_file,
                    verify_preseal=True,
                )
            self.assertEqual(ctx.exception.code, "BUNDLE_SKILL_EVAL_FAILED")
            self.assertFalse(out_file.exists())

            # Now add the required upstream skill (including punctuation/colons that normalize_skill_markdown
            # quotes in YAML!) and verify pre-seal passes without false-positiving on QUOTED_DESC.
            s2 = repo / "brand" / "automatest" / "skills" / "automatest-motion-graphics"
            s2.mkdir(parents=True)
            (s2 / "SKILL.md").write_text(
                "---\nname: automatest-motion-graphics\ndescription: Produce Caliber v2.1: fast, clean motion graphics.\n---\n# MG\n",
                encoding="utf-8",
            )
            subprocess.run(["git", "add", "."], cwd=str(repo), check=True)
            subprocess.run(["git", "commit", "-q", "-m", "add motion graphics"], cwd=str(repo), check=True)

            exported = exporter.export_skill_bundle(
                repo_slug="AutomatestHQ/automatest-brain",
                repo_dir=repo,
                state_file=state_file,
                out_file=out_file,
                verify_preseal=True,
            )
            self.assertTrue(exported["changed"])
            self.assertTrue(out_file.is_file())

            # Non-SKILL.md file containing UTS #39 bidi char must fail pre-seal
            (s2 / "helper.py").write_text("x = 'bad\u202e'\n", encoding="utf-8")
            subprocess.run(["git", "add", "."], cwd=str(repo), check=True)
            subprocess.run(["git", "commit", "-q", "-m", "add bidi helper"], cwd=str(repo), check=True)
            with self.assertRaises(exporter.SkillBundleError) as ctx_bidi:
                exporter.export_skill_bundle(
                    repo_slug="AutomatestHQ/automatest-brain",
                    repo_dir=repo,
                    state_file=state_file,
                    out_file=out_file,
                    verify_preseal=True,
                )
            self.assertEqual(ctx_bidi.exception.code, "BUNDLE_SKILL_EVAL_FAILED")
            self.assertIn("UTS39_ZERO_WIDTH", str(ctx_bidi.exception))

            # Quoted/case-variant frontmatter description key must still be caught by QUOTED_DESC
            self.assertEqual(
                hook._extract_description_from_skill_md('---\n"Description" : "Quoted"\n---\n# Body\n'),
                '"Quoted"',
            )
            self.assertEqual(
                hook._extract_description_from_skill_md('---\nname: unclosed\ndescription: "Body"\n'),
                "",
            )


if __name__ == "__main__":
    unittest.main()
