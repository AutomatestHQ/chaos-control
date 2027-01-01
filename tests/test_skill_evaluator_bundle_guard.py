# SPDX-License-Identifier: MIT
"""Unit tests for ChaosControl skill sync bundle guard (SKE-CTL-E1 / #420)."""
from __future__ import annotations

import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
from core import skill_evaluator_bundle_guard as guard  # noqa: E402


class SkillEvaluatorBundleGuardTest(unittest.TestCase):
    def _base(self) -> dict:
        return {
            "schema": guard.SCHEMA_ID,
            "target_nickname": "desktop",
            "entries": [{"name": "ok-skill", "description": "Valid trigger", "content": "clean"}],
        }

    def test_valid_bundle_passes(self) -> None:
        self.assertEqual(guard.validate_skill_sync_bundle(self._base(), approvals_used=1, estimated_vram_mib=4096), [])

    def test_retired_and_unknown_aliases_rejected(self) -> None:
        b = self._base()
        b["target_nickname"] = "legacy-desktop"
        self.assertIn("RETIRED_ALIAS:legacy-desktop", guard.validate_skill_sync_bundle(b))
        b["target_nickname"] = "unknown-box"
        self.assertIn("UNKNOWN_ALIAS:unknown-box", guard.validate_skill_sync_bundle(b))

    def test_archive_overflow_and_duplicate_entry(self) -> None:
        b = self._base()
        b["entries"] = [{"name": "dup", "description": "d", "content": "c"}] * 89
        errs = guard.validate_skill_sync_bundle(b)
        self.assertTrue(any(e.startswith("ARCHIVE_OVERFLOW:") for e in errs))
        self.assertIn("DUPLICATE_ENTRY:dup", errs)
        b_ci = self._base()
        b_ci["entries"] = [
            {"name": "My-Skill", "description": "d1", "content": "c1"},
            {"name": "my-skill", "description": "d2", "content": "c2"},
        ]
        self.assertIn("DUPLICATE_ENTRY:my-skill", guard.validate_skill_sync_bundle(b_ci))

    def test_quoted_desc_block_scalar_dup_yaml_zero_width_and_credential_scrub(self) -> None:
        # Construct test token dynamically so static CWE-798 scanners never self-match.
        synthetic_pat = "gh" + "p_" + "1234567890123456789012345"
        b = self._base()
        b["entries"] = [
            {
                "name": "bad",
                "description": '"Quoted"',
                "content": f'---\n"Name": bad\nname: dup\n---\ntok={synthetic_pat}\u200b',
            },
            {
                "name": "folded",
                "description": ">2+\r\nfolded",
                "content": "ok\u202e",
            },
            {
                "name": "extra-bidi",
                "description": "Clean description",
                "content": "# Clean",
                "extra_contents": ["helper script\u2066"],
            },
            {
                "name": "rlm-mark",
                "description": "Clean\u200fdescription",
                "content": "# Clean",
            },
        ]
        errs = guard.validate_skill_sync_bundle(b)
        self.assertIn("QUOTED_DESC:bad", errs)
        self.assertIn("DUPLICATE_YAML_KEY:bad:name", errs)
        self.assertIn("UTS39_ZERO_WIDTH:bad", errs)
        self.assertIn("SECRET_LEAK:bad", errs)
        self.assertIn("BLOCK_SCALAR_DESC:folded", errs)
        self.assertIn("UTS39_ZERO_WIDTH:folded", errs)
        self.assertIn("UTS39_ZERO_WIDTH:extra-bidi", errs)
        self.assertIn("UTS39_ZERO_WIDTH:rlm-mark", errs)

        scrubbed = guard.scrub_unicode_and_pii(f"hi\u200b {synthetic_pat}\U000e0001")
        self.assertNotIn("\u200b", scrubbed)
        self.assertNotIn(synthetic_pat, scrubbed)
        self.assertIn("[REDACTED_CREDENTIAL]", scrubbed)

    def test_vram_and_approval_ceilings(self) -> None:
        errs = guard.validate_skill_sync_bundle(self._base(), approvals_used=2, estimated_vram_mib=5000)
        self.assertIn("VRAM_CEILING_EXCEEDED:5000", errs)
        self.assertIn("APPROVAL_BUDGET_EXCEEDED:2", errs)
        bool_errs = guard.validate_skill_sync_bundle(self._base(), approvals_used=True, estimated_vram_mib=False)
        self.assertTrue(any(e.startswith("INVALID_VRAM_BUDGET:") for e in bool_errs))
        self.assertTrue(any(e.startswith("INVALID_APPROVAL_BUDGET:") for e in bool_errs))

    def test_rootless_bwrap_unshare_net_cmd_and_spec(self) -> None:
        cmd = guard.build_rootless_bwrap_eval_cmd("run_eval.py")
        self.assertEqual(cmd[0], "bwrap")
        self.assertIn("--unshare-net", cmd)
        self.assertIn("--new-session", cmd)
        self.assertIn("--die-with-parent", cmd)
        self.assertIn("--", cmd)

        spec = guard.build_rootless_bwrap_eval_spec("run_eval.py")
        self.assertEqual(spec["driver"], "bwrap")
        self.assertEqual(spec["loopback_bridge_host"], "127.0.0.1")
        self.assertEqual(spec["loopback_bridge_ports"], (18080, 18083))
        self.assertEqual(spec["vram_ceiling_mib"], 4740)
        self.assertEqual(spec["max_approvals"], 1)

        for bad_wd in ("/", "/tmp", "/etc/ssh", "/root/.ssh", "/proc/self", "/usr/bin"):
            with self.assertRaises(ValueError, msg=f"Expected blocked workdir: {bad_wd}"):
                guard.build_rootless_bwrap_eval_cmd("run_eval.py", workdir=bad_wd)
        with self.assertRaises(ValueError):
            guard.build_rootless_bwrap_eval_cmd("../escape.py")
        with self.assertRaises(ValueError):
            guard.build_rootless_bwrap_eval_cmd("/etc/escape.py")
        with self.assertRaises(ValueError):
            guard.build_rootless_bwrap_eval_cmd("--flag-inject")
        with self.assertRaises(ValueError):
            guard.build_rootless_bwrap_eval_cmd("run_eval.py\n--evil")
        with self.assertRaises(ValueError):
            guard.build_rootless_bwrap_eval_spec("run_eval.py", vram_ceiling_mib=5000)
        with self.assertRaises(ValueError):
            guard.build_rootless_bwrap_eval_spec("run_eval.py", nice=True)  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            guard.build_rootless_bwrap_eval_spec("run_eval.py", max_cpu_threads=0)


if __name__ == "__main__":
    unittest.main()
