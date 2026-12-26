# SPDX-License-Identifier: Apache-2.0
"""Unit tests for core.seg_runtime_channel_and_dast_guard (SEG-CTL-E1)."""
from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path

from core import seg_runtime_channel_and_dast_guard as guard


class TestSegRuntimeChannelAndDastGuard(unittest.TestCase):
    def test_isolated_channel_vault_blocks_host_chrome_and_skips_0700_chmod(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            vault = Path(td) / "agent_reach_isolated"
            vault.mkdir(mode=0o700)
            os.chmod(vault, 0o700)
            res = guard.verify_isolated_channel_vault(vault)
            self.assertTrue(res["ok"])
            if os.name == "posix":
                self.assertTrue(res["redundant_chmod_skipped"])

            op_vault = Path(td) / "operation_vault"
            op_vault.mkdir(mode=0o700)
            self.assertTrue(guard.verify_isolated_channel_vault(op_vault)["ok"])

            with self.assertRaisesRegex(PermissionError, "HOST_BROWSER_COOKIE_HARVEST_FORBIDDEN"):
                guard.verify_isolated_channel_vault(vault, cookie_loader="browser-cookie3")
            with self.assertRaisesRegex(PermissionError, "HOST_BROWSER_COOKIE_HARVEST_FORBIDDEN"):
                guard.verify_isolated_channel_vault(vault, cookie_loader="chrome_cookies")

            chrome_dir = Path(td) / "google-chrome" / "Default"
            chrome_dir.mkdir(parents=True)
            with self.assertRaisesRegex(PermissionError, "HOST_BROWSER_PROFILE_PATH_FORBIDDEN"):
                guard.verify_isolated_channel_vault(chrome_dir)

            sym_vault = Path(td) / "vault_link"
            sym_vault.symlink_to(vault)
            with self.assertRaisesRegex(PermissionError, "SYMLINK_VAULT_FORBIDDEN"):
                guard.verify_isolated_channel_vault(sym_vault)

            sym_parent = Path(td) / "parent_link"
            sym_parent.symlink_to(vault)
            nested = sym_parent / "sub"
            (vault / "sub").mkdir(mode=0o700)
            with self.assertRaisesRegex(PermissionError, "SYMLINK_VAULT_FORBIDDEN"):
                guard.verify_isolated_channel_vault(nested)

            if os.name == "posix":
                sgid_vault = Path(td) / "sgid_vault"
                sgid_vault.mkdir(mode=0o700)
                os.chmod(sgid_vault, 0o2700)
                with self.assertRaisesRegex(PermissionError, "UNSAFE_CHANNEL_VAULT_MODE"):
                    guard.verify_isolated_channel_vault(sgid_vault)

    def test_readonly_channel_fetch_blocks_ssrf_shortlinks_and_classifies_poison(self) -> None:
        with self.assertRaisesRegex(PermissionError, "CHANNEL_WRITE_VERB_FORBIDDEN"):
            guard.validate_readonly_channel_fetch("POST", "https://api.github.com/repos")
        with self.assertRaisesRegex(PermissionError, "NON_HTTP_CHANNEL_SCHEME_FORBIDDEN"):
            guard.validate_readonly_channel_fetch("GET", "file:///etc/passwd")
        for bad_ui in ("http://user@example.com/", "https://@example.com/"):
            with self.assertRaisesRegex(PermissionError, "NON_HTTP_CHANNEL_SCHEME_FORBIDDEN", msg=bad_ui):
                guard.validate_readonly_channel_fetch("GET", bad_ui)
        for ssrf_url in (
            "http://192.168.1.10/admin",
            "http://[::ffff:127.0.0.1]/admin",
            "http://2130706433/admin",
            "http://100.100.100.200/latest/meta-data/",
            "http://[64:ff9b::127.0.0.1]/",
            "http://127\uff0e0\uff0e0\uff0e1/",
        ):
            with self.assertRaisesRegex(PermissionError, "SSRF_PRIVATE_IP_FORBIDDEN", msg=ssrf_url):
                guard.validate_readonly_channel_fetch("GET", ssrf_url)
        for local_url in ("http://sub.localhost/admin", "http://sub.localtest.me/"):
            with self.assertRaisesRegex(PermissionError, "SSRF_LOCAL_CHANNEL_TARGET_FORBIDDEN", msg=local_url):
                guard.validate_readonly_channel_fetch("GET", local_url)
        with self.assertRaisesRegex(PermissionError, "SHORTLINK_HOST_MISMATCH"):
            guard.validate_readonly_channel_fetch(
                "GET", "https://evil.example/redirect", pinned_shortlink_hosts=["b23.tv"]
            )
        with self.assertRaisesRegex(PermissionError, "SHORTLINK_HOST_MISMATCH"):
            guard.validate_readonly_channel_fetch(
                "GET", "https://b/", pinned_shortlink_hosts="b23.tv"  # type: ignore[arg-type]
            )
        with self.assertRaisesRegex(PermissionError, "SHORTLINK_HOST_MISMATCH"):
            guard.validate_readonly_channel_fetch(
                "GET", "https://b23.tv/", pinned_shortlink_hosts={"b23.tv": "x"}  # type: ignore[arg-type]
            )

        nf = guard.validate_readonly_channel_fetch(
            "GET",
            "https://r.jina.ai/https://example.com/gone",
            response_preview="Warning: Target URL returned error 404\nMarkdown Content:\nGone",
        )
        self.assertEqual(nf["classification"], "NOT_FOUND")

        blk = guard.validate_readonly_channel_fetch(
            "GET",
            "https://www.reddit.com/r/ai",
            response_preview="Whoa there, pardner! Blocked by network security.",
        )
        self.assertEqual(blk["classification"], "PLATFORM_BLOCKED")

        jina_blk = guard.validate_readonly_channel_fetch(
            "GET",
            "https://r.jina.ai/https://www.reddit.com/r/ai",
            response_preview="Whoa there, pardner! Blocked by network security.",
        )
        self.assertEqual(jina_blk["classification"], "PLATFORM_BLOCKED")

        jina_noscheme = guard.validate_readonly_channel_fetch(
            "GET",
            "https://r.jina.ai/www.reddit.com/r/ai",
            response_preview="Whoa there, pardner! Blocked by network security.",
        )
        self.assertEqual(jina_noscheme["classification"], "PLATFORM_BLOCKED")

        not_reddit = guard.validate_readonly_channel_fetch(
            "GET",
            "https://notreddit.com/r/ai",
            response_preview="Whoa there, pardner! Blocked by network security.",
        )
        self.assertEqual(not_reddit["classification"], "CLEAN_CONTENT")

    def test_fence_dast_and_viewer_scope(self) -> None:
        ok = guard.fence_dast_and_viewer_scope(
            ["http://127.0.0.1:8000", "https://staging.example.test"],
            leased_staging_hosts=["staging.example.test"],
            viewer_host="127.0.0.1",
        )
        self.assertTrue(ok["ok"])
        self.assertEqual(ok["max_approvals"], 1)

        with self.assertRaisesRegex(PermissionError, "VIEWER_NON_LOOPBACK_FORBIDDEN"):
            guard.fence_dast_and_viewer_scope(["http://127.0.0.1:8000"], viewer_host="0.0.0.0")
        for bad_tgt in (
            "https://unleased.example.com",
            "https://:@staging.example.test/",
            "file:///etc/passwd",
            "http://127.0.0.1:8000\r\n",
        ):
            with self.assertRaisesRegex(PermissionError, "DAST_NON_LOOPBACK_OR_UNLEASED_FORBIDDEN", msg=bad_tgt):
                guard.fence_dast_and_viewer_scope([bad_tgt], leased_staging_hosts=["staging.example.test"])
        with self.assertRaisesRegex(PermissionError, "DAST_NON_LOOPBACK_OR_UNLEASED_FORBIDDEN"):
            guard.fence_dast_and_viewer_scope(
                ["http://s/"], leased_staging_hosts="staging.example.com"  # type: ignore[arg-type]
            )
        with self.assertRaisesRegex(PermissionError, "DAST_NON_LOOPBACK_OR_UNLEASED_FORBIDDEN"):
            guard.fence_dast_and_viewer_scope(
                ["http://evil.com/"], leased_staging_hosts={"evil.com": 1}  # type: ignore[arg-type]
            )

    def test_goldfish_audit_batch_plan_enforces_slot_and_approval_set(self) -> None:
        clean = guard.goldfish_audit_batch_plan(
            target_slot="mobile",
            approved_cmds=["ui.observe_state", "ui.wait_tree_settle"],
            dispatched_steps=[{"cmd": "ui.observe_state"}],
        )
        self.assertTrue(clean["ok"])
        self.assertEqual(clean["status"], 200)

        for bad_step in (
            {"cmd": "cli.exec_scoped"},
            {"cmd": "CLI.EXEC_SCOPED"},
            {"cmd": "ui.observe_state\r\n"},
            {"cmd": "\u202eui.observe_state"},
        ):
            res = guard.goldfish_audit_batch_plan(
                target_slot="mobile",
                approved_cmds=["ui.observe_state", "CLI.EXEC_SCOPED"],
                dispatched_steps=[bad_step],
            )
            self.assertFalse(res["ok"], bad_step)
            self.assertEqual(res["status"], 403)
            self.assertEqual(res["error_code"], "UNEXPLAINED_STEP_DRIFT")

        with self.assertRaises(TypeError):
            guard.goldfish_audit_batch_plan(
                target_slot="mobile",
                approved_cmds=bytearray(b"ui"),  # type: ignore[arg-type]
                dispatched_steps=[],
            )

        typo = guard.goldfish_audit_batch_plan(
            target_slot="moblie",
            approved_cmds=["cli.exec_scoped"],
            dispatched_steps=[{"cmd": "cli.exec_scoped"}],
        )
        self.assertFalse(typo["ok"])
        self.assertEqual(typo["status"], 403)
        self.assertEqual(typo["error_code"], "UNEXPLAINED_STEP_DRIFT")


if __name__ == "__main__":
    unittest.main()
