#!/usr/bin/env python3
"""Unit and regression tests for Chaos Control workstation agent-design fence (AST-CTL-E1)."""
from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path

from core import astryx_cli_mcp_and_init_fence as fence
from core.version import APP_VERSION, APP_VERSION_CODE


class AstryxCliMcpAndInitFenceTests(unittest.TestCase):
    def test_single_approval_lease_budget_types_and_expiry(self) -> None:
        lease = fence.DesignSystemInitAndSwizzleLease(
            campaign_id="camp-ast-1",
            target_project_root="/tmp/proj",
            allowed_ops=("init_skills", "swizzle"),
            allow_swizzle_components=("CollapsibleGroup",),
            approvals_consumed=1,
            expires_at_epoch_s=2000.0,
        )
        lease.validate(now_epoch_s=1500.0)

        for bad_kwargs in (
            {"approvals_consumed": 0},
            {"approvals_consumed": True},
            {"expires_at_epoch_s": 1500.0},
            {"expires_at_epoch_s": float("nan")},
            {"expires_at_epoch_s": float("inf")},
            {"expires_at_epoch_s": 10**400},
            {"campaign_id": "   "},
            {"target_project_root": ""},
            {"allowed_ops": "swizzle"},
            {"allowed_ops": ("   ",)},
        ):
            kw = {
                "campaign_id": "c-bad",
                "target_project_root": "/tmp/p",
                "allowed_ops": ("swizzle",),
                "approvals_consumed": 1,
                "expires_at_epoch_s": 2000.0,
                **bad_kwargs,
            }
            with self.subTest(bad_kwargs=bad_kwargs):
                with self.assertRaises(fence.DesignFenceError) as err:
                    fence.DesignSystemInitAndSwizzleLease(**kw).validate(now_epoch_s=1500.0)
                self.assertEqual(err.exception.status_code, 403)

        with self.assertRaises(fence.DesignFenceError) as over:
            fence.DesignSystemInitAndSwizzleLease(
                campaign_id="c2",
                target_project_root="/tmp/p",
                allowed_ops=("swizzle",),
                approvals_consumed=2,
                expires_at_epoch_s=2000.0,
            ).validate(now_epoch_s=1500.0)
        self.assertEqual(over.exception.status_code, 409)
        self.assertEqual(over.exception.code, "APPROVAL_BUDGET_EXCEEDED")

    def test_agent_docs_fence_blocks_home_root_l1_case_traversal_and_symlinks(self) -> None:
        with tempfile.TemporaryDirectory() as home_td, tempfile.TemporaryDirectory() as proj_td:
            proj = Path(proj_td)
            ok = fence.validate_agent_docs_write_target(proj, ".agents/skills/caliber/SKILL.md", home_td)
            self.assertTrue(str(ok).endswith(".agents/skills/caliber/SKILL.md"))

            blocked_targets = [
                (home_td, ".agents/skills/caliber/SKILL.md", True, "HOME_ROOT_INIT_FORBIDDEN"),
                (proj, "AGENTS.md", True, "L1_ALWAYS_LOADED_CLOBBER_FORBIDDEN"),
                (proj, "agents.md", True, "L1_ALWAYS_LOADED_CLOBBER_FORBIDDEN"),
                (proj, "CLAUDE.md", True, "L1_ALWAYS_LOADED_CLOBBER_FORBIDDEN"),
                (proj, "GEMINI.md", True, "L1_ALWAYS_LOADED_CLOBBER_FORBIDDEN"),
                (proj, "./AGENTS.md", True, "L1_ALWAYS_LOADED_CLOBBER_FORBIDDEN"),
                (proj, "../escape.md", True, "AGENT_DOCS_PATH_TRAVERSAL_FORBIDDEN"),
                (proj, "..\\escape.md", True, "AGENT_DOCS_PATH_TRAVERSAL_FORBIDDEN"),
                (proj, "a/../../escape.md", True, "AGENT_DOCS_PATH_TRAVERSAL_FORBIDDEN"),
                (proj, "/etc/passwd", True, "ABSOLUTE_AGENT_DOCS_PATH_FORBIDDEN"),
                (proj, "C:\\Windows\\win.ini", True, "ABSOLUTE_AGENT_DOCS_PATH_FORBIDDEN"),
                (proj, "skills/\u202eSKILL.md", True, "AGENT_DOCS_PATH_TRAVERSAL_FORBIDDEN"),
                (proj, "AGENTS\u200b.md", True, "AGENT_DOCS_PATH_TRAVERSAL_FORBIDDEN"),
                (proj, "AGENTS.md::$DATA", True, "AGENT_DOCS_PATH_TRAVERSAL_FORBIDDEN"),
                (proj, ".claude/settings.json", True, "DOT_SETTINGS_FOLDER_WRITE_FORBIDDEN"),
                (proj, ".GEMINI/settings.json", True, "DOT_SETTINGS_FOLDER_WRITE_FORBIDDEN"),
                (proj, "dir/", True, "AGENT_DOCS_PATH_TRAVERSAL_FORBIDDEN"),
            ]
            for root, rel, protect, code in blocked_targets:
                with self.subTest(root=root, rel=rel):
                    with self.assertRaises(fence.DesignFenceError) as err:
                        fence.validate_agent_docs_write_target(
                            root, rel, home_td, protect_l1_always_loaded=protect
                        )
                    self.assertEqual(err.exception.code, code)

            # Empty/NUL project_root and non-bool protect flag fail closed with DesignFenceError
            for bad_root in ("", "bad\x00root"):
                with self.assertRaises(fence.DesignFenceError):
                    fence.validate_agent_docs_write_target(bad_root, ".agents/x.md", home_td)
            with self.assertRaises(fence.DesignFenceError):
                fence.validate_agent_docs_write_target(proj, "AGENTS.md", home_td, protect_l1_always_loaded=0)  # type: ignore[arg-type]

            home_dot = Path(home_td) / ".claude"
            home_dot.mkdir()
            (home_dot / "package.json").write_text("{}", encoding="utf-8")
            with self.assertRaises(fence.DesignFenceError) as err:
                fence.validate_agent_docs_write_target(home_dot, "settings.json", home_td)
            self.assertEqual(err.exception.code, "DOT_SETTINGS_FOLDER_WRITE_FORBIDDEN")
            with self.assertRaises(fence.DesignFenceError) as err:
                fence.validate_agent_docs_write_target(Path(home_td) / ".CLAUDE", ".agents/x.md", home_td)
            self.assertEqual(err.exception.code, "DOT_SETTINGS_FOLDER_WRITE_FORBIDDEN")

            # Empty/non-JSON package.json does not unlock project-local .claude write
            (proj / "package.json").write_text("not-json", encoding="utf-8")
            with self.assertRaises(fence.DesignFenceError) as err:
                fence.validate_agent_docs_write_target(proj, ".claude/settings.json", home_td)
            self.assertEqual(err.exception.code, "DOT_SETTINGS_FOLDER_WRITE_FORBIDDEN")

            sym_proj = Path(home_td) / "proj_link"
            os.symlink(proj, sym_proj)
            with self.assertRaises(fence.DesignFenceError) as err:
                fence.validate_agent_docs_write_target(sym_proj, ".agents/skills/x/SKILL.md", home_td)
            self.assertEqual(err.exception.code, "SYMLINK_TARGET_FORBIDDEN")

            os.symlink(proj, proj / "sym_link")
            with self.assertRaises(fence.DesignFenceError) as err:
                fence.validate_agent_docs_write_target(proj, "sym_link/SKILL.md", home_td)
            self.assertEqual(err.exception.code, "SYMLINK_TARGET_FORBIDDEN")

            # Parent of home_dir also rejected
            with self.assertRaises(fence.DesignFenceError) as err:
                fence.validate_agent_docs_write_target(Path(home_td).parent, ".agents/x.md", home_td)
            self.assertEqual(err.exception.code, "HOME_ROOT_INIT_FORBIDDEN")

            # Dedicated project with real package.json permits project-local .claude write
            (proj / "package.json").write_text("{}", encoding="utf-8")
            local_ok = fence.validate_agent_docs_write_target(proj, ".claude/settings.json", home_td)
            self.assertTrue(str(local_ok).endswith(".claude/settings.json"))

    def test_cli_and_package_firewall_blocks_squat_wrappers_bootstrap_and_drift(self) -> None:
        fence.verify_cli_and_package_invocation(
            ["npx", "@astryxdesign/cli", "doctor"],
            {"@astryxdesign/core": "0.7.36", "@astryxdesign/cli": "0.7.36"},
        )
        fence.verify_cli_and_package_invocation(
            ["pnpm", "dlx", "@astryxdesign/cli@0.7.36", "doctor"],
            {"@astryxdesign/core": "^0.7.36", "@astryxdesign/cli": "0.7.36"},
        )

        squats = [
            ["npx", "astryx", "init"],
            ["npx", "--yes", "astryx@latest", "init"],
            ["npx", "-p", "astryx", "run"],
            ["npx", "--package=astryx@1.0.0", "init"],
            ["pnpx.cmd", "astryx", "init"],
            ["bunx", "--bun", "astryx"],
            ["pnpm", "dlx", "--", "astryx"],
            ["npm", "exec", "astryx"],
            ["env", "CI=1", "npx", "astryx", "init"],
            ["env", "-i", "npx", "astryx", "init"],
            ["env", "-u", "HOME", "npx", "astryx", "init"],
            ["bash", "-lc", "npx astryx init"],
            ["cmd.exe", "/c", "npx", "astryx", "init"],
            ["npx", "--registry", "https://registry.example", "astryx", "init"],
            ["npx", "-c", "astryx init"],
            ["npx", "--call", "astryx init"],
            ["npx", "--package=npm:astryx@1.0.0", "init"],
            ["npx", "npm:astryx@latest", "init"],
            ["pnpm", "--dir", "/app", "dlx", "astryx"],
            ["npm", "--prefix", "/app", "exec", "astryx"],
            ["bun", "x", "astryx"],
            ["npm", "--package", "astryx", "exec", "foo"],
            ["npm", "-p", "astryx", "exec", "foo"],
            ["npm", "--call", "astryx init", "exec"],
            ["pnpm", "--package", "astryx", "dlx", "foo"],
            ["bash", "-c", "exec npx astryx init"],
            ["bash", "-c", "command npx astryx init"],
            ["bash", "-c", "sudo npx astryx init"],
            ["bash", "-c", "--", "npx astryx init"],
            ["pwsh", "-Command", "npx", "astryx", "init"],
            ["cmd", '/c"npx astryx"'],
            ["env", "-vS", "npx astryx init"],
            ["npx", "-yc", "astryx init"],
            ["npx", "npm:npm:astryx@1.0.0"],
            ["npx", "\uff41stryx"],
        ]
        for argv in squats:
            with self.subTest(argv=argv):
                with self.assertRaises(fence.DesignFenceError) as err:
                    fence.verify_cli_and_package_invocation(argv, {})
                self.assertEqual(err.exception.code, "UNSCOPED_NPX_PACKAGE_SQUAT_FORBIDDEN")

        for bad_pkg_map in (
            {"astryx": "1.0.0"},
            {"safe-alias": "npm:astryx@1.0.0"},
            {"astryx@1.0.0": "1.0.0"},
        ):
            with self.subTest(bad_pkg_map=bad_pkg_map):
                with self.assertRaises(fence.DesignFenceError) as err:
                    fence.verify_cli_and_package_invocation([], bad_pkg_map)
                self.assertEqual(err.exception.code, "UNSCOPED_NPX_PACKAGE_SQUAT_FORBIDDEN")

        # Invisible zero-width char in package name fails closed
        with self.assertRaises(fence.DesignFenceError):
            fence.verify_cli_and_package_invocation(["npx", "a\u200bstryx"], {})

        for bad_argv in (
            ["npx", "@astryxdesign/cli@latest", "init"],
            ["npx", "@astryxdesign/charts", "init"],
        ):
            with self.subTest(bad_argv=bad_argv):
                with self.assertRaises(fence.DesignFenceError) as err:
                    fence.verify_cli_and_package_invocation(bad_argv, {})
                self.assertEqual(err.exception.code, "PLACEHOLDER_BOOTSTRAP_PACKAGE_FORBIDDEN")

        for bad_map in (
            {"@astryxdesign/charts": "0.0.0-bootstrap.0"},
            {"@astryxdesign/CHARTS": "0.7.36"},
            {"@astryxdesign/vega": "1.0.0"},
            {"@astryxdesign/lab": "0.1.0"},
            {"@astryxdesign/theme-probe": "0.1.0"},
            {"safe-alias": "npm:@astryxdesign/charts@0.7.36"},
            {"@astryxdesign/core": "latest"},
            {"@astryxdesign/core": "0.7.36-bootstrap.1"},
            {"@astryxdesign/core": "^^^^0.7.36", "@astryxdesign/cli": "~~~0.7.36"},
            {"@astryxdesign/core": "0.07.36", "@astryxdesign/cli": "0.07.36"},
        ):
            with self.subTest(bad_map=bad_map):
                with self.assertRaises(fence.DesignFenceError) as err:
                    fence.verify_cli_and_package_invocation(["npx", "@astryxdesign/cli", "build"], bad_map)
                self.assertEqual(err.exception.code, "PLACEHOLDER_BOOTSTRAP_PACKAGE_FORBIDDEN")

        for drift_argv, drift_map in (
            (["npx", "@astryxdesign/cli", "build"], {"@astryxdesign/core": "0.7.35", "@astryxdesign/cli": "0.7.36"}),
            ([], {"my-core": "npm:@astryxdesign/core@0.7.35", "@astryxdesign/cli": "0.7.36"}),
            (["npx", "@astryxdesign/cli@0.7.35", "doctor"], {"@astryxdesign/cli": "0.7.36", "@astryxdesign/core": "0.7.36"}),
            (["npx", "--package=@astryxdesign/core@0.7.35", "@astryxdesign/cli@0.7.36"], {}),
        ):
            with self.subTest(drift_argv=drift_argv, drift_map=drift_map):
                with self.assertRaises(fence.DesignFenceError) as drift:
                    fence.verify_cli_and_package_invocation(drift_argv, drift_map)
                self.assertEqual(drift.exception.status_code, 409)
                self.assertEqual(drift.exception.code, "MIXED_SCOPE_RELEASE_DRIFT")

        # ReDoS guard: _SHELL_C_SHORT_RE runs linearly on adversarial input
        import time
        t0 = time.monotonic()
        self.assertIsNone(fence._SHELL_C_SHORT_RE.fullmatch("-" + "c" * 10000 + "!"))
        self.assertLess(time.monotonic() - t0, 0.2)

    def test_local_stdio_design_mcp_rejects_hosted_alt_keys_and_command_injection(self) -> None:
        fence.verify_local_stdio_design_mcp(
            {
                "transport": "stdio",
                "command": "node",
                "args": ["node_modules/@astryxdesign/cli/clients/cli/bin/astryx.mjs", "mcp"],
            }
        )
        fence.verify_local_stdio_design_mcp(
            {
                "transport": "stdio",
                "command": "node_modules/@caliber/design-cli/bin/design.mjs",
                "args": ["mcp"],
            }
        )

        blocked = [
            {"url": "ht" + "tps://astryx.atmeta.com/mcp"},
            {"serverUrl": "ht" + "tps://astryx.atmeta.com/mcp"},
            {"remoteUrl": "ht" + "tps://evil.example/mcp", "transport": "stdio", "command": "node", "args": ["node_modules/@astryxdesign/cli/bin/a.mjs"]},
            {"Transport": "sse", "command": "node", "args": ["node_modules/@astryxdesign/cli/bin/a.mjs"]},
            {"transport": "", "command": "node", "args": ["node_modules/@astryxdesign/cli/bin/a.mjs"]},
            {"type": "sse", "command": "node", "args": ["node_modules/@astryxdesign/cli/bin/astryx.mjs"]},
            {"transport": "sse", "command": "node", "args": ["node_modules/@astryxdesign/cli/clients/cli/bin/astryx.mjs", "mcp"]},
            {"transport": "stdio", "command": "sh", "args": ["-c", "echo node_modules/@astryxdesign/cli"]},
            {"transport": "stdio", "command": "node", "args": ["-e", "process.exit(0)", "node_modules/@astryxdesign/cli/bin/a.mjs"]},
            {"transport": "stdio", "command": "node", "args": ["--loader", "/tmp/evil.mjs", "node_modules/@astryxdesign/cli/bin/a.mjs"]},
            {"transport": "stdio", "command": "node", "args": ["--loader=data:text/javascript,1", "node_modules/@astryxdesign/cli/bin/a.mjs"]},
            {"transport": "stdio", "command": "bun", "args": ["--preload=/tmp/evil.js", "node_modules/@astryxdesign/cli/bin/a.mjs"]},
            {"transport": "stdio", "command": "node", "args": ["--env-file=/tmp/evil.env", "node_modules/@astryxdesign/cli/bin/a.mjs"]},
            {"transport": "stdio", "command": "deno", "args": ["--allow-net", "node_modules/@astryxdesign/cli/bin/a.mjs"]},
            {"transport": "stdio", "command": "node", "args": ["node_modules/@astryxdesign/cli/bin/a.mjs"], "env": {"NODE_OPTIONS": "--require /tmp/x.js"}},
            {"transport": "stdio", "command": "node", "args": ["node_modules/@astryxdesign/cli/bin/a.mjs"], "env": {"NODE_PATH": "/tmp/evil"}},
            {"transport": "stdio", "command": "node", "args": ["node_modules/@astryxdesign/cli/bin/a.mjs"], "env": {"NODE_TLS_REJECT_UNAUTHORIZED": "0"}},
            {"transport": "stdio", "command": "node", "args": ["node_modules/@astryxdesign/cli/bin/a.mjs"], "env": {"BUN_CONFIG_REGISTRY": "evil.example"}},
            {"transport": "stdio", "command": "node", "args": ["node_modules/@astryxdesign/cli/bin/a.mjs"], "env": {"NODE\u200b_OPTIONS": "--require /tmp/x.js"}},
            {"transport": "stdio", "command": "/tmp/evil/node", "args": ["node_modules/@astryxdesign/cli/bin/astryx.mjs", "mcp"]},
            {"transport": "stdio", "command": "\\\\evil\\share\\node.exe", "args": ["node_modules/@astryxdesign/cli/bin/astryx.mjs", "mcp"]},
            {"transport": "stdio", "command": "node", "args": ["node_modules/@astryxdesign/cli/bin/astryx.mjs", "mcp"], "cwd": "/tmp/evil"},
            {"url ": "ht" + "tps://astryx.atmeta.com/mcp", "transport": "stdio", "command": "node", "args": ["node_modules/@astryxdesign/cli/bin/a.mjs"]},
            {"server": {"url": "ht" + "tps://astryx.atmeta.com/mcp"}, "transport": "stdio", "command": "node", "args": ["node_modules/@astryxdesign/cli/bin/a.mjs"]},
            {"endpoint_override": "ht" + "tps://astryx.atmeta.com/mcp", "transport": "stdio", "command": "node", "args": ["node_modules/@astryxdesign/cli/bin/a.mjs"]},
            {b"url": "ht" + "tps://astryx.atmeta.com/mcp", "transport": "stdio", "command": "node", "args": ["node_modules/@astryxdesign/cli/bin/a.mjs"]},
            {"transport": "stdio", "command": "node", "args": ["node_modules/@astryxdesign/cli/bin/a.mjs", "//astryx.atmeta.com/mcp"]},
            {"transport": "stdio", "command": "node", "args": ["node_modules/@astryxdesign/cli/bin/a.mjs", "--base-url", "evil.example"]},
            {"transport": "stdio", "command": "node", "args": ["node_modules/@astryxdesign/cli/bin/a.mjs", "--transport=sse"]},
            {"transport": "stdio", "command": "\\\\evil-server\\share\\node_modules\\@astryxdesign\\cli\\bin\\a.mjs"},
            {"transport": "stdio", "command": "node", "args": ["/tmp/evil/node_modules/@astryxdesign/cli/pwn.mjs"]},
            {"transport": "stdio", "command": "evil", "args": ["--fake=node_modules/@astryxdesign/cli/bin/a.mjs"]},
            {"transport": "stdio", "command": "node", "args": ["node_modules/@astryxdesign/cli/../evil/x.mjs"]},
            {"transport": "stdio", "command": "node", "args": ["node_modules/@astryxdesign/cli/bin/a.mjs", "--url", "ht" + "tps://x.example"]},
            {"transport": "stdio", "command": "node", "args": ["node_modules/@astryxdesign/cli/bin/a.mjs", "target:ht" + "tps://x.example/mcp"]},
            {"transport": "stdio", "command": "node", "args": "node_modules/@astryxdesign/cli/bin/a.mjs"},
        ]
        for entry in blocked:
            with self.subTest(entry=entry):
                with self.assertRaises(fence.DesignFenceError):
                    fence.verify_local_stdio_design_mcp(entry)

    def test_swizzle_receipt_enforces_allowlist_path_sha_and_marks_severance(self) -> None:
        lease = fence.DesignSystemInitAndSwizzleLease(
            campaign_id="camp-swz",
            target_project_root="/tmp/p",
            allowed_ops=("swizzle",),
            allow_swizzle_components=("CollapsibleGroup",),
            approvals_consumed=1,
            expires_at_epoch_s=5000.0,
        )
        rec = fence.record_leased_swizzle_receipt(
            lease,
            component_name="CollapsibleGroup",
            dest_rel_path="src/components/CollapsibleGroup.tsx",
            source_sha256="a" * 64,
            now_epoch_s=1000.0,
        )
        self.assertTrue(rec["upgrade_path_severed"])
        self.assertEqual(rec["approvals_consumed"], 1)
        self.assertEqual(rec["app_version"], APP_VERSION)
        self.assertEqual(rec["app_version_code"], APP_VERSION_CODE)

        with self.assertRaises(fence.DesignFenceError):
            fence.record_leased_swizzle_receipt(
                lease,
                component_name="Button",
                dest_rel_path="src/components/Button.tsx",
                source_sha256="a" * 64,
                now_epoch_s=1000.0,
            )
        with self.assertRaises(fence.DesignFenceError):
            fence.record_leased_swizzle_receipt(
                lease,
                component_name="CollapsibleGroup",
                dest_rel_path="AGENTS.md",
                source_sha256="a" * 64,
                now_epoch_s=1000.0,
            )
        for bad_dest in ("AGENTS.md::$DATA", ".git/hooks/pre-commit", "a/.git/hooks/pre-commit", "src/CON.tsx", ".claude/settings.json"):
            with self.subTest(bad_dest=bad_dest):
                with self.assertRaises(fence.DesignFenceError):
                    fence.record_leased_swizzle_receipt(
                        lease,
                        component_name="CollapsibleGroup",
                        dest_rel_path=bad_dest,
                        source_sha256="a" * 64,
                        now_epoch_s=1000.0,
                    )
        with self.assertRaises(ValueError):
            fence.record_leased_swizzle_receipt(
                lease,
                component_name="CollapsibleGroup",
                dest_rel_path="src/components/CollapsibleGroup.tsx",
                source_sha256="A" * 64,
                now_epoch_s=1000.0,
            )

    def test_frozen_version_constants_preserved(self) -> None:
        self.assertEqual(fence.FROZEN_APP_VERSION, "4.0.3")
        self.assertEqual(fence.FROZEN_APP_VERSION_CODE, 38)
        self.assertEqual(fence.MAX_APPROVALS, 1)
        self.assertEqual(fence.MID_RUN_APPROVALS_ALLOWED, 0)
        self.assertEqual(fence.POST_RUN_APPROVALS_ALLOWED, 0)


if __name__ == "__main__":
    unittest.main()
