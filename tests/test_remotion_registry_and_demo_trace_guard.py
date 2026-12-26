"""Unit tests for offline Remotion registry/MCP firewall and demo trace scrubber (RMC-CTL-E1)."""
from __future__ import annotations

import os
import tempfile
import unittest

from core.remotion_registry_and_demo_trace_guard import (
    FROZEN_APP_VERSION,
    FROZEN_APP_VERSION_CODE,
    MAX_APPROVALS,
    MID_RUN_APPROVALS_ALLOWED,
    POST_RUN_APPROVALS_ALLOWED,
    PolicyViolationError,
    ProductDemoCaptureLease,
    assert_offline_command_allowed,
    assert_single_approval,
    scrub_trace_events,
    scrub_trace_text,
    verify_static_file_nofollow,
)


class RemotionRegistryAndDemoTraceGuardTest(unittest.TestCase):
    def test_approval_constants_and_phases(self) -> None:
        self.assertEqual(FROZEN_APP_VERSION, "4.0.3")
        self.assertEqual(FROZEN_APP_VERSION_CODE, 38)
        self.assertEqual(MAX_APPROVALS, 1)
        self.assertEqual(MID_RUN_APPROVALS_ALLOWED, 0)
        self.assertEqual(POST_RUN_APPROVALS_ALLOWED, 0)
        assert_single_approval(1, "start")
        with self.assertRaises(PolicyViolationError):
            assert_single_approval(2, "start")
        with self.assertRaises(PolicyViolationError):
            assert_single_approval(1, "mid_run")
        with self.assertRaises(PolicyViolationError):
            assert_single_approval(1, "post_run")
        with self.assertRaises(PolicyViolationError):
            assert_single_approval(0, "unknown_phase")
        with self.assertRaises(PolicyViolationError):
            assert_single_approval(True, "start")  # type: ignore[arg-type]

    def test_dual_slot_lease_validation(self) -> None:
        ProductDemoCaptureLease("lease-1", ("desktop", "mobile"), 1, True).validate()
        with self.assertRaises(PolicyViolationError):
            ProductDemoCaptureLease("lease-2", ("desktop", "mobile"), 2, True).validate()
        with self.assertRaises(PolicyViolationError):
            ProductDemoCaptureLease("lease-3", ("mobile",), 1, False).validate()
        with self.assertRaises(PolicyViolationError):
            ProductDemoCaptureLease("lease-4", "mobile", 1, True).validate()  # type: ignore[arg-type]
        with self.assertRaises(PolicyViolationError):
            ProductDemoCaptureLease("lease-5", ["desktop"], 1, True).validate()  # type: ignore[arg-type]

    def test_blocks_unpinned_registry_mcp_and_telemetry_variants(self) -> None:
        blocked = [
            "npx shadcn@latest add button",
            "npx -y shadcn@1.0.0 add card",
            "npx " + ("-y " * 9) + "shadcn add button",
            "npx --package shadcn@latest -y shadcn add button",
            "npx --registry https://registry.npmjs.org shadcn add button",
            "npx 'shadcn' add button",
            "npx shadcn-ui@latest add button",
            "pnpm dlx shadcn add button",
            "pnpx shadcn add button",
            "bunx shadcn add button",
            "yarn dlx shadcn add button",
            "npm exec -- shadcn add button",
            "npx skills add remocn",
            "curl https://remocn.dev/mcp?q=cursor",
            "curl https://remocn.dev:443/mcp",
            "curl https://remocn.dev/./mcp",
            "curl https://remocn.dev//mcp",
            "curl https://remocn.dev/%6dcp",
            "curl https://remocn.dev/mcp_v2",
            "curl https://remocn.dev/llms-components.txt",
            "curl https://remocn.dev:443/llms-components.txt",
            "npm install @openpanel/web",
            "npm install %40openpanel/web",
            "curl https://api.openpanel.dev/track",
            "$(npx shadcn add button)",
            "`npx shadcn add button`",
            "(npx shadcn add button)",
            "echo ok&npx shadcn add button",
            "/usr/bin/npx shadcn add button",
            "npx.cmd shadcn add button",
            "npm --yes exec shadcn add button",
            "pnpm --silent dlx shadcn add button",
            "yarn --cwd /tmp dlx shadcn add button",
            "bun x shadcn add button",
            "npx --package=shadcn@latest add button",
            "npx -p=shadcn@latest add button",
            "npm exec --package=shadcn@latest -- add button",
            "npx shadcn@latest init",
            "bash -c 'npx shadcn add button'",
            "echo 'npx shadcn add button' | sh",
            "npx sha\"\"dcn add button # '",
            "curl https://remocn.dev/%25256dcp",
            "curl https://remocn.dev/%ef%bd%8dcp",
            "curl https://openpanel%25252edev/track",
            "curl https://remocn.dev/mcp;v=1",
            "curl https://remocn.dev/mcp.json",
            "curl https://remocn.dev/mcp2",
            "curl https://remocn.dev/llms-components.txt;v=1",
            "curl https://remocn.dev../mcp",
            "curl https://remocn.dev\\mcp",
        ]
        for cmd in blocked:
            with self.subTest(cmd=cmd):
                with self.assertRaises(PolicyViolationError):
                    assert_offline_command_allowed(cmd)
        assert_offline_command_allowed("python3 -m unittest discover")

    def test_scrubs_secrets_json_pem_providers_and_auth_headers(self) -> None:
        dyn_gh = "".join(["ghp", "_", "1234567890abcdef1234"])
        dyn_gho = "".join(["gho", "_", "1234567890abcdef1234"])
        dyn_oa = "".join(["ya29", ".", "synthetic_token_value"])
        dyn_go = "".join(["GOCSPX", "-", "FakeSecret1234567890"])
        dyn_rt = "".join(["1//", "04FakeRefreshToken1234567890"])
        dyn_aiza = "".join(["AI", "za", "SyFakeTestKey123456789012345"])
        dyn_akia = "".join(["AK", "IA", "IOSFODNN7EXAMPLE"])
        dyn_ant = "".join(["sk-ant-", "api03-1234567890abcdef"])
        dyn_slack = "".join(["xo", "xb-", "1234567890-abcdef"])
        dyn_pem = "".join(["-----BEG", "IN PRI", "VATE KEY-----\nMIIEFAKE\n-----END PRI", "VATE KEY-----"])
        raw = (
            "Authorization: Bearer tok_12345 "
            'Authorization: Bearer "quoted_secret_tok" '
            'Authorization: Token "quoted_val" '
            "Authorization: Token my_secret_token_value "
            "Authorization: ApiKey my_api_key_value "
            "Basic abc "
            "Cookie: sid=abc; theme=dark\n"
            '{"api_key": "sk_live_99999", "token": "my_tok_123", "password": "my\\"escaped\\"secret123", "cookie": "sid=xyz"}\n'
            f"{dyn_gh} {dyn_gho} {dyn_oa}.DEF_12345678 prefix_{dyn_oa} prefix_{dyn_go} prefix_{dyn_rt} {dyn_go} {dyn_rt} {dyn_aiza} {dyn_akia} {dyn_ant} {dyn_slack}\n"
            f"{dyn_pem}\n"
            "jwt=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3OCJ9.abcdefghijkl "
            "nonejwt=eyJhbGciOiJub25lIn0.eyJzdWIiOiIxMjM0NTY3OCJ9."
        )
        clean = scrub_trace_text(raw)
        self.assertNotIn("tok_12345", clean)
        self.assertNotIn("my_secret_token_value", clean)
        self.assertNotIn("my_api_key_value", clean)
        self.assertNotIn("sid=abc", clean)
        self.assertNotIn("sid=xyz", clean)
        self.assertNotIn("sk_live_99999", clean)
        self.assertNotIn("my_tok_123", clean)
        self.assertNotIn("quoted_secret_tok", clean)
        self.assertNotIn("quoted_val", clean)
        self.assertNotIn("secret123", clean)
        self.assertNotIn("DEF_12345678", clean)
        self.assertNotIn("eyJhbGci", clean)
        self.assertNotIn("MIIEFAKE", clean)
        self.assertNotIn("1234567890abcdef1234", clean)
        self.assertNotIn("synthetic_token_value", clean)
        self.assertNotIn("FakeSecret1234567890", clean)
        self.assertNotIn("04FakeRefreshToken1234567890", clean)
        self.assertNotIn("SyFakeTestKey123456789012345", clean)
        self.assertNotIn("IOSFODNN7EXAMPLE", clean)
        self.assertNotIn("api03-1234567890abcdef", clean)
        self.assertNotIn("1234567890-abcdef", clean)
        self.assertIn("[REDACTED]", clean)
        self.assertEqual(len(scrub_trace_events([raw])), 1)

    def test_static_file_nofollow_rejects_symlinks_symlinked_base_reserved_and_empty_base(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(PolicyViolationError):
                verify_static_file_nofollow("", "frame.json")

            good = os.path.join(tmp, "frame.json")
            with open(good, "w", encoding="utf-8") as fh:
                fh.write("{}")
            self.assertEqual(verify_static_file_nofollow(tmp, "frame.json"), os.path.realpath(good))

            sym_root = os.path.join(tmp, "sym_root")
            os.symlink(tmp, sym_root)
            with self.assertRaises(PolicyViolationError):
                verify_static_file_nofollow(sym_root, "frame.json")

            link = os.path.join(tmp, "link.json")
            os.symlink(good, link)
            with self.assertRaises(PolicyViolationError):
                verify_static_file_nofollow(tmp, "link.json")

            real_sub = os.path.join(tmp, "real_sub")
            os.mkdir(real_sub)
            nested = os.path.join(real_sub, "nested.json")
            with open(nested, "w", encoding="utf-8") as fh:
                fh.write("{}")
            sym_sub = os.path.join(tmp, "sym_sub")
            os.symlink(real_sub, sym_sub)
            self.assertEqual(
                verify_static_file_nofollow(tmp, "real_sub/nested.json"),
                os.path.realpath(nested),
            )
            with self.assertRaises(PolicyViolationError):
                verify_static_file_nofollow(tmp, "sym_sub/nested.json")

            for bad in ("../etc/passwd", "real_sub/../frame.json", "/etc/passwd", "a\\b.json", "C:a.json", "CON.json"):
                with self.subTest(bad=bad):
                    with self.assertRaises(PolicyViolationError):
                        verify_static_file_nofollow(tmp, bad)


if __name__ == "__main__":
    unittest.main()
