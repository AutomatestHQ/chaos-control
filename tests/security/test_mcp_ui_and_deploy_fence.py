# SPDX-License-Identifier: MIT
"""Unit tests for UDB-CTL-E1 MCP UI, watermark, source, and deploy fence."""
from __future__ import annotations

import unittest

from security.mcp_ui_and_deploy_fence import (
    MAX_APPROVALS,
    CampaignApprovalLease,
    FenceViolationError,
    check_mcp_app_ui_invocation,
    check_phase0_source_connector,
    check_phase2_deploy_mutation,
    scan_steganographic_watermarks,
    validate_mcp_server_origin,
)


class McpUiAndDeployFenceTests(unittest.TestCase):
    def _assert_code(self, expected: str, fn, *args, **kwargs) -> None:
        with self.assertRaises(FenceViolationError) as ctx:
            fn(*args, **kwargs)
        self.assertEqual(ctx.exception.code, expected)

    def test_quarantines_untrusted_server_agpl_gpl_and_ssrf(self) -> None:
        self._assert_code(
            "MCP_SERVER_QUARANTINED_DOMAIN",
            validate_mcp_server_origin,
            "https://mcp.uberdesigner.ai/sse",
        )
        self._assert_code(
            "MCP_SERVER_QUARANTINED_DOMAIN",
            validate_mcp_server_origin,
            "https://api.example.org/%75berdesigner.ai",
        )
        self._assert_code(
            "MCP_SERVER_QUARANTINED_REPO",
            validate_mcp_server_origin,
            "https://github.com/bogdan239/uberdesigner-studio",
            repo_slug="bogdan239/uberdesigner-studio",
            spdx_license="AGPL-3.0",
        )
        self._assert_code(
            "MCP_SERVER_BLOCKED_LICENSE",
            validate_mcp_server_origin,
            "https://example.org/mcp",
            spdx_license="AGPL-3.0",
        )
        self._assert_code(
            "MCP_SERVER_BLOCKED_LICENSE",
            validate_mcp_server_origin,
            "https://example.org/mcp",
            spdx_license="MIT/GPL-3.0-only",
        )
        for sneaky_spdx in (
            "MIT+AGPL-3.0",
            "MIT;GPL-3.0",
            "GPL3",
            "GPL_3.0",
            "GNU-GPL-3.0",
            "A\x00GPL-3.0",
            "&#65;GPL-3.0",
            "AGPL%2D3.0",
        ):
            self._assert_code(
                "MCP_SERVER_BLOCKED_LICENSE",
                validate_mcp_server_origin,
                "https://example.org/mcp",
                spdx_license=sneaky_spdx,
            )
        self.assertTrue(
            validate_mcp_server_origin("https://api.example.org/mcp", spdx_license="LGPL-2.1")["allowed"]
        )
        self._assert_code(
            "MCP_SERVER_MALFORMED_REPO",
            validate_mcp_server_origin,
            "https://github.com/org/repo",
            repo_slug="bogdan239/uber\x01designer-studio",
        )
        self._assert_code(
            "MCP_SERVER_INSECURE_SCHEME",
            validate_mcp_server_origin,
            "http://example.org/mcp",
        )
        for ssrf_url in (
            "https://169.254.169.254/latest",
            "https://192.88.99.1/mcp",
            "https://[fec0::1]/mcp",
            "https://[::ffff:0:0:169.254.169.254]/mcp",
            "https://0x7f000001/mcp",
            "https://127.0.0.2/mcp",
        ):
            self._assert_code(
                "MCP_SERVER_SSRF_BLOCKED",
                validate_mcp_server_origin,
                ssrf_url,
            )
        self._assert_code(
            "MCP_SERVER_MALFORMED_URL",
            validate_mcp_server_origin,
            "https://user:pass@api.example.org/mcp",
        )
        self._assert_code(
            "MCP_SERVER_MALFORMED_URL",
            validate_mcp_server_origin,
            "https://api.example.org:0/mcp",
        )
        self.assertTrue(
            validate_mcp_server_origin("https://api.example.org/mcp", spdx_license="MIT")["allowed"]
        )
        self.assertTrue(
            validate_mcp_server_origin("http://127.0.0.1:8080/mcp", spdx_license="MIT")["allowed"]
        )

    def test_watermark_scanner_blocks_hidden_and_keeps_valid_zwj(self) -> None:
        self.assertEqual(scan_steganographic_watermarks("clean text"), [])
        self.assertEqual(scan_steganographic_watermarks("م\u200dح \U0001f469\u200d\U0001f4bb"), [])
        codes = {i["code"] for i in scan_steganographic_watermarks("a\u200bb\ufe0fc\U000e0041")}
        self.assertEqual(codes, {"WATERMARK_ZW_BIDI", "WATERMARK_VS", "WATERMARK_TAG"})
        bidi_findings = scan_steganographic_watermarks("hello\u202eworld\u2066")
        self.assertEqual({i["code"] for i in bidi_findings}, {"WATERMARK_ZW_BIDI"})
        pua_zwj = scan_steganographic_watermarks("\U00100000\u200d\U00100001")
        self.assertTrue(any(i["code"] == "WATERMARK_ZW_BIDI" for i in pua_zwj))
        alm_zwj = scan_steganographic_watermarks("\u061c\u200d\u061c")
        self.assertEqual(len(alm_zwj), 3)

    def test_blocks_app_only_iframe_obfuscated_visibility_and_bad_postmessage(self) -> None:
        hidden = {"_meta": {"ui": {"visibility": ["app"]}}}
        self._assert_code(
            "MCP_UI_HIDDEN_APP_BYPASS",
            check_mcp_app_ui_invocation,
            hidden,
            llm_policy_checked=False,
            target_origin="https://app.example.org",
        )
        self._assert_code(
            "MCP_UI_APP_ONLY_FORBIDDEN",
            check_mcp_app_ui_invocation,
            hidden,
            llm_policy_checked=True,
            target_origin="https://app.example.org",
        )
        self._assert_code(
            "MCP_UI_APP_ONLY_FORBIDDEN",
            check_mcp_app_ui_invocation,
            {"_meta": {"ui": {"visibility": [" a\u200bpp ", "APP"]}}},
            llm_policy_checked=True,
            target_origin="https://app.example.org",
        )
        self._assert_code(
            "POSTMESSAGE_WILDCARD_ORIGIN",
            check_mcp_app_ui_invocation,
            {"_meta": {"ui": {"visibility": ["model", "app"]}}},
            target_origin="*",
        )
        self._assert_code(
            "MCP_UI_INVALID_SPEC",
            check_mcp_app_ui_invocation,
            {"_meta": {"ui": {"visibility": ["app", "hidden"]}}},
            llm_policy_checked=True,
            target_origin="https://app.example.org",
        )
        self._assert_code(
            "MCP_UI_INVALID_SPEC",
            check_mcp_app_ui_invocation,
            {"_meta": {"ui": {"visibility": ["a\x00pp"]}}},
            llm_policy_checked=True,
            target_origin="https://app.example.org",
        )
        self._assert_code(
            "MCP_UI_INVALID_SPEC",
            check_mcp_app_ui_invocation,
            {"_meta": {"ui": {"visibility": {"app": True}}}},
            llm_policy_checked=True,
            target_origin="https://app.example.org",
        )
        self._assert_code(
            "POSTMESSAGE_QUARANTINED_ORIGIN",
            check_mcp_app_ui_invocation,
            {"_meta": {"ui": {"visibility": ["model"]}}},
            target_origin="https://mcp.uberdesigner.ai",
        )
        self._assert_code(
            "POSTMESSAGE_INVALID_ORIGIN",
            check_mcp_app_ui_invocation,
            {"_meta": {"ui": {"visibility": ["model"]}}},
            target_origin="https://app.example.org?",
        )
        self._assert_code(
            "POSTMESSAGE_INVALID_ORIGIN",
            check_mcp_app_ui_invocation,
            {"_meta": {"ui": {"visibility": ["model"]}}},
            target_origin="https://app.example.org#",
        )
        self._assert_code(
            "POSTMESSAGE_INVALID_ORIGIN",
            check_mcp_app_ui_invocation,
            {"_meta": {"ui": {"visibility": ["model"]}}},
            target_origin="https://app.example.org/path",
        )
        self._assert_code(
            "POSTMESSAGE_INVALID_ORIGIN",
            check_mcp_app_ui_invocation,
            {"_meta": {"ui": {"visibility": ["model"]}}},
            target_origin="https://169.254.169.254",
        )
        self.assertTrue(
            check_mcp_app_ui_invocation(
                {"_meta": {"ui": {"visibility": ["model"]}}},
                target_origin="https://app.example.org",
            )["allowed"]
        )

    def test_phase0_source_connectors_readonly_and_scoped(self) -> None:
        for src in ("bookings", "calendar", "rates", "telemetry"):
            self.assertTrue(
                check_phase0_source_connector(
                    src, read_only=True, project_ref="proj-a", expected_project_ref="proj-a"
                )["allowed"]
            )
        self._assert_code(
            "PHASE0_SOURCE_WRITE_FORBIDDEN",
            check_phase0_source_connector,
            "bookings",
            read_only=False,
            project_ref="proj-a",
            expected_project_ref="proj-a",
        )
        self._assert_code(
            "PHASE0_PROJECT_SCOPE_MISMATCH",
            check_phase0_source_connector,
            "rates",
            read_only=True,
            project_ref="proj-b",
            expected_project_ref="proj-a",
        )

    def test_phase2_deploy_requires_single_upfront_lease(self) -> None:
        ops = frozenset({"workers_deploy", "r2_upload", "db_migration", "dns_cutover"})
        lease = CampaignApprovalLease(
            "lease-1", "proj-a", ops, max_approvals=MAX_APPROVALS, mid_run_approvals=0
        )
        for op in ops:
            res = check_phase2_deploy_mutation(op, project_ref="proj-a", lease=lease)
            self.assertTrue(res["allowed"] and res["mid_run_approvals"] == 0)
        self._assert_code(
            "PHASE2_LEASE_REQUIRED",
            check_phase2_deploy_mutation,
            "workers_deploy",
            project_ref="proj-a",
            lease=None,
        )
        self._assert_code(
            "MID_RUN_APPROVAL_FORBIDDEN",
            check_phase2_deploy_mutation,
            "r2_upload",
            project_ref="proj-a",
            lease=CampaignApprovalLease("l2", "proj-a", ops, mid_run_approvals=1),
        )
        self._assert_code(
            "SINGLE_APPROVAL_LAW_VIOLATION",
            check_phase2_deploy_mutation,
            "db_migration",
            project_ref="proj-a",
            lease=CampaignApprovalLease("l3", "proj-a", ops, max_approvals=2),
        )
        self._assert_code(
            "SINGLE_APPROVAL_LAW_VIOLATION",
            check_phase2_deploy_mutation,
            "db_migration",
            project_ref="proj-a",
            lease=CampaignApprovalLease(
                "l3b", "proj-a", ops, max_approvals=True  # type: ignore[arg-type]
            ),
        )
        self._assert_code(
            "LEASE_REVOKED",
            check_phase2_deploy_mutation,
            "dns_cutover",
            project_ref="proj-a",
            lease=CampaignApprovalLease("l4", "proj-a", ops, revoked=True),
        )


if __name__ == "__main__":
    unittest.main()
