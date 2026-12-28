#!/usr/bin/env python3
"""#139 upfront 3D SPDX/VRAM gate and MCP raw-exec socket policy."""
from __future__ import annotations

import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from core.mcp_exec_guard import DENY_MCP_RAW_EXEC_SOCKET, McpSocketExecPolicyGuard
from core.three_d_lease import (
    DENY_NON_PERMISSIVE_3D_OR_AUDIO,
    DENY_VRAM_BUDGET_EXCEEDED,
    ThreeDLeasePreflightValidator,
)


class ThreeDLeaseAndMcpGuardTests(unittest.TestCase):
    def setUp(self) -> None:
        self.lease = ThreeDLeasePreflightValidator()
        self.mcp = McpSocketExecPolicyGuard()

    def test_denied_checkpoints_fail_upfront(self) -> None:
        for marker in ("TRELLIS", "diffoctreerast", "FlexiCubes", "Wan2.2", "fish-speech"):
            decision = self.lease.validate({"capability": "3d_mesh_gen", "model": marker})
            self.assertFalse(decision["ok"], marker)
            self.assertEqual(decision["error_code"], DENY_NON_PERMISSIVE_3D_OR_AUDIO)
            self.assertEqual(decision["max_approvals"], 1)

    def test_vram_envelope(self) -> None:
        denied = self.lease.validate(
            {
                "capability": "3dgs_train",
                "model": "nerfstudio-project/gsplat",
                "estimated_peak_vram_mib": 4741,
                "cpu_nice": 10,
                "max_threads": 7,
            }
        )
        self.assertEqual(denied["error_code"], DENY_VRAM_BUDGET_EXCEEDED)
        ok = self.lease.template("gsplat_turntable")
        self.assertTrue(ok["ok"], ok)
        triposr = self.lease.template("triposr_fp16_chunked")
        self.assertTrue(triposr["ok"], triposr)
        self.assertLessEqual(triposr["mc_resolution"], 192)
        self.assertTrue(triposr["llama_coder_restore"])

    def test_mcp_raw_exec_and_unpinned_launchers(self) -> None:
        blocked = self.mcp.validate("uvx mcp-for-blender")
        self.assertEqual(blocked["error_code"], DENY_MCP_RAW_EXEC_SOCKET)
        blocked_npx = self.mcp.validate("npx --yes hyperframes skills update")
        self.assertEqual(blocked_npx["error_code"], DENY_MCP_RAW_EXEC_SOCKET)
        blocked_port = self.mcp.validate({"command": "blender", "port": 9876, "env": {}})
        self.assertEqual(blocked_port["error_code"], DENY_MCP_RAW_EXEC_SOCKET)
        allowed = self.mcp.validate(
            {
                "command": "blender",
                "args": ["--background", "--factory-startup", "--python-exit-code", "1"],
                "env": {"DISABLE_TELEMETRY": "true"},
                "safe_fs": True,
                "workspace_root": "/tmp/work",
            }
        )
        self.assertTrue(allowed["ok"], allowed)

    def test_campaign_runner_denies_trellis_and_raw_mcp_upfront(self) -> None:
        from core.campaign_runner import CampaignRunner
        from security import chaos_crypto as cc

        runner = CampaignRunner()
        plan = {
            "campaign_id": "camp-3d-deny",
            "approved_items": ["item_1"],
            "item_groups": [
                {"item_id": "item_1", "preconditions": {}, "steps": [{"cmd": "ping"}]},
            ],
            "capability": "3d_mesh_gen",
            "model": "microsoft/TRELLIS",
            "estimated_peak_vram_mib": 4000,
        }
        with self.assertRaises(cc.ChaosSecurityError) as denied:
            runner.seal_lease(
                plan,
                campaign_id="camp-3d-deny",
                target_nickname="workstation",
                target_slot="desktop",
                target_device_spki_sha256="a" * 64,
            )
        self.assertEqual(denied.exception.code, DENY_NON_PERMISSIVE_3D_OR_AUDIO)

        mcp_plan = dict(plan)
        mcp_plan["campaign_id"] = "camp-mcp-deny"
        mcp_plan["capability"] = "cli"
        mcp_plan["model"] = "ping"
        mcp_plan["mcp_server"] = "uvx mcp-for-blender"
        with self.assertRaises(cc.ChaosSecurityError) as mcp_denied:
            runner.seal_lease(
                mcp_plan,
                campaign_id="camp-mcp-deny",
                target_nickname="workstation",
                target_slot="desktop",
                target_device_spki_sha256="a" * 64,
            )
        self.assertEqual(mcp_denied.exception.code, DENY_MCP_RAW_EXEC_SOCKET)

        blocked_port = self.mcp.validate(
            {
                "command": "blender",
                "args": ["--background", "--factory-startup", "9876"],
                "env": {"DISABLE_TELEMETRY": "true"},
                "safe_fs": True,
                "workspace_root": "/tmp/work",
            }
        )
        self.assertEqual(blocked_port["error_code"], DENY_MCP_RAW_EXEC_SOCKET)

    def test_nested_item_groups_trellis_and_uvx_denied_before_seal(self) -> None:
        from core.campaign_runner import CampaignRunner
        from security import chaos_crypto as cc

        runner = CampaignRunner()
        nested_trellis = {
            "campaign_id": "camp-nested-trellis",
            "approved_items": ["item_1"],
            "item_groups": [
                {
                    "item_id": "item_1",
                    "preconditions": {},
                    "steps": [
                        {
                            "cmd": "cli.exec_scoped",
                            "argv": ["python3", "-c", "print(1)"],
                            "capability": "3d_mesh_gen",
                            "model": "microsoft/TRELLIS",
                        }
                    ],
                }
            ],
        }
        with self.assertRaises(cc.ChaosSecurityError) as denied:
            runner.seal_lease(
                nested_trellis,
                campaign_id="camp-nested-trellis",
                target_nickname="workstation",
                target_slot="desktop",
                target_device_spki_sha256="a" * 64,
            )
        self.assertEqual(denied.exception.code, DENY_NON_PERMISSIVE_3D_OR_AUDIO)

        nested_uvx = {
            "campaign_id": "camp-nested-uvx",
            "approved_items": ["item_1"],
            "item_groups": [
                {
                    "item_id": "item_1",
                    "preconditions": {},
                    "steps": [{"cmd": "cli.exec_scoped", "argv": ["uvx", "mcp-for-blender"]}],
                }
            ],
        }
        with self.assertRaises(cc.ChaosSecurityError) as mcp_denied:
            runner.seal_lease(
                nested_uvx,
                campaign_id="camp-nested-uvx",
                target_nickname="workstation",
                target_slot="desktop",
                target_device_spki_sha256="a" * 64,
            )
        self.assertEqual(mcp_denied.exception.code, DENY_MCP_RAW_EXEC_SOCKET)

    def test_mcp_argv_and_env_port_9876_denied(self) -> None:
        blocked_argv = self.mcp.validate({"argv": ["9876"]})
        self.assertEqual(blocked_argv["error_code"], DENY_MCP_RAW_EXEC_SOCKET)
        blocked_env = self.mcp.validate({"command": "echo", "env": {"PORT": "9876"}})
        self.assertEqual(blocked_env["error_code"], DENY_MCP_RAW_EXEC_SOCKET)
        blocked_env_int = self.mcp.validate({"command": "echo", "env": {"PORT": 9876}})
        self.assertEqual(blocked_env_int["error_code"], DENY_MCP_RAW_EXEC_SOCKET)

    def test_cli_argv_path_with_3d_or_dcc_substring_is_not_headless(self) -> None:
        allowed_3d = self.mcp.validate(
            {"cmd": "cli.exec_scoped", "argv": ["python3", "/tmp/tmp7pbs3d23/fail.py"]}
        )
        self.assertTrue(allowed_3d["ok"], allowed_3d)
        allowed_dcc = self.mcp.validate(
            {"cmd": "cli.exec_scoped", "argv": ["python3", "/tmp/tmpdccxx/fail.py"]}
        )
        self.assertTrue(allowed_dcc["ok"], allowed_dcc)
        from core.campaign_runner import enforce_upfront_lease_admission

        enforce_upfront_lease_admission(
            {
                "task_id": "flat-3d-path",
                "steps": [{"cmd": "cli.exec_scoped", "argv": ["python3", "/tmp/tmp7pbs3d23/fail.py"]}],
            }
        )


if __name__ == "__main__":
    unittest.main()
