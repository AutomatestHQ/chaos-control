# SPDX-License-Identifier: MIT
"""Unit tests for core.pbr_shader_and_gpu_lookdev_guard."""
from __future__ import annotations

import os
from pathlib import Path
import stat
import tempfile
import unittest

from core import pbr_shader_and_gpu_lookdev_guard as guard

_SAFE_SHADER = (
    "#version 320 es\n"
    "uniform mediump sampler2D uOrm;\n"
    "const mediump float MAX_F = 65504.0;\n"
    "void main(){}"
)


class TestPbrShaderAndGpuLookdevGuard(unittest.TestCase):
    def test_single_approval_law_constants(self) -> None:
        self.assertEqual(guard.MAX_APPROVALS, 1)
        self.assertEqual(guard.MID_RUN_APPROVALS_ALLOWED, 0)
        self.assertEqual(guard.POST_RUN_APPROVALS_ALLOWED, 0)

    def test_phase0_readonly_allowed_without_lease(self) -> None:
        res = guard.validate_pbr_gpu_lease("pbr.inspect_shader", host_role="workstation-gpu")
        self.assertTrue(res["ok"])
        self.assertEqual(res["tier"], "phase0_readonly")
        with self.assertRaisesRegex(PermissionError, "APPROVAL_BUDGET_EXCEEDED"):
            guard.validate_pbr_gpu_lease("pbr.inspect_shader", approvals_consumed=2)
        with self.assertRaisesRegex(PermissionError, "MID_RUN_APPROVAL_FORBIDDEN"):
            guard.validate_pbr_gpu_lease("pbr.inspect_shader", mid_run_approvals=1)
        with self.assertRaisesRegex(PermissionError, "POST_RUN_APPROVAL_FORBIDDEN"):
            guard.validate_pbr_gpu_lease("pbr.inspect_shader", post_run_approvals=1)

    def test_leased_bake_enforces_lease_gpusched_and_vram(self) -> None:
        with self.assertRaisesRegex(PermissionError, "PBR_LEASE_REQUIRED"):
            guard.validate_pbr_gpu_lease("pbr.bake_orm_tile")
        with self.assertRaisesRegex(PermissionError, "PBR_OP_FORBIDDEN"):
            guard.validate_pbr_gpu_lease("pbr.unknown_op", has_campaign_lease=True)
        with self.assertRaisesRegex(ValueError, "INVALID_FLAG_TYPE"):
            guard.validate_pbr_gpu_lease("pbr.bake_orm_tile", has_campaign_lease=1)  # type: ignore[arg-type]
        with self.assertRaisesRegex(ValueError, "PREFER_GPUSCHED_MUST_BE_FALSE"):
            guard.validate_pbr_gpu_lease("pbr.bake_orm_tile", has_campaign_lease=True, prefer_gpusched=True)
        with self.assertRaisesRegex(ValueError, "INVALID_INT_POLICY"):
            guard.validate_pbr_gpu_lease("pbr.bake_orm_tile", has_campaign_lease=True, vram_mib_requested=True)  # type: ignore[arg-type]
        with self.assertRaisesRegex(ValueError, "INVALID_INT_POLICY"):
            guard.validate_pbr_gpu_lease("pbr.bake_orm_tile", has_campaign_lease=True, vram_mib_requested=-1)
        with self.assertRaisesRegex(ValueError, "VRAM_BUDGET_EXCEEDED"):
            guard.validate_pbr_gpu_lease("pbr.bake_orm_tile", has_campaign_lease=True, vram_mib_requested=6000)
        with self.assertRaisesRegex(ValueError, "VRAM_HEADROOM_INSUFFICIENT"):
            guard.validate_pbr_gpu_lease(
                "pbr.bake_orm_tile",
                has_campaign_lease=True,
                vram_mib_requested=4096,
                free_vram_mib=5000,
            )
        with self.assertRaisesRegex(ValueError, "GPU_THERMAL_GUARD_EXCEEDED"):
            guard.validate_pbr_gpu_lease(
                "pbr.bake_orm_tile",
                has_campaign_lease=True,
                vram_mib_requested=1024,
                gpu_temp_c=90.0,
            )
        with self.assertRaisesRegex(ValueError, "INVALID_NUMERIC_POLICY"):
            guard.validate_pbr_gpu_lease(
                "pbr.bake_orm_tile",
                has_campaign_lease=True,
                vram_mib_requested=1024,
                gpu_temp_c=float("nan"),
            )
        ok = guard.validate_pbr_gpu_lease(
            "pbr.bake_orm_tile",
            has_campaign_lease=True,
            vram_mib_requested=4096,
            free_vram_mib=5632,
            gpu_temp_c=68.5,
        )
        self.assertTrue(ok["ok"])
        self.assertFalse(ok["prefer_gpusched"])

    def test_gles32_static_guard_accepts_safe_shader_and_blocks_bad(self) -> None:
        self.assertTrue(guard.verify_gles32_shader_static(_SAFE_SHADER, spdx_license="MIT")["ok"])
        self.assertTrue(guard.verify_gles32_shader_static(_SAFE_SHADER, spdx_license="MIT AND Apache-2.0")["ok"])
        for bad_lic in (
            "CC-BY-SA-4.0",
            "MIT AND CC\u2011BY\u2011SA-4.0",
            "MIT OR \uff27\uff30\uff2c-3.0-only",
            "M\u200bIT AND NOASSERTION",
            "NONE",
            "UNKNOWN",
            "BLENDER_DERIVATIVE_PROVENANCE_TAINT",
            "UE_CUSTOM_EULA",
            "CC BY SA 4.0",
            "",
        ):
            with self.assertRaisesRegex(ValueError, "SHADER_SPDX_BLOCKED"):
                guard.verify_gles32_shader_static(_SAFE_SHADER, spdx_license=bad_lic)

        with self.assertRaisesRegex(ValueError, "SHADER_SPDX_BLOCKED"):
            guard.verify_gles32_shader_static(
                "// SPDX-License-Identifier: GPL-3.0-or-later\n" + _SAFE_SHADER,
                spdx_license="MIT",
            )
        with self.assertRaisesRegex(ValueError, "SHADER_REMOTE_URL_FORBIDDEN"):
            guard.verify_gles32_shader_static(_SAFE_SHADER + "\n// http" + "://evil.example/a", spdx_license="MIT")
        with self.assertRaisesRegex(ValueError, "SHADER_REMOTE_URL_FORBIDDEN"):
            guard.verify_gles32_shader_static(_SAFE_SHADER + "\n// ht\u200btps" + "://evil.example/a", spdx_license="MIT")
        with self.assertRaisesRegex(ValueError, "GLES32_VERSION_HEADER_REQUIRED"):
            guard.verify_gles32_shader_static("// #version 320 es\nvoid main(){}", spdx_license="MIT")
        with self.assertRaisesRegex(ValueError, "LOOP_BOUND_EXCEEDED"):
            guard.verify_gles32_shader_static(_SAFE_SHADER + "\nfor(int i=0;i<128;i++){}", spdx_license="MIT")
        with self.assertRaisesRegex(ValueError, "LOOP_BOUND_EXCEEDED"):
            guard.verify_gles32_shader_static(_SAFE_SHADER + "\nfor(int i=0;i<=64;i++){}", spdx_license="MIT")
        with self.assertRaisesRegex(ValueError, "LOOP_BOUND_EXCEEDED"):
            guard.verify_gles32_shader_static(_SAFE_SHADER + "\nfor(int i=0;i<0x80;i++){}", spdx_license="MIT")
        with self.assertRaisesRegex(ValueError, "LOOP_UNBOUNDED_FORBIDDEN"):
            guard.verify_gles32_shader_static(_SAFE_SHADER + "\nwhile(true){}", spdx_license="MIT")
        with self.assertRaisesRegex(ValueError, "LOOP_UNBOUNDED_FORBIDDEN"):
            guard.verify_gles32_shader_static(_SAFE_SHADER + "\nfor(int i=0;i<uN;i++){}", spdx_license="MIT")
        with self.assertRaisesRegex(ValueError, "MEDIUMP_FP16_GUARD_MISSING"):
            guard.verify_gles32_shader_static(
                "#version 320 es\n// 65504.0\nuniform mediump sampler2D uOrm;\nvoid main(){}",
                spdx_license="MIT",
            )
        with self.assertRaisesRegex(ValueError, "MEDIUMP_UNSAFE_GGX_DETECTED"):
            guard.verify_gles32_shader_static(
                _SAFE_SHADER.replace("void main(){}", "void main(){float a = 1.0 - NdotH * NdotH;}"),
                spdx_license="MIT",
            )
        with self.assertRaisesRegex(ValueError, "MEDIUMP_FP16_OVERFLOW"):
            guard.verify_gles32_shader_static(
                _SAFE_SHADER + "\nconst mediump float BIG = 70000.0;",
                spdx_license="MIT",
            )
        with self.assertRaisesRegex(ValueError, "SAMPLER_LIMIT_EXCEEDED"):
            guard.verify_gles32_shader_static(
                "#version 320 es\nconst mediump float MAX_F = 65504.0;\nuniform mediump sampler2D uArr[17];\nvoid main(){}",
                spdx_license="MIT",
            )
        self.assertTrue(
            guard.verify_gles32_shader_static(
                _SAFE_SHADER + "\nvoid f(){for(int i=0;i<64;i++){}}",
                spdx_license="MIT",
            )["ok"]
        )

    def test_safe_write_sets_0600_and_rejects_symlink(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "preset.json"
            guard.safe_write_pbr_artifact(out, b"{}")
            mode = stat.S_IMODE(os.stat(out).st_mode)
            self.assertEqual(mode, 0o600)
            os.chmod(out, 0o644)
            guard.safe_write_pbr_artifact(out, b'{"ok":true}')
            self.assertEqual(stat.S_IMODE(os.stat(out).st_mode), 0o600)
            self.assertEqual(out.read_bytes(), b'{"ok":true}')

            link = Path(td) / "link.json"
            link.symlink_to(out)
            with self.assertRaisesRegex(PermissionError, "SYMLINK_OUTPUT_FORBIDDEN"):
                guard.safe_write_pbr_artifact(link, b"{}")

            real_dir = Path(td) / "real"
            real_dir.mkdir()
            dir_link = Path(td) / "dir_link"
            dir_link.symlink_to(real_dir)
            with self.assertRaisesRegex(PermissionError, "SYMLINK_OUTPUT_FORBIDDEN"):
                guard.safe_write_pbr_artifact(dir_link / "child.json", b"{}")

            with self.assertRaisesRegex(ValueError, "INVALID_OUTPUT_PATH"):
                guard.safe_write_pbr_artifact(real_dir / ".." / "escape.json", b"{}")

    def test_lookdev_policy_and_neutrality(self) -> None:
        with self.assertRaisesRegex(ValueError, "WCAG_BLOOM_FLASH_EXCEEDED"):
            guard.verify_lookdev_policy({"bloom_pulse_hz": 3.5})
        with self.assertRaisesRegex(ValueError, "INVALID_NUMERIC_POLICY"):
            guard.verify_lookdev_policy({"bloom_pulse_hz": float("nan")})
        with self.assertRaisesRegex(ValueError, "INVALID_NUMERIC_POLICY"):
            guard.verify_lookdev_policy({"bloom_pulse_hz": float("inf")})
        with self.assertRaisesRegex(ValueError, "INVALID_NUMERIC_POLICY"):
            guard.verify_lookdev_policy({"bloom_pulse_hz": True})
        with self.assertRaisesRegex(ValueError, "MOBILE_ROUGHNESS_BELOW_FP16_CLAMP"):
            guard.verify_lookdev_policy({"min_perceptual_roughness": 0.01})
        with self.assertRaisesRegex(ValueError, "INVALID_NUMERIC_POLICY"):
            guard.verify_lookdev_policy({"min_perceptual_roughness": float("nan")})
        with self.assertRaisesRegex(ValueError, "INVALID_NUMERIC_POLICY"):
            guard.verify_lookdev_policy({"min_perceptual_roughness": False})
        with self.assertRaisesRegex(ValueError, "PLANAR_REFLECTION_CAP_EXCEEDED"):
            guard.verify_lookdev_policy({"max_planar_reflections": 2})
        with self.assertRaisesRegex(ValueError, "MEDIUMP_FP16_OVERFLOW"):
            guard.verify_lookdev_policy({"mediump_flt_max": 65505.0})
        with self.assertRaisesRegex(ValueError, "PREFER_GPUSCHED_MUST_BE_FALSE"):
            guard.verify_lookdev_policy({"prefer_gpusched": True})
        with self.assertRaisesRegex(ValueError, "DATA_TEXTURE_COLORSPACE_MUST_BE_LINEAR"):
            guard.verify_lookdev_policy({"orm_colorspace": "SRGBColorSpace"})
        with self.assertRaisesRegex(ValueError, "SHADER_SPDX_BLOCKED"):
            guard.verify_lookdev_policy({"spdx_license": "GPL-3.0-or-later"})
        res = guard.verify_lookdev_policy({
            "target_role": "mobile-android",
            "bloom_pulse_hz": 2.5,
            "min_perceptual_roughness": 0.045,
            "max_planar_reflections": 1,
            "mediump_flt_max": 65504.0,
            "prevent_div0": 7.7e-6,
            "prefer_gpusched": False,
            "orm_colorspace": "NoColorSpace",
            "normal_colorspace": "linear",
            "spdx_license": "MIT",
        })
        self.assertTrue(res["ok"])
        self.assertEqual(res["target_role"], "mobile-android")


if __name__ == "__main__":
    unittest.main()
