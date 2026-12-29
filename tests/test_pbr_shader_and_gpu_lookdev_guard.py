# SPDX-License-Identifier: MIT
"""Unit tests for core.pbr_shader_and_gpu_lookdev_guard."""
from __future__ import annotations

import os
from pathlib import Path
import stat
import tempfile
import time
import unittest
from unittest import mock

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
        with self.assertRaisesRegex(ValueError, "PREFER_GPUSCHED_MUST_BE_FALSE"):
            guard.validate_pbr_gpu_lease("pbr.inspect_shader", prefer_gpusched=True)
        with self.assertRaisesRegex(ValueError, "INVALID_INT_POLICY"):
            guard.validate_pbr_gpu_lease("pbr.inspect_shader", vram_mib_requested=-1)
        with self.assertRaisesRegex(ValueError, "INVALID_INT_POLICY"):
            guard.validate_pbr_gpu_lease("pbr.inspect_shader", vram_mib_requested=True)  # type: ignore[arg-type]
        with self.assertRaisesRegex(ValueError, "VRAM_BUDGET_EXCEEDED"):
            guard.validate_pbr_gpu_lease("pbr.inspect_shader", vram_mib_requested=6000)
        with self.assertRaisesRegex(ValueError, "GPU_THERMAL_GUARD_EXCEEDED"):
            guard.validate_pbr_gpu_lease("pbr.inspect_shader", gpu_temp_c=95.0)
        with self.assertRaisesRegex(ValueError, "INVALID_NUMERIC_POLICY"):
            guard.validate_pbr_gpu_lease("pbr.inspect_shader", gpu_temp_c=float("nan"))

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
            "MIT AND CC\u00adBY\u00adSA-4.0",
            "MIT\x85",
            "MIT\u180e",
            "LicenseRef-PROPRIETARY_V2",
            "MIT AND CC_BY_SA_4.0",
            "MIT AND CCBYNC-4.0",
            "MIT AND CCBYND-4.0",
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
        for bad_url in (
            "// data:,hello",
            "// data:text/plain;charset=utf-8;base64,SGVsbG8=",
            "// data:;base64,SGVsbG8=",
            "//evil.example/shader.glsl",
            "//EVIL.EXAMPLE:8080/a",
            "// ht\\\ntps://evil.example/a",
        ):
            with self.assertRaisesRegex(ValueError, "SHADER_REMOTE_URL_FORBIDDEN"):
                guard.verify_gles32_shader_static(_SAFE_SHADER + "\n" + bad_url, spdx_license="MIT")
        with self.assertRaisesRegex(ValueError, "SHADER_SPDX_BLOCKED"):
            guard.verify_gles32_shader_static(
                "// SPDX-License-Identifier: MIT AND CC\u00adBY\u00adSA-4.0\n" + _SAFE_SHADER,
                spdx_license="MIT",
            )
        with self.assertRaisesRegex(ValueError, "GLES32_VERSION_HEADER_REQUIRED"):
            guard.verify_gles32_shader_static("// #version 320 es\nvoid main(){}", spdx_license="MIT")
        with self.assertRaisesRegex(ValueError, "GLES32_PREPROCESSOR_FORBIDDEN"):
            guard.verify_gles32_shader_static(_SAFE_SHADER + "\n#de\\\nfine MAX_F 65504.0\n", spdx_license="MIT")
        for directive in (
            "#define X 1",
            '#include "a.glsl"',
            "#if 0\n#endif",
            "#ifdef FOO\n#endif",
            "#ifndef FOO\n#endif",
            "#undef FOO",
            "#line 1",
            "#elif 1",
            "#else",
            "#endif",
            "#pragma optimize(off)",
        ):
            with self.assertRaisesRegex(ValueError, "GLES32_PREPROCESSOR_FORBIDDEN"):
                guard.verify_gles32_shader_static(_SAFE_SHADER + "\n" + directive + "\n", spdx_license="MIT")
        with self.assertRaisesRegex(ValueError, "LOOP_BOUND_EXCEEDED"):
            guard.verify_gles32_shader_static(_SAFE_SHADER + "\nfor(int i=0;i<128;i++){}", spdx_license="MIT")
        with self.assertRaisesRegex(ValueError, "LOOP_BOUND_EXCEEDED"):
            guard.verify_gles32_shader_static(_SAFE_SHADER + "\nfor(int i=0;i<=64;i++){}", spdx_license="MIT")
        with self.assertRaisesRegex(ValueError, "LOOP_BOUND_EXCEEDED"):
            guard.verify_gles32_shader_static(_SAFE_SHADER + "\nfor(int i=0;i<0x80;i++){}", spdx_license="MIT")
        with self.assertRaisesRegex(ValueError, "LOOP_BOUND_EXCEEDED"):
            guard.verify_gles32_shader_static(
                _SAFE_SHADER + "\nvoid f(){for(int i=0;i<5;i++){for(int j=0;j<5;j++){for(int k=0;k<5;k++){}}}}",
                spdx_license="MIT",
            )
        with self.assertRaisesRegex(ValueError, "LOOP_BOUND_EXCEEDED"):
            guard.verify_gles32_shader_static(
                _SAFE_SHADER + "\nvoid f(){for(int i=0;i<5;i++) for(int j=0;j<5;j++) for(int k=0;k<5;k++) ;}",
                spdx_license="MIT",
            )
        for bad_loop in (
            "while(true){}",
            "for(int i=0;i<uN;i++){}",
            "for(int i=0;i<10;i++,i--){}",
            "for(int i=0;i<10||x<2;i++){}",
            "for(float i=-1.0;i<10.0;i++){}",
            "for(int i=-1;i<10;i++){}",
            "for(int i=0;j<10;i++){}",
            "for(int i=0;i<10;j++){}",
            "for(int i=10;i>0;i--){}",
            "for(int i=0;i<10;i+=0){}",
            "for(int i=0;i<10;i++){i = 0;}",
            "for(int i=0;i<10;i++){i += 1;}",
            "for(int i=0;i<10;i++){i--;}",
            "for(int i=0;i<10;i++){++i;}",
            "for(int i=0;i<10;i++){(i) = 0;}",
            "for(int i=0;i<10;i++){if(c){i=0;}}",
        ):
            with self.assertRaisesRegex(ValueError, "LOOP_UNBOUNDED_FORBIDDEN"):
                guard.verify_gles32_shader_static(_SAFE_SHADER + "\nvoid f(){" + bad_loop + "}", spdx_license="MIT")
        with self.assertRaisesRegex(ValueError, "MEDIUMP_FP16_GUARD_MISSING"):
            guard.verify_gles32_shader_static(
                "#version 320 es\n// 65504.0\nuniform mediump sampler2D uOrm;\nvoid main(){}",
                spdx_license="MIT",
            )
        for bad_ggx in (
            "1.0 - NdotH * NdotH",
            "1.0f - NdotH * NdotH",
            "1.0 - (NdotH * NdotH)",
            "1.0f - ((NdotH) * (NdotH))",
            "(1.0f) - (NdotH * NdotH)",
        ):
            with self.assertRaisesRegex(ValueError, "MEDIUMP_UNSAFE_GGX_DETECTED"):
                guard.verify_gles32_shader_static(
                    _SAFE_SHADER.replace("void main(){}", f"void main(){{float a = {bad_ggx};}}"),
                    spdx_license="MIT",
                )
        for bad_const in (
            "const mediump float BIG = 70000.0;",
            "const mediump float A = 1.0, BIG = 70000.0;",
            "const mediump float BIG = -70000.0f;",
            "precision mediump float;\nconst float A = 1.0, BIG = 70000.0;",
            "const mediump float BIG = (70000.0);",
            "const mediump float BIG = 1e400;",
        ):
            with self.assertRaisesRegex(ValueError, "MEDIUMP_FP16_OVERFLOW"):
                guard.verify_gles32_shader_static(_SAFE_SHADER + "\n" + bad_const, spdx_license="MIT")
        for bad_sampler in (
            "uniform mediump sampler2D uArr[17];",
            "uniform sampler2D[20] u;",
            "uniform sampler2D u[10][10];",
        ):
            with self.assertRaisesRegex(ValueError, "SAMPLER_LIMIT_EXCEEDED"):
                guard.verify_gles32_shader_static(
                    f"#version 320 es\nconst mediump float MAX_F = 65504.0;\n{bad_sampler}\nvoid main(){{}}",
                    spdx_license="MIT",
                )
        for bad_len in (
            "uniform sampler2D u[N];",
            "uniform sampler2D u[10+10];",
            "uniform sampler2D u[20u];",
            "uniform sampler2D u[0];",
            "uniform sampler2D u[];",
        ):
            with self.assertRaisesRegex(ValueError, "SAMPLER_ARRAY_LENGTH_INVALID"):
                guard.verify_gles32_shader_static(
                    f"#version 320 es\n{bad_len}\nvoid main(){{}}",
                    spdx_license="MIT",
                )
        with self.assertRaisesRegex(ValueError, "SAMPLER_STRUCT_FORBIDDEN"):
            guard.verify_gles32_shader_static(
                "#version 320 es\nstruct S { sampler2D t; };\nvoid main(){}",
                spdx_license="MIT",
            )
        with self.assertRaisesRegex(ValueError, "SAMPLER_DECL_INVALID"):
            guard.verify_gles32_shader_static(
                "#version 320 es\nuniform sampler2D u\nvoid main(){}",
                spdx_license="MIT",
            )
        self.assertTrue(
            guard.verify_gles32_shader_static(
                _SAFE_SHADER + "\nvoid f(){for(int i=0;i<64;i++){}}",
                spdx_license="MIT",
            )["ok"]
        )
        self.assertTrue(
            guard.verify_gles32_shader_static(
                _SAFE_SHADER + "\nvoid f(){for(int i=0;i<4;i++){for(int j=0;j<4;j++){for(int k=0;k<4;k++){int x = i;}}}}",
                spdx_license="MIT",
            )["ok"]
        )
        self.assertTrue(
            guard.verify_gles32_shader_static(
                "#version 320 es\nuniform sampler2D uGrid[4][4];\nvoid main(){}",
                spdx_license="MIT",
            )["ok"]
        )

    def test_gles32_linear_time_no_redos(self) -> None:
        t0 = time.monotonic()
        with self.assertRaisesRegex(ValueError, "LOOP_UNBOUNDED_FORBIDDEN"):
            guard.verify_gles32_shader_static("#version 320 es\n" + "for(" * 8000, spdx_license="MIT")
        with self.assertRaisesRegex(ValueError, "SAMPLER_DECL_INVALID"):
            guard.verify_gles32_shader_static(
                "#version 320 es\n" + "uniform sampler2D a " * 4000,
                spdx_license="MIT",
            )
        self.assertLess(time.monotonic() - t0, 1.0)

    def test_safe_write_sets_0600_and_rejects_symlink(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "preset.json"
            guard.safe_write_pbr_artifact(out, b"{}")
            if os.name == "posix":
                self.assertEqual(stat.S_IMODE(os.stat(out).st_mode), 0o600)
                os.chmod(out, 0o644)
                guard.safe_write_pbr_artifact(out, b'{"ok":true}')
                self.assertEqual(stat.S_IMODE(os.stat(out).st_mode), 0o600)
            else:
                guard.safe_write_pbr_artifact(out, b'{"ok":true}')
            self.assertEqual(out.read_bytes(), b'{"ok":true}')

            real_dir = Path(td) / "real"
            real_dir.mkdir()
            with self.assertRaisesRegex(ValueError, "INVALID_OUTPUT_PATH"):
                guard.safe_write_pbr_artifact(real_dir / ".." / "escape.json", b"{}")
            with self.assertRaisesRegex(ValueError, "INVALID_OUTPUT_PATH"):
                guard.safe_write_pbr_artifact(f"{real_dir}/.", b"{}")

            if os.name == "posix":
                link = Path(td) / "link.json"
                link.symlink_to(out)
                with self.assertRaisesRegex(PermissionError, "SYMLINK_OUTPUT_FORBIDDEN"):
                    guard.safe_write_pbr_artifact(link, b"{}")

                dir_link = Path(td) / "dir_link"
                dir_link.symlink_to(real_dir)
                with self.assertRaisesRegex(PermissionError, "SYMLINK_OUTPUT_FORBIDDEN"):
                    guard.safe_write_pbr_artifact(dir_link / "child.json", b"{}")

                with self.assertRaisesRegex(PermissionError, "NON_REGULAR_OUTPUT_FORBIDDEN"):
                    guard.safe_write_pbr_artifact(real_dir, b"{}")

                fifo = real_dir / "pipe"
                os.mkfifo(fifo)
                with self.assertRaisesRegex(PermissionError, "NON_REGULAR_OUTPUT_FORBIDDEN"):
                    guard.safe_write_pbr_artifact(fifo, b"{}")

                # Confirm dir_fd path defers leaf lstat and calls os.fsync(dfd).
                with mock.patch.object(Path, "lstat", side_effect=AssertionError("lstat called before dir_fd")):
                    with mock.patch("core.pbr_shader_and_gpu_lookdev_guard._fsync_dir_fd") as m_fsync:
                        guard.safe_write_pbr_artifact(real_dir / "via_dirfd.json", b"abc")
                        m_fsync.assert_called_once()
                self.assertEqual((real_dir / "via_dirfd.json").read_bytes(), b"abc")

                # Confirm non-dirfd fallback uses atomic_write_regular_file.
                fallback_out = real_dir / "fallback.json"
                with mock.patch.object(os, "supports_dir_fd", set()):
                    guard.safe_write_pbr_artifact(fallback_out, b'{"fb":1}')
                self.assertEqual(fallback_out.read_bytes(), b'{"fb":1}')
                self.assertEqual(stat.S_IMODE(os.stat(fallback_out).st_mode), 0o600)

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

    def test_r2_hardening_regressions(self) -> None:
        # Non-sampler uniform DoS stays linear and rejects '('
        t0 = time.monotonic()
        dos_shader = "#version 320 es\n" + ("uniform a(" * 6000) + (")" * 6000) + ";\nvoid main(){}"
        with self.assertRaisesRegex(ValueError, "SAMPLER_DECL_INVALID"):
            guard.verify_gles32_shader_static(dos_shader, spdx_license="MIT")
        self.assertLess(time.monotonic() - t0, 1.0)

        # Inner for-loop reusing active outer loop var rejected
        reuse_shader = "#version 320 es\nvoid main(){for(int i=0;i<10;i++){for(i=0;i<2;i++){}}}"
        with self.assertRaisesRegex(ValueError, "LOOP_UNBOUNDED_FORBIDDEN"):
            guard.verify_gles32_shader_static(reuse_shader, spdx_license="MIT")

        # GLSL ES 3.2 out-param builtin & user out/inout param mutation rejected
        frexp_shader = "#version 320 es\nvoid main(){for(int i=0;i<10;i++){frexp(0.5, i);}}"
        with self.assertRaisesRegex(ValueError, "LOOP_UNBOUNDED_FORBIDDEN"):
            guard.verify_gles32_shader_static(frexp_shader, spdx_license="MIT")
        user_out_shader = (
            "#version 320 es\nvoid clobber(out int x){x=0;}\n"
            "void main(){for(int i=0;i<10;i++){clobber(i);}}"
        )
        with self.assertRaisesRegex(ValueError, "LOOP_UNBOUNDED_FORBIDDEN"):
            guard.verify_gles32_shader_static(user_out_shader, spdx_license="MIT")

        # Wrapped/signed mediump const overflow caught
        for expr in ("-(70000.0)", "+(70000.0)", "-((70000.0))", "1.0, B = -(70000.0)"):
            sh = f"#version 320 es\nconst float G=65504.0;\nconst mediump float A = {expr};\nvoid main(){{}}"
            with self.assertRaisesRegex(ValueError, "MEDIUMP_FP16_OVERFLOW"):
                guard.verify_gles32_shader_static(sh, spdx_license="MIT")

        # Folded SPDX tokens NO_ASSERTION, NO-NE, UN_KNOWN blocked; NONEMPTY/Apache-2.0 allowed
        base = "#version 320 es\nvoid main(){}"
        for bad_spdx in ("NO_ASSERTION", "NO-ASSERTION", "NO_NE", "NO-NE", "UN_KNOWN", "UN-KNOWN", "MIT AND NO_ASSERTION"):
            with self.assertRaisesRegex(ValueError, "SHADER_SPDX_BLOCKED"):
                guard.verify_gles32_shader_static(base, spdx_license=bad_spdx)
        self.assertTrue(guard.verify_gles32_shader_static(base, spdx_license="Apache-2.0")["ok"])

        # Readonly ops validate free_vram_mib when provided
        with self.assertRaisesRegex(ValueError, "INVALID_INT_POLICY"):
            guard.validate_pbr_gpu_lease("pbr.inspect_shader", host_role="workstation-gpu", free_vram_mib=-1)


if __name__ == "__main__":
    unittest.main()
