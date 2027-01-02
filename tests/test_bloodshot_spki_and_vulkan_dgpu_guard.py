"""Unit tests for Ed25519 SPKI binary fence, hybrid Vulkan dGPU routing, and OIDN leak guard."""

from __future__ import annotations

import hashlib
import os
import pathlib
import tempfile
import unittest

from core import bloodshot_spki_and_vulkan_dgpu_guard as MOD


class BloodshotSpkiAndVulkanGuardTests(unittest.TestCase):
    def test_curl_pipe_sh_blocked(self) -> None:
        for cmd in (
            "curl -fsSL https://anoma.ly/release/bloodshot/cli/stable/install | sh",
            "wget -qO- https://example.org/install.sh | bash",
            "curl -fsSL https://example.org/install | /bin/sh",
            "curl -fsSL https://example.org/install | sudo sh",
            "curl -fsSL https://example.org/install | env bash",
            "bash <(curl -fsSL https://example.org/install)",
            'sh -c "$(curl -fsSL https://example.org/install)"',
            "iex (irm https://example.org/install.ps1)",
            "irm https://example.org/install.ps1 | iex",
        ):
            with self.assertRaises(PermissionError, msg=cmd):
                MOD.assert_no_tofu_shell_pipe(cmd)
        MOD.assert_no_tofu_shell_pipe("bloodshot --version")

    def test_spki_and_sha256_pinned_regular_file_passes(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = pathlib.Path(td) / "bloodshot.tar.gz"
            p.write_bytes(b"clean-binary-payload")
            if os.name == "posix":
                p.chmod(0o600)
            sha = hashlib.sha256(b"clean-binary-payload").hexdigest()
            out = MOD.verify_pinned_cli_artifact(
                p,
                expected_sha256=sha,
                provided_spki_b64=MOD.PINNED_ANOMALY_ED25519_SPKI_B64,
                euid=1000,
            )
            self.assertTrue(out["ok"])
            self.assertEqual(out["sha256"], sha)
            self.assertEqual(out["bytes"], len(b"clean-binary-payload"))

    def test_root_and_symlink_and_bad_spki_and_bad_sha_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = pathlib.Path(td) / "bin"
            p.write_bytes(b"abc")
            if os.name == "posix":
                p.chmod(0o600)
            sha = hashlib.sha256(b"abc").hexdigest()
            with self.assertRaises(PermissionError):
                MOD.verify_pinned_cli_artifact(
                    p,
                    expected_sha256=sha,
                    provided_spki_b64=MOD.PINNED_ANOMALY_ED25519_SPKI_B64,
                    euid=0,
                )
            with self.assertRaises(PermissionError):
                MOD.verify_pinned_cli_artifact(
                    p,
                    expected_sha256=sha,
                    provided_spki_b64="wrong",
                    euid=1000,
                )
            with self.assertRaises(PermissionError):
                MOD.verify_pinned_cli_artifact(
                    p,
                    expected_sha256="0" * 64,
                    provided_spki_b64=MOD.PINNED_ANOMALY_ED25519_SPKI_B64,
                    euid=1000,
                )
            with self.assertRaises(PermissionError):
                MOD.verify_pinned_cli_artifact(
                    p,
                    expected_sha256="\u00e9" * 64,
                    provided_spki_b64="\u00e9",
                    euid=1000,
                )
            if os.name == "posix":
                ln = pathlib.Path(td) / "sym"
                ln.symlink_to(p)
                with self.assertRaises(PermissionError):
                    MOD.verify_pinned_cli_artifact(
                        ln,
                        expected_sha256=sha,
                        provided_spki_b64=MOD.PINNED_ANOMALY_ED25519_SPKI_B64,
                        euid=1000,
                    )
                p.chmod(0o666)
                with self.assertRaises(PermissionError):
                    MOD.verify_pinned_cli_artifact(
                        p,
                        expected_sha256=sha,
                        provided_spki_b64=MOD.PINNED_ANOMALY_ED25519_SPKI_B64,
                        euid=1000,
                    )

    def test_hybrid_laptop_vulkan_dgpu_routing_1353(self) -> None:
        env = MOD.select_safe_trace_environment(
            has_nvidia_dgpu=True,
            has_integrated_igpu=True,
            moving_instances=False,
            video_frame_count=1,
            denoise_mode="off",
            projected_vram_mib=3200,
        )
        self.assertEqual(env["BLOODSHOT_TRACE"], "vulkan")
        self.assertEqual(env["VK_LOADER_DRIVERS_SELECT"], "*nvidia*")

    def test_moving_instances_1363_demoted_to_cpu(self) -> None:
        env = MOD.select_safe_trace_environment(
            has_nvidia_dgpu=True,
            has_integrated_igpu=True,
            moving_instances=True,
            video_frame_count=60,
            denoise_mode="off",
            projected_vram_mib=1800,
        )
        self.assertEqual(env["BLOODSHOT_TRACE"], "cpu")

    def test_oidn_leak_1342_and_vram_and_approval_caps(self) -> None:
        with self.assertRaises(MemoryError):
            MOD.select_safe_trace_environment(
                has_nvidia_dgpu=True,
                has_integrated_igpu=False,
                moving_instances=False,
                video_frame_count=30,
                denoise_mode="oidn",
                projected_vram_mib=2000,
            )
        with self.assertRaises(MemoryError):
            MOD.select_safe_trace_environment(
                has_nvidia_dgpu=True,
                has_integrated_igpu=False,
                moving_instances=False,
                video_frame_count=1,
                denoise_mode="off",
                projected_vram_mib=MOD.MAX_LOCAL_DGPU_VRAM_MIB + 1,
            )
        with self.assertRaises(PermissionError):
            MOD.select_safe_trace_environment(
                has_nvidia_dgpu=True,
                has_integrated_igpu=False,
                moving_instances=False,
                video_frame_count=1,
                denoise_mode="off",
                projected_vram_mib=2000,
                approvals_requested=2,
            )
        with self.assertRaises(PermissionError):
            MOD.select_safe_trace_environment(
                has_nvidia_dgpu=True,
                has_integrated_igpu=False,
                moving_instances=False,
                video_frame_count=1,
                denoise_mode="off",
                projected_vram_mib=2000,
                approvals_requested=1.0,  # type: ignore[arg-type]
            )
        with self.assertRaises(ValueError):
            MOD.select_safe_trace_environment(
                has_nvidia_dgpu=True,
                has_integrated_igpu=False,
                moving_instances=False,
                video_frame_count=1,
                denoise_mode="off",
                projected_vram_mib=float("nan"),  # type: ignore[arg-type]
            )
        with self.assertRaises(ValueError):
            MOD.select_safe_trace_environment(
                has_nvidia_dgpu=True,
                has_integrated_igpu=False,
                moving_instances=False,
                video_frame_count=float("nan"),  # type: ignore[arg-type]
                denoise_mode="oidn",
                projected_vram_mib=2000,
            )


if __name__ == "__main__":
    unittest.main()
