import importlib.util
import pathlib
import sys
import unittest

MOD_PATH = pathlib.Path(__file__).resolve().parents[1] / "desktop-agent/gpu_arch_quant_admission_gate.py"
SPEC = importlib.util.spec_from_file_location("gpu_gate", MOD_PATH)
assert SPEC and SPEC.loader
MOD = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = MOD
SPEC.loader.exec_module(MOD)


class TestGpuArchQuantAdmissionGate(unittest.TestCase):
    def test_admits_safe_sm86_workload(self):
        d = MOD.evaluate_gpu_workload_admission({
            "gpu_sm": "sm_86",
            "quant_backend": "none",
            "vae_device": "cuda:0",
            "checkpoint_mib": 2400,
            "gpu_temp_c": 71.0,
            "prefer_gpusched": False,
        })
        self.assertTrue(d.admitted)
        self.assertEqual(d.max_approvals, 1)

    def test_rejects_nvfp4_fouroversix_on_sm86(self):
        d = MOD.evaluate_gpu_workload_admission({"gpu_sm": "sm_86", "quant_backend": "fouroversix", "checkpoint_mib": 1000})
        self.assertFalse(d.admitted)
        self.assertTrue(any("NVFP4_REQUIRES_SM100_PLUS" in r for r in d.reasons))

    def test_rejects_torchao_fp8_on_sm86(self):
        d = MOD.evaluate_gpu_workload_admission({"gpu_sm": "sm_86", "quant_backend": "torchao_fp8", "checkpoint_mib": 1000})
        self.assertFalse(d.admitted)
        self.assertTrue(any("FP8_REQUIRES_SM90_PLUS" in r for r in d.reasons))

    def test_rejects_hidden_multi_gpu_and_over_vram(self):
        d = MOD.evaluate_gpu_workload_admission({
            "gpu_sm": "sm_86",
            "vae_device": "cuda:2",
            "checkpoint_mib": 4740,
            "gpu_temp_c": 91.0,
            "prefer_gpusched": True,
        })
        self.assertFalse(d.admitted)
        self.assertGreaterEqual(len(d.reasons), 4)

    def test_rejects_nan_bool_and_unknown_mode(self):
        d = MOD.evaluate_gpu_workload_admission({
            "gpu_sm": "sm_86",
            "checkpoint_mib": True,
            "gpu_temp_c": float("nan"),
            "approvals_requested": True,
        })
        self.assertFalse(d.admitted)
        self.assertIn("INVALID_CHECKPOINT_MIB", d.reasons)
        self.assertIn("INVALID_GPU_TEMP_C", d.reasons)
        self.assertIn("EXCEEDS_MAX_APPROVALS_1", d.reasons)

        bad_mode = MOD.evaluate_gpu_workload_admission({"execution_mode": "remote_untrusted"})
        self.assertFalse(bad_mode.admitted)

        # Hopper sm_90a supports FP8; Blackwell sm_100a/sm_120a supports NVFP4/MXFP4.
        self.assertTrue(
            MOD.evaluate_gpu_workload_admission({"gpu_sm": "sm_90a", "quant_backend": "fp8_e4m3fn", "checkpoint_mib": 1000}).admitted
        )
        self.assertTrue(
            MOD.evaluate_gpu_workload_admission({"gpu_sm": "sm_100a", "quant_backend": "mxfp4", "checkpoint_mib": 1000}).admitted
        )
        self.assertTrue(
            MOD.evaluate_gpu_workload_admission({"gpu_sm": "sm_120a", "quant_backend": "fp4", "checkpoint_mib": 1000}).admitted
        )

        # Unknown quant backend or malformed gpu_sm must fail closed.
        bad_quant = MOD.evaluate_gpu_workload_admission({"gpu_sm": "sm_86", "quant_backend": "mxfp4", "checkpoint_mib": 1000})
        self.assertFalse(bad_quant.admitted)
        unknown_quant = MOD.evaluate_gpu_workload_admission({"gpu_sm": "sm_86", "quant_backend": "exotic_quant", "checkpoint_mib": 1000})
        self.assertFalse(unknown_quant.admitted)
        self.assertTrue(any("UNSUPPORTED_QUANT_BACKEND" in r for r in unknown_quant.reasons))
        bad_sm = MOD.evaluate_gpu_workload_admission({"gpu_sm": "bogus_arch", "quant_backend": "none", "checkpoint_mib": 1000})
        self.assertFalse(bad_sm.admitted)
        self.assertTrue(any("UNSUPPORTED_GPU_SM" in r for r in bad_sm.reasons))

    def test_cloud_cpu_failover_route(self):
        d = MOD.evaluate_gpu_workload_admission({
            "execution_mode": "cloud_cpu_failover",
            "checkpoint_mib": 0,
            "requires_cuda": False,
        })
        self.assertTrue(d.admitted)
        self.assertEqual(d.route, "cloud_cpu_failover")

        bad_cloud = MOD.evaluate_gpu_workload_admission({
            "execution_mode": "cloud_cpu_failover",
            "checkpoint_mib": 0,
            "requires_cuda": True,
        })
        self.assertFalse(bad_cloud.admitted)
        self.assertIn("CLOUD_VM_ZERO_VRAM_FORBIDS_CUDA", bad_cloud.reasons)


if __name__ == "__main__":
    unittest.main()
