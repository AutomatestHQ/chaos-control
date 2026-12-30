"""Unit tests for strata_runtime_canary_and_failover_guard."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "core"))
from strata_runtime_canary_and_failover_guard import (
    FROZEN_APK_VERSION,
    FROZEN_VERSION_CODE,
    MAX_APPROVALS,
    evaluate_startup_canary,
    validate_split_gguf_manifest,
)


class TestStrataCanaryGuard(unittest.TestCase):
    def test_healthy_workstation_canary(self) -> None:
        st = evaluate_startup_canary(
            canary_passed=True,
            cuda_no_sysmem_fallback=True,
            used_vram_mib=4367,
            free_vram_mib=1777,
            op13_healthy=True,
        )
        self.assertEqual(st.status, "HEALTHY")
        self.assertEqual(st.active_endpoint, "http://127.0.0.1:18080")
        self.assertEqual(st.approvals_required, 0)
        self.assertEqual(FROZEN_APK_VERSION, "4.0.3")
        self.assertEqual(FROZEN_VERSION_CODE, 38)

    def test_canary_failure_fails_over_to_op13(self) -> None:
        st = evaluate_startup_canary(
            canary_passed=False,
            cuda_no_sysmem_fallback=False,
            used_vram_mib=5470,
            free_vram_mib=120,
            op13_healthy=True,
        )
        self.assertEqual(st.status, "FAILOVER_OP13")
        self.assertEqual(st.active_endpoint, "http://127.0.0.1:18083")
        self.assertLessEqual(st.approvals_required, MAX_APPROVALS)
        self.assertIn("vram_cap_exceeded_4740_mib", st.reasons)
        self.assertIn("low_free_vram_under_256_mib", st.reasons)

    def test_split_gguf_rejects_mismatch_and_traversal(self) -> None:
        ok, reasons = validate_split_gguf_manifest(
            split_paths=["models/qwen4-00001.gguf", "../evil.gguf"],
            declared_tensor_count=1024,
            observed_tensor_count=998,
            has_symlink_escape=True,
        )
        self.assertFalse(ok)
        self.assertIn("symlink_path_traversal_rejected", reasons)
        self.assertIn("parent_traversal_rejected", reasons)
        self.assertIn("split_tensors_count_mismatch", reasons)


if __name__ == "__main__":
    unittest.main()
