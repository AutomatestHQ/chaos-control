# SPDX-License-Identifier: MIT
"""Unit tests for trace_workshop_sandbox_and_alias_guard."""
from __future__ import annotations

import os
import pathlib
import sys
import tempfile
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "core"))
import trace_workshop_sandbox_and_alias_guard as guard  # noqa: E402


class TestTraceWorkshopGuard(unittest.TestCase):
    """Five unit tests including real symlink rejection."""

    def test_scrub_trace_payload(self) -> None:
        b64 = "A" * 132
        pem_hdr = "-----BEGIN " + "RSA PRIVATE KEY-----"
        pem_ftr = "-----END " + "RSA PRIVATE KEY-----"
        raw = (
            f"{pem_hdr}\nSECRET\n{pem_ftr}\n"
            f"tok=ovr_abc12345 gh=ghp_xyz987654 pat=github_pat_123456 "
            f"Authorization: Bearer secret.jwt.token otp=482910 blob={b64}"
        )
        scrubbed = guard.scrub_trace_payload(raw)
        self.assertNotIn("SECRET", scrubbed)
        self.assertNotIn("ovr_abc12345", scrubbed)
        self.assertNotIn("ghp_xyz987654", scrubbed)
        self.assertNotIn("github_pat_123456", scrubbed)
        self.assertNotIn("secret.jwt.token", scrubbed)
        self.assertNotIn("482910", scrubbed)
        self.assertNotIn(b64, scrubbed)

    def test_ingest_rejects_real_symlink(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            real_path = os.path.join(tmp, "trace.jsonl")
            link_path = os.path.join(tmp, "link.jsonl")
            with open(real_path, "w", encoding="utf-8") as fh:
                fh.write("{}\n")
            os.symlink(real_path, link_path)
            self.assertTrue(guard.validate_trace_ingest_file(real_path)["ok"])
            with self.assertRaisesRegex(ValueError, "symlink_rejected"):
                guard.validate_trace_ingest_file(link_path)

    def test_ingest_rejects_oversized_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            big_path = os.path.join(tmp, "big.jsonl")
            with open(big_path, "wb") as fh:
                fh.write(b"x" * 64)
            with self.assertRaisesRegex(ValueError, "file_too_large"):
                guard.validate_trace_ingest_file(big_path, max_bytes=32)

    def test_airgapped_workshop_package_validation(self) -> None:
        manifest = {
            "steps": [
                {"id": "s1", "depends_on": [], "fan_in_row_ids": ["r1", "r2"]},
                {"id": "s2", "depends_on": ["s1"], "fan_in_row_ids": ["r3"]},
            ],
            "network_egress": False,
            "host_mounts": (),
            "credentials_injected": False,
            "trace_count": 500,
            "batch_rows": 100,
            "requires_global_sort_or_dedup": False,
            "expanded_jsonl_mb": 20.0,
            "scratch_mb": 50.0,
        }
        self.assertTrue(guard.validate_airgapped_workshop_package(manifest))
        bad_sort = dict(manifest, requires_global_sort_or_dedup=True)
        with self.assertRaises(ValueError):
            guard.validate_airgapped_workshop_package(bad_sort)
        bad_egress = dict(manifest, network_egress=True)
        with self.assertRaises(ValueError):
            guard.validate_airgapped_workshop_package(bad_egress)

    def test_authorize_local_training_and_alias_switch(self) -> None:
        self.assertTrue(
            guard.authorize_local_training_or_alias_switch(
                resident_vram_mib=2200,
                adapter_job_vram_mib=2400,
                gpu_temp_c=74.5,
                approvals_requested=1,
                has_signed_campaign_lease=True,
                switching_active_alias=True,
                reload_and_benchmark_verified=True,
            )
        )
        with self.assertRaises(ValueError):
            guard.authorize_local_training_or_alias_switch(
                resident_vram_mib=3000,
                adapter_job_vram_mib=2000,
                gpu_temp_c=74.5,
                approvals_requested=1,
                has_signed_campaign_lease=True,
                switching_active_alias=False,
                reload_and_benchmark_verified=False,
            )
        with self.assertRaises(ValueError):
            guard.authorize_local_training_or_alias_switch(
                resident_vram_mib=2000,
                adapter_job_vram_mib=2000,
                gpu_temp_c=74.5,
                approvals_requested=1,
                has_signed_campaign_lease=True,
                switching_active_alias=True,
                reload_and_benchmark_verified=False,
            )


if __name__ == "__main__":
    unittest.main()
