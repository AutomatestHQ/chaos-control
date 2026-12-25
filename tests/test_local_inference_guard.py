"""Unit tests for core.local_inference_guard (#NSP-CTL-E1)."""
from __future__ import annotations

import json
import os
import tempfile
import unittest
from pathlib import Path

from core.local_inference_guard import (
    DOUBLE_SPECULATION_MTP_FORBIDDEN,
    MISSING_GPU_OFFLOAD_CAP_FORBIDDEN,
    UNAUTHENTICATED_INFERENCE_DOOR_FORBIDDEN,
    UNSAFE_SHM_CHANNEL_FORBIDDEN,
    CompositorSnapshot,
    LocalInferenceGuardError,
    check_shm_channel_safe,
    read_seqlock_snapshot,
    validate_inference_launch,
    write_seqlock_snapshot,
)


class LocalInferenceGuardTest(unittest.TestCase):
    def test_seqlock_roundtrip_and_odd_seq_retry(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp, "compositor.seq")
            snap = CompositorSnapshot(2, 4100, 72, True, "deadbeef", "native")
            write_seqlock_snapshot(p, snap)
            self.assertEqual(0o600, os.stat(p).st_mode & 0o777)
            self.assertEqual(snap, read_seqlock_snapshot(p))
            p.write_text(json.dumps({**snap.to_payload(), "seq": 3}), encoding="utf-8")
            os.chmod(p, 0o600)
            self.assertIsNone(read_seqlock_snapshot(p))
            p.write_text("{torn-json", encoding="utf-8")
            os.chmod(p, 0o600)
            self.assertIsNone(read_seqlock_snapshot(p))
            with self.assertRaises(ValueError):
                write_seqlock_snapshot(p, CompositorSnapshot(False, 4100, 72, True, "deadbeef", "native"))  # type: ignore[arg-type]

    def test_unsafe_shm_channel_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            real = Path(tmp, "real")
            real.write_text("{}", encoding="utf-8")
            os.chmod(real, 0o644)
            with self.assertRaises(LocalInferenceGuardError) as ctx:
                check_shm_channel_safe(real)
            self.assertEqual(UNSAFE_SHM_CHANNEL_FORBIDDEN, ctx.exception.code)
            link = Path(tmp, "link")
            link.symlink_to(real)
            with self.assertRaises(LocalInferenceGuardError) as ctx2:
                check_shm_channel_safe(link)
            self.assertEqual(UNSAFE_SHM_CHANNEL_FORBIDDEN, ctx2.exception.code)

    def test_four_fail_closed_launch_guards(self) -> None:
        self.assertEqual(
            "native",
            validate_inference_launch(["llama-server", "-ngl", "99", "--mtp"], vram_estimate_mib=4200),
        )
        self.assertEqual(
            "reflex",
            validate_inference_launch(["llama-server", "-ngl", "99"], vram_estimate_mib=4200, temp_c=95),
        )
        self.assertEqual(
            "managed",
            validate_inference_launch(["llama-server", "-ngl", "99"], vram_estimate_mib=4200, temp_c=65),
        )
        with self.assertRaises(LocalInferenceGuardError) as c1:
            validate_inference_launch(["llama-server", "-ngl", "99"], port=18092, vram_estimate_mib=4000)
        self.assertEqual(UNAUTHENTICATED_INFERENCE_DOOR_FORBIDDEN, c1.exception.code)
        with self.assertRaises(LocalInferenceGuardError) as c2:
            validate_inference_launch(["llama-server", "-ngl", "99"], bind_host="0.0.0.0", vram_estimate_mib=4000)
        self.assertEqual(UNAUTHENTICATED_INFERENCE_DOOR_FORBIDDEN, c2.exception.code)
        with self.assertRaises(LocalInferenceGuardError) as c3:
            validate_inference_launch(["llama-server"], vram_estimate_mib=4000)
        self.assertEqual(MISSING_GPU_OFFLOAD_CAP_FORBIDDEN, c3.exception.code)
        with self.assertRaises(LocalInferenceGuardError) as c3b:
            validate_inference_launch(["llama-server", "-ngl", "0"], vram_estimate_mib=4000)
        self.assertEqual(MISSING_GPU_OFFLOAD_CAP_FORBIDDEN, c3b.exception.code)
        with self.assertRaises(LocalInferenceGuardError) as c4:
            validate_inference_launch(["llama-server", "--n-gpu-layers", "99"], vram_estimate_mib=5000)
        self.assertEqual(MISSING_GPU_OFFLOAD_CAP_FORBIDDEN, c4.exception.code)
        with self.assertRaises(LocalInferenceGuardError) as c5:
            validate_inference_launch(
                ["llama-server", "-ngl", "99", "--draft-mtp", "--model-draft", "x.gguf"],
                vram_estimate_mib=4000,
            )
        self.assertEqual(DOUBLE_SPECULATION_MTP_FORBIDDEN, c5.exception.code)
        with self.assertRaises(LocalInferenceGuardError) as c6:
            validate_inference_launch(["llama-server", "-ngl", "99"], port=True, vram_estimate_mib=4000)  # type: ignore[arg-type]
        self.assertEqual(UNAUTHENTICATED_INFERENCE_DOOR_FORBIDDEN, c6.exception.code)


if __name__ == "__main__":
    unittest.main()
