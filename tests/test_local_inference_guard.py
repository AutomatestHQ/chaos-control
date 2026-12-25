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
            # P1-2: max_loads=1 cannot verify seq1==seq2 stability -> returns None
            self.assertIsNone(read_seqlock_snapshot(p, max_loads=1))
            p.write_text(json.dumps({**snap.to_payload(), "seq": 3}), encoding="utf-8")
            os.chmod(p, 0o600)
            self.assertIsNone(read_seqlock_snapshot(p))
            p.write_text("{torn-json", encoding="utf-8")
            os.chmod(p, 0o600)
            self.assertIsNone(read_seqlock_snapshot(p))
            with self.assertRaises(ValueError):
                write_seqlock_snapshot(p, CompositorSnapshot(False, 4100, 72, True, "deadbeef", "native"))  # type: ignore[arg-type]
            # P1-2: non-bool native_mtp, non-str prefix_slot_sha256, oversized payload rejected
            with self.assertRaises(ValueError):
                write_seqlock_snapshot(p, CompositorSnapshot(2, 4100, 72, 1, "deadbeef", "native"))  # type: ignore[arg-type]
            with self.assertRaises(ValueError):
                write_seqlock_snapshot(p, CompositorSnapshot(2, 4100, 72, True, 12345, "native"))  # type: ignore[arg-type]
            with self.assertRaises(ValueError):
                write_seqlock_snapshot(p, CompositorSnapshot(2, 4100, 72, True, "x" * 20000, "native"))

    def test_unsafe_shm_channel_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            # Valid existing 0700 IPC directory under /tmp passes check_shm_channel_safe & validate_inference_launch
            self.assertEqual(Path(tmp), check_shm_channel_safe(Path(tmp)))
            self.assertEqual(
                "managed",
                validate_inference_launch(["llama-server", "-ngl", "99"], vram_estimate_mib=4000, ipc_path=Path(tmp)),
            )

            real = Path(tmp, "real")
            real.write_text("{}", encoding="utf-8")
            for bad_mode in (0o644, 0o700, 0o400):
                os.chmod(real, bad_mode)
                with self.assertRaises(LocalInferenceGuardError) as ctx:
                    check_shm_channel_safe(real)
                self.assertEqual(UNSAFE_SHM_CHANNEL_FORBIDDEN, ctx.exception.code)
            os.chmod(real, 0o600)
            link = Path(tmp, "link")
            link.symlink_to(real)
            with self.assertRaises(LocalInferenceGuardError) as ctx2:
                check_shm_channel_safe(link)
            self.assertEqual(UNSAFE_SHM_CHANNEL_FORBIDDEN, ctx2.exception.code)

            # P1-2 (CC-206-R2): always inspect deepest existing ancestor (even when leaf exists or nested absent)
            loose_dir = Path(tmp, "loose_dir")
            loose_dir.mkdir()
            os.chmod(loose_dir, 0o755)
            with self.assertRaises(LocalInferenceGuardError) as ctx3:
                check_shm_channel_safe(loose_dir / "absent.seq")
            self.assertEqual(UNSAFE_SHM_CHANNEL_FORBIDDEN, ctx3.exception.code)
            existing_in_loose = loose_dir / "ok.seq"
            existing_in_loose.write_text("{}", encoding="utf-8")
            os.chmod(existing_in_loose, 0o600)
            with self.assertRaises(LocalInferenceGuardError) as ctx3b:
                check_shm_channel_safe(existing_in_loose)
            self.assertEqual(UNSAFE_SHM_CHANNEL_FORBIDDEN, ctx3b.exception.code)

            # Setgid 0o2700 parent rejected (mode != 0o700)
            sgid_dir = Path(tmp, "sgid_dir")
            sgid_dir.mkdir(mode=0o700)
            os.chmod(sgid_dir, 0o2700)
            if (os.lstat(sgid_dir).st_mode & 0o7777) == 0o2700:
                with self.assertRaises(LocalInferenceGuardError) as ctx_sgid:
                    check_shm_channel_safe(sgid_dir / "absent.seq")
                self.assertEqual(UNSAFE_SHM_CHANNEL_FORBIDDEN, ctx_sgid.exception.code)

            # Symlink parent rejected for both existing leaf and nested absent leaf
            safe_dir = Path(tmp, "safe_dir")
            safe_dir.mkdir(mode=0o700)
            os.chmod(safe_dir, 0o700)
            ok_in_safe = safe_dir / "ok.seq"
            ok_in_safe.write_text("{}", encoding="utf-8")
            os.chmod(ok_in_safe, 0o600)
            sym_dir = Path(tmp, "sym_dir")
            sym_dir.symlink_to(safe_dir)
            with self.assertRaises(LocalInferenceGuardError) as ctx4:
                check_shm_channel_safe(sym_dir / "ok.seq")
            self.assertEqual(UNSAFE_SHM_CHANNEL_FORBIDDEN, ctx4.exception.code)
            with self.assertRaises(LocalInferenceGuardError) as ctx5:
                check_shm_channel_safe(sym_dir / "nested" / "absent.seq")
            self.assertEqual(UNSAFE_SHM_CHANNEL_FORBIDDEN, ctx5.exception.code)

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

    def test_argv_host_port_ngl_and_mtp_bypasses_rejected(self) -> None:
        # P0-1 + P1-3: argv --host / --port / -p / attached -p / combined -vp / trailing junk bypasses
        for bad_argv in (
            ["llama-server", "-ngl", "99", "--host", "0.0.0.0"],
            ["llama-server", "-ngl", "99", "--host=[::]"],
            ["llama-server", "-ngl", "99", "--port", "18092"],
            ["llama-server", "-ngl", "99", "--port=18092"],
            ["llama-server", "-ngl", "99", "-p", "18092"],
            ["llama-server", "-ngl", "99", "-p18092"],
            ["llama-server", "-ngl", "99", "-p", "18092x"],
            ["llama-server", "-ngl", "99", "-p18092x"],
            ["llama-server", "-ngl", "99", "-vp", "18092"],
            ["llama-server", "-ngl", "99", "-vp18092"],
            ["llama-server", "-ngl", "99", "--port", "notaport"],
            ["llama-server", "-ngl", "99", "--port"],
            ["llama-server", "-ngl", "99", "--host"],
            ["llama-server", "-ngl", "99", "\uff0d\uff0dhost", "0.0.0.0"],
        ):
            with self.assertRaises(LocalInferenceGuardError) as ctx:
                validate_inference_launch(bad_argv, vram_estimate_mib=4000)
            self.assertEqual(UNAUTHENTICATED_INFERENCE_DOOR_FORBIDDEN, ctx.exception.code, f"failed on {bad_argv}")

        # P0-2 + P1-3: last -ngl/--gpu-layers wins, attached -ngl<val>, and -- stops flag parsing
        self.assertEqual(
            "managed",
            validate_inference_launch(["llama-server", "-ngl99"], vram_estimate_mib=4000),
        )
        self.assertEqual(
            "managed",
            validate_inference_launch(["llama-server", "--gpu-layers", "99"], vram_estimate_mib=4000),
        )
        for bad_ngl in (
            ["llama-server", "-ngl", "99", "-ngl", "0"],
            ["llama-server", "-ngl99", "-ngl0"],
            ["llama-server", "--gpu-layers", "99", "--gpu-layers=0"],
            ["llama-server", "--n-gpu-layers=99", "--n-gpu-layers=0"],
            ["llama-server", "--", "-ngl", "99"],
            ["llama-server", "-ngl", "99", "-ngl", "bad"],
            ["llama-server", "-ngl"],
        ):
            with self.assertRaises(LocalInferenceGuardError) as ctx:
                validate_inference_launch(bad_ngl, vram_estimate_mib=4000)
            self.assertEqual(MISSING_GPU_OFFLOAD_CAP_FORBIDDEN, ctx.exception.code, f"failed on {bad_ngl}")

        # P1-1: expanded external draft flags with MTP
        for draft_args in (
            ["-md", "draft.gguf"],
            ["--draft-max", "8"],
            ["--draft-min", "2"],
            ["--draft-p-min", "0.5"],
            ["--n-gpu-layers-draft", "10"],
            ["-ngld", "10"],
            ["--draft-custom-opt", "1"],
        ):
            with self.assertRaises(LocalInferenceGuardError) as ctx:
                validate_inference_launch(["llama-server", "-ngl", "99", "--mtp", *draft_args], vram_estimate_mib=4000)
            self.assertEqual(DOUBLE_SPECULATION_MTP_FORBIDDEN, ctx.exception.code, f"failed on {draft_args}")

        # Native --draft-mtp alone remains allowed
        self.assertEqual(
            "native",
            validate_inference_launch(["llama-server", "-ngl", "99", "--draft-mtp"], vram_estimate_mib=4000),
        )


if __name__ == "__main__":
    unittest.main()
