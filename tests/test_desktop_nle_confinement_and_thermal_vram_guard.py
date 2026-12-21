#!/usr/bin/env python3
"""#122 root-confined NLE batch runner and thermal/VRAM gates."""

from __future__ import annotations

import importlib.util
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))


def _load():
    spec = importlib.util.spec_from_file_location("nle_batch_runner", REPO_ROOT / "desktop-agent" / "nle_batch_runner.py")
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


nle = _load()


class NleConfinementTests(unittest.TestCase):
    def test_path_escape_symlink_and_thermal_gates(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            src = root / "in.mkv"
            dst = root / "out.mkv"
            src.write_bytes(b"media")
            ok = nle.run_nle_batch(
                binary="ffmpeg",
                args=["-i", str(src), str(dst)],
                workspace_root=root,
                input_path=src,
                output_path=dst,
                telemetry={"gpu_temp_c": 40, "vram_used_mib": 100},
                execute=False,
            )
            self.assertTrue(ok["ok"])
            self.assertFalse(ok["spawned"])
            self.assertEqual(ok["argv"][:3], ["nice", "-n", "10"])
            self.assertIn("-threads", ok["argv"])
            self.assertEqual(ok["env"]["MALLOC_ARENA_MAX"], "2")
            with self.assertRaises(nle.NleConfinementError):
                nle.confine_path("/etc/passwd", root)
            link = root / "link.mkv"
            link.symlink_to(src)
            with self.assertRaises(nle.NleConfinementError):
                nle.confine_path(link, root)
            paused = nle.run_nle_batch(
                binary="ffmpeg",
                args=["-i", str(src)],
                workspace_root=root,
                input_path=src,
                output_path=dst,
                telemetry={"gpu_temp_c": 91, "vram_used_mib": 100},
            )
            self.assertFalse(paused["ok"])
            self.assertEqual(paused["gate"]["action"], "PAUSE")
            aborted = nle.evaluate_thermal_vram({"gpu_temp_c": 96, "vram_used_mib": 10})
            self.assertEqual(aborted["action"], "ABORT")
            vram = nle.evaluate_thermal_vram({"gpu_temp_c": 40, "vram_used_mib": 4800})
            self.assertEqual(vram["action"], "ABORT")
            unknown = nle.run_nle_batch(
                binary="ffmpeg",
                args=["-i", str(src), str(dst)],
                workspace_root=root,
                input_path=src,
                output_path=dst,
            )
            self.assertFalse(unknown["ok"])
            self.assertEqual(unknown["gate"]["error_code"], "NLE_TELEMETRY_UNKNOWN")
            nulls = nle.evaluate_thermal_vram({"gpu_temp_c": None, "vram_used_mib": None})
            self.assertFalse(nulls["ok"])
            self.assertEqual(nulls["error_code"], "NLE_TELEMETRY_UNKNOWN")


if __name__ == "__main__":
    unittest.main()
