"""Unit tests for core.byte_cap_media_and_clipboard_guard."""

from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path

from core.byte_cap_media_and_clipboard_guard import (
    MAX_DRIVE_QUEUE_EVIDENCE_BYTES,
    MAX_PEAK_VRAM_MIB,
    evaluate_clipboard_auto_copy,
    validate_offline_evidence_file,
    validate_shared_workstation_budget,
)


class ByteCapMediaAndClipboardGuardTest(unittest.TestCase):
    def test_workstation_budget_accepts_bounded_affinity_and_vram(self) -> None:
        dec = validate_shared_workstation_budget([0, 1, 2, 3], 4_200, available_cpu_count=16)
        self.assertTrue(dec.allowed)
        self.assertEqual(dec.bounded_affinity_mask, (0, 1, 2, 3))

    def test_workstation_budget_rejects_excess_cores_and_vram(self) -> None:
        too_many_cores = validate_shared_workstation_budget([0, 1, 2, 3, 4], 2_000, available_cpu_count=16)
        self.assertFalse(too_many_cores.allowed)
        over_vram = validate_shared_workstation_budget([0, 1], MAX_PEAK_VRAM_MIB + 1, available_cpu_count=16)
        self.assertFalse(over_vram.allowed)

    def test_clipboard_firewall_blocks_silent_and_excluded_package(self) -> None:
        self.assertFalse(evaluate_clipboard_auto_copy(False, False, 1024).allowed)
        self.assertFalse(evaluate_clipboard_auto_copy(True, True, 1024).allowed)
        self.assertFalse(evaluate_clipboard_auto_copy(True, False, MAX_DRIVE_QUEUE_EVIDENCE_BYTES + 1).allowed)
        self.assertTrue(evaluate_clipboard_auto_copy(True, False, 2048).allowed)

    def test_offline_evidence_file_rejects_symlink_and_oversize(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ok_file = Path(tmp) / "clip.mp4"
            ok_file.write_bytes(b"ftyp" + b"0" * 128)
            self.assertTrue(validate_offline_evidence_file(ok_file).allowed)

            sym = Path(tmp) / "sym.mp4"
            os.symlink(ok_file, sym)
            self.assertFalse(validate_offline_evidence_file(sym).allowed)

            self.assertFalse(validate_offline_evidence_file(ok_file, max_bytes=32).allowed)


if __name__ == "__main__":
    unittest.main()
