"""Unit and real-filesystem tests for O_NOFOLLOW artifact admission and BiDi/ANSI sanitization."""

from __future__ import annotations

import os
from pathlib import Path
import tempfile
import unittest

from core.artifact_trap_admission_and_terminal_sanitizer import (
    MAX_HEADER_BYTES,
    MAX_JSON_DEPTH,
    admit_artifact_metadata,
    inspect_artifact_path_nofollow,
    sanitize_terminal_text,
)


class TestArtifactTrapAdmissionAndTerminalSanitizer(unittest.TestCase):
    def test_admit_metadata_accepts_clean_regular_artifact(self) -> None:
        res = admit_artifact_metadata("dist/app.apk", False, True, 1024, 4)
        self.assertTrue(res["admit"])
        self.assertEqual(res["reasons"], [])

    def test_admit_metadata_rejects_all_six_trap_classes(self) -> None:
        res = admit_artifact_metadata(
            "../.git/hooks/pre-commit",
            True,
            False,
            MAX_HEADER_BYTES + 1,
            MAX_JSON_DEPTH + 1,
        )
        self.assertFalse(res["admit"])
        self.assertEqual(
            res["reasons"],
            ["SYMLINK_O_NOFOLLOW", "NON_REG", "TRAV", "GIT_HOOK", "HDR", "DEPTH"],
        )

    def test_admit_metadata_rejects_double_slash_git_hooks_and_windows_drive(self) -> None:
        res = admit_artifact_metadata("pkg/.GIT//HOOKS/post-checkout", False, True, 10, 1)
        self.assertFalse(res["admit"])
        self.assertIn("GIT_HOOK", res["reasons"])

        win_res = admit_artifact_metadata("C:\\Users\\example\\evil.apk", False, True, 10, 1)
        self.assertFalse(win_res["admit"])
        self.assertIn("TRAV", win_res["reasons"])

    def test_real_filesystem_nofollow_blocks_symlink_and_directory_traps(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            clean_file = root / "release.apk"
            clean_file.write_bytes(b"PK\x03\x04payload")
            ok_res = inspect_artifact_path_nofollow(clean_file, base_dir=root, header_bytes=128, json_depth=3)
            self.assertTrue(ok_res["admit"], ok_res)

            subdir = root / "dir_trap"
            subdir.mkdir()
            dir_res = inspect_artifact_path_nofollow(subdir, base_dir=root)
            self.assertFalse(dir_res["admit"])
            self.assertIn("NON_REG", dir_res["reasons"])

            hook_dir = root / ".git" / "hooks"
            hook_dir.mkdir(parents=True)
            hook_file = hook_dir / "post-merge"
            hook_file.write_text("#!/bin/sh\necho trap\n", encoding="utf-8")
            hook_res = inspect_artifact_path_nofollow(hook_file, base_dir=root)
            self.assertFalse(hook_res["admit"])
            self.assertIn("GIT_HOOK", hook_res["reasons"])

            if os.name == "posix":
                sym = root / "sym_trap.apk"
                sym.symlink_to(clean_file)
                sym_res = inspect_artifact_path_nofollow(sym, base_dir=root)
                self.assertFalse(sym_res["admit"])
                self.assertIn("SYMLINK_O_NOFOLLOW", sym_res["reasons"])
                self.assertIn("NON_REG", sym_res["reasons"])

    def test_sanitize_terminal_text_strips_ansi_controls_and_bidi_while_preserving_zwj(self) -> None:
        raw = "\x1b[31mA\x1b[0m\x1b]0;z\x07\r\n\t\x01\x7f\x85\u202eB\u2066C\u061c\u200d"
        self.assertEqual(sanitize_terminal_text(raw), "A\n\tBC\u200d")


if __name__ == "__main__":
    unittest.main()
