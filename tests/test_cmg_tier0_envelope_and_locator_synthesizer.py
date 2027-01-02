# SPDX-License-Identifier: MIT
"""Unit tests for core.cmg_tier0_envelope_and_locator_synthesizer (Wave CMG-CTL-E1)."""

from __future__ import annotations

import os
from pathlib import Path
import tempfile
import unittest

from core.cmg_tier0_envelope_and_locator_synthesizer import (
    APP_VERSION,
    APP_VERSION_CODE,
    MAX_APPROVALS,
    MAX_CARTRIDGE_BYTES,
    resolve_pointer_node,
    scrub_excluded_packages,
    synthesize_envelope_v32,
    verify_cartridge_nofollow,
)


class TestCmgTier0Envelope(unittest.TestCase):
    def setUp(self) -> None:
        self.tree = [
            {"package": "com.android.banking", "resourceId": "pin_box", "text": "SECRET"},
            {"package": "com.android.banking.debug", "resourceId": "pin2", "text": "SECRET2"},
            {
                "package": "com.app.demo",
                "resourceId": "btn_ok",
                "contentDesc": "Confirm",
                "normX": 0.4,
                "normY": 0.8,
            },
        ]

    def test_scrub_and_synthesize_3tier(self) -> None:
        env = synthesize_envelope_v32("tap", "@n1", self.tree, entropy_bits=0.2)
        self.assertEqual(env["status"], "OK")
        self.assertEqual(env["max_approvals"], MAX_APPROVALS)
        self.assertEqual(env["app_version"], APP_VERSION)
        self.assertEqual(env["version_code"], APP_VERSION_CODE)
        self.assertEqual(env["vram_mib"], 0)
        self.assertEqual(env["locator_tiers"]["tier1_a11y"]["resourceId"], "btn_ok")

    def test_scrub_strips_subpackages_cf_obfuscation_and_inline_secrets(self) -> None:
        nodes = [
            {"package": "COM.ANDROID.BANK\u200bING", "text": "PIN"},
            {"package": "com.android.\uff42anking", "text": "PIN2"},
            {"package": "com.android.bank\x01ing", "text": "PIN3"},
            {"package": "com.app.demo", "text": "Email alice@example.com Authorization: Bearer secret123456"},
        ]
        cleaned = scrub_excluded_packages(nodes)
        self.assertEqual(len(cleaned), 1)
        self.assertNotIn("alice@example.com", str(cleaned[0]["text"]))
        self.assertNotIn("secret123456", str(cleaned[0]["text"]))

    def test_escalation_adr003_swipe_and_strict_validation(self) -> None:
        esc = synthesize_envelope_v32("tap", "@n1", self.tree, entropy_bits=1.8, tau_bits=1.5)
        self.assertEqual(esc["status"], "ESCALATE")
        self.assertIn("Dexter-1-0.8B", str(esc["target_model"]))

        with self.assertRaises(ValueError):
            synthesize_envelope_v32("swipe", "@n1", self.tree, 0.2, swipe_px=80, swipe_ms=100)
        ok = synthesize_envelope_v32("swipe", "@n1", self.tree, 0.2, swipe_px=200, swipe_ms=250)
        self.assertEqual(ok["status"], "OK")

        # NaN entropy, bool approvals, unicode superscript pointer must all fail closed.
        with self.assertRaises(ValueError):
            synthesize_envelope_v32("tap", "@n1", self.tree, entropy_bits=float("nan"))
        with self.assertRaises(ValueError):
            synthesize_envelope_v32("tap", "@n1", self.tree, entropy_bits=0.1, approvals_requested=2)
        with self.assertRaises(ValueError):
            resolve_pointer_node("@n\u00b2", self.tree)
        with self.assertRaises(ValueError):
            resolve_pointer_node("@n01", self.tree)

    def test_verify_cartridge_nofollow_enforces_size_traversal_and_symlink_rules(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            good = root / "tier0.cmg1"
            good.write_bytes(b"CMG1" + b"\x00" * 60)
            self.assertEqual(verify_cartridge_nofollow(good, allowed_root=root), 64)

            empty = root / "empty.cmg1"
            empty.write_bytes(b"")
            with self.assertRaises(ValueError):
                verify_cartridge_nofollow(empty, allowed_root=root)

            huge = root / "huge.cmg1"
            huge.write_bytes(b"x" * MAX_CARTRIDGE_BYTES)
            with self.assertRaises(ValueError):
                verify_cartridge_nofollow(huge, allowed_root=root)

            with self.assertRaises(ValueError):
                verify_cartridge_nofollow(f"{root}/../tier0.cmg1")

            if os.name == "posix":
                link = root / "link.cmg1"
                link.symlink_to(good)
                with self.assertRaises(ValueError):
                    verify_cartridge_nofollow(link, allowed_root=root)
                with self.assertRaises(ValueError):
                    verify_cartridge_nofollow(link)
                real_sub = root / "real_sub"
                real_sub.mkdir()
                nested = real_sub / "tier0.cmg1"
                nested.write_bytes(b"CMG1" + b"\x00" * 60)
                self.assertEqual(verify_cartridge_nofollow(nested, allowed_root=root), 64)
                sym_dir = root / "sym_sub"
                sym_dir.symlink_to(real_sub)
                with self.assertRaises(ValueError):
                    verify_cartridge_nofollow(sym_dir / "tier0.cmg1", allowed_root=root)
                with self.assertRaises(ValueError):
                    verify_cartridge_nofollow(sym_dir / "tier0.cmg1")


if __name__ == "__main__":
    unittest.main()
