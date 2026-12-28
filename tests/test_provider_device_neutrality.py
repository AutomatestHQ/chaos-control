#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Unit tests for Provider & Device-Name Neutrality CI Guard (#306)."""
from __future__ import annotations

import importlib.util
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]


def _load_neutrality_mod():
    p = REPO_ROOT / "scripts" / "ci" / "check_provider_device_neutrality.py"
    spec = importlib.util.spec_from_file_location("check_provider_device_neutrality", p)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class ProviderDeviceNeutralityTests(unittest.TestCase):
    def setUp(self) -> None:
        self.mod = _load_neutrality_mod()

    def test_repo_passes_neutrality_gate(self) -> None:
        errs = self.mod.audit_neutrality(REPO_ROOT)
        self.assertEqual(errs, [], f"Repository neutrality violations: {errs}")
        self.assertTrue((REPO_ROOT / "agent-client" / "chaos_control_client.py").is_file())
        self.assertTrue((REPO_ROOT / "agent-client" / "offline_drive_sealer.py").is_file())
        self.assertTrue((REPO_ROOT / "relay-server" / "install-workstation-relay.sh").is_file())
        self.assertFalse((REPO_ROOT / ("gem" + "ini-client")).exists())
        self.assertFalse((REPO_ROOT / "relay-server" / ("install-" + "r" + "og-relay.sh")).exists())

    def test_rejects_personal_device_names_in_content_and_paths(self) -> None:
        samples = [
            "s" + "25",
            "SM-S" + "928B",
            "r" + "og",
            "GA" + "401QM",
            "zeph" + "yrus",
        ]
        for token in samples:
            with tempfile.TemporaryDirectory(prefix="cc_neut_dev_") as td:
                root = Path(td)
                (root / "sample.py").write_text(f'NICKNAME = "{token}"\n', encoding="utf-8")
                errs = self.mod.audit_neutrality(root)
                self.assertTrue(errs, f"Expected personal device token {token!r} to fail neutrality")

        with tempfile.TemporaryDirectory(prefix="cc_neut_path_") as td:
            root = Path(td)
            bad_dir = root / ("gem" + "ini-client")
            bad_dir.mkdir()
            (bad_dir / "client.py").write_text("x = 1\n", encoding="utf-8")
            errs = self.mod.audit_neutrality(root)
            self.assertTrue(any("Forbidden vendor/device filename" in e for e in errs), errs)

    def test_rejects_disallowed_ui_branding_phrases(self) -> None:
        bad_ui_1 = "4. Live " + "Gem" + "ini RPC Audit Log"
        bad_ui_2 = "Sign in with " + "Goo" + "gle"
        for phrase in (bad_ui_1, bad_ui_2):
            with tempfile.TemporaryDirectory(prefix="cc_neut_ui_") as td:
                root = Path(td)
                (root / "ui.java").write_text(f'String s = "{phrase}";\n', encoding="utf-8")
                errs = self.mod.audit_neutrality(root)
                self.assertTrue(errs, f"Expected disallowed UI branding {phrase!r} to fail")

    def test_allows_narrow_sdk_and_chrome_exceptions(self) -> None:
        with tempfile.TemporaryDirectory(prefix="cc_neut_ok_") as td:
            root = Path(td)
            (root / "Sample.java").write_text(
                "import com." + "goo" + "gle.gson.Gson;\n"
                "import com." + "goo" + "gle.android.material.R;\n"
                'String title = "Live Agent RPC Audit Log";\n'
                'String auth = "Owner OIDC Sign-In";\n',
                encoding="utf-8",
            )
            (root / "ci.sh").write_text("apt-get install -y " + "goo" + "gle-chrome\n", encoding="utf-8")
            errs = self.mod.audit_neutrality(root)
            self.assertEqual(errs, [], f"Narrow allowed exceptions falsely flagged: {errs}")


if __name__ == "__main__":
    unittest.main()
