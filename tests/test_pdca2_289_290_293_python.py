#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Focused tests for WS-CTL-2A (#289, #290 Python hints, #293 CI registration)."""
from __future__ import annotations

import importlib.util
from pathlib import Path
import sys
import unittest

_ROOT = Path(__file__).resolve().parents[1]
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from security import chaos_crypto  # noqa: E402


def _load_module(name: str, rel_path: str):
    spec = importlib.util.spec_from_file_location(name, _ROOT / rel_path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


_RELAY = _load_module("chaos_control_relay_pdca2_test", "relay-server/chaos_control_relay.py")
_SINGLE_LAW = _load_module("check_single_approval_law_pdca2_test", "scripts/ci/check_single_approval_law.py")
_BUNDLE = _load_module("verify_desktop_bundle_pdca2_test", "scripts/ci/verify_desktop_bundle.py")

_WAVE1_MODULES = (
    "core/version_resolver.py",
    "core/apple_tier1_client_contract.py",
    "core/ios_replaykit_and_guide_hud_guard.py",
    "desktop-agent/macos_host_parity_contract.py",
    "desktop-agent/ios_wireless_xpc_and_zeromac_ci_contract.py",
)

_EXPECTED_HINTS = {
    "long_press": "Use cmd='tap' with long_press_ms in [0, 5000]",
    "replace_text": "Use cmd='type' with replace_existing=true (or ui.replace_text)",
}


class TestPdca2PythonSlice(unittest.TestCase):
    def test_wave1_modules_registered_without_duplicates(self) -> None:
        runtime_files = _SINGLE_LAW.RUNTIME_PYTHON_FILES
        bundle_files = _BUNDLE.REQUIRED_CORE_FILES
        self.assertEqual(len(runtime_files), len(set(runtime_files)))
        self.assertEqual(len(bundle_files), len(set(bundle_files)))
        for mod_path in _WAVE1_MODULES:
            self.assertIn(mod_path, runtime_files)
            self.assertIn(mod_path, bundle_files)
            self.assertTrue((_ROOT / mod_path).is_file(), mod_path)

    def test_mobile_allowlist_unchanged_and_hints_fail_closed_crypto(self) -> None:
        for alias, hint in _EXPECTED_HINTS.items():
            self.assertNotIn(alias, chaos_crypto.SHARED_V3_COMMANDS)
            self.assertNotIn(alias, chaos_crypto.MOBILE_ALLOWED_V3_COMMANDS)
            for variant in (alias, alias.upper()):
                with self.assertRaises(chaos_crypto.ChaosSecurityError) as ctx:
                    chaos_crypto.validate_task_commands_v3(
                        {"steps": [{"cmd": variant}]},
                        target_slot="mobile",
                    )
                self.assertEqual(ctx.exception.code, "CWE78_CMD_REJECTED")
                self.assertIn(f". Hint: {hint}", str(ctx.exception))

            # Desktop slot must not emit mobile-specific hint
            with self.assertRaises(chaos_crypto.ChaosSecurityError) as dctx:
                chaos_crypto.validate_task_commands_v3(
                    {"steps": [{"cmd": alias}]},
                    target_slot="desktop",
                )
            self.assertEqual(dctx.exception.code, "CWE78_CMD_REJECTED")
            self.assertNotIn("Hint:", str(dctx.exception))

        # Hint map must be immutable
        with self.assertRaises(TypeError):
            chaos_crypto.MOBILE_CMD_ALIAS_HINTS["foo"] = "bar"  # type: ignore[index]

    def test_mobile_allowlist_unchanged_and_hints_fail_closed_relay(self) -> None:
        for alias, hint in _EXPECTED_HINTS.items():
            self.assertNotIn(alias, _RELAY._FALLBACK_ALLOWED_MOBILE_V3)
            for variant in (alias, alias.upper()):
                with self.assertRaises(ValueError) as ctx:
                    _RELAY._fallback_validate_mobile_task({"steps": [{"cmd": variant}]})
                msg = str(ctx.exception)
                self.assertTrue(msg.startswith("CWE78_CMD_REJECTED:"), msg)
                self.assertIn(f". Hint: {hint}", msg)

        with self.assertRaises(TypeError):
            _RELAY._MOBILE_CMD_ALIAS_HINTS["foo"] = "bar"  # type: ignore[index]

        self.assertEqual(_RELAY._lease_err_code("MISSING_FIELD: x"), "MISSING_FIELD")
        self.assertEqual(_RELAY._lease_err_code("CWE78_CMD_REJECTED: bad"), "CWE78_CMD_REJECTED")

    def test_phase0_rejects_auto_relaunch_and_classifies_mutating(self) -> None:
        for bad_step in (
            {"cmd": "tree", "auto_relaunch": True},
            {"cmd": "screenshot", "auto_relaunch": "true"},
            {"cmd": "tree", "auto_relaunch": 0},
        ):
            with self.assertRaises(chaos_crypto.ReadOnlyViolationError) as cctx:
                chaos_crypto.validate_phase0_investigate_steps([bad_step], slot="mobile")
            self.assertIn("auto_relaunch", str(cctx.exception))

            with self.assertRaises(_RELAY.Phase0MutationForbiddenError) as rctx:
                _RELAY._validate_phase0_step_fallback(bad_step, 0, slot="mobile")
            self.assertIn("PHASE0_MUTATION_FORBIDDEN", str(rctx.exception))
            self.assertIn("auto_relaunch", str(rctx.exception))

            self.assertTrue(_RELAY._is_mutating_rpc_payload(bad_step, slot="mobile"))

        ok_step = {"cmd": "tree", "auto_relaunch": False}
        self.assertEqual(
            chaos_crypto.validate_phase0_investigate_steps([ok_step], slot="mobile"),
            [ok_step],
        )
        _RELAY._validate_phase0_step_fallback(ok_step, 0, slot="mobile")
        self.assertFalse(_RELAY._is_mutating_rpc_payload(ok_step, slot="mobile"))


if __name__ == "__main__":
    unittest.main()
