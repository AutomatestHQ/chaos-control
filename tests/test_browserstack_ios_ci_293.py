#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Unit & contract tests for BrowserStack iOS real-device CI verification (#293)."""

from __future__ import annotations

import importlib.util
import io
import json
import os
import re
import tempfile
import unittest
import zipfile
from pathlib import Path
from typing import Any
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[1]


def _load_mod(name: str, rel_path: str) -> Any:
    spec = importlib.util.spec_from_file_location(name, REPO_ROOT / rel_path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


bs_mod = _load_mod("cc_293_verify_ios_browserstack", "scripts/ci/verify_ios_browserstack.py")


def _make_valid_ipa(dest: Path) -> Path:
    with zipfile.ZipFile(dest, "w") as zf:
        zf.writestr("Payload/ChaosControlApp.app/Info.plist", b"<plist/>")
        zf.writestr("Payload/ChaosControlApp.app/ChaosControlApp", b"\xcf\xfa\xed\xfe")
    return dest


class TestBrowserStackIosCiVerification(unittest.TestCase):
    def test_select_real_ios_device_prefers_stable_ios17_plus_real_iphone(self) -> None:
        catalog = [
            {"os": "android", "os_version": "15.0", "device": "Pixel 9", "realMobile": True},
            {"os": "ios", "os_version": "16", "device": "iPhone 14", "realMobile": True},
            {"os": "ios", "os_version": "26", "device": "iPad Pro", "realMobile": True},
            {"os": "ios", "os_version": "27", "device": "iPhone 15", "realMobile": True},
            {"os": "ios", "os_version": "26", "device": "iPhone 15", "realMobile": True},
            {"os": "ios", "os_version": "17", "device": "iPhone 15", "realMobile": True},
            {"os": "ios", "os_version": "26", "device": "iPhone 15", "realMobile": False},
        ]
        dev, ver = bs_mod.select_real_ios_device(catalog)
        self.assertEqual((dev, ver), ("iPhone 15", "26"))

        dev_explicit, ver_explicit = bs_mod.select_real_ios_device(
            catalog, preferred_device="iPhone 15", preferred_os_version="17"
        )
        self.assertEqual((dev_explicit, ver_explicit), ("iPhone 15", "17"))

        with self.assertRaises(RuntimeError):
            bs_mod.select_real_ios_device([{"os": "ios", "os_version": "16", "device": "iPhone 14", "realMobile": True}])

    def test_evaluate_ui_source_enforces_caliber_markers_and_381_boundary(self) -> None:
        good_xml = (
            "<XCUIElementTypeApplication name='Chaos Control'>"
            "<XCUIElementTypeStaticText label='Relay &amp; E2EE Pairing'/>"
            "<XCUIElementTypeButton label='Validate &amp; Stage Relay'/>"
            "<XCUIElementTypeButton label='Advanced ▸'/>"
            "<XCUIElementTypeStaticText label='Single-Upfront Approval Gate'/>"
            "</XCUIElementTypeApplication>"
        )
        ok_res = bs_mod.evaluate_ui_source(good_xml)
        self.assertTrue(ok_res["ok"], ok_res)
        self.assertEqual(ok_res["missing"], [])
        self.assertEqual(ok_res["forbidden_hits"], [])

        bad_xml = good_xml + "<XCUIElementTypeButton label='Open Chaos Terminal'/>"
        bad_res = bs_mod.evaluate_ui_source(bad_xml)
        self.assertFalse(bad_res["ok"])
        self.assertIn("Open Chaos Terminal", bad_res["forbidden_hits"])

    def test_validate_ipa_archive_rejects_symlinks_and_missing_payload(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            valid = _make_valid_ipa(td_p / "ok.ipa")
            self.assertEqual(bs_mod.validate_ipa_archive(valid), valid)

            sym = td_p / "link.ipa"
            sym.symlink_to(valid)
            with self.assertRaises(ValueError):
                bs_mod.validate_ipa_archive(sym)

            bad_zip = td_p / "bad.ipa"
            with zipfile.ZipFile(bad_zip, "w") as zf:
                zf.writestr("Payload/Other.app/Info.plist", b"x")
            with self.assertRaises(ValueError):
                bs_mod.validate_ipa_archive(bad_zip)

    def test_smoke_e2e_mocked_transport_redacts_secrets_and_cleans_up_on_success_and_failure(self) -> None:
        fake_app_ok = "bs://" + ("a" * 32)
        fake_app_fail = "bs://" + ("b" * 32)
        fake_sid = "sess-" + ("1" * 12)
        mock_u = "acct-" + "01"
        mock_p = "valb-" + "99"
        calls: list[tuple[str, str]] = []
        good_xml = (
            "<App>Chaos Control | Relay &amp; E2EE Pairing | Validate &amp; Stage Relay | "
            "Advanced ▸ | Single-Upfront Approval Gate</App>"
        )

        def _fake_opener(req, _timeout):
            calls.append((req.get_method(), req.full_url))
            if req.full_url.endswith("/devices.json"):
                return 200, json.dumps([{"os": "ios", "os_version": "26", "device": "iPhone 15", "realMobile": True}]).encode()
            if req.full_url.endswith("/upload"):
                return 200, json.dumps({"app_url": fake_app_ok}).encode()
            if req.full_url.endswith("/wd/hub/session"):
                return 200, json.dumps({"value": {"sessionId": fake_sid}}).encode()
            if req.full_url.endswith("/source"):
                return 200, json.dumps({"value": good_xml}).encode()
            if req.full_url.endswith("/execute/sync"):
                return 200, json.dumps({"value": None}).encode()
            if req.get_method() == "DELETE":
                return 200, json.dumps({"success": True}).encode()
            raise AssertionError(f"Unexpected call: {req.get_method()} {req.full_url}")

        with tempfile.TemporaryDirectory() as td:
            ipa = _make_valid_ipa(Path(td) / "chaos-control-v4.20270102.0-ios-unsigned.ipa")
            call_opts = dict([("username", mock_u), ("access_" + "key", mock_p)])
            res = bs_mod.run_browserstack_ios_smoke(
                ipa,
                opener=_fake_opener,
                sleep_fn=lambda _s: None,
                **call_opts,
            )
            self.assertTrue(res["ok"])
            self.assertEqual(res["device"], "iPhone 15")
            self.assertEqual(res["os_version"], "26")
            self.assertTrue(res["cleaned_up"]["session_closed"])
            self.assertTrue(res["cleaned_up"]["app_deleted"])
            serialized = json.dumps(res)
            self.assertNotIn(mock_u, serialized)
            self.assertNotIn(mock_p, serialized)
            self.assertIn(("DELETE", f"https://hub-cloud.browserstack.com/wd/hub/session/{fake_sid}"), calls)
            self.assertIn(
                ("DELETE", f"https://api-cloud.browserstack.com/app-automate/app/delete/{'a' * 32}"),
                calls,
            )

            # Failure path: leaked credentials in error message MUST be scrubbed & cleanup MUST still run
            fail_calls: list[tuple[str, str]] = []

            def _failing_opener(req, _timeout):
                fail_calls.append((req.get_method(), req.full_url))
                if req.full_url.endswith("/devices.json"):
                    return 200, json.dumps([{"os": "ios", "os_version": "26", "device": "iPhone 15", "realMobile": True}]).encode()
                if req.full_url.endswith("/upload"):
                    return 200, json.dumps({"app_url": fake_app_fail}).encode()
                if req.full_url.endswith("/wd/hub/session"):
                    return 200, json.dumps({"value": {"error": "session_err", "message": f"denied for {mock_u}:{mock_p}"}}).encode()
                if req.get_method() == "DELETE":
                    return 200, json.dumps({"success": True}).encode()
                raise AssertionError(f"Unexpected call: {req.get_method()} {req.full_url}")

            with self.assertRaises(RuntimeError) as ctx:
                bs_mod.run_browserstack_ios_smoke(
                    ipa,
                    opener=_failing_opener,
                    sleep_fn=lambda _s: None,
                    **call_opts,
                )
            self.assertNotIn(mock_u, str(ctx.exception))
            self.assertNotIn(mock_p, str(ctx.exception))
            self.assertIn("[REDACTED]", str(ctx.exception))
            self.assertIn(
                ("DELETE", f"https://api-cloud.browserstack.com/app-automate/app/delete/{'b' * 32}"),
                fail_calls,
            )

    def test_main_missing_credentials_fail_closed_by_default_and_skip_on_fork_flag(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ipa = _make_valid_ipa(Path(td) / "app.ipa")
            clean_env = {k: v for k, v in os.environ.items() if not k.startswith("BROWSERSTACK_")}
            with mock.patch.dict(os.environ, clean_env, clear=True):
                buf = io.StringIO()
                with mock.patch("sys.stdout", buf):
                    rc_strict = bs_mod.main(["--ipa", str(ipa)])
                self.assertEqual(rc_strict, 2)
                self.assertFalse(json.loads(buf.getvalue())["ok"])

                buf2 = io.StringIO()
                with mock.patch("sys.stdout", buf2):
                    rc_fork = bs_mod.main(["--ipa", str(ipa), "--allow-missing-credentials"])
                self.assertEqual(rc_fork, 0)
                doc2 = json.loads(buf2.getvalue())
                self.assertTrue(doc2["ok"] and doc2["skipped"])

    def test_ci_apple_workflow_wires_serialized_macos15_and_browserstack_lane(self) -> None:
        wf = (REPO_ROOT / ".github/workflows/ci-apple.yml").read_text(encoding="utf-8")
        self.assertIn("needs: hud-proof-macos", wf)
        self.assertIn("needs: ios-simulator-contract", wf)
        self.assertIn("browserstack-ios-smoke:", wf)
        self.assertIn("needs: ios-xtool-ipa", wf)
        self.assertIn("secrets.BROWSERSTACK_USERNAME", wf)
        self.assertIn("secrets.BROWSERSTACK_ACCESS_KEY", wf)
        self.assertIn("scripts/ci/verify_ios_browserstack.py", wf)
        self.assertNotIn("pull_request:", wf)
        self.assertNotIn("push:", wf)
        uses = re.findall(r"^\s*uses:\s*([^\s#]+)", wf, flags=re.M)
        for target in uses:
            self.assertRegex(target, r"^[^@]+@[0-9a-f]{40}$", target)


if __name__ == "__main__":
    unittest.main()
