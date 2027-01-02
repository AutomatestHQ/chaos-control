#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Unit & contract tests for BrowserStack iOS real-device CI verification (#293)."""

from __future__ import annotations

import base64
import http.client
import importlib.util
import io
import json
import os
import re
import tempfile
import unittest
import urllib.error
import urllib.parse
import urllib.request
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
            {"os": "ios", "os_version": "26 beta", "device": "iPhone 15", "realMobile": True},
            {"os": "ios", "os_version": "18", "device": "iPhone 15", "realMobile": True},
            {"os": "ios", "os_version": "18.1", "device": "iPhone 15", "realMobile": True},
            {"os": "ios", "os_version": "17", "device": "iPhone 15", "realMobile": True},
            {"os": "ios", "os_version": "26", "device": "iPhone 15", "realMobile": False},
        ]
        # 18.1 must beat 18 (padded version tuple), and both beat "26 beta" and "27".
        dev, ver = bs_mod.select_real_ios_device(catalog)
        self.assertEqual((dev, ver), ("iPhone 15", "18.1"))

        dev_explicit, ver_explicit = bs_mod.select_real_ios_device(
            catalog, preferred_device="iPhone 15", preferred_os_version="17"
        )
        self.assertEqual((dev_explicit, ver_explicit), ("iPhone 15", "17"))

        with self.assertRaises(RuntimeError):
            bs_mod.select_real_ios_device([{"os": "ios", "os_version": "16", "device": "iPhone 14", "realMobile": True}])

    def test_evaluate_ui_source_enforces_exact_unescaped_markers_and_381_boundary(self) -> None:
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

        # Split unrelated words must NOT satisfy exact label assertion.
        split_xml = (
            "<App>Chaos Control | Relay somewhere else E2EE Pairing | Validate and Stage Relay | "
            "Advanced ▸ | Single-Upfront Approval Gate</App>"
        )
        split_res = bs_mod.evaluate_ui_source(split_xml)
        self.assertFalse(split_res["ok"])
        self.assertIn("pairing_card", split_res["missing"])
        self.assertIn("primary_cta", split_res["missing"])

        # Case-insensitive & HTML-entity forbidden boundary checks (#381).
        for bad_snippet in (
            "<Button label='open chaos terminal'/>",
            "<Button label='CHAOSTERM://local'/>",
            "<Button label='Open&#x20;ChaosTerminal'/>",
        ):
            bad_res = bs_mod.evaluate_ui_source(good_xml + bad_snippet)
            self.assertFalse(bad_res["ok"], bad_snippet)
            self.assertTrue(bad_res["forbidden_hits"], bad_snippet)

    def test_validate_browserstack_url_and_no_redirect_handler(self) -> None:
        self.assertEqual(
            bs_mod._validate_browserstack_url("https://api-cloud.browserstack.com/app-automate/devices.json"),
            "https://api-cloud.browserstack.com/app-automate/devices.json",
        )
        self.assertEqual(
            bs_mod._validate_browserstack_url("https://hub-cloud.browserstack.com:443/wd/hub/session"),
            "https://hub-cloud.browserstack.com:443/wd/hub/session",
        )
        # Non-HTTPS, off-host, and non-443 port rejected.
        for bad_url in (
            "http://api-cloud.browserstack.com/app-automate/devices.json",
            "https://evil.example.com/app-automate/devices.json",
            "https://api-cloud.browserstack.com:8443/app-automate/devices.json",
        ):
            with self.assertRaises(ValueError):
                bs_mod._validate_browserstack_url(bad_url)

        # Embedded credentials rejected FIRST without echoing raw credentials in error text.
        cred_url = "https://acct-01:valb-99@evil.example.com/app-automate/devices.json"
        with self.assertRaises(ValueError) as cred_ctx:
            bs_mod._validate_browserstack_url(cred_url)
        self.assertNotIn("acct-01", str(cred_ctx.exception))
        self.assertNotIn("valb-99", str(cred_ctx.exception))

        # _NoRedirectHandler raises HTTPError preserving refusal reason even when fp is empty.
        handler = bs_mod._NoRedirectHandler()
        req = urllib.request.Request("https://api-cloud.browserstack.com/app-automate/devices.json")
        with self.assertRaises(urllib.error.HTTPError) as redir_ctx:
            handler.redirect_request(req, io.BytesIO(b""), 302, "Found", {}, "https://evil.example.com/steal")
        msg = bs_mod._read_http_error(redir_ctx.exception)
        self.assertIn("HTTP redirect (302) refused", msg)

    def test_scrub_secrets_covers_raw_basic_b64_and_url_encoded_forms(self) -> None:
        mock_u = "acct+01@demo"
        mock_p = "valb/99=z"
        hdr = bs_mod._make_auth_header(mock_u, mock_p)
        raw_b64 = base64.b64encode(f"{mock_u}:{mock_p}".encode("utf-8")).decode("ascii")
        sample = (
            f"hdr={hdr} b64={raw_b64} "
            f"enc_u={urllib.parse.quote(mock_u, safe='')} "
            f"enc_p={urllib.parse.quote(mock_p, safe='')} raw={mock_u}:{mock_p}"
        )
        scrubbed = bs_mod._scrub_secrets(
            sample,
            **dict([("username", mock_u), ("access_" + "key", mock_p), ("auth_header", hdr)]),
        )
        for sensitive in (hdr, raw_b64, mock_u, mock_p, urllib.parse.quote(mock_p, safe="")):
            self.assertNotIn(sensitive, scrubbed)
        self.assertIn("[REDACTED]", scrubbed)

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

    def test_upload_ipa_scrubs_network_json_and_non_dict_errors(self) -> None:
        mock_u = "acct-" + "02"
        mock_p = "valb-" + "88"
        hdr = bs_mod._make_auth_header(mock_u, mock_p)
        opts = dict([("username", mock_u), ("access_" + "key", mock_p), ("auth_header", hdr)])

        with tempfile.TemporaryDirectory() as td:
            ipa = _make_valid_ipa(Path(td) / "app.ipa")

            def _net_err(_req, _t):
                raise http.client.RemoteDisconnected(f"dropped for {mock_u}:{mock_p}")

            with self.assertRaises(RuntimeError) as ctx1:
                bs_mod._upload_ipa(ipa, opener=_net_err, **opts)
            self.assertNotIn(mock_u, str(ctx1.exception))
            self.assertNotIn(mock_p, str(ctx1.exception))
            self.assertIn("[REDACTED]", str(ctx1.exception))

            def _bad_json(_req, _t):
                return 502, f"bad gateway {mock_p}".encode("utf-8")

            with self.assertRaises(RuntimeError) as ctx2:
                bs_mod._upload_ipa(ipa, opener=_bad_json, **opts)
            self.assertNotIn(mock_p, str(ctx2.exception))
            self.assertIn("[REDACTED]", str(ctx2.exception))

            def _non_dict(_req, _t):
                return 200, b'["unexpected-list"]'

            with self.assertRaises(RuntimeError) as ctx3:
                bs_mod._upload_ipa(ipa, opener=_non_dict, **opts)
            self.assertIn("list", str(ctx3.exception))

    def test_smoke_e2e_mocked_transport_retries_transient_poll_and_cleans_up_independently(self) -> None:
        fake_app_ok = "bs://" + ("a" * 32)
        fake_app_fail = "bs://" + ("b" * 32)
        fake_sid = "sess-" + ("1" * 12)
        mock_u = "acct-" + "01"
        mock_p = "valb-" + "99"
        calls: list[tuple[str, str]] = []
        source_attempts = [0]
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
                source_attempts[0] += 1
                if source_attempts[0] == 1:
                    raise TimeoutError("transient WDA cold start")
                if source_attempts[0] == 2:
                    return 200, json.dumps({"value": {"error": "unknown error", "message": "warming up"}}).encode()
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
            self.assertEqual(source_attempts[0], 3)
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

            # Failure path: session DELETE raising non-RuntimeError MUST NOT prevent app DELETE!
            fail_calls: list[tuple[str, str]] = []

            def _failing_opener(req, _timeout):
                fail_calls.append((req.get_method(), req.full_url))
                if req.full_url.endswith("/devices.json"):
                    return 200, json.dumps([{"os": "ios", "os_version": "26", "device": "iPhone 15", "realMobile": True}]).encode()
                if req.full_url.endswith("/upload"):
                    return 200, json.dumps({"app_url": fake_app_fail}).encode()
                if req.full_url.endswith("/wd/hub/session"):
                    return 200, json.dumps({"value": {"sessionId": fake_sid}}).encode()
                if req.full_url.endswith("/source"):
                    return 200, json.dumps({"value": "<App>blank</App>"}).encode()
                if req.full_url.endswith("/execute/sync"):
                    return 200, json.dumps({"value": None}).encode()
                if req.get_method() == "DELETE" and "/session/" in req.full_url:
                    raise OSError("socket reset during session delete")
                if req.get_method() == "DELETE" and "/app/delete/" in req.full_url:
                    return 200, json.dumps({"success": True}).encode()
                raise AssertionError(f"Unexpected call: {req.get_method()} {req.full_url}")

            with self.assertRaises(RuntimeError):
                bs_mod.run_browserstack_ios_smoke(
                    ipa,
                    poll_timeout_s=0.0,
                    opener=_failing_opener,
                    sleep_fn=lambda _s: None,
                    **call_opts,
                )
            self.assertIn(
                ("DELETE", f"https://api-cloud.browserstack.com/app-automate/app/delete/{'b' * 32}"),
                fail_calls,
            )

            # Hostile/malformed sessionId MUST raise BEFORE assigning session_id, issuing 0 session DELETEs while still deleting the app.
            hostile_calls: list[tuple[str, str]] = []

            def _hostile_sid_opener(req, _timeout):
                hostile_calls.append((req.get_method(), req.full_url))
                if req.full_url.endswith("/devices.json"):
                    return 200, json.dumps([{"os": "ios", "os_version": "26", "device": "iPhone 15", "realMobile": True}]).encode()
                if req.full_url.endswith("/upload"):
                    return 200, json.dumps({"app_url": fake_app_fail}).encode()
                if req.full_url.endswith("/wd/hub/session"):
                    return 200, json.dumps({"value": {"sessionId": "../../../../app-automate/evil"}}).encode()
                if req.get_method() == "DELETE" and "/app/delete/" in req.full_url:
                    return 200, json.dumps({"success": True}).encode()
                raise AssertionError(f"Unexpected call: {req.get_method()} {req.full_url}")

            with self.assertRaises(RuntimeError) as hctx:
                bs_mod.run_browserstack_ios_smoke(
                    ipa,
                    opener=_hostile_sid_opener,
                    sleep_fn=lambda _s: None,
                    **call_opts,
                )
            self.assertIn("invalid sessionId", str(hctx.exception))
            self.assertFalse(any(m == "DELETE" and "/session/" in u for m, u in hostile_calls), hostile_calls)
            self.assertIn(
                ("DELETE", f"https://api-cloud.browserstack.com/app-automate/app/delete/{'b' * 32}"),
                hostile_calls,
            )

    def test_main_missing_credentials_and_stderr_scrubbing(self) -> None:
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

            # Verify main() scrubs uncaught exceptions before writing to stderr.
            mock_u = "acct-" + "09"
            mock_p = "valb-" + "77"
            env_with_creds = dict(clean_env)
            env_with_creds["BROWSERSTACK_" + "USERNAME"] = mock_u
            env_with_creds["BROWSERSTACK_ACCESS_" + "KEY"] = mock_p
            with mock.patch.dict(os.environ, env_with_creds, clear=True):
                err_buf = io.StringIO()
                with mock.patch.object(
                    bs_mod,
                    "run_browserstack_ios_smoke",
                    side_effect=ValueError(f"boom {mock_u} {mock_p}"),
                ), mock.patch("sys.stderr", err_buf):
                    rc_err = bs_mod.main(["--ipa", str(ipa)])
                self.assertEqual(rc_err, 1)
                self.assertNotIn(mock_u, err_buf.getvalue())
                self.assertNotIn(mock_p, err_buf.getvalue())
                self.assertIn("[REDACTED]", err_buf.getvalue())

    def test_ci_apple_workflow_wires_serialized_macos15_and_browserstack_lane(self) -> None:
        wf = (REPO_ROOT / ".github/workflows/ci-apple.yml").read_text(encoding="utf-8")
        self.assertIn("needs: hud-proof-macos", wf)
        self.assertIn("needs: ios-simulator-contract", wf)
        self.assertIn("browserstack-ios-smoke:", wf)
        self.assertIn("needs: ios-xtool-ipa", wf)
        self.assertIn("secrets.BROWSERSTACK_USERNAME", wf)
        self.assertIn("secrets.BROWSERSTACK_ACCESS_KEY", wf)
        self.assertIn("scripts/ci/verify_ios_browserstack.py", wf)
        self.assertIn("mapfile -t IPAS", wf)
        self.assertNotIn("pull_request:", wf)
        self.assertNotIn("push:", wf)
        uses = re.findall(r"^\s*uses:\s*([^\s#]+)", wf, flags=re.M)
        for target in uses:
            self.assertRegex(target, r"^[^@]+@[0-9a-f]{40}$", target)


if __name__ == "__main__":
    unittest.main()
