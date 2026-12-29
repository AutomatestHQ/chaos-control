#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Caliber v2.1 live UI wiring, launcher-name parity, and governance gate tests (#348)."""

from __future__ import annotations

import importlib.util
import json
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import unittest
import urllib.parse
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
DESKTOP_AGENT_DIR = REPO_ROOT / "desktop-agent"
JAVA_PKG_DIR = REPO_ROOT / "android-app/src/main/java/org/automatest/chaoscontrol"
CALIBER_JAVA_DIR = JAVA_PKG_DIR / "ui/caliber"

if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))
if str(DESKTOP_AGENT_DIR) not in sys.path:
    sys.path.insert(0, str(DESKTOP_AGENT_DIR))

import desktop_companion_ui as ui  # noqa: E402


def _load_module(name: str, path: Path) -> Any:
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def _copy_if_exists(src_root: Path, dst_root: Path, rel: str) -> None:
    src = src_root / rel
    if src.is_file():
        dst = dst_root / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, dst)


def _http_request(
    port: int,
    method: str,
    path: str,
    *,
    headers: dict[str, str] | None = None,
    body: bytes = b"",
) -> tuple[int, dict[str, list[str]], bytes]:
    with socket.create_connection(("127.0.0.1", port), timeout=5.0) as sock:
        hdrs = dict(headers) if headers is not None else {"Host": f"127.0.0.1:{port}"}
        if body and not any(k.lower() == "content-length" for k in hdrs):
            hdrs["Content-Length"] = str(len(body))
        hdrs["Connection"] = "close"
        req = f"{method} {path} HTTP/1.1\r\n"
        req += "".join(f"{k}: {v}\r\n" for k, v in hdrs.items())
        req += "\r\n"
        sock.sendall(req.encode("latin-1") + body)
        chunks: list[bytes] = []
        while True:
            chunk = sock.recv(65536)
            if not chunk:
                break
            chunks.append(chunk)
    head, _, resp_body = b"".join(chunks).partition(b"\r\n\r\n")
    lines = head.decode("latin-1").split("\r\n")
    status = int(lines[0].split(" ", 2)[1])
    resp_headers: dict[str, list[str]] = {}
    for line in lines[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            resp_headers.setdefault(k.strip().lower(), []).append(v.strip())
    return status, resp_headers, resp_body


class TestCaliberV21LiveWiring348(unittest.TestCase):
    def test_launcher_name_and_desktop_title_parity_fail_closed(self) -> None:
        theme_gate = _load_module(
            "_test_theme_gate_348",
            REPO_ROOT / "scripts/ci/check_caliber_ui_theme.py",
        )
        self.assertEqual(theme_gate.check_repo(REPO_ROOT), [])

        with tempfile.TemporaryDirectory(prefix="cc-348-launcher-") as td:
            root = Path(td)
            for rel_dir in (
                "android-app/src/main/java",
                "android-app/src/main/res",
                "docs/brand",
            ):
                src_d = REPO_ROOT / rel_dir
                if src_d.is_dir():
                    shutil.copytree(src_d, root / rel_dir)
            for rel in (
                "desktop-agent/guide_hud.py",
                "desktop-agent/desktop_companion_ui.py",
                "desktop-agent/caliber_desktop_kit.py",
            ):
                _copy_if_exists(REPO_ROOT, root, rel)

            self.assertEqual(theme_gate.check_repo(root), [])

            strings_fp = root / "android-app/src/main/res/values/strings.xml"
            orig_xml = strings_fp.read_text(encoding="utf-8")

            # Mutate app_name -> must fail closed.
            strings_fp.write_text(
                orig_xml.replace(
                    '<string name="app_name">Chaos Control</string>',
                    '<string name="app_name">ChaosControl</string>',
                ),
                encoding="utf-8",
            )
            errs = theme_gate.check_repo(root)
            self.assertTrue(any("app_name must be 'Chaos Control'" in e for e in errs), errs)

            # Mutate qs_tile_label -> must fail closed.
            strings_fp.write_text(
                orig_xml.replace(
                    '<string name="qs_tile_label">Chaos Control</string>',
                    '<string name="qs_tile_label">ChaosControl</string>',
                ),
                encoding="utf-8",
            )
            errs = theme_gate.check_repo(root)
            self.assertTrue(any("qs_tile_label must be 'Chaos Control'" in e for e in errs), errs)
            strings_fp.write_text(orig_xml, encoding="utf-8")

            # Mutate desktop_companion_ui title/APP_DISPLAY_NAME -> must fail closed.
            dcu_fp = root / "desktop-agent/desktop_companion_ui.py"
            orig_dcu = dcu_fp.read_text(encoding="utf-8")
            dcu_fp.write_text(
                orig_dcu.replace('APP_DISPLAY_NAME = "Chaos Control"', 'APP_DISPLAY_NAME = "ChaosControl"'),
                encoding="utf-8",
            )
            errs = theme_gate.check_repo(root)
            self.assertTrue(any("APP_DISPLAY_NAME" in e for e in errs), errs)
            dcu_fp.write_text(orig_dcu, encoding="utf-8")

            # Inject forbidden sapphire hex into desktop_companion_ui -> must fail closed.
            bad_hex = "#" + "00" + "5596"
            dcu_fp.write_text(orig_dcu + f'\n_BAD = "{bad_hex}"\n', encoding="utf-8")
            errs = theme_gate.check_repo(root)
            self.assertTrue(any("005596" in e for e in errs), errs)

    def test_dead_kit_and_ios_display_name_fail_closed(self) -> None:
        motion_gate = _load_module(
            "_test_motion_gate_348",
            REPO_ROOT / "scripts/ci/check_caliber_v21_motion_and_ux_laws.py",
        )
        self.assertEqual(motion_gate.check_repo(REPO_ROOT), [])

        with tempfile.TemporaryDirectory(prefix="cc-348-deadkit-") as td:
            root = Path(td)
            for rel in motion_gate.TARGET_FILES:
                _copy_if_exists(REPO_ROOT, root, rel)
            self.assertEqual(motion_gate.check_repo(root, run_javac=False), [])

            for activity_rel in (
                "android-app/src/main/java/org/automatest/chaoscontrol/MainActivity.java",
                "android-app/src/main/java/org/automatest/chaoscontrol/LiveScreenMirrorActivity.java",
            ):
                fp = root / activity_rel
                orig = fp.read_text(encoding="utf-8")
                self.assertIn("CaliberComponentKit.spec(", orig)
                fp.write_text(orig.replace("CaliberComponentKit.spec(", "CaliberDeadStub.spec("), encoding="utf-8")
                errs = motion_gate.check_repo(root, run_javac=False)
                fp.write_text(orig, encoding="utf-8")
                self.assertTrue(
                    any("CaliberComponentKit.spec(" in e and activity_rel in e for e in errs),
                    f"{activity_rel}: {errs}",
                )

            swift_fp = root / "ios-companion-app/ChaosControlIOS/UI/Caliber/CaliberControlKit.swift"
            orig_swift = swift_fp.read_text(encoding="utf-8")
            swift_fp.write_text(
                orig_swift.replace('appDisplayName: String = "Chaos Control"', 'appDisplayName: String = "ChaosControl"'),
                encoding="utf-8",
            )
            errs = motion_gate.check_repo(root, run_javac=False)
            swift_fp.write_text(orig_swift, encoding="utf-8")
            self.assertTrue(any("appDisplayName" in e for e in errs), errs)

    def test_java_caliber_kit_and_motion_spec_runtime_verifier(self) -> None:
        javac = shutil.which("javac")
        java = shutil.which("java")
        self.assertIsNotNone(javac)
        self.assertIsNotNone(java)

        with tempfile.TemporaryDirectory(prefix="cc-348-java-") as td:
            td_p = Path(td)
            verifier = td_p / "LiveWiringVerifier.java"
            verifier.write_text(
                """package org.automatest.chaoscontrol;

import org.automatest.chaoscontrol.ui.caliber.CaliberComponentKit;
import org.automatest.chaoscontrol.ui.caliber.CaliberComponentKit.ComponentId;
import org.automatest.chaoscontrol.ui.caliber.CaliberComponentKit.ComponentSpec;
import org.automatest.chaoscontrol.ui.caliber.CaliberComponentKit.ComponentState;
import org.automatest.chaoscontrol.ui.caliber.CaliberMotionSpec;
import org.automatest.chaoscontrol.ui.caliber.CaliberMotionSpec.MotionContext;

public final class LiveWiringVerifier {
    private static void require(boolean cond, String msg) {
        if (!cond) throw new AssertionError(msg);
    }

    public static void main(String[] args) {
        require(CaliberComponentKit.validateStateCoverage(false), "light coverage failed");
        require(CaliberComponentKit.validateStateCoverage(true), "dark coverage failed");

        require(CaliberComponentKit.validateSurface(1, false, true, true, 48, 0, 180), "valid surface rejected");
        require(!CaliberComponentKit.validateSurface(2, false, true, true, 48, 0, 180), "2 CTAs must fail");
        require(!CaliberComponentKit.validateSurface(1, true, true, false, 48, 0, 180), "unsplit destructive must fail");
        require(!CaliberComponentKit.validateSurface(1, false, true, true, 44, 0, 180), "44dp target must fail");
        require(!CaliberComponentKit.validateSurface(1, false, true, true, 48, 101, 180), "101ms ack must fail");
        require(!CaliberComponentKit.validateSurface(1, false, true, true, 48, 0, 381), "381ms settle must fail");

        require(CaliberMotionSpec.ANDROID_FITTS_MIN_DP == 48, "Fitts must be 48dp");
        require(CaliberMotionSpec.concentricOuterRadiusDp(6, 8) == 14, "card concentric radius");
        require(CaliberMotionSpec.concentricOuterRadiusDp(4, 6) == 10, "inset concentric radius");

        require(CaliberMotionSpec.confirmPulse(true).durationMs == 0, "confirmPulse reduced must be 0ms");
        require(CaliberMotionSpec.sharedElementMorph(true).durationMs == 0, "sharedElementMorph reduced must be 0ms");
        require(CaliberMotionSpec.opticalIconSwap(true).durationMs == 0, "opticalIconSwap reduced must be 0ms");
        require(CaliberMotionSpec.frequencyZeroGate(MotionContext.PANEL_REVEAL, true) == 0, "freqZero reduced");
        require(CaliberMotionSpec.frequencyZeroGate(MotionContext.AUDIT_RECEIPT_SCROLL, false) == 0, "audit scroll 0ms");

        ComponentSpec darkBtn = CaliberComponentKit.spec(ComponentId.CALIBER_ACTION_BUTTON, ComponentState.DEFAULT, true);
        ComponentSpec lightBtn = CaliberComponentKit.spec(ComponentId.CALIBER_ACTION_BUTTON, ComponentState.DEFAULT, false);
        require(darkBtn.bgArgb == ThemePalette.primaryCta(true), "dark CTA mismatch");
        require(lightBtn.bgArgb == ThemePalette.primaryCta(false), "light CTA mismatch");
        require(darkBtn.minTouchTargetDp == 48 && lightBtn.minTouchTargetDp == 48, "CTA hit target mismatch");

        ComponentSpec statusSpec = CaliberComponentKit.spec(ComponentId.CALIBER_STATUS_INDICATOR, ComponentState.DEFAULT, true);
        require(CaliberMotionSpec.FONT_FEATURE_TABULAR_ZERO.equals(statusSpec.fontFeatureSettings), "tabular zero missing");

        System.out.println("LIVE_WIRING_JAVA_OK");
    }
}
""",
                encoding="utf-8",
            )
            cls_dir = td_p / "cls"
            cls_dir.mkdir()
            comp = subprocess.run(
                [
                    javac,
                    "--release",
                    "17",
                    "-encoding",
                    "UTF-8",
                    "-d",
                    str(cls_dir),
                    str(CALIBER_JAVA_DIR / "CaliberMotionSpec.java"),
                    str(CALIBER_JAVA_DIR / "CaliberComponentKit.java"),
                    str(JAVA_PKG_DIR / "ThemePalette.java"),
                    str(verifier),
                ],
                capture_output=True,
                text=True,
                timeout=60,
                check=False,
            )
            self.assertEqual(comp.returncode, 0, comp.stderr + comp.stdout)
            run = subprocess.run(
                [java, "-cp", str(cls_dir), "org.automatest.chaoscontrol.LiveWiringVerifier"],
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
            self.assertEqual(run.returncode, 0, run.stderr + run.stdout)
            self.assertIn("LIVE_WIRING_JAVA_OK", run.stdout)

    def test_desktop_companion_live_http_caliber_v21_surface(self) -> None:
        server = ui.DesktopCompanionServer(host="127.0.0.1", port=0)
        port = server.start()
        self.addCleanup(server.stop)
        host_hdr = f"127.0.0.1:{port}"
        origin = f"http://127.0.0.1:{port}"

        st_html, _, html_raw = _http_request(port, "GET", "/", headers={"Host": host_hdr})
        st_css, _, css_raw = _http_request(port, "GET", "/app.css", headers={"Host": host_hdr})
        st_js, _, js_raw = _http_request(port, "GET", "/app.js", headers={"Host": host_hdr})
        self.assertEqual(st_html, 200)
        self.assertEqual(st_css, 200)
        self.assertEqual(st_js, 200)

        html = html_raw.decode("utf-8")
        css = css_raw.decode("utf-8")
        js = js_raw.decode("utf-8")

        self.assertIn("Chaos Control", html)
        self.assertIn('data-geometry="caliber-v1"', html)
        self.assertIn("100svh", css)
        self.assertIn("62svh", css)
        self.assertIsNone(re.search(r"\b100vh\b", css, re.I))
        self.assertIn("margin-inline-end: auto", css)
        self.assertIn("@media (prefers-reduced-motion: reduce)", css)
        self.assertIn("overflow-x: clip", css)
        self.assertIn("@media (pointer: coarse)", css)
        self.assertIn("min-height: 48px", css)
        self.assertIn("tabular-nums slashed-zero", css)

        forbidden_sapphire = "#" + "00" + "5596"
        for label, content in (("html", html), ("css", css), ("js", js)):
            self.assertNotIn(forbidden_sapphire, content.upper(), label)
            self.assertNotIn("\u2014", content, label)

        for req_hex in ("#0F172A", "#162033", "#64748B", "#C4162A", "#E11D48"):
            self.assertIn(req_hex, css)

        # Authenticate and verify /api/doctor caliber_surface_valid == True.
        frag = urllib.parse.parse_qs(urllib.parse.urlsplit(server.launch_url).fragment)
        token = frag["token"][0]
        st_auth, hdrs_auth, _ = _http_request(
            port,
            "POST",
            "/api/auth/session",
            headers={
                "Host": host_hdr,
                "Origin": origin,
                "X-Chaos-CSRF": "1",
                "Content-Type": "application/json",
            },
            body=json.dumps({"token": token}).encode("utf-8"),
        )
        self.assertEqual(st_auth, 200)
        cookie = hdrs_auth["set-cookie"][0].split(";", 1)[0]

        st_doc, _, doc_raw = _http_request(
            port,
            "GET",
            "/api/doctor",
            headers={"Host": host_hdr, "Cookie": cookie},
        )
        self.assertEqual(st_doc, 200)
        doc = json.loads(doc_raw.decode("utf-8"))
        self.assertTrue(doc["ok"])
        self.assertEqual(doc["caliber_version"], "2.1")
        self.assertEqual(doc["caliber_data_geometry"], "caliber-v1")
        self.assertIs(doc["caliber_surface_valid"], True)
        self.assertIs(doc["caliber_production_tuner_enabled"], False)


if __name__ == "__main__":
    unittest.main()
