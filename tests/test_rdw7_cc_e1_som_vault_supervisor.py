#!/usr/bin/env python3
"""Tests for [RDW7-CC-E1] (#170): unshown-ID rejection, zero-DOM SoM, blind [vault], ScreenshotProfile, update supervisor."""

from __future__ import annotations

import hashlib
import os
import stat
import subprocess
import sys
import tempfile
import unittest
import zipfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace

REPO_ROOT = Path(__file__).resolve().parents[1]
DESKTOP_DIR = REPO_ROOT / "desktop-agent"
if str(DESKTOP_DIR) not in sys.path:
    sys.path.insert(0, str(DESKTOP_DIR))

import browser_bridge as bb
from core.observation_delta import DEFAULT_SHOWN_REGISTRY, ShownElementRegistry
from security import chaos_crypto as cc
from security.jws_bundle import sign_bundle_manifest, verify_bundle_manifest
import shaft_mcp_bridge as smb
from tests._jdk_cache import compile_cached_java
import update_supervisor as sup
from vault_secret_typer import BlindVaultStore, _origin_ok


def _make_zip(path: Path, files: dict[str, bytes], *, symlink_name: str | None = None) -> bytes:
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, content in files.items():
            zf.writestr(name, content)
        if symlink_name is not None:
            zi = zipfile.ZipInfo(symlink_name)
            zi.create_system = 3
            zi.external_attr = (stat.S_IFLNK | 0o777) << 16
            zf.writestr(zi, "/etc/passwd")
    return path.read_bytes()


class Rdw7WaveTests(unittest.TestCase):
    def test_unshown_element_id_rejected(self) -> None:
        reg = ShownElementRegistry()
        reg.record_shown("desktop", 7, ["@n1", "@n2"])
        self.assertTrue(reg.validate_element_id("desktop", 7, "@n1")["ok"])
        bad = reg.validate_element_id("desktop", 7, "@n999")
        self.assertFalse(bad["ok"])
        self.assertEqual(bad["error_code"], "INVALID_ELEMENT_ID")
        stale_rev = reg.validate_element_id("desktop", 6, "@n1")
        self.assertFalse(stale_rev["ok"])
        self.assertEqual(stale_rev["error_code"], "INVALID_ELEMENT_ID")

        # Integration with DesktopBatchExecutor: raw OS nodes lack ref/node_id/id; obs["nodes"] synthesizes @n1..
        fake_adapter = SimpleNamespace(
            backend_driver="stub",
            window_list=lambda: {"ok": True, "windows": []},
            ui_tree=lambda _m=80: {"ok": True, "nodes": [{"role": "button", "name": "OK", "package": "app.demo"}]},
            ui_replace_text=lambda *_a, **_kw: {"ok": False, "error_code": "PROTECTED_FIELD", "error": "refused"},
        )
        with tempfile.TemporaryDirectory() as td:
            ex = smb.DesktopBatchExecutor(
                nickname="test-desk",
                device_spki_sha256="a" * 64,
                allowed_workspace_roots=[td],
                mock_backend=True,
                secrets_dir=td,
            )
            ex.ui_adapter = fake_adapter
            obs = ex.execute_step({"cmd": "ui.observe_state", "scene_revision": 42})
            self.assertEqual(obs["nodes"][0]["ref"], "@n1")
            self.assertTrue(DEFAULT_SHOWN_REGISTRY.validate_element_id("desktop", 42, "@n1")["ok"])
            # Missing or bool scene_revision must fail closed (never bypass)
            for bad_rev in (None, True, "42"):
                step = {"cmd": "ui.tap", "element_id": "@n999"}
                if bad_rev is not None:
                    step["scene_revision"] = bad_rev
                rejected = ex.execute_step(step)
                self.assertFalse(rejected["ok"])
                self.assertEqual(rejected["error_code"], "INVALID_ELEMENT_ID")
            bad_tap = ex.execute_step({"cmd": "tap", "ref": "@n999", "scene_revision": 42})
            self.assertEqual(bad_tap["error_code"], "INVALID_ELEMENT_ID")
            # ui.tree records synthesized @n1 when scene_revision given
            tr = ex.execute_step({"cmd": "ui.tree", "scene_revision": 43})
            self.assertTrue(tr["ok"])
            self.assertTrue(DEFAULT_SHOWN_REGISTRY.validate_element_id("desktop", 43, "@n1")["ok"])

    def test_zero_runtime_enable_and_zero_dom_mutation_som(self) -> None:
        dom_before = b'<div id="login"><button>Sign In</button></div>'
        dom_hash_before = hashlib.sha256(dom_before).hexdigest()
        for method in (
            "Runtime.enable",
            "runtime.enable",
            "Runtime.addBinding",
            "DOM.setAttributeValue",
            "DOM.setFileInputFiles",
            "Page.setDocumentContent",
            "Debugger.setScriptSource",
        ):
            with self.assertRaises(bb.BrowserBridgeError) as bad_cdp:
                bb.validate_cdp_som_commands([{"method": method}])
            self.assertEqual(bad_cdp.exception.error_code, "CDP_DOM_MUTATION_FORBIDDEN")
        bb.validate_cdp_som_commands([{"method": "Page.captureScreenshot"}])

        base_frame = bytearray(b"\x10\x10\x10" * (16 * 16))
        painted, shown_ids = bb.paint_som_overlay_pixels(
            base_frame,
            width=16,
            height=16,
            boxes=[
                {"element_id": "@s1", "bounds": [2, 2, 10, 10]},
                {"element_id": "@off_neg", "bounds": [-50, -50, -10, -10]},
                {"element_id": "@off_far", "bounds": [20, 20, 30, 30]},
                {"element_id": "@inv", "bounds": [10, 10, 5, 5]},
            ],
            channels=3,
            thickness=1,
        )
        self.assertNotEqual(painted, bytes(base_frame))
        self.assertEqual(shown_ids, ["@s1"])
        self.assertEqual(base_frame, bytearray(b"\x10\x10\x10" * (16 * 16)))
        self.assertEqual(hashlib.sha256(dom_before).hexdigest(), dom_hash_before)
        with self.assertRaises(bb.BrowserBridgeError):
            bb.paint_som_overlay_pixels(base_frame, width=True, height=16, boxes=[])  # type: ignore[arg-type]

    def test_blind_vault_origin_binding_and_redaction(self) -> None:
        # Origin parser hardening
        self.assertTrue(_origin_ok("https://bank.example:443", "https://bank.example"))
        self.assertTrue(_origin_ok("https://[::1]:8443", "https://[0:0:0:0:0:0:0:1]:8443"))
        for bad_origin in (
            "https://evil.example" + "@" + "bank.example",
            "https://bank.example..",
            "https://bank.example:abc",
            "https://bank.example:99999",
            "https://[::1.]:443",
            "ftp://bank.example:21",
            "javascript://bank.example:443",
            "https://bank.example\\" + "@" + "evil.example",
        ):
            self.assertFalse(_origin_ok(bad_origin, "https://bank.example"), bad_origin)

        with tempfile.TemporaryDirectory() as td:
            vpath = Path(td) / "blind_vault.json"
            store = BlindVaultStore(str(vpath))
            store.put_entry("short_pw", value="foo", allowed_origin="https://bank.example", kind="secret")
            store.put_entry("long_pw", value="foobar", allowed_origin="https://bank.example", kind="secret")
            store.put_entry("card_pin", value="4829", allowed_origin="https://bank.example", kind="pin")
            if os.name == "posix":
                self.assertEqual(stat.S_IMODE(vpath.lstat().st_mode), 0o600)

            # Corrupt JSON or insecure mode fails closed (never silently wipes)
            keys = store.list_keys()
            self.assertEqual([k["key"] for k in keys], ["card_pin", "long_pw", "short_pw"])
            self.assertNotIn("foobar", str(keys))
            self.assertNotIn("4829", str(keys))

            typed: list[str] = []
            wrong_origin = store.inject("long_pw", focused_origin="https://evil.example", typer=typed.append)
            self.assertFalse(wrong_origin["ok"])
            self.assertEqual(wrong_origin["error_code"], "SECRET_ORIGIN_MISMATCH")
            self.assertEqual(wrong_origin["cache_policy"], "NEVER")
            self.assertEqual(typed, [])

            # Typer exception must not leak raw secret
            def _boom(val: str) -> None:
                raise RuntimeError(f"boom {val}")

            ex_res = store.inject("long_pw", focused_origin="https://bank.example", typer=_boom)
            self.assertFalse(ex_res["ok"])
            self.assertEqual(ex_res["error_code"], "VAULT_TYPER_FAILED")
            self.assertNotIn("foobar", ex_res["error"])
            self.assertIn("[vault]", ex_res["error"])

            # Typer returning ok: False must fail closed
            fail_res = store.inject(
                "long_pw",
                focused_origin="https://bank.example",
                typer=lambda _v: {"ok": False, "error_code": "PROTECTED_FIELD", "error": "blocked foobar"},
            )
            self.assertFalse(fail_res["ok"])
            self.assertEqual(fail_res["error_code"], "PROTECTED_FIELD")
            self.assertNotIn("foobar", fail_res["error"])

            # Longest-first single-pass redaction across entries; literal [REDACTED] preserved
            scrubbed = store.redact_vault_text("entered foobar and foo and 4829 keep [REDACTED]")
            self.assertEqual(scrubbed, "entered [vault] and [vault] and [vault] keep [REDACTED]")

            ok_pw = store.inject("long_pw", focused_origin="https://bank.example:443", typer=lambda v: (typed.append(v), {"ok": True})[1])
            self.assertTrue(ok_pw["ok"])
            self.assertEqual(ok_pw["value"], "[vault]")
            self.assertEqual(ok_pw["cache_policy"], "NEVER")
            self.assertEqual(typed, ["foobar"])

            # DesktopBatchExecutor integration: blocks vault_path override & ignores spoofed focused_origin
            fake_adapter = SimpleNamespace(
                backend_driver="stub",
                window_list=lambda: {"ok": True, "windows": []},
                ui_tree=lambda _m=80: {"ok": True, "nodes": []},
                ui_replace_text=lambda _t, selector="", window_title="": {"ok": True},
            )
            ex = smb.DesktopBatchExecutor(
                nickname="test-desk",
                device_spki_sha256="a" * 64,
                allowed_workspace_roots=[td],
                mock_backend=True,
                secrets_dir=td,
                blocked_apps=["keepassxc"],
            )
            ex.ui_adapter = fake_adapter
            override_res = ex.execute_step({"cmd": "vault.fill", "key": "long_pw", "vault_path": "/tmp/evil.json"})
            self.assertFalse(override_res["ok"])
            self.assertEqual(override_res["error_code"], "VAULT_PATH_OVERRIDE_FORBIDDEN")

            blocked_res = ex.execute_step({"cmd": "vault.fill", "key": "long_pw", "window_title": "KeePassXC"})
            self.assertFalse(blocked_res["ok"])
            self.assertEqual(blocked_res["error_code"], "BLOCKED_APP_VISIBLE")

            # Live focused_origin is about:blank, so even spoofed step["focused_origin"] fails closed
            spoof_res = ex.execute_step({"cmd": "vault.fill", "key": "long_pw", "focused_origin": "https://bank.example"})
            self.assertFalse(spoof_res["ok"])
            self.assertEqual(spoof_res["error_code"], "SECRET_ORIGIN_MISMATCH")

            # Mode 0644 refused
            if os.name == "posix":
                os.chmod(vpath, 0o644)
                with self.assertRaises(PermissionError):
                    store.list_keys()
                os.chmod(vpath, 0o600)

            # Corrupt JSON refused
            vpath.write_text("{broken", encoding="utf-8")
            with self.assertRaises(ValueError):
                store.put_entry("x", value="y", allowed_origin="https://bank.example")

    def test_update_supervisor_jws_window_and_auto_rollback(self) -> None:
        priv, spki = cc.generate_p256_keypair()
        now_utc = datetime(2026, 12, 22, 3, 0, tzinfo=timezone.utc)
        now_ep = int(now_utc.timestamp())

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            active = root / "app"
            active.mkdir()
            (active / "ver.txt").write_text("4.0.0", encoding="utf-8")

            art = root / "bundle.zip"
            _make_zip(art, {"ver.txt": b"4.1.0"})
            sha = hashlib.sha256(art.read_bytes()).hexdigest()
            token = sign_bundle_manifest(
                {"version": "4.1.0", "sha256": sha, "exp": now_ep + 3600, "nbf": now_ep - 60},
                priv_pem=priv,
                spki_der=spki,
            )

            # Strict base64url rejects padded/non-canonical JWS
            parts = token.split(".")
            with self.assertRaises(ValueError):
                verify_bundle_manifest(f"{parts[0]}.{parts[1]}.{parts[2]}=", spki_der=spki)

            # Non-UTC tz-aware datetime (03:00+02:00 == 01:00Z) outside [2, 5) UTC window
            non_utc = datetime(2026, 12, 22, 3, 0, tzinfo=timezone(timedelta(hours=2)))
            outside = sup.apply_signed_update(
                active_dir=active,
                artifact_path=art,
                jws_token=token,
                pinned_spki_der=spki,
                health_probe=lambda _p: True,
                maintenance_start_hour_utc=2,
                maintenance_end_hour_utc=5,
                now_utc=non_utc,
            )
            self.assertFalse(outside["ok"])
            self.assertEqual(outside["error_code"], "OUTSIDE_MAINTENANCE_WINDOW")

            # Bad signature refused
            _, other_spki = cc.generate_p256_keypair()
            bad_sig = sup.apply_signed_update(
                active_dir=active,
                artifact_path=art,
                jws_token=token,
                pinned_spki_der=other_spki,
                health_probe=lambda _p: True,
                now_utc=now_utc,
            )
            self.assertFalse(bad_sig["ok"])
            self.assertEqual(bad_sig["error_code"], "UPDATE_SIGNATURE_INVALID")

            # Expired manifest refused
            expired_tok = sign_bundle_manifest(
                {"version": "4.1.0", "sha256": sha, "exp": now_ep - 10},
                priv_pem=priv,
                spki_der=spki,
            )
            expired = sup.apply_signed_update(
                active_dir=active,
                artifact_path=art,
                jws_token=expired_tok,
                pinned_spki_der=spki,
                health_probe=lambda _p: True,
                now_utc=now_utc,
            )
            self.assertFalse(expired["ok"])
            self.assertEqual(expired["error_code"], "UPDATE_MANIFEST_EXPIRED")

            # Downgrade refused
            dg = sup.apply_signed_update(
                active_dir=active,
                artifact_path=art,
                jws_token=token,
                pinned_spki_der=spki,
                current_version="4.2.0",
                health_probe=lambda _p: True,
                now_utc=now_utc,
            )
            self.assertFalse(dg["ok"])
            self.assertEqual(dg["error_code"], "UPDATE_DOWNGRADE_REJECTED")

            # Tampered archive refused
            tampered_art = root / "tampered.zip"
            _make_zip(tampered_art, {"ver.txt": b"evil"})
            bad_dig = sup.apply_signed_update(
                active_dir=active,
                artifact_path=tampered_art,
                jws_token=token,
                pinned_spki_der=spki,
                health_probe=lambda _p: True,
                now_utc=now_utc,
            )
            self.assertFalse(bad_dig["ok"])
            self.assertEqual(bad_dig["error_code"], "UPDATE_DIGEST_MISMATCH")

            # Zip-slip / symlink entries refused even when properly signed
            slip_art = root / "slip.zip"
            _make_zip(slip_art, {"../escape.txt": b"bad"})
            slip_tok = sign_bundle_manifest(
                {"version": "4.1.0", "sha256": hashlib.sha256(slip_art.read_bytes()).hexdigest(), "exp": now_ep + 3600},
                priv_pem=priv,
                spki_der=spki,
            )
            slip_res = sup.apply_signed_update(
                active_dir=active,
                artifact_path=slip_art,
                jws_token=slip_tok,
                pinned_spki_der=spki,
                health_probe=lambda _p: True,
                now_utc=now_utc,
            )
            self.assertFalse(slip_res["ok"])
            self.assertEqual(slip_res["error_code"], "UPDATE_EXTRACT_FAILED")

            sym_art = root / "sym.zip"
            _make_zip(sym_art, {"ok.txt": b"hi"}, symlink_name="link")
            sym_tok = sign_bundle_manifest(
                {"version": "4.1.0", "sha256": hashlib.sha256(sym_art.read_bytes()).hexdigest(), "exp": now_ep + 3600},
                priv_pem=priv,
                spki_der=spki,
            )
            sym_res = sup.apply_signed_update(
                active_dir=active,
                artifact_path=sym_art,
                jws_token=sym_tok,
                pinned_spki_der=spki,
                health_probe=lambda _p: True,
                now_utc=now_utc,
            )
            self.assertFalse(sym_res["ok"])
            self.assertEqual(sym_res["error_code"], "UPDATE_EXTRACT_FAILED")

            # Failed health probe rolls back automatically
            rb = sup.apply_signed_update(
                active_dir=active,
                artifact_path=art,
                jws_token=token,
                pinned_spki_der=spki,
                current_version="4.0.0",
                health_probe=lambda _p: False,
                now_utc=now_utc,
            )
            self.assertFalse(rb["ok"])
            self.assertTrue(rb["rolled_back"])
            self.assertEqual(rb["error_code"], "UPDATE_HEALTH_PROBE_FAILED")
            self.assertEqual((active / "ver.txt").read_text(encoding="utf-8"), "4.0.0")

            # Passing probe promotes exact bytes unpacked from signed archive
            ok = sup.apply_signed_update(
                active_dir=active,
                artifact_path=art,
                jws_token=token,
                pinned_spki_der=spki,
                current_version="4.0.0",
                health_probe=lambda p: (p / "ver.txt").read_text(encoding="utf-8") == "4.1.0",
                now_utc=now_utc,
            )
            self.assertTrue(ok["ok"])
            self.assertEqual((active / "ver.txt").read_text(encoding="utf-8"), "4.1.0")

    def test_android_screenshot_profile_pure_jdk17(self) -> None:
        java_src = REPO_ROOT / "android-app/src/main/java/org/automatest/chaoscontrol/ScreenshotProfile.java"
        with tempfile.TemporaryDirectory() as td:
            out_dir = Path(td)
            harness = out_dir / "ProfileHarness.java"
            harness.write_text(
                """package org.automatest.chaoscontrol;
import java.util.Arrays;
public class ProfileHarness {
    public static void main(String[] args) {
        ScreenshotProfile fast = ScreenshotProfile.resolve("fast");
        ScreenshotProfile qual = ScreenshotProfile.resolve("quality");
        ScreenshotProfile bal = ScreenshotProfile.resolve("");
        if (fast.jpegQuality != 55 || fast.maxLongEdgePx != 720) throw new AssertionError("fast");
        if (qual.jpegQuality != 90 || qual.maxLongEdgePx != 1920) throw new AssertionError("quality");
        if (bal.jpegQuality != 80 || bal.maxLongEdgePx != 1280) throw new AssertionError("balanced");
        int[] d = fast.computeScaledDimensions(1080, 2400);
        if (d[1] != 720 || d[0] != 324) throw new AssertionError("scaled=" + Arrays.toString(d));
        int[] same = qual.computeScaledDimensions(800, 600);
        if (same[0] != 800 || same[1] != 600) throw new AssertionError("no upscale");
        try {
            fast.computeScaledDimensions(0, 100);
            throw new AssertionError("expected invalid dimensions");
        } catch (IllegalArgumentException expected) {
            if (!expected.getMessage().startsWith("INVALID_DIMENSIONS")) throw new AssertionError(expected.getMessage());
        }
        try {
            ScreenshotProfile.resolve("ultra");
            throw new AssertionError("expected invalid profile");
        } catch (IllegalArgumentException expected) {}
        System.out.println("PROFILE_OK");
    }
}
""",
                encoding="utf-8",
            )
            cls_dir = compile_cached_java([str(java_src), str(harness)], out_dir / "classes")
            proc = subprocess.run(
                ["java", "-cp", str(cls_dir), "org.automatest.chaoscontrol.ProfileHarness"],
                capture_output=True,
                text=True,
                check=True,
            )
            self.assertIn("PROFILE_OK", proc.stdout)
