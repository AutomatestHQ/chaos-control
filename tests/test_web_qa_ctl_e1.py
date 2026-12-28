#!/usr/bin/env python3
"""Unit tests for WEB-QA-CTL-E1 (#271)."""
from __future__ import annotations

import json
import os
from pathlib import Path
import sys
import tempfile
import unittest

REPO_ROOT = Path(__file__).resolve().parents[1]
for p in (str(REPO_ROOT), str(REPO_ROOT / "desktop-agent")):
    if p not in sys.path:
        sys.path.insert(0, p)

import github_broker as gb  # noqa: E402
import playwright_worker as pw  # noqa: E402
import shaft_mcp_bridge as bridge  # noqa: E402
from security import chaos_crypto as cc  # noqa: E402


class _FakeWorkerAdapter:
    def __init__(self) -> None:
        self.calls: list[tuple[str, dict]] = []

    def call(self, method: str, params: dict) -> dict:
        self.calls.append((method, dict(params)))
        if method == "browser.open":
            return {"ok": True, "cmd": "browser.open", "mode": params.get("mode", "isolated")}
        if method == "browser.dom":
            return {"ok": True, "cmd": "browser.dom", "elements": [], "layout_qc": {"document_title": "Test"}}
        return {"ok": True, "cmd": method}

    def close(self) -> None:
        return None


class _FakePage:
    def __init__(self, *, big_qc: bool = False) -> None:
        self.url = "https://automatest.org/"
        self.last_js = ""
        self.big_qc = big_qc

    def evaluate(self, script: str, arg=None):
        self.last_js = script
        if arg is not None:
            return [{"tag": "h1", "id": "title", "name": "", "role": "", "aria_label": "", "text": "Hello"}]
        if self.big_qc:
            return {
                "document_title": "Automatest",
                "dir": "rtl" * 30,
                "og_meta": {
                    "og:url": "https://automatest.org/?code=oauth_code_999&state=xyz&id_token=abc123",
                    "og:description": "A? b; c? " + ("A" * 60_000),
                },
                "viewport": {"w": 390, "h": 844},
                "scroll_width": 390,
                "fe_blocks": [{"id": f"b{i}" + ("x" * 200), "w": 390, "h": 100, "ratio": 1.0, "junk": "z" * 500} for i in range(1000)],
            }
        return {
            "document_title": "Automatest",
            "dir": "rtl",
            "og_meta": {"og:title": "Automatest", "og:note": "owner@example.com"},
            "viewport": {"w": 390, "h": 844},
            "scroll_width": 390,
            "fe_blocks": [{"id": "hero", "w": 390, "h": 200, "ratio": 1.0}],
        }


class TestWebQaCtlE1(unittest.TestCase):
    def test_github_broker_allowlists_automatest_website(self) -> None:
        self.assertIn("MohabMohie/automatest-website", gb.DEFAULT_ALLOWED_GITHUB_TARGETS)

    def test_file_write_remains_legacy_denied(self) -> None:
        self.assertIn("file.write", cc.MUTATING_OPS)
        self.assertNotIn("file.write", cc.DESKTOP_ONLY_V3_COMMANDS)
        manifest = json.loads((REPO_ROOT / "core" / "protocol_manifest.json").read_text(encoding="utf-8"))
        self.assertIn("file.write", manifest["sets"]["LEGACY_DENIED_MUTATING_OPS"])

    def test_locked_desktop_skips_window_list_for_cli_and_headless_open(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            sec = Path(td) / "secrets"
            sec.mkdir(mode=0o700)
            ws = Path(td) / "ws"
            ws.mkdir()
            bridge.save_blocked_apps(sec, ["1password"])
            calls = {"wl": 0}

            def _locked_runner(_argv, *, stdin_text=None):
                calls["wl"] += 1
                raise AssertionError("window_list() must not be called for cli.exec_scoped or headless browser.open")

            exe = bridge.DesktopBatchExecutor(
                nickname="workstation",
                device_spki_sha256="a" * 64,
                allowed_workspace_roots=[ws],
                platform_name="linux",
                ui_runner=_locked_runner,
                secrets_dir=sec,
                mock_backend=True,
            )
            self.assertTrue(exe.execute_step({"cmd": "browser.open"})["ok"])
            self.assertEqual(calls["wl"], 0)
            self.assertEqual(
                exe.execute_step({"cmd": "cli.exec_scoped", "argv": ["1password", "--version"]})["error_code"],
                "BLOCKED_APP_VISIBLE",
            )
            self.assertEqual(calls["wl"], 0)
            self.assertTrue(exe.execute_step({"cmd": "cli.exec_scoped", "argv": [sys.executable, "--version"]})["ok"])
            self.assertEqual(calls["wl"], 0)

            for idx, live_step in enumerate(
                (
                    {"cmd": "browser.open", "headless": False},
                    {"cmd": "browser.open", "headless": "false"},
                    {"cmd": "browser.open", "mode": "live_attach"},
                    {"cmd": "browser.open", "ws_url": "ws://127.0.0.1:9222/devtools/browser/abc"},
                ),
                start=1,
            ):
                before = calls["wl"]
                res_live = exe.execute_step(live_step)
                self.assertEqual(calls["wl"], before + 1, msg=f"step {idx}: {live_step}")
                self.assertEqual(res_live["error_code"], "BLOCKED_APP_VISIBLE", msg=live_step)

    def test_viewport_and_layout_qc_forwarding_and_bounds(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ws = Path(td)
            exe = bridge.DesktopBatchExecutor(
                nickname="workstation",
                device_spki_sha256="b" * 64,
                allowed_workspace_roots=[ws],
                platform_name="linux",
                mock_backend=False,
            )
            fake_worker = _FakeWorkerAdapter()
            exe.browser._worker_adapter = fake_worker
            exe.browser._injected_worker_client = fake_worker

            for w, h, scale in ((360, 800, 100), (390, 844, 125), (768, 1024, 100), (1512, 982, 100)):
                res = exe.execute_step(
                    {
                        "cmd": "browser.open",
                        "engine": "playwright",
                        "headless": True,
                        "viewport_width": w,
                        "viewport_height": h,
                        "root_font_scale_pct": scale,
                    }
                )
                self.assertTrue(res["ok"])
                method, params = fake_worker.calls[-1]
                self.assertEqual(method, "browser.open")
                self.assertEqual(params["viewport_width"], w)
                self.assertEqual(params["viewport_height"], h)
                self.assertEqual(params["root_font_scale_pct"], scale)

            dom = exe.execute_step({"cmd": "browser.dom", "max_elements": 50, "include_layout_qc": True})
            self.assertTrue(dom["ok"])
            self.assertEqual(fake_worker.calls[-1], ("browser.dom", {"max_elements": 50, "include_layout_qc": True}))
            self.assertIn("layout_qc", dom)

            rt = pw.PlaywrightWorkerRuntime(mock_mode=True)
            rt.cmd_open({"viewport_width": 390, "viewport_height": 844, "root_font_scale_pct": 125})
            self.assertEqual(rt._viewport, {"width": 390, "height": 844})
            self.assertEqual(rt._root_font_scale_pct, 125)
            for bad_val in (True, float("inf")):
                with self.assertRaises(pw.WorkerError) as ctx:
                    rt.cmd_open({"viewport_width": bad_val})
                self.assertEqual(ctx.exception.error_code, "PAYLOAD_INVALID")
            # Rejected cmd_open (ws_url without live_attach) must not mutate stored viewport/scale.
            with self.assertRaises(pw.WorkerError):
                rt.cmd_open({"viewport_width": 800, "root_font_scale_pct": 150, "ws_url": "ws://127.0.0.1:9222/x"})
            self.assertEqual(rt._viewport, {"width": 390, "height": 844})
            self.assertEqual(rt._root_font_scale_pct, 125)

            rt.mock_mode = False
            rt.active = True
            rt._page = _FakePage()
            qc_dom = rt.cmd_dom({"include_layout_qc": True})
            self.assertEqual(qc_dom["layout_qc"]["document_title"], "Automatest")
            self.assertEqual(qc_dom["layout_qc"]["dir"], "rtl")
            self.assertEqual(qc_dom["layout_qc"]["fe_blocks"][0]["ratio"], 1.0)
            self.assertNotIn("owner@example.com", json.dumps(qc_dom["layout_qc"]))

            rt._page = _FakePage(big_qc=True)
            big_dom = rt.cmd_dom({"include_layout_qc": True})
            raw_encoded = json.dumps(big_dom, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
            self.assertLessEqual(len(raw_encoded), pw._MAX_DOM_INLINE_BYTES)
            self.assertLessEqual(len(big_dom["layout_qc"]["fe_blocks"]), 64)
            self.assertLessEqual(len(big_dom["layout_qc"]["dir"]), 32)
            self.assertTrue(all(len(b["id"]) <= 128 and "junk" not in b for b in big_dom["layout_qc"]["fe_blocks"]))
            self.assertTrue(big_dom["layout_qc"]["og_meta"]["og:description"].startswith("A? b; c? "))
            self.assertNotIn("oauth_code_999", json.dumps(big_dom["layout_qc"]))
            self.assertNotIn("abc123", json.dumps(big_dom["layout_qc"]))

            # Rejected in-process BrowserSessionManager.open_session must not mutate _viewport/_root_font_scale_pct.
            mgr = bridge.BrowserSessionManager(mock_backend=False)
            mgr._viewport = {"width": 1024, "height": 768}
            mgr._root_font_scale_pct = 110
            fake_pw_mod = type("FakePWMod", (), {"sync_playwright": staticmethod(lambda: (_ for _ in ()).throw(RuntimeError("launch fail")))})()
            import unittest.mock as _mock
            with _mock.patch.dict(sys.modules, {"playwright": type("P", (), {})(), "playwright.sync_api": fake_pw_mod}):
                with _mock.patch.object(mgr, "_resolve_browser_venv_python", return_value=None):
                    with self.assertRaises(cc.ChaosSecurityError):
                        mgr.open_session(engine="playwright", viewport_width=360, viewport_height=800, root_font_scale_pct=150)
            self.assertEqual(mgr._viewport, {"width": 1024, "height": 768})
            self.assertEqual(mgr._root_font_scale_pct, 110)

    def test_file_read_distinguishes_missing_from_non_regular_and_dangling_symlink(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ws = Path(td)
            exe = bridge.DesktopBatchExecutor(
                nickname="workstation",
                device_spki_sha256="c" * 64,
                allowed_workspace_roots=[ws],
                platform_name="linux",
                mock_backend=True,
            )
            with self.assertRaises(cc.ChaosSecurityError) as miss_ctx:
                exe.execute_step({"cmd": "file.read", "path": "missing.txt"})
            self.assertEqual(miss_ctx.exception.code, "FILE_NOT_FOUND")

            sub_dir = ws / "subdir"
            sub_dir.mkdir()
            with self.assertRaises(cc.ChaosSecurityError) as dir_ctx:
                exe.execute_step({"cmd": "file.read", "path": "subdir"})
            self.assertEqual(dir_ctx.exception.code, "FILE_UNREADABLE")

            dangling = ws / "dangling.txt"
            os.symlink(ws / "nowhere.txt", dangling)
            with self.assertRaises(cc.ChaosSecurityError) as sym_ctx:
                exe.execute_step({"cmd": "file.read", "path": "dangling.txt"})
            self.assertEqual(sym_ctx.exception.code, "FILE_NOT_FOUND")

    def test_discover_linux_display_env_prefers_wayland_then_x11(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            runtime = root / "runtime"
            runtime.mkdir()
            x11 = root / "x11"
            x11.mkdir()
            home = root / "home"
            home.mkdir()
            (home / ".Xauthority").write_text("cookie", encoding="utf-8")
            (runtime / "wayland-0.lock").write_text("", encoding="utf-8")
            (runtime / "wayland-1").write_text("", encoding="utf-8")
            (x11 / "X0").write_text("", encoding="utf-8")
            env = {"INVOCATION_ID": "abc"}
            found = bridge._discover_linux_display_env(
                environ=env,
                uid=1000,
                runtime_dir=runtime,
                x11_dir=x11,
                home=home,
                systemd_user=True,
            )
            self.assertEqual(found.get("WAYLAND_DISPLAY"), "wayland-1")
            self.assertNotIn("DISPLAY", found)
            self.assertEqual(found.get("XAUTHORITY"), str(home / ".Xauthority"))

            (runtime / "wayland-1").unlink()
            x11_found = bridge._discover_linux_display_env(
                environ=env,
                uid=1000,
                runtime_dir=runtime,
                x11_dir=x11,
                home=home,
                systemd_user=True,
            )
            self.assertEqual(x11_found.get("DISPLAY"), ":0")
            self.assertNotIn("WAYLAND_DISPLAY", x11_found)
            self.assertEqual(x11_found.get("XAUTHORITY"), str(home / ".Xauthority"))

    def test_discover_linux_display_env_skips_when_already_set_or_no_socket(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            runtime = root / "runtime"
            runtime.mkdir()
            x11 = root / "x11"
            x11.mkdir()
            home = root / "home"
            home.mkdir()
            already = bridge._discover_linux_display_env(
                environ={"INVOCATION_ID": "abc", "DISPLAY": ":1"},
                uid=1000,
                runtime_dir=runtime,
                x11_dir=x11,
                home=home,
                systemd_user=True,
            )
            self.assertEqual(already, {})
            no_socket = bridge._discover_linux_display_env(
                environ={"INVOCATION_ID": "abc"},
                uid=1000,
                runtime_dir=runtime,
                x11_dir=x11,
                home=home,
                systemd_user=True,
            )
            self.assertEqual(no_socket, {})
            (x11 / "X0").write_text("", encoding="utf-8")
            not_systemd = bridge._discover_linux_display_env(
                environ={},
                uid=1000,
                runtime_dir=runtime,
                x11_dir=x11,
                home=home,
                systemd_user=False,
            )
            self.assertEqual(not_systemd, {})

    def test_exec_validated_argv_injects_display_env_extra(self) -> None:
        host_plat = bridge.detect_desktop_platform()
        with tempfile.TemporaryDirectory() as td:
            fake_bin = Path(td) / "fake_launcher"
            fake_bin.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            os.chmod(fake_bin, 0o755)
            exe = bridge.DesktopBatchExecutor(
                nickname="workstation",
                device_spki_sha256="d" * 64,
                allowed_workspace_roots=[td],
                platform_name=host_plat,
                which_fn=lambda b: str(fake_bin) if b == "fake_launcher" else None,
            )
            captured: dict[str, object] = {}

            def _capture(argv, **kwargs):
                captured["argv"] = list(argv)
                captured["env_extra"] = kwargs.get("env_extra")
                return {"returncode": 0, "stdout": "", "stderr": ""}

            import unittest.mock as _mock

            with _mock.patch.object(
                bridge,
                "_discover_linux_display_env",
                return_value={"DISPLAY": ":0", "XAUTHORITY": "/tmp/fake-xauth"},
            ), _mock.patch.object(bridge, "_default_subprocess_runner", side_effect=_capture):
                res = exe._exec_validated_argv("app.launch", ["fake_launcher", "org.example.App"])
            self.assertTrue(res["ok"])
            self.assertEqual(captured["env_extra"], {"DISPLAY": ":0", "XAUTHORITY": "/tmp/fake-xauth"})


if __name__ == "__main__":
    unittest.main()
