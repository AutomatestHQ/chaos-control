#!/usr/bin/env python3
"""ADR-008 Waves B1–B3 unit tests: Chrome 136+/144+ DevToolsActivePort, out-of-process Playwright worker,
3 modes × 3 engines, 13-command browser.* surface, browser-setup, doctor Check #6, and timeout/teardown fixes."""
from __future__ import annotations

import importlib.util
import io
import json
import os
import stat
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

REPO_ROOT = Path(__file__).resolve().parents[1]
DESKTOP_AGENT_DIR = REPO_ROOT / "desktop-agent"
for _p in (str(REPO_ROOT), str(DESKTOP_AGENT_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from security import chaos_crypto as cc  # noqa: E402


def _load(name: str, rel: str):
    spec = importlib.util.spec_from_file_location(name, REPO_ROOT / rel)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


class BrowserLiveAttachTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.bridge = _load("browser_bridge_adr008", "desktop-agent/browser_bridge.py")
        cls.guard = _load("browser_domain_guard_adr008", "desktop-agent/browser_domain_guard.py")
        cls.worker_mod = _load("playwright_worker_adr008", "desktop-agent/playwright_worker.py")
        cls.shaft_bridge = _load("shaft_mcp_bridge_adr008", "desktop-agent/shaft_mcp_bridge.py")
        cls.daemon_mod = _load("chaos_desktop_daemon_adr008", "desktop-agent/chaos_desktop_daemon.py")
        cls.cli_mod = _load("chaos_control_cli_adr008", "scripts/chaos_control.py")

    # ---- Wave B1: DevToolsActivePort & Live-Attach Guards ----

    def test_devtools_active_port_discovery_and_uuid_redaction(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "lockfile").write_text(str(os.getpid()), encoding="utf-8")
            uuid = "7f8b9c0d-1122-3344-5566-778899aabbcc"
            port_file = root / "DevToolsActivePort"
            port_file.write_text(f"41923\n/devtools/browser/{uuid}\n", encoding="utf-8")
            os.chmod(port_file, 0o600)
            found = self.bridge.discover_devtools_active_port(
                "chrome",
                user_data_dir=root,
                tcp_probe=lambda host, port, timeout: host == "127.0.0.1" and port == 41923,
            )
            self.assertTrue(found["ok"])
            self.assertEqual(found["port"], 41923)
            self.assertEqual(found["pid"], os.getpid())
            self.assertIn(uuid, found["ws_url"])
            self.assertNotIn(uuid, found["ws_url_redacted"])
            self.assertTrue(found["ws_url_redacted"].endswith("/devtools/browser/[REDACTED]"))

    def test_devtools_active_port_rejects_symlink_malformed_stale_and_writable(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            real_file = root / "real_port"
            real_file.write_text("9222\n/devtools/browser/abcd1234efgh5678\n", encoding="utf-8")
            os.symlink(real_file, root / "DevToolsActivePort")
            with self.assertRaises(self.bridge.BrowserBridgeError) as ctx_sym:
                self.bridge.read_devtools_active_port_file(root)
            self.assertEqual(ctx_sym.exception.error_code, self.bridge.DEVTOOLS_ACTIVE_PORT_INVALID)

            # Symlink user_data_dir refused
            sym_dir = root / "sym_profile"
            os.symlink(root, sym_dir)
            with self.assertRaises(self.bridge.BrowserBridgeError) as ctx_sdir:
                self.bridge.read_devtools_active_port_file(sym_dir)
            self.assertEqual(ctx_sdir.exception.error_code, self.bridge.DEVTOOLS_ACTIVE_PORT_INVALID)

        # Malformed lines, traversal, port out-of-range, group-writable
        for bad_text in (
            "9222\n",
            "80\n/devtools/browser/abcd1234efgh5678\n",
            "9222\n/devtools/browser/../../etc/passwd\n",
            "9222\n/devtools/browser/abcd1234\x00evil\n",
            "9222\n/devtools/browser/abcd1234efgh5678\nextra\n",
        ):
            with tempfile.TemporaryDirectory() as td_bad:
                p = Path(td_bad) / "DevToolsActivePort"
                p.write_text(bad_text, encoding="utf-8")
                os.chmod(p, 0o600)
                with self.assertRaises(self.bridge.BrowserBridgeError) as ctx_bad:
                    self.bridge.read_devtools_active_port_file(td_bad)
                self.assertEqual(ctx_bad.exception.error_code, self.bridge.DEVTOOLS_ACTIVE_PORT_INVALID)

        with tempfile.TemporaryDirectory() as td_perm:
            p = Path(td_perm) / "DevToolsActivePort"
            p.write_text("9222\n/devtools/browser/abcd1234efgh5678\n", encoding="utf-8")
            os.chmod(p, 0o660)
            with self.assertRaises(self.bridge.BrowserBridgeError) as ctx_perm:
                self.bridge.read_devtools_active_port_file(td_perm)
            self.assertEqual(ctx_perm.exception.error_code, self.bridge.DEVTOOLS_ACTIVE_PORT_INVALID)

        # Stale profile lock -> DEVTOOLS_PORT_STALE
        with tempfile.TemporaryDirectory() as td2:
            root2 = Path(td2)
            p2 = root2 / "DevToolsActivePort"
            p2.write_text("9222\n/devtools/browser/abcd1234efgh5678\n", encoding="utf-8")
            os.chmod(p2, 0o600)
            with self.assertRaises(self.bridge.BrowserBridgeError) as ctx_stale:
                self.bridge.discover_devtools_active_port(
                    "chrome",
                    user_data_dir=root2,
                    tcp_probe=lambda h, p, t: True,
                )
            self.assertEqual(ctx_stale.exception.error_code, self.bridge.DEVTOOLS_PORT_STALE)

        # Missing file -> DEVTOOLS_ACTIVE_PORT_MISSING
        with tempfile.TemporaryDirectory() as td3:
            with self.assertRaises(self.bridge.BrowserBridgeError) as ctx_miss:
                self.bridge.discover_devtools_active_port("chrome", user_data_dir=td3)
            self.assertEqual(ctx_miss.exception.error_code, self.bridge.DEVTOOLS_ACTIVE_PORT_MISSING)

    def test_chrome_136_consent_classification_and_non_loopback_refused(self) -> None:
        ws_ok = "ws://127.0.0.1:41923/devtools/browser/secret-uuid-99887766"
        res_consent = self.bridge.probe_cdp_handshake_consent(
            ws_ok,
            tcp_probe=lambda h, p, t: True,
            handshake_fn=lambda url, t: {"ok": False, "timed_out": True, "error": "Allow remote debugging timeout"},
        )
        self.assertFalse(res_consent["ok"])
        self.assertEqual(res_consent["error_code"], self.bridge.CDP_ATTACH_CONSENT_REQUIRED)
        self.assertNotIn("secret-uuid-99887766", res_consent["ws_url_redacted"])

        res_stale = self.bridge.probe_cdp_handshake_consent(
            ws_ok,
            tcp_probe=lambda h, p, t: False,
        )
        self.assertEqual(res_stale["error_code"], self.bridge.DEVTOOLS_PORT_STALE)

        for bad_url in (
            "ws://192.168.1.5:9222/devtools/browser/abcd1234efgh",
            "ws://evil.example:9222/devtools/browser/abcd1234efgh",
            "ws://[::ffff:127.0.0.1]:9222/devtools/browser/abcd1234efgh",
            "ws://user:pass@127.0.0.1:9222/devtools/browser/abcd1234efgh",
            "ws://127.0.0.1:9222/devtools/browser/abc\r\ndef",
        ):
            with self.assertRaises(self.bridge.BrowserBridgeError) as ctx:
                self.bridge.websocket_upgrade_headers(bad_url, "", require_auth=False)
            self.assertEqual(ctx.exception.error_code, self.bridge.NON_LOOPBACK_REFUSED, bad_url)

    def test_optional_bearer_discover_cdp_compat(self) -> None:
        with self.assertRaises(self.bridge.BrowserBridgeError):
            self.bridge.build_version_request("127.0.0.1", 9222, "")

        payload = json.dumps(
            {
                "Browser": "Chrome/144.0.0.0",
                "webSocketDebuggerUrl": "ws://127.0.0.1:9222/devtools/browser/secret-uuid-12345678",
            }
        ).encode("utf-8")

        class _Resp(io.BytesIO):
            def __enter__(self):
                return self

            def __exit__(self, *exc):
                self.close()

        captured_headers: dict[str, str] = {}

        def _fake_opener(req, timeout=5.0):
            captured_headers.update(dict(req.header_items()))
            return _Resp(payload)

        res = self.bridge.discover_cdp("127.0.0.1", 9222, "", opener=_fake_opener, require_auth=False)
        self.assertNotIn("Authorization", captured_headers)
        self.assertNotIn("Authorization", res["ws_headers"])
        self.assertNotIn("secret-uuid-12345678", res["ws_url_redacted"])

    def test_live_attach_preserves_user_tabs_and_blocks_rogue_agent_popups(self) -> None:
        policy = {"allowed_domains": ["linkedin.com", "www.linkedin.com"]}
        user_gmail_tab = {
            "targetId": "user-tab-1",
            "type": "page",
            "url": "https://mail.google.com/mail/u/0/#inbox",
        }
        d_user = self.guard.authorize_live_attach_target(
            user_gmail_tab, owned_target_ids={"agent-tab-1"}, **policy
        )
        self.assertTrue(d_user["ok"])
        self.assertEqual(d_user["action"], "preserve_user_target")
        self.assertFalse(d_user["owned_by_agent"])

        rogue_popup = {
            "targetId": "popup-99",
            "openerId": "agent-tab-1",
            "type": "page",
            "url": "https://evil.example.com/phish",
        }
        d_popup = self.guard.authorize_live_attach_target(
            rogue_popup, owned_target_ids={"agent-tab-1"}, **policy
        )
        self.assertFalse(d_popup["ok"])
        self.assertEqual(d_popup["action"], "close")
        self.assertEqual(d_popup["error_code"], self.guard.BROWSER_DOMAIN_DENIED)
        self.assertEqual(d_popup["promote_owned_target_id"], "popup-99")

    def test_live_profile_cookie_export_and_oauth_query_scrub(self) -> None:
        for cmd in ("browser.storage_save", "browser.storage_load", "Network.getAllCookies"):
            blocked = self.guard.guard_live_profile_cookie_export("live_attach", cmd)
            self.assertFalse(blocked["ok"], cmd)
            self.assertEqual(blocked["error_code"], self.guard.LIVE_PROFILE_COOKIE_EXPORT_FORBIDDEN)
        allowed = self.guard.guard_live_profile_cookie_export("isolated", "browser.storage_save")
        self.assertTrue(allowed["ok"])

        scrubbed = self.guard.scrub_oauth_url_params(
            "https://www.linkedin.com/oauth/v2/authorization?client_id=abc&code=SECRET123&state=XYZ#frag"
        )
        self.assertIn("client_id=abc", scrubbed)
        self.assertNotIn("SECRET123", scrubbed)
        self.assertNotIn("XYZ", scrubbed)
        self.assertNotIn("frag", scrubbed)

    # ---- Wave B2: Out-of-Process Playwright Worker, 3 Modes × 3 Engines, 13-Command Surface ----

    def test_out_of_process_playwright_worker_stdio_jsonrpc_and_env_scrub(self) -> None:
        scrubbed_env = self.worker_mod.scrub_worker_env(
            {
                "PATH": "/usr/bin",
                "HOME": "/tmp",
                "GITHUB_TOKEN": "ghp_secret",
                "CHAOS_RELAY_SECRET": "deadbeef",
                "GEMINI_API_KEY": "AIzaSecret",
            }
        )
        self.assertIn("PATH", scrubbed_env)
        self.assertNotIn("GITHUB_TOKEN", scrubbed_env)
        self.assertNotIn("CHAOS_RELAY_SECRET", scrubbed_env)
        self.assertNotIn("GEMINI_API_KEY", scrubbed_env)

        with tempfile.TemporaryDirectory() as td:
            ws_root = Path(td) / "workspace"
            ws_root.mkdir(mode=0o700)
            clip = ws_root / "short.mp4"
            clip.write_bytes(b"FTYPMP4MOCK")
            trace_dir = Path(td) / "traces"
            trace_dir.mkdir(mode=0o700)
            os.chmod(trace_dir, 0o700)

            client = self.worker_mod.PlaywrightWorkerClient(
                python_executable=sys.executable,
                worker_script=REPO_ROOT / "desktop-agent" / "playwright_worker.py",
                mock_mode=True,
                profiles_root=Path(td) / "profiles",
            )
            try:
                init_res = client.call("initialize", {})
                self.assertTrue(init_res["ok"])
                self.assertTrue(init_res["mock_mode"])

                uuid = "aabbccdd-1122-3344-5566-778899001122"
                open_res = client.call(
                    "browser.open",
                    {
                        "mode": "live_attach",
                        "ws_url": f"ws://127.0.0.1:41923/devtools/browser/{uuid}",
                        "allowed_domains": ["studio.youtube.com"],
                        "allowed_workspace_roots": [str(ws_root)],
                    },
                )
                self.assertTrue(open_res["ok"])
                self.assertEqual(open_res["mode"], "live_attach")
                self.assertFalse(open_res["focus_stolen"])
                self.assertFalse(open_res["watchdog_enabled"])
                self.assertNotIn(uuid, open_res["ws_url_redacted"])

                tabs_res = client.call("browser.tabs", {})
                self.assertTrue(tabs_res["ok"])
                self.assertEqual(len(tabs_res["tabs"]), 2)

                nav_res = client.call("browser.navigate", {"url": "https://studio.youtube.com/channel/1"})
                self.assertTrue(nav_res["ok"])

                act_res = client.call("browser.act", {"action": "fill", "selector": "#title", "value": "OMG Short"})
                self.assertTrue(act_res["ok"])

                dom_res = client.call("browser.dom", {"max_elements": 50})
                self.assertTrue(dom_res["ok"])
                self.assertEqual(dom_res["dom_generation"], 1)

                up_res = client.call("browser.upload_file", {"selector": "input[type=file]", "paths": [str(clip)]})
                self.assertTrue(up_res["ok"])
                self.assertEqual(up_res["files"], ["short.mp4"])

                wait_res = client.call("browser.wait_for", {"selector": "#upload-done", "timeout_ms": 2000})
                self.assertTrue(wait_res["ok"])

                shot_res = client.call("browser.screenshot", {"som_boxes": [{"bounds": [1, 1, 5, 5], "ref": "@e1"}]})
                self.assertTrue(shot_res["ok"])
                self.assertFalse(shot_res["runtime_enabled"])
                self.assertFalse(shot_res["dom_mutated"])
                self.assertEqual(shot_res["som_ids"], ["@e1"])

                # storage_save hard-denied in live_attach
                with self.assertRaises(self.worker_mod.WorkerError) as ctx_cookie:
                    client.call("browser.storage_save", {"path": str(ws_root / "cookies.json")})
                self.assertEqual(ctx_cookie.exception.error_code, self.guard.LIVE_PROFILE_COOKIE_EXPORT_FORBIDDEN)

                ts_res = client.call("browser.trace_start", {"out_dir": str(trace_dir), "name": "cwv"})
                self.assertTrue(ts_res["ok"])
                te_res = client.call("browser.trace_stop", {})
                self.assertTrue(te_res["ok"])
                self.assertEqual(te_res["async_depth"], 0)

                close_res = client.call("browser.close", {})
                self.assertTrue(close_res["ok"])
                self.assertFalse(close_res["user_browser_killed"])
                self.assertEqual(close_res["closed_owned_target_ids"], ["agent-tab-1"])
                self.assertEqual(close_res["preserved_user_target_ids"], ["user-tab-1"])
            finally:
                client.close()

    def test_three_modes_and_three_engines_parity(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ws_root = Path(td) / "ws"
            ws_root.mkdir(mode=0o700)
            srt = ws_root / "captions.srt"
            srt.write_text("1\n00:00:00,000 --> 00:00:01,000\nHello\n", encoding="utf-8")
            profiles_root = Path(td) / "profiles"

            # 1. Three modes in BrowserSessionManager
            mgr = self.shaft_bridge.BrowserSessionManager(
                mock_backend=True,
                allowed_workspace_roots=[ws_root],
                profiles_root=profiles_root,
            )
            # live_attach
            r_live = mgr.open_session(mode="live_attach", allowed_domains=["example.com"])
            self.assertEqual(r_live["mode"], "live_attach")
            self.assertFalse(r_live["watchdog_enabled"])
            self.assertFalse(r_live["focus_stolen"])
            with self.assertRaises(cc.ChaosSecurityError) as ctx_live_save:
                mgr.storage_save(ws_root / "state.json")
            self.assertEqual(ctx_live_save.exception.code, self.guard.LIVE_PROFILE_COOKIE_EXPORT_FORBIDDEN)
            c_live = mgr.close_session()
            self.assertFalse(c_live["user_browser_killed"])
            self.assertEqual(c_live["preserved_user_target_ids"], ["user-tab-1"])

            # persistent_profile
            r_pers = mgr.open_session(mode="persistent_profile", profile_name="omg-brand")
            self.assertEqual(r_pers["mode"], "persistent_profile")
            self.assertTrue(r_pers["watchdog_enabled"])
            pdir = profiles_root / "omg-brand"
            self.assertTrue(pdir.is_dir())
            self.assertEqual(stat.S_IMODE(pdir.stat().st_mode), 0o700)
            save_ok = mgr.storage_save(ws_root / "brand_state.json")
            self.assertTrue(save_ok["ok"])
            self.assertEqual(stat.S_IMODE((ws_root / "brand_state.json").stat().st_mode), 0o600)
            load_ok = mgr.storage_load(ws_root / "brand_state.json")
            self.assertTrue(load_ok["ok"])
            mgr.close_session()

            # Invalid profile_name rejected
            for bad_prof in ("../escape", "bad/name", "bad\x00name"):
                with self.assertRaises(cc.ChaosSecurityError):
                    mgr.open_session(mode="persistent_profile", profile_name=bad_prof)

            # isolated + redirect reauth
            mgr.open_session(mode="isolated", allowed_domains=["allowed.example"])
            with self.assertRaises(cc.ChaosSecurityError) as ctx_dom:
                mgr.navigate("https://evil.example/steal")
            self.assertEqual(ctx_dom.exception.code, self.guard.BROWSER_DOMAIN_DENIED)
            mgr.close_session()

            # 2. Three engines parity (playwright, shaft-mcp, shaft-cli)
            for eng in ("playwright", "shaft-mcp", "shaft-cli"):
                bm = self.shaft_bridge.BrowserSessionManager(
                    mock_backend=True,
                    allowed_workspace_roots=[ws_root],
                )
                o = bm.open_session(mode="isolated", engine=eng, allowed_domains=["docs.automatest.org"])
                self.assertTrue(o["ok"])
                self.assertEqual(o["engine"], eng)
                self.assertTrue(bm.navigate("https://docs.automatest.org")["ok"])
                self.assertTrue(bm.dom_snapshot()["ok"])
                self.assertTrue(bm.act("fill", selector="#q", value="shaft")["ok"])
                self.assertTrue(bm.upload_file([str(srt)], selector="input[type=file]")["ok"])
                self.assertTrue(bm.close_session()["ok"])

            # 3. Deterministic engine="auto" + require_visual_oculix fail-closed when shaft_client absent
            real_mgr = self.shaft_bridge.BrowserSessionManager(mock_backend=False)
            with self.assertRaises(cc.ChaosSecurityError) as ctx_oc:
                real_mgr.resolve_engine("auto", require_visual_oculix=True)
            self.assertEqual(ctx_oc.exception.code, "SHAFT_MCP_UNAVAILABLE")

            # 4. ShaftMcpBrowserAdapter passes shared sessionName + attachWsUrl
            seen_calls: list[tuple[str, dict]] = []

            class _FakeShaftClient:
                def call_tool(self, tool_name, args=None, **kw):
                    seen_calls.append((tool_name, dict(args or {})))
                    return {"ok": True, "url": "https://docs.automatest.org"}

            mcp_mgr = self.shaft_bridge.BrowserSessionManager(
                mock_backend=False,
                shaft_client=_FakeShaftClient(),
                session_name="shared-sess-1",
                allowed_workspace_roots=[ws_root],
            )
            mcp_mgr.open_session(
                mode="live_attach",
                engine="shaft-mcp",
                ws_url="ws://127.0.0.1:41923/devtools/browser/abcd1234efgh5678",
            )
            self.assertEqual(seen_calls[0][0], "browser_open")
            self.assertEqual(seen_calls[0][1]["sessionName"], "shared-sess-1")
            self.assertIn("attachWsUrl", seen_calls[0][1])
            mcp_mgr.close_session()
            self.assertEqual(seen_calls[-1][0], "browser_close")
            self.assertTrue(seen_calls[-1][1]["detachOnly"])

    def test_upload_file_denies_symlinks_secrets_and_outside_workspace(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ws = Path(td) / "ws"
            outside = Path(td) / "outside"
            ws.mkdir(mode=0o700)
            outside.mkdir(mode=0o700)
            good = ws / "video.mp4"
            good.write_bytes(b"MP4")
            secret_env = ws / ".env"
            secret_env.write_text("SECRET=1\n", encoding="utf-8")
            secret_pem = ws / "private.pem"
            secret_pem.write_text("KEY\n", encoding="utf-8")
            ext_file = outside / "leak.txt"
            ext_file.write_text("outside\n", encoding="utf-8")
            sym_in_ws = ws / "link_to_ext.txt"
            os.symlink(ext_file, sym_in_ws)
            sym_local = ws / "link_to_good.mp4"
            os.symlink(good, sym_local)

            ok_paths = self.worker_mod.validate_upload_paths([str(good)], [ws])
            self.assertEqual(ok_paths, [str(good.resolve())])

            for bad in (
                str(secret_env),
                str(secret_pem),
                str(ext_file),
                str(sym_in_ws),
                str(sym_local),
                str(ws),
                "../outside/leak.txt",
            ):
                with self.assertRaises(self.worker_mod.WorkerError) as ctx:
                    self.worker_mod.validate_upload_paths([bad], [ws])
                self.assertEqual(ctx.exception.error_code, self.worker_mod.UPLOAD_PATH_FORBIDDEN, bad)

    def test_screenshot_forbids_runtime_enable(self) -> None:
        mgr = self.shaft_bridge.BrowserSessionManager(mock_backend=True)
        mgr.open_session()
        with self.assertRaises(cc.ChaosSecurityError) as ctx:
            mgr.screenshot(cdp_commands=[{"method": "Runtime.enable", "params": {}}])
        self.assertEqual(ctx.exception.code, "CDP_DOM_MUTATION_FORBIDDEN")

    def test_phase0_readonly_vs_mutating_13_browser_commands_and_keep_browser_open(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            sec_dir = Path(td) / "secrets"
            ws_dir = Path(td) / "ws"
            ws_dir.mkdir(mode=0o700)
            (ws_dir / "post.mp4").write_bytes(b"MP4")
            vault = cc.generate_owner_vault(sec_dir)

            exe = self.shaft_bridge.DesktopBatchExecutor(
                nickname="rog",
                device_spki_sha256="a" * 64,
                allowed_workspace_roots=[ws_dir],
                mock_backend=True,
                secrets_dir=sec_dir,
            )

            # Phase 0 read-only batch with keep_browser_open=True preserves attached tab!
            inv_task = {
                "task_id": "inv-browser-1",
                "keep_browser_open": True,
                "steps": [
                    {"cmd": "browser.open", "mode": "live_attach", "allowed_domains": ["example.com"]},
                    {"cmd": "browser.tabs"},
                    {"cmd": "browser.dom", "max_elements": 25},
                    {"cmd": "browser.wait_for", "selector": "#ready", "timeout_ms": 1000},
                    {"cmd": "browser.screenshot"},
                ],
            }
            inv_env = cc.seal_task_envelope_v3(
                inv_task,
                vault,
                target_slot="desktop",
                target_nickname="rog",
                target_device_spki_sha256="a" * 64,
                batch_preauthorized=False,
                phase="INVESTIGATE",
            )
            inv_res = exe.execute_verified_envelope_v3(
                inv_env,
                owner_pub_spki_b64=vault["owner_pub_spki_b64"],
                e2ee_key=vault["e2ee_master_key"],
                expected_owner_hash=vault["owner_hash"],
                replay_cache=cc.BoundedReplayCache(),
            )
            self.assertTrue(inv_res["ok"], inv_res)
            self.assertTrue(inv_res["teardown_stop_bg_verified"])
            self.assertEqual(inv_res["approvals_before_execution"], 0)
            self.assertTrue(exe.browser.active)

            # Mutating browser.upload_file rejected in Phase 0 INVESTIGATE
            with self.assertRaises(cc.ReadOnlyViolationError):
                cc.validate_phase0_investigate_steps(
                    [{"cmd": "browser.upload_file", "selector": "input[type=file]", "path": "post.mp4"}],
                    slot="desktop",
                )

            # Mutating batch under MAX_APPROVALS=1 CampaignApprovalLease
            mut_steps = [
                {"cmd": "browser.navigate", "url": "https://example.com/upload"},
                {"cmd": "browser.act", "action": "check", "selector": "#agree"},
                {"cmd": "browser.upload_file", "selector": "input[type=file]", "path": "post.mp4"},
                {"cmd": "browser.close"},
            ]
            import time as _time

            now_ms = int(_time.time() * 1000)
            lease = cc.CampaignApprovalLease(
                campaign_id="camp-browser-1",
                plan_digest_sha256=cc.compute_plan_digest_sha256(mut_steps),
                steps_sha256=cc.compute_steps_sha256(mut_steps),
                issued_at_ms=now_ms,
                expires_at_ms=now_ms + 300_000,
                target_nickname="rog",
                target_slot="desktop",
                target_device_spki_sha256="a" * 64,
            )
            mut_env = cc.seal_task_envelope_v3(
                {"task_id": "mut-browser-1", "steps": mut_steps},
                vault,
                target_slot="desktop",
                target_nickname="rog",
                target_device_spki_sha256="a" * 64,
                batch_preauthorized=True,
                campaign_lease=lease,
                seq=2,
            )
            mut_res = exe.execute_verified_envelope_v3(
                mut_env,
                owner_pub_spki_b64=vault["owner_pub_spki_b64"],
                e2ee_key=vault["e2ee_master_key"],
                expected_owner_hash=vault["owner_hash"],
                replay_cache=cc.BoundedReplayCache(),
            )
            self.assertTrue(mut_res["ok"], mut_res)
            self.assertEqual(mut_res["approvals_before_execution"], 1)
            self.assertEqual(mut_res["approvals_during_execution"], 0)
            self.assertEqual(mut_res["approvals_after_execution"], 0)
            self.assertFalse(exe.browser.active)

    # ---- Wave B3: browser-setup, doctor Check #6, Timeout & Readiness ----

    def test_browser_setup_dry_run_and_verify_live_attach(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            fake_home = Path(td) / "home"
            fake_home.mkdir(mode=0o700)
            chrome_dir = fake_home / ".config" / "google-chrome"
            chrome_dir.mkdir(parents=True, mode=0o700)
            (chrome_dir / "lockfile").write_text(str(os.getpid()), encoding="utf-8")
            uuid = "11223344-5566-7788-99aa-bbccddeeff00"
            pfile = chrome_dir / "DevToolsActivePort"
            pfile.write_text(f"41923\n/devtools/browser/{uuid}\n", encoding="utf-8")
            os.chmod(pfile, 0o600)

            rep = self.cli_mod.run_browser_setup(
                install_playwright=True,
                install_shaft=True,
                verify_live_attach=True,
                user_data_dir=chrome_dir,
                dry_run=True,
                home_dir=fake_home,
            )
            self.assertEqual(len(rep["actions"]), 3)
            pw_act = next(a for a in rep["actions"] if a["action"] == "install_playwright")
            self.assertTrue(pw_act["dry_run"])
            self.assertFalse(pw_act["mutates_system_site_packages"])
            self.assertFalse((fake_home / ".chaos-control" / "runtime" / "browser-venv").exists())
            # Raw UUID must NEVER appear anywhere in the browser-setup report
            self.assertNotIn(uuid, json.dumps(rep))

    def test_doctor_check6_browser_and_shaft_readiness(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            fake_home = Path(td) / "home"
            rt = fake_home / ".chaos-control" / "runtime"
            venv_bin = rt / "browser-venv" / "bin"
            shaft_bin = rt / "shaft" / "bin"
            venv_bin.mkdir(parents=True, mode=0o700)
            shaft_bin.mkdir(parents=True, mode=0o700)
            py_stub = venv_bin / "python"
            py_stub.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            os.chmod(py_stub, 0o755)
            mcp_stub = shaft_bin / "shaft-mcp"
            mcp_stub.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            os.chmod(mcp_stub, 0o755)
            lease_file = rt / "shaft-mcp-lease.json"
            lease_file.write_text(json.dumps({"port": 18444, "token": "lease-secret-xyz"}), encoding="utf-8")
            os.chmod(lease_file, 0o600)

            chk, flags = self.cli_mod._doctor_check_browser_and_shaft_readiness(home=fake_home, path_env="/usr/bin")
            self.assertEqual(chk["name"], "browser_and_shaft_readiness")
            self.assertEqual(chk["status"], "pass")
            self.assertTrue(flags["playwright_available"])
            self.assertTrue(flags["shaft_mcp_installed"])
            self.assertTrue(flags["shaft_mcp_connected"])
            self.assertIn("live_browser_attach_ready", flags)
            self.assertNotIn("lease-secret-xyz", json.dumps(chk))

    def test_batch_timeout_resolution_for_browser_vs_interactive(self) -> None:
        self.assertEqual(self.daemon_mod._resolve_batch_timeout_s({"cmd": "ping"}), 20.0)
        self.assertEqual(
            self.daemon_mod._resolve_batch_timeout_s({"steps": [{"cmd": "browser.upload_file"}]}),
            60.0,
        )
        self.assertEqual(
            self.daemon_mod._resolve_batch_timeout_s({}, task_dict={"batch_timeout_ms": 120_000}),
            120.0,
        )
        self.assertEqual(
            self.daemon_mod._resolve_batch_timeout_s({"batch_timeout_ms": 999_999}),
            300.0,
        )


if __name__ == "__main__":
    unittest.main()
