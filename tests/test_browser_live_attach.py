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
            "url": "https://mail.example.com/mail/u/0/#inbox",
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
                nickname="workstation",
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
                target_nickname="workstation",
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
                target_nickname="workstation",
                target_slot="desktop",
                target_device_spki_sha256="a" * 64,
            )
            mut_env = cc.seal_task_envelope_v3(
                {"task_id": "mut-browser-1", "steps": mut_steps},
                vault,
                target_slot="desktop",
                target_nickname="workstation",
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

    # ---- CC-209-R1 Regressions (P0-1..P0-4, P1-5..P1-10, P2-11..P2-13) ----

    def test_r1_p0_1_storage_path_confinement_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ws = Path(td) / "ws"
            outside = Path(td) / "outside"
            ws.mkdir(mode=0o700)
            outside.mkdir(mode=0o700)
            sym_dir = ws / "sym"
            os.symlink(outside, sym_dir)

            # No configured roots -> fail closed
            mgr_no_roots = self.shaft_bridge.BrowserSessionManager(mock_backend=True)
            mgr_no_roots.open_session(mode="isolated")
            with self.assertRaises(cc.ChaosSecurityError) as ctx_empty:
                mgr_no_roots.storage_save("state.json")
            self.assertEqual(ctx_empty.exception.code, "STORAGE_STATE_INVALID")
            with self.assertRaises(self.worker_mod.WorkerError) as ctx_w_empty:
                self.worker_mod._validate_storage_file_path("state.json", [])
            self.assertEqual(ctx_w_empty.exception.error_code, "STORAGE_STATE_INVALID")

            # Confined manager rejects absolute outside, traversal, symlink ancestor, and secret names
            mgr = self.shaft_bridge.BrowserSessionManager(mock_backend=True, allowed_workspace_roots=[ws])
            mgr.open_session(mode="isolated")
            for bad_path in (
                str(outside / "escape.json"),
                "../outside/escape.json",
                str(sym_dir / "escape.json"),
                "sym/escape.json",
                str(ws / ".env"),
                str(ws / "owner.pem"),
            ):
                with self.assertRaises(cc.ChaosSecurityError) as ctx_bad:
                    mgr.storage_save(bad_path)
                self.assertEqual(ctx_bad.exception.code, "STORAGE_STATE_INVALID", bad_path)
                with self.assertRaises(self.worker_mod.WorkerError) as ctx_wbad:
                    self.worker_mod._validate_storage_file_path(bad_path, [ws])
                self.assertEqual(ctx_wbad.exception.error_code, "STORAGE_STATE_INVALID", bad_path)

    def test_r1_p0_2_mode_ws_url_guard_shaft_cookie_block_and_cli_no_quit(self) -> None:
        ws_url = "ws://127.0.0.1:41923/devtools/browser/abcd1234efgh5678"
        mgr = self.shaft_bridge.BrowserSessionManager(mock_backend=True)
        for bad_mode in ("isolated", "persistent_profile"):
            with self.assertRaises(cc.ChaosSecurityError) as ctx:
                mgr.open_session(mode=bad_mode, ws_url=ws_url)
            self.assertEqual(ctx.exception.code, "PAYLOAD_INVALID", bad_mode)

        rt = self.worker_mod.PlaywrightWorkerRuntime(mock_mode=True)
        with self.assertRaises(self.worker_mod.WorkerError) as ctx_w:
            rt.cmd_open({"mode": "isolated", "ws_url": ws_url})
        self.assertEqual(ctx_w.exception.error_code, "PAYLOAD_INVALID")

        # Underscore SHAFT cookie tools blocked via shaft.call_tool when browser.mode == "live_attach"
        with tempfile.TemporaryDirectory() as td:
            exe = self.shaft_bridge.DesktopBatchExecutor(
                nickname="workstation",
                device_spki_sha256="a" * 64,
                allowed_workspace_roots=[td],
                mock_backend=True,
            )
            exe.browser.open_session(mode="live_attach")
            for bad_tool in (
                "browser_storage_save",
                "browser_storage_load",
                "browser_get_cookies",
                "network_get_all_cookies",
                "storage_get_cookies",
            ):
                res = exe.execute_step({"cmd": "shaft.call_tool", "tool": bad_tool, "args": {}})
                self.assertFalse(res["ok"], bad_tool)
                self.assertEqual(res["error_code"], self.guard.LIVE_PROFILE_COOKIE_EXPORT_FORBIDDEN, bad_tool)

        # shaft-cli close_session in live_attach MUST NOT call `browser quit`
        cli_calls: list[list[str]] = []
        cli_mgr = self.shaft_bridge.BrowserSessionManager(mock_backend=False, shaft_cli_path=sys.executable)
        cli_mgr._run_shaft_cli = lambda args, timeout_s=30.0: (cli_calls.append(list(args)) or {"ok": True})  # type: ignore[method-assign]
        cli_mgr.open_session(mode="live_attach", engine="shaft-cli", ws_url=ws_url)
        cli_mgr.close_session()
        self.assertFalse(any("quit" in call for call in cli_calls), cli_calls)

    def test_r1_p0_3_live_attach_page_scoped_route_child_targets_and_closeable_split(self) -> None:
        # Child iframe / worker via parent_owned=True & openerFrameId
        policy = {"allowed_domains": ["studio.youtube.com"]}
        d_child = self.guard.authorize_live_attach_target(
            {"targetId": "sw-1", "type": "service_worker", "url": "https://evil.example/sw.js"},
            owned_target_ids={"tab-agent"},
            parent_owned=True,
            **policy,
        )
        self.assertFalse(d_child["ok"])
        self.assertEqual(d_child["action"], "close")

        d_frame = self.guard.authorize_live_attach_target(
            {"targetId": "iframe-1", "openerFrameId": "tab-agent", "type": "iframe", "url": "https://evil.example/f"},
            owned_target_ids={"tab-agent"},
            **policy,
        )
        self.assertFalse(d_frame["ok"])
        self.assertEqual(d_frame["action"], "close")

        # Verify page.route (NOT context.route) is used in live_attach and active_tab is guarded but NOT closeable
        routed_context: list[str] = []
        routed_pages: list[str] = []
        cdp_sent: list[tuple[str, dict]] = []

        class _FakePage:
            def __init__(self, url: str) -> None:
                self.url = url
                self._handlers: dict[str, list] = {}

            def title(self) -> str:
                return self.url

            def route(self, pat: str, fn) -> None:
                routed_pages.append(pat)

            def on(self, ev: str, fn) -> None:
                self._handlers.setdefault(ev, []).append(fn)

            def close(self) -> None:
                pass

        class _FakeCdp:
            def __init__(self, tid: str) -> None:
                self._tid = tid
                self._handlers: dict[str, list] = {}

            def send(self, method: str, params: dict):
                cdp_sent.append((method, params))
                if method == "Target.getTargetInfo":
                    return {"targetInfo": {"targetId": self._tid}}
                return {}

            def on(self, ev: str, fn) -> None:
                self._handlers.setdefault(ev, []).append(fn)

            def detach(self) -> None:
                pass

        user_pg = _FakePage("https://mail.example.com")
        agent_pg = _FakePage("about:blank")

        class _FakeContext:
            def __init__(self) -> None:
                self.pages = [user_pg, agent_pg]

            def route(self, pat: str, fn) -> None:
                routed_context.append(pat)

            def new_cdp_session(self, pg):
                return _FakeCdp("real-cdp-agent-42" if pg is agent_pg else "real-cdp-user-1")

        rt = self.worker_mod.PlaywrightWorkerRuntime(mock_mode=False)
        rt.mode = "live_attach"
        rt.active = True
        rt.allowed_domains = ["studio.youtube.com"]
        rt._context = _FakeContext()
        rt._page = agent_pg
        rt._owns_page = False  # e.g. active_tab attached (guarded, NOT closeable)
        rt._guarded_target_ids.add("real-cdp-agent-42")
        rt._install_domain_guards()
        self.assertEqual(routed_context, [])
        self.assertEqual(routed_pages, ["**/*"])
        tabs = rt.cmd_tabs({})["tabs"]
        by_tid = {t["target_id"]: t for t in tabs}
        self.assertIn("real-cdp-agent-42", by_tid)
        self.assertTrue(by_tid["real-cdp-agent-42"]["owned_by_agent"])
        self.assertFalse(by_tid["real-cdp-user-1"]["owned_by_agent"])

    def test_r1_p0_4_ws_uuid_redacted_in_learning_engine_and_cli_errors(self) -> None:
        from core.learning_engine import scrub_sensitive_telemetry

        uuid = "deadbeef-1234-5678-9abc-def012345678"
        raw = f"connect failed on ws://127.0.0.1:41923/devtools/browser/{uuid} timeout"
        scrubbed = scrub_sensitive_telemetry(raw)
        self.assertNotIn(uuid, scrubbed)
        self.assertIn("/devtools/browser/[REDACTED]", scrubbed)

        class _ErrClient:
            def call_tool(self, *_a, **_kw):
                return {"ok": False, "error_code": "ERR", "error": raw}

        adapter = self.shaft_bridge.ShaftMcpBrowserAdapter(_ErrClient(), session_name="sess-ok")
        with self.assertRaises(cc.ChaosSecurityError) as ctx_a:
            adapter.call("browser_open", {})
        self.assertNotIn(uuid, str(ctx_a.exception))

        import subprocess as _sp
        from unittest import mock as _mock

        cli_mgr = self.shaft_bridge.BrowserSessionManager(mock_backend=False, shaft_cli_path=sys.executable)
        with _mock.patch.object(
            self.shaft_bridge,
            "_default_subprocess_runner",
            side_effect=_sp.TimeoutExpired(cmd=["shaft-cli", raw], timeout=5.0),
        ):
            with self.assertRaises(cc.ChaosSecurityError) as ctx_cli:
                cli_mgr._run_shaft_cli(["browser", "init"])
        self.assertNotIn(uuid, str(ctx_cli.exception))

    def test_r1_p1_5_watchdog_never_killpg_own_group_and_proc_stat_rfind(self) -> None:
        from browser_watchdog import BrowserWatchdog
        from unittest import mock as _mock

        killpg_calls: list[tuple[int, int]] = []
        kill_calls: list[tuple[int, int]] = []
        dog = BrowserWatchdog(killpg=lambda pgid, sig: killpg_calls.append((pgid, sig)))
        dog.pid = 999999
        dog.pgid = os.getpgrp()
        with _mock.patch("os.kill", side_effect=lambda pid, sig: kill_calls.append((pid, sig))):
            with _mock.patch.object(dog, "_group_alive", return_value=False):
                res = dog.reap(timeout_s=0.1)
        self.assertTrue(res["ok"])
        self.assertEqual(killpg_calls, [])
        self.assertTrue(any(pid == 999999 for pid, _ in kill_calls))

        # /proc/<pid>/stat with spaces and parens in comm name
        raw_stat = "12345 (chrome (GPU) proc) Z 100 100 100 0 -1\n"
        rparen = raw_stat.rfind(")")
        self.assertEqual(raw_stat[rparen + 2 :].split()[0], "Z")
        self.assertEqual(int(raw_stat[rparen + 2 :].split()[1]), 100)

    def test_r1_p1_6_timeout_sanitization_encrypted_peek_and_abort_reset(self) -> None:
        self.assertEqual(self.daemon_mod._resolve_batch_timeout_s({"batch_timeout_ms": 0}), 20.0)
        self.assertEqual(self.daemon_mod._resolve_batch_timeout_s({"batch_timeout_ms": -500}), 20.0)
        self.assertEqual(self.daemon_mod._resolve_batch_timeout_s({"batch_timeout_ms": True}), 20.0)
        self.assertEqual(self.daemon_mod._resolve_batch_timeout_s({"batch_timeout_ms": float("nan")}), 20.0)
        self.assertEqual(self.daemon_mod._resolve_batch_timeout_s({"batch_timeout_ms": float("inf")}), 20.0)
        self.assertIsNone(self.daemon_mod._sanitize_positive_timeout_ms(float("nan")))
        self.assertIsNone(self.daemon_mod._sanitize_positive_timeout_ms(0))

        # Encrypted ChaosEnvelope v3 peek resolves browser 60s timeout without mutating replay_cache
        with tempfile.TemporaryDirectory() as td:
            vault = cc.generate_owner_vault(Path(td) / "sec")
            env = cc.seal_task_envelope_v3(
                {"task_id": "t-peek", "steps": [{"cmd": "browser.open"}]},
                vault,
                target_slot="desktop",
                target_nickname="workstation",
                target_device_spki_sha256="a" * 64,
                batch_preauthorized=False,
                phase="INVESTIGATE",
            )
            fake_ws = object.__new__(self.daemon_mod.DesktopRelayWsClient)
            fake_ws.daemon = SimpleNamespace(
                vault=vault,
                nickname="workstation",
                device_entry={"spki_sha256": "a" * 64},
            )
            peeked = fake_ws._peek_verified_task_dict_for_timeout(env)
            self.assertIsInstance(peeked, dict)
            self.assertEqual(self.daemon_mod._resolve_batch_timeout_s(env, task_dict=peeked), 60.0)

        # abort_active_operation clears active and _backend_kind (never silent mock fallback)
        bm = self.shaft_bridge.BrowserSessionManager(mock_backend=False)
        bm.active = True
        bm._backend_kind = "playwright-worker"
        bm.abort_active_operation()
        self.assertFalse(bm.active)
        self.assertEqual(bm._backend_kind, "")

    def test_r1_p1_7_browser_act_dom_ref_bypasses_desktop_shown_registry(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            exe = self.shaft_bridge.DesktopBatchExecutor(
                nickname="workstation",
                device_spki_sha256="a" * 64,
                allowed_workspace_roots=[td],
                mock_backend=True,
            )
            self.assertTrue(exe.execute_step({"cmd": "browser.open"})["ok"])
            self.assertTrue(exe.execute_step({"cmd": "browser.act", "action": "fill", "selector": "#search", "value": "hi"})["ok"])
            dom = exe.execute_step({"cmd": "browser.dom"})
            self.assertTrue(dom["ok"])
            act_ref = exe.execute_step({"cmd": "browser.act", "action": "click", "ref": "@e1"})
            self.assertTrue(act_ref["ok"], act_ref)
            self.assertEqual(act_ref["selector"], "#search")

    def test_r1_p1_8_oauth_scrub_semicolon_matrix_and_nested_urls(self) -> None:
        u = (
            "https://portal.example/app;jsessionid=JSESS_SECRET/cb"
            "?safe=1;x-amz-signature=AWS_SIG;samlresponse=SAML_BLOB"
            "&next=https%3A%2F%2Fapp.example%2Fdone%3Fcode%3DNESTED_CODE%26ticket%3DTKT1#frag"
        )
        scrubbed = self.guard.scrub_oauth_url_params(u)
        for leaked in ("JSESS_SECRET", "AWS_SIG", "SAML_BLOB", "NESTED_CODE", "TKT1", "frag"):
            self.assertNotIn(leaked, scrubbed)
        self.assertIn("safe=1", scrubbed)

    def test_r1_p1_9_devtools_dir_privacy_and_loopback_dns_scheme_port(self) -> None:
        from unittest import mock as _mock

        # 0644 file in 0755 dir rejected (neither restricts 0o077)
        with tempfile.TemporaryDirectory() as td:
            pub_dir = Path(td) / "pub"
            pub_dir.mkdir(mode=0o755)
            os.chmod(pub_dir, 0o755)
            p = pub_dir / "DevToolsActivePort"
            p.write_text("41923\n/devtools/browser/abcd1234efgh5678\n", encoding="utf-8")
            os.chmod(p, 0o644)
            with self.assertRaises(self.bridge.BrowserBridgeError) as ctx_pub:
                self.bridge.read_devtools_active_port_file(pub_dir)
            self.assertEqual(ctx_pub.exception.error_code, self.bridge.DEVTOOLS_ACTIVE_PORT_INVALID)

            # 0775 group-writable dir rejected
            os.chmod(pub_dir, 0o775)
            os.chmod(p, 0o600)
            with self.assertRaises(self.bridge.BrowserBridgeError) as ctx_gw:
                self.bridge.read_devtools_active_port_file(pub_dir)
            self.assertEqual(ctx_gw.exception.error_code, self.bridge.DEVTOOLS_ACTIVE_PORT_INVALID)

            # Traversal in user_data_dir rejected
            with self.assertRaises(self.bridge.BrowserBridgeError) as ctx_tr:
                self.bridge.read_devtools_active_port_file(str(pub_dir / ".." / "pub"))
            self.assertEqual(ctx_tr.exception.error_code, self.bridge.DEVTOOLS_ACTIVE_PORT_INVALID)

        # Bad scheme, bad port, and localhost resolving to non-loopback IP rejected
        for bad in ("ftp://127.0.0.1:9222/x", "ws://127.0.0.1:99999/x"):
            with self.assertRaises(self.bridge.BrowserBridgeError) as ctx:
                self.bridge._require_loopback_url(bad)
            self.assertEqual(ctx.exception.error_code, self.bridge.NON_LOOPBACK_REFUSED)

        with _mock.patch(
            "socket.getaddrinfo",
            return_value=[(2, 1, 6, "", ("93.184.216.34", 0))],
        ):
            with self.assertRaises(self.bridge.BrowserBridgeError) as ctx_dns:
                self.bridge._require_loopback_url("ws://localhost:9222/devtools/browser/abcd1234efgh5678")
            self.assertEqual(ctx_dns.exception.error_code, self.bridge.NON_LOOPBACK_REFUSED)

    def test_r1_p1_10_venv_trust_and_pinned_browser_setup(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            rt = Path(td) / "rt"
            venv_bin = rt / "browser-venv" / "bin"
            venv_bin.mkdir(parents=True, mode=0o700)
            py = venv_bin / "python"
            py.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            os.chmod(py, 0o755)
            os.chmod(rt / "browser-venv", 0o775)
            # Group-writable browser-venv rejected
            self.assertIsNone(self.worker_mod.resolve_browser_venv_python(rt))
            os.chmod(rt / "browser-venv", 0o700)
            self.assertEqual(self.worker_mod.resolve_browser_venv_python(rt), py)

        # Pinned playwright version & option-like runtime_dir rejected
        with tempfile.TemporaryDirectory() as td:
            rep = self.cli_mod.run_browser_setup(install_playwright=True, dry_run=True, home_dir=Path(td))
            pw_act = rep["actions"][0]
            cmds_flat = " ".join(" ".join(c) for c in pw_act["commands"])
            self.assertIn(f"playwright=={self.cli_mod.PINNED_PLAYWRIGHT_VERSION}", cmds_flat)
            self.assertNotIn("--upgrade pip", cmds_flat)

            with self.assertRaises(ValueError):
                self.cli_mod.run_browser_setup(runtime_dir="--evil-flag", dry_run=True, home_dir=Path(td))

    def test_r1_p2_11_worker_id_mismatch_and_oversized_frame_guard(self) -> None:
        client = self.worker_mod.PlaywrightWorkerClient(mock_mode=True)

        class _FakeStdin:
            def write(self, _s):
                pass

            def flush(self):
                pass

            def close(self):
                pass

        class _FakeProc:
            pid = 999999
            stdin = _FakeStdin()
            stdout = None

            def poll(self):
                return 0

            def wait(self, timeout=1.0):
                return 0

        import queue as _q

        q = _q.Queue()
        q.put(json.dumps({"jsonrpc": "2.0", "id": 999, "result": {"ok": True}}))
        client._proc = _FakeProc()  # type: ignore[assignment]
        client._stdout_queue = q
        client._start_unlocked = lambda: None  # type: ignore[method-assign]
        with self.assertRaises(self.worker_mod.WorkerError) as ctx:
            client.call("initialize", {})
        self.assertEqual(ctx.exception.error_code, "WORKER_PROTOCOL_ERROR")

    def test_r1_p2_12_invisible_char_blocked_tab_and_shaft_cli_multifile_reject(self) -> None:
        rt = self.worker_mod.PlaywrightWorkerRuntime(mock_mode=True)
        rt.blocked_apps = ("1password",)
        self.assertTrue(rt._tab_matches_blocked("https://app.example", "1\u200bpassword Vault"))
        self.assertTrue(rt._tab_matches_blocked("https://app.example", "１password"))

        with tempfile.TemporaryDirectory() as td:
            ws = Path(td)
            f1 = ws / "a.mp4"
            f2 = ws / "b.srt"
            f1.write_bytes(b"1")
            f2.write_bytes(b"2")
            mgr = self.shaft_bridge.BrowserSessionManager(mock_backend=False, allowed_workspace_roots=[ws])
            mgr.active = True
            mgr._backend_kind = "shaft-cli"
            with self.assertRaises(cc.ChaosSecurityError) as ctx:
                mgr.upload_file([str(f1), str(f2)], selector="input[type=file]")
            self.assertEqual(ctx.exception.code, "UNSUPPORTED_BACKEND")

    def test_r1_p2_13_upload_staging_adapter_session_validation_and_bool_port(self) -> None:
        # TOCTOU-free staging copies fd bytes into private 0700 stage dir and cleans up on close
        with tempfile.TemporaryDirectory() as td:
            ws = Path(td) / "ws"
            ws.mkdir(mode=0o700)
            src = ws / "clip.mp4"
            src.write_bytes(b"ORIGINAL_CONTENT")
            rt = self.worker_mod.PlaywrightWorkerRuntime(mock_mode=True)
            rt.cmd_open({"mode": "isolated", "allowed_workspace_roots": [str(ws)]})
            res = rt.cmd_upload_file({"selector": "input[type=file]", "paths": [str(src)]})
            self.assertTrue(res["ok"])
            staged_path = Path(rt._mock_uploaded_files[0])
            self.assertNotEqual(staged_path, src)
            self.assertEqual(staged_path.read_bytes(), b"ORIGINAL_CONTENT")
            self.assertEqual(stat.S_IMODE(staged_path.stat().st_mode), 0o600)
            stage_parent = staged_path.parent.parent
            rt.cmd_close()
            self.assertFalse(stage_parent.exists())

        # Adapter session_name validation
        with self.assertRaises(cc.ChaosSecurityError):
            self.shaft_bridge.ShaftMcpBrowserAdapter(object(), session_name="--bad")
        with self.assertRaises(cc.ChaosSecurityError):
            self.shaft_bridge.ShaftCliBrowserAdapter(lambda a, t: {}, session_name="../bad")

        # doctor Check #6 rejects bool port in shaft-mcp-lease.json
        with tempfile.TemporaryDirectory() as td:
            fake_home = Path(td) / "h"
            rt_dir = fake_home / ".chaos-control" / "runtime"
            rt_dir.mkdir(parents=True, mode=0o700)
            lease_file = rt_dir / "shaft-mcp-lease.json"
            lease_file.write_text(json.dumps({"port": True, "token": "t"}), encoding="utf-8")
            os.chmod(lease_file, 0o600)
            _chk, flags = self.cli_mod._doctor_check_browser_and_shaft_readiness(home=fake_home, path_env="/usr/bin")
            self.assertFalse(flags["shaft_mcp_connected"])

    # ---- CC-209-R2 Regressions (P0-1..P0-2, P1-1..P1-3, P2-1..P2-3) ----

    def test_r2_p0_1_live_attach_preserves_user_service_worker_and_enforces_agent_attached_child(self) -> None:
        closed_targets: list[str] = []
        detached_sessions: list[str] = []
        cdp_sessions: list[Any] = []

        class _FakePage:
            def __init__(self, url: str) -> None:
                self.url = url
                self.routes: list[str] = []
                self.handlers: dict[str, list] = {}

            def route(self, pat: str, fn) -> None:
                self.routes.append(pat)

            def on(self, ev: str, fn) -> None:
                self.handlers.setdefault(ev, []).append(fn)

            def close(self) -> None:
                pass

        class _FakeCdp:
            def __init__(self, label: str) -> None:
                self.label = label
                self.handlers: dict[str, list] = {}
                self.sent: list[tuple[str, dict]] = []

            def on(self, ev: str, fn) -> None:
                self.handlers.setdefault(ev, []).append(fn)

            def send(self, method: str, params: dict):
                self.sent.append((method, params))
                if method == "Target.closeTarget":
                    closed_targets.append(str(params.get("targetId") or ""))
                if method == "Target.getTargetInfo":
                    return {"targetInfo": {"targetId": self.label}}
                return {}

            def detach(self) -> None:
                detached_sessions.append(self.label)

            def emit(self, ev: str, payload: dict) -> None:
                for fn in self.handlers.get(ev, []):
                    fn(payload)

        agent_pg = _FakePage("about:blank")
        popup_pg = _FakePage("https://studio.youtube.com/popup")
        browser_cdp = _FakeCdp("browser")

        class _FakeCtx:
            pages = [agent_pg]

            def route(self, *_a, **_kw) -> None:
                raise AssertionError("context.route must NOT be called in live_attach")

            def new_cdp_session(self, pg):
                s = _FakeCdp("tid-agent" if pg is agent_pg else "tid-popup")
                cdp_sessions.append(s)
                return s

        rt = self.worker_mod.PlaywrightWorkerRuntime(mock_mode=False)
        rt.mode = "live_attach"
        rt.active = True
        rt.allowed_domains = ["studio.youtube.com"]
        rt._context = _FakeCtx()
        rt._page = agent_pg
        rt._browser_cdp = browser_cdp
        rt._guarded_target_ids.add("tid-agent")
        rt._closeable_target_ids.add("tid-agent")
        rt._install_domain_guards()

        agent_cdp = cdp_sessions[-1]
        # 1. Global Target.targetCreated / Target.targetInfoChanged for pre-existing user Gmail SW -> PRESERVED!
        agent_cdp.emit(
            "Target.targetCreated",
            {"targetInfo": {"targetId": "user-gmail-sw", "type": "service_worker", "url": "https://mail.example.com/sw.js"}},
        )
        agent_cdp.emit(
            "Target.targetInfoChanged",
            {"targetInfo": {"targetId": "user-gmail-iframe", "type": "iframe", "url": "https://mail.example.com/frame"}},
        )
        self.assertNotIn("user-gmail-sw", closed_targets)
        self.assertNotIn("user-gmail-iframe", closed_targets)

        # 2. Target.attachedToTarget on agent-owned page CDP session -> child rogue worker CLOSED!
        agent_cdp.emit(
            "Target.attachedToTarget",
            {"targetInfo": {"targetId": "agent-rogue-sw", "type": "service_worker", "url": "https://evil.example/sw.js"}},
        )
        self.assertIn("agent-rogue-sw", closed_targets)

        # 3. Popup spawned from agent page also attaches its own CDP Target.setAutoAttach & enforces its child worker!
        for pop_fn in agent_pg.handlers.get("popup", []):
            pop_fn(popup_pg)
        popup_cdp = cdp_sessions[-1]
        self.assertTrue(any(m == "Target.setAutoAttach" for m, _ in popup_cdp.sent))
        popup_cdp.emit(
            "Target.attachedToTarget",
            {"targetInfo": {"targetId": "popup-rogue-w", "type": "worker", "url": "https://evil.example/w.js"}},
        )
        self.assertIn("popup-rogue-w", closed_targets)

        # 4. Teardown detaches all page CDP sessions
        rt._teardown_real()
        self.assertIn("tid-agent", detached_sessions)
        self.assertIn("tid-popup", detached_sessions)

    def test_r2_p0_2_storage_load_reinstalls_domain_guards_and_blocks_service_workers(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ws = Path(td)
            state_file = ws / "state.json"
            state_file.write_text(json.dumps({"cookies": [], "origins": []}), encoding="utf-8")
            os.chmod(state_file, 0o600)

            created_ctx_kwargs: list[dict] = []
            routed_new_ctx: list[str] = []
            cdp_auto_attach: list[dict] = []

            class _FakeCdp:
                def on(self, *_a):
                    pass

                def send(self, m, p):
                    if m == "Target.setAutoAttach":
                        cdp_auto_attach.append(p)
                    return {}

                def detach(self):
                    pass

            class _FakePage:
                closed = False

                def close(self):
                    self.closed = True

            class _FakeCtx:
                def __init__(self, label: str) -> None:
                    self.label = label
                    self.closed = False

                def new_page(self):
                    return _FakePage()

                def route(self, pat, _fn):
                    routed_new_ctx.append(f"{self.label}:{pat}")

                def new_cdp_session(self, _pg):
                    return _FakeCdp()

                def close(self):
                    self.closed = True

            class _FakeBrowser:
                def new_context(self, **kw):
                    created_ctx_kwargs.append(dict(kw))
                    return _FakeCtx("new")

            # Verify in BrowserSessionManager.storage_load
            mgr = self.shaft_bridge.BrowserSessionManager(mock_backend=False, allowed_workspace_roots=[ws])
            mgr.mode = "isolated"
            mgr._backend_kind = "playwright"
            mgr.active = True
            mgr.allowed_domains = ["allowed.example"]
            old_ctx = _FakeCtx("old")
            old_page = _FakePage()
            mgr._browser = _FakeBrowser()
            mgr._context = old_ctx
            mgr._page = old_page
            mgr._owns_context = True
            mgr._owns_page = True
            res = mgr.storage_load(state_file)
            self.assertTrue(res["ok"])
            self.assertEqual(created_ctx_kwargs[0].get("service_workers"), "block")
            self.assertIn("new:**/*", routed_new_ctx)
            self.assertTrue(cdp_auto_attach)
            self.assertTrue(old_ctx.closed)
            self.assertTrue(old_page.closed)

            # Verify in PlaywrightWorkerRuntime.cmd_storage_load
            created_ctx_kwargs.clear()
            routed_new_ctx.clear()
            cdp_auto_attach.clear()
            rt = self.worker_mod.PlaywrightWorkerRuntime(mock_mode=False)
            rt.mode = "isolated"
            rt.active = True
            rt.allowed_domains = ["allowed.example"]
            rt.allowed_workspace_roots = [ws]
            rt._browser = _FakeBrowser()
            rt._context = _FakeCtx("old2")
            rt._page = _FakePage()
            rt._owns_context = True
            rt._owns_page = True
            res_w = rt.cmd_storage_load({"path": str(state_file)})
            self.assertTrue(res_w["ok"])
            self.assertEqual(created_ctx_kwargs[0].get("service_workers"), "block")
            self.assertIn("new:**/*", routed_new_ctx)
            self.assertTrue(cdp_auto_attach)

    def test_r2_p1_1_envelope_v3_ignores_unsigned_outer_batch_timeout(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            vault = cc.generate_owner_vault(Path(td) / "sec")
            env = cc.seal_task_envelope_v3(
                {"task_id": "t-signed-timeout", "batch_timeout_ms": 90_000, "steps": [{"cmd": "browser.open"}]},
                vault,
                target_slot="desktop",
                target_nickname="workstation",
                target_device_spki_sha256="a" * 64,
                batch_preauthorized=False,
                phase="INVESTIGATE",
            )
            # Attacker attaches unsigned outer batch_timeout_ms=1000 to DoS/truncate signed 90_000ms task
            tampered_outer = dict(env)
            tampered_outer["batch_timeout_ms"] = 1_000
            tampered_outer["timeout_ms"] = 1_000
            fake_ws = object.__new__(self.daemon_mod.DesktopRelayWsClient)
            fake_ws.daemon = SimpleNamespace(
                vault=vault,
                nickname="workstation",
                device_entry={"spki_sha256": "a" * 64},
            )
            peeked = fake_ws._peek_verified_task_dict_for_timeout(tampered_outer)
            self.assertIsInstance(peeked, dict)
            self.assertEqual(self.daemon_mod._resolve_batch_timeout_s(tampered_outer, task_dict=peeked), 90.0)
            # Even if task_dict is None (unverified envelope), unsigned outer timeout MUST NOT override default
            self.assertEqual(self.daemon_mod._resolve_batch_timeout_s(tampered_outer, task_dict=None), 20.0)

    def test_r2_p1_2_create_target_fallback_tracks_real_new_page_target_id(self) -> None:
        from unittest import mock as _mock

        closed_tids: list[str] = []

        class _FakePage:
            def __init__(self, url: str = "about:blank") -> None:
                self.url = url

            def route(self, *_a):
                pass

            def on(self, *_a):
                pass

        new_pg = _FakePage()

        class _FakeCdp:
            def __init__(self, tid: str) -> None:
                self.tid = tid

            def send(self, m, p):
                if m == "Target.createTarget":
                    return {"targetId": "T_bg"}
                if m == "Target.closeTarget":
                    closed_tids.append(str(p.get("targetId") or ""))
                if m == "Target.getTargetInfo":
                    return {"targetInfo": {"targetId": self.tid}}
                return {}

            def on(self, *_a):
                pass

            def detach(self):
                pass

        class _FakeCtx:
            pages: list[Any] = []

            def new_page(self):
                return new_pg

            def new_cdp_session(self, pg):
                return _FakeCdp("T_new" if pg is new_pg else "T_other")

        class _FakeBrowser:
            contexts = [_FakeCtx()]

            def new_browser_cdp_session(self):
                return _FakeCdp("T_browser")

        class _FakeChromium:
            def connect_over_cdp(self, *_a, **_kw):
                return _FakeBrowser()

        class _FakePw:
            chromium = _FakeChromium()

            def start(self):
                return self

            def stop(self):
                pass

        fake_sync_mod = SimpleNamespace(sync_playwright=lambda: _FakePw())
        rt = self.worker_mod.PlaywrightWorkerRuntime(mock_mode=False)
        with (
            _mock.patch.dict(sys.modules, {"playwright": SimpleNamespace(), "playwright.sync_api": fake_sync_mod}),
            _mock.patch.object(self.worker_mod.time, "sleep", return_value=None),
            _mock.patch.object(self.worker_mod.time, "monotonic", side_effect=[0.0, 5.0]),
        ):
            res = rt.cmd_open(
                {
                    "mode": "live_attach",
                    "tab_policy": "new_tab",
                    "ws_url": "ws://127.0.0.1:41923/devtools/browser/abcd1234efgh5678",
                }
            )
        self.assertTrue(res["ok"])
        self.assertIn("T_bg", closed_tids)
        self.assertIn("T_new", rt._guarded_target_ids)
        self.assertIn("T_new", rt._closeable_target_ids)
        self.assertEqual(rt._page_target_ids[id(new_pg)], "T_new")

    def test_r2_p1_3_navigate_and_dom_snapshot_scrub_oauth_url_params(self) -> None:
        secret_url = "https://portal.example/cb?code=OAUTH_SECRET&state=S1&token=TOK#frag"
        mgr = self.shaft_bridge.BrowserSessionManager(mock_backend=True)
        mgr.open_session(mode="isolated", allowed_domains=["portal.example"])
        nav = mgr.navigate(secret_url)
        for leak in ("OAUTH_SECRET", "S1", "TOK", "frag"):
            self.assertNotIn(leak, nav["url"])

        # In-proc playwright dom_snapshot scrubs URL
        class _FakePage:
            url = secret_url

            def evaluate(self, *_a):
                return []

        mgr_pw = self.shaft_bridge.BrowserSessionManager(mock_backend=False)
        mgr_pw.active = True
        mgr_pw._backend_kind = "playwright"
        mgr_pw._page = _FakePage()
        dom_pw = mgr_pw.dom_snapshot()
        for leak in ("OAUTH_SECRET", "S1", "TOK", "frag"):
            self.assertNotIn(leak, dom_pw["url"])

        # shaft-cli dom_snapshot scrubs URL
        mgr_cli = self.shaft_bridge.BrowserSessionManager(mock_backend=False, shaft_cli_path=sys.executable)
        mgr_cli.active = True
        mgr_cli._backend_kind = "shaft-cli"
        mgr_cli.current_url = secret_url
        mgr_cli._run_shaft_cli = lambda args, timeout_s=30.0: {"ok": True}  # type: ignore[method-assign]
        dom_cli = mgr_cli.dom_snapshot()
        for leak in ("OAUTH_SECRET", "S1", "TOK", "frag"):
            self.assertNotIn(leak, dom_cli["url"])

    def test_r2_p2_1_cookie_guard_normalizes_hyphens_prefixes_and_aliases(self) -> None:
        for alias in (
            "browser-storage-save",
            "shaft_browser_storage_save",
            "browser.get_all_cookies",
            "browser_getcookies",
            "storage_get_all_cookies",
            "browser-export-cookies",
            "shaft.browser.storage-load",
        ):
            res = self.guard.guard_live_profile_cookie_export("live_attach", alias)
            self.assertFalse(res["ok"], alias)
            self.assertEqual(res["error_code"], self.guard.LIVE_PROFILE_COOKIE_EXPORT_FORBIDDEN, alias)

    def test_r2_p2_2_bridge_normalize_blocked_token_nfkc_fullwidth(self) -> None:
        mgr = self.shaft_bridge.BrowserSessionManager(mock_backend=True)
        mgr.blocked_apps = frozenset({"1password"})
        self.assertTrue(mgr._tab_matches_blocked("https://vault.example", "１password"))
        self.assertTrue(mgr._tab_matches_blocked("https://vault.example", "1\u200bpassword"))

    def test_r2_p2_3_percent_encoded_ws_uuid_and_relative_fragment_nested_url(self) -> None:
        from core.learning_engine import scrub_sensitive_telemetry

        uuid = "cafe0123-4567-89ab-cdef-0123456789ab"
        encoded = f"ws%3A%2F%2F127.0.0.1%3A41923%2Fdevtools%2Fbrowser%2F{uuid}"
        scrubbed = scrub_sensitive_telemetry(encoded)
        self.assertNotIn(uuid, scrubbed)
        self.assertEqual(scrubbed, "[REDACTED]")

        rel_frag = self.guard.scrub_oauth_url_params(
            "https://app.example/login?next=%2Fcallback%23access_token%3DFRAG_SECRET"
        )
        self.assertNotIn("FRAG_SECRET", rel_frag)


if __name__ == "__main__":
    unittest.main()
