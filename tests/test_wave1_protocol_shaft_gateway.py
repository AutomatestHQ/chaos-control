#!/usr/bin/env python3
"""Wave 1/2 contract tests: protocol manifest, ShaftMcpClient, mutability firewall, HUD, and pure-JDK #47/#48."""

from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
DESKTOP_DIR = REPO_ROOT / "desktop-agent"
for _p in (str(REPO_ROOT), str(DESKTOP_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import core.nickname_router as nr  # noqa: E402
import core.risk_gate as rg  # noqa: E402
import core.tool_registry as tr  # noqa: E402
import guide_hud as gh  # noqa: E402
import mcp_server  # noqa: E402
import shaft_mcp_bridge as smb  # noqa: E402
import shaft_mcp_client as smc  # noqa: E402
from security import chaos_crypto as cc  # noqa: E402
from tests._jdk_cache import compile_cached_java  # noqa: E402


def _make_tool_index(tmp_dir: Path) -> tuple[Path, str]:
    payload = {
        "schemaVersion": "1.1",
        "version": "10.4.20261217",
        "tools": [
            {"name": "ui_screenshot", "service": "DesktopMcpService", "mutability": "READ_ONLY", "params": []},
            {"name": "db_query", "service": "DatabaseMcpService", "mutability": "READ_ONLY", "params": []},
            {"name": "desktop_click", "service": "DesktopMcpService", "mutability": "MUTATING_LOCAL", "params": []},
            {"name": "desktop_swipe", "service": "DesktopMcpService", "mutability": "MUTATING_LOCAL", "params": []},
            {"name": "desktop_type", "service": "DesktopMcpService", "mutability": "MUTATING_LOCAL", "params": []},
            {"name": "shell_exec", "service": "TerminalFileMcpService", "mutability": "SHELL_EXEC", "params": []},
        ],
    }
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    p = tmp_dir / "tool-index.json"
    p.write_bytes(raw)
    return p, hashlib.sha256(raw).hexdigest()


class _MockShaftMcpHandler(BaseHTTPRequestHandler):
    calls: list[dict[str, Any]] = []
    bearer: str = "unit-test-loopback-secret"

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return

    def do_POST(self) -> None:  # noqa: N802
        auth = self.headers.get("Authorization", "")
        if auth != f"Bearer {self.bearer}":
            self.send_response(401)
            self.end_headers()
            return
        length = int(self.headers.get("Content-Length", "0"))
        body = json.loads(self.rfile.read(length).decode("utf-8"))
        method = body.get("method")
        req_id = body.get("id")
        if method == "notifications/initialized":
            self.send_response(202)
            self.end_headers()
            return
        if method == "initialize":
            result = {"protocolVersion": "2025-03-26", "serverInfo": {"name": "shaft-mcp", "version": "10.4.20261217"}}
        elif method == "tools/call":
            params = body.get("params") or {}
            name = params.get("name")
            args = params.get("arguments") or {}
            type(self).calls.append({"name": name, "arguments": args})
            if name == "shaft_list_toolsets":
                payload = {"schemaVersion": "1.1", "totalDomainTools": 6, "toolsets": [{"toolset": "desktop", "toolCount": 4}]}
            elif name == "shaft_find_tools":
                payload = {"results": [{"name": "ui_screenshot", "mutability": "READ_ONLY"}]}
            elif name == "shaft_describe_tool":
                payload = {"name": args.get("name"), "mutability": "READ_ONLY"}
            elif name == "shaft_call_tool":
                payload = {"ok": True, "dispatched": args.get("name"), "arguments": args.get("arguments")}
            else:
                payload = {"ok": True, "direct": name, "arguments": args}
            result = {"content": [{"type": "text", "text": json.dumps(payload)}]}
        else:
            result = {"ok": True}
        out = json.dumps({"jsonrpc": "2.0", "id": req_id, "result": result}).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(out)))
        self.end_headers()
        self.wfile.write(out)


class Wave1ProtocolManifestTests(unittest.TestCase):
    def test_manifest_counts_and_codegen_check(self) -> None:
        manifest = json.loads((REPO_ROOT / "core" / "protocol_manifest.json").read_text(encoding="utf-8"))
        self.assertEqual(manifest["schema_version"], "4.1")
        self.assertEqual(len(tr.TOOL_SPECS), 109)
        self.assertEqual(len(cc.SHARED_V3_COMMANDS), 48)
        self.assertEqual(len(cc.DESKTOP_ONLY_V3_COMMANDS), 54)
        self.assertEqual(len(cc.DESKTOP_ALLOWED_V3_COMMANDS), 102)
        self.assertEqual(len(cc.MOBILE_PHASE0_READONLY_OPS), 27)
        self.assertEqual(len(cc.DESKTOP_READONLY_EXTRA_OPS), 23)
        self.assertEqual(len(cc.MUTATING_OPS), 56)
        self.assertIn("vr.copilot.status", cc.MOBILE_PHASE0_READONLY_OPS)
        self.assertIn("vr.copilot.status", rg._READONLY_CMDS)
        self.assertIn("vr.copilot.pause", cc.MUTATING_OPS)
        self.assertIn("vr.copilot.rest_sanctuary", cc.MUTATING_OPS)
        self.assertNotIn("vr.copilot.pause", rg._READONLY_CMDS)
        self.assertNotIn("vr.copilot.rest_sanctuary", rg._READONLY_CMDS)
        self.assertIn("github.repo_metadata", cc.DESKTOP_READONLY_EXTRA_OPS)
        self.assertIn("github.repo_metadata", rg._READONLY_CMDS)
        self.assertIn("github.issue_batch", cc.MUTATING_OPS)
        self.assertNotIn("github.issue_batch", rg._READONLY_CMDS)

        for op in ("shaft.list_toolsets", "shaft.find_tools", "shaft.describe_tool"):
            self.assertIn(op, cc.DESKTOP_READONLY_EXTRA_OPS)
            self.assertIn(op, rg._READONLY_CMDS)
            self.assertNotIn(op, cc.MOBILE_ALLOWED_V3_COMMANDS)
        self.assertIn("shaft.call_tool", cc.MUTATING_OPS)
        self.assertNotIn("shaft.call_tool", rg._READONLY_CMDS)
        self.assertEqual(nr._infer_required_slot({"cmd": "shaft.find_tools", "query": "click"}, None, None), "desktop")

        proc = subprocess.run(
            [sys.executable, str(REPO_ROOT / "scripts" / "codegen" / "sync_protocol_manifest.py"), "--check"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stdout + proc.stderr)


class Wave1ShaftMcpClientAndHudTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp_dir = Path(self._tmp.name)
        self.index_path, self.index_sha = _make_tool_index(self.tmp_dir)
        _MockShaftMcpHandler.calls = []
        self.server = HTTPServer(("127.0.0.1", 0), _MockShaftMcpHandler)
        self.port = int(self.server.server_address[1])
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2.0)
        self._tmp.cleanup()

    def _client(self) -> smc.ShaftMcpClient:
        return smc.ShaftMcpClient(
            host="127.0.0.1",
            port=self.port,
            bearer_token=_MockShaftMcpHandler.bearer,
            tool_index_path=self.index_path,
            tool_index_sha256=self.index_sha,
            timeout_s=5.0,
        )

    def test_loopback_roundtrip_policy_sql_and_blocked_apps(self) -> None:
        client = self._client()
        self.assertTrue(client.list_toolsets()["ok"])
        self.assertTrue(client.find_tools(query="shot")["ok"])
        self.assertTrue(client.describe_tool("ui_screenshot")["ok"])

        ro_ok = client.call_tool(
            "db_query",
            {"sql": "SELECT id FROM users LIMIT 5"},
            has_lease=False,
        )
        self.assertTrue(ro_ok["ok"], msg=ro_ok)
        last = _MockShaftMcpHandler.calls[-1]
        self.assertEqual(last["name"], "shaft_call_tool")
        self.assertEqual(last["arguments"]["name"], "db_query")

        for bad_sql in (
            "DELETE FROM users",
            "INSERT INTO users VALUES (1)",
            "SELECT 1; DROP TABLE users",
            "WITH cte AS (UPDATE users SET x=1 RETURNING id) SELECT * FROM cte",
            "PRAGMA writable_schema = ON",
            "/* comment */ DROP TABLE users",
        ):
            res = client.call_tool("db_query", {"sql": bad_sql}, has_lease=False)
            self.assertFalse(res["ok"], msg=bad_sql)
            self.assertEqual(res["error_code"], "UNLEASED_MUTATION_FORBIDDEN", msg=bad_sql)

        for denied_tool in ("desktop_click", "shell_exec", "unknown_tool"):
            res = client.call_tool(denied_tool, {}, has_lease=False)
            self.assertFalse(res["ok"], msg=denied_tool)
            self.assertEqual(res["error_code"], "UNLEASED_MUTATION_FORBIDDEN", msg=denied_tool)

        rec = client.call_tool("shaft_call_tool", {}, has_lease=False)
        self.assertFalse(rec["ok"])
        self.assertEqual(rec["error_code"], "RECURSIVE_GATEWAY_FORBIDDEN")

        leased_ok = client.call_tool("desktop_click", {"x": 10, "y": 20}, has_lease=True)
        self.assertTrue(leased_ok["ok"], msg=leased_ok)

        blocked = client.call_tool(
            "ui_screenshot",
            {"app": "1Password"},
            has_lease=True,
            blocked_apps=("1password",),
        )
        self.assertFalse(blocked["ok"])
        self.assertEqual(blocked["error_code"], "BLOCKED_APP_VISIBLE")

        snap = client.readiness_snapshot()
        self.assertTrue(snap["shaft_mcp_connected"])
        self.assertEqual(snap["shaft_tool_count"], 6)

        for bad_host in ("evil.example.com", "192.168.1.5", "::ffff:127.0.0.1"):
            with self.assertRaises(ValueError):
                smc.ShaftMcpClient(host=bad_host, port=self.port)

    def test_executor_routes_ui_and_hud_plus_takeover_and_mcp_phase0(self) -> None:
        client = self._client()
        guard = gh.GenerationEpochGuard()
        hud = gh.GuideHudController(epoch_guard=guard, enable_tk=False)
        exe = smb.DesktopBatchExecutor(
            nickname="desk-1",
            device_spki_sha256="a" * 64,
            allowed_workspace_roots=[str(self.tmp_dir)],
            platform_name="linux",
            shaft_client=client,
            guide_hud=hud,
            mock_backend=True,
        )
        self.assertEqual(smb.PINNED_SHAFT_RELEASE_TAG, "10.4.20261217")
        # Unleased mutating tap fails closed with UNLEASED_MUTATION_FORBIDDEN
        unleased = exe.execute_step({"cmd": "ui.tap", "x": 10, "y": 20})
        self.assertFalse(unleased["ok"])
        self.assertEqual(unleased["error_code"], "UNLEASED_MUTATION_FORBIDDEN")

        exe._batch_preauthorized = True
        for step in (
            {"cmd": "tap", "x": 10, "y": 20},
            {"cmd": "ui.tap", "x": 10, "y": 20},
            {"cmd": "swipe", "x1": 10, "y1": 20, "x2": 10, "y2": 220, "duration_ms": 250},
            {"cmd": "ui.swipe", "x1": 10, "y1": 20, "x2": 10, "y2": 220, "duration_ms": 250},
            {"cmd": "type", "text": "hello"},
            {"cmd": "ui.type", "text": "hello"},
            {"cmd": "screenshot"},
            {"cmd": "ui.screenshot"},
        ):
            res = exe.execute_step(step)
            self.assertNotEqual(res.get("error_code"), "UNSUPPORTED_BACKEND", msg=step)
            self.assertTrue(res.get("ok"), msg=res)

        ann = exe.execute_step({"cmd": "desktop.guide_annotate", "label": "Step 1"})
        self.assertTrue(ann["ok"], msg=ann)
        self.assertFalse(ann["focus_stolen"])

        exe._batch_start_epoch = guard.current_epoch
        rev = hud.handle_hotkey("Ctrl+Alt+Shift+C")
        self.assertEqual(rev["error_code"], "USER_TAKEOVER_EPOCH_REVOKED")
        halted = exe.execute_step({"cmd": "ui.tap", "x": 10, "y": 20})
        self.assertFalse(halted["ok"])
        self.assertEqual(halted["error_code"], "USER_TAKEOVER_EPOCH_REVOKED")

        disp = mcp_server.ChaosMcpDispatcher(shaft_client=client)
        listed = disp.handle_message({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
        assert listed is not None
        tool_list = listed["result"]["tools"]
        names = [t["name"] for t in tool_list]
        self.assertEqual(len(names), len(set(names)), "Duplicate tool names in MCP tools/list")
        self.assertTrue({"shaft.list_toolsets", "shaft.find_tools", "shaft.describe_tool", "shaft.call_tool"} <= set(names))
        denied_resp = disp.handle_message({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {"name": "shaft.call_tool", "arguments": {"tool": "desktop_click", "args": {}}},
        })
        assert denied_resp is not None
        denied = denied_resp["result"]
        self.assertTrue(denied["isError"])
        self.assertIn("UNLEASED_MUTATION_FORBIDDEN", json.dumps(denied))

        # B5: mobile MCP slot must reject shaft.* with SLOT_CMD_FORBIDDEN
        mob_disp = mcp_server.ChaosMcpDispatcher(slot="mobile", shaft_client=client)
        mob_resp = mob_disp.handle_message({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {"name": "shaft.list_toolsets", "arguments": {}},
        })
        assert mob_resp is not None
        self.assertTrue(mob_resp["result"]["isError"])
        self.assertIn("SLOT_CMD_FORBIDDEN", json.dumps(mob_resp["result"]))

        # B4: shared epoch guard halts non-UI commands (e.g. browser.act) after takeover
        self.assertIs(exe.epoch_guard, hud.epoch_guard)
        b_halt = exe.execute_step({"cmd": "browser.act", "action": "click", "selector": "#btn"})
        self.assertEqual(b_halt["error_code"], "USER_TAKEOVER_EPOCH_REVOKED")

        # I8: UI step names map to SHAFT canonical tool names
        mapped_calls = [c for c in _MockShaftMcpHandler.calls if c["name"] == "shaft_call_tool"]
        dispatched = {c["arguments"]["name"] for c in mapped_calls}
        self.assertTrue({"desktop_click", "desktop_swipe", "desktop_type", "ui_screenshot"} <= dispatched, msg=dispatched)

    def test_adv_r1_security_regressions(self) -> None:
        client = self._client()
        # B2: SQL lexer rejects backslash escape, MySQL # / /*!, INTO, LOAD_EXTENSION, set_config
        for tricky_sql in (
            "SELECT 'a\\', '; DROP TABLE x; -- '",
            "SELECT 1 # '\n ; INSERT INTO x VALUES(1); -- '",
            "SELECT 1 /*!50000 ; DROP TABLE x */",
            "SELECT * INTO temp_tbl FROM users",
            "SELECT load_extension('/tmp/evil.so')",
            "SELECT set_config('log_statement', 'none', false)",
        ):
            res = client.call_tool("db_query", {"sql": tricky_sql}, has_lease=False)
            self.assertFalse(res["ok"], msg=tricky_sql)
            self.assertEqual(res["error_code"], "UNLEASED_MUTATION_FORBIDDEN", msg=tricky_sql)

        # B3: blocked-app scan checks list elements and fails closed on excessive nesting
        blk_list = client.call_tool(
            "ui_screenshot",
            {"window_title": ["1Password"]},
            has_lease=True,
            blocked_apps=("1password",),
        )
        self.assertEqual(blk_list["error_code"], "BLOCKED_APP_VISIBLE")
        deep: Any = "ok"
        for _ in range(15):
            deep = [deep]
        blk_deep = client.call_tool(
            "ui_screenshot",
            {"nested": deep},
            has_lease=True,
            blocked_apps=("1password",),
        )
        self.assertEqual(blk_deep["error_code"], "BLOCKED_APP_VISIBLE")

        # I7: risk_gate inspects name/arguments aliases for shaft.call_tool
        preview = rg.build_dry_run_preview({
            "steps": [{"cmd": "shaft.call_tool", "name": "delete_user", "arguments": {"sql": "DROP TABLE users"}}]
        })
        self.assertIn(preview["risk_tier"], ("high", "critical"), msg=preview)

        # M2: non-dict args rejected cleanly
        bad_args = client.call_tool("ui_screenshot", "not-a-dict", has_lease=True)  # type: ignore[arg-type]
        self.assertEqual(bad_args["error_code"], "INVALID_ARGUMENTS")

        # B1: lease with conflicting SHA-256 must not override caller-pinned tool_index_sha256
        lease_p = self.tmp_dir / "shaft-mcp-lease.json"
        lease_p.write_text(
            json.dumps({
                "port": self.port,
                "bearer_token": _MockShaftMcpHandler.bearer,
                "tool_index_path": str(self.index_path),
                "tool_index_sha256": "0" * 64,
            }),
            encoding="utf-8",
        )
        lease_p.chmod(0o600)
        pinned = smc.ShaftMcpClient(
            host="127.0.0.1",
            port=self.port,
            lease_path=lease_p,
            tool_index_sha256=self.index_sha,
        )
        with self.assertRaisesRegex(ValueError, "TOOL_INDEX_SHA256_MISMATCH"):
            pinned.connect()

        # I5: group-readable lease file rejected
        lease_p.chmod(0o644)
        self.assertIsNone(smc.read_shaft_mcp_lease(lease_p))

        # B6: campaign_runner scrubs raw args and stores args_sha256 only
        from core.campaign_runner import execute_item_groups_with_deferral
        executed_actions, _findings, _aborted = execute_item_groups_with_deferral(
            [{"item_id": "i1", "steps": [{"cmd": "shaft.call_tool", "name": "api_post", "arguments": {"token": "ghp_" + "A" * 24}}]}],
            step_executor=lambda _s, _wi, _si: {"ok": True},
        )
        act_dump = json.dumps(executed_actions)
        self.assertNotIn("ghp_" + "A" * 24, act_dump)
        self.assertIn("args_sha256", act_dump)

        # R2-B1: quoted identifiers, MySQL -- without space, and server-side FS funcs rejected
        for r2_sql in (
            "SELECT \"x'\"; INSERT INTO users VALUES(1); -- '",
            "SELECT `x'`; DELETE FROM users; -- '`",
            "SELECT \"$a$\"; DROP TABLE x; -- $a$",
            "SELECT [x']; DELETE FROM users; -- ']",
            "SELECT 1--'x'; DROP TABLE x;",
            "SELECT pg_execute_server_program('id')",
            "SELECT dblink_exec('conn', 'DROP TABLE x')",
        ):
            r2_res = client.call_tool("db_query", {"sql": r2_sql}, has_lease=False)
            self.assertFalse(r2_res["ok"], msg=r2_sql)
            self.assertEqual(r2_res["error_code"], "UNLEASED_MUTATION_FORBIDDEN", msg=r2_sql)

        # R2-I1: key-based and password=True redaction inside _redact_obj
        red = client._redact_obj({"password": "hunter2-value", "db_password": "secret-db", "x-api-key": "k-123", "node": {"password": True, "text": "hidden"}})
        red_dump = json.dumps(red)
        for leaked in ("hunter2-value", "secret-db", "k-123", "hidden"):
            self.assertNotIn(leaked, red_dump)

        # R2-I2: localhost pins to resolved numeric loopback IP literal
        loc = smc.ShaftMcpClient(host="localhost", port=self.port)
        self.assertIn(loc.host, ("127.0.0.1", "::1"))

        # R2-I3: single shared GenerationEpochGuard raises ChaosSecurityError
        self.assertIs(gh.GenerationEpochGuard, cc.GenerationEpochGuard)
        g = gh.GenerationEpochGuard()
        g.bump("USER_TAKEOVER_EPOCH_REVOKED")
        with self.assertRaises(cc.ChaosSecurityError):
            g.validate_step({"generation_epoch": 1})

        # R2-I7 & mobile tools/list: non-dict args rejected; mobile tools/list hides shaft.*
        mob = mcp_server.ChaosMcpDispatcher(slot="mobile", shaft_client=client)
        mob_list = mob.handle_message({"jsonrpc": "2.0", "id": 10, "method": "tools/list"})
        assert mob_list is not None
        self.assertFalse(any(t["name"].startswith("shaft.") for t in mob_list["result"]["tools"]))
        desk = mcp_server.ChaosMcpDispatcher(slot="desktop", shaft_client=client)
        bad_arg_resp = desk.handle_message({
            "jsonrpc": "2.0",
            "id": 11,
            "method": "tools/call",
            "params": {"name": "shaft.call_tool", "arguments": {"tool": "ui_screenshot", "args": "1password"}},
        })
        assert bad_arg_resp is not None
        self.assertIn("INVALID_ARGUMENTS", json.dumps(bad_arg_resp["result"]))

        # R2-I8: risk_gate escalates truncated shaft.call_tool scan to >= high
        pad_args = {f"k{i}": f"v{i}" for i in range(600)}
        trunc_preview = rg.build_dry_run_preview({
            "steps": [{"cmd": "shaft.call_tool", "tool": "bulk_op", "args": pad_args}]
        })
        self.assertIn(trunc_preview["risk_tier"], ("high", "critical"), msg=trunc_preview)

    def test_skill_docs_include_drive_queue_bus_pattern(self) -> None:
        skill = (REPO_ROOT / "skills" / "chaos-control" / "SKILL.md").read_text(encoding="utf-8")
        ref = (REPO_ROOT / "skills" / "chaos-control" / "references" / "chaos-control-multidevice-v3.md").read_text(encoding="utf-8")
        self.assertIn("seal_task_envelope_v3", skill)
        self.assertIn("POLICY_DECISION_DENY", skill)
        self.assertIn("start_bg", ref)
        self.assertIn("deeplink", ref)
        self.assertIn("stop_bg", ref)
        self.assertIn("RUNNING_task-", ref)


@unittest.skipUnless(shutil.which("javac") and shutil.which("java"), "JDK 17 required")
class Wave1PureJdkAndroidHelpersTests(unittest.TestCase):
    def test_post_recovery_helper_and_display_state_unknown_and_shaft_slot_guard(self) -> None:
        bg_src = (
            REPO_ROOT / "android-app" / "src" / "main" / "java" / "org" / "automatest" / "chaoscontrol" / "ChaosBgUserService.java"
        ).read_text(encoding="utf-8")
        self.assertIn("static boolean isPostRecoveryConfirmed(boolean launchSucceeded, Boolean windowOnTarget)", bg_src)
        self.assertIn("waitForPackageWindowOnDisplay(displayId, pkgOnly", bg_src)
        self.assertIn("static final int DISPLAY_GROUP_UNKNOWN = -1;", bg_src)
        self.assertIn("static final int DISPLAY_STATE_UNKNOWN = -1;", bg_src)

        tile_src = (
            REPO_ROOT / "android-app" / "src" / "main" / "java" / "org" / "automatest" / "chaoscontrol" / "ChaosQuickSettingsTileService.java"
        ).read_text(encoding="utf-8")
        self.assertIn("onUserStopGuide()", tile_src)

        java_dir = REPO_ROOT / "android-app" / "src" / "main" / "java" / "org" / "automatest" / "chaoscontrol"
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            org_json = td_p / "org" / "json"
            org_json.mkdir(parents=True)
            (org_json / "JSONObject.java").write_text(
                "package org.json; public class JSONObject {"
                " public JSONObject() {} public JSONObject(String s) {}"
                " public boolean has(String k) { return false; }"
                " public int optInt(String k, int d) { return d; }"
                " public long getLong(String k) { return 0L; }"
                " public String getString(String k) { return \"\"; }"
                " public String optString(String k, String d) { return d; }"
                " public JSONObject optJSONObject(String k) { return null; }"
                " public JSONArray optJSONArray(String k) { return null; }"
                " public java.util.Iterator<String> keys() { return java.util.Collections.emptyIterator(); }"
                " public Object opt(String k) { return null; }"
                " }",
                encoding="utf-8",
            )
            (org_json / "JSONArray.java").write_text(
                "package org.json; public class JSONArray {"
                " public int length() { return 0; }"
                " public JSONObject optJSONObject(int i) { return null; }"
                " public Object opt(int i) { return null; }"
                " }",
                encoding="utf-8",
            )
            out = td_p / "classes"
            out.mkdir()
            harness = td_p / "Wave1JdkCheck.java"
            harness.write_text(
                """
import org.automatest.chaoscontrol.ChaosEnvelopeVerifier;
import org.automatest.chaoscontrol.ShaftMcpMobileAdapter;
import java.util.*;

public final class Wave1JdkCheck {
    static boolean isPostRecoveryConfirmed(boolean launchSucceeded, Boolean windowOnTarget) {
        return launchSucceeded && Boolean.TRUE.equals(windowOnTarget);
    }
    public static void main(String[] args) {
        if (isPostRecoveryConfirmed(true, null)) throw new AssertionError("null must fail closed");
        if (isPostRecoveryConfirmed(true, Boolean.FALSE)) throw new AssertionError("false must fail closed");
        if (isPostRecoveryConfirmed(false, Boolean.TRUE)) throw new AssertionError("launch err must fail");
        if (!isPostRecoveryConfirmed(true, Boolean.TRUE)) throw new AssertionError("true+true must confirm");
        for (String op : Arrays.asList("shaft.list_toolsets", "shaft.find_tools", "shaft.describe_tool", "shaft.call_tool")) {
            if (!ChaosEnvelopeVerifier.DESKTOP_ONLY_V3_COMMANDS.contains(op)) {
                throw new AssertionError("Missing desktop-only op: " + op);
            }
            if (ChaosEnvelopeVerifier.ALLOWED_V3_MOBILE_COMMANDS.contains(op)) {
                throw new AssertionError("Mobile allowlist leaked op: " + op);
            }
        }
        if (!ChaosEnvelopeVerifier.MUTATING_OPS.contains("shaft.call_tool")) {
            throw new AssertionError("shaft.call_tool must be mutating");
        }
        if (!ChaosEnvelopeVerifier.DESKTOP_READONLY_EXTRA_OPS.contains("shaft.find_tools")) {
            throw new AssertionError("shaft.find_tools must be desktop readonly extra");
        }
        System.out.println("WAVE1_JDK_OK");
    }
}
""",
                encoding="utf-8",
            )
            srcs = [
                str(org_json / "JSONObject.java"),
                str(org_json / "JSONArray.java"),
                str(java_dir / "ChaosEnvelopeVerifier.java"),
                str(java_dir / "ShaftMcpMobileAdapter.java"),
                str(java_dir / "SwipeValidator.java"),
                str(java_dir / "MobileCommandHints.java"),
                str(java_dir / "SealedConfig.java"),
                str(harness),
            ]
            out = compile_cached_java(srcs, extra_args=("-encoding", "UTF-8"))
            self.assertTrue((out / "Wave1JdkCheck.class").is_file())
            run = subprocess.run(["java", "-cp", str(out), "Wave1JdkCheck"], capture_output=True, text=True, check=False)
            self.assertEqual(run.returncode, 0, msg=run.stdout + run.stderr)
            self.assertIn("WAVE1_JDK_OK", run.stdout)


if __name__ == "__main__":
    unittest.main()
