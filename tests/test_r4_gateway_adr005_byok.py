#!/usr/bin/env python3
"""
Round 4 Tests: Unified Tool Gateway (#29), ADR-005 Two-Gate UX (#43),
6-Provider BYOK Planner Layer, Runtime device.capabilities/device.guide,
Relay /goal opt-in gate, and PR #67 F13 parity.
"""

from __future__ import annotations

import asyncio
import http.server
import importlib.util
import io
import json
import os
import re
import socketserver
import subprocess
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from contextlib import redirect_stdout
from pathlib import Path
from typing import Any
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))
RELAY_DIR = REPO_ROOT / "relay-server"
if str(RELAY_DIR) not in sys.path:
    sys.path.insert(0, str(RELAY_DIR))

import chaos_control_relay as relay  # noqa: E402
import mcp_server  # noqa: E402
from core import planner_adapter as pa  # noqa: E402
from core import tool_registry as tr  # noqa: E402
from core.device_registry import build_device_capabilities, build_device_guide  # noqa: E402
from core.campaign_runner import CampaignRunner  # noqa: E402
from security import chaos_crypto as cc  # noqa: E402

_GEMINI_CLIENT_PATH = REPO_ROOT / "gemini-client" / "chaos_control_client.py"
_DESKTOP_BRIDGE_PATH = REPO_ROOT / "desktop-agent" / "shaft_mcp_bridge.py"
_JAVA_VERIFIER = REPO_ROOT / "android-app" / "src" / "main" / "java" / "org" / "automatest" / "chaoscontrol" / "ChaosEnvelopeVerifier.java"
_JAVA_ADAPTER = REPO_ROOT / "android-app" / "src" / "main" / "java" / "org" / "automatest" / "chaoscontrol" / "ShaftMcpMobileAdapter.java"
_SKILL_MD = REPO_ROOT / "skills" / "chaos-control" / "SKILL.md"
_ADR003_MD = REPO_ROOT / "docs" / "ADR-003-single-upfront-approval-law.md"
_ADR005_MD = REPO_ROOT / "docs" / "ADR-005-two-gate-approval-and-byok-providers.md"
_TEST_SECRET = "0123456789abcdef0123456789abcdef"


def _load_mod(name: str, path: Path) -> Any:
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _extract_java_set(src: str, const_name: str) -> set[str]:
    m = re.search(
        rf"(?:public|private)\s+static final Set<String>\s+{re.escape(const_name)}\s*=.*?Arrays\.asList\((.*?)\)\s*\)\s*\);",
        src,
        flags=re.DOTALL,
    )
    assert m is not None, f"Missing Java constant {const_name}"
    return set(re.findall(r'"([^"]+)"', m.group(1)))


def _http_post_raw(url: str, body: dict[str, Any], headers: dict[str, str] | None = None) -> tuple[int, dict[str, Any]]:
    raw = json.dumps(body).encode("utf-8")
    req_headers = {"Content-Type": "application/json", **(headers or {})}
    req = urllib.request.Request(url, data=raw, headers=req_headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=5.0) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as he:
        return he.code, json.loads(he.read().decode("utf-8"))


class _LoopbackMockProvider:
    def __init__(self) -> None:
        self.requests: list[dict[str, Any]] = []
        self.mode: str = "ok"
        self.payload_bytes: bytes = b""
        outer = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, fmt: str, *args: Any) -> None:
                return

            def do_POST(self) -> None:
                clen = int(self.headers.get("Content-Length", "0"))
                raw_body = self.rfile.read(clen)
                outer.requests.append({
                    "path": self.path,
                    "headers": {k.lower(): v for k, v in self.headers.items()},
                    "body": json.loads(raw_body.decode("utf-8")),
                })
                if outer.mode == "error_leak":
                    msg = json.dumps({"error": f"bad key sk-secret1234567890abcd Bearer leakedtok999999"}).encode("utf-8")
                    self.send_response(401)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(msg)))
                    self.end_headers()
                    self.wfile.write(msg)
                    return
                if outer.mode == "oversized":
                    big = b'{"x":"' + (b"a" * 8192) + b'"}'
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(big)))
                    self.end_headers()
                    self.wfile.write(big)
                    return
                if outer.mode == "malformed":
                    bad = b"{not-json"
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(bad)))
                    self.end_headers()
                    self.wfile.write(bad)
                    return
                raw = outer.payload_bytes or json.dumps({
                    "choices": [{"message": {"content": json.dumps({"steps": [{"cmd": "ui.tree"}]})}}]
                }).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

        class Server(socketserver.ThreadingMixIn, http.server.HTTPServer):
            daemon_threads = True

        self._srv = Server(("127.0.0.1", 0), Handler)
        self.base_url = f"http://127.0.0.1:{self._srv.server_address[1]}"
        self._thread = threading.Thread(target=self._srv.serve_forever, daemon=True)

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> None:
        self._srv.shutdown()
        self._srv.server_close()
        self._thread.join(timeout=2.0)


class Round4AllowlistAndAdr005Tests(unittest.TestCase):
    def test_four_way_allowlist_and_f13_mutating_parity(self) -> None:
        verifier_src = _JAVA_VERIFIER.read_text(encoding="utf-8")
        adapter_src = _JAVA_ADAPTER.read_text(encoding="utf-8")

        for op in ("device.capabilities", "device.guide"):
            self.assertIn(op, cc.MOBILE_PHASE0_READONLY_OPS)
            self.assertIn(op, cc.PHASE0_READONLY_OPS)
            self.assertIn(op, cc.SHARED_V3_COMMANDS)
            self.assertIn(op, cc.MOBILE_ALLOWED_V3_COMMANDS)
            self.assertIn(op, cc.DESKTOP_ALLOWED_V3_COMMANDS)
            self.assertNotIn(op, cc.MUTATING_OPS)
            self.assertIn(op, relay._FALLBACK_READONLY_OPS)
            self.assertIn(op, relay._FALLBACK_ALLOWED_MOBILE_V3)
            self.assertNotIn(op, relay._FALLBACK_MUTATING_OPS)
            self.assertIn(op, _extract_java_set(verifier_src, "PHASE0_READONLY_OPS"))
            self.assertIn(op, _extract_java_set(verifier_src, "ALLOWED_V3_MOBILE_COMMANDS"))
            self.assertIn(op, _extract_java_set(adapter_src, "MOBILE_ALLOWED_V3_COMMANDS"))
            self.assertIn(op, _extract_java_set(adapter_src, "READONLY_RECOVERY_OPS"))

        # PR #67 F13: relay fallback mutating set matches Python MUTATING_OPS exactly
        self.assertEqual(relay._FALLBACK_MUTATING_OPS, cc.MUTATING_OPS)
        for op in ("desktop.act_background", "desktop.guide_annotate", "ui.if_present_tap", "guide.annotate", "guide.clear"):
            self.assertIn(op, relay._FALLBACK_MUTATING_OPS)

    def test_adr005_constants_and_docs_parity(self) -> None:
        self.assertEqual(cc.MAX_APPROVALS, 1)
        self.assertEqual(cc.MAX_DISCOVERY_GATE_APPROVALS, 1)
        self.assertEqual(cc.MAX_EXECUTION_GATE_APPROVALS, 1)
        self.assertEqual(cc.TOTAL_CAMPAIGN_APPROVALS_MAX, 2)
        self.assertEqual(cc.MID_RUN_APPROVALS_ALLOWED, 0)
        self.assertEqual(cc.POST_RUN_APPROVALS_ALLOWED, 0)

        verifier_src = _JAVA_VERIFIER.read_text(encoding="utf-8")
        skill_src = _SKILL_MD.read_text(encoding="utf-8")
        adr003 = _ADR003_MD.read_text(encoding="utf-8")
        adr005 = _ADR005_MD.read_text(encoding="utf-8")

        for name, val in (
            ("MAX_APPROVALS", 1),
            ("MAX_DISCOVERY_GATE_APPROVALS", 1),
            ("MAX_EXECUTION_GATE_APPROVALS", 1),
            ("TOTAL_CAMPAIGN_APPROVALS_MAX", 2),
            ("MID_RUN_APPROVALS_ALLOWED", 0),
            ("POST_RUN_APPROVALS_ALLOWED", 0),
        ):
            self.assertRegex(verifier_src, rf"public static final int {name}\s*=\s*{val}\s*;")
            self.assertIn(f"{name} = {val}", skill_src)
            self.assertIn(f"{name} = {val}", adr005)
        self.assertIn("ADR-005", adr003)
        self.assertIn("androidx.appfunctions", adr005)
        self.assertIn("APPROVAL_BUDGET_EXCEEDED", adr005)
        self.assertIn("UNLEASED_MUTATION_FORBIDDEN", adr005)

        proc = subprocess.run(
            [sys.executable, str(REPO_ROOT / "scripts" / "ci" / "check_single_approval_law.py")],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stderr + proc.stdout)

    def test_ci_gate_catches_f13_and_adr005_drift(self) -> None:
        gate = _load_mod("ci_gate_mod", REPO_ROOT / "scripts" / "ci" / "check_single_approval_law.py")
        self.assertEqual(gate.audit_single_approval_law(REPO_ROOT), [])


class Round4ToolRegistryAndClientTests(unittest.TestCase):
    def test_tool_registry_parity_and_deterministic_exporters(self) -> None:
        self.assertEqual(tr.verify_registry_parity(), [])
        gem1 = tr.export_gemini_declarations()
        gem2 = tr.export_gemini_declarations()
        self.assertEqual(json.dumps(gem1, sort_keys=True), json.dumps(gem2, sort_keys=True))
        gem_names = {d["name"] for d in gem1}
        self.assertTrue({"investigate_readonly", "execute_approved_campaign", "device.capabilities", "device.guide", "campaign.plan_dry_run", "campaign.execute_approved"}.issubset(gem_names))

        oa31 = tr.export_openapi_31()
        self.assertEqual(oa31["openapi"], "3.1.0")
        self.assertIn("/tools/device.capabilities", oa31["paths"])
        self.assertIn("/tools/campaign.execute_approved", oa31["paths"])
        self.assertEqual(oa31["components"]["schemas"]["CoordSpace"]["enum"], ["px", "dp", "norm1000"])

        mcp_tools = tr.export_mcp_tools()
        mcp_names = {t["name"] for t in mcp_tools}
        self.assertIn("device.capabilities", mcp_names)
        self.assertIn("device.guide", mcp_names)
        self.assertIn("campaign.plan_dry_run", mcp_names)
        self.assertIn("campaign.execute_approved", mcp_names)
        # Single-step mutating tools must NOT be exposed by default MCP tool list
        self.assertNotIn("tap", mcp_names)
        self.assertNotIn("cli.exec_scoped", mcp_names)

        openai_tools = tr.export_openai_tools()
        self.assertEqual(len(openai_tools), len(tr.TOOL_SPECS))
        for item in openai_tools:
            self.assertEqual(item["type"], "function")
            self.assertRegex(item["function"]["name"], r"^[a-zA-Z0-9_-]{1,64}$")

        # Verify client replaced hardcoded 2-item declarations
        gc = _load_mod("gc_r4", _GEMINI_CLIENT_PATH)
        self.assertEqual(gc.GEMINI_CAMPAIGN_TOOL_DECLARATIONS, gem1)

    def test_runtime_capabilities_and_guide_secret_free(self) -> None:
        caps = build_device_capabilities(
            slot="desktop",
            platform="linux",
            readiness={"ready": True, "api_key": "should-be-dropped", "restore_token": "drop-me"},
        )
        self.assertEqual(caps["schema"], "chaos-device-capabilities/v1")
        self.assertEqual(caps["coord_spaces"], ["px", "dp", "norm1000"])
        self.assertEqual(caps["approval_contract"]["total_campaign_approvals_max"], 2)
        self.assertNotIn("api_key", json.dumps(caps).lower())
        self.assertNotIn("restore_token", json.dumps(caps).lower())

        guide = build_device_guide(slot="mobile", platform="android")
        self.assertIn("ADR-005", guide)
        self.assertIn("norm1000", guide)
        self.assertIn("TOTAL_CAMPAIGN_APPROVALS_MAX = 2", guide)

        bridge = _load_mod("bridge_r4", _DESKTOP_BRIDGE_PATH)
        with tempfile.TemporaryDirectory() as td:
            exec_desk = bridge.DesktopBatchExecutor(
                nickname="desk-r4",
                device_spki_sha256="a" * 64,
                allowed_workspace_roots=[td],
                platform_name="linux",
                mock_backend=True,
            )
            c_res = exec_desk.execute_step({"cmd": "device.capabilities"})
            self.assertTrue(c_res["ok"])
            self.assertEqual(c_res["capabilities"]["slot"], "desktop")
            g_res = exec_desk.execute_step({"cmd": "device.guide"})
            self.assertTrue(g_res["ok"])
            self.assertEqual(g_res["format"], "markdown")
            self.assertIn("ADR-005", g_res["guide_markdown"])

    def test_gemini_client_new_cli_subcommands_and_norm1000(self) -> None:
        gc = _load_mod("gc_r4_cli", _GEMINI_CLIENT_PATH)
        for fmt in ("gemini", "openapi", "mcp", "openai"):
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = gc.main(["export-schema", "--format", fmt])
            self.assertEqual(rc, 0)
            parsed = json.loads(buf.getvalue())
            self.assertTrue(parsed)

        with tempfile.TemporaryDirectory() as td:
            spec_p = Path(td) / "plan.json"
            spec_p.write_text(json.dumps({"steps": [{"cmd": "ui.tap", "text": "Delete account"}]}), encoding="utf-8")
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = gc.main(["plan-dry-run", "--spec", str(spec_p), "--slot", "mobile"])
            self.assertEqual(rc, 0)
            out = json.loads(buf.getvalue())
            self.assertTrue(out["ok"])
            self.assertEqual(out["preview"]["risk_tier"], "critical")

        buf_caps = io.StringIO()
        with redirect_stdout(buf_caps):
            rc = gc.main(["capabilities", "--local", "--slot", "mobile"])
        self.assertEqual(rc, 0)
        self.assertEqual(json.loads(buf_caps.getvalue())["capabilities"]["slot"], "mobile")

        buf_guide = io.StringIO()
        with redirect_stdout(buf_guide):
            rc = gc.main(["guide", "--local", "--slot", "desktop"])
        self.assertEqual(rc, 0)
        self.assertIn("ADR-005", json.loads(buf_guide.getvalue())["guide_markdown"])

        # Out-of-bounds norm1000 coordinate rejected before HTTP dispatch
        with mock.patch.dict(os.environ, {"CHAOS_CONTROL_RELAY_URL": "http://127.0.0.1:9", "CHAOS_CONTROL_SECRET": _TEST_SECRET}):
            with self.assertRaisesRegex(ValueError, "COORD_INVALID"):
                gc.main(["--coord-space", "norm1000", "tap", "1200", "500"])


class Round4McpServerTests(unittest.TestCase):
    def _make_signed_lease(self, item_groups: list[dict[str, Any]]) -> dict[str, Any]:
        plan = {"campaign_id": "mcp-camp-1", "item_groups": item_groups}
        lease = CampaignRunner().seal_lease(
            plan,
            campaign_id="mcp-camp-1",
            target_nickname="desk",
            target_slot="desktop",
            target_device_spki_sha256="a" * 64,
        )
        return lease.to_wire_dict()

    def test_stdio_protocol_and_lease_enforcement(self) -> None:
        executed: list[dict[str, Any]] = []
        dispatcher = mcp_server.ChaosMcpDispatcher(
            slot="desktop",
            execute_campaign_fn=lambda args: (executed.append(args) or {"ok": True, "executed": True}),
        )
        groups = [{"item_id": "g1", "steps": [{"cmd": "ui.tree"}]}]
        lease = self._make_signed_lease(groups)

        msgs = [
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            {"jsonrpc": "2.0", "id": 2, "method": "ping"},
            {"jsonrpc": "2.0", "id": 3, "method": "tools/list"},
            {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "device.capabilities", "arguments": {}}},
            {"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "device.guide", "arguments": {}}},
            {"jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": {"name": "campaign.plan_dry_run", "arguments": {"plan": {"steps": [{"cmd": "ui.tap", "text": "Pay now"}]}}}},
            {"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": "tap", "arguments": {"x": 10, "y": 20}}},
            {"jsonrpc": "2.0", "id": 8, "method": "tools/call", "params": {"name": "campaign.execute_approved", "arguments": {"item_groups": groups}}},
            {"jsonrpc": "2.0", "id": 9, "method": "tools/call", "params": {"name": "campaign.execute_approved", "arguments": {"campaign_lease": lease, "item_groups": groups}}},
        ]
        in_buf = io.StringIO("\n".join(json.dumps(m) for m in msgs) + "\n")
        out_buf = io.StringIO()
        rc = mcp_server.serve_stdio(dispatcher, in_stream=in_buf, out_stream=out_buf)
        self.assertEqual(rc, 0)
        resps = {r["id"]: r for r in (json.loads(line) for line in out_buf.getvalue().splitlines())}
        self.assertNotIn(None, resps)
        self.assertEqual(resps[1]["result"]["serverInfo"]["name"], "chaos-control-mcp")
        self.assertEqual(resps[2]["result"], {})
        self.assertTrue(any(t["name"] == "device.capabilities" for t in resps[3]["result"]["tools"]))
        self.assertTrue(resps[4]["result"]["structuredContent"]["ok"])
        self.assertEqual(resps[5]["result"]["structuredContent"]["format"], "markdown")
        self.assertEqual(resps[6]["result"]["structuredContent"]["preview"]["risk_tier"], "critical")
        self.assertTrue(resps[7]["result"]["isError"])
        self.assertEqual(resps[7]["result"]["structuredContent"]["error_code"], "UNLEASED_MUTATION_FORBIDDEN")
        self.assertTrue(resps[8]["result"]["isError"])
        self.assertEqual(resps[8]["result"]["structuredContent"]["error_code"], "UNLEASED_MUTATION_FORBIDDEN")
        self.assertFalse(resps[9]["result"]["isError"])
        self.assertTrue(resps[9]["result"]["structuredContent"]["executed"])
        self.assertEqual(len(executed), 1)

    def test_http_loopback_only_and_constant_time_bearer_auth(self) -> None:
        dispatcher = mcp_server.ChaosMcpDispatcher(slot="mobile")
        for bad_host in ("0.0.0.0", "::", "192.168.1.5", "example.com"):
            with self.assertRaisesRegex(ValueError, "MCP_NON_LOOPBACK_FORBIDDEN"):
                mcp_server.create_http_server(dispatcher, host=bad_host, port=0, bearer_token="tok-0123456789abcdef")
        for bad_tok in ("", "short-token"):
            with self.assertRaisesRegex(ValueError, "MCP_AUTH_UNCONFIGURED"):
                mcp_server.create_http_server(dispatcher, host="127.0.0.1", port=0, bearer_token=bad_tok)

        token = "mcp-bearer-token-0123456789"
        srv = mcp_server.create_http_server(dispatcher, host="127.0.0.1", port=0, bearer_token=token)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            url = f"http://127.0.0.1:{srv.server_address[1]}/mcp"
            body = {"jsonrpc": "2.0", "id": 1, "method": "ping"}
            c_no, _ = _http_post_raw(url, body)
            self.assertEqual(c_no, 401)
            c_bad, _ = _http_post_raw(url, body, {"Authorization": "Bearer wrong-token-000000000"})
            self.assertEqual(c_bad, 401)
            c_ok, r_ok = _http_post_raw(url, body, {"Authorization": f"Bearer {token}"})
            self.assertEqual(c_ok, 200)
            self.assertEqual(r_ok["result"], {})
        finally:
            srv.shutdown()
            srv.server_close()
            t.join(timeout=2.0)


class Round4BYOKPlannerTests(unittest.TestCase):
    def test_all_six_profiles_via_fake_adapter_and_norm1000(self) -> None:
        env_map = {
            "GEMINI_API_KEY": "gem-test-key-0000",
            "OPENAI_API_KEY": "sk-openai-test-0000",
            "ANTHROPIC_API_KEY": "sk-ant-test-0000",
            "OPENROUTER_API_KEY": "sk-or-test-0000",
            "XAI_API_KEY": "xai-test-0000",
            "CHAOS_PLANNER_BASE_URL": "http://127.0.0.1:11434/v1",
        }
        self.assertEqual(
            set(pa.PROVIDER_PROFILES.keys()),
            {"gemini", "openai", "anthropic", "openrouter", "xai", "local_openai_compat"},
        )
        for pid in pa.PROVIDER_PROFILES:
            adapter = pa.FakeProviderAdapter(
                pid,
                {"steps": [{"cmd": "ui.tap", "coord_space": "norm1000", "x": 500, "y": 250}]},
                env=env_map,
            )
            headers = adapter.build_request_headers()
            self.assertNotIn("key=", adapter.base_url.lower())
            if pid == "gemini":
                self.assertEqual(headers["x-goog-api-key"], "gem-test-key-0000")
            elif pid == "anthropic":
                self.assertEqual(headers["x-api-key"], "sk-ant-test-0000")
                self.assertIn("anthropic-version", headers)
            elif pid == "local_openai_compat":
                self.assertNotIn("Authorization", headers)
            else:
                self.assertTrue(headers["Authorization"].startswith("Bearer "))
            res = adapter.plan(goal="inspect", observation={}, tools=[])
            self.assertEqual(res["steps"][0]["x"], 500)

        # Reject non-loopback plaintext http:// on local_openai_compat and any remote provider
        with self.assertRaisesRegex(pa.PlannerError, "INSECURE_PROVIDER_URL"):
            pa.validate_provider_base_url("local_openai_compat", "http://192.168.1.50:8080/v1")
        with self.assertRaisesRegex(pa.PlannerError, "INSECURE_PROVIDER_URL"):
            pa.validate_provider_base_url("openai", "http://api.openai.com/v1")
        with self.assertRaisesRegex(pa.PlannerError, "SECRET_IN_URL_FORBIDDEN"):
            pa.validate_provider_base_url("gemini", "https://generativelanguage.googleapis.com/v1beta?key=abc")

        # norm1000 bounds enforcement
        self.assertEqual(pa.validate_norm1000_point(0, 1000), (0.0, 1000.0))
        for bad in (-1, 1001, True, False, float("nan"), float("inf"), "500"):
            with self.assertRaisesRegex(ValueError, "COORD_INVALID"):
                pa.validate_norm1000_value(bad)

        # Auto-lease / bypass refusal in planner output
        with self.assertRaisesRegex(pa.PlannerError, "AUTO_APPROVAL_FORBIDDEN"):
            pa.FakePlanner({"campaign_lease": {"campaign_id": "forged"}}).plan(goal="x", observation={}, tools=[])
        with self.assertRaisesRegex(pa.PlannerError, "AUTO_APPROVAL_FORBIDDEN"):
            pa.FakePlanner({"confirm_risky": True}).plan(goal="x", observation={}, tools=[])

    def test_mock_http_headers_redaction_oversized_and_malformed(self) -> None:
        srv = _LoopbackMockProvider()
        srv.start()
        try:
            # Test Gemini x-goog-api-key header (no ?key=) via patched URL validation
            srv.payload_bytes = json.dumps({
                "candidates": [{"content": {"parts": [{"text": json.dumps({"steps": [{"cmd": "ping"}]})}]}}]
            }).encode("utf-8")
            with mock.patch.object(pa, "validate_provider_base_url", return_value=srv.base_url):
                gem = pa.HttpBYOKPlanner("gemini", api_key="gem-super-secret-xyz", base_url=srv.base_url)
                out = gem.plan(goal="ping", observation={}, tools=[])
            self.assertEqual(out["steps"][0]["cmd"], "ping")
            self.assertEqual(srv.requests[-1]["headers"]["x-goog-api-key"], "gem-super-secret-xyz")
            self.assertNotIn("key=", srv.requests[-1]["path"].lower())

            # Test Anthropic x-api-key header
            srv.payload_bytes = json.dumps({
                "content": [{"text": json.dumps({"steps": [{"cmd": "ping"}]})}]
            }).encode("utf-8")
            with mock.patch.object(pa, "validate_provider_base_url", return_value=srv.base_url):
                ant = pa.HttpBYOKPlanner("anthropic", api_key="ant-super-secret-xyz", base_url=srv.base_url)
                out_a = ant.plan(goal="ping", observation={}, tools=[])
            self.assertEqual(out_a["steps"][0]["cmd"], "ping")
            self.assertEqual(srv.requests[-1]["headers"]["x-api-key"], "ant-super-secret-xyz")

            # Test local_openai_compat loopback error secret redaction, oversized, malformed
            local = pa.HttpBYOKPlanner(
                "local_openai_compat",
                base_url=srv.base_url,
                api_key="sk-secret1234567890abcd",
                max_response_bytes=1024,
            )
            srv.mode = "error_leak"
            with self.assertRaises(pa.PlannerError) as err_ctx:
                local.plan(goal="x", observation={}, tools=[])
            self.assertNotIn("sk-secret1234567890abcd", str(err_ctx.exception))
            self.assertNotIn("leakedtok999999", str(err_ctx.exception))
            self.assertIn("[REDACTED]", str(err_ctx.exception))

            srv.mode = "oversized"
            with self.assertRaisesRegex(pa.PlannerError, "PROVIDER_RESPONSE_TOO_LARGE"):
                local.plan(goal="x", observation={}, tools=[])

            srv.mode = "malformed"
            with self.assertRaisesRegex(pa.PlannerError, "PROVIDER_RESPONSE_MALFORMED"):
                local.plan(goal="x", observation={}, tools=[])
        finally:
            srv.stop()


class Round4RelayLegacyGoalGateTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self._saved_env = dict(os.environ)
        os.environ.pop("CHAOS_ALLOW_LEGACY_GOAL", None)
        os.environ.pop("CHAOS_REQUIRE_E2EE_V2", None)
        os.environ["GEMINI_API_KEY"] = "test-key"
        self.state = relay.RelayState(_TEST_SECRET)
        self.server = await asyncio.start_server(
            lambda r, w: relay.handle_client(self.state, r, w),
            "127.0.0.1",
            0,
        )
        self.base_url = f"http://127.0.0.1:{self.server.sockets[0].getsockname()[1]}"

    async def asyncTearDown(self) -> None:
        self.server.close()
        await self.server.wait_closed()
        os.environ.clear()
        os.environ.update(self._saved_env)

    async def test_goal_and_drive_goal_disabled_by_default(self) -> None:
        # /health accurately reports legacy_goal_enabled=False and gemini_configured=False
        def _get_health() -> dict[str, Any]:
            req = urllib.request.Request(
                f"{self.base_url}/health",
                headers={"Authorization": f"Bearer {_TEST_SECRET}"},
            )
            with urllib.request.urlopen(req, timeout=5.0) as resp:
                return json.loads(resp.read().decode("utf-8"))

        health = await asyncio.to_thread(_get_health)
        self.assertFalse(health["legacy_goal_enabled"])
        self.assertFalse(health["gemini_configured"])

        # POST /goal fails closed with 403 LEGACY_GOAL_DISABLED
        code, body = await asyncio.to_thread(
            _http_post_raw,
            f"{self.base_url}/goal",
            {"goal": "read screen"},
            {"Authorization": f"Bearer {_TEST_SECRET}"},
        )
        self.assertEqual(code, 403)
        self.assertEqual(body.get("error_code"), "LEGACY_GOAL_DISABLED")

        # Drive goal task fails closed with LEGACY_GOAL_DISABLED
        drv = await relay._execute_drive_task_payload(self.state, "t-drv-legacy", {"goal": "read screen"})
        self.assertEqual(drv.get("error_code"), "LEGACY_GOAL_DISABLED")

        # Even if CHAOS_ALLOW_LEGACY_GOAL=1, CHAOS_REQUIRE_E2EE_V2=1 still disables /goal and Drive goal
        os.environ["CHAOS_ALLOW_LEGACY_GOAL"] = "1"
        os.environ["CHAOS_REQUIRE_E2EE_V2"] = "1"
        code2, body2 = await asyncio.to_thread(
            _http_post_raw,
            f"{self.base_url}/goal",
            {"goal": "read screen"},
            {"Authorization": f"Bearer {_TEST_SECRET}"},
        )
        self.assertEqual(code2, 403)
        self.assertIn("CHAOS_REQUIRE_E2EE_V2", body2["error"])
        drv2 = await relay._execute_drive_task_payload(self.state, "t-drv-e2ee", {"goal": "read screen"})
        self.assertEqual(drv2.get("status"), "error")
        self.assertIn("CHAOS_REQUIRE_E2EE_V2", str(drv2.get("summary", "")))


if __name__ == "__main__":
    unittest.main()
