#!/usr/bin/env python3
"""
Round 4 Tests: Unified Tool Gateway (#29), ADR-005 Two-Gate UX (#43),
6-Provider BYOK Planner Layer, Runtime device.capabilities/device.guide,
Relay /goal opt-in gate, and PR #67 F13 parity.
"""

from __future__ import annotations

import asyncio
import base64
import http.client
import http.server
import importlib.util
import io
import json
import os
import re
import shutil
import socket
import socketserver
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.parse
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


def _copy_gate_fixture(dst_root: Path) -> None:
    rels = (
        "core/__init__.py",
        "core/version.py",
        "core/campaign_runner.py",
        "core/planner_adapter.py",
        "core/tool_registry.py",
        "mcp_server.py",
        "security/__init__.py",
        "security/chaos_crypto.py",
        "scripts/chaos_control.py",
        "scripts/ci/check_single_approval_law.py",
        "relay-server/chaos_control_relay.py",
        "desktop-agent/chaos_desktop_daemon.py",
        "desktop-agent/shaft_mcp_bridge.py",
        "gemini-client/chaos_control_client.py",
        "skills/chaos-control/SKILL.md",
        "android-app/src/main/java/org/automatest/chaoscontrol/ChaosEnvelopeVerifier.java",
        "android-app/src/main/java/org/automatest/chaoscontrol/ShaftMcpMobileAdapter.java",
        "android-app/src/main/java/org/automatest/chaoscontrol/ChaosRelayService.java",
    )
    for rel in rels:
        src = REPO_ROOT / rel
        if not src.exists():
            continue
        dst = dst_root / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, dst)


def _run_ci_gate(repo_root: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(repo_root / "scripts" / "ci" / "check_single_approval_law.py"), "--repo-root", str(repo_root)],
        capture_output=True,
        text=True,
        check=False,
    )


class _RedirectMockProvider:
    def __init__(self, target_url: str, status: int = 302) -> None:
        self.target_url = target_url
        self.status = status
        outer = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, fmt: str, *args: Any) -> None:
                return

            def do_POST(self) -> None:
                clen = int(self.headers.get("Content-Length", "0"))
                _ = self.rfile.read(clen)
                self.send_response(outer.status)
                self.send_header("Location", outer.target_url)
                self.send_header("Content-Length", "0")
                self.end_headers()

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


def _http_raw_request(host: str, port: int, path: str, body: bytes, headers: dict[str, str] | list[tuple[str, str]]) -> tuple[int, str]:
    conn = http.client.HTTPConnection(host, port, timeout=5.0)
    try:
        conn.putrequest("POST", path, skip_host=True, skip_accept_encoding=True)
        items = headers.items() if isinstance(headers, dict) else headers
        for k, v in items:
            conn.putheader(k, v)
        conn.endheaders(body)
        resp = conn.getresponse()
        return resp.status, resp.read().decode("utf-8", errors="replace")
    finally:
        conn.close()


def _http_raw_socket_status(host: str, port: int, raw_req: bytes) -> int:
    with socket.create_connection((host, port), timeout=5.0) as sock:
        sock.sendall(raw_req)
        data = sock.recv(1024).decode("latin-1", errors="replace")
    first_line = data.splitlines()[0] if data else ""
    parts = first_line.split()
    return int(parts[1]) if len(parts) >= 2 and parts[1].isdigit() else 0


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

        # F10 negative drift-injection tests on isolated temp copies
        with tempfile.TemporaryDirectory() as td:
            f13_root = Path(td) / "f13"
            _copy_gate_fixture(f13_root)
            relay_p = f13_root / "relay-server" / "chaos_control_relay.py"
            relay_src = relay_p.read_text(encoding="utf-8")
            mutated = relay_src.replace('"desktop.act_background", ', "", 1)
            self.assertNotEqual(mutated, relay_src)
            relay_p.write_text(mutated, encoding="utf-8")
            res = _run_ci_gate(f13_root)
            self.assertNotEqual(res.returncode, 0)
            self.assertIn("_FALLBACK_MUTATING_OPS", res.stderr)

        with tempfile.TemporaryDirectory() as td:
            adr_root = Path(td) / "adr005"
            _copy_gate_fixture(adr_root)
            cc_p = adr_root / "security" / "chaos_crypto.py"
            cc_src = cc_p.read_text(encoding="utf-8")
            mutated = cc_src.replace("MAX_EXECUTION_GATE_APPROVALS = 1", "MAX_EXECUTION_GATE_APPROVALS = 2", 1)
            self.assertNotEqual(mutated, cc_src)
            cc_p.write_text(mutated, encoding="utf-8")
            res = _run_ci_gate(adr_root)
            self.assertNotEqual(res.returncode, 0)
            self.assertIn("MAX_EXECUTION_GATE_APPROVALS", res.stderr)

        with tempfile.TemporaryDirectory() as td:
            reg_root = Path(td) / "reg"
            _copy_gate_fixture(reg_root)
            reg_p = reg_root / "core" / "tool_registry.py"
            reg_src = reg_p.read_text(encoding="utf-8")
            mutated = reg_src.replace(
                '"device.guide",\n        "Return secret-free Markdown',
                '"device.guide_drifted",\n        "Return secret-free Markdown',
                1,
            )
            self.assertNotEqual(mutated, reg_src)
            reg_p.write_text(mutated, encoding="utf-8")
            res = _run_ci_gate(reg_root)
            self.assertNotEqual(res.returncode, 0)
            self.assertIn("tool_registry.py", res.stderr)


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
        self.assertEqual(oa31["components"]["securitySchemes"]["bearerAuth"], {"type": "http", "scheme": "bearer"})
        self.assertEqual(oa31["security"], [{"bearerAuth": []}])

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
            # Non-integral px coordinate rejected before HTTP dispatch
            with self.assertRaisesRegex(ValueError, "COORD_INVALID"):
                gc.main(["--coord-space", "px", "tap", "10.5", "20"])
            # Valid float norm1000 coordinates accepted and forwarded for tap/swipe
            captured: list[dict[str, Any]] = []
            def _fake_http(method: str, url: str, secret: str, payload: dict[str, Any] | None = None, ca_file: str | None = None) -> dict[str, Any]:
                captured.append(dict(payload or {}))
                return {"ok": True}
            with mock.patch.object(gc, "_http_json", side_effect=_fake_http), tempfile.TemporaryDirectory() as td2:
                lease_path = Path(td2) / "lease.json"
                now_ms = int(round(time.time() * 1000))
                lease = CampaignRunner().seal_lease(
                    {"steps": [{"cmd": "tap"}]},
                    campaign_id="cli-norm1000",
                    target_nickname="phone",
                    target_slot="mobile",
                    target_device_spki_sha256="b" * 64,
                    now_ms=now_ms,
                )
                lease_path.write_text(json.dumps(lease.to_wire_dict()), encoding="utf-8")
                self.assertEqual(gc.main(["--coord-space", "norm1000", "--campaign-lease", str(lease_path), "tap", "500.5", "250.25"]), 0)
                self.assertEqual(gc.main(["--coord-space", "norm1000", "swipe", "100.5", "200.25", "800.75", "900.5"]), 0)
            self.assertEqual(captured[0]["coord_space"], "norm1000")
            self.assertEqual(captured[0]["x"], 500.5)
            self.assertEqual(captured[0]["y"], 250.25)
            self.assertEqual(captured[1]["coord_space"], "norm1000")
            self.assertEqual(captured[1]["x1"], 100.5)
            self.assertEqual(captured[1]["y2"], 900.5)


class Round4McpServerTests(unittest.TestCase):
    def setUp(self) -> None:
        self._vault_td = tempfile.TemporaryDirectory()
        self.vault = cc.generate_owner_vault(self._vault_td.name)
        self.owner_spki_der = base64.b64decode(self.vault["owner_pub_spki_b64"])

    def tearDown(self) -> None:
        self._vault_td.cleanup()

    def _make_signed_campaign(
        self,
        item_groups: list[dict[str, Any]],
        *,
        slot: str = "desktop",
        target_nickname: str = "desk",
        target_device_spki_sha256: str = "a" * 64,
        session_id: str = "default",
        campaign_id: str = "mcp-camp-1",
        now_ms: int | None = None,
        ttl_ms: int = 120_000,
        wave_index: int = 0,
        max_waves: int = 1,
        plan_digest_override: str | None = None,
        seq: int = 1,
    ) -> tuple[dict[str, Any], dict[str, Any]]:
        eff_now = int(round(time.time() * 1000)) if now_ms is None else now_ms
        task_payload = {"item_groups": item_groups}
        steps_sha = cc.compute_steps_sha256(task_payload)
        plan_sha = plan_digest_override or cc.compute_plan_digest_sha256(item_groups)
        lease = cc.CampaignApprovalLease(
            campaign_id=campaign_id,
            plan_digest_sha256=plan_sha,
            steps_sha256=steps_sha,
            issued_at_ms=eff_now,
            expires_at_ms=eff_now + ttl_ms,
            target_nickname=target_nickname,
            target_slot=slot,
            target_device_spki_sha256=target_device_spki_sha256,
            wave_index=wave_index,
            max_waves=max_waves,
        )
        env = cc.seal_task_envelope_v3(
            task_payload,
            self.vault,
            target_nickname=target_nickname,
            target_slot=slot,
            target_device_spki_sha256=target_device_spki_sha256,
            batch_preauthorized=True,
            session_id=session_id,
            seq=seq,
            ttl_ms=ttl_ms,
            now_ms=eff_now,
            phase="EXECUTE_SILENTLY",
            campaign_lease=lease,
        )
        return lease.to_wire_dict(), env

    def test_stdio_protocol_and_lease_enforcement(self) -> None:
        executed: list[dict[str, Any]] = []
        dispatcher = mcp_server.ChaosMcpDispatcher(
            slot="desktop",
            owner_spki_der=self.owner_spki_der,
            expected_owner_hash=self.vault["owner_hash"],
            expected_target_nickname="desk",
            expected_device_spki_sha256="a" * 64,
            execute_campaign_fn=lambda args: (executed.append(args) or {"ok": True, "executed": True}),
        )
        groups = [{"item_id": "g1", "steps": [{"cmd": "ui.tree"}]}]
        lease, env = self._make_signed_campaign(groups)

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
            {"jsonrpc": "2.0", "id": 9, "method": "tools/call", "params": {"name": "campaign.execute_approved", "arguments": {"campaign_lease": lease, "envelope_v3": env, "item_groups": groups}}},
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

    def test_f1_campaign_lease_crypto_expiry_digest_replay(self) -> None:
        self.assertEqual(mcp_server.MAX_LEASE_FUTURE_SKEW_MS, cc.MAX_FUTURE_SKEW_MS)
        self.assertEqual(mcp_server.MAX_LEASE_FUTURE_SKEW_MS, 30_000)
        groups = [{"item_id": "g1", "steps": [{"cmd": "ui.tree"}]}]
        lease, env = self._make_signed_campaign(groups)

        def _call(disp: mcp_server.ChaosMcpDispatcher, arguments: dict[str, Any]) -> dict[str, Any]:
            resp = disp.handle_message({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {"name": "campaign.execute_approved", "arguments": arguments},
            })
            assert resp is not None
            return resp

        # Unconfigured verifier fails closed
        d_unconf = mcp_server.ChaosMcpDispatcher(slot="desktop", execute_campaign_fn=lambda a: {"ok": True})
        r_unconf = _call(d_unconf, {"campaign_lease": lease, "envelope_v3": env, "item_groups": groups})
        self.assertEqual(r_unconf["result"]["structuredContent"]["error_code"], "VERIFIER_UNCONFIGURED")

        # Key-based verifier missing owner hash / nickname / device SPKI fails closed
        for missing_kwargs in (
            {"expected_target_nickname": "desk", "expected_device_spki_sha256": "a" * 64},
            {"expected_owner_hash": self.vault["owner_hash"], "expected_device_spki_sha256": "a" * 64},
            {"expected_owner_hash": self.vault["owner_hash"], "expected_target_nickname": "desk"},
            {"expected_owner_hash": "not-hex", "expected_target_nickname": "desk", "expected_device_spki_sha256": "a" * 64},
            {"expected_owner_hash": self.vault["owner_hash"], "expected_target_nickname": "desk", "expected_device_spki_sha256": "bad"},
        ):
            d_miss = mcp_server.ChaosMcpDispatcher(
                slot="desktop",
                owner_spki_der=self.owner_spki_der,
                execute_campaign_fn=lambda a: {"ok": True},
                **missing_kwargs,
            )
            r_miss = _call(d_miss, {"campaign_lease": lease, "envelope_v3": env, "item_groups": groups})
            self.assertEqual(r_miss["result"]["structuredContent"]["error_code"], "DEVICE_BINDING_MISSING")

        # Missing envelope_v3 fails closed
        d_ok = mcp_server.ChaosMcpDispatcher(
            slot="desktop",
            owner_spki_der=self.owner_spki_der,
            expected_owner_hash=self.vault["owner_hash"],
            expected_target_nickname="desk",
            expected_device_spki_sha256="a" * 64,
            execute_campaign_fn=lambda a: {"ok": True},
        )
        r_no_env = _call(d_ok, {"campaign_lease": lease, "item_groups": groups})
        self.assertEqual(r_no_env["result"]["structuredContent"]["error_code"], "ENVELOPE_MISSING")

        # Forged signature fails closed
        forged_env = dict(env)
        sig_raw = bytearray(base64.b64decode(env["sig_b64"]))
        sig_raw[-1] ^= 0x01
        forged_env["sig_b64"] = base64.b64encode(bytes(sig_raw)).decode("ascii")
        r_forged = _call(d_ok, {"campaign_lease": lease, "envelope_v3": forged_env, "item_groups": groups})
        self.assertEqual(r_forged["result"]["structuredContent"]["error_code"], "SIGNATURE_INVALID")

        # Expired lease fails closed
        old_now = int(round(time.time() * 1000)) - 200_000
        exp_lease, exp_env = self._make_signed_campaign(groups, campaign_id="camp-exp", now_ms=old_now, ttl_ms=60_000)
        r_exp = _call(d_ok, {"campaign_lease": exp_lease, "envelope_v3": exp_env, "item_groups": groups})
        self.assertEqual(r_exp["result"]["structuredContent"]["error_code"], "TTL_EXPIRED")

        # Callback returning bare {"verified": True} or truthy non-bool fails closed
        d_bare = mcp_server.ChaosMcpDispatcher(
            slot="desktop",
            envelope_verifier_fn=lambda e, a: {"verified": True},
            execute_campaign_fn=lambda a: {"ok": True},
        )
        r_bare = _call(d_bare, {"campaign_lease": lease, "envelope_v3": env, "item_groups": groups})
        self.assertEqual(r_bare["result"]["structuredContent"]["error_code"], "TARGET_DEVICE_MISMATCH")

        d_truthy = mcp_server.ChaosMcpDispatcher(
            slot="desktop",
            envelope_verifier_fn=lambda e, a: {"verified": "yes"},
            execute_campaign_fn=lambda a: {"ok": True},
        )
        r_truthy = _call(d_truthy, {"campaign_lease": lease, "envelope_v3": env, "item_groups": groups})
        self.assertEqual(r_truthy["result"]["structuredContent"]["error_code"], "SIGNATURE_INVALID")

        def _full_cb(e: dict[str, Any], a: dict[str, Any]) -> dict[str, Any]:
            return {
                "verified": True,
                "target_slot": e["target_slot"],
                "target_nickname": e["target_nickname"],
                "target_device_spki_sha256": e["target_device_spki_sha256"],
                "session_id": e.get("session_id", "default"),
                "seq": e["seq"],
                "steps_sha256": e["steps_sha256"],
                "campaign_lease": e["campaign_lease"],
            }

        d_cb = mcp_server.ChaosMcpDispatcher(
            slot="desktop",
            envelope_verifier_fn=_full_cb,
            execute_campaign_fn=lambda a: {"ok": True},
        )

        # Future issued_at_ms > now + 30_000 (e.g. +60_000 ms) fails closed via callback path
        fut_now = int(round(time.time() * 1000)) + 60_000
        fut_lease, fut_env = self._make_signed_campaign(groups, campaign_id="camp-fut", now_ms=fut_now, ttl_ms=60_000)
        r_fut = _call(d_cb, {"campaign_lease": fut_lease, "envelope_v3": fut_env, "item_groups": groups})
        self.assertEqual(r_fut["result"]["structuredContent"]["error_code"], "CLOCK_SKEW_EXCEEDED")

        # Empty steps_sha256 fails closed
        empty_sha_lease = dict(lease, steps_sha256="")
        r_empty = _call(d_cb, {"campaign_lease": empty_sha_lease, "envelope_v3": env, "item_groups": groups})
        self.assertEqual(r_empty["result"]["structuredContent"]["error_code"], "CAMPAIGN_LEASE_INVALID")

        # Callback missing replay metadata / digest / lease fails closed
        for bad_cb_out in (
            {**_full_cb(env, {}), "steps_sha256": "0" * 64},
            {**_full_cb(env, {}), "campaign_lease": {**lease, "campaign_id": "other"}},
            {k: v for k, v in _full_cb(env, {}).items() if k != "steps_sha256"},
            {k: v for k, v in _full_cb(env, {}).items() if k != "campaign_lease"},
            {k: v for k, v in _full_cb(env, {}).items() if k != "seq"},
            {k: v for k, v in _full_cb(env, {}).items() if k != "session_id"},
            {k: v for k, v in _full_cb(env, {}).items() if k != "target_nickname"},
        ):
            d_bad_cb = mcp_server.ChaosMcpDispatcher(
                slot="desktop",
                envelope_verifier_fn=lambda e, a, out=bad_cb_out: out,
                execute_campaign_fn=lambda a: {"ok": True},
            )
            r_bad_cb = _call(d_bad_cb, {"campaign_lease": lease, "envelope_v3": env, "item_groups": groups})
            self.assertTrue(r_bad_cb["result"]["isError"])

        # Callback path commits replay cache (same seq with fresh nonce/campaign rejected)
        r_cb_ok = _call(d_cb, {"campaign_lease": lease, "envelope_v3": env, "item_groups": groups})
        self.assertFalse(r_cb_ok["result"]["isError"])
        cb_replay_lease, cb_replay_env = self._make_signed_campaign(groups, campaign_id="camp-cb-2", seq=1)
        r_cb_rep = _call(d_cb, {"campaign_lease": cb_replay_lease, "envelope_v3": cb_replay_env, "item_groups": groups})
        self.assertEqual(r_cb_rep["result"]["structuredContent"]["error_code"], "REPLAY_DETECTED")

        # Tampered payload fails digest check
        tampered_groups = [{"item_id": "g1", "steps": [{"cmd": "ping"}]}]
        r_tamper = _call(d_ok, {"campaign_lease": lease, "envelope_v3": env, "item_groups": tampered_groups})
        self.assertEqual(r_tamper["result"]["structuredContent"]["error_code"], "STEPS_DIGEST_MISMATCH")

        # Forbidden 'cmd' and unexpected key in execute_approved args
        r_cmd = _call(d_ok, {"campaign_lease": lease, "envelope_v3": env, "item_groups": groups, "cmd": "ping"})
        self.assertEqual(r_cmd["error"]["code"], -32602)
        self.assertEqual(r_cmd["error"]["data"]["error_code"], "PAYLOAD_INVALID")
        r_extra = _call(d_ok, {"campaign_lease": lease, "envelope_v3": env, "item_groups": groups, "extra": 1})
        self.assertEqual(r_extra["result"]["structuredContent"]["error_code"], "PAYLOAD_INVALID")

        # Target slot mismatch between envelope and dispatcher fails closed
        mob_lease, mob_env = self._make_signed_campaign(groups, slot="mobile", campaign_id="camp-slot")
        r_slot = _call(d_ok, {"campaign_lease": mob_lease, "envelope_v3": mob_env, "item_groups": groups})
        self.assertEqual(r_slot["result"]["structuredContent"]["error_code"], "TARGET_DEVICE_MISMATCH")

        # Cross-device nickname mismatch (desktop-prod sent to desktop-staging) fails closed
        d_staging = mcp_server.ChaosMcpDispatcher(
            slot="desktop",
            owner_spki_der=self.owner_spki_der,
            expected_owner_hash=self.vault["owner_hash"],
            expected_target_nickname="desktop-staging",
            expected_device_spki_sha256="a" * 64,
            execute_campaign_fn=lambda a: {"ok": True},
        )
        prod_lease, prod_env = self._make_signed_campaign(
            groups,
            target_nickname="desktop-prod",
            campaign_id="camp-cross-dev",
        )
        r_cross = _call(d_staging, {"campaign_lease": prod_lease, "envelope_v3": prod_env, "item_groups": groups})
        self.assertEqual(r_cross["result"]["structuredContent"]["error_code"], "TARGET_DEVICE_MISMATCH")

        # Cross-device SPKI mismatch fails closed
        other_spki_lease, other_spki_env = self._make_signed_campaign(
            groups,
            target_nickname="desktop-staging",
            target_device_spki_sha256="b" * 64,
            campaign_id="camp-cross-spki",
        )
        r_spki = _call(d_staging, {"campaign_lease": other_spki_lease, "envelope_v3": other_spki_env, "item_groups": groups})
        self.assertEqual(r_spki["result"]["structuredContent"]["error_code"], "TARGET_DEVICE_MISMATCH")

        # Revoked device SPKI fails closed before replay cache/ledger commit
        d_rev = mcp_server.ChaosMcpDispatcher(
            slot="desktop",
            owner_spki_der=self.owner_spki_der,
            expected_owner_hash=self.vault["owner_hash"],
            expected_target_nickname="desk",
            expected_device_spki_sha256="a" * 64,
            revoked_spkis={"A" * 64},
            execute_campaign_fn=lambda a: {"ok": True},
        )
        r_rev = _call(d_rev, {"campaign_lease": lease, "envelope_v3": env, "item_groups": groups})
        self.assertEqual(r_rev["result"]["structuredContent"]["error_code"], "DEVICE_SPKI_REVOKED")

        # Replay of identical lease fails with APPROVAL_BUDGET_EXCEEDED
        r_first = _call(d_ok, {"campaign_lease": lease, "envelope_v3": env, "item_groups": groups})
        self.assertFalse(r_first["result"]["isError"])
        r_replay = _call(d_ok, {"campaign_lease": lease, "envelope_v3": env, "item_groups": groups})
        self.assertEqual(r_replay["result"]["structuredContent"]["error_code"], "APPROVAL_BUDGET_EXCEEDED")

        # Duplicate campaign_id with mismatched plan_digest_sha256 fails with APPROVAL_BUDGET_EXCEEDED
        l_bad_plan, e_bad_plan = self._make_signed_campaign(
            groups,
            campaign_id="mcp-camp-1",
            plan_digest_override="f" * 64,
            seq=2,
        )
        r_plan_mismatch = _call(d_ok, {"campaign_lease": l_bad_plan, "envelope_v3": e_bad_plan, "item_groups": groups})
        self.assertEqual(r_plan_mismatch["result"]["structuredContent"]["error_code"], "APPROVAL_BUDGET_EXCEEDED")

        # F2: uppercase/whitespace target_nickname and session_id normalize into same replay bucket
        for raw_nick, raw_sid, cid in (
            ("DESK", "default", "camp-norm-1"),
            (" desk ", "  default  ", "camp-norm-2"),
        ):
            nl, ne = self._make_signed_campaign(groups, campaign_id=cid, seq=1)
            ne_mut = dict(ne)
            ne_mut["target_nickname"] = raw_nick
            ne_mut["target_slot"] = " DESKTOP "
            ne_mut["target_device_spki_sha256"] = f" {'A' * 64} "
            ne_mut["session_id"] = raw_sid
            ne_mut["steps_sha256"] = f" {ne['steps_sha256'].upper()} "
            ver_norm = cc.verify_envelope_v3_signature_only(
                ne_mut,
                self.vault["owner_pub_spki_b64"],
                expected_owner_hash=self.vault["owner_hash"],
            )
            self.assertEqual(ver_norm["target_nickname"], "desk")
            self.assertEqual(ver_norm["target_slot"], "desktop")
            self.assertEqual(ver_norm["target_device_spki_sha256"], "a" * 64)
            self.assertEqual(ver_norm["session_id"], "default")
            self.assertEqual(ver_norm["steps_sha256"], ne["steps_sha256"].lower())
            r_norm = _call(d_ok, {"campaign_lease": nl, "envelope_v3": ne_mut, "item_groups": groups})
            self.assertEqual(r_norm["result"]["structuredContent"]["error_code"], "REPLAY_DETECTED")

    def test_f2_cmd_overwrite_and_slot_enforcement(self) -> None:
        called: list[tuple[str, dict[str, Any]]] = []
        d_mob = mcp_server.ChaosMcpDispatcher(
            slot="mobile",
            execute_readonly_fn=lambda name, args: (called.append((name, args)) or {"ok": True}),
        )
        r_cmd = d_mob.handle_message({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": "swipe", "arguments": {"cmd": "ping", "x1": 0, "y1": 0, "x2": 10, "y2": 10, "duration_ms": 10}},
        })
        assert r_cmd is not None
        self.assertEqual(r_cmd["error"]["code"], -32602)
        self.assertEqual(r_cmd["error"]["data"]["error_code"], "PAYLOAD_INVALID")
        self.assertEqual(called, [])

        # Desktop-only read-only tool rejected on mobile slot directly and in investigate_readonly
        r_desk_direct = d_mob.handle_message({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {"name": "desktop.window_list", "arguments": {}},
        })
        assert r_desk_direct is not None
        self.assertTrue(r_desk_direct["result"]["isError"])
        self.assertEqual(r_desk_direct["result"]["structuredContent"]["error_code"], "PHASE0_MUTATION_FORBIDDEN")

        r_desk_inv = d_mob.handle_message({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {"name": "investigate_readonly", "arguments": {"steps": [{"cmd": "desktop.window_list"}]}},
        })
        assert r_desk_inv is not None
        self.assertTrue(r_desk_inv["result"]["isError"])
        self.assertEqual(r_desk_inv["result"]["structuredContent"]["error_code"], "PHASE0_MUTATION_FORBIDDEN")
        self.assertEqual(called, [])

    def test_f6_stdio_oversized_line_drains_tail(self) -> None:
        dispatcher = mcp_server.ChaosMcpDispatcher(slot="desktop")
        smuggled = json.dumps({"jsonrpc": "2.0", "id": 99, "method": "ping"})
        oversized = ("{" + ('"a":"' + "x" * (mcp_server.MAX_MCP_MESSAGE_BYTES + 200)) + '"}' + smuggled + "\n")
        next_ok = json.dumps({"jsonrpc": "2.0", "id": 100, "method": "ping"}) + "\n"

        # Binary stream (BytesIO mirroring stdin.buffer)
        out_bin = io.StringIO()
        self.assertEqual(
            mcp_server.serve_stdio(dispatcher, in_stream=io.BytesIO((oversized + next_ok).encode("utf-8")), out_stream=out_bin),
            0,
        )
        resps_bin = [json.loads(line) for line in out_bin.getvalue().splitlines()]
        self.assertEqual(len(resps_bin), 2)
        self.assertEqual(resps_bin[0]["error"]["code"], -32600)
        self.assertEqual(resps_bin[1]["id"], 100)
        self.assertNotIn(99, [r.get("id") for r in resps_bin])

        # Text stream multi-byte UTF-8 overflow (char count < limit, byte count > limit)
        utf8_chars = "\u00e9" * (mcp_server.MAX_MCP_MESSAGE_BYTES // 2 + 500)
        utf8_oversized = f'{{"pad":"{utf8_chars}"}}{smuggled}\n'
        self.assertLess(len(utf8_oversized), mcp_server.MAX_MCP_MESSAGE_BYTES)
        self.assertGreater(len(utf8_oversized.encode("utf-8")), mcp_server.MAX_MCP_MESSAGE_BYTES)
        out_txt = io.StringIO()
        self.assertEqual(
            mcp_server.serve_stdio(dispatcher, in_stream=io.StringIO(utf8_oversized + next_ok), out_stream=out_txt),
            0,
        )
        resps_txt = [json.loads(line) for line in out_txt.getvalue().splitlines()]
        self.assertEqual(len(resps_txt), 2)
        self.assertEqual(resps_txt[0]["error"]["code"], -32600)
        self.assertEqual(resps_txt[1]["id"], 100)

    def test_http_loopback_only_and_constant_time_bearer_auth(self) -> None:
        dispatcher = mcp_server.ChaosMcpDispatcher(
            slot="mobile",
            execute_readonly_fn=lambda name, args: (_ for _ in ()).throw(RuntimeError("secret-db-password-xyz")),
        )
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
            port = srv.server_address[1]
            url = f"http://127.0.0.1:{port}/mcp"
            body = {"jsonrpc": "2.0", "id": 1, "method": "ping"}
            body_bytes = json.dumps(body).encode("utf-8")
            c_no, _ = _http_post_raw(url, body)
            self.assertEqual(c_no, 401)
            c_bad, _ = _http_post_raw(url, body, {"Authorization": "Bearer wrong-token-000000000"})
            self.assertEqual(c_bad, 401)
            c_ok, r_ok = _http_post_raw(url, body, {"Authorization": f"Bearer {token}"})
            self.assertEqual(c_ok, 200)
            self.assertEqual(r_ok["result"], {})

            # F9 HTTP header hardening + RFC 3986 IPv6-only brackets & zone ID rejection
            c_ipv6_ok, _ = _http_raw_request("127.0.0.1", port, "/mcp", body_bytes, {"Host": f"[::1]:{port}", "Authorization": f"Bearer {token}", "Content-Length": str(len(body_bytes))})
            self.assertEqual(c_ipv6_ok, 200)
            c_ipv6_noport, _ = _http_raw_request("127.0.0.1", port, "/mcp", body_bytes, {"Host": "[::1]", "Authorization": f"Bearer {token}", "Content-Length": str(len(body_bytes))})
            self.assertEqual(c_ipv6_noport, 200)
            for bad_hdr in (
                "[127.0.0.1]",
                f"[127.0.0.1]:{port}",
                "[localhost]",
                "[::1%25eth0]",
                f"[::1%25eth0]:{port}",
                "[::1%eth0]",
                "[::1",
                "::1]",
                f"[::1]]:{port}",
                f"[[::1]]:{port}",
                f"[::ffff:127.0.0.1]:{port}",
                f"[::ffff:7f00:1]:{port}",
                "::1",
            ):
                self.assertFalse(mcp_server._is_valid_loopback_host_header(bad_hdr, port), msg=bad_hdr)
                c_bh, _ = _http_raw_request("127.0.0.1", port, "/mcp", body_bytes, {"Host": bad_hdr, "Authorization": f"Bearer {token}", "Content-Length": str(len(body_bytes))})
                self.assertEqual(c_bh, 400, msg=bad_hdr)
            for bad_val_host in (
                "[127.0.0.1]",
                "[::1%25eth0]",
                "[::1%eth0]",
                "[::1",
                "::1]",
                "::ffff:127.0.0.1",
                "[::ffff:127.0.0.1]",
                "::ffff:7f00:1",
                "[::ffff:7f00:1]",
            ):
                with self.assertRaisesRegex(ValueError, "MCP_NON_LOOPBACK_FORBIDDEN"):
                    mcp_server.validate_loopback_host(bad_val_host)
            self.assertEqual(mcp_server.validate_loopback_host("[::1]"), "::1")

            c_host, _ = _http_raw_request("127.0.0.1", port, "/mcp", body_bytes, {"Host": "evil.example.com", "Authorization": f"Bearer {token}", "Content-Length": str(len(body_bytes))})
            self.assertEqual(c_host, 400)
            c_port, _ = _http_raw_request("127.0.0.1", port, "/mcp", body_bytes, {"Host": "127.0.0.1:1", "Authorization": f"Bearer {token}", "Content-Length": str(len(body_bytes))})
            self.assertEqual(c_port, 400)
            c_te, _ = _http_raw_request("127.0.0.1", port, "/mcp", b"0\r\n\r\n", {"Host": f"127.0.0.1:{port}", "Transfer-Encoding": "chunked", "Authorization": f"Bearer {token}"})
            self.assertEqual(c_te, 400)
            c_dup_auth, _ = _http_raw_request(
                "127.0.0.1", port, "/mcp", body_bytes,
                [("Host", f"127.0.0.1:{port}"), ("Authorization", f"Bearer {token}"), ("Authorization", "Bearer extra"), ("Content-Length", str(len(body_bytes)))],
            )
            self.assertEqual(c_dup_auth, 401)
            for bad_cl in ("10a", "+10"):
                c_cl, _ = _http_raw_request("127.0.0.1", port, "/mcp", body_bytes, {"Host": f"127.0.0.1:{port}", "Authorization": f"Bearer {token}", "Content-Length": bad_cl})
                self.assertEqual(c_cl, 400)
            raw_ar_cl = (
                f"POST /mcp HTTP/1.1\r\n"
                f"Host: 127.0.0.1:{port}\r\n"
                f"Authorization: Bearer {token}\r\n"
                f"Content-Length: \u0661\u0660\r\n"
                f"Connection: close\r\n\r\n"
            ).encode("utf-8") + body_bytes
            self.assertEqual(_http_raw_socket_status("127.0.0.1", port, raw_ar_cl), 400)

            # F9 callback exception safety + plan_dry_run slot validation
            c_cb, r_cb = _http_post_raw(
                url,
                {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "ping", "arguments": {}}},
                {"Authorization": f"Bearer {token}"},
            )
            self.assertEqual(c_cb, 200)
            self.assertTrue(r_cb["result"]["isError"])
            self.assertEqual(r_cb["result"]["structuredContent"]["error_code"], "EXECUTION_FAILED")
            self.assertNotIn("secret-db-password-xyz", json.dumps(r_cb))

            c_dry, r_dry = _http_post_raw(
                url,
                {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "campaign.plan_dry_run", "arguments": {"plan": {"steps": []}, "slot": "tablet"}}},
                {"Authorization": f"Bearer {token}"},
            )
            self.assertEqual(c_dry, 200)
            self.assertTrue(r_dry["result"]["isError"])
            self.assertEqual(r_dry["result"]["structuredContent"]["error_code"], "INVALID_ARGUMENTS")
        finally:
            srv.shutdown()
            srv.server_close()
            t.join(timeout=2.0)

        # HTTP 503 concurrency cap enforcement
        entered = threading.Event()
        release = threading.Event()

        def _slow_ro(_name: str, _args: dict[str, Any]) -> dict[str, Any]:
            entered.set()
            release.wait(timeout=3.0)
            return {"ok": True}

        d_conc = mcp_server.ChaosMcpDispatcher(slot="mobile", execute_readonly_fn=_slow_ro)
        with mock.patch.object(mcp_server, "MAX_HTTP_CONCURRENCY", 1):
            srv_c = mcp_server.create_http_server(d_conc, host="127.0.0.1", port=0, bearer_token=token)
            t_c = threading.Thread(target=srv_c.serve_forever, daemon=True)
            t_c.start()
            try:
                cport = srv_c.server_address[1]
                curl = f"http://127.0.0.1:{cport}/mcp"
                ro_body = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "ping", "arguments": {}}}
                holder: list[int] = []
                w = threading.Thread(target=lambda: holder.append(_http_post_raw(curl, ro_body, {"Authorization": f"Bearer {token}"})[0]))
                w.start()
                self.assertTrue(entered.wait(timeout=2.0))
                c_503, r_503 = _http_post_raw(curl, {"jsonrpc": "2.0", "id": 2, "method": "ping"}, {"Authorization": f"Bearer {token}"})
                self.assertEqual(c_503, 503)
                self.assertFalse(r_503["ok"])
                release.set()
                w.join(timeout=3.0)
                self.assertEqual(holder, [200])
            finally:
                release.set()
                srv_c.shutdown()
                srv_c.server_close()
                t_c.join(timeout=2.0)

    def test_campaign_ledger_unexpired_cap_returns_http_503(self) -> None:
        clock = {"ms": int(round(time.time() * 1000))}
        groups = [{"item_id": "g1", "steps": [{"cmd": "ui.tree"}]}]
        exec_calls: list[str] = []

        def _make_req(cid: str, wave_idx: int, max_waves: int, ttl_ms: int, seq: int) -> dict[str, Any]:
            lease_wire, env = self._make_signed_campaign(
                groups,
                campaign_id=cid,
                session_id=cid,
                now_ms=clock["ms"],
                ttl_ms=ttl_ms,
                wave_index=wave_idx,
                max_waves=max_waves,
                seq=seq,
            )
            return {
                "jsonrpc": "2.0",
                "id": seq,
                "method": "tools/call",
                "params": {
                    "name": "campaign.execute_approved",
                    "arguments": {
                        "campaign_lease": lease_wire,
                        "envelope_v3": env,
                        "item_groups": groups,
                    },
                },
            }

        disp = mcp_server.ChaosMcpDispatcher(
            slot="desktop",
            owner_spki_der=self.owner_spki_der,
            expected_owner_hash=self.vault["owner_hash"],
            expected_target_nickname="desk",
            expected_device_spki_sha256="a" * 64,
            execute_campaign_fn=lambda a: (exec_calls.append(a["campaign_lease"]["campaign_id"]), {"ok": True})[1],
            now_ms_fn=lambda: clock["ms"],
        )
        token = "mcp-ledger-token-0123456789"
        with mock.patch.object(mcp_server, "_MAX_LEDGER_ENTRIES", 2):
            srv = mcp_server.create_http_server(disp, host="127.0.0.1", port=0, bearer_token=token)
            t = threading.Thread(target=srv.serve_forever, daemon=True)
            t.start()
            try:
                url = f"http://127.0.0.1:{srv.server_address[1]}/mcp"
                hdrs = {"Authorization": f"Bearer {token}"}
                c1, r1 = _http_post_raw(url, _make_req("cap-c1", 0, 2, 1000, 1), hdrs)
                c2, r2 = _http_post_raw(url, _make_req("cap-c2", 0, 1, 5000, 2), hdrs)
                self.assertEqual((c1, r1["result"]["isError"]), (200, False))
                self.assertEqual((c2, r2["result"]["isError"]), (200, False))
                # Full of unexpired entries -> HTTP 503 CAMPAIGN_LEDGER_FULL without replay commit
                req_c3 = _make_req("cap-c3", 0, 1, 5000, 3)
                c3, r3 = _http_post_raw(url, req_c3, hdrs)
                self.assertEqual(c3, 503)
                self.assertEqual(r3["result"]["structuredContent"]["error_code"], "CAMPAIGN_LEDGER_FULL")
                self.assertEqual(len(disp._campaign_ledger), 2)
                # Existing campaign wave 2 still succeeds at capacity
                c1_w2, r1_w2 = _http_post_raw(url, _make_req("cap-c1", 1, 2, 1000, 4), hdrs)
                self.assertEqual((c1_w2, r1_w2["result"]["isError"]), (200, False))
                # After cap-c1 expires, eviction frees space and req_c3 succeeds (replay cache was NOT poisoned)
                clock["ms"] += 1500
                c3_ok, r3_ok = _http_post_raw(url, req_c3, hdrs)
                self.assertEqual((c3_ok, r3_ok["result"]["isError"]), (200, False))
                self.assertEqual(exec_calls, ["cap-c1", "cap-c2", "cap-c1", "cap-c3"])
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
        for bad in (-1, 1001, True, False, float("nan"), float("inf"), "500", 10**400):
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

    def test_f3_redirect_blocked_without_forwarding_auth(self) -> None:
        target = _LoopbackMockProvider()
        target.start()
        try:
            for status in (301, 302, 303, 307, 308):
                redir = _RedirectMockProvider(f"{target.base_url}/chat/completions", status=status)
                redir.start()
                try:
                    local = pa.HttpBYOKPlanner(
                        "local_openai_compat",
                        base_url=redir.base_url,
                        api_key="redirect-secret-token-xyz",
                    )
                    with self.assertRaisesRegex(pa.PlannerError, "PROVIDER_REDIRECT_FORBIDDEN"):
                        local.plan(goal="inspect", observation={}, tools=[])
                finally:
                    redir.stop()
            self.assertEqual(target.requests, [])
        finally:
            target.stop()

        closed = {"flag": False}

        class _FakeFp:
            def close(self) -> None:
                closed["flag"] = True

        with self.assertRaisesRegex(pa.PlannerError, "PROVIDER_REDIRECT_FORBIDDEN"):
            pa._NoRedirectHandler().redirect_request(None, _FakeFp(), 308, "Permanent Redirect", {}, "http://127.0.0.1/x")
        self.assertTrue(closed["flag"])

    def test_f5_f7_f8_hardening(self) -> None:
        # F5: obfuscated bypass and lease keys rejected recursively (incl. NFKC fullwidth)
        for bad_key in (
            "confirmRisky",
            "confirm-risky",
            "confirm\u200brisky",
            "campaignLease",
            "batch-preauthorized",
            "\uff43\uff4f\uff4e\uff46\uff49\uff52\uff4d\uff32\uff49\uff53\uff4b\uff59",
            "\uff43\uff41\uff4d\uff50\uff41\uff49\uff47\uff4e\u200b\uff2c\uff45\uff41\uff53\uff45",
        ):
            with self.assertRaisesRegex(pa.PlannerError, "AUTO_APPROVAL_FORBIDDEN"):
                pa.FakePlanner({bad_key: True}).plan(goal="x", observation={}, tools=[])
            with self.assertRaisesRegex(pa.PlannerError, "AUTO_APPROVAL_FORBIDDEN"):
                pa.FakePlanner({"steps": [{"cmd": "ui.tree", bad_key: True}]}).plan(goal="x", observation={}, tools=[])

        # F7: JSON-quoted api_key, JSON-escaped quotes, non-Bearer authorization, and lower/mixed percent-encoding
        red_json = pa.redact_secrets('{"api_key": "plainNonSkSecret99", "x-api-key":"anotherPlainKey88"}')
        self.assertNotIn("plainNonSkSecret99", red_json)
        self.assertNotIn("anotherPlainKey88", red_json)
        red_esc = pa.redact_secrets(r'{\"api_key\": \"escPlainSecret77\", \"authorization\": \"Basic dXNlcjpwYXNz\"}')
        self.assertNotIn("escPlainSecret77", red_esc)
        self.assertNotIn("dXNlcjpwYXNz", red_esc)
        red_dbl_esc = pa.redact_secrets(
            r'{\\\"authorization\\\": \\\"Negotiate dblEscNegTok99\\\", \\\"status\\\": 401}'
        )
        self.assertNotIn("dblEscNegTok99", red_dbl_esc)
        self.assertIn(r'\\\"status\\\": 401', red_dbl_esc)
        self.assertEqual(
            red_dbl_esc,
            r'{\\\"authorization\\\": \\\"[REDACTED]\\\", \\\"status\\\": 401}',
        )
        red_dbl_bs = pa.redact_secrets(
            r'{\\"authorization\\": \\"AWS4-HMAC-SHA256 Credential=AKIA99/us-east-1/s3/aws4_request, SignedHeaders=host;x-amz-date, Signature=sig99deadbeef\\", \\"status\\": 403}'
        )
        self.assertNotIn("AKIA99", red_dbl_bs)
        self.assertNotIn("sig99deadbeef", red_dbl_bs)
        self.assertIn(r'\\"status\\": 403', red_dbl_bs)
        self.assertEqual(
            red_dbl_bs,
            r'{\\"authorization\\": \\"[REDACTED]\\", \\"status\\": 403}',
        )
        red_json_aws = pa.redact_secrets(
            '{"authorization": "AWS4-HMAC-SHA256 Credential=AKIA77/us-east-1/s3/aws4_request, SignedHeaders=host, Signature=sig77cafe", "status": 403}'
        )
        self.assertNotIn("AKIA77", red_json_aws)
        self.assertNotIn("sig77cafe", red_json_aws)
        self.assertIn('"status": 403', red_json_aws)
        self.assertEqual(
            red_json_aws,
            '{"authorization": "[REDACTED]", "status": 403}',
        )
        self.assertEqual(pa.redact_secrets('{"authorization": ""}'), '{"authorization": ""}')
        self.assertEqual(
            pa.redact_secrets("Authorization:\nX-Request-Id: req-ok-22"),
            "Authorization:\nX-Request-Id: req-ok-22",
        )
        for raw_auth, sec_tok in (
            ("Authorization: Basic dXNlcjpwYXNzMTI=", "dXNlcjpwYXNzMTI="),
            ("Authorization: Token rawTokValue88", "rawTokValue88"),
            ("Authorization: directHeaderSecret99", "directHeaderSecret99"),
            ("Authorization: Negotiate YIIGnegTokenValue42", "YIIGnegTokenValue42"),
            (
                "Authorization: AWS4-HMAC-SHA256 Credential=AKIA55/20261220/us-east-1/s3/aws4_request, SignedHeaders=host;x-amz-date, Signature=sig55beef",
                "AKIA55",
            ),
            (
                "Authorization: AWS4-HMAC-SHA256 Credential=AKIA55/20261220/us-east-1/s3/aws4_request, SignedHeaders=host;x-amz-date, Signature=sig55beef",
                "sig55beef",
            ),
        ):
            red_a = pa.redact_secrets(raw_auth)
            self.assertNotIn(sec_tok, red_a)
            self.assertIn("[REDACTED]", red_a)
        red_multiline = pa.redact_secrets(
            "Authorization: Negotiate multiLineNegTok11\nX-Request-Id: req-ok-11"
        )
        self.assertNotIn("multiLineNegTok11", red_multiline)
        self.assertIn("X-Request-Id: req-ok-11", red_multiline)
        raw_sec = "tok/a+b=c?d"
        encoded_sec = urllib.parse.quote(raw_sec, safe="")
        encoded_low = re.sub(r"%[0-9A-F]{2}", lambda m: m.group(0).lower(), encoded_sec)
        for enc_variant in (encoded_sec, encoded_low):
            red_enc = pa.redact_secrets(f"failed with {enc_variant}", extra_secrets=(raw_sec,))
            self.assertNotIn(enc_variant, red_enc)
            self.assertIn("[REDACTED]", red_enc)

        # F8: empty userinfo '@', bare '?' / '#', fragment, coord_space, inverted bounds, timeout_s overflow, max_response_bytes
        with self.assertRaisesRegex(pa.PlannerError, "PROVIDER_URL_INVALID"):
            pa.validate_provider_base_url("local_openai_compat", "http://:@127.0.0.1:11434/v1")
        for bad_url in (
            "https://api.openai.com/v1#frag",
            "https://api.openai.com/v1#",
            "https://api.openai.com/v1/#",
            "https://api.openai.com/v1?",
            "https://api.openai.com/v1/?",
        ):
            with self.assertRaisesRegex(pa.PlannerError, "PROVIDER_URL_INVALID"):
                pa.validate_provider_base_url("openai", bad_url)
        with self.assertRaisesRegex(ValueError, "COORD_INVALID"):
            pa.FakePlanner({"coord_space": "inches", "steps": [{"cmd": "ui.tap"}]}).plan(goal="x", observation={}, tools=[])
        with self.assertRaisesRegex(ValueError, "COORD_INVALID"):
            pa.FakePlanner({"coord_space": "norm1000", "steps": [{"cmd": "ui.tap", "x": 1500, "y": 50}]}).plan(goal="x", observation={}, tools=[])
        with self.assertRaisesRegex(ValueError, "COORD_INVALID"):
            pa.FakePlanner({"coord_space": "norm1000", "item_groups": [{"steps": [{"cmd": "ui.tap", "bounds": [0, 0, 1200, 100]}]}]}).plan(goal="x", observation={}, tools=[])
        with self.assertRaisesRegex(ValueError, "COORD_INVALID"):
            pa.FakePlanner({"coord_space": "norm1000", "waves": [{"steps": [{"cmd": "ui.tap", "bounds": [0, 0, 100]}]}]}).plan(goal="x", observation={}, tools=[])
        for bad_bounds in ([100, 10, 50, 200], [10, 200, 50, 100], [0, 0, True, 10], [0, 0, float("inf"), 10], [0, 0, 10**400, 10]):
            with self.assertRaisesRegex(ValueError, "COORD_INVALID"):
                pa.FakePlanner({"coord_space": "px", "steps": [{"cmd": "ui.tap", "bounds": bad_bounds}]}).plan(goal="x", observation={}, tools=[])
        with self.assertRaisesRegex(ValueError, "COORD_INVALID"):
            pa.FakePlanner({"coord_space": "norm1000", "steps": [{"cmd": "ui.tap", "bounds": [0, 0, 10**400, 10]}]}).plan(goal="x", observation={}, tools=[])
        for bad_to in (0, -1, float("nan"), float("inf"), True, 10**400):
            with self.assertRaisesRegex(pa.PlannerError, "PROVIDER_CONFIG_INVALID"):
                pa.HttpBYOKPlanner("local_openai_compat", base_url="http://127.0.0.1:11434/v1", timeout_s=bad_to)
        for bad_max in (0, -10, True, 1.5):
            with self.assertRaisesRegex(pa.PlannerError, "PROVIDER_CONFIG_INVALID"):
                pa.HttpBYOKPlanner("local_openai_compat", base_url="http://127.0.0.1:11434/v1", max_response_bytes=bad_max)

        # Loopback local_openai_compat disables proxy routing via ProxyHandler({})
        seen_handlers: list[Any] = []
        orig_build_opener = urllib.request.build_opener

        def _spy_build_opener(*handlers: Any) -> Any:
            seen_handlers.extend(handlers)
            return orig_build_opener(*handlers)

        mock_srv = _LoopbackMockProvider()
        mock_srv.start()
        try:
            local = pa.HttpBYOKPlanner("local_openai_compat", base_url=mock_srv.base_url)
            with mock.patch.dict(os.environ, {"HTTP_PROXY": "http://127.0.0.1:1", "http_proxy": "http://127.0.0.1:1"}):
                with mock.patch.object(urllib.request, "build_opener", side_effect=_spy_build_opener):
                    res = local.plan(goal="ok", observation={}, tools=[])
            self.assertIn("steps", res)
            proxy_handlers = [h for h in seen_handlers if isinstance(h, urllib.request.ProxyHandler)]
            self.assertEqual(len(proxy_handlers), 1)
            self.assertEqual(proxy_handlers[0].proxies, {})
        finally:
            mock_srv.stop()


class Round4AndroidCoordSpaceTests(unittest.TestCase):
    def test_f11_java_resolve_coord_px_jdk17(self) -> None:
        target_java = (
            REPO_ROOT
            / "android-app"
            / "src"
            / "main"
            / "java"
            / "org"
            / "automatest"
            / "chaoscontrol"
            / "AndroidTreeCompact.java"
        )
        with tempfile.TemporaryDirectory() as td:
            cls_dir = Path(td) / "classes"
            cls_dir.mkdir()
            harness = Path(td) / "CoordHarness.java"
            harness.write_text(
                """package org.automatest.chaoscontrol;
public final class CoordHarness {
    private static void eq(int got, int exp, String label) {
        if (got != exp) throw new AssertionError(label + ": got=" + got + " exp=" + exp);
    }
    private static void bad(Object val, String cs, int dim, int dpi, String expectedPrefix, String label) {
        try {
            AndroidTreeCompact.resolveCoordPx(val, cs, dim, dpi, "x");
            throw new AssertionError(label + ": expected IllegalArgumentException");
        } catch (IllegalArgumentException expected) {
            if (!expected.getMessage().startsWith(expectedPrefix)) {
                throw new AssertionError(label + ": got message=" + expected.getMessage());
            }
        }
    }
    private static void bad6(Object val, String cs, boolean isX, int w, int h, int dpi, String expectedPrefix, String label) {
        try {
            AndroidTreeCompact.resolveCoordPx(val, cs, isX, w, h, dpi);
            throw new AssertionError(label + ": expected IllegalArgumentException");
        } catch (IllegalArgumentException expected) {
            if (!expected.getMessage().startsWith(expectedPrefix)) {
                throw new AssertionError(label + ": got message=" + expected.getMessage());
            }
        }
    }
    public static void main(String[] args) {
        eq(AndroidTreeCompact.resolveCoordPx(345, "px", true, 1080, 2340, 450), 345, "px6");
        eq(AndroidTreeCompact.resolveCoordPx(100, "dp", true, 1080, 2340, 320), 200, "dp6");
        eq(AndroidTreeCompact.resolveCoordPx(0, "norm1000", true, 1080, 2340, 450), 0, "norm0");
        eq(AndroidTreeCompact.resolveCoordPx(500, "norm1000", true, 1080, 2340, 450), 540, "norm500");
        eq(AndroidTreeCompact.resolveCoordPx(500.5, "norm1000", true, 1080, 2340, 450), 541, "norm500.5");
        eq(AndroidTreeCompact.resolveCoordPx(1000, "norm1000", true, 1080, 2340, 450), 1079, "norm1000 clamp x");
        eq(AndroidTreeCompact.resolveCoordPx(1000, "norm1000", false, 1080, 2340, 450), 2339, "norm1000 clamp y");
        eq(AndroidTreeCompact.resolveCoordPx(345, "px", 1080, 450, "x"), 345, "px5");
        eq(AndroidTreeCompact.resolveCoordPx(100, "dp", 1080, 320, "x"), 200, "dp5");
        bad(-0.1, "norm1000", 1080, 450, "COORD_INVALID:", "neg");
        bad(1000.1, "norm1000", 1080, 450, "COORD_INVALID:", "over");
        bad(Double.NaN, "norm1000", 1080, 450, "COORD_INVALID:", "nan");
        bad(Double.POSITIVE_INFINITY, "norm1000", 1080, 450, "COORD_INVALID:", "inf");
        bad(Boolean.TRUE, "norm1000", 1080, 450, "COORD_INVALID:", "bool");
        bad("500", "norm1000", 1080, 450, "COORD_INVALID:", "str");
        bad(500, "em", 1080, 450, "INVALID_COORD_SPACE:", "bad_cs");
        bad(500, "norm1000", 0, 450, "COORD_INVALID:", "zero_dim");
        bad6(500, "em", true, 1080, 2340, 450, "INVALID_COORD_SPACE:", "bad_cs6");
        bad6(500, "norm1000", false, 1080, 0, 450, "COORD_INVALID:", "zero_h6");
        System.out.println("COORD_HARNESS_OK");
    }
}
""",
                encoding="utf-8",
            )
            r_javac = subprocess.run(
                ["javac", "--release", "17", "-encoding", "UTF-8", "-d", str(cls_dir), str(target_java), str(harness)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(r_javac.returncode, 0, msg=r_javac.stderr + r_javac.stdout)
            r_run = subprocess.run(
                ["java", "-cp", str(cls_dir), "org.automatest.chaoscontrol.CoordHarness"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(r_run.returncode, 0, msg=r_run.stderr + r_run.stdout)
            self.assertIn("COORD_HARNESS_OK", r_run.stdout)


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

        # F4: non-string Drive goal blocked with LEGACY_GOAL_DISABLED when disabled, PAYLOAD_INVALID when enabled
        drv_arr = await relay._execute_drive_task_payload(self.state, "t-drv-arr", {"goal": ["read screen"]})
        self.assertEqual(drv_arr.get("error_code"), "LEGACY_GOAL_DISABLED")
        os.environ["CHAOS_ALLOW_LEGACY_GOAL"] = "1"
        os.environ.pop("CHAOS_REQUIRE_E2EE_V2", None)
        drv_arr_en = await relay._execute_drive_task_payload(self.state, "t-drv-arr-en", {"goal": ["read screen"]})
        self.assertEqual(drv_arr_en.get("error_code"), "PAYLOAD_INVALID")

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
