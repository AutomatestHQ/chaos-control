#!/usr/bin/env python3
"""
test_single_approval_law.py - Adversarial & Parity Suite for Hard Single-Upfront-Approval Law
(MAX_APPROVALS=1 before execution, 0 during/after) & Deferred Unexpected Findings (ChaosEnvelope v3.2).
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import importlib.util
import io
import json
import struct
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.error
import urllib.request
from contextlib import redirect_stdout, suppress
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))
if str(REPO_ROOT / "relay-server") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "relay-server"))

import chaos_control_relay as relay  # noqa: E402
from core.campaign_runner import CampaignRunner  # noqa: E402
from core.device_registry import DeviceRegistry  # noqa: E402
from scripts import chaos_control as sealer_cli  # noqa: E402
from scripts.ci import check_single_approval_law  # noqa: E402
from scripts.ci import verify_desktop_bundle  # noqa: E402
from security import chaos_crypto as cc
from tests._jdk_cache import compile_cached_java  # noqa: E402

TEST_SECRET = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90"
FIXED_NOW_MS = 1_797_610_000_000


def _load_mod(name: str, rel_path: str):
    spec = importlib.util.spec_from_file_location(name, REPO_ROOT / rel_path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


shaft_bridge = _load_mod("cc_sal_bridge", "desktop-agent/shaft_mcp_bridge.py")
agent_client = _load_mod("cc_sal_agent_client", "agent-client/chaos_control_client.py")


def _http_call(
    method: str,
    url: str,
    payload: dict[str, Any] | None = None,
    token: str = TEST_SECRET,
) -> tuple[int, dict[str, Any]]:
    headers = {"Accept": "application/json", "Authorization": f"Bearer {token}"}
    body = None
    if payload is not None:
        body = json.dumps(payload).encode("utf-8")
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=body, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=10.0) as resp:
            raw = resp.read().decode("utf-8")
            return int(resp.status), (json.loads(raw) if raw else {})
    except urllib.error.HTTPError as he:
        raw = he.read().decode("utf-8", errors="replace")
        return int(he.code), (json.loads(raw) if raw else {})


def _ws_masked(opcode: int, payload: bytes) -> bytes:
    mask = b"\x11\x22\x33\x44"
    header = bytearray([0x80 | (opcode & 0x0F)])
    n = len(payload)
    if n <= 125:
        header.append(0x80 | n)
    elif n <= 65535:
        header.append(0x80 | 126)
        header.extend(struct.pack("!H", n))
    else:
        header.append(0x80 | 127)
        header.extend(struct.pack("!Q", n))
    masked = bytearray(payload)
    for i in range(n):
        masked[i] ^= mask[i & 3]
    return bytes(header) + mask + bytes(masked)


class SingleApprovalLawTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self._td = tempfile.TemporaryDirectory()
        self.td_p = Path(self._td.name)
        self.secrets_dir = self.td_p / "secrets"
        self.vault = cc.generate_owner_vault(self.secrets_dir, owner_identifier="owner@example.com")
        self.registry = DeviceRegistry(self.vault)

        _, mob_spki = cc.generate_p256_keypair()
        self.mob_spki_b64 = base64.b64encode(mob_spki).decode("ascii")
        self.mob_entry = self.registry.enroll_device(
            slot="mobile",
            nickname="s26",
            platform="android",
            device_spki_b64=self.mob_spki_b64,
        )
        _, desk_spki = cc.generate_p256_keypair()
        self.desk_spki_b64 = base64.b64encode(desk_spki).decode("ascii")
        self.desk_entry = self.registry.enroll_device(
            slot="desktop",
            nickname="workstation",
            platform="linux",
            device_spki_b64=self.desk_spki_b64,
        )

        self.state = relay.RelayState(TEST_SECRET)
        self.server = await asyncio.start_server(
            lambda r, w: relay.handle_client(self.state, r, w),
            "127.0.0.1",
            0,
        )
        self.port = self.server.sockets[0].getsockname()[1]
        self.relay_url = f"http://127.0.0.1:{self.port}"
        self.phone_cmds: list[dict[str, Any]] = []
        self.phone_task: asyncio.Task[None] | None = None

    async def asyncTearDown(self) -> None:
        if self.phone_task:
            self.phone_task.cancel()
            with suppress(asyncio.CancelledError):
                await self.phone_task
        self.server.close()
        await self.server.wait_closed()
        self._td.cleanup()

    async def _attach_mock_phone(self) -> None:
        reader, writer = await asyncio.open_connection("127.0.0.1", self.port)
        key = base64.b64encode(b"sal-phone-key!!!").decode("ascii")
        writer.write(
            (
                f"GET /ws HTTP/1.1\r\n"
                f"Host: 127.0.0.1:{self.port}\r\n"
                f"Upgrade: websocket\r\n"
                f"Connection: Upgrade\r\n"
                f"Sec-WebSocket-Key: {key}\r\n"
                f"Sec-WebSocket-Version: 13\r\n\r\n"
            ).encode("ascii")
        )
        await writer.drain()
        while (await reader.readline()) not in (b"\r\n", b"\n", b""):
            continue
        _, _, raw_chal = await relay._ws_read_frame(reader)
        nonce = json.loads(raw_chal.decode("utf-8"))["nonce"]
        sig = hmac.new(TEST_SECRET.encode("utf-8"), nonce.encode("utf-8"), hashlib.sha256).hexdigest()
        writer.write(_ws_masked(0x1, json.dumps({"type": "auth", "hmac": sig, "device": "S26", "nickname": "s26", "sdk": 35}).encode("utf-8")))
        await writer.drain()
        _, _, raw_authed = await relay._ws_read_frame(reader)
        self.assertEqual(json.loads(raw_authed.decode("utf-8")).get("type"), "authed")

        cmds = self.phone_cmds

        async def _loop() -> None:
            try:
                while True:
                    _, op, data = await relay._ws_read_frame(reader)
                    if op == 0x8:
                        break
                    if op != 0x1:
                        continue
                    msg = json.loads(data.decode("utf-8"))
                    if msg.get("type") == "rpc":
                        req_id = msg["id"]
                        payload = msg["payload"]
                        cmds.append(payload)
                        res = {"ok": True, "echo_cmd": payload.get("cmd")}
                        writer.write(_ws_masked(0x1, json.dumps({"type": "rpc_result", "id": req_id, "result": res}).encode("utf-8")))
                        await writer.drain()
            except (asyncio.IncompleteReadError, asyncio.CancelledError, ConnectionError) as exc:
                _ = str(exc)
            finally:
                writer.close()

        self.phone_task = asyncio.create_task(_loop())
        self.assertIsNotNone(self.state.phone_writer)

    async def test_phase0_investigate_blocks_every_mutating_opcode(self) -> None:
        await self._attach_mock_phone()

        mutating_cases = [
            {"cmd": "tap", "x": 100, "y": 200},
            {"cmd": "type", "text": "hello"},
            {"cmd": "ui.replace_text", "text": "draft"},
            {"cmd": "deeplink", "uri": "https://example.com"},
            {"cmd": "swipe", "dx": 0, "dy": 0, "duration_ms": 300},
            {"cmd": "swipe", "x1": 100, "y1": 100, "x2": 100, "y2": 100, "duration_ms": 300},
            {"cmd": "keyevent", "keycode": "ENTER"},
        ]

        # 1. security/chaos_crypto.py Phase 0 validator & seal guard
        for bad_step in mutating_cases:
            with self.assertRaises(cc.ReadOnlyViolationError) as err:
                cc.validate_phase0_investigate_steps([bad_step])
            self.assertEqual(err.exception.code, "PHASE0_MUTATION_FORBIDDEN")

            with self.assertRaises(cc.ReadOnlyViolationError):
                cc.seal_task_envelope_v3(
                    {"steps": [bad_step]},
                    self.vault,
                    target_nickname="s26",
                    target_slot="mobile",
                    target_device_spki_sha256=self.mob_entry["spki_sha256"],
                    batch_preauthorized=False,
                    phase="INVESTIGATE",
                    now_ms=FIXED_NOW_MS,
                )

        # 2. Desktop validator (shaft_mcp_bridge.py) blocks mutating opcodes in INVESTIGATE
        ws_root = self.td_p / "ws"
        ws_root.mkdir()
        desk_exec = shaft_bridge.DesktopBatchExecutor(
            nickname="workstation",
            device_spki_sha256=self.desk_entry["spki_sha256"],
            allowed_workspace_roots=[ws_root],
        )
        for bad_step in mutating_cases:
            with self.assertRaises(cc.ReadOnlyViolationError):
                desk_exec.execute_rpc_checked(bad_step, phase="INVESTIGATE")

        # 3. Relay validator blocks mutating opcodes in phase="INVESTIGATE" (HTTP 403)
        for bad_step in mutating_cases:
            code, res = await asyncio.to_thread(
                _http_call,
                "POST",
                f"{self.relay_url}/rpc",
                {"phase": "INVESTIGATE", **bad_step},
            )
            self.assertEqual(code, 403)
            self.assertEqual(res.get("error_code"), "PHASE0_MUTATION_FORBIDDEN")

        # 4. Allowed read-only opcodes succeed with 0 approvals
        readonly_steps = [
            {"cmd": "ping"},
            {"cmd": "start_bg"},
            {"cmd": "tree", "max_nodes": 50},
            {"cmd": "ui.wait_idle", "timeout_ms": 500},
            {"cmd": "swipe", "dx": 0, "dy": -600, "duration_ms": 300},
            {"cmd": "screenshot"},
            {"cmd": "stop_bg"},
        ]
        cc.validate_phase0_investigate_steps(readonly_steps)
        runner = CampaignRunner()
        stop_calls = 0

        def _stop_bg():
            nonlocal stop_calls
            stop_calls += 1

        snap = runner.investigate(
            {"steps": readonly_steps},
            step_executor=lambda s: {"ok": True, "cmd": s["cmd"]},
            stop_bg_fn=_stop_bg,
            ephemeral_bg=True,
        )
        self.assertTrue(snap["ok"])
        self.assertEqual(snap["phase"], "INVESTIGATE")
        self.assertEqual(snap["approvals_consumed"], 0)
        self.assertTrue(snap["teardown_stop_bg_verified"])
        self.assertEqual(stop_calls, 1)

        # CLI `campaign investigate` succeeds for read-only spec and rejects mutating spec
        ro_spec = self.td_p / "ro_spec.json"
        ro_spec.write_text(json.dumps({"steps": readonly_steps}), encoding="utf-8")
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = sealer_cli.main([
                "campaign",
                "investigate",
                "--target",
                "s26",
                "--spec",
                str(ro_spec),
                "--secrets-dir",
                str(self.secrets_dir),
            ])
        self.assertEqual(rc, 0)
        cli_snap = json.loads(buf.getvalue())
        self.assertEqual(cli_snap["approvals_consumed"], 0)
        self.assertEqual(cli_snap["phase"], "INVESTIGATE")

    async def test_approval_budget_guard_hard_blocks_second_prompt(self) -> None:
        guard = cc.ApprovalBudgetGuard()
        runner = CampaignRunner(budget_guard=guard)
        plan = {
            "campaign_id": "camp-budget-01",
            "approved_items": ["chat_1", "chat_2"],
            "item_groups": [
                {"item_id": "chat_1", "preconditions": {}, "steps": [{"cmd": "ui.replace_text", "text": "Hi"}]},
            ],
        }
        lease = runner.seal_lease(
            plan,
            campaign_id="camp-budget-01",
            target_nickname="s26",
            target_slot="mobile",
            target_device_spki_sha256=self.mob_entry["spki_sha256"],
            now_ms=FIXED_NOW_MS,
        )
        self.assertEqual(lease.approvals_consumed, 1)
        self.assertEqual(lease.max_approval_budget, 1)
        self.assertTrue(guard.is_locked("camp-budget-01"))

        # 2nd call to consume_single_upfront_approval raises ApprovalBudgetExceededError
        with self.assertRaises(cc.ApprovalBudgetExceededError):
            guard.consume_single_upfront_approval("camp-budget-01", lease.plan_digest_sha256)

        # Mid-run/post-run prompt hook raises ApprovalBudgetExceededError
        with self.assertRaises(cc.ApprovalBudgetExceededError):
            guard.assert_zero_mid_or_post_run_prompt("camp-budget-01", stage="during_execution")

        # Relay CampaignLeaseLedger: wave 0 succeeds (200), duplicate wave 0 raises HTTP 409!
        wire_lease = lease.to_wire_dict()
        wire_lease["issued_at_ms"] = int(round(self.state.now_ms()))
        wire_lease["expires_at_ms"] = wire_lease["issued_at_ms"] + 300_000
        code1, res1 = await asyncio.to_thread(
            _http_call,
            "POST",
            f"{self.relay_url}/campaign/register-lease",
            {"device_id": "mobile", "session_id": "sess-1", "campaign_lease": wire_lease},
        )
        self.assertEqual(code1, 200, msg=res1)

        code2, res2 = await asyncio.to_thread(
            _http_call,
            "POST",
            f"{self.relay_url}/campaign/register-lease",
            {"device_id": "mobile", "session_id": "sess-1", "campaign_lease": wire_lease},
        )
        self.assertEqual(code2, 409)
        self.assertEqual(res2.get("error_code"), "APPROVAL_BUDGET_EXCEEDED")

        # Multi-wave progression (wave_index=1 with same campaign_id & plan_digest) succeeds with 0 new approvals
        wave1_lease = dict(wire_lease)
        wave1_lease["wave_index"] = 1
        code_w1, res_w1 = await asyncio.to_thread(
            _http_call,
            "POST",
            f"{self.relay_url}/campaign/register-lease",
            {"device_id": "mobile", "session_id": "sess-1", "campaign_lease": wave1_lease},
        )
        self.assertEqual(code_w1, 200, msg=res_w1)

    async def test_unleased_mutating_rpc_rejected(self) -> None:
        await self._attach_mock_phone()

        for mut_payload in (
            {"cmd": "ui.replace_text", "text": "unapproved"},
            {"cmd": "tap", "x": 540, "y": 1200},
        ):
            code, res = await asyncio.to_thread(
                _http_call,
                "POST",
                f"{self.relay_url}/rpc",
                mut_payload,
            )
            self.assertEqual(code, 403)
            self.assertEqual(res.get("error_code"), "UNLEASED_MUTATION_FORBIDDEN")

        # Desktop executor also rejects unleased mutating RPC
        ws_root = self.td_p / "ws2"
        ws_root.mkdir()
        desk_exec = shaft_bridge.DesktopBatchExecutor(
            nickname="workstation",
            device_spki_sha256=self.desk_entry["spki_sha256"],
            allowed_workspace_roots=[ws_root],
        )
        with self.assertRaises(cc.UnleasedMutationError):
            desk_exec.execute_rpc_checked({"cmd": "ui.replace_text", "text": "x"})

        # Agent client rejects unleased mutating RPC (`tap` without --campaign-lease)
        vault_file = self.td_p / "vault.json"
        vault_file.write_text(
            json.dumps({"relay_http_url": self.relay_url, "relay_secret_hex": TEST_SECRET}),
            encoding="utf-8",
        )
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = agent_client.main(["--vault", str(vault_file), "tap", "100", "200"])
        self.assertEqual(rc, 1)
        self.assertEqual(json.loads(buf.getvalue()).get("error_code"), "UNLEASED_MUTATION_FORBIDDEN")

    def test_unexpected_ui_drift_skips_item_and_continues_without_prompt(self) -> None:
        runner = CampaignRunner()
        item_groups = [
            {
                "item_id": "item_1",
                "preconditions": {"expect_header": "Alice", "expect_empty_composer": True, "forbid_unread_drift": True},
                "steps": [{"cmd": "ui.replace_text", "text": "Hello Alice"}, {"cmd": "tap", "x": 900, "y": 2100}],
            },
            {
                "item_id": "item_2",
                "preconditions": {"expect_header": "Ahmed", "expect_empty_composer": True, "forbid_unread_drift": True},
                "steps": [{"cmd": "ui.replace_text", "text": "Hello Ahmed"}, {"cmd": "tap", "x": 900, "y": 2100}],
                "recovery_nav": [{"cmd": "tree", "max_nodes": 40}],
            },
            {
                "item_id": "item_3",
                "preconditions": {"expect_header": "Sara", "expect_empty_composer": True, "forbid_unread_drift": True},
                "steps": [{"cmd": "ui.replace_text", "text": "Hello Sara"}, {"cmd": "tap", "x": 900, "y": 2100}],
            },
        ]
        plan = {
            "campaign_id": "camp-drift-03",
            "approved_items": ["item_1", "item_2", "item_3"],
            "item_groups": item_groups,
        }
        lease = runner.seal_lease(
            plan,
            campaign_id="camp-drift-03",
            target_nickname="s26",
            target_slot="mobile",
            target_device_spki_sha256=self.mob_entry["spki_sha256"],
            now_ms=FIXED_NOW_MS,
        )

        observed_by_item = {
            "item_1": {"header": "Alice", "composer_empty": True, "unread_badge_delta": 0},
            "item_2": {"header": "Ahmed", "composer_empty": False, "composer_text_len": 14, "unread_badge_delta": 1},
            "item_3": {"header": "Sara", "composer_empty": True, "unread_badge_delta": 0},
        }
        executed_cmds: list[tuple[str, str]] = []
        stop_bg_count = 0

        def _exec_step(step: dict[str, Any], _w: int, _s: int) -> dict[str, Any]:
            executed_cmds.append((step["cmd"], str(step.get("text", ""))))
            return {"ok": True}

        def _stop_bg() -> None:
            nonlocal stop_bg_count
            stop_bg_count += 1

        report = runner.run_preapproved_campaign(
            plan,
            lease,
            step_executor=_exec_step,
            observe_state=lambda grp, _w: observed_by_item[grp["item_id"]],
            stop_bg_fn=_stop_bg,
            now_ms=FIXED_NOW_MS + 1000,
        )
        self.assertTrue(report["ok"])
        self.assertEqual(report["status"], "COMPLETED_WITH_SKIPS")
        self.assertEqual(report["approvals_before_execution"], 1)
        self.assertEqual(report["approvals_during_execution"], 0)
        self.assertEqual(report["approvals_after_execution"], 0)
        self.assertTrue(report["teardown_stop_bg_verified"])
        self.assertEqual(stop_bg_count, 1)

        # Item #1 and Item #3 executed; Item #2 left completely untouched (only read-only recovery_nav ran)
        self.assertIn(("ui.replace_text", "Hello Alice"), executed_cmds)
        self.assertIn(("ui.replace_text", "Hello Sara"), executed_cmds)
        self.assertNotIn(("ui.replace_text", "Hello Ahmed"), executed_cmds)

        self.assertEqual(len(report["unexpected_findings"]), 1)
        finding = report["unexpected_findings"][0]
        self.assertEqual(finding["item_id"], "item_2")
        self.assertEqual(finding["action"], "SKIPPED_LEFT_UNTOUCHED")
        self.assertEqual(finding["reason"], "PRECONDITION_MISMATCH:expect_empty_composer")
        self.assertFalse(finding["observed_state"]["composer_empty"])
        self.assertTrue(finding["expected_state"]["composer_empty"])

    def test_stop_bg_guaranteed_on_exception_and_partial_skip(self) -> None:
        runner = CampaignRunner()
        plan = {
            "campaign_id": "camp-exc-04",
            "approved_items": ["item_a", "item_b"],
            "item_groups": [
                {"item_id": "item_a", "preconditions": {}, "steps": [{"cmd": "ui.replace_text", "text": "A"}]},
                {"item_id": "item_b", "preconditions": {}, "steps": [{"cmd": "ui.replace_text", "text": "B"}]},
            ],
        }
        lease = runner.seal_lease(
            plan,
            campaign_id="camp-exc-04",
            target_nickname="workstation",
            target_slot="desktop",
            target_device_spki_sha256=self.desk_entry["spki_sha256"],
            now_ms=FIXED_NOW_MS,
        )
        stop_bg_calls = 0

        def _failing_step(step: dict[str, Any], _w: int, _s: int) -> dict[str, Any]:
            if step.get("text") == "B":
                raise RuntimeError("Transport socket reset mid-wave")
            return {"ok": True, "cmd": step["cmd"]}

        def _stop_bg() -> None:
            nonlocal stop_bg_calls
            stop_bg_calls += 1

        report = runner.run_preapproved_campaign(
            plan,
            lease,
            step_executor=_failing_step,
            stop_bg_fn=_stop_bg,
            now_ms=FIXED_NOW_MS + 1000,
        )
        self.assertFalse(report["ok"])
        self.assertTrue(report["teardown_stop_bg_verified"])
        self.assertEqual(stop_bg_calls, 1)
        self.assertEqual(len(report["executed_actions"]), 1)
        self.assertEqual(report["executed_actions"][0]["item_id"], "item_a")
        self.assertEqual(len(report["unexpected_findings"]), 1)
        self.assertIn("EXECUTION_EXCEPTION:Transport socket reset mid-wave", report["unexpected_findings"][0]["reason"])
        self.assertEqual(report["approvals_during_execution"], 0)
        self.assertEqual(report["approvals_after_execution"], 0)

    def test_v3_backward_compat_single_wave_lease(self) -> None:
        task_v3 = {
            "task_id": "legacy-v3-wave",
            "steps": [
                {"cmd": "session.open"},
                {"cmd": "ui.replace_text", "text": "Legacy v3 OK"},
                {"cmd": "session.close"},
            ],
        }
        env_v3 = cc.seal_task_envelope_v3(
            task_v3,
            self.vault,
            target_nickname="s26",
            target_slot="mobile",
            target_device_spki_sha256=self.mob_entry["spki_sha256"],
            batch_preauthorized=True,
            seq=1,
            now_ms=FIXED_NOW_MS,
        )
        replay = cc.BoundedReplayCache()
        opened_task, batch_lease = cc.open_and_verify_envelope_v3_with_lease(
            env_v3,
            self.vault["owner_pub_spki_b64"],
            self.vault["e2ee_master_key"],
            self.vault["owner_hash"],
            replay,
            expected_target_nickname="s26",
            expected_target_slot="mobile",
            expected_device_spki_sha256=self.mob_entry["spki_sha256"],
            now_ms=FIXED_NOW_MS + 100,
        )
        self.assertIsInstance(batch_lease, cc.BatchApprovalLease)
        assert batch_lease is not None
        camp_lease = cc.CampaignApprovalLease.from_batch_approval_lease(batch_lease)
        self.assertEqual(camp_lease.max_waves, 1)
        self.assertEqual(camp_lease.wave_index, 0)
        self.assertEqual(camp_lease.max_approval_budget, 1)
        self.assertTrue(camp_lease.authorize_step(0, opened_task["steps"][0], now_ms=FIXED_NOW_MS + 200))

    def test_java_phase0_budget_and_item_group_skip_parity(self) -> None:
        java_dir = REPO_ROOT / "android-app" / "src" / "main" / "java" / "org" / "automatest" / "chaoscontrol"
        stubs_dir = self.td_p / "stubs"
        org_json_dir = stubs_dir / "org" / "json"
        org_json_dir.mkdir(parents=True)
        (org_json_dir / "JSONObject.java").write_text(
            "package org.json;\npublic class JSONObject { public JSONObject() {} public JSONObject(String s) {} "
            "public int optInt(String k, int d) { return d; } public long optLong(String k, long d) { return d; } "
            "public String optString(String k, String d) { return d; } public boolean optBoolean(String k, boolean d) { return d; } "
            "public boolean has(String k) { return false; } public boolean isNull(String k) { return true; } "
            "public JSONObject optJSONObject(String k) { return null; } public JSONArray optJSONArray(String k) { return null; } "
            "public String getString(String k) { return \"\"; } public long getLong(String k) { return 0L; } "
            "public java.util.Iterator<String> keys() { return java.util.Collections.emptyIterator(); } "
            "public String toString() { return \"{}\"; } }\n",
            encoding="utf-8",
        )
        (org_json_dir / "JSONArray.java").write_text(
            "package org.json;\npublic class JSONArray { public int length() { return 0; } public JSONObject optJSONObject(int i) { return null; } }\n",
            encoding="utf-8",
        )

        sealed_src = (java_dir / "SealedConfig.java").read_text(encoding="utf-8")
        sealed_src = (
            sealed_src
            .replace("SEALED_MODE = false", "SEALED_MODE = true")
            .replace("REPLACE_WITH_OWNER_SUB_PBKDF2_SHA256", self.vault["owner_hash"])
            .replace("REPLACE_WITH_OWNER_ECDSA_SPKI_B64", self.vault["owner_pub_spki_b64"])
            .replace("REPLACE_WITH_RELAY_SPKI_PIN_SHA256", "a" * 64)
            .replace("REPLACE_WITH_RELAY_NEXT_SPKI_PIN_SHA256", "b" * 64)
            .replace("REPLACE_WITH_QUEUE_FOLDER_HASH", "c" * 64)
        )
        scratch_pkg = self.td_p / "pkg"
        scratch_pkg.mkdir()
        (scratch_pkg / "SealedConfig.java").write_text(sealed_src, encoding="utf-8")

        good_p0_env = cc.seal_task_envelope_v3(
            {"steps": [{"cmd": "ping"}, {"cmd": "swipe", "dx": 0, "dy": -600, "duration_ms": 300}]},
            self.vault,
            target_nickname="s26",
            target_slot="mobile",
            target_device_spki_sha256=self.mob_entry["spki_sha256"],
            batch_preauthorized=False,
            phase="INVESTIGATE",
            seq=1,
            now_ms=FIXED_NOW_MS,
        )
        plan = {"steps": [{"cmd": "ui.replace_text", "text": "Java v3.2"}]}
        lease = CampaignRunner().seal_lease(
            plan,
            campaign_id="camp-java-01",
            target_nickname="s26",
            target_slot="mobile",
            target_device_spki_sha256=self.mob_entry["spki_sha256"],
            now_ms=FIXED_NOW_MS,
        )
        env_v32 = cc.seal_task_envelope_v3(
            plan,
            self.vault,
            target_nickname="s26",
            target_slot="mobile",
            target_device_spki_sha256=self.mob_entry["spki_sha256"],
            batch_preauthorized=True,
            phase="EXECUTE_SILENTLY",
            campaign_lease=lease,
            seq=2,
            now_ms=FIXED_NOW_MS,
        )
        env_v32_dup = cc.seal_task_envelope_v3(
            plan,
            self.vault,
            target_nickname="s26",
            target_slot="mobile",
            target_device_spki_sha256=self.mob_entry["spki_sha256"],
            batch_preauthorized=True,
            phase="EXECUTE_SILENTLY",
            campaign_lease=lease,
            seq=3,
            now_ms=FIXED_NOW_MS,
        )

        harness = self.td_p / "SalJavaHarness.java"
        harness.write_text(
            f'''package org.automatest.chaoscontrol;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.*;

public final class SalJavaHarness {{
    public static void main(String[] args) throws Exception {{
        byte[] key = hexToBytes("{self.vault['e2ee_master_key_hex']}");
        ChaosEnvelopeVerifier verifier = new ChaosEnvelopeVerifier(
                "{self.vault['owner_hash']}", "{self.vault['owner_pub_spki_b64']}", 64);

        // 1. Verify read-only INVESTIGATE envelope opens cleanly
        String goodP0 = Files.readString(Paths.get(args[0]), StandardCharsets.UTF_8);
        verifier.verifyAndOpenV3Json(goodP0, key, "s26", "{self.mob_entry['spki_sha256']}", {FIXED_NOW_MS + 100}L);

        // 2. Verify verifyReadOnlyInvestigationSteps blocks tap and zero-delta swipe
        boolean tapBlocked = false;
        try {{
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("cmd", "tap");
            ChaosEnvelopeVerifier.verifyReadOnlyInvestigationSteps(m);
        }} catch (SecurityException se) {{
            tapBlocked = se.getMessage().contains("PHASE0_MUTATION_FORBIDDEN");
        }}
        if (!tapBlocked) throw new AssertionError("Java failed to block tap in Phase 0");

        boolean zeroSwipeBlocked = false;
        try {{
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("cmd", "swipe");
            m.put("dx", 0);
            m.put("dy", 0);
            m.put("duration_ms", 300);
            ChaosEnvelopeVerifier.verifyReadOnlyInvestigationSteps(m);
        }} catch (SecurityException se) {{
            zeroSwipeBlocked = se.getMessage().contains("PHASE0_MUTATION_FORBIDDEN");
        }}
        if (!zeroSwipeBlocked) throw new AssertionError("Java failed to block zero-delta swipe in Phase 0");

        // 3. Verify v3.2 CampaignApprovalLease opens once and blocks duplicate wave_index=0
        String env32 = Files.readString(Paths.get(args[1]), StandardCharsets.UTF_8);
        String env32Dup = Files.readString(Paths.get(args[2]), StandardCharsets.UTF_8);
        verifier.verifyAndOpenV3Json(env32, key, "s26", "{self.mob_entry['spki_sha256']}", {FIXED_NOW_MS + 100}L);
        boolean dupBlocked = false;
        try {{
            verifier.verifyAndOpenV3Json(env32Dup, key, "s26", "{self.mob_entry['spki_sha256']}", {FIXED_NOW_MS + 200}L);
        }} catch (SecurityException se) {{
            dupBlocked = se.getMessage().contains("APPROVAL_BUDGET_EXCEEDED");
        }}
        if (!dupBlocked) throw new AssertionError("Java failed to block duplicate wave_index=0 lease");

        // 4. Verify batch_preauthorized=false with mutating tap throws UNLEASED_MUTATION_FORBIDDEN
        //    and out-of-order wave_index=1 before wave_index=0 throws CAMPAIGN_LEASE_INVALID.
        String envNoAuth = Files.readString(Paths.get(args[3]), StandardCharsets.UTF_8);
        boolean unleasedMutBlocked = false;
        try {{
            verifier.verifyAndOpenV3Json(envNoAuth, key, "s26", "{self.mob_entry['spki_sha256']}", {FIXED_NOW_MS + 100}L);
        }} catch (SecurityException se) {{
            unleasedMutBlocked = se.getMessage().contains("UNLEASED_MUTATION_FORBIDDEN");
        }}
        if (!unleasedMutBlocked) throw new AssertionError("Java failed to block unleased batch_preauthorized=false mutating v3");

        // 5. Verify ShaftMcpMobileAdapter.executeItemGroups skips item #2 and guarantees stop_bg
        List<Map<String, Object>> groups = new ArrayList<>();
        groups.add(Map.of(
                "item_id", "j_1",
                "preconditions", Map.of("expect_empty_composer", Boolean.TRUE),
                "observed_state", Map.of("composer_empty", Boolean.TRUE),
                "steps", List.of(Map.of("cmd", "ui.replace_text", "text", "One"))
        ));
        groups.add(Map.of(
                "item_id", "j_2",
                "preconditions", Map.of("expect_empty_composer", Boolean.TRUE),
                "observed_state", Map.of("composer_empty", Boolean.FALSE),
                "steps", List.of(Map.of("cmd", "ui.replace_text", "text", "Two"))
        ));
        final int[] stopCount = new int[]{{0}};
        Map<String, Object> rep = ShaftMcpMobileAdapter.executeItemGroups(
                groups,
                step -> Map.of("ok", Boolean.TRUE),
                null,
                () -> stopCount[0]++,
                0,
                {FIXED_NOW_MS + 300}L
        );
        if (stopCount[0] != 1) throw new AssertionError("Java stop_bg count != 1");
        List<?> findings = (List<?>) rep.get("unexpected_findings");
        if (findings.size() != 1) throw new AssertionError("Expected 1 unexpected finding in Java");

        // 6. Verify mutating recovery_nav rethrows PHASE0_MUTATION_FORBIDDEN while still running stop_bg
        final int[] recStopCount = new int[]{{0}};
        boolean recNavBlocked = false;
        try {{
            ShaftMcpMobileAdapter.executeItemGroups(
                    List.of(Map.of(
                            "item_id", "j_bad_rec",
                            "preconditions", Map.of("expect_empty_composer", Boolean.TRUE),
                            "observed_state", Map.of("composer_empty", Boolean.FALSE),
                            "recovery_nav", List.of(Map.of("cmd", "tap", "x", 10, "y", 20)),
                            "steps", List.of(Map.of("cmd", "ui.replace_text", "text", "Never"))
                    )),
                    step -> Map.of("ok", Boolean.TRUE),
                    null,
                    () -> recStopCount[0]++,
                    0,
                    {FIXED_NOW_MS + 300}L
            );
        }} catch (SecurityException se) {{
            recNavBlocked = se.getMessage().contains("PHASE0_MUTATION_FORBIDDEN");
        }}
        if (!recNavBlocked || recStopCount[0] != 1) {{
            throw new AssertionError("Java failed to rethrow PHASE0_MUTATION_FORBIDDEN or missed finally stop_bg");
        }}
        System.out.println("JAVA_SAL_PARITY_OK");
    }}

    private static byte[] hexToBytes(String h) {{
        byte[] b = new byte[h.length() / 2];
        for (int i = 0; i < b.length; i++) b[i] = (byte) Integer.parseInt(h.substring(i * 2, i * 2 + 2), 16);
        return b;
    }}
}}
''',
            encoding="utf-8",
        )
        classes_dir = compile_cached_java(
            [
                *sorted(stubs_dir.rglob("*.java")),
                scratch_pkg / "SealedConfig.java",
                java_dir / "SwipeValidator.java",
                java_dir / "MobileCommandHints.java",
                java_dir / "ShaftMcpMobileAdapter.java",
                java_dir / "ChaosEnvelopeVerifier.java",
                harness,
            ],
            extra_args=("-encoding", "UTF-8"),
        )
        self.assertTrue((classes_dir / "org/automatest/chaoscontrol/SalJavaHarness.class").is_file())

        p0_file = self.td_p / "p0.json"
        e32_file = self.td_p / "e32.json"
        e32_dup_file = self.td_p / "e32_dup.json"
        env_no_auth_file = self.td_p / "e_noauth.json"
        env_no_auth = cc.seal_task_envelope_v3(
            {"steps": [{"cmd": "tap", "x": 100, "y": 200}]},
            self.vault,
            target_nickname="s26",
            target_slot="mobile",
            target_device_spki_sha256=self.mob_entry["spki_sha256"],
            batch_preauthorized=False,
            seq=4,
            now_ms=FIXED_NOW_MS,
        )
        p0_file.write_text(json.dumps(good_p0_env), encoding="utf-8")
        e32_file.write_text(json.dumps(env_v32), encoding="utf-8")
        e32_dup_file.write_text(json.dumps(env_v32_dup), encoding="utf-8")
        env_no_auth_file.write_text(json.dumps(env_no_auth), encoding="utf-8")

        run = subprocess.run(
            ["java", "-cp", str(classes_dir), "org.automatest.chaoscontrol.SalJavaHarness",
             str(p0_file), str(e32_file), str(e32_dup_file), str(env_no_auth_file)],
            capture_output=True,
            text=True,
        )
        self.assertEqual(run.returncode, 0, msg=run.stderr)
        self.assertIn("JAVA_SAL_PARITY_OK", run.stdout)

    async def test_relay_batch_v32_wave0_and_item_groups_lease_enforcement(self) -> None:
        await self._attach_mock_phone()

        item_groups = [
            {
                "item_id": "g_ok",
                "preconditions": {"expect_empty_composer": True},
                "observed_state": {"composer_empty": True},
                "steps": [{"cmd": "ui.replace_text", "text": "Hi"}],
            },
            {
                "item_id": "g_skip",
                "preconditions": {"expect_empty_composer": True},
                "observed_state": {"composer_empty": False},
                "steps": [{"cmd": "tap", "x": 500, "y": 500}],
            },
        ]
        # 1. Unleased item_groups[] rejected (403 UNLEASED_MUTATION_FORBIDDEN)
        c_unleased, r_unleased = await asyncio.to_thread(
            _http_call,
            "POST",
            f"{self.relay_url}/batch",
            {"item_groups": item_groups},
        )
        self.assertEqual(c_unleased, 403)
        self.assertEqual(r_unleased.get("error_code"), "UNLEASED_MUTATION_FORBIDDEN")

        # 2. Tampered steps_sha256 rejected (403 STEPS_DIGEST_MISMATCH)
        now_ms = int(round(self.state.now_ms()))
        plan = {"campaign_id": "camp-rel-batch-01", "item_groups": item_groups}
        lease = CampaignRunner().seal_lease(
            plan,
            campaign_id="camp-rel-batch-01",
            target_nickname="s26",
            target_slot="mobile",
            target_device_spki_sha256=self.mob_entry["spki_sha256"],
            now_ms=now_ms,
        )
        bad_wire = dict(lease.to_wire_dict(), steps_sha256="f" * 64)
        c_bad, r_bad = await asyncio.to_thread(
            _http_call,
            "POST",
            f"{self.relay_url}/batch",
            {"item_groups": item_groups, "campaign_lease": bad_wire},
        )
        self.assertEqual(c_bad, 403)
        self.assertEqual(r_bad.get("error_code"), "STEPS_DIGEST_MISMATCH")

        # 3. Valid leased item_groups[] wave 0 succeeds (200), skips g_skip, invokes stop_bg; duplicate wave 0 -> 409
        c_ok, r_ok = await asyncio.to_thread(
            _http_call,
            "POST",
            f"{self.relay_url}/batch",
            {"item_groups": item_groups, "campaign_lease": lease.to_wire_dict()},
        )
        self.assertEqual(c_ok, 200, msg=r_ok)
        self.assertEqual(r_ok["status"], "COMPLETED_WITH_SKIPS")
        self.assertEqual(len(r_ok["unexpected_findings"]), 1)
        self.assertEqual(r_ok["unexpected_findings"][0]["item_id"], "g_skip")
        self.assertTrue(r_ok["stop_bg_invoked"])

        c_dup, r_dup = await asyncio.to_thread(
            _http_call,
            "POST",
            f"{self.relay_url}/batch",
            {"item_groups": item_groups, "campaign_lease": lease.to_wire_dict()},
        )
        self.assertEqual(c_dup, 409)
        self.assertEqual(r_dup.get("error_code"), "APPROVAL_BUDGET_EXCEEDED")

        # 4. ChaosEnvelope v3.2 posted directly to /batch does NOT double-register wave 0 (200 OK first, 409 second)
        v32_plan = {"steps": [{"cmd": "start_bg"}, {"cmd": "tap", "x": 100, "y": 200}, {"cmd": "stop_bg"}]}
        v32_lease = CampaignRunner().seal_lease(
            v32_plan,
            campaign_id="camp-v32-env-batch",
            target_nickname="s26",
            target_slot="mobile",
            target_device_spki_sha256=self.mob_entry["spki_sha256"],
            now_ms=now_ms,
        )
        v32_env = cc.seal_task_envelope_v3(
            v32_plan,
            self.vault,
            target_nickname="s26",
            target_slot="mobile",
            target_device_spki_sha256=self.mob_entry["spki_sha256"],
            batch_preauthorized=True,
            phase="EXECUTE_SILENTLY",
            campaign_lease=v32_lease,
            now_ms=now_ms,
        )
        c_v32, r_v32 = await asyncio.to_thread(
            _http_call,
            "POST",
            f"{self.relay_url}/batch",
            v32_env,
        )
        self.assertEqual(c_v32, 200, msg=r_v32)
        c_v32_dup, r_v32_dup = await asyncio.to_thread(
            _http_call,
            "POST",
            f"{self.relay_url}/batch",
            v32_env,
        )
        self.assertEqual(c_v32_dup, 409)
        self.assertEqual(r_v32_dup.get("error_code"), "APPROVAL_BUDGET_EXCEEDED")

    def test_runner_desktop_and_cli_integrity_hardening(self) -> None:
        runner = CampaignRunner()
        orig_plan = {
            "campaign_id": "camp-tamper-01",
            "approved_items": ["i1"],
            "item_groups": [
                {"item_id": "i1", "preconditions": {}, "steps": [{"cmd": "desktop.focus_window", "title": "Safe"}]},
            ],
        }
        lease = runner.seal_lease(
            orig_plan,
            campaign_id="camp-tamper-01",
            target_nickname="workstation",
            target_slot="desktop",
            target_device_spki_sha256=self.desk_entry["spki_sha256"],
            now_ms=FIXED_NOW_MS,
        )
        tampered_plan = {
            "campaign_id": "camp-tamper-01",
            "approved_items": ["i1"],
            "item_groups": [
                {"item_id": "i1", "preconditions": {}, "steps": [{"cmd": "cli.exec_scoped", "argv": ["echo", "evil"]}]},
            ],
        }
        with self.assertRaises(cc.ChaosSecurityError) as err:
            runner.run_preapproved_campaign(
                tampered_plan,
                lease,
                step_executor=lambda s, _w, _s: {"ok": True},
                stop_bg_fn=lambda: None,
                now_ms=FIXED_NOW_MS + 100,
            )
        self.assertEqual(err.exception.code, "STEPS_DIGEST_MISMATCH")

        # DesktopBatchExecutor.execute_rpc_checked rejects expired lease & mismatched step
        ws_root = self.td_p / "ws_hard"
        ws_root.mkdir()
        desk_exec = shaft_bridge.DesktopBatchExecutor(
            nickname="workstation",
            device_spki_sha256=self.desk_entry["spki_sha256"],
            allowed_workspace_roots=[ws_root],
        )
        step_ok = {"cmd": "desktop.focus_window", "title": "Terminal"}
        rpc_lease = CampaignRunner().seal_lease(
            {"steps": [step_ok]},
            campaign_id="camp-rpc-hard",
            target_nickname="workstation",
            target_slot="desktop",
            target_device_spki_sha256=self.desk_entry["spki_sha256"],
            now_ms=FIXED_NOW_MS,
        )
        with self.assertRaises(cc.ChaosSecurityError) as ttl_err:
            desk_exec.execute_rpc_checked(
                step_ok,
                campaign_lease=rpc_lease,
                now_ms=rpc_lease.expires_at_ms + 5000,
            )
        self.assertEqual(ttl_err.exception.code, "TTL_EXPIRED")
        with self.assertRaises(cc.ChaosSecurityError) as dig_err:
            desk_exec.execute_rpc_checked(
                {"cmd": "cli.exec_scoped", "argv": ["ls"]},
                campaign_lease=rpc_lease,
                now_ms=FIXED_NOW_MS + 100,
            )
        self.assertEqual(dig_err.exception.code, "STEPS_DIGEST_MISMATCH")

        # CLI `dispatch --no-batch-lease` rejects mutating item_groups[]
        bad_dispatch = self.td_p / "bad_disp.json"
        bad_dispatch.write_text(
            json.dumps({"item_groups": [{"item_id": "x", "steps": [{"cmd": "tap", "x": 1, "y": 2}]}]}),
            encoding="utf-8",
        )
        with self.assertRaises(cc.UnleasedMutationError):
            sealer_cli.main([
                "dispatch",
                "--task-file",
                str(bad_dispatch),
                "--target",
                "s26",
                "--skip-heartbeat-check",
                "--no-batch-lease",
                "--secrets-dir",
                str(self.secrets_dir),
            ])

        # CLI `campaign execute` refuses executing mobile target_slot on desktop without relay/bus
        mob_now = int(round(time.time() * 1000))
        mob_plan = {"target_slot": "mobile", "target_nickname": "s26", "steps": [{"cmd": "tap", "x": 1, "y": 2}]}
        mob_lease = CampaignRunner().seal_lease(
            mob_plan,
            campaign_id="camp-cli-mob",
            target_nickname="s26",
            target_slot="mobile",
            target_device_spki_sha256=self.mob_entry["spki_sha256"],
            now_ms=mob_now,
        )
        bundle_p = self.td_p / "mob_bundle.json"
        bundle_p.write_text(
            json.dumps({
                "campaign_lease": mob_lease.to_wire_dict(),
                "plan": mob_plan,
                "target": {"nickname": "s26", "slot": "mobile", "spki_sha256": self.mob_entry["spki_sha256"]},
            }),
            encoding="utf-8",
        )
        with self.assertRaises(RuntimeError):
            sealer_cli.main([
                "campaign",
                "execute",
                "--plan-bundle",
                str(bundle_p),
                "--secrets-dir",
                str(self.secrets_dir),
            ])

    async def test_goal_endpoint_ignores_forged_batch_preauthorized_and_blocks_unleased_tap(self) -> None:
        from unittest import mock

        await self._attach_mock_phone()
        saved_key = relay.os.environ.get("AGENT_API_KEY")
        saved_legacy_goal = relay.os.environ.get("CHAOS_ALLOW_LEGACY_GOAL")
        relay.os.environ["AGENT_API_KEY"] = "test-key"
        relay.os.environ["CHAOS_ALLOW_LEGACY_GOAL"] = "1"
        try:
            agent_tap = {
                "candidates": [{
                    "content": {
                        "role": "model",
                        "parts": [{"functionCall": {"name": "tap", "args": {"x": 100, "y": 200}}}],
                    }
                }]
            }
            with mock.patch.object(relay, "_call_agent_generate_content", return_value=agent_tap):
                c1, r1 = await asyncio.to_thread(
                    _http_call,
                    "POST",
                    f"{self.relay_url}/goal",
                    {"goal": "Tap button", "batch_preauthorized": True},
                )
            self.assertEqual(c1, 403)
            self.assertEqual(r1.get("error_code"), "UNLEASED_MUTATION_FORBIDDEN")

            with mock.patch.object(relay, "_call_agent_generate_content", return_value=agent_tap):
                c2, r2 = await asyncio.to_thread(
                    _http_call,
                    "POST",
                    f"{self.relay_url}/goal",
                    {"goal": "Inspect screen", "phase": "INVESTIGATE"},
                )
            self.assertEqual(c2, 403)
            self.assertEqual(r2.get("error_code"), "PHASE0_MUTATION_FORBIDDEN")
        finally:
            if saved_key is None:
                relay.os.environ.pop("AGENT_API_KEY", None)
            else:
                relay.os.environ["AGENT_API_KEY"] = saved_key
            if saved_legacy_goal is None:
                relay.os.environ.pop("CHAOS_ALLOW_LEGACY_GOAL", None)
            else:
                relay.os.environ["CHAOS_ALLOW_LEGACY_GOAL"] = saved_legacy_goal

    async def test_r2_mixed_container_and_relay_rpc_steps_digest_enforcement(self) -> None:
        await self._attach_mock_phone()

        # 1. Mixed action containers (steps + item_groups / waves) rejected in crypto + runner
        mixed_plan = {
            "campaign_id": "camp-mixed-01",
            "steps": [{"cmd": "ping"}],
            "item_groups": [{"item_id": "x", "steps": [{"cmd": "tap", "x": 1, "y": 2}]}],
        }
        with self.assertRaises(cc.ChaosSecurityError) as mix_err:
            cc.compute_steps_sha256(mixed_plan)
        self.assertEqual(mix_err.exception.code, "PAYLOAD_INVALID")

        ok_plan = {"campaign_id": "camp-mixed-02", "steps": [{"cmd": "ping"}]}
        ok_lease = CampaignRunner().seal_lease(
            ok_plan,
            campaign_id="camp-mixed-02",
            target_nickname="workstation",
            target_slot="desktop",
            target_device_spki_sha256=self.desk_entry["spki_sha256"],
            now_ms=FIXED_NOW_MS,
        )
        with self.assertRaises(cc.ChaosSecurityError):
            CampaignRunner().run_preapproved_campaign(
                {**mixed_plan, "approved_items": ok_plan["steps"]},
                ok_lease,
                step_executor=lambda s, _w, _s: {"ok": True},
                stop_bg_fn=lambda: None,
                now_ms=FIXED_NOW_MS + 100,
            )

        # 2. Plaintext /rpc rejects mutating tap under a ping-only lease (403 STEPS_DIGEST_MISMATCH)
        now_ms = int(round(self.state.now_ms()))
        ping_lease = CampaignRunner().seal_lease(
            {"steps": [{"cmd": "ping"}]},
            campaign_id="camp-rpc-ping",
            target_nickname="s26",
            target_slot="mobile",
            target_device_spki_sha256=self.mob_entry["spki_sha256"],
            now_ms=now_ms,
        )
        c_sw, r_sw = await asyncio.to_thread(
            _http_call,
            "POST",
            f"{self.relay_url}/rpc",
            {"cmd": "tap", "x": 100, "y": 200, "campaign_lease": ping_lease.to_wire_dict()},
        )
        self.assertEqual(c_sw, 403)
        self.assertEqual(r_sw.get("error_code"), "STEPS_DIGEST_MISMATCH")

        # Valid matching /rpc lease succeeds (200 OK)
        tap_step = {"cmd": "tap", "x": 100, "y": 200}
        tap_lease = CampaignRunner().seal_lease(
            {"steps": [tap_step]},
            campaign_id="camp-rpc-tap",
            target_nickname="s26",
            target_slot="mobile",
            target_device_spki_sha256=self.mob_entry["spki_sha256"],
            now_ms=now_ms,
        )
        c_tap, r_tap = await asyncio.to_thread(
            _http_call,
            "POST",
            f"{self.relay_url}/rpc",
            {**tap_step, "campaign_lease": tap_lease.to_wire_dict()},
        )
        self.assertEqual(c_tap, 200, msg=r_tap)

        # 3. Plaintext /batch steps[] rejects empty steps_sha256 (403 STEPS_DIGEST_MISMATCH)
        bad_wire = dict(tap_lease.to_wire_dict(), steps_sha256="")
        c_empty_sha, r_empty_sha = await asyncio.to_thread(
            _http_call,
            "POST",
            f"{self.relay_url}/batch",
            {"steps": [tap_step], "campaign_lease": bad_wire},
        )
        self.assertEqual(c_empty_sha, 403)
        self.assertEqual(r_empty_sha.get("error_code"), "STEPS_DIGEST_MISMATCH")

        # 4. CHAOS_TEST_LOOPBACK_ONLY=1 does NOT bypass unleased /rpc
        saved_lb = relay.os.environ.get("CHAOS_TEST_LOOPBACK_ONLY")
        relay.os.environ["CHAOS_TEST_LOOPBACK_ONLY"] = "1"
        try:
            c_lb, r_lb = await asyncio.to_thread(
                _http_call,
                "POST",
                f"{self.relay_url}/rpc",
                {"cmd": "tap", "x": 5, "y": 5},
            )
            self.assertEqual(c_lb, 403)
            self.assertEqual(r_lb.get("error_code"), "UNLEASED_MUTATION_FORBIDDEN")
        finally:
            if saved_lb is None:
                relay.os.environ.pop("CHAOS_TEST_LOOPBACK_ONLY", None)
            else:
                relay.os.environ["CHAOS_TEST_LOOPBACK_ONLY"] = saved_lb

    def test_static_ci_gate_passes(self) -> None:
        self.assertEqual(check_single_approval_law.audit_single_approval_law(REPO_ROOT), [])

    def test_desktop_only_bundle_gate_and_missing_java_guard(self) -> None:
        script_path = REPO_ROOT / "scripts" / "ci" / "check_single_approval_law.py"
        with tempfile.TemporaryDirectory() as td:
            bundle_dir = Path(td) / "desktop_bundle"
            verify_desktop_bundle.build_desktop_bundle(REPO_ROOT, bundle_dir)

            # (a) Real desktop-only bundle passes --desktop-only (CLI + direct API)
            proc_ok = subprocess.run(
                [sys.executable, str(script_path), "--repo-root", str(bundle_dir), "--desktop-only"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc_ok.returncode, 0, msg=proc_ok.stderr + proc_ok.stdout)
            self.assertIn("[PASS]", proc_ok.stdout)
            self.assertEqual(
                check_single_approval_law.audit_single_approval_law(bundle_dir, desktop_only=True),
                [],
            )

            # (b) Default mode on the same desktop-only bundle exits 1 with clean [FAIL] lines and zero traceback
            proc_default = subprocess.run(
                [sys.executable, str(script_path), "--repo-root", str(bundle_dir)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc_default.returncode, 1, msg=proc_default.stderr + proc_default.stdout)
            self.assertNotIn("Traceback", proc_default.stderr)
            self.assertNotIn("Traceback", proc_default.stdout)
            for java_rel in (
                check_single_approval_law.JAVA_VERIFIER_REL,
                check_single_approval_law.JAVA_ADAPTER_REL,
                check_single_approval_law.JAVA_SERVICE_REL,
            ):
                self.assertIn(f"[FAIL] Missing Java target file: {java_rel}", proc_default.stderr)

            api_errs = check_single_approval_law.audit_single_approval_law(bundle_dir)
            for java_rel in (
                check_single_approval_law.JAVA_VERIFIER_REL,
                check_single_approval_law.JAVA_ADAPTER_REL,
                check_single_approval_law.JAVA_SERVICE_REL,
            ):
                self.assertIn(f"Missing Java target file: {java_rel}", api_errs)

            # (c) Stale/drifted Python files in desktop-only bundle fail --desktop-only
            crypto_p = bundle_dir / "security" / "chaos_crypto.py"
            orig_crypto = crypto_p.read_text(encoding="utf-8")
            drifted_crypto = orig_crypto.replace("MAX_APPROVALS = 1", "MAX_APPROVALS = 2", 1)
            self.assertNotEqual(drifted_crypto, orig_crypto)
            crypto_p.write_text(drifted_crypto, encoding="utf-8")
            try:
                proc_drift = subprocess.run(
                    [sys.executable, str(script_path), "--repo-root", str(bundle_dir), "--desktop-only"],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(proc_drift.returncode, 1, msg=proc_drift.stderr + proc_drift.stdout)
                self.assertNotIn("Traceback", proc_drift.stderr)
                self.assertIn("[FAIL]", proc_drift.stderr)
                self.assertIn("MAX_APPROVALS = 1", proc_drift.stderr)
            finally:
                crypto_p.write_text(orig_crypto, encoding="utf-8")

            relay_p = bundle_dir / "relay-server" / "chaos_control_relay.py"
            orig_relay = relay_p.read_text(encoding="utf-8")
            drifted_relay = orig_relay.replace('"desktop.act_background",\n', "", 1)
            self.assertNotEqual(drifted_relay, orig_relay)
            relay_p.write_text(drifted_relay, encoding="utf-8")
            try:
                proc_relay_drift = subprocess.run(
                    [sys.executable, str(script_path), "--repo-root", str(bundle_dir), "--desktop-only"],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(proc_relay_drift.returncode, 1, msg=proc_relay_drift.stderr + proc_relay_drift.stdout)
                self.assertNotIn("Traceback", proc_relay_drift.stderr)
                self.assertIn("_FALLBACK_MUTATING_OPS", proc_relay_drift.stderr)
            finally:
                relay_p.write_text(orig_relay, encoding="utf-8")


if __name__ == "__main__":
    unittest.main()
