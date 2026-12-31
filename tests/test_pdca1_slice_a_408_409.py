#!/usr/bin/env python3
"""PDCA-1 Slice A verification tests for #408 (Wave 1A/1B Apple/CalVer CI gate registration)
and #409 (Python 3.15 standalone relay container + Wayland HUD CI stabilization).
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import importlib.util
import json
import os
import secrets
import shutil
import socket
import struct
import sys
import tempfile
import time
import unittest
import urllib.request
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))
if str(REPO_ROOT / "relay-server") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "relay-server"))
if str(REPO_ROOT / "desktop-agent") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "desktop-agent"))

from core.linear_jwt_scrubber import REDACTION, scrub_jwts_linear  # noqa: E402
from scripts.ci import check_single_approval_law, verify_desktop_bundle  # noqa: E402
import chaos_control_relay as relay  # noqa: E402
import ios_wireless_xpc_and_zeromac_ci_contract as ios_xpc  # noqa: E402


WAVE1AB_APPLE_CALVER_MODULES = (
    "core/version_resolver.py",
    "core/apple_tier1_client_contract.py",
    "core/ios_replaykit_and_guide_hud_guard.py",
    "desktop-agent/macos_host_parity_contract.py",
    "desktop-agent/ios_wireless_xpc_and_zeromac_ci_contract.py",
)


class TestIssue408AppleCalVerRegistrations(unittest.TestCase):
    def test_wave1ab_modules_registered_in_single_approval_and_bundle_gates(self) -> None:
        for mod in WAVE1AB_APPLE_CALVER_MODULES:
            self.assertTrue((REPO_ROOT / mod).is_file(), f"Missing module on disk: {mod}")
            self.assertIn(
                mod,
                check_single_approval_law.RUNTIME_PYTHON_FILES,
                f"Module missing from check_single_approval_law.RUNTIME_PYTHON_FILES: {mod}",
            )
            self.assertIn(
                mod,
                verify_desktop_bundle.REQUIRED_CORE_FILES,
                f"Module missing from verify_desktop_bundle.REQUIRED_CORE_FILES: {mod}",
            )

    def test_single_approval_law_audit_passes_cleanly(self) -> None:
        errs = check_single_approval_law.audit_single_approval_law(REPO_ROOT, desktop_only=False)
        self.assertEqual(errs, [], f"Single-approval law audit failed: {errs}")

    def test_tier2_wireless_tunnel_plan_includes_port_forward_argv(self) -> None:
        udid = "00008110-001234567890001E"
        plan = ios_xpc.build_tier2_wireless_tunnel_plan(
            host_platform="linux",
            device_udid=udid,
            tunnel_tool_name="go-ios",
            local_port=8107,
        )
        self.assertEqual(
            plan.tunnel_argv,
            ("ios", "runwda", f"--udid={udid}", "--bundleid=org.automatest.wda.runner"),
        )
        self.assertEqual(
            plan.port_forward_argv,
            ("ios", "forward", "8107", "8100", f"--udid={udid}"),
        )
        self.assertEqual(plan.wda_loopback_url, "http://127.0.0.1:8107")


class TestIssue409RelayStandaloneAndWaylandCI(unittest.TestCase):
    def test_standalone_jwt_scrubber_parity_and_linear_time(self) -> None:
        hdr = base64.urlsafe_b64encode(b'{"alg":"HS256","typ":"JWT"}').decode().rstrip("=")
        pay = base64.urlsafe_b64encode(b'{"sub":"user-123456"}').decode().rstrip("=")
        sig = base64.urlsafe_b64encode(b"0123456789abcdef").decode().rstrip("=")
        jwt3 = f"{hdr}.{pay}.{sig}"

        none_hdr = base64.urlsafe_b64encode(b'{"alg":"none","typ":"JWT"}').decode().rstrip("=")
        jwt2 = f"{none_hdr}.{pay}"

        samples = [
            f"Authorization: Bearer {jwt3} ok",
            f"tok={jwt3}=next",
            f"unsigned {jwt2} end",
            f"unsigned {jwt2}. end",
            "plain text without tokens",
            "eyJshort.abc.def",
            f"{jwt3}.{jwt3}",
        ]
        for sample in samples:
            self.assertEqual(
                relay._standalone_scrub_jwts_linear(sample),
                scrub_jwts_linear(sample),
                f"Standalone scrubber diverged on {sample!r}",
            )
        self.assertIn(REDACTION, relay._standalone_scrub_jwts_linear(jwt3))

        # Linear-time adversarial input check (GHSA-5m5q-5qj4-gx9h)
        adv = "eyJ" * 50_000
        t0 = time.monotonic()
        self.assertEqual(relay._standalone_scrub_jwts_linear(adv), adv)
        self.assertLess(time.monotonic() - t0, 1.0)

    def test_standalone_relay_import_without_core_directory(self) -> None:
        """Simulate relay-server/Dockerfile where /app/chaos_control_relay.py runs without core/."""
        with tempfile.TemporaryDirectory(prefix="cc_standalone_relay_") as td:
            app_dir = Path(td) / "app"
            app_dir.mkdir()
            dst = app_dir / "chaos_control_relay.py"
            shutil.copy2(REPO_ROOT / "relay-server" / "chaos_control_relay.py", dst)
            spec = importlib.util.spec_from_file_location("_standalone_relay_probe", dst)
            assert spec is not None and spec.loader is not None
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            self.assertIs(mod._scrub_jwts_linear, mod._standalone_scrub_jwts_linear)
            hdr = base64.urlsafe_b64encode(b'{"alg":"HS256","typ":"JWT"}').decode().rstrip("=")
            pay = base64.urlsafe_b64encode(b'{"sub":"container-test"}').decode().rstrip("=")
            sig = base64.urlsafe_b64encode(b"0123456789abcdef").decode().rstrip("=")
            self.assertTrue(mod._readiness_has_secret(f"{hdr}.{pay}.{sig}"))

    def test_wayland_hud_ci_job_hardened_against_xwayland_race(self) -> None:
        ci_text = (REPO_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
        self.assertIn("WLR_RENDERER=pixman", ci_text)
        self.assertIn("xwayland force", ci_text)
        self.assertIn("env -u LD_LIBRARY_PATH /usr/bin/python3", ci_text)
        self.assertIn("Tk HUD exited early", ci_text)

    def test_relay_dockerfile_targets_python_315_and_healthcheck(self) -> None:
        dockerfile = (REPO_ROOT / "relay-server" / "Dockerfile").read_text(encoding="utf-8")
        self.assertIn("FROM python:3.15-slim", dockerfile)
        self.assertIn("/healthz", dockerfile)
        self.assertIn("USER chaos", dockerfile)

    def test_live_loopback_named_devices_e2ee_and_reaper(self) -> None:
        """Real asyncio TCP/WebSocket E2E: phone + op13 connect, /health + /devices online, E2EE RPC, clean offline."""
        token = secrets.token_hex(24)

        async def _scenario() -> None:
            with tempfile.TemporaryDirectory(prefix="cc_409_relay_") as td:
                state = relay.RelayState(
                    token,
                    devices_state_path=Path(td) / "devices.json",
                )
                server = await asyncio.start_server(
                    lambda r, w: relay.handle_client(state, r, w),
                    "127.0.0.1",
                    0,
                )
                port = server.sockets[0].getsockname()[1]

                async def ws_connect(name: str, dev_id: str, platform: str):
                    reader, writer = await asyncio.open_connection("127.0.0.1", port)
                    key = base64.b64encode(os.urandom(16)).decode("ascii")
                    writer.write(
                        (
                            f"GET /ws?slot=mobile&nickname={name}&device_id={dev_id} HTTP/1.1\r\n"
                            f"Host: 127.0.0.1:{port}\r\n"
                            f"Upgrade: websocket\r\n"
                            f"Connection: Upgrade\r\n"
                            f"Sec-WebSocket-Key: {key}\r\n"
                            f"Sec-WebSocket-Version: 13\r\n\r\n"
                        ).encode("ascii")
                    )
                    await writer.drain()
                    hdrs = await reader.readuntil(b"\r\n\r\n")
                    self.assertIn(b"101 ", hdrs.split(b"\r\n", 1)[0])

                    async def send_json(obj: dict) -> None:
                        data = json.dumps(obj).encode("utf-8")
                        mask = os.urandom(4)
                        frame = bytearray([0x81])
                        n = len(data)
                        if n < 126:
                            frame.append(0x80 | n)
                        elif n < 65536:
                            frame.append(0x80 | 126)
                            frame.extend(struct.pack("!H", n))
                        else:
                            frame.append(0x80 | 127)
                            frame.extend(struct.pack("!Q", n))
                        frame.extend(mask)
                        frame.extend(b ^ mask[i % 4] for i, b in enumerate(data))
                        writer.write(bytes(frame))
                        await writer.drain()

                    async def recv_json() -> dict:
                        _, b1 = await asyncio.wait_for(reader.readexactly(2), timeout=5.0)
                        ln = b1 & 0x7F
                        if ln == 126:
                            ln = struct.unpack("!H", await reader.readexactly(2))[0]
                        elif ln == 127:
                            ln = struct.unpack("!Q", await reader.readexactly(8))[0]
                        return json.loads((await reader.readexactly(ln)).decode("utf-8"))

                    chal = await recv_json()
                    self.assertEqual(chal.get("type"), "challenge")
                    sig = hmac.new(token.encode("utf-8"), chal["nonce"].encode("utf-8"), hashlib.sha256).hexdigest()
                    await send_json(
                        {
                            "type": "auth",
                            "hmac": sig,
                            "slot": "mobile",
                            "nickname": name,
                            "device_id": dev_id,
                            "platform": platform,
                        }
                    )
                    ack = await recv_json()
                    self.assertEqual(ack.get("type"), "authed")
                    return reader, writer, send_json, recv_json

                loop = asyncio.get_running_loop()
                w1 = w2 = None
                try:
                    _, w1, _, _ = await ws_connect("phone", "dev-phone-s26u", "android")
                    _, w2, s2, rx2 = await ws_connect("op13", "dev-op13-cph2649", "android")

                    def _get(path: str, auth: bool = True) -> dict:
                        headers = {"Authorization": f"Bearer {token}"} if auth else {}
                        req = urllib.request.Request(f"http://127.0.0.1:{port}{path}", headers=headers)
                        with urllib.request.urlopen(req, timeout=5) as resp:
                            return json.loads(resp.read().decode("utf-8"))

                    hz = await loop.run_in_executor(None, _get, "/healthz", False)
                    self.assertEqual(hz.get("status"), "ok")
                    self.assertEqual(hz.get("mobile_count"), 2)
                    health = await loop.run_in_executor(None, _get, "/health", True)
                    self.assertTrue(health.get("ok"))
                    self.assertEqual(health.get("mobile_count"), 2)
                    devs = await loop.run_in_executor(None, _get, "/devices", True)
                    self.assertTrue(devs.get("ok"))
                    by_nick = {d.get("nickname"): d for d in (devs.get("named_devices") or [])}
                    self.assertTrue(by_nick["phone"]["online"])
                    self.assertTrue(by_nick["op13"]["online"])

                    async def _op13_responder() -> None:
                        while True:
                            msg = await rx2()
                            if msg.get("type") == "rpc" and msg.get("id"):
                                await s2(
                                    {
                                        "type": "rpc_result",
                                        "id": msg["id"],
                                        "result": {"ok": True, "ciphertext_echo": "e2ee-verified"},
                                    }
                                )
                                return

                    t_resp = asyncio.create_task(_op13_responder())

                    def _post_rpc() -> dict:
                        body = json.dumps(
                            {
                                "target_nickname": "op13",
                                "cmd": "ping",
                                "chaos_envelope_v3": True,
                                "ciphertext_b64": base64.b64encode(b"opaque-ciphertext").decode("ascii"),
                                "nonce_b64": base64.b64encode(b"123456789012").decode("ascii"),
                            }
                        ).encode("utf-8")
                        req = urllib.request.Request(
                            f"http://127.0.0.1:{port}/rpc",
                            data=body,
                            headers={
                                "Authorization": f"Bearer {token}",
                                "Content-Type": "application/json",
                            },
                            method="POST",
                        )
                        with urllib.request.urlopen(req, timeout=5) as resp:
                            return json.loads(resp.read().decode("utf-8"))

                    rpc_res = await loop.run_in_executor(None, _post_rpc)
                    await t_resp
                    self.assertTrue(rpc_res.get("ok"))
                    self.assertEqual(rpc_res.get("ciphertext_echo"), "e2ee-verified")

                    w1.close()
                    await w1.wait_closed()
                    w2.close()
                    await w2.wait_closed()
                    deadline = time.monotonic() + 5.0
                    devs_after: dict = {}
                    while time.monotonic() < deadline:
                        devs_after = await loop.run_in_executor(None, _get, "/devices", True)
                        if devs_after.get("mobile_count") == 0:
                            break
                    self.assertEqual(devs_after.get("mobile_count"), 0)
                    for info in (devs_after.get("named_devices") or []):
                        self.assertFalse(info.get("online"), f"Expected offline after disconnect: {info}")
                finally:
                    for w in (w1, w2):
                        if w is not None and not w.is_closing():
                            w.close()
                    await relay._shutdown_relay_state(state)
                    server.close()
                    await server.wait_closed()

        asyncio.run(_scenario())


if __name__ == "__main__":
    unittest.main()
