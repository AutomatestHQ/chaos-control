#!/usr/bin/env python3
"""PDCA-1 Slice A verification tests for #408 (Wave 1A/1B Apple/CalVer CI gate registration)
and #409 (Python 3.15 standalone relay container + Wayland HUD CI stabilization).
"""

from __future__ import annotations

import asyncio
import base64
import contextlib
import hashlib
import hmac
import json
import os
import secrets
import shutil
import struct
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.request
from pathlib import Path
from unittest import mock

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


def _der_encode_int(val: int) -> bytes:
    raw = val.to_bytes((val.bit_length() + 7) // 8 or 1, "big")
    if raw[0] & 0x80:
        raw = b"\x00" + raw
    return b"\x02" + bytes([len(raw)]) + raw


def _make_p256_keypair() -> tuple[int, bytes, str]:
    while True:
        d = secrets.randbelow(relay._P256_N - 1) + 1
        pt = relay._p256_scalar_mul(d, (relay._P256_GX, relay._P256_GY))
        if pt is not None:
            spki_der = relay._P256_SPKI_PREFIX + b"\x04" + pt[0].to_bytes(32, "big") + pt[1].to_bytes(32, "big")
            return d, spki_der, base64.b64encode(spki_der).decode("ascii")


def _p256_sign(priv_d: int, msg: bytes) -> bytes:
    z = int.from_bytes(hashlib.sha256(msg).digest(), "big")
    while True:
        k = secrets.randbelow(relay._P256_N - 1) + 1
        r_pt = relay._p256_scalar_mul(k, (relay._P256_GX, relay._P256_GY))
        if r_pt is None:
            continue
        r = r_pt[0] % relay._P256_N
        if r == 0:
            continue
        s = (pow(k, -1, relay._P256_N) * (z + r * priv_d)) % relay._P256_N
        if s == 0:
            continue
        if s > relay._P256_N // 2:
            s = relay._P256_N - s
        body = _der_encode_int(r) + _der_encode_int(s)
        return b"\x30" + bytes([len(body)]) + body


def _make_signed_v3_envelope(
    priv_d: int,
    spki_der: bytes,
    *,
    target_nickname: str,
    now_ms: int,
    ciphertext: bytes,
) -> dict[str, object]:
    iv = secrets.token_bytes(12)
    tag = secrets.token_bytes(16)
    nonce_b64 = base64.b64encode(secrets.token_bytes(16)).decode("ascii")
    s_sha = hashlib.sha256(b"readonly-ping-step").hexdigest()
    owner_hash = hashlib.sha256(spki_der).hexdigest()
    aad = relay._build_canonical_aad_v3_stdlib(
        v=3,
        alg=relay._ENVELOPE_ALG,
        kid=owner_hash,
        owner_hash=owner_hash,
        session_id="sess-409",
        task_id="task-409",
        target_nickname=target_nickname,
        target_slot="mobile",
        target_device_spki_sha256="2" * 64,
        batch_preauthorized=False,
        steps_sha256=s_sha,
        issued_at_ms=now_ms,
        expires_at_ms=now_ms + 60_000,
        seq=1,
        nonce_b64=nonce_b64,
        phase="INVESTIGATE",
        campaign_lease=None,
    )
    transcript = relay._build_sig_transcript(relay._SIG_DOMAIN_PREFIX_V3, aad, iv, ciphertext, tag)
    sig_der = _p256_sign(priv_d, transcript)
    return {
        "v": 3,
        "version": "3.0",
        "alg": relay._ENVELOPE_ALG,
        "kid": owner_hash,
        "owner_hash": owner_hash,
        "session_id": "sess-409",
        "task_id": "task-409",
        "target_nickname": target_nickname,
        "target_slot": "mobile",
        "target_device_spki_sha256": "2" * 64,
        "batch_preauthorized": False,
        "steps_sha256": s_sha,
        "issued_at_ms": now_ms,
        "expires_at_ms": now_ms + 60_000,
        "seq": 1,
        "nonce_b64": nonce_b64,
        "phase": "INVESTIGATE",
        "aad_b64": base64.b64encode(aad).decode("ascii"),
        "iv_b64": base64.b64encode(iv).decode("ascii"),
        "ciphertext_b64": base64.b64encode(ciphertext).decode("ascii"),
        "tag_b64": base64.b64encode(tag).decode("ascii"),
        "sig_b64": base64.b64encode(sig_der).decode("ascii"),
    }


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
            f"tok={jwt3}=ok",
            f"{jwt3}={jwt3}",
            f"{jwt3}==ok",
            f"bad={hdr}===.{pay}.{sig}",
            f"eyJabc={jwt2}",
            f"unsigned {jwt2}=ok",
            f"unsigned {jwt2}={jwt3}",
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

        # Linear-time adversarial input checks (GHSA-5m5q-5qj4-gx9h)
        for adv in ("eyJ" * 50_000, ("eyJ=" * 32_000) + ".aaaaaaaaaa.bbbbbbbbbb"):
            t0 = time.monotonic()
            out_standalone = relay._standalone_scrub_jwts_linear(adv)
            elapsed = time.monotonic() - t0
            self.assertEqual(out_standalone, scrub_jwts_linear(adv))
            self.assertLess(elapsed, 1.0)

    def test_standalone_relay_import_without_core_or_security_on_sys_path(self) -> None:
        """Run isolated python -I subprocess simulating relay-server/Dockerfile without core/ or security/."""
        with tempfile.TemporaryDirectory(prefix="cc_standalone_relay_") as td:
            app_dir = Path(td) / "app"
            app_dir.mkdir()
            dst = app_dir / "chaos_control_relay.py"
            shutil.copy2(REPO_ROOT / "relay-server" / "chaos_control_relay.py", dst)
            probe = (
                "import base64, importlib.util, sys\n"
                "spec = importlib.util.spec_from_file_location('standalone_relay', sys.argv[1])\n"
                "mod = importlib.util.module_from_spec(spec)\n"
                "spec.loader.exec_module(mod)\n"
                "assert mod._campaign_runner is None and mod._chaos_crypto is None\n"
                "assert mod._scrub_jwts_linear is mod._standalone_scrub_jwts_linear\n"
                "hdr = base64.urlsafe_b64encode(b'{\"alg\":\"HS256\",\"typ\":\"JWT\"}').decode().rstrip('=')\n"
                "pay = base64.urlsafe_b64encode(b'{\"sub\":\"container-test\"}').decode().rstrip('=')\n"
                "sig = base64.urlsafe_b64encode(b'0123456789abcdef').decode().rstrip('=')\n"
                "assert mod._readiness_has_secret(f'{hdr}.{pay}.{sig}')\n"
                "print('STANDALONE_OK')\n"
            )
            env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
            res = subprocess.run(
                [sys.executable, "-I", "-c", probe, str(dst)],
                cwd=str(app_dir),
                env=env,
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
            self.assertEqual(res.returncode, 0, f"Isolated standalone relay failed: {res.stderr}")
            self.assertIn("STANDALONE_OK", res.stdout)

    def test_wayland_hud_ci_job_hardened_against_xwayland_race(self) -> None:
        ci_text = (REPO_ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
        self.assertIn("WLR_RENDERER=pixman", ci_text)
        self.assertIn("xwayland force", ci_text)
        self.assertIn('test "$headless_ready" -eq 1', ci_text)
        self.assertIn('test "$xwayland_ready" -eq 1', ci_text)
        self.assertIn("timeout 5 env -u LD_LIBRARY_PATH", ci_text)
        self.assertIn("Tk HUD exited early", ci_text)
        self.assertIn('wait "$sway_pid"', ci_text)

    def test_relay_dockerfile_targets_python_315_and_healthcheck(self) -> None:
        dockerfile = (REPO_ROOT / "relay-server" / "Dockerfile").read_text(encoding="utf-8")
        self.assertIn("FROM python:3.15-slim", dockerfile)
        self.assertIn("/healthz", dockerfile)
        self.assertIn("USER chaos", dockerfile)

    def test_live_loopback_named_devices_e2ee_v3_and_reaper(self) -> None:
        """Real asyncio TCP/WebSocket E2E: phone + op13 connect, signed ChaosEnvelope v3 pre-admission, clean offline."""
        token = secrets.token_hex(24)
        priv_d, spki_der, spki_b64 = _make_p256_keypair()

        async def _scenario() -> None:
            now_ms = int(time.time() * 1000)
            env_v3 = _make_signed_v3_envelope(
                priv_d,
                spki_der,
                target_nickname="op13",
                now_ms=now_ms,
                ciphertext=b"sealed-e2ee-v3-payload-409",
            )
            self.assertTrue(relay.is_chaos_envelope_v3(env_v3))
            expected_ct_b64 = env_v3["ciphertext_b64"]
            expected_steps_sha = env_v3["steps_sha256"]

            with tempfile.TemporaryDirectory(prefix="cc_409_relay_") as td, mock.patch.dict(
                os.environ,
                {
                    "OWNER_ECDSA_SPKI_B64": spki_b64,
                    "CHAOS_REQUIRE_E2EE_V2": "1",
                },
                clear=False,
            ):
                state = relay.RelayState(
                    token,
                    devices_state_path=Path(td) / "devices.json",
                    clock_ms=lambda: now_ms,
                )
                server = await asyncio.start_server(
                    lambda r, w: relay.handle_client(state, r, w),
                    "127.0.0.1",
                    0,
                )
                port = server.sockets[0].getsockname()[1]

                async def ws_connect(name: str, dev_id: str, platform: str):
                    reader, writer = await asyncio.wait_for(
                        asyncio.open_connection("127.0.0.1", port),
                        timeout=5.0,
                    )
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
                    hdrs = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=5.0)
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
                            ln = struct.unpack("!H", await asyncio.wait_for(reader.readexactly(2), timeout=5.0))[0]
                        elif ln == 127:
                            ln = struct.unpack("!Q", await asyncio.wait_for(reader.readexactly(8), timeout=5.0))[0]
                        raw = await asyncio.wait_for(reader.readexactly(ln), timeout=5.0)
                        return json.loads(raw.decode("utf-8"))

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
                t_resp: asyncio.Task[None] | None = None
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
                    self.assertTrue(health.get("blind_pre_admission_enabled"))
                    devs = await loop.run_in_executor(None, _get, "/devices", True)
                    self.assertTrue(devs.get("ok"))
                    by_nick = {d.get("nickname"): d for d in (devs.get("named_devices") or [])}
                    self.assertTrue(by_nick["phone"]["online"])
                    self.assertTrue(by_nick["op13"]["online"])

                    async def _op13_responder() -> None:
                        while True:
                            msg = await rx2()
                            if msg.get("type") == "rpc" and msg.get("id"):
                                forwarded_env = msg.get("payload")
                                self.assertIsInstance(forwarded_env, dict)
                                self.assertNotIn("cmd", forwarded_env)
                                self.assertTrue(relay.is_chaos_envelope_v3(forwarded_env))
                                self.assertEqual(forwarded_env.get("ciphertext_b64"), expected_ct_b64)
                                self.assertEqual(forwarded_env.get("steps_sha256"), expected_steps_sha)
                                await s2(
                                    {
                                        "type": "rpc_result",
                                        "id": msg["id"],
                                        "result": {
                                            "ok": True,
                                            "echoed_ciphertext_b64": forwarded_env["ciphertext_b64"],
                                        },
                                    }
                                )
                                return

                    t_resp = asyncio.create_task(_op13_responder())

                    def _post_rpc() -> dict:
                        body = json.dumps(
                            {
                                "target_nickname": "op13",
                                "chaos_envelope_v3": env_v3,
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
                    await asyncio.wait_for(t_resp, timeout=5.0)
                    self.assertTrue(rpc_res.get("ok"))
                    self.assertEqual(rpc_res.get("echoed_ciphertext_b64"), expected_ct_b64)

                    w1.close()
                    await w1.wait_closed()
                    w2.close()
                    await w2.wait_closed()
                    deadline = loop.time() + 5.0
                    devs_after: dict = {}
                    while loop.time() < deadline:
                        devs_after = await loop.run_in_executor(None, _get, "/devices", True)
                        if devs_after.get("mobile_count") == 0:
                            break
                        ev = asyncio.Event()
                        loop.call_later(0.02, ev.set)
                        await ev.wait()
                    self.assertEqual(devs_after.get("mobile_count"), 0)
                    after_by_nick = {d.get("nickname"): d for d in (devs_after.get("named_devices") or [])}
                    self.assertTrue({"phone", "op13"}.issubset(after_by_nick.keys()))
                    for nick in ("phone", "op13"):
                        self.assertFalse(after_by_nick[nick].get("online"), f"Expected {nick} offline")
                finally:
                    if t_resp is not None and not t_resp.done():
                        t_resp.cancel()
                        with contextlib.suppress(asyncio.CancelledError, Exception):
                            await t_resp
                    for w in (w1, w2):
                        if w is not None:
                            if not w.is_closing():
                                w.close()
                            with contextlib.suppress(OSError, Exception):
                                await w.wait_closed()
                    await relay._shutdown_relay_state(state)
                    server.close()
                    await server.wait_closed()

        asyncio.run(_scenario())


if __name__ == "__main__":
    unittest.main()
