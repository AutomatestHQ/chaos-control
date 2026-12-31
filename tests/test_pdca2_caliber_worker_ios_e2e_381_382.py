#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Real cross-platform E2E tests for PDCA-2 (#381, #382, #293, #290):
1. #381 Caliber v2.1 Desktop Companion & Android/iOS UI Physics Parity:
   - WCAG 2.2 SC 1.4.11 interactive border contrast >= 3.0:1 across dark (#64748B) & light (#526378).
   - Explicit 48dp/48pt/48px '✕' close buttons on every overlay/modal across Android, iOS, Desktop.
   - Collapsed-by-default read-only 'Advanced ▸' sealed fields across Android, iOS, Desktop.
   - Zero ChaosTerminal launcher button or embedded shell UI inside Chaos Control surfaces.
   - LiveScreenMirrorActivity PR #387 NO-FLAG_SECURE + two-finger pan + focal pinch zoom intact.
   - Zero #005596 across README / assets SVGs and Zero-CLS lockups.
2. #382 Cloudflare Worker Edge Relay Parity & Multi-Mobile Live Failover E2E:
   - Real local Python chaos_control_relay.py + real Cloudflare Worker (Node ESM WebCrypto)
     with the SAME two ECDSA-P256 mobile identities ('phone' & 'op13') and real Python-sealed
     ChaosEnvelope v3 verifying identical /devices schema, /goal 403 LEGACY_GOAL_DISABLED,
     /rpc 409 AMBIGUOUS_DEVICE_TARGET, cross-runtime ECDSA-P256 verification + tamper rejection,
     and failover disconnect/reconnect with zero cross-device lease or nickname corruption.
3. #293 iOS Simulator Contract workflow & pure-Swift ChaosBroadcastUploadExt / ChaosLiveActivityExt.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import http.client
import importlib.util
import json
import os
import secrets
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
for _p in (REPO_ROOT, REPO_ROOT / "desktop-agent", REPO_ROOT / "relay-server"):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import caliber_desktop_kit as caliber_kit  # noqa: E402
import desktop_companion_ui as companion_ui  # noqa: E402
from security import chaos_crypto as cc  # noqa: E402


def _load_mod(name: str, rel_path: str) -> Any:
    spec = importlib.util.spec_from_file_location(name, REPO_ROOT / rel_path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


_RELAY_MOD = _load_mod("pdca2_382_relay", "relay-server/chaos_control_relay.py")


def _http_json(
    port: int,
    method: str,
    path: str,
    *,
    bearer: str = "",
    body: dict[str, Any] | None = None,
) -> tuple[int, dict[str, Any]]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5.0)
    try:
        headers: dict[str, str] = {"Accept": "application/json"}
        if bearer:
            headers["Authorization"] = f"Bearer {bearer}"
        raw = b""
        if body is not None:
            headers["Content-Type"] = "application/json"
            raw = json.dumps(body).encode("utf-8")
        conn.request(method, path, body=raw if body is not None else None, headers=headers)
        resp = conn.getresponse()
        data = json.loads(resp.read().decode("utf-8"))
        return resp.status, data
    finally:
        conn.close()


class _WsClient:
    def __init__(self, sock: socket.socket, initial: bytes = b"") -> None:
        self.sock = sock
        self.buf = bytearray(initial)
        self.closed = False

    def close(self) -> None:
        if not self.closed:
            self.closed = True
            self.sock.close()

    def _recv_exact(self, n: int) -> bytes:
        while len(self.buf) < n:
            chunk = self.sock.recv(max(4096, n - len(self.buf)))
            if not chunk:
                raise EOFError("WS EOF")
            self.buf.extend(chunk)
        out = bytes(self.buf[:n])
        del self.buf[:n]
        return out

    def send_json(self, doc: dict[str, Any]) -> None:
        payload = json.dumps(doc).encode("utf-8")
        mask = secrets.token_bytes(4)
        n = len(payload)
        hdr = bytearray([0x81])
        if n < 126:
            hdr.append(0x80 | n)
        elif n < 65536:
            hdr.append(0x80 | 126)
            hdr.extend(struct.pack("!H", n))
        else:
            hdr.append(0x80 | 127)
            hdr.extend(struct.pack("!Q", n))
        hdr.extend(mask)
        masked = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
        self.sock.sendall(bytes(hdr) + masked)

    def recv_json(self, timeout: float = 5.0) -> dict[str, Any]:
        self.sock.settimeout(timeout)
        while True:
            b1, b2 = self._recv_exact(2)
            opcode = b1 & 0x0F
            masked = bool(b2 & 0x80)
            length = b2 & 0x7F
            if length == 126:
                length = struct.unpack("!H", self._recv_exact(2))[0]
            elif length == 127:
                length = struct.unpack("!Q", self._recv_exact(8))[0]
            mask_key = self._recv_exact(4) if masked else b""
            payload = self._recv_exact(length) if length else b""
            if masked:
                payload = bytes(b ^ mask_key[i % 4] for i, b in enumerate(payload))
            if opcode == 0x9:
                mask = secrets.token_bytes(4)
                pong = bytearray([0x8A, 0x80 | len(payload)]) + mask + bytes(
                    b ^ mask[i % 4] for i, b in enumerate(payload)
                )
                self.sock.sendall(bytes(pong))
                continue
            if opcode == 0x8:
                raise EOFError("WS close")
            if opcode == 0x1:
                return json.loads(payload.decode("utf-8"))


def _connect_mobile_ws(
    port: int,
    relay_secret: str,
    *,
    nickname: str,
    device_id: str,
    subslot_device_id: str,
    device_spki_b64: str,
    device_priv_pem: str,
) -> _WsClient:
    sock = socket.create_connection(("127.0.0.1", port), timeout=5.0)
    ws_key = base64.b64encode(secrets.token_bytes(16)).decode("ascii")
    path = f"/ws?slot=mobile&nickname={nickname}&platform=android&subslot_device_id={subslot_device_id}"
    req = (
        f"GET {path} HTTP/1.1\r\n"
        f"Host: 127.0.0.1:{port}\r\n"
        "Upgrade: websocket\r\n"
        "Connection: Upgrade\r\n"
        f"Sec-WebSocket-Key: {ws_key}\r\n"
        "Sec-WebSocket-Version: 13\r\n\r\n"
    ).encode("utf-8")
    sock.sendall(req)
    resp = b""
    while b"\r\n\r\n" not in resp:
        chunk = sock.recv(4096)
        if not chunk:
            raise RuntimeError("WS handshake EOF")
        resp += chunk
    hdr, leftover = resp.split(b"\r\n\r\n", 1)
    assert b"101" in hdr.split(b"\r\n", 1)[0], hdr.decode("latin1", "replace")
    ws = _WsClient(sock, leftover)
    chal = ws.recv_json()
    assert chal.get("type") == "challenge", chal
    nonce = str(chal["nonce"])
    auth_hmac = hmac.new(relay_secret.encode("utf-8"), nonce.encode("utf-8"), hashlib.sha256).hexdigest()
    spki_sha256 = hashlib.sha256(base64.b64decode(device_spki_b64)).hexdigest()
    pop_transcript = f"chaos-ws-peer-pop/v1\n{nonce}\nmobile\n{device_id}\n{spki_sha256}".encode("utf-8")
    pop_sig = cc.ecdsa_p256_sign(device_priv_pem, pop_transcript)
    ws.send_json(
        {
            "type": "auth",
            "hmac": auth_hmac,
            "slot": "mobile",
            "device_id": device_id,
            "nickname": nickname,
            "subslot_device_id": subslot_device_id,
            "platform": "android",
            "spki_sha256": spki_sha256,
            "peer_spki_b64": device_spki_b64,
            "peer_pop_sig_b64": base64.b64encode(pop_sig).decode("ascii"),
        }
    )
    ack = ws.recv_json()
    assert ack.get("type") == "authed", ack
    return ws


class TestPdca2CaliberWorkerIosE2E(unittest.TestCase):
    def test_01_caliber_v21_cross_platform_physics_contrast_close_and_boundary(self) -> None:
        # 1. WCAG 2.2 SC 1.4.11 >= 3.0:1 across both dark and light surface tiers
        dark_ratios = caliber_kit.assert_sc1411_border_contrast("dark")
        light_ratios = caliber_kit.assert_sc1411_border_contrast("light")
        for ratios in (dark_ratios, light_ratios):
            for k, val in ratios.items():
                self.assertGreaterEqual(val, 3.0, f"{k} border contrast {val}")

        # 2. Live Desktop Companion HTTP render checks
        srv = companion_ui.DesktopCompanionServer(host="127.0.0.1", port=0)
        port = srv.start()
        self.addCleanup(srv.stop)
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5.0)
        try:
            conn.request("GET", "/", headers={"Host": f"127.0.0.1:{port}"})
            html = conn.getresponse().read().decode("utf-8")
            conn.request("GET", "/app.css", headers={"Host": f"127.0.0.1:{port}"})
            css = conn.getresponse().read().decode("utf-8")
            conn.request("GET", "/app.js", headers={"Host": f"127.0.0.1:{port}"})
            js = conn.getresponse().read().decode("utf-8")
        finally:
            conn.close()

        # Collapsed-by-default Advanced disclosure with sealed read-only fields
        self.assertIn('<details id="advanced-disclosure" class="disclosure-panel">', html)
        self.assertNotIn('<details id="advanced-disclosure" class="disclosure-panel" open', html)
        self.assertIn("Advanced ▸", html)
        self.assertIn("readonly", html)

        # Explicit 48px '✕' close buttons on toast banner & diagnostics modal sheet
        self.assertIn('id="auth-banner-close"', html)
        self.assertIn('id="diagnostics-modal-close"', html)
        self.assertIn(">✕</button>", html)
        self.assertIn("min-width: 48px;", css)
        self.assertIn("min-height: 48px;", css)

        # Neutral status pill with 6px semantic dot + reduced-motion 0ms fallback
        self.assertIn("width: 6px;", css)
        self.assertIn("height: 6px;", css)
        self.assertIn("@media (prefers-reduced-motion: reduce)", css)
        self.assertIn("transition-duration: 0ms !important;", css)

        # Zero ChaosTerminal launcher button or embedded shell UI
        for label, body in (("html", html), ("css", css), ("js", js)):
            for forbidden in ("Open Chaos Terminal", "Open ChaosTerminal", "chaosterm://"):
                self.assertNotIn(forbidden, body, f"{label} leaked {forbidden}")

        # Real headless Chrome computed-style proof: #diagnostics-modal & #auth-banner start
        # display:none (`.hidden` wins CSS cascade), open to flex, and close back to display:none on '✕' click!
        chrome_bin = shutil.which("google-chrome") or shutil.which("chromium")
        if chrome_bin:
            with tempfile.TemporaryDirectory(prefix="cc-dom-caliber-") as dom_td:
                harness = Path(dom_td) / "companion_dom_check.html"
                injected = html.replace(
                    '<link rel="stylesheet" href="/app.css">',
                    f"<style>{css}</style>",
                ).replace(
                    '<script src="/app.js" defer></script>',
                    f"""<script>{js}</script><script>
window.addEventListener('DOMContentLoaded', () => {{
  const modal = document.getElementById('diagnostics-modal');
  const openBtn = document.getElementById('open-diagnostics-sheet-btn');
  const closeBtn = document.getElementById('diagnostics-modal-close');
  const initDisplay = getComputedStyle(modal).display;
  openBtn.click();
  const openDisplay = getComputedStyle(modal).display;
  const closeRect = closeBtn.getBoundingClientRect();
  closeBtn.click();
  const closedDisplay = getComputedStyle(modal).display;
  document.title = JSON.stringify({{
    initDisplay,
    openDisplay,
    closedDisplay,
    closeW: Math.round(closeRect.width),
    closeH: Math.round(closeRect.height),
    advOpen: document.getElementById('advanced-disclosure').open
  }});
}});
</script>""",
                )
                harness.write_text(injected, encoding="utf-8")
                c_run = subprocess.run(
                    [
                        chrome_bin,
                        "--headless=new",
                        "--no-sandbox",
                        "--disable-dev-shm-usage",
                        "--disable-gpu",
                        "--dump-dom",
                        f"file://{harness}",
                    ],
                    capture_output=True,
                    text=True,
                    timeout=45,
                    check=False,
                )
                self.assertEqual(c_run.returncode, 0, c_run.stderr)
                self.assertIn('"initDisplay":"none"', c_run.stdout)
                self.assertIn('"openDisplay":"flex"', c_run.stdout)
                self.assertIn('"closedDisplay":"none"', c_run.stdout)
                self.assertIn('"closeW":48', c_run.stdout)
                self.assertIn('"closeH":48', c_run.stdout)
                self.assertIn('"advOpen":false', c_run.stdout)

        # 3. Android LiveScreenMirrorActivity preserves #387 NO-FLAG_SECURE + pan/zoom AND adds 48dp '✕' close on dialog
        mirror_src = (
            REPO_ROOT / "android-app/src/main/java/org/automatest/chaoscontrol/LiveScreenMirrorActivity.java"
        ).read_text(encoding="utf-8")
        self.assertNotIn("WindowManager.LayoutParams.FLAG_SECURE", mirror_src)
        self.assertIn("MirrorViewportMath.mapContainerPointToNormalized(", mirror_src)
        self.assertIn('closeBtn.setText("✕");', mirror_src)
        self.assertIn('closeBtn.setContentDescription("Close dialog");', mirror_src)
        self.assertIn("CaliberMotionSpec.ANDROID_FITTS_MIN_DP", mirror_src)

        # 4. iOS ChaosControlApp removes ChaosTerminal launcher button, adds 48pt '✕' close + collapsed Advanced ▸
        ios_app_src = (REPO_ROOT / "ios-app/Sources/ChaosControlApp/ChaosControlApp.swift").read_text(encoding="utf-8")
        self.assertNotIn("Open Chaos Terminal", ios_app_src)
        self.assertNotIn("openURL", ios_app_src)
        self.assertIn('Text("✕")', ios_app_src)
        self.assertIn("Advanced ▸", ios_app_src)
        self.assertIn("@State private var advancedExpanded: Bool = false", ios_app_src)
        self.assertIn(".frame(width: 6, height: 6)", ios_app_src)
        self.assertIn("CaliberTokens.resolve(dark: isDark)", ios_app_src)

        # 5. Zero #005596 across README and brand SVGs + Zero-CLS dual-theme lockup dimensions
        readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
        forbidden_sapphire = "0055" + "96"
        self.assertNotIn(forbidden_sapphire, readme.upper())
        self.assertIn('width="323" height="72"', readme)
        for svg_path in sorted((REPO_ROOT / "assets").rglob("*.svg")):
            self.assertNotIn(forbidden_sapphire, svg_path.read_text(encoding="utf-8").upper(), str(svg_path))

    def test_02_cross_runtime_python_relay_and_cloudflare_worker_multimobile_failover_e2e(self) -> None:
        node_exe = shutil.which("node")
        self.assertIsNotNone(node_exe, "node is required for cross-runtime Cloudflare Worker parity E2E")

        with tempfile.TemporaryDirectory(prefix="cc-pdca2-382-") as td:
            td_path = Path(td)
            secrets_dir = td_path / "secrets"
            vault = cc.generate_owner_vault(secrets_dir, owner_identifier="owner@example.com")
            owner_spki_b64 = str(vault["owner_pub_spki_b64"])
            owner_hash = str(vault["owner_hash"])

            phone_priv, phone_spki_der = cc.generate_p256_keypair()
            op13_priv, op13_spki_der = cc.generate_p256_keypair()
            phone_spki_b64 = base64.b64encode(phone_spki_der).decode("ascii")
            op13_spki_b64 = base64.b64encode(op13_spki_der).decode("ascii")
            phone_spki_sha = cc.spki_sha256_hex(phone_spki_der)
            op13_spki_sha = cc.spki_sha256_hex(op13_spki_der)

            relay_secret = secrets.token_hex(24)
            test_calver = "4.20261230.19"
            test_sha = "229bdba1b708b8ea8e5cd8ab3f2197c25e104592"

            # Seal real ChaosEnvelope v3 packets in Python for both phone and op13!
            phone_env = cc.seal_task_envelope_v3(
                {"cmd": "ping", "target": "phone"},
                vault,
                target_nickname="phone",
                target_slot="mobile",
                target_device_spki_sha256=phone_spki_sha,
                batch_preauthorized=True,
                steps_sha256_override=hashlib.sha256(b"phone-steps").hexdigest(),
                task_id="task-phone-e2e",
                seq=1,
            )
            op13_env = cc.seal_task_envelope_v3(
                {"cmd": "ping", "target": "op13"},
                vault,
                target_nickname="op13",
                target_slot="mobile",
                target_device_spki_sha256=op13_spki_sha,
                batch_preauthorized=True,
                steps_sha256_override=hashlib.sha256(b"op13-steps").hexdigest(),
                task_id="task-op13-e2e",
                seq=2,
            )
            amb_env = cc.seal_task_envelope_v3(
                {"cmd": "ping"},
                vault,
                target_nickname="mobile",
                target_slot="mobile",
                target_device_spki_sha256=phone_spki_sha,
                batch_preauthorized=True,
                steps_sha256_override=hashlib.sha256(b"amb-steps").hexdigest(),
                task_id="task-amb-e2e",
                seq=3,
            )

            # Start real local Python chaos_control_relay.py server
            orig_ver = _RELAY_MOD.RELAY_VERSION
            orig_sha = _RELAY_MOD.RELAY_COMMIT_SHA
            orig_env = {
                k: os.environ.get(k)
                for k in ("OWNER_ECDSA_SPKI_B64", "CHAOS_EXPECTED_OWNER_HASH", "CHAOS_ALLOW_LEGACY_GOAL")
            }
            ready = threading.Event()
            srv_info: dict[str, Any] = {}

            def _run_relay() -> None:
                async def _main() -> None:
                    loop = asyncio.get_running_loop()
                    stop_ev = asyncio.Event()
                    srv_info["loop"] = loop
                    srv_info["stop_ev"] = stop_ev
                    state = _RELAY_MOD.RelayState(
                        relay_secret,
                        devices_state_path=td_path / "devices.json",
                        access_audit_path=td_path / "audit.jsonl",
                    )
                    srv = await asyncio.start_server(
                        lambda r, w: _RELAY_MOD.handle_client(state, r, w),
                        host="127.0.0.1",
                        port=0,
                    )
                    srv_info["port"] = srv.sockets[0].getsockname()[1]
                    ready.set()
                    await stop_ev.wait()
                    srv.close()
                    await srv.wait_closed()

                asyncio.run(_main())

            phone_ws: _WsClient | None = None
            op13_ws: _WsClient | None = None
            try:
                _RELAY_MOD.RELAY_VERSION = test_calver
                _RELAY_MOD.RELAY_COMMIT_SHA = test_sha
                os.environ["OWNER_ECDSA_SPKI_B64"] = owner_spki_b64
                os.environ["CHAOS_EXPECTED_OWNER_HASH"] = owner_hash
                os.environ.pop("CHAOS_ALLOW_LEGACY_GOAL", None)

                t = threading.Thread(target=_run_relay, daemon=True)
                t.start()
                self.assertTrue(ready.wait(5.0), "Python relay did not start")
                rport = int(srv_info["port"])

                # Connect two real ECDSA-P256 mobile WS clients: phone and op13
                phone_ws = _connect_mobile_ws(
                    rport,
                    relay_secret,
                    nickname="phone",
                    device_id="dev-phone-e2e",
                    subslot_device_id="sub-phone-e2e",
                    device_spki_b64=phone_spki_b64,
                    device_priv_pem=phone_priv,
                )
                op13_ws = _connect_mobile_ws(
                    rport,
                    relay_secret,
                    nickname="op13",
                    device_id="dev-op13-e2e",
                    subslot_device_id="sub-op13-e2e",
                    device_spki_b64=op13_spki_b64,
                    device_priv_pem=op13_priv,
                )

                # Verify Python relay /devices schema
                st_py_dev, py_dev = _http_json(rport, "GET", "/devices", bearer=relay_secret)
                self.assertEqual(st_py_dev, 200, py_dev)
                self.assertEqual(py_dev["relay_version"], test_calver)
                self.assertEqual(py_dev["relay_commit_sha"], test_sha)
                self.assertIn("fleet", py_dev)
                self.assertIn("named_devices", py_dev)
                py_by_nick = {d["nickname"]: d for d in py_dev["named_devices"]}
                self.assertEqual(set(py_by_nick.keys()), {"phone", "op13"})
                self.assertEqual(py_by_nick["phone"]["subslot_device_id"], "sub-phone-e2e")
                self.assertEqual(py_by_nick["phone"]["device_spki_sha256"], phone_spki_sha)
                self.assertEqual(py_by_nick["op13"]["subslot_device_id"], "sub-op13-e2e")
                self.assertEqual(py_by_nick["op13"]["device_spki_sha256"], op13_spki_sha)

                # Verify Python relay /goal -> 403 LEGACY_GOAL_DISABLED
                st_py_goal, py_goal = _http_json(
                    rport, "POST", "/goal", bearer=relay_secret, body={"goal": "legacy"}
                )
                self.assertEqual(st_py_goal, 403, py_goal)
                self.assertEqual(py_goal.get("error_code"), "LEGACY_GOAL_DISABLED")

                # Verify Python relay /rpc untargeted -> 409 AMBIGUOUS_DEVICE_TARGET
                st_py_amb, py_amb = _http_json(
                    rport, "POST", "/rpc", bearer=relay_secret, body={"cmd": "ping"}
                )
                self.assertEqual(st_py_amb, 409, py_amb)
                self.assertEqual(py_amb.get("error_code"), "AMBIGUOUS_DEVICE_TARGET")

                # Verify Python relay accepts valid ECDSA-P256 envelope at edge & rejects tampered
                ver_ok = _RELAY_MOD.verify_blind_envelope_at_edge(
                    phone_env, owner_pub_spki_b64=owner_spki_b64, expected_owner_hash=owner_hash
                )
                self.assertTrue(ver_ok["verified"])
                tampered_env = dict(phone_env)
                tampered_env["ciphertext_b64"] = base64.b64encode(b"tampered-ciphertext").decode("ascii")
                with self.assertRaises(ValueError):
                    _RELAY_MOD.verify_blind_envelope_at_edge(
                        tampered_env, owner_pub_spki_b64=owner_spki_b64, expected_owner_hash=owner_hash
                    )

                # Now invoke REAL Cloudflare Worker ESM (cloudflare-worker/src/index.mjs) with the EXACT
                # SAME Python-sealed ChaosEnvelope v3 packets and compare /devices, /goal, /rpc & failover!
                worker_uri = (REPO_ROOT / "cloudflare-worker/src/index.mjs").resolve().as_uri()
                payload_path = td_path / "worker_input.json"
                payload_path.write_text(
                    json.dumps(
                        {
                            "worker_uri": worker_uri,
                            "secret": relay_secret,
                            "calver": test_calver,
                            "sha": test_sha,
                            "owner_spki_b64": owner_spki_b64,
                            "owner_hash": owner_hash,
                            "phone_spki_sha": phone_spki_sha,
                            "op13_spki_sha": op13_spki_sha,
                            "phone_env": phone_env,
                            "op13_env": op13_env,
                            "amb_env": amb_env,
                            "tampered_env": tampered_env,
                        }
                    ),
                    encoding="utf-8",
                )
                driver_js = """
import assert from "node:assert/strict";
import fs from "node:fs";

const cfg = JSON.parse(fs.readFileSync(process.argv[1], "utf8"));
const { ChaosControlRoom } = await import(cfg.worker_uri);
const env = {
  CHAOS_EDGE_RELAY_ENABLED: "1",
  CHAOS_RELAY_SECRET: cfg.secret,
  CHAOS_RELAY_VERSION: cfg.calver,
  CHAOS_RELAY_COMMIT_SHA: cfg.sha,
  CHAOS_OWNER_PUB_SPKI_B64: cfg.owner_spki_b64,
  CHAOS_EXPECTED_OWNER_HASH: cfg.owner_hash,
};
const room = new ChaosControlRoom(null, env);
const hdrs = { Authorization: `Bearer ${cfg.secret}`, "Content-Type": "application/json" };

for (const d of [
  { slot: "mobile", nickname: "phone", device_id: "dev-phone-e2e", subslot_device_id: "sub-phone-e2e", device_spki_sha256: cfg.phone_spki_sha, platform: "android" },
  { slot: "mobile", nickname: "op13", device_id: "dev-op13-e2e", subslot_device_id: "sub-op13-e2e", device_spki_sha256: cfg.op13_spki_sha, platform: "android" },
]) {
  const r = await room.fetch(new Request("https://relay.example.com/devices/heartbeat", { method: "POST", headers: hdrs, body: JSON.stringify(d) }));
  assert.equal(r.status, 200);
}
const devRes = await (await room.fetch(new Request("https://relay.example.com/devices", { method: "GET", headers: hdrs }))).json();
const goalR = await room.fetch(new Request("https://relay.example.com/goal", { method: "POST", headers: hdrs, body: JSON.stringify({ goal: "legacy" }) }));
const goalJson = await goalR.json();
const ambR = await room.fetch(new Request("https://relay.example.com/rpc", { method: "POST", headers: hdrs, body: JSON.stringify({ chaos_envelope_v3: cfg.amb_env }) }));
const ambJson = await ambR.json();
const phoneR = await room.fetch(new Request("https://relay.example.com/rpc", { method: "POST", headers: hdrs, body: JSON.stringify({ target_nickname: "phone", chaos_envelope_v3: cfg.phone_env }) }));
const phoneJson = await phoneR.json();
const tamperR = await room.fetch(new Request("https://relay.example.com/rpc", { method: "POST", headers: hdrs, body: JSON.stringify({ target_nickname: "phone", chaos_envelope_v3: cfg.tampered_env }) }));
const tamperJson = await tamperR.json();

// Failover disconnect phone -> route op13 -> reconnect phone
await room.fetch(new Request("https://relay.example.com/devices/disconnect", { method: "POST", headers: hdrs, body: JSON.stringify({ target_nickname: "phone" }) }));
const op13R = await room.fetch(new Request("https://relay.example.com/rpc", { method: "POST", headers: hdrs, body: JSON.stringify({ target_nickname: "op13", chaos_envelope_v3: cfg.op13_env }) }));
const op13Json = await op13R.json();
await room.fetch(new Request("https://relay.example.com/devices/heartbeat", { method: "POST", headers: hdrs, body: JSON.stringify({ slot: "mobile", nickname: "phone", device_id: "dev-phone-e2e", subslot_device_id: "sub-phone-e2e", device_spki_sha256: cfg.phone_spki_sha, platform: "android" }) }));
const postDev = await (await room.fetch(new Request("https://relay.example.com/devices", { method: "GET", headers: hdrs }))).json();

console.log(JSON.stringify({
  devRes,
  goalStatus: goalR.status,
  goalCode: goalJson.error_code,
  ambStatus: ambR.status,
  ambCode: ambJson.error_code,
  phoneStatus: phoneR.status,
  phoneRouted: phoneJson.routed,
  tamperStatus: tamperR.status,
  tamperCode: tamperJson.error_code,
  op13Status: op13R.status,
  op13Routed: op13Json.routed,
  postDev,
}));
"""
                run = subprocess.run(
                    [node_exe, "--input-type=module", "-e", driver_js, str(payload_path)],
                    capture_output=True,
                    text=True,
                    timeout=20,
                    check=False,
                )
                self.assertEqual(run.returncode, 0, run.stderr + "\n" + run.stdout)
                w = json.loads(run.stdout.strip())

                # Exact schema parity between Python relay and Cloudflare Worker
                for required_top in (
                    "ok",
                    "relay_version",
                    "protocol_version",
                    "relay_commit_sha",
                    "mobile_count",
                    "mobile_nicknames",
                    "devices",
                    "named_devices",
                    "fleet",
                ):
                    self.assertIn(required_top, py_dev)
                    self.assertIn(required_top, w["devRes"])
                self.assertIsInstance(py_dev["devices"], list)
                self.assertIsInstance(w["devRes"]["devices"], list)
                self.assertEqual(len(w["devRes"]["devices"]), len(py_dev["devices"]))
                for idx in range(2):
                    for key in ("slot", "paired", "status", "online", "ws_connected", "capabilities", "readiness"):
                        self.assertIn(key, py_dev["devices"][idx])
                        self.assertIn(key, w["devRes"]["devices"][idx])
                self.assertEqual(w["devRes"]["relay_version"], py_dev["relay_version"])
                self.assertEqual(w["devRes"]["relay_commit_sha"], py_dev["relay_commit_sha"])
                self.assertEqual(w["devRes"]["fleet"]["schema"], py_dev["fleet"]["schema"])
                self.assertEqual(w["devRes"]["mobile_nicknames"], py_dev["mobile_nicknames"])

                # Exact named_devices field parity for phone & op13
                w_by_nick = {d["nickname"]: d for d in w["devRes"]["named_devices"]}
                for nick in ("phone", "op13"):
                    for field in ("nickname", "device_id", "subslot_device_id", "device_spki_sha256", "platform", "online"):
                        self.assertEqual(w_by_nick[nick][field], py_by_nick[nick][field], f"{nick}.{field}")

                # Exact fail-closed status & code parity
                self.assertEqual((w["goalStatus"], w["goalCode"]), (403, "LEGACY_GOAL_DISABLED"))
                self.assertEqual((w["ambStatus"], w["ambCode"]), (409, "AMBIGUOUS_DEVICE_TARGET"))
                self.assertEqual(w["phoneStatus"], 200)
                self.assertTrue(w["phoneRouted"]["edge_verified"])
                self.assertEqual(w["phoneRouted"]["device_spki_sha256"], phone_spki_sha)
                self.assertEqual((w["tamperStatus"], w["tamperCode"]), (403, "SIGNATURE_INVALID"))
                self.assertEqual(w["op13Status"], 200)
                self.assertEqual(w["op13Routed"]["device_spki_sha256"], op13_spki_sha)

                # Failover reconnect preserved both identities cleanly on both runtimes
                post_w = {d["nickname"]: d for d in w["postDev"]["named_devices"]}
                self.assertEqual(post_w["phone"]["device_spki_sha256"], phone_spki_sha)
                self.assertEqual(post_w["op13"]["device_spki_sha256"], op13_spki_sha)
                self.assertTrue(post_w["phone"]["online"] and post_w["op13"]["online"])

                # Live Python relay failover disconnect & reconnect of phone while op13 stays online
                phone_ws.close()
                phone_ws = None
                deadline = time.monotonic() + 3.0
                mid_by_nick: dict[str, Any] = {}
                while time.monotonic() < deadline:
                    st_mid, py_mid = _http_json(rport, "GET", "/devices", bearer=relay_secret)
                    self.assertEqual(st_mid, 200)
                    mid_by_nick = {d["nickname"]: d for d in py_mid["named_devices"]}
                    if not mid_by_nick["phone"]["online"]:
                        break
                    time.sleep(0.05)  # allow-sleep: polling live relay disconnect state
                self.assertFalse(mid_by_nick["phone"]["online"])
                self.assertTrue(mid_by_nick["op13"]["online"])
                self.assertEqual(mid_by_nick["op13"]["device_spki_sha256"], op13_spki_sha)

                phone_ws = _connect_mobile_ws(
                    rport,
                    relay_secret,
                    nickname="phone",
                    device_id="dev-phone-e2e",
                    subslot_device_id="sub-phone-e2e",
                    device_spki_b64=phone_spki_b64,
                    device_priv_pem=phone_priv,
                )
                st_after, py_after = _http_json(rport, "GET", "/devices", bearer=relay_secret)
                self.assertEqual(st_after, 200)
                after_by_nick = {d["nickname"]: d for d in py_after["named_devices"]}
                self.assertTrue(after_by_nick["phone"]["online"] and after_by_nick["op13"]["online"])
                self.assertEqual(after_by_nick["phone"]["device_spki_sha256"], phone_spki_sha)
                self.assertEqual(after_by_nick["op13"]["device_spki_sha256"], op13_spki_sha)
            finally:
                for ws in (phone_ws, op13_ws):
                    if ws is not None:
                        ws.close()
                loop = srv_info.get("loop")
                stop_ev = srv_info.get("stop_ev")
                if isinstance(loop, asyncio.AbstractEventLoop) and isinstance(stop_ev, asyncio.Event):
                    loop.call_soon_threadsafe(stop_ev.set)
                _RELAY_MOD.RELAY_VERSION = orig_ver
                _RELAY_MOD.RELAY_COMMIT_SHA = orig_sha
                for k, v in orig_env.items():
                    if v is None:
                        os.environ.pop(k, None)
                    else:
                        os.environ[k] = v

    def test_03_issue_293_ios_simulator_contract_and_extension_swift_sources(self) -> None:
        ci_yml = (REPO_ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
        ci_apple_yml = (REPO_ROOT / ".github/workflows/ci-apple.yml").read_text(encoding="utf-8")
        self.assertIn("cancel-in-progress: ${{ github.event_name == 'pull_request' }}", ci_yml)
        self.assertNotIn("runs-on: macos-", ci_yml)
        self.assertIn("cancel-in-progress: ${{ github.event_name == 'pull_request' }}", ci_apple_yml)
        sim_block = ci_apple_yml.split("ios-simulator-contract:", 1)[1].split("ios-xtool-ipa:", 1)[0]
        self.assertIn("runs-on: macos-15", sim_block)
        self.assertIn("CaliberControlKit.swift", sim_block)
        self.assertIn("ChaosAppleExtensionContracts.swift", sim_block)
        self.assertIn("swift test --filter ChaosControlCoreTests", sim_block)
        self.assertIn("ChaosBroadcastUploadExt", sim_block)
        self.assertIn("ChaosLiveActivityExt", sim_block)

        ext_src = (
            REPO_ROOT / "ios-app/Sources/ChaosControlCore/ChaosAppleExtensionContracts.swift"
        ).read_text(encoding="utf-8")
        ext_test = (
            REPO_ROOT / "ios-app/Tests/ChaosControlCoreTests/ChaosAppleExtensionContractsTests.swift"
        ).read_text(encoding="utf-8")
        for tok in ("ChaosBroadcastUploadExtContract", "ChaosLiveActivityExtContract", "ChaosAppGroupRingFrameHeader"):
            self.assertIn(tok, ext_src)
            self.assertIn(tok, ext_test)

    def test_04_live_relay_devices_primary_offline_and_fleet_ghost_dedup(self) -> None:
        """Regression proof for live relay /devices bugs:
        1. Legacy devices[0] MUST NOT report an offline primary mobile (op13) as online=True
           merely because a different named mobile (phone) is online.
        2. fleet.peers MUST NOT emit a stale synthetic ghost 'slot:mobile:phone' alongside a
           real hardware/explicit device_id peer for the same (slot, nickname).
        """
        class _LiveWriter:
            def is_closing(self) -> bool:
                return False

        with tempfile.TemporaryDirectory(prefix="cc-relay-ghost-") as td:
            st = _RELAY_MOD.RelayState(
                secrets.token_hex(16),
                devices_state_path=Path(td) / "devices.json",
                access_audit_path=Path(td) / "audit.jsonl",
            )
            # Simulate op13 in legacy primary slot (offline), while phone is actively online.
            st.devices["mobile"].update({
                "nickname": "op13",
                "device_id": "Acme Secondary-B",
                "platform": "android",
                "disconnected_by_user": False,
                "last_seen_ms": 1_000,
            })
            st.mobile_sessions["op13"] = {
                "nickname": "op13",
                "device_id": "Acme Secondary-B",
                "subslot_device_id": "op13",
                "device_spki_sha256": "a" * 64,
                "platform": "android",
                "online": False,
                "disconnected_by_user": False,
                "last_seen_ms": 1_000,
            }
            st.mobile_sessions["phone"] = {
                "nickname": "phone",
                "device_id": "Acme Primary-A",
                "subslot_device_id": "phone",
                "device_spki_sha256": "b" * 64,
                "platform": "android",
                "online": True,
                "disconnected_by_user": False,
                "last_seen_ms": 9_000,
            }
            st.mobile_writers["phone"] = _LiveWriter()
            # Inject stale synthetic ghost peer slot:mobile:phone into fleet_peers
            st.fleet_peers["slot:mobile:phone"] = {
                "device_id": "slot:mobile:phone",
                "slot": "mobile",
                "nickname": "phone",
                "platform": "android",
                "form_factor": "mobile",
                "online": False,
                "last_seen_ms": 500,
                "disconnected_by_user": False,
            }

            legacy = st.snapshot_devices(now_ms=10_000)
            self.assertEqual(legacy[0]["nickname"], "op13")
            self.assertFalse(legacy[0]["online"], "Offline primary op13 must NOT report online=True when only phone is online")
            self.assertFalse(legacy[0]["ws_connected"])
            self.assertEqual(legacy[0]["status"], "offline")

            named = {d["nickname"]: d for d in st.snapshot_named_mobile_devices(now_ms=10_000)}
            self.assertFalse(named["op13"]["online"])
            self.assertTrue(named["phone"]["online"])

            fleet = st.snapshot_fleet(now_ms=10_000)
            peer_ids = [p["device_id"] for p in fleet["peers"]]
            self.assertNotIn("slot:mobile:phone", peer_ids, f"Stale ghost peer leaked into fleet.peers: {peer_ids}")
            self.assertIn("Acme Primary-A", peer_ids)
            phone_peers = [p for p in fleet["peers"] if p["slot"] == "mobile" and p["nickname"] == "phone"]
            self.assertEqual(len(phone_peers), 1)
            self.assertTrue(phone_peers[0]["online"])


if __name__ == "__main__":
    unittest.main()
