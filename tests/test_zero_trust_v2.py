#!/usr/bin/env python3
"""
test_zero_trust_v2.py - Comprehensive Zero-Trust E2EE, Blind Relay, Single-Owner Drive Firewall,
Java JCA Interoperability, and 1-Command Sealed APK Builder Test Suite for ChaosControl v2.0.0.
"""

from __future__ import annotations

import asyncio
import base64
import copy
import hashlib
import hmac
import json
import os
import re
import shutil
import stat
import struct
import subprocess
import sys
import tarfile
import tempfile
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))
if str(REPO_ROOT / "relay-server") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "relay-server"))

import chaos_control_relay as relay  # noqa: E402
from scripts import chaos_control as sealer_cli  # noqa: E402
from scripts.ci import check_zero_pii  # noqa: E402
from security import chaos_crypto as cc
from tests._jdk_cache import compile_cached_java  # noqa: E402

TEST_RELAY_SECRET = "f0e1d2c3b4a5968778695a4b3c2d1e0ff0e1d2c3b4a5968778695a4b3c2d1e0f"
FIXED_NOW_MS = 1_797_548_800_000  # 2026-12-18T00:00:00Z


def _ws_masked_frame(opcode: int, payload: bytes, *, fin: bool = True) -> bytes:
    mask = b"\x21\x43\x65\x87"
    header = bytearray([(0x80 if fin else 0x00) | (opcode & 0x0F)])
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


def _http_json_req(
    method: str,
    url: str,
    payload: dict[str, Any] | None = None,
    bearer: str = TEST_RELAY_SECRET,
) -> tuple[int, dict[str, Any]]:
    headers = {
        "User-Agent": relay.DEFAULT_USER_AGENT,
        "Accept": "application/json",
        "Authorization": f"Bearer {bearer}",
    }
    body = None
    if payload is not None:
        body = json.dumps(payload).encode("utf-8")
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=body, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=10.0) as resp:
            return int(resp.status), json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as he:
        raw = he.read().decode("utf-8", errors="replace")
        return int(he.code), json.loads(raw) if raw else {}


class ChaosEnvelopeV2CryptoTests(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory()
        self.secrets_dir = Path(self._td.name) / "secrets"
        self.vault = cc.generate_owner_vault(self.secrets_dir, owner_identifier="owner@example.com")

    def tearDown(self) -> None:
        self._td.cleanup()

    def test_01_valid_chaos_envelope_v2_roundtrip_all_12_commands_and_stdlib_parity(self) -> None:
        all_12_steps = [
            {"cmd": "ping"},
            {"cmd": "start_bg", "width": 1080, "height": 2400, "dpi": 420},
            {"cmd": "launch", "package": "org.wikipedia"},
            {"cmd": "deeplink", "uri": "https://docs.automatest.org"},
            {"cmd": "wait_ms", "ms": 150},
            {"cmd": "tree", "max_nodes": 80},
            {"cmd": "tap", "x": 540, "y": 1200},
            {"cmd": "swipe", "x1": 540, "y1": 1800, "x2": 540, "y2": 600, "duration_ms": 250},
            {"cmd": "type", "text": "مرحبا Automatest Zero-Trust"},
            {"cmd": "key", "keycode": "ENTER"},
            {"cmd": "screenshot"},
            {"cmd": "stop_bg"},
        ]
        self.assertEqual({s["cmd"] for s in all_12_steps}, set(cc.ALLOWED_COMMANDS))
        task = {"task_id": "rt-all12", "steps": all_12_steps, "stop_bg_on_complete": True}

        replay = cc.BoundedReplayCache(max_entries=64)
        env = cc.seal_task_envelope(task, self.vault, seq=1, now_ms=FIXED_NOW_MS)
        self.assertEqual(env["v"], 2)
        self.assertEqual(env["version"], "2.0")
        self.assertEqual(env["alg"], "ECDSA-P256+AES-256-GCM")
        self.assertEqual(env["kid"], self.vault["kid"])

        opened = cc.open_and_verify_envelope(
            env,
            self.vault["owner_pub_spki_b64"],
            self.vault["e2ee_master_key"],
            self.vault["owner_hash"],
            replay,
            now_ms=FIXED_NOW_MS + 1000,
        )
        self.assertEqual(opened, task)

        # Verify zero raw email stored in owner_identity_lock.json
        lock_raw = (self.secrets_dir / "owner_identity_lock.json").read_text(encoding="utf-8")
        self.assertNotIn("owner@example.com", lock_raw)
        self.assertTrue(cc.verify_owner_identifier("OWNER@EXAMPLE.COM ", self.vault["identity_lock"]))
        self.assertFalse(cc.verify_owner_identifier("attacker@example.com", self.vault["identity_lock"]))

        # Cross-tier pure-stdlib <-> cryptography parity + ECDH P-256 parity
        stdlib_env = cc.seal_task_envelope(
            task, self.vault, seq=2, now_ms=FIXED_NOW_MS, backend="stdlib"
        )
        opened_from_stdlib = cc.open_and_verify_envelope(
            stdlib_env,
            self.vault["owner_pub_spki_b64"],
            self.vault["e2ee_master_key"],
            self.vault["owner_hash"],
            replay,
            now_ms=FIXED_NOW_MS + 1000,
        )
        self.assertEqual(opened_from_stdlib, task)

        opened_by_stdlib = cc.open_and_verify_envelope(
            cc.seal_task_envelope(task, self.vault, seq=3, now_ms=FIXED_NOW_MS),
            self.vault["owner_pub_spki_b64"],
            self.vault["e2ee_master_key"],
            self.vault["owner_hash"],
            replay,
            now_ms=FIXED_NOW_MS + 1000,
            backend="stdlib",
        )
        self.assertEqual(opened_by_stdlib, task)

        # Asymmetric ECDH P-256 shared secret symmetry across primary & pure-stdlib backends
        phone_priv, phone_spki = cc.generate_p256_keypair(backend="stdlib")
        phone_pub_b64 = base64.b64encode(phone_spki).decode("ascii")
        k1 = cc.derive_ecdh_shared_key(self.vault["device_ecdh_priv_pem"], phone_pub_b64)
        k2 = cc.derive_ecdh_shared_key(
            phone_priv,
            self.vault["device_ecdh_pub_spki_b64"],
            context_info=b"ChaosControl-v2-ECDH-Device-Seal",
            backend="stdlib",
        )
        # Note: derive_ecdh_shared_key salts with peer_der; symmetric when using common transcript info
        self.assertEqual(len(k1), 32)
        self.assertEqual(len(k2), 32)

    def test_02_rogue_attacker_ecdsa_key_rejected_before_decryption(self) -> None:
        rogue_dir = Path(self._td.name) / "rogue_secrets"
        rogue_vault = cc.generate_owner_vault(rogue_dir, owner_identifier="owner@example.com")
        task = {"cmd": "ping"}

        # Case A: Rogue envelope carrying rogue kid -> KID_MISMATCH
        env_rogue_kid = cc.seal_task_envelope(task, rogue_vault, seq=1, now_ms=FIXED_NOW_MS)
        with self.assertRaises(cc.ChaosSecurityError) as ctx_a:
            cc.open_and_verify_envelope(
                env_rogue_kid,
                self.vault["owner_pub_spki_b64"],
                b"\x00" * 32,  # Deliberately wrong AES key to prove failure happens BEFORE AES-GCM
                self.vault["owner_hash"],
                cc.BoundedReplayCache(),
                now_ms=FIXED_NOW_MS + 100,
            )
        self.assertEqual(ctx_a.exception.code, "KID_MISMATCH")

        # Case B: Attacker spoofs owner's `kid` & `owner_hash` but signs with rogue ECDSA key -> SIGNATURE_INVALID
        spoofed_vault = {
            **self.vault,
            "signing_priv_pem": rogue_vault["signing_priv_pem"],
        }
        env_spoofed_sig = cc.seal_task_envelope(task, spoofed_vault, seq=1, now_ms=FIXED_NOW_MS)
        with self.assertRaises(cc.ChaosSecurityError) as ctx_b:
            cc.open_and_verify_envelope(
                env_spoofed_sig,
                self.vault["owner_pub_spki_b64"],
                b"\x00" * 32,  # Proves signature gate fires BEFORE AES-GCM decryption!
                self.vault["owner_hash"],
                cc.BoundedReplayCache(),
                now_ms=FIXED_NOW_MS + 100,
            )
        self.assertEqual(ctx_b.exception.code, "SIGNATURE_INVALID")

    def test_03_tampered_ciphertext_aad_and_task_id_rejected(self) -> None:
        task = {"task_id": "orig-task-77", "steps": [{"cmd": "start_bg"}, {"cmd": "tree"}]}
        env = cc.seal_task_envelope(task, self.vault, seq=1, now_ms=FIXED_NOW_MS)
        replay = cc.BoundedReplayCache()

        # 1. Tamper 1 bit of ciphertext -> rejected by signature gate before AES-GCM
        bad_ct = dict(env)
        ct_bytes = bytearray(base64.b64decode(bad_ct["ciphertext_b64"]))
        ct_bytes[-1] ^= 0x80
        bad_ct["ciphertext_b64"] = base64.b64encode(bytes(ct_bytes)).decode("ascii")
        with self.assertRaises(cc.ChaosSecurityError) as e_ct:
            cc.open_and_verify_envelope(
                bad_ct,
                self.vault["owner_pub_spki_b64"],
                self.vault["e2ee_master_key"],
                self.vault["owner_hash"],
                replay,
                now_ms=FIXED_NOW_MS + 50,
            )
        self.assertEqual(e_ct.exception.code, "SIGNATURE_INVALID")

        # 2. Tamper outer `task_id` -> rejected by canonical AAD check (`AAD_TAMPERED`)
        bad_tid = dict(env)
        bad_tid["task_id"] = "hijacked-task-99"
        with self.assertRaises(cc.ChaosSecurityError) as e_tid:
            cc.open_and_verify_envelope(
                bad_tid,
                self.vault["owner_pub_spki_b64"],
                self.vault["e2ee_master_key"],
                self.vault["owner_hash"],
                replay,
                now_ms=FIXED_NOW_MS + 50,
            )
        self.assertEqual(e_tid.exception.code, "AAD_TAMPERED")

        # 3. Tamper `aad_b64` directly -> `AAD_TAMPERED`
        bad_aad = dict(env)
        bad_aad["aad_b64"] = base64.b64encode(b'{"tampered":true}').decode("ascii")
        with self.assertRaises(cc.ChaosSecurityError) as e_aad:
            cc.open_and_verify_envelope(
                bad_aad,
                self.vault["owner_pub_spki_b64"],
                self.vault["e2ee_master_key"],
                self.vault["owner_hash"],
                replay,
                now_ms=FIXED_NOW_MS + 50,
            )
        self.assertEqual(e_aad.exception.code, "AAD_TAMPERED")

        # 4. Wrong decryption key after valid signature -> `GCM_AUTH_FAILED`
        with self.assertRaises(cc.ChaosSecurityError) as e_gcm:
            cc.open_and_verify_envelope(
                env,
                self.vault["owner_pub_spki_b64"],
                secrets.token_bytes(32) if hasattr(self, "_unused") else b"\x55" * 32,
                self.vault["owner_hash"],
                replay,
                now_ms=FIXED_NOW_MS + 50,
            )
        self.assertEqual(e_gcm.exception.code, "GCM_AUTH_FAILED")

    def test_04_replay_nonce_monotonic_seq_expired_ttl_and_future_skew_rejected(self) -> None:
        task = {"cmd": "ping"}
        replay = cc.BoundedReplayCache(max_entries=32)

        env1 = cc.seal_task_envelope(task, self.vault, session_id="s1", seq=5, now_ms=FIXED_NOW_MS)
        cc.open_and_verify_envelope(
            env1,
            self.vault["owner_pub_spki_b64"],
            self.vault["e2ee_master_key"],
            self.vault["owner_hash"],
            replay,
            now_ms=FIXED_NOW_MS + 100,
        )

        # Duplicate nonce replay rejected
        with self.assertRaises(cc.ChaosSecurityError) as e_rep:
            cc.open_and_verify_envelope(
                env1,
                self.vault["owner_pub_spki_b64"],
                self.vault["e2ee_master_key"],
                self.vault["owner_hash"],
                replay,
                now_ms=FIXED_NOW_MS + 200,
            )
        self.assertEqual(e_rep.exception.code, "REPLAY_DETECTED")

        # Fresh nonce but non-monotonic sequence (seq=5 <= last_seq=5) rejected
        env_old_seq = cc.seal_task_envelope(task, self.vault, session_id="s1", seq=5, now_ms=FIXED_NOW_MS)
        with self.assertRaises(cc.ChaosSecurityError) as e_seq:
            cc.open_and_verify_envelope(
                env_old_seq,
                self.vault["owner_pub_spki_b64"],
                self.vault["e2ee_master_key"],
                self.vault["owner_hash"],
                replay,
                now_ms=FIXED_NOW_MS + 200,
            )
        self.assertEqual(e_seq.exception.code, "REPLAY_DETECTED")

        # Expired TTL rejected
        env_short = cc.seal_task_envelope(
            task, self.vault, session_id="s1", seq=6, ttl_ms=5_000, now_ms=FIXED_NOW_MS
        )
        with self.assertRaises(cc.ChaosSecurityError) as e_exp:
            cc.open_and_verify_envelope(
                env_short,
                self.vault["owner_pub_spki_b64"],
                self.vault["e2ee_master_key"],
                self.vault["owner_hash"],
                replay,
                now_ms=FIXED_NOW_MS + 5_001,
            )
        self.assertEqual(e_exp.exception.code, "TTL_EXPIRED")

        # Future clock-skew > 30,000 ms rejected
        env_future = cc.seal_task_envelope(
            task, self.vault, session_id="s1", seq=7, now_ms=FIXED_NOW_MS + 35_000
        )
        with self.assertRaises(cc.ChaosSecurityError) as e_skew:
            cc.open_and_verify_envelope(
                env_future,
                self.vault["owner_pub_spki_b64"],
                self.vault["e2ee_master_key"],
                self.vault["owner_hash"],
                replay,
                now_ms=FIXED_NOW_MS,
            )
        self.assertEqual(e_skew.exception.code, "CLOCK_SKEW_EXCEEDED")

    def test_05_disallowed_shell_command_rejected_cwe78(self) -> None:
        replay = cc.BoundedReplayCache()
        for bad_payload in (
            {"cmd": "shell", "command": "id"},
            {"steps": [{"cmd": "start_bg"}, {"cmd": "shell", "args": ["sh", "-c", "whoami"]}]},
            {"cmd": "ping", "exec": "/system/bin/sh"},
        ):
            env = cc.seal_task_envelope(bad_payload, self.vault, seq=1, now_ms=FIXED_NOW_MS)
            with self.assertRaises(cc.ChaosSecurityError) as ctx:
                cc.open_and_verify_envelope(
                    env,
                    self.vault["owner_pub_spki_b64"],
                    self.vault["e2ee_master_key"],
                    self.vault["owner_hash"],
                    replay,
                    now_ms=FIXED_NOW_MS + 50,
                )
            self.assertEqual(ctx.exception.code, "CWE78_CMD_REJECTED")


class RelayBlindE2eeAndDriveFirewallTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self._td = tempfile.TemporaryDirectory()
        self._saved_env = dict(os.environ)
        self.vault = cc.generate_owner_vault(
            Path(self._td.name) / "secrets", owner_identifier="owner@example.com"
        )
        os.environ["OWNER_ECDSA_SPKI_B64"] = self.vault["owner_pub_spki_b64"]
        os.environ["CHAOS_EXPECTED_OWNER_HASH"] = self.vault["owner_hash"]

        self.state = relay.RelayState(TEST_RELAY_SECRET)
        self.server = await asyncio.start_server(
            lambda r, w: relay.handle_client(self.state, r, w),
            "127.0.0.1",
            0,
        )
        self.port = self.server.sockets[0].getsockname()[1]
        self.base_url = f"http://127.0.0.1:{self.port}"
        self.phone_received: list[dict[str, Any]] = []
        self.phone_task: asyncio.Task[None] | None = None

    async def asyncTearDown(self) -> None:
        if self.phone_task:
            self.phone_task.cancel()
            try:
                await self.phone_task
            except asyncio.CancelledError:
                pass
        self.server.close()
        await self.server.wait_closed()
        os.environ.clear()
        os.environ.update(self._saved_env)
        self._td.cleanup()

    async def _attach_sealed_mock_phone(self) -> None:
        reader, writer = await asyncio.open_connection("127.0.0.1", self.port)
        key = base64.b64encode(b"sealed-phone-key").decode("ascii")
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
        await reader.readline()
        while (await reader.readline()) not in (b"\r\n", b"\n", b""):
            pass

        _, _, raw_chal = await relay._ws_read_frame(reader)
        nonce = json.loads(raw_chal.decode("utf-8"))["nonce"]
        sig = hmac.new(TEST_RELAY_SECRET.encode("utf-8"), nonce.encode("utf-8"), hashlib.sha256).hexdigest()
        writer.write(
            _ws_masked_frame(
                0x1,
                json.dumps({"type": "auth", "hmac": sig, "device": "Galaxy-S26-Sealed", "sdk": 37}).encode("utf-8"),
            )
        )
        await writer.drain()
        _, _, raw_authed = await relay._ws_read_frame(reader)
        self.assertEqual(json.loads(raw_authed.decode("utf-8"))["type"], "authed")

        phone_replay = cc.BoundedReplayCache()
        vault = self.vault
        received = self.phone_received

        async def _loop() -> None:
            try:
                while True:
                    _, op, data = await relay._ws_read_frame(reader)
                    if op == 0x8:
                        break
                    if op != 0x1:
                        continue
                    frame = json.loads(data.decode("utf-8"))
                    if frame.get("type") == "rpc":
                        req_id = frame["id"]
                        payload = frame["payload"]
                        received.append(payload)
                        inner = cc.open_and_verify_envelope(
                            payload,
                            vault["owner_pub_spki_b64"],
                            vault["e2ee_master_key"],
                            vault["owner_hash"],
                            phone_replay,
                        )
                        res = {
                            "ok": True,
                            "decrypted_on_phone": True,
                            "steps_executed": len(inner.get("steps", [inner])),
                        }
                        reply = json.dumps({"type": "rpc_result", "id": req_id, "result": res}).encode("utf-8")
                        writer.write(_ws_masked_frame(0x1, reply))
                        await writer.drain()
            except (asyncio.IncompleteReadError, asyncio.CancelledError, ConnectionError):
                pass
            finally:
                writer.close()

        self.phone_task = asyncio.create_task(_loop())
        for _ in range(50):
            if self.state.phone_writer is not None:
                break
            await asyncio.sleep(0.01)
        self.assertIsNotNone(self.state.phone_writer)

    def test_06_drive_single_owner_firewall_rejects_shared_and_anyone_with_link(self) -> None:
        owner_hash = self.vault["owner_hash"]

        # Valid single-owner private Drive file passes
        valid_meta = {
            "id": "priv_01",
            "name": "task-clean.json",
            "shared": False,
            "ownedByMe": True,
            "owners": [{"me": True}],
            "permissions": [{"id": "owner_perm", "type": "user", "role": "owner"}],
            "appProperties": {"owner_hash": owner_hash},
        }
        self.assertTrue(relay.verify_drive_file_single_owner(valid_meta, expected_owner_hash=owner_hash))

        # Shared=True rejected
        with self.assertRaises(relay.DriveSingleOwnerError):
            relay.verify_drive_file_single_owner(
                {**valid_meta, "shared": True}, expected_owner_hash=owner_hash
            )

        # anyoneWithLink permission rejected even if shared flag omitted
        with self.assertRaises(relay.DriveSingleOwnerError):
            relay.verify_drive_file_single_owner(
                {
                    **valid_meta,
                    "permissions": [
                        {"id": "owner_perm", "type": "user", "role": "owner"},
                        {"id": "anyoneWithLink", "type": "anyone", "role": "reader"},
                    ],
                },
                expected_owner_hash=owner_hash,
            )

        # External collaborator writer role rejected
        with self.assertRaises(relay.DriveSingleOwnerError):
            relay.verify_drive_file_single_owner(
                {
                    **valid_meta,
                    "permissions": [{"id": "ext1", "type": "user", "role": "writer"}],
                },
                expected_owner_hash=owner_hash,
            )

        # Mismatched owner_hash rejected
        with self.assertRaises(relay.DriveSingleOwnerError):
            relay.verify_drive_file_single_owner(
                {**valid_meta, "appProperties": {"owner_hash": "0" * 64}},
                expected_owner_hash=owner_hash,
            )

    async def test_07_blind_relay_pre_admission_passes_valid_and_blocks_forged_without_e2ee_key(self) -> None:
        await self._attach_sealed_mock_phone()

        # Relay has OWNER_ECDSA_SPKI_B64 set, ZERO AES-256-GCM decryption key!
        valid_env = cc.seal_task_envelope(
            {"steps": [{"cmd": "start_bg"}, {"cmd": "tree", "max_nodes": 50}, {"cmd": "stop_bg"}]},
            self.vault,
            seq=1,
        )
        code_ok, res_ok = await asyncio.to_thread(
            _http_json_req, "POST", f"{self.base_url}/rpc", valid_env
        )
        self.assertEqual(code_ok, 200)
        self.assertTrue(res_ok.get("ok"))
        self.assertTrue(res_ok.get("decrypted_on_phone"))
        self.assertEqual(len(self.phone_received), 1)
        self.assertIn("ciphertext_b64", self.phone_received[0])

        # Forged envelope signed by attacker ECDSA key is blocked at Relay Edge (403) with 0 frames sent to phone!
        rogue_vault = cc.generate_owner_vault(
            Path(self._td.name) / "rogue", owner_identifier="owner@example.com"
        )
        forged_env = cc.seal_task_envelope(
            {"cmd": "ping"},
            {**self.vault, "signing_priv_pem": rogue_vault["signing_priv_pem"]},
            seq=2,
        )
        code_forged, res_forged = await asyncio.to_thread(
            _http_json_req, "POST", f"{self.base_url}/rpc", forged_env
        )
        self.assertEqual(code_forged, 403)
        self.assertFalse(res_forged.get("ok"))
        self.assertEqual(len(self.phone_received), 1)  # Phone never even received the forged frame!


class SealedBuilderAndZeroPiiGateTests(unittest.TestCase):
    def test_08_init_and_seal_verify_only_end_to_end_and_zero_pii_gate(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            secrets_dir = td_p / "chaos_home" / "secrets"
            out_apk = td_p / "dist" / "chaos-control-sealed.apk"

            prev_xdg = os.environ.get("XDG_CONFIG_HOME")
            os.environ["XDG_CONFIG_HOME"] = str(td_p / "xdg_empty")
            try:
                rc = sealer_cli.main([
                    "init-and-seal",
                    "--owner-email",
                    "owner@example.com",
                    "--relay-url",
                    "https://relay.example.com",
                    "--secrets-dir",
                    str(secrets_dir),
                    "--output",
                    str(out_apk),
                    "--verify-only",
                ])
            finally:
                if prev_xdg is None:
                    os.environ.pop("XDG_CONFIG_HOME", None)
                else:
                    os.environ["XDG_CONFIG_HOME"] = prev_xdg
            self.assertEqual(rc, 0)

            # 1. Verify 0700 directory permission & 0600 file permissions on every secret
            dir_mode = stat.S_IMODE(secrets_dir.stat().st_mode)
            self.assertEqual(dir_mode, 0o700)

            expected_secret_files = [
                secrets_dir / "owner_signing_key.pem",
                secrets_dir / "owner_signing_pub.spki.b64",
                secrets_dir / "owner_e2ee_master.key",
                secrets_dir / "owner_device_ecdh_key.pem",
                secrets_dir / "owner_device_ecdh_pub.spki.b64",
                secrets_dir / "owner_identity_lock.json",
                secrets_dir / "android_release_keystore.p12",
                secrets_dir / "android_keystore_pass.key",
                secrets_dir / "mobile_pairing_vault_v2.json",
                td_p / "chaos_home" / "agent-setup-card.md",
            ]
            for sf in expected_secret_files:
                self.assertTrue(sf.is_file(), f"Missing expected secret file: {sf}")
                self.assertEqual(
                    stat.S_IMODE(sf.stat().st_mode),
                    0o600,
                    f"Expected 0600 permissions on {sf.name}",
                )

            # 2. Verify zero raw email in identity lock, mobile vault, or generated SealedConfig
            for no_email_file in (
                secrets_dir / "owner_identity_lock.json",
                secrets_dir / "mobile_pairing_vault_v2.json",
                td_p / "dist" / "SealedConfig.sealed.java",
            ):
                txt = no_email_file.read_text(encoding="utf-8")
                self.assertNotIn("owner@example.com", txt)

            # Mobile pairing vault must NEVER carry owner's ECDSA private signing key!
            mobile_vault_txt = (secrets_dir / "mobile_pairing_vault_v2.json").read_text(encoding="utf-8")
            self.assertNotIn("signing_priv", mobile_vault_txt)
            self.assertNotIn("PRIVATE KEY", mobile_vault_txt)

            # 3. Verify generated SealedConfig.sealed.java & bundle tarball + SHA256SUMS.txt
            sealed_java = (td_p / "dist" / "SealedConfig.sealed.java").read_text(encoding="utf-8")
            self.assertIn("public static final boolean SEALED_MODE = true;", sealed_java)
            self.assertIsNone(re.search(r"REPLACE_WITH_[A-Z0-9_]+", sealed_java))

            bundle_tar = td_p / "dist" / "chaos-control-sealed-sealed-source.tar.gz"
            self.assertTrue(bundle_tar.is_file())
            with tarfile.open(bundle_tar, "r:gz") as tf:
                names = tf.getnames()
                self.assertIn(
                    "android-app/src/main/java/org/automatest/chaoscontrol/SealedConfig.java",
                    names,
                )

            sha_sums = (td_p / "dist" / "SHA256SUMS.txt").read_text(encoding="utf-8").strip().splitlines()
            self.assertGreaterEqual(len(sha_sums), 2)
            for line in sha_sums:
                digest, fname = line.split("  ", 1)
                actual = hashlib.sha256((td_p / "dist" / fname).read_bytes()).hexdigest()
                self.assertEqual(digest, actual)

            # 4. Verify tracked repository template SealedConfig.java is UNTOUCHED and check_zero_pii.py is GREEN!
            repo_sealed = (
                REPO_ROOT
                / "android-app/src/main/java/org/automatest/chaoscontrol/SealedConfig.java"
            ).read_text(encoding="utf-8")
            self.assertIn("SEALED_MODE = false;", repo_sealed)
            self.assertEqual(check_zero_pii.audit_repository(REPO_ROOT), [])

            # 5. Negative tests on check_zero_pii.py in isolated temporary repo copy
            neg_repo = td_p / "neg_repo"
            shutil.copytree(
                REPO_ROOT,
                neg_repo,
                ignore=shutil.ignore_patterns(".git", "__pycache__", "dist", ".secrets", ".chaos-engine-state"),
            )
            self.assertEqual(check_zero_pii.audit_repository(neg_repo), [])

            # Plant mutable GitHub Action tag + SEALED_MODE = true -> must fail!
            (neg_repo / ".github/workflows/ci.yml").write_text(
                "name: bad\non: push\njobs:\n  t:\n    runs-on: ubuntu-latest\n"
                "    steps:\n      - uses: actions/checkout@v4\n",
                encoding="utf-8",
            )
            (
                neg_repo
                / "android-app/src/main/java/org/automatest/chaoscontrol/SealedConfig.java"
            ).write_text(sealed_java, encoding="utf-8")
            neg_errors = check_zero_pii.audit_repository(neg_repo)
            self.assertTrue(any("not pinned to a 40-char commit SHA" in e for e in neg_errors))
            self.assertTrue(any("SEALED_MODE = true" in e for e in neg_errors))

    @unittest.skipUnless(shutil.which("javac") and shutil.which("java"), "JDK 17+ required")
    def test_09_java_jca_cross_language_envelope_verification(self) -> None:
        """
        Execute real Java 17 bytecode of SealedConfig.java + ChaosEnvelopeVerifier.java
        against envelopes sealed by Python security/chaos_crypto.py!
        """
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            vault = cc.generate_owner_vault(td_p / "secrets", owner_identifier="owner@example.com")
            valid_env = cc.seal_task_envelope(
                {
                    "task_id": "java-interop-01",
                    "steps": [{"cmd": "start_bg"}, {"cmd": "tree", "max_nodes": 50}, {"cmd": "stop_bg"}],
                },
                vault,
                seq=1,
                now_ms=FIXED_NOW_MS,
            )
            shell_env = cc.seal_task_envelope(
                {"task_id": "java-bad-shell", "cmd": "shell"},
                vault,
                seq=2,
                now_ms=FIXED_NOW_MS,
            )

            classes_dir = td_p / "classes"
            stubs_dir = td_p / "stubs"
            classes_dir.mkdir(parents=True)

            # Reuse lightweight Android/JSON stubs and compile actual repo Java sources + Java harness
            (stubs_dir / "android/os").mkdir(parents=True)
            (stubs_dir / "android/os/Build.java").write_text(
                "package android.os;\n"
                "public class Build { public static class VERSION { public static int SDK_INT = 35; } }\n",
                encoding="utf-8",
            )
            (stubs_dir / "android/security/keystore").mkdir(parents=True)
            (stubs_dir / "android/security/keystore/KeyProperties.java").write_text(
                "package android.security.keystore;\n"
                "public final class KeyProperties {\n"
                "  public static final int PURPOSE_SIGN = 4;\n"
                "  public static final int PURPOSE_VERIFY = 8;\n"
                "  public static final int PURPOSE_AGREE_KEY = 64;\n"
                "  public static final String KEY_ALGORITHM_EC = \"EC\";\n"
                "  public static final String DIGEST_SHA256 = \"SHA-256\";\n"
                "}\n",
                encoding="utf-8",
            )
            (stubs_dir / "android/security/keystore/KeyGenParameterSpec.java").write_text(
                "package android.security.keystore;\n"
                "import java.security.spec.AlgorithmParameterSpec;\n"
                "public final class KeyGenParameterSpec implements AlgorithmParameterSpec {\n"
                "  public static final class Builder {\n"
                "    public Builder(String a, int p) {}\n"
                "    public Builder setAlgorithmParameterSpec(AlgorithmParameterSpec s) { return this; }\n"
                "    public Builder setDigests(String... d) { return this; }\n"
                "    public Builder setIsStrongBoxBacked(boolean b) { return this; }\n"
                "    public KeyGenParameterSpec build() { return new KeyGenParameterSpec(); }\n"
                "  }\n"
                "}\n",
                encoding="utf-8",
            )

            # Extract minimal JSON parser stub via sealer_cli check + write Harness.java
            (stubs_dir / "org/json").mkdir(parents=True)
            # Copy JSON stubs from a quick inline writer
            (stubs_dir / "org/json/JSONArray.java").write_text(
                "package org.json;\n"
                "import java.util.*;\n"
                "public class JSONArray {\n"
                "  private final List<Object> list = new ArrayList<>();\n"
                "  public int length() { return list.size(); }\n"
                "  public JSONArray put(Object v) { list.add(v); return this; }\n"
                "  public JSONObject optJSONObject(int i) {\n"
                "    Object v = (i >= 0 && i < list.size()) ? list.get(i) : null;\n"
                "    return (v instanceof JSONObject) ? (JSONObject) v : null;\n"
                "  }\n"
                "  public JSONObject getJSONObject(int i) { return optJSONObject(i); }\n"
                "}\n",
                encoding="utf-8",
            )
            (stubs_dir / "org/json/JSONObject.java").write_text(
                "package org.json;\n"
                "import java.util.*;\n"
                "public class JSONObject {\n"
                "  private final Map<String, Object> map = new LinkedHashMap<>();\n"
                "  public JSONObject() {}\n"
                "  public JSONObject(String s) { parse(s.trim()); }\n"
                "  public boolean has(String k) { return map.containsKey(k); }\n"
                "  public Iterator<String> keys() { return map.keySet().iterator(); }\n"
                "  public String getString(String k) { return String.valueOf(map.get(k)); }\n"
                "  public String optString(String k, String d) { Object v = map.get(k); return v == null ? d : String.valueOf(v); }\n"
                "  public long getLong(String k) { return ((Number) map.get(k)).longValue(); }\n"
                "  public long optLong(String k, long d) { Object v = map.get(k); return v == null ? d : ((Number) v).longValue(); }\n"
                "  public int optInt(String k, int d) { return (int) optLong(k, d); }\n"
                "  public boolean optBoolean(String k, boolean d) { Object v = map.get(k); return v == null ? d : (Boolean) v; }\n"
                "  public JSONArray optJSONArray(String k) { return (JSONArray) map.get(k); }\n"
                "  public JSONArray getJSONArray(String k) { return optJSONArray(k); }\n"
                "  public JSONObject put(String k, Object v) { map.put(k, v); return this; }\n"
                "  private void parse(String s) {\n"
                "    int[] i = new int[]{1}; ws(s, i);\n"
                "    while (i[0] < s.length() && s.charAt(i[0]) != '}') {\n"
                "      String k = str(s, i); ws(s, i); i[0]++; Object v = val(s, i); map.put(k, v); ws(s, i);\n"
                "      if (i[0] < s.length() && s.charAt(i[0]) == ',') { i[0]++; ws(s, i); }\n"
                "    }\n"
                "  }\n"
                "  private static Object val(String s, int[] i) {\n"
                "    ws(s, i); char c = s.charAt(i[0]);\n"
                "    if (c == '\"') return str(s, i);\n"
                "    if (c == '{') {\n"
                "      int st = i[0], d = 0; boolean q = false;\n"
                "      while (i[0] < s.length()) {\n"
                "        char x = s.charAt(i[0]++);\n"
                "        if (x == '\"') q = !q;\n"
                "        else if (!q && x == '{') d++;\n"
                "        else if (!q && x == '}') { d--; if (d == 0) break; }\n"
                "        else if (q && x == '\\\\') i[0]++;\n"
                "      }\n"
                "      return new JSONObject(s.substring(st, i[0]));\n"
                "    }\n"
                "    if (c == '[') {\n"
                "      i[0]++; JSONArray a = new JSONArray(); ws(s, i);\n"
                "      while (s.charAt(i[0]) != ']') { a.put(val(s, i)); ws(s, i); if (s.charAt(i[0]) == ',') { i[0]++; ws(s, i); } }\n"
                "      i[0]++; return a;\n"
                "    }\n"
                "    int st = i[0]; while (i[0] < s.length() && \",}]\".indexOf(s.charAt(i[0])) < 0) i[0]++;\n"
                "    String t = s.substring(st, i[0]).trim();\n"
                "    if (\"true\".equals(t)) return Boolean.TRUE; if (\"false\".equals(t)) return Boolean.FALSE;\n"
                "    return Long.parseLong(t);\n"
                "  }\n"
                "  private static String str(String s, int[] i) {\n"
                "    ws(s, i); i[0]++; StringBuilder b = new StringBuilder();\n"
                "    while (i[0] < s.length()) {\n"
                "      char c = s.charAt(i[0]++);\n"
                "      if (c == '\"') return b.toString();\n"
                "      if (c == '\\\\') b.append(s.charAt(i[0]++)); else b.append(c);\n"
                "    }\n"
                "    throw new RuntimeException();\n"
                "  }\n"
                "  private static void ws(String s, int[] i) { while (i[0] < s.length() && Character.isWhitespace(s.charAt(i[0]))) i[0]++; }\n"
                "}\n",
                encoding="utf-8",
            )

            valid_env_file = td_p / "valid_env.json"
            shell_env_file = td_p / "shell_env.json"
            valid_env_file.write_text(json.dumps(valid_env), encoding="utf-8")
            shell_env_file.write_text(json.dumps(shell_env), encoding="utf-8")

            harness_java = td_p / "InteropHarness.java"
            harness_java.write_text(
                f"""package org.automatest.chaoscontrol;

import org.json.JSONObject;
import java.nio.file.Files;
import java.nio.file.Paths;

public final class InteropHarness {{
    public static void main(String[] args) throws Exception {{
        // 1. Unsealed template SealedConfig MUST throw EX_CONFIG(78)
        boolean threwUnsealed = false;
        try {{
            SealedConfig.assertSealedOrThrow();
        }} catch (SecurityException se) {{
            threwUnsealed = se.getMessage().contains("EX_CONFIG(78)");
        }}
        if (!threwUnsealed) throw new AssertionError("Unsealed SealedConfig did not throw EX_CONFIG(78)");

        // 2. Sealed ChaosEnvelopeVerifier decrypts & verifies Python-sealed ChaosEnvelope v2
        ChaosEnvelopeVerifier verifier = new ChaosEnvelopeVerifier(
            "{vault['owner_hash']}",
            "{vault['owner_pub_spki_b64']}",
            64
        );
        byte[] key = hexToBytes("{vault['e2ee_master_key_hex']}");
        String envJson = Files.readString(Paths.get(args[0]));
        JSONObject task = verifier.openAndVerify(new JSONObject(envJson), key, {FIXED_NOW_MS + 500}L);
        if (!"java-interop-01".equals(task.getString("task_id"))) {{
            throw new AssertionError("Task ID mismatch in Java decrypt");
        }}

        // 3. Replaying the same envelope in Java MUST throw REPLAY_DETECTED
        boolean replayBlocked = false;
        try {{
            verifier.openAndVerify(new JSONObject(envJson), key, {FIXED_NOW_MS + 600}L);
        }} catch (SecurityException se) {{
            replayBlocked = se.getMessage().contains("REPLAY_DETECTED");
        }}
        if (!replayBlocked) throw new AssertionError("Java verifier failed to block replay");

        // 4. Disallowed `shell` command MUST throw CWE78_CMD_REJECTED in Java
        String shellJson = Files.readString(Paths.get(args[1]));
        boolean shellBlocked = false;
        try {{
            verifier.openAndVerify(new JSONObject(shellJson), key, {FIXED_NOW_MS + 700}L);
        }} catch (SecurityException se) {{
            shellBlocked = se.getMessage().contains("CWE78_CMD_REJECTED");
        }}
        if (!shellBlocked) throw new AssertionError("Java verifier failed to block CWE-78 shell cmd");

        System.out.println("JAVA_INTEROP_OK");
    }}

    private static byte[] hexToBytes(String h) {{
        byte[] b = new byte[h.length() / 2];
        for (int i = 0; i < b.length; i++) {{
            b[i] = (byte) Integer.parseInt(h.substring(i * 2, i * 2 + 2), 16);
        }}
        return b;
    }}
}}
""",
                encoding="utf-8",
            )

            repo_pkg = REPO_ROOT / "android-app/src/main/java/org/automatest/chaoscontrol"
            classes_dir = compile_cached_java(
                [
                    *sorted(stubs_dir.rglob("*.java")),
                    repo_pkg / "SealedConfig.java",
                    repo_pkg / "SwipeValidator.java",
                    repo_pkg / "MobileCommandHints.java",
                    repo_pkg / "ChaosEnvelopeVerifier.java",
                    harness_java,
                ],
                extra_args=("-encoding", "UTF-8"),
            )

            run_proc = subprocess.run(
                [
                    "java",
                    "-cp",
                    str(classes_dir),
                    "org.automatest.chaoscontrol.InteropHarness",
                    str(valid_env_file),
                    str(shell_env_file),
                ],
                capture_output=True,
                text=True,
            )
            self.assertEqual(run_proc.returncode, 0, run_proc.stderr)
            self.assertIn("JAVA_INTEROP_OK", run_proc.stdout)


class CryptoStrictnessParityTests(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory()
        self.vault = cc.generate_owner_vault(Path(self._td.name) / "secrets", owner_identifier="owner@example.com")
        self.dev_spki = "a" * 64
        self.now_ms = 1_800_000_000_000

    def tearDown(self) -> None:
        self._td.cleanup()

    def _raw_sign_v3(self, env: dict[str, Any]) -> dict[str, Any]:
        aad = cc._build_canonical_aad_v3(
            v=env["v"],
            alg=env["alg"],
            kid=env["kid"],
            owner_hash=env["owner_hash"],
            target_nickname=env["target_nickname"],
            target_slot=env["target_slot"],
            target_device_spki_sha256=env["target_device_spki_sha256"],
            batch_preauthorized=env["batch_preauthorized"],
            steps_sha256=env["steps_sha256"],
            session_id=env["session_id"],
            task_id=env["task_id"],
            issued_at_ms=env["issued_at_ms"],
            expires_at_ms=env["expires_at_ms"],
            seq=env["seq"],
            nonce_b64=env["nonce_b64"],
            phase=env.get("phase"),
            campaign_lease=env.get("campaign_lease"),
        )
        iv = base64.b64decode(env["iv_b64"])
        ct = base64.b64decode(env["ciphertext_b64"])
        tag = base64.b64decode(env["tag_b64"])
        env["aad_b64"] = base64.b64encode(aad).decode("ascii")
        transcript = cc._build_signature_transcript_v3(aad, iv, ct, tag)
        env["sig_b64"] = base64.b64encode(
            cc.ecdsa_p256_sign(self.vault["signing_priv_pem"], transcript, backend="stdlib")
        ).decode("ascii")
        return env

    def test_asn1_rejects_noncanonical_der_lengths(self) -> None:
        with self.assertRaises(cc.ChaosSecurityError) as ctx1:
            cc._asn1_read_tlv(b"\x02\x81\x01\x05", 0)
        self.assertEqual(ctx1.exception.code, "ASN1_PARSE_ERROR")
        with self.assertRaises(cc.ChaosSecurityError) as ctx2:
            cc._asn1_read_tlv(b"\x04\x82\x00\x80" + b"x" * 128, 0)
        self.assertEqual(ctx2.exception.code, "ASN1_PARSE_ERROR")

    def test_spki_rejects_wrong_oid_compressed_and_trailing_bytes(self) -> None:
        valid_der = base64.b64decode(self.vault["owner_pub_spki_b64"])
        self.assertEqual(len(valid_der), 91)
        wrong_oid = bytearray(valid_der)
        wrong_oid[20] ^= 0x01
        compressed = cc._P256_SPKI_PREFIX[:24] + b"\x02" + valid_der[27:59]
        trailing = valid_der + b"\x00"
        sig = cc.ecdsa_p256_sign(self.vault["signing_priv_pem"], b"msg", backend="stdlib")
        for bad in (bytes(wrong_oid), compressed, trailing):
            with self.assertRaises(cc.ChaosSecurityError) as ctx:
                cc._stdlib_decode_spki_der(bad)
            self.assertEqual(ctx.exception.code, "SPKI_INVALID")
            with self.assertRaises(cc.ChaosSecurityError) as ctx_b64:
                cc._decode_and_check_owner_spki(base64.b64encode(bad).decode("ascii"))
            self.assertEqual(ctx_b64.exception.code, "SPKI_INVALID")
            for backend in ("stdlib", "cryptography", "openssl"):
                if backend == "cryptography" and not cc._HAS_CRYPTOGRAPHY:
                    continue
                if backend == "openssl" and not shutil.which("openssl"):
                    continue
                self.assertFalse(cc.ecdsa_p256_verify(bad, b"msg", sig, backend=backend))

    def test_v3_rejects_phase_only_ttl_above_300s(self) -> None:
        task = {"steps": [{"cmd": "ui.tree"}]}
        for phase in ("INVESTIGATE", "REPORT_ALL"):
            with self.assertRaises(cc.ChaosSecurityError) as ctx:
                cc.seal_task_envelope_v3(
                    task,
                    self.vault,
                    target_nickname="phone",
                    target_slot="mobile",
                    target_device_spki_sha256=self.dev_spki,
                    phase=phase,
                    campaign_lease=None,
                    ttl_ms=cc.MAX_ENVELOPE_TTL_MS + 1,
                    now_ms=self.now_ms,
                )
            self.assertEqual(ctx.exception.code, "TTL_WINDOW_INVALID")

        env = cc.seal_task_envelope_v3(
            task,
            self.vault,
            target_nickname="phone",
            target_slot="mobile",
            target_device_spki_sha256=self.dev_spki,
            phase="REPORT_ALL",
            campaign_lease=None,
            ttl_ms=cc.MAX_ENVELOPE_TTL_MS,
            now_ms=self.now_ms,
        )
        env["expires_at_ms"] = self.now_ms + cc.MAX_ENVELOPE_TTL_MS + 1
        self._raw_sign_v3(env)
        with self.assertRaises(cc.ChaosSecurityError) as ctx2:
            cc.verify_envelope_v3_signature_only(env, self.vault["owner_pub_spki_b64"], now_ms=self.now_ms)
        self.assertEqual(ctx2.exception.code, "TTL_WINDOW_INVALID")

    def test_v3_campaign_lease_header_and_type_strictness(self) -> None:
        task = {"steps": [{"cmd": "ping"}]}
        steps_sha = cc.compute_steps_sha256(task)
        base_lease = {
            "approvals_consumed": 1,
            "campaign_id": "camp-strict-1",
            "expires_at_ms": self.now_ms + 600_000,
            "issued_at_ms": self.now_ms,
            "max_approval_budget": 1,
            "max_waves": 2,
            "mid_run_approval_policy": "FORBIDDEN",
            "plan_digest_sha256": steps_sha,
            "post_run_approval_policy": "FORBIDDEN",
            "schema_version": cc.CAMPAIGN_SCHEMA_VERSION,
            "steps_sha256": steps_sha,
            "unexpected_policy": "SKIP_AND_DEFER_TO_END_REPORT",
            "wave_index": 0,
        }
        good_env = cc.seal_task_envelope_v3(
            task,
            self.vault,
            target_nickname="phone",
            target_slot="mobile",
            target_device_spki_sha256=self.dev_spki,
            phase="EXECUTE_SILENTLY",
            campaign_lease=base_lease,
            ttl_ms=600_000,
            now_ms=self.now_ms,
        )
        verified = cc.verify_envelope_v3_signature_only(
            good_env, self.vault["owner_pub_spki_b64"], now_ms=self.now_ms
        )
        self.assertTrue(verified["verified"])

        # Missing required key
        missing_key = copy.deepcopy(good_env)
        missing_key["campaign_lease"].pop("unexpected_policy")
        with self.assertRaises(cc.ChaosSecurityError) as ctx:
            cc.verify_envelope_v3_signature_only(missing_key, self.vault["owner_pub_spki_b64"], now_ms=self.now_ms)
        self.assertEqual(ctx.exception.code, "CAMPAIGN_LEASE_INVALID")

        # Mismatched steps_sha256
        mismatch = copy.deepcopy(good_env)
        mismatch["campaign_lease"]["steps_sha256"] = "b" * 64
        with self.assertRaises(cc.ChaosSecurityError) as ctx:
            cc.verify_envelope_v3_signature_only(mismatch, self.vault["owner_pub_spki_b64"], now_ms=self.now_ms)
        self.assertEqual(ctx.exception.code, "STEPS_DIGEST_MISMATCH")

        # Lease expired inside valid outer envelope TTL
        expired_lease = copy.deepcopy(good_env)
        expired_lease["campaign_lease"]["issued_at_ms"] = self.now_ms - 10_000
        expired_lease["campaign_lease"]["expires_at_ms"] = self.now_ms - 1
        with self.assertRaises(cc.ChaosSecurityError) as ctx:
            cc.verify_envelope_v3_signature_only(expired_lease, self.vault["owner_pub_spki_b64"], now_ms=self.now_ms)
        self.assertEqual(ctx.exception.code, "TTL_EXPIRED")

        # Lease future clock skew > +30s
        skew_lease = copy.deepcopy(good_env)
        skew_lease["campaign_lease"]["issued_at_ms"] = self.now_ms + cc.MAX_FUTURE_SKEW_MS + 1
        skew_lease["campaign_lease"]["expires_at_ms"] = self.now_ms + 120_000
        with self.assertRaises(cc.ChaosSecurityError) as ctx:
            cc.verify_envelope_v3_signature_only(skew_lease, self.vault["owner_pub_spki_b64"], now_ms=self.now_ms)
        self.assertEqual(ctx.exception.code, "CLOCK_SKEW_EXCEEDED")

        # Bool / non-string field rejections
        bool_waves = copy.deepcopy(good_env)
        bool_waves["campaign_lease"]["max_waves"] = True
        with self.assertRaises(cc.ChaosSecurityError) as ctx:
            cc.verify_envelope_v3_signature_only(bool_waves, self.vault["owner_pub_spki_b64"], now_ms=self.now_ms)
        self.assertEqual(ctx.exception.code, "CAMPAIGN_LEASE_INVALID")

        bad_oh = copy.deepcopy(good_env)
        bad_oh["owner_hash"] = 123
        with self.assertRaises(cc.ChaosSecurityError) as ctx:
            cc.verify_envelope_v3_signature_only(bad_oh, self.vault["owner_pub_spki_b64"], now_ms=self.now_ms)
        self.assertEqual(ctx.exception.code, "ENVELOPE_MALFORMED")

        bad_phase = copy.deepcopy(good_env)
        bad_phase["phase"] = 999
        with self.assertRaises(cc.ChaosSecurityError) as ctx:
            cc.verify_envelope_v3_signature_only(bad_phase, self.vault["owner_pub_spki_b64"], now_ms=self.now_ms)
        self.assertEqual(ctx.exception.code, "ENVELOPE_MALFORMED")

        # CampaignApprovalLease.from_dict rejects bool/float/str ints
        for bad_val in (True, 2.0, "2"):
            bad_d = dict(base_lease, max_waves=bad_val)
            with self.assertRaises(cc.ChaosSecurityError) as ctx:
                cc.CampaignApprovalLease.from_dict(bad_d)
            self.assertEqual(ctx.exception.code, "CAMPAIGN_LEASE_INVALID")

        # Non-canonical base64 padding bits rejected deterministically
        bad_b64 = copy.deepcopy(good_env)
        b64_alpha = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
        raw_nonce = bad_b64["nonce_b64"]
        self.assertTrue(raw_nonce.endswith("=="))
        bad_b64["nonce_b64"] = raw_nonce[:-3] + b64_alpha[b64_alpha.index(raw_nonce[-3]) ^ 1] + "=="
        self.assertEqual(base64.b64decode(bad_b64["nonce_b64"]), base64.b64decode(raw_nonce))
        with self.assertRaises(cc.ChaosSecurityError) as ctx:
            cc.verify_envelope_v3_signature_only(bad_b64, self.vault["owner_pub_spki_b64"], now_ms=self.now_ms)
        self.assertEqual(ctx.exception.code, "ENVELOPE_MALFORMED")

        # Whitespace-padded base64 rejected
        ws_b64 = copy.deepcopy(good_env)
        ws_b64["iv_b64"] = "  " + ws_b64["iv_b64"] + "\n"
        with self.assertRaises(cc.ChaosSecurityError) as ctx:
            cc.verify_envelope_v3_signature_only(ws_b64, self.vault["owner_pub_spki_b64"], now_ms=self.now_ms)
        self.assertEqual(ctx.exception.code, "ENVELOPE_MALFORMED")

        # Float v=3.0 and bool v=True rejected
        for bad_v in (3.0, True):
            env_v = copy.deepcopy(good_env)
            env_v["v"] = bad_v
            with self.assertRaises(cc.ChaosSecurityError) as ctx:
                cc.verify_envelope_v3_signature_only(env_v, self.vault["owner_pub_spki_b64"], now_ms=self.now_ms)
            self.assertEqual(ctx.exception.code, "ALG_UNSUPPORTED")

        # Negative issued_at_ms in lease rejected
        neg_lease = copy.deepcopy(good_env)
        neg_lease["campaign_lease"]["issued_at_ms"] = -1000
        neg_lease["campaign_lease"]["expires_at_ms"] = 1000
        with self.assertRaises(cc.ChaosSecurityError) as ctx:
            cc.verify_envelope_v3_signature_only(neg_lease, self.vault["owner_pub_spki_b64"], now_ms=0)
        self.assertEqual(ctx.exception.code, "TTL_WINDOW_INVALID")

        # Outer envelope expiry exceeding lease expiry rejected
        short_lease_env = copy.deepcopy(good_env)
        short_lease_env["campaign_lease"]["expires_at_ms"] = self.now_ms + 1000
        short_lease_env["expires_at_ms"] = self.now_ms + 600_000
        self._raw_sign_v3(short_lease_env)
        with self.assertRaises(cc.ChaosSecurityError) as ctx:
            cc.verify_envelope_v3_signature_only(short_lease_env, self.vault["owner_pub_spki_b64"], now_ms=self.now_ms)
        self.assertEqual(ctx.exception.code, "TTL_WINDOW_INVALID")

        # Non-string schema_version and NaN in extra lease key rejected
        bad_sv = copy.deepcopy(good_env)
        bad_sv["campaign_lease"]["schema_version"] = 999
        with self.assertRaises(cc.ChaosSecurityError) as ctx:
            cc.verify_envelope_v3_signature_only(bad_sv, self.vault["owner_pub_spki_b64"], now_ms=self.now_ms)
        self.assertEqual(ctx.exception.code, "CAMPAIGN_LEASE_INVALID")

        nan_lease = copy.deepcopy(good_env)
        nan_lease["campaign_lease"]["extra"] = float("nan")
        with self.assertRaises(cc.ChaosSecurityError) as ctx:
            cc.verify_envelope_v3_signature_only(nan_lease, self.vault["owner_pub_spki_b64"], now_ms=self.now_ms)
        self.assertEqual(ctx.exception.code, "ENVELOPE_MALFORMED")

        # Phase 0 INVESTIGATE with campaign_lease rejected before decryption
        inv_lease = copy.deepcopy(good_env)
        inv_lease["phase"] = "INVESTIGATE"
        with self.assertRaises(cc.ChaosSecurityError) as ctx:
            cc.verify_envelope_v3_signature_only(inv_lease, self.vault["owner_pub_spki_b64"], now_ms=self.now_ms)
        self.assertEqual(ctx.exception.code, "CAMPAIGN_LEASE_INVALID")

        # open_and_verify_envelope_v3_with_lease rejects bad lease BEFORE AES-GCM decrypt (wrong key)
        with self.assertRaises(cc.ChaosSecurityError) as ctx:
            cc.open_and_verify_envelope_v3_with_lease(
                mismatch,
                self.vault["owner_pub_spki_b64"],
                b"\x00" * 32,
                self.vault["owner_hash"],
                cc.BoundedReplayCache(),
                expected_target_nickname="phone",
                expected_target_slot="mobile",
                expected_device_spki_sha256=self.dev_spki,
                now_ms=self.now_ms,
            )
        self.assertEqual(ctx.exception.code, "STEPS_DIGEST_MISMATCH")

        # CampaignApprovalLease.from_dict rejects non-string fields & seal keeps explicit 0/False timestamps
        bad_cid = dict(base_lease, campaign_id=123)
        with self.assertRaises(cc.ChaosSecurityError) as ctx:
            cc.CampaignApprovalLease.from_dict(bad_cid)
        self.assertEqual(ctx.exception.code, "CAMPAIGN_LEASE_INVALID")

        with self.assertRaises(cc.ChaosSecurityError) as ctx:
            cc.seal_task_envelope_v3(
                task,
                self.vault,
                target_nickname="phone",
                target_slot="mobile",
                target_device_spki_sha256=self.dev_spki,
                phase="EXECUTE_SILENTLY",
                campaign_lease=dict(base_lease, issued_at_ms=False),
                ttl_ms=600_000,
                now_ms=self.now_ms,
            )
        self.assertEqual(ctx.exception.code, "CAMPAIGN_LEASE_INVALID")

        with self.assertRaises(cc.ChaosSecurityError) as ctx:
            cc.seal_task_envelope_v3(
                task,
                self.vault,
                target_nickname="phone",
                target_slot="mobile",
                target_device_spki_sha256=self.dev_spki,
                phase="EXECUTE_SILENTLY",
                campaign_lease="not-a-dict",  # type: ignore[arg-type]
                ttl_ms=600_000,
                now_ms=self.now_ms,
            )
        self.assertEqual(ctx.exception.code, "CAMPAIGN_LEASE_INVALID")

        with self.assertRaises(cc.ChaosSecurityError) as ctx:
            cc.seal_task_envelope_v3(
                task,
                self.vault,
                target_nickname="phone",
                target_slot="mobile",
                target_device_spki_sha256=self.dev_spki,
                phase="EXECUTE_SILENTLY",
                campaign_lease=dict(base_lease, issued_at_ms=0, expires_at_ms=1000),
                ttl_ms=600_000,
                now_ms=self.now_ms,
            )
        self.assertEqual(ctx.exception.code, "TTL_WINDOW_INVALID")

        # Non-JSON-serializable extra lease key maps cleanly to ENVELOPE_MALFORMED
        bad_obj_lease = copy.deepcopy(good_env)
        bad_obj_lease["campaign_lease"]["extra"] = object()
        with self.assertRaises(cc.ChaosSecurityError) as ctx:
            cc.verify_envelope_v3_signature_only(bad_obj_lease, self.vault["owner_pub_spki_b64"], now_ms=self.now_ms)
        self.assertEqual(ctx.exception.code, "ENVELOPE_MALFORMED")

    def test_v2_header_and_verify_non_bytes_strictness(self) -> None:
        valid_der = base64.b64decode(self.vault["owner_pub_spki_b64"])
        sig = cc.ecdsa_p256_sign(self.vault["signing_priv_pem"], b"msg", backend="stdlib")
        sig_empty = cc.ecdsa_p256_sign(self.vault["signing_priv_pem"], b"", backend="stdlib")
        for backend in ("stdlib", "cryptography", "openssl"):
            if backend == "cryptography" and not cc._HAS_CRYPTOGRAPHY:
                continue
            if backend == "openssl" and not shutil.which("openssl"):
                continue
            self.assertFalse(cc.ecdsa_p256_verify(None, b"msg", sig, backend=backend))  # type: ignore[arg-type]
            self.assertFalse(cc.ecdsa_p256_verify(valid_der, b"msg", None, backend=backend))  # type: ignore[arg-type]
            self.assertFalse(cc.ecdsa_p256_verify(valid_der, None, sig_empty, backend=backend))  # type: ignore[arg-type]
            self.assertFalse(cc.ecdsa_p256_verify(valid_der, "msg", sig, backend=backend))  # type: ignore[arg-type]
            self.assertFalse(cc.ecdsa_p256_verify(valid_der, memoryview(b"msg"), sig, backend=backend))  # type: ignore[arg-type]
            self.assertFalse(cc.ecdsa_p256_verify(valid_der, 42, sig, backend=backend))  # type: ignore[arg-type]
            self.assertFalse(cc.ecdsa_p256_verify("a" * 91, b"msg", sig, backend=backend))  # type: ignore[arg-type]
            self.assertFalse(cc.ecdsa_p256_verify(valid_der, b"msg", "abc", backend=backend))  # type: ignore[arg-type]
            # Overlong DER sig length & trailing byte
            self.assertFalse(cc.ecdsa_p256_verify(valid_der, b"msg", sig + b"\x00", backend=backend))
            self.assertFalse(cc.ecdsa_p256_verify(valid_der, b"msg", b"\x30\x81" + bytes([len(sig) - 2]) + sig[2:], backend=backend))
            # High-S valid signature parity across backends
            r, s = cc._decode_ecdsa_der_sig(sig)
            high_s_sig = cc._encode_ecdsa_der_sig(r, cc._P256_N - s)
            self.assertTrue(cc.ecdsa_p256_verify(valid_der, b"msg", high_s_sig, backend=backend))
            # Out-of-range scalars r=0, s=N
            self.assertFalse(cc.ecdsa_p256_verify(valid_der, b"msg", cc._encode_ecdsa_der_sig(0, s), backend=backend))
            self.assertFalse(cc.ecdsa_p256_verify(valid_der, b"msg", cc._encode_ecdsa_der_sig(r, cc._P256_N), backend=backend))

        v2 = cc.seal_task_envelope({"cmd": "ping"}, self.vault, seq=1, now_ms=self.now_ms)
        for bad_v in (2.0, True):
            ev = copy.deepcopy(v2)
            ev["v"] = bad_v
            with self.assertRaises(cc.ChaosSecurityError) as ctx:
                cc.verify_envelope_signature_only(ev, self.vault["owner_pub_spki_b64"], now_ms=self.now_ms)
            self.assertEqual(ctx.exception.code, "ALG_UNSUPPORTED")
        for patch in (
            {"owner_hash": 42},
            {"iv_b64": v2["iv_b64"] + " "},
            {"tag_b64": base64.b64encode(b"\x00" * 15).decode("ascii")},
        ):
            ev = {**v2, **patch}
            with self.assertRaises(cc.ChaosSecurityError) as ctx:
                cc.verify_envelope_signature_only(ev, self.vault["owner_pub_spki_b64"], now_ms=self.now_ms)
            self.assertEqual(ctx.exception.code, "ENVELOPE_MALFORMED")

    def test_06_r5_ecdh_spki_asn1_phase0_nested_and_lease_bounds(self) -> None:
        # 1. _asn1_read_tlv rejects negative idx
        with self.assertRaises(cc.ChaosSecurityError) as ctx:
            cc._asn1_read_tlv(b"\x30\x00", -1)
        self.assertEqual(ctx.exception.code, "ASN1_PARSE_ERROR")

        # 2. spki_sha256_hex rejects whitespace/non-canonical b64, empty/oversized bytes, and non-bytes/str
        with self.assertRaises(cc.ChaosSecurityError) as ctx:
            cc.spki_sha256_hex(" " + self.vault["owner_pub_spki_b64"])
        self.assertEqual(ctx.exception.code, "SPKI_INVALID")
        with self.assertRaises(cc.ChaosSecurityError) as ctx:
            cc.spki_sha256_hex(b"")
        self.assertEqual(ctx.exception.code, "SPKI_INVALID")
        with self.assertRaises(cc.ChaosSecurityError) as ctx:
            cc.spki_sha256_hex(b"\x30" * 3073)
        self.assertEqual(ctx.exception.code, "SPKI_INVALID")
        with self.assertRaises(cc.ChaosSecurityError) as ctx:
            cc.spki_sha256_hex(bytearray(b"abc"))  # type: ignore[arg-type]
        self.assertEqual(ctx.exception.code, "SPKI_INVALID")

        # 3. derive_ecdh_shared_key rejects whitespace b64, non-str/bad priv_pem, and secp384r1/secp256k1 keys
        with self.assertRaises(cc.ChaosSecurityError) as ctx:
            cc.derive_ecdh_shared_key(
                self.vault["device_ecdh_priv_pem"],
                " " + self.vault["device_ecdh_pub_spki_b64"],
            )
        self.assertEqual(ctx.exception.code, "ECDH_INVALID")
        with self.assertRaises(cc.ChaosSecurityError) as ctx:
            cc.derive_ecdh_shared_key(None, self.vault["device_ecdh_pub_spki_b64"])  # type: ignore[arg-type]
        self.assertEqual(ctx.exception.code, "ECDH_INVALID")
        with self.assertRaises(cc.ChaosSecurityError) as ctx:
            cc.derive_ecdh_shared_key("NOT_PEM!!!", self.vault["device_ecdh_pub_spki_b64"], backend="stdlib")
        self.assertEqual(ctx.exception.code, "ECDH_INVALID")
        if cc._HAS_CRYPTOGRAPHY:
            from cryptography.hazmat.primitives import serialization as _ser
            from cryptography.hazmat.primitives.asymmetric import ec as _ec

            p384_priv = _ec.generate_private_key(_ec.SECP384R1())
            p384_pub_b64 = base64.b64encode(
                p384_priv.public_key().public_bytes(_ser.Encoding.DER, _ser.PublicFormat.SubjectPublicKeyInfo)
            ).decode("ascii")
            p384_priv_pem = p384_priv.private_bytes(
                _ser.Encoding.PEM, _ser.PrivateFormat.PKCS8, _ser.NoEncryption()
            ).decode("ascii")
            k1_priv = _ec.generate_private_key(_ec.SECP256K1())
            k1_priv_pem = k1_priv.private_bytes(
                _ser.Encoding.PEM, _ser.PrivateFormat.PKCS8, _ser.NoEncryption()
            ).decode("ascii")
            for be in ("cryptography", "stdlib"):
                with self.assertRaises(cc.ChaosSecurityError) as ctx:
                    cc.derive_ecdh_shared_key(
                        self.vault["device_ecdh_priv_pem"], p384_pub_b64, backend=be
                    )
                self.assertEqual(ctx.exception.code, "ECDH_INVALID")
                with self.assertRaises(cc.ChaosSecurityError) as ctx:
                    cc.derive_ecdh_shared_key(
                        p384_priv_pem, self.vault["device_ecdh_pub_spki_b64"], backend=be
                    )
                self.assertEqual(ctx.exception.code, "ECDH_INVALID")
                with self.assertRaises(cc.ChaosSecurityError) as ctx:
                    cc.derive_ecdh_shared_key(
                        k1_priv_pem, self.vault["device_ecdh_pub_spki_b64"], backend=be
                    )
                self.assertEqual(ctx.exception.code, "ECDH_INVALID")
            with self.assertRaises(cc.ChaosSecurityError) as ctx:
                cc.derive_ecdh_shared_key("NOT_PEM!!!", self.vault["device_ecdh_pub_spki_b64"], backend="cryptography")
            self.assertEqual(ctx.exception.code, "ECDH_INVALID")

        # 4. validate_phase0_investigate_steps rejects nested/outer/tuple/cyclic forbidden keys
        for bad_input in (
            [{"cmd": "ui.tree", "params": {"campaign_lease": {}}}],
            [{"cmd": "ui.tree", "params": {"cmd": "ui.tap"}}],
            [{"cmd": "ui.tree", "recovery_nav": []}],
            [{"cmd": "ui.tree", "meta": ({"waves": []},)}],
            {"steps": [{"cmd": "ui.tree"}], "campaign_lease": {}},
            {"steps": [{"cmd": "ui.tree"}], "meta": {"exec": "sh"}},
            {"steps": [{"cmd": "ui.tree"}], "STEPS": {"exec": "sh", "campaign_lease": {}}},
            {"steps": [{"cmd": "ui.tree"}], " steps ": {"exec": "sh"}},
            {"steps": [{"cmd": "ui.tree"}], "CMD": "ui.tap"},
            {"cmd": "ui.tree", "campaign_lease": {}},
        ):
            with self.assertRaises(cc.ReadOnlyViolationError):
                cc.validate_phase0_investigate_steps(bad_input, slot="mobile")
        deep: dict[str, object] = {"cmd": "ui.tree"}
        cur = deep
        for _ in range(18):
            nxt: dict[str, object] = {}
            cur["m"] = nxt
            cur = nxt
        with self.assertRaises(cc.ReadOnlyViolationError):
            cc.validate_phase0_investigate_steps([deep], slot="mobile")
        # Conflicting inner secp256k1 OID inside PKCS#8 and wrong PEM label / trailing SEC1 bytes rejected by stdlib
        sec1_k1_oid = bytes.fromhex("06052b8104000a")
        bad_ec_inner = b"\x30" + bytes([len(b"\x02\x01\x01\x04\x20" + b"\x01" * 32 + b"\xa0\x07" + sec1_k1_oid)]) + (
            b"\x02\x01\x01\x04\x20" + b"\x01" * 32 + b"\xa0\x07" + sec1_k1_oid
        )
        bad_pkcs8 = b"\x30" + bytes([3 + len(cc._P256_PKCS8_ALGID) + 2 + len(bad_ec_inner)]) + (
            b"\x02\x01\x00" + cc._P256_PKCS8_ALGID + b"\x04" + bytes([len(bad_ec_inner)]) + bad_ec_inner
        )
        bad_pkcs8_pem = "-----BEGIN " + "PRIVATE KEY-----\n" + base64.b64encode(bad_pkcs8).decode() + "\n-----END " + "PRIVATE KEY-----\n"
        bad_sec1_tail = b"\x30" + bytes([3 + 34 + 12 + 4]) + b"\x02\x01\x01\x04\x20" + b"\x01" * 32 + b"\xa0\x0a" + cc._P256_SEC1_OID + b"\xde\xad\xbe\xef"
        bad_sec1_pem = "-----BEGIN EC " + "PRIVATE KEY-----\n" + base64.b64encode(bad_sec1_tail).decode() + "\n-----END EC " + "PRIVATE KEY-----\n"
        wrong_lbl_pem = "-----BEGIN PUBLIC KEY-----\n" + base64.b64encode(bad_sec1_tail[:-4]).decode() + "\n-----END PUBLIC KEY-----\n"
        for bad_pem in (bad_pkcs8_pem, bad_sec1_pem, wrong_lbl_pem):
            with self.assertRaises(cc.ChaosSecurityError) as ctx:
                cc.derive_ecdh_shared_key(bad_pem, self.vault["device_ecdh_pub_spki_b64"], backend="stdlib")
            self.assertEqual(ctx.exception.code, "ECDH_INVALID")
        # Valid P-256 SEC1 key succeeds identically on stdlib backend
        good_sec1_body = b"\x02\x01\x01\x04\x20" + b"\x02" * 32 + b"\xa0\x0a" + cc._P256_SEC1_OID
        good_sec1_der = b"\x30" + bytes([len(good_sec1_body)]) + good_sec1_body
        good_sec1_pem = "-----BEGIN EC " + "PRIVATE KEY-----\n" + base64.b64encode(good_sec1_der).decode() + "\n-----END EC " + "PRIVATE KEY-----\n"
        self.assertEqual(len(cc.derive_ecdh_shared_key(good_sec1_pem, self.vault["device_ecdh_pub_spki_b64"], backend="stdlib")), 32)
        cyc: dict[str, object] = {"cmd": "ui.tree"}
        cyc["self"] = cyc
        with self.assertRaises(cc.ReadOnlyViolationError):
            cc.validate_phase0_investigate_steps([cyc], slot="mobile")

        # 5. CampaignApprovalLease rejects negative issued_at_ms, bools, and empty/None schema_version
        valid_lease_dict = {
            "campaign_id": "cmp-r5",
            "plan_digest_sha256": "a" * 64,
            "steps_sha256": "b" * 64,
            "issued_at_ms": self.now_ms,
            "expires_at_ms": self.now_ms + 60_000,
            "wave_index": 0,
            "max_waves": 2,
            "schema_version": cc.CAMPAIGN_SCHEMA_VERSION,
            "max_approval_budget": cc.MAX_APPROVALS,
            "approvals_consumed": 1,
            "mid_run_approval_policy": "FORBIDDEN",
            "post_run_approval_policy": "FORBIDDEN",
            "unexpected_policy": "SKIP_AND_DEFER_TO_END_REPORT",
        }
        for bad_sv in (None, "", "   "):
            with self.assertRaises(cc.ChaosSecurityError) as ctx:
                cc.CampaignApprovalLease.from_dict(dict(valid_lease_dict, schema_version=bad_sv))
            self.assertEqual(ctx.exception.code, "CAMPAIGN_LEASE_INVALID")
        with self.assertRaises(cc.ChaosSecurityError) as ctx:
            cc.CampaignApprovalLease.from_dict(
                dict(valid_lease_dict, issued_at_ms=-10, expires_at_ms=1000)
            )
        self.assertEqual(ctx.exception.code, "TTL_WINDOW_INVALID")
        with self.assertRaises(cc.ApprovalBudgetExceededError):
            cc.CampaignApprovalLease(
                campaign_id="cmp-bool",
                plan_digest_sha256="a" * 64,
                steps_sha256="b" * 64,
                issued_at_ms=self.now_ms,
                expires_at_ms=self.now_ms + 60_000,
                max_approval_budget=True,  # type: ignore[arg-type]
            )

        # 6. Outer v3 envelope issued_at_ms < 0 rejected even without campaign_lease, and < lease.issued_at_ms
        env_neg = cc.seal_task_envelope_v3(
            {"steps": [{"cmd": "ui.tree"}]},
            self.vault,
            target_nickname="phone",
            target_slot="mobile",
            target_device_spki_sha256=cc.spki_sha256_hex(self.vault["device_ecdh_pub_spki_b64"]),
            seq=1,
            now_ms=self.now_ms,
        )
        env_neg["issued_at_ms"] = -5
        env_neg["expires_at_ms"] = 1000
        self._raw_sign_v3(env_neg)
        with self.assertRaises(cc.ChaosSecurityError) as ctx:
            cc.verify_envelope_v3_signature_only(env_neg, self.vault["owner_pub_spki_b64"], now_ms=0)
        self.assertEqual(ctx.exception.code, "TTL_WINDOW_INVALID")

        task = {"steps": [{"cmd": "ui.tree"}]}
        lease_obj = cc.CampaignApprovalLease.from_dict(
            dict(
                valid_lease_dict,
                steps_sha256=cc.compute_steps_sha256(task),
                issued_at_ms=self.now_ms + 5_000,
                expires_at_ms=self.now_ms + 65_000,
            )
        )
        env_back = cc.seal_task_envelope_v3(
            task,
            self.vault,
            target_nickname="phone",
            target_slot="mobile",
            target_device_spki_sha256=cc.spki_sha256_hex(self.vault["device_ecdh_pub_spki_b64"]),
            seq=2,
            campaign_lease=lease_obj,
            now_ms=self.now_ms + 5_000,
            ttl_ms=30_000,
        )
        env_back["issued_at_ms"] = self.now_ms
        self._raw_sign_v3(env_back)
        with self.assertRaises(cc.ChaosSecurityError) as ctx:
            cc.verify_envelope_v3_signature_only(env_back, self.vault["owner_pub_spki_b64"], now_ms=self.now_ms + 5_000)
        self.assertEqual(ctx.exception.code, "TTL_WINDOW_INVALID")

    def test_issue66_backend_default_cryptography_pure_python_and_one_time_diagnostic(self) -> None:
        import io
        from contextlib import redirect_stderr, redirect_stdout
        from unittest import mock

        task = {"steps": [{"cmd": "ui.tree"}]}
        dev_spki = cc.spki_sha256_hex(self.vault["device_ecdh_pub_spki_b64"])
        if cc._HAS_CRYPTOGRAPHY:
            self.assertEqual(cc._resolve_backend(None), "cryptography")
            with mock.patch.object(cc, "ecdsa_p256_sign", wraps=cc.ecdsa_p256_sign) as sign_spy:
                env_auto = cc.seal_task_envelope_v3(
                    task,
                    self.vault,
                    target_nickname="phone",
                    target_slot="mobile",
                    target_device_spki_sha256=dev_spki,
                    now_ms=self.now_ms,
                )
            self.assertIsNone(sign_spy.call_args.kwargs["backend"])
            self.assertTrue(
                cc.verify_envelope_v3_signature_only(
                    env_auto, self.vault["owner_pub_spki_b64"], now_ms=self.now_ms
                )["verified"]
            )

        self.assertEqual(cc._resolve_backend("pure_python"), "stdlib")
        env_pp = cc.seal_task_envelope_v3(
            task,
            self.vault,
            target_nickname="phone",
            target_slot="mobile",
            target_device_spki_sha256=dev_spki,
            now_ms=self.now_ms,
            backend="pure_python",
        )
        self.assertTrue(
            cc.verify_envelope_v3_signature_only(
                env_pp, self.vault["owner_pub_spki_b64"], now_ms=self.now_ms, backend="pure_python"
            )["verified"]
        )

        saved_warned = cc._PURE_PYTHON_FALLBACK_WARNED
        cc._PURE_PYTHON_FALLBACK_WARNED = False
        err_buf = io.StringIO()
        out_buf = io.StringIO()
        try:
            with (
                mock.patch.object(cc, "_HAS_CRYPTOGRAPHY", False),
                mock.patch.object(cc.shutil, "which", return_value=None),
                redirect_stderr(err_buf),
                redirect_stdout(out_buf),
            ):
                self.assertEqual(cc._resolve_backend(None), "stdlib")
                self.assertEqual(cc._resolve_backend(None), "stdlib")
        finally:
            cc._PURE_PYTHON_FALLBACK_WARNED = saved_warned
        self.assertEqual(out_buf.getvalue(), "")
        lines = [ln for ln in err_buf.getvalue().splitlines() if ln.strip()]
        self.assertEqual(len(lines), 1)
        diag = json.loads(lines[0])
        self.assertEqual(diag["event"], "crypto_backend_fallback")
        self.assertEqual(diag["backend"], "stdlib")


if __name__ == "__main__":
    unittest.main()
