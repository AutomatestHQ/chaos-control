#!/usr/bin/env python3
"""Tests for relay commit-derived CalVer (Wave 1) and PeerStreamCapabilityCert + PoP (Wave 2)."""

from __future__ import annotations

import asyncio
import base64
import concurrent.futures
import hashlib
import json
import os
import secrets
import sys
import tempfile
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from unittest import mock

_REPO_ROOT = Path(__file__).resolve().parents[2]
_RELAY_DIR = Path(__file__).resolve().parents[1]
for p in (str(_REPO_ROOT), str(_RELAY_DIR)):
    if p not in sys.path:
        sys.path.insert(0, p)

import chaos_control_relay as relay  # noqa: E402
try:
    from security import chaos_crypto as cc  # noqa: E402
except ModuleNotFoundError:
    cc = None  # type: ignore[assignment]


_P256_P = relay._P256_P
_P256_N = relay._P256_N
_P256_G = (relay._P256_GX, relay._P256_GY)


def _der_int(val: int) -> bytes:
    raw = val.to_bytes(max(1, (val.bit_length() + 7) // 8), "big")
    if raw[0] & 0x80:
        raw = b"\x00" + raw
    return b"\x02" + bytes([len(raw)]) + raw


def _stdlib_test_keygen() -> tuple[int, bytes]:
    d = int.from_bytes(os.urandom(32), "big") % (_P256_N - 1) + 1
    pt = relay._p256_scalar_mul(d, _P256_G)
    assert pt is not None
    spki_der = relay._P256_SPKI_PREFIX + b"\x04" + pt[0].to_bytes(32, "big") + pt[1].to_bytes(32, "big")
    return d, spki_der


def _stdlib_test_sign(d: int, data: bytes) -> bytes:
    z = int.from_bytes(hashlib.sha256(data).digest(), "big")
    while True:
        k = int.from_bytes(os.urandom(32), "big") % (_P256_N - 1) + 1
        pt = relay._p256_scalar_mul(k, _P256_G)
        if pt is None:
            continue
        r = pt[0] % _P256_N
        if r == 0:
            continue
        s = (pow(k, -1, _P256_N) * (z + r * d)) % _P256_N
        if s == 0:
            continue
        if s > _P256_N // 2:
            s = _P256_N - s
        body = _der_int(r) + _der_int(s)
        return b"\x30" + bytes([len(body)]) + body


def _make_keypair() -> tuple[str | int, bytes]:
    if cc is not None:
        return cc.generate_p256_keypair()
    return _stdlib_test_keygen()


def _issue_cert_any(
    *,
    owner_priv: str | int,
    owner_spki_der: bytes,
    viewer_spki_der: bytes,
    host_scope: str,
    allowed_ops: tuple[str, ...],
    ttl_ms: int,
    cert_epoch: int,
    now_ms: int,
    enrolled_device_spki_sha256: str | None = None,
) -> dict:
    if cc is not None:
        return cc.issue_peer_stream_cert(
            owner_priv_pem=str(owner_priv),
            owner_spki_pem=_spki_der_to_pem(owner_spki_der),
            viewer_device_spki_pem=_spki_der_to_pem(viewer_spki_der),
            host_scope=host_scope,
            allowed_ops=allowed_ops,
            ttl_ms=ttl_ms,
            cert_epoch=cert_epoch,
            now_ms=now_ms,
            enrolled_device_spki_sha256=enrolled_device_spki_sha256,
        )
    claims: dict = {
        "allowed_ops": sorted(set(allowed_ops)),
        "cert_epoch": cert_epoch,
        "expires_at_ms": now_ms + ttl_ms,
        "host_scope": host_scope,
        "issued_at_ms": now_ms,
        "owner_spki_sha256": hashlib.sha256(owner_spki_der).hexdigest(),
        "schema": "chaos-peer-stream-cert/v1",
        "viewer_device_spki_sha256": hashlib.sha256(viewer_spki_der).hexdigest(),
    }
    if enrolled_device_spki_sha256 is not None:
        claims["enrolled_device_spki_sha256"] = enrolled_device_spki_sha256
    sig_der = _stdlib_test_sign(int(owner_priv), relay._canonical_stream_json_bytes(claims))
    return {**claims, "signature_b64": base64.b64encode(sig_der).decode("ascii")}


def _sign_pop_any(
    *,
    viewer_priv: str | int,
    viewer_spki_der: bytes,
    cmd: str,
    target_host: str,
    generation_epoch: int = 1,
    challenge_nonce: str | None = None,
    ts_ms: int,
) -> dict:
    if cc is not None:
        return cc.sign_stream_pop(
            viewer_priv_pem=str(viewer_priv),
            viewer_device_spki_pem=_spki_der_to_pem(viewer_spki_der),
            cmd=cmd,
            target_host=target_host,
            generation_epoch=generation_epoch,
            challenge_nonce=challenge_nonce,
            ts_ms=ts_ms,
        )
    nonce = challenge_nonce or ("stdlib-nonce-" + os.urandom(12).hex())
    claims = {
        "challenge_nonce": nonce,
        "cmd": cmd,
        "generation_epoch": generation_epoch,
        "target_host": target_host,
        "ts_ms": ts_ms,
        "viewer_device_spki_b64": base64.b64encode(viewer_spki_der).decode("ascii"),
    }
    sig_der = _stdlib_test_sign(int(viewer_priv), relay._canonical_stream_json_bytes(claims))
    return {**claims, "pop_sig_b64": base64.b64encode(sig_der).decode("ascii")}


def _spki_der_to_pem(spki_der: bytes) -> str:
    b64 = base64.b64encode(spki_der).decode("ascii")
    lines = [b64[i : i + 64] for i in range(0, len(b64), 64)]
    return "\n".join(["-----BEGIN PUBLIC KEY-----", *lines, "-----END PUBLIC KEY-----", ""])


def _http_json(
    method: str,
    url: str,
    payload: dict | None = None,
    headers: dict[str, str] | None = None,
) -> tuple[int, dict]:
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    req_headers = {"Content-Type": "application/json"}
    if headers:
        req_headers.update(headers)
    req = urllib.request.Request(url, data=data, headers=req_headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", errors="replace")
        try:
            return exc.code, json.loads(body)
        except json.JSONDecodeError:
            return exc.code, {"raw": body}


class _FakeWriter:
    def __init__(self) -> None:
        self.frames: list[bytes] = []
        self._closing = False

    def is_closing(self) -> bool:
        return self._closing

    def write(self, data: bytes) -> None:
        self.frames.append(bytes(data))

    async def drain(self) -> None:
        return None

    def close(self) -> None:
        self._closing = True

    async def wait_closed(self) -> None:
        return None

    def decoded_json_frames(self) -> list[dict]:
        out: list[dict] = []
        for raw in self.frames:
            if len(raw) < 2:
                continue
            plen = raw[1] & 0x7F
            off = 2
            if plen == 126:
                plen = int.from_bytes(raw[2:4], "big")
                off = 4
            elif plen == 127:
                plen = int.from_bytes(raw[2:10], "big")
                off = 10
            out.append(json.loads(raw[off : off + plen].decode("utf-8")))
        return out


class TestRelayCalVerWave1(unittest.TestCase):
    def test_calver_env_override(self) -> None:
        sha = secrets.token_hex(20)
        with mock.patch.dict(
            os.environ,
            {
                "CHAOS_CONTROL_DERIVED_VERSION": "v4.20261229.3",
                "RENDER_GIT_COMMIT": sha,
            },
            clear=False,
        ):
            ver, got_sha = relay._resolve_relay_calver()
        self.assertEqual(ver, "4.20261229.3")
        self.assertEqual(got_sha, sha)

    def test_calver_release_meta_file_standalone_fallback(self) -> None:
        sha = secrets.token_hex(12)
        with tempfile.TemporaryDirectory() as td:
            meta_path = Path(td) / "RELEASE_META.json"
            meta_path.write_text(
                json.dumps({"version": "4.20261228.7", "commit_sha": sha}),
                encoding="utf-8",
            )
            env_patch = {
                "CHAOS_CONTROL_RELEASE_META_PATH": str(meta_path),
            }
            orig_env = dict(os.environ)
            try:
                os.environ.pop("CHAOS_CONTROL_DERIVED_VERSION", None)
                os.environ.pop("RENDER_GIT_COMMIT", None)
                os.environ.update(env_patch)
                with mock.patch.dict(sys.modules, {"core.version_resolver": None}):
                    ver, got_sha = relay._resolve_relay_calver()
            finally:
                os.environ.clear()
                os.environ.update(orig_env)
        self.assertEqual(ver, "4.20261228.7")
        self.assertEqual(got_sha, sha)

    def test_calver_rejects_invalid_env_and_sha(self) -> None:
        orig_env = dict(os.environ)
        try:
            os.environ["CHAOS_CONTROL_DERIVED_VERSION"] = "not-a-version;rm"
            os.environ["RENDER_GIT_COMMIT"] = "XYZ-INVALID"
            ver, got_sha = relay._resolve_relay_calver()
        finally:
            os.environ.clear()
            os.environ.update(orig_env)
        self.assertNotEqual(ver, "not-a-version;rm")
        self.assertNotEqual(got_sha, "XYZ-INVALID")


@unittest.skipIf(cc is None, "security.chaos_crypto blocked in standalone relay CI")
class TestBoundedReplayCacheAndCryptoGuard(unittest.TestCase):
    def test_bounded_replay_cache_concurrent_threads(self) -> None:
        cache = cc.BoundedReplayCache(max_entries=256)
        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
            results = list(pool.map(lambda _: cache.check_and_record("shared-nonce-0001"), range(64)))
        self.assertEqual(sum(1 for r in results if r), 1)
        self.assertTrue(cache.contains("shared-nonce-0001"))
        self.assertEqual(cache.size(), 1)

        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
            uniq = list(pool.map(lambda i: cache.check_and_record(f"uniq-{i}"), range(100)))
        self.assertTrue(all(uniq))
        self.assertEqual(cache.size(), 101)

    def test_require_compiled_cryptography_guard(self) -> None:
        with mock.patch.object(cc, "_HAS_CRYPTOGRAPHY", True):
            self.assertEqual(cc.require_compiled_cryptography(), {"ok": True, "backend": "cryptography"})
        with mock.patch.object(cc, "_HAS_CRYPTOGRAPHY", False):
            with mock.patch.dict(os.environ, {"CHAOS_ALLOW_PURE_PYTHON_TEST_CRYPTO": ""}, clear=False):
                with self.assertRaises(cc.ChaosSecurityError) as ctx:
                    cc.require_compiled_cryptography()
                self.assertEqual(ctx.exception.code, "CRYPTO_BACKEND_COMPILED_REQUIRED")
                self.assertEqual(
                    cc.require_compiled_cryptography(allow_pure_python_test_crypto=True),
                    {"ok": True, "backend": "stdlib_test"},
                )
            with mock.patch.dict(os.environ, {"CHAOS_ALLOW_PURE_PYTHON_TEST_CRYPTO": "1"}, clear=False):
                self.assertEqual(cc.require_compiled_cryptography(), {"ok": True, "backend": "stdlib_test"})


@unittest.skipIf(cc is None, "security.chaos_crypto blocked in standalone relay CI")
class TestPeerStreamCapabilityCertWave2(unittest.TestCase):
    def setUp(self) -> None:
        self.owner_priv_pem, self.owner_spki_der = cc.generate_p256_keypair()
        self.owner_spki_pem = _spki_der_to_pem(self.owner_spki_der)
        self.owner_spki_b64 = base64.b64encode(self.owner_spki_der).decode("ascii")

        self.viewer_priv_pem, self.viewer_spki_der = cc.generate_p256_keypair()
        self.viewer_spki_pem = _spki_der_to_pem(self.viewer_spki_der)
        self.viewer_spki_sha256 = hashlib.sha256(self.viewer_spki_der).hexdigest()

        self.other_priv_pem, self.other_spki_der = cc.generate_p256_keypair()
        self.other_spki_pem = _spki_der_to_pem(self.other_spki_der)

        self.now_ms = 1_767_000_000_000

    def _issue(self, **overrides) -> dict:
        kwargs = {
            "owner_priv_pem": self.owner_priv_pem,
            "owner_spki_pem": self.owner_spki_pem,
            "viewer_device_spki_pem": self.viewer_spki_pem,
            "host_scope": "dev-linux-host01",
            "allowed_ops": ("stream.start", "stream.input", "stream.stop", "stream.status"),
            "ttl_ms": 600_000,
            "cert_epoch": 2,
            "now_ms": self.now_ms,
        }
        kwargs.update(overrides)
        return cc.issue_peer_stream_cert(**kwargs)

    def _pop(self, **overrides) -> dict:
        kwargs = {
            "viewer_priv_pem": self.viewer_priv_pem,
            "viewer_device_spki_pem": self.viewer_spki_pem,
            "cmd": "stream.start",
            "target_host": "dev-linux-host01",
            "generation_epoch": 1,
            "ts_ms": self.now_ms,
        }
        kwargs.update(overrides)
        return cc.sign_stream_pop(**kwargs)

    def test_happy_path_crypto_and_stdlib_parity(self) -> None:
        cert = self._issue()
        pop = self._pop()
        cache = cc.BoundedReplayCache(max_entries=32)

        res = cc.verify_peer_stream_auth(
            cert=cert,
            pop=pop,
            owner_spki_pem=self.owner_spki_pem,
            expected_cmd="stream.start",
            expected_host="dev-linux-host01",
            min_cert_epoch=2,
            replay_cache=cache,
            now_ms=self.now_ms,
        )
        self.assertTrue(res["ok"])
        self.assertEqual(res["auth_mode"], "peer_stream_cert_pop")
        self.assertEqual(res["viewer_device_spki_sha256"], self.viewer_spki_sha256)
        self.assertEqual(res["cert_epoch"], 2)

        stdlib_res = relay._verify_peer_stream_auth_stdlib(
            cert=cert,
            pop=pop,
            owner_spki_b64=self.owner_spki_b64,
            expected_cmd="stream.start",
            expected_host="dev-linux-host01",
            min_cert_epoch=2,
            now_ms=self.now_ms,
        )
        self.assertTrue(stdlib_res["ok"])
        self.assertEqual(stdlib_res["viewer_device_spki_sha256"], self.viewer_spki_sha256)

    def test_expired_cert_rejected(self) -> None:
        cert = self._issue(ttl_ms=10_000, now_ms=self.now_ms - 20_000)
        pop = self._pop()
        with self.assertRaises(cc.ChaosSecurityError) as ctx:
            cc.verify_peer_stream_auth(
                cert=cert,
                pop=pop,
                owner_spki_pem=self.owner_spki_pem,
                expected_cmd="stream.start",
                expected_host="dev-linux-host01",
                now_ms=self.now_ms,
            )
        self.assertEqual(ctx.exception.code, "STREAM_CERT_EXPIRED")
        with self.assertRaisesRegex(ValueError, "STREAM_CERT_EXPIRED"):
            relay._verify_peer_stream_auth_stdlib(
                cert=cert,
                pop=pop,
                owner_spki_b64=self.owner_spki_b64,
                expected_cmd="stream.start",
                expected_host="dev-linux-host01",
                now_ms=self.now_ms,
            )

    def test_revoked_spki_rejected(self) -> None:
        cert = self._issue()
        pop = self._pop()
        with self.assertRaises(cc.ChaosSecurityError) as ctx:
            cc.verify_peer_stream_auth(
                cert=cert,
                pop=pop,
                owner_spki_pem=self.owner_spki_pem,
                expected_cmd="stream.start",
                expected_host="dev-linux-host01",
                revoked_spkis=[self.viewer_spki_sha256.upper()],
                now_ms=self.now_ms,
            )
        self.assertEqual(ctx.exception.code, "STREAM_CERT_REVOKED")
        with self.assertRaisesRegex(ValueError, "STREAM_CERT_REVOKED"):
            relay._verify_peer_stream_auth_stdlib(
                cert=cert,
                pop=pop,
                owner_spki_b64=self.owner_spki_b64,
                expected_cmd="stream.start",
                expected_host="dev-linux-host01",
                revoked_spkis={self.viewer_spki_sha256},
                now_ms=self.now_ms,
            )

    def test_min_cert_epoch_revoked_rejected(self) -> None:
        cert = self._issue(cert_epoch=2)
        pop = self._pop()
        with self.assertRaises(cc.ChaosSecurityError) as ctx:
            cc.verify_peer_stream_auth(
                cert=cert,
                pop=pop,
                owner_spki_pem=self.owner_spki_pem,
                expected_cmd="stream.start",
                expected_host="dev-linux-host01",
                min_cert_epoch=3,
                now_ms=self.now_ms,
            )
        self.assertEqual(ctx.exception.code, "STREAM_CERT_EPOCH_REVOKED")

    def test_replayed_nonce_rejected(self) -> None:
        cert = self._issue()
        pop = self._pop(challenge_nonce="fixed-nonce-1234567890")
        cache = cc.BoundedReplayCache(max_entries=32)
        cc.verify_peer_stream_auth(
            cert=cert,
            pop=pop,
            owner_spki_pem=self.owner_spki_pem,
            expected_cmd="stream.start",
            expected_host="dev-linux-host01",
            replay_cache=cache,
            now_ms=self.now_ms,
        )
        with self.assertRaises(cc.ChaosSecurityError) as ctx:
            cc.verify_peer_stream_auth(
                cert=cert,
                pop=pop,
                owner_spki_pem=self.owner_spki_pem,
                expected_cmd="stream.start",
                expected_host="dev-linux-host01",
                replay_cache=cache,
                now_ms=self.now_ms,
            )
        self.assertEqual(ctx.exception.code, "STREAM_POP_REPLAYED")

    def test_wrong_host_scope_rejected(self) -> None:
        cert = self._issue(host_scope="dev-linux-host01")
        pop = self._pop(target_host="dev-linux-host02")
        with self.assertRaises(cc.ChaosSecurityError) as ctx:
            cc.verify_peer_stream_auth(
                cert=cert,
                pop=pop,
                owner_spki_pem=self.owner_spki_pem,
                expected_cmd="stream.start",
                expected_host="dev-linux-host02",
                now_ms=self.now_ms,
            )
        self.assertEqual(ctx.exception.code, "STREAM_CERT_SCOPE_FORBIDDEN")

    def test_non_stream_commands_rejected_fail_closed(self) -> None:
        cert = self._issue()
        pop = self._pop()
        for bad_cmd in ("desktop.exec", "shell.exec", "cli.exec_scoped", "tap"):
            with self.assertRaises(cc.ChaosSecurityError) as ctx:
                self._issue(allowed_ops=(bad_cmd,))
            self.assertEqual(ctx.exception.code, "STREAM_CERT_SCOPE_FORBIDDEN")
            with self.assertRaises(cc.ChaosSecurityError) as ctx:
                self._pop(cmd=bad_cmd)
            self.assertEqual(ctx.exception.code, "STREAM_CERT_SCOPE_FORBIDDEN")
            with self.assertRaises(cc.ChaosSecurityError) as ctx:
                cc.verify_peer_stream_auth(
                    cert=cert,
                    pop=pop,
                    owner_spki_pem=self.owner_spki_pem,
                    expected_cmd=bad_cmd,
                    expected_host="dev-linux-host01",
                    now_ms=self.now_ms,
                )
            self.assertEqual(ctx.exception.code, "STREAM_CERT_SCOPE_FORBIDDEN")
            with self.assertRaisesRegex(ValueError, "STREAM_CERT_SCOPE_FORBIDDEN"):
                relay._verify_peer_stream_auth_stdlib(
                    cert=cert,
                    pop=pop,
                    owner_spki_b64=self.owner_spki_b64,
                    expected_cmd=bad_cmd,
                    expected_host="dev-linux-host01",
                    now_ms=self.now_ms,
                )

    def test_empty_target_host_rejected(self) -> None:
        for bad_host in ("", "   "):
            with self.assertRaises(cc.ChaosSecurityError) as ctx:
                self._pop(target_host=bad_host)
            self.assertEqual(ctx.exception.code, "STREAM_POP_INVALID")

    def test_bool_int_and_wrong_device_key_and_pop_skew_rejected(self) -> None:
        cert = self._issue()
        bad_cert = dict(cert, cert_epoch=True)
        pop = self._pop()
        with self.assertRaises(cc.ChaosSecurityError) as ctx:
            cc.verify_peer_stream_cert(bad_cert, owner_spki_pem=self.owner_spki_pem, now_ms=self.now_ms)
        self.assertEqual(ctx.exception.code, "STREAM_CERT_INVALID")

        wrong_pop = cc.sign_stream_pop(
            viewer_priv_pem=self.other_priv_pem,
            viewer_device_spki_pem=self.other_spki_pem,
            cmd="stream.start",
            target_host="dev-linux-host01",
            ts_ms=self.now_ms,
        )
        with self.assertRaises(cc.ChaosSecurityError) as ctx:
            cc.verify_peer_stream_auth(
                cert=cert,
                pop=wrong_pop,
                owner_spki_pem=self.owner_spki_pem,
                expected_cmd="stream.start",
                expected_host="dev-linux-host01",
                now_ms=self.now_ms,
            )
        self.assertEqual(ctx.exception.code, "STREAM_POP_SPKI_MISMATCH")

        stale_pop = self._pop(ts_ms=self.now_ms - 300_000)
        with self.assertRaises(cc.ChaosSecurityError) as ctx:
            cc.verify_peer_stream_auth(
                cert=cert,
                pop=stale_pop,
                owner_spki_pem=self.owner_spki_pem,
                expected_cmd="stream.start",
                expected_host="dev-linux-host01",
                now_ms=self.now_ms,
            )
        self.assertEqual(ctx.exception.code, "STREAM_POP_EXPIRED")


class TestRelayEndpointsCalVerAndPeerStreamCert(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self._tmpdir = tempfile.TemporaryDirectory()
        self.token = secrets.token_hex(24)
        self.owner_priv_pem, self.owner_spki_der = _make_keypair()
        self.owner_spki_b64 = base64.b64encode(self.owner_spki_der).decode("ascii")

        self.viewer_priv_pem, self.viewer_spki_der = _make_keypair()
        self.viewer_sha = hashlib.sha256(self.viewer_spki_der).hexdigest()

        _, host_spki_der = _make_keypair()
        self.host_sha = hashlib.sha256(host_spki_der).hexdigest()

        self.viewer_id = f"dev-android-{self.viewer_sha[:12]}"
        self.host_id = f"dev-linux-{self.host_sha[:12]}"

        self._orig_env = dict(os.environ)
        os.environ["RELAY_API_TOKEN"] = self.token
        os.environ["OWNER_ECDSA_SPKI_B64"] = self.owner_spki_b64
        os.environ["CHAOS_REQUIRE_E2EE_V2"] = "1"
        os.environ["CHAOS_DEVICES_STATE_FILE"] = str(Path(self._tmpdir.name) / "devices.json")
        os.environ["CHAOS_RELAY_AUDIT_PATH"] = str(Path(self._tmpdir.name) / "audit.jsonl")
        os.environ.pop("CHAOS_REVOKED_SPKIS", None)
        os.environ.pop("CHAOS_MIN_STREAM_CERT_EPOCH", None)

        self.state = relay.RelayState(
            self.token,
            devices_state_path=Path(self._tmpdir.name) / "devices.json",
            access_audit_path=Path(self._tmpdir.name) / "audit.jsonl",
        )
        now_ms = self.state.now_ms()
        self.state.fleet_peers[self.viewer_id] = {
            "device_id": self.viewer_id,
            "slot": "mobile",
            "nickname": "viewer-phone",
            "platform": "android",
            "spki_sha256": self.viewer_sha,
            "last_seen_ms": now_ms,
        }
        self.state.fleet_peers[self.host_id] = {
            "device_id": self.host_id,
            "slot": "desktop",
            "nickname": "host-desk",
            "platform": "linux",
            "spki_sha256": self.host_sha,
            "last_seen_ms": now_ms,
        }

        self.server = await asyncio.start_server(
            lambda r, w: relay.handle_client(self.state, r, w),
            "127.0.0.1",
            0,
        )
        port = self.server.sockets[0].getsockname()[1]
        self.base_url = f"http://127.0.0.1:{port}"
        self.auth_headers = {"Authorization": f"Bearer {self.token}"}

    async def asyncTearDown(self) -> None:
        self.server.close()
        await self.server.wait_closed()
        os.environ.clear()
        os.environ.update(self._orig_env)
        self._tmpdir.cleanup()

    def _cert_and_pop(self, cmd: str, *, ttl_ms: int = 600_000, cert_epoch: int = 1, now_ms: int | None = None, host_scope: str | None = None, nonce: str | None = None):
        ts = self.state.now_ms() if now_ms is None else now_ms
        cert = _issue_cert_any(
            owner_priv=self.owner_priv_pem,
            owner_spki_der=self.owner_spki_der,
            viewer_spki_der=self.viewer_spki_der,
            host_scope=self.host_id if host_scope is None else host_scope,
            allowed_ops=("stream.start", "stream.input", "stream.stop", "stream.status"),
            ttl_ms=ttl_ms,
            cert_epoch=cert_epoch,
            now_ms=ts,
        )
        pop = _sign_pop_any(
            viewer_priv=self.viewer_priv_pem,
            viewer_spki_der=self.viewer_spki_der,
            cmd=cmd,
            target_host=self.host_id,
            generation_epoch=1,
            challenge_nonce=nonce,
            ts_ms=ts,
        )
        return cert, pop

    async def test_devices_and_health_expose_calver_and_fleet(self) -> None:
        code, body = await asyncio.to_thread(_http_json, "GET", f"{self.base_url}/devices", None, self.auth_headers)
        self.assertEqual(code, 200)
        self.assertEqual(body["relay_version"], relay.RELAY_VERSION)
        self.assertEqual(body["protocol_version"], "1.3.0")
        self.assertIn("relay_commit_sha", body)
        self.assertIsInstance(body.get("fleet"), dict)
        peers = body["fleet"].get("peers")
        self.assertIsInstance(peers, list)
        self.assertGreaterEqual(len(peers), 2)

        hcode, hbody = await asyncio.to_thread(_http_json, "GET", f"{self.base_url}/health", None, self.auth_headers)
        self.assertEqual(hcode, 200)
        self.assertEqual(hbody["relay_version"], relay.RELAY_VERSION)
        self.assertEqual(hbody["protocol_version"], "1.3.0")
        self.assertIn("relay_commit_sha", hbody)
        self.assertIsInstance(hbody["fleet"]["peers"], list)

    async def test_http_stream_start_and_input_with_peer_stream_cert_and_rpc_denied(self) -> None:
        self.state.fleet_writers[self.host_id] = _FakeWriter()  # type: ignore[assignment]
        hdrs = {**self.auth_headers, "x-chaos-device-id": self.viewer_id}

        # Missing cert+PoP and missing ChaosEnvelope -> 403
        code, body = await asyncio.to_thread(
            _http_json,
            "POST",
            f"{self.base_url}/stream/start",
            {"src_device_id": self.viewer_id, "host_device_id": self.host_id, "request_control": True},
            hdrs,
        )
        self.assertEqual(code, 403)
        self.assertEqual(body["error_code"], "ERR_HTTP_STREAM_MUTATION_FORBIDDEN")

        # Valid cert+PoP on /stream/start -> 200
        start_cert, start_pop = self._cert_and_pop("stream.start", nonce="http-start-nonce-0001")
        code, body = await asyncio.to_thread(
            _http_json,
            "POST",
            f"{self.base_url}/stream/start",
            {
                "src_device_id": self.viewer_id,
                "host_device_id": self.host_id,
                "request_control": True,
                "peer_stream_cert": start_cert,
                "stream_pop": start_pop,
            },
            hdrs,
        )
        self.assertEqual(code, 200, body)
        self.assertTrue(body["ok"])

        # Replay same PoP on /stream/start -> 409 STREAM_POP_REPLAYED
        code, body = await asyncio.to_thread(
            _http_json,
            "POST",
            f"{self.base_url}/stream/start",
            {
                "src_device_id": self.viewer_id,
                "host_device_id": self.host_id,
                "request_control": True,
                "peer_stream_cert": start_cert,
                "stream_pop": start_pop,
            },
            hdrs,
        )
        self.assertEqual(code, 409, body)
        self.assertEqual(body["error_code"], "STREAM_POP_REPLAYED")

        # Valid fresh PoP on /stream/input -> 200
        in_cert, in_pop = self._cert_and_pop("stream.input", nonce="http-input-nonce-0002")
        code, body = await asyncio.to_thread(
            _http_json,
            "POST",
            f"{self.base_url}/stream/input",
            {
                "src_device_id": self.viewer_id,
                "host_device_id": self.host_id,
                "dst_device_id": self.host_id,
                "generation_epoch": 1,
                "peer_stream_cert": in_cert,
                "stream_pop": in_pop,
            },
            hdrs,
        )
        self.assertEqual(code, 200, body)
        self.assertTrue(body["ok"])

        # Wrong host_scope -> 403 STREAM_CERT_SCOPE_FORBIDDEN
        bad_scope_cert, bad_scope_pop = self._cert_and_pop(
            "stream.input",
            host_scope="dev-linux-other999",
            nonce="http-badscope-nonce-0003",
        )
        code, body = await asyncio.to_thread(
            _http_json,
            "POST",
            f"{self.base_url}/stream/input",
            {
                "src_device_id": self.viewer_id,
                "host_device_id": self.host_id,
                "generation_epoch": 1,
                "peer_stream_cert": bad_scope_cert,
                "stream_pop": bad_scope_pop,
            },
            hdrs,
        )
        self.assertEqual(code, 403, body)
        self.assertEqual(body["error_code"], "STREAM_CERT_SCOPE_FORBIDDEN")

        # Expired cert -> 403 STREAM_CERT_EXPIRED
        exp_cert, exp_pop = self._cert_and_pop(
            "stream.input",
            ttl_ms=5_000,
            now_ms=self.state.now_ms() - 10_000,
            nonce="http-expired-nonce-0004",
        )
        exp_pop["ts_ms"] = self.state.now_ms()
        exp_pop = _sign_pop_any(
            viewer_priv=self.viewer_priv_pem,
            viewer_spki_der=self.viewer_spki_der,
            cmd="stream.input",
            target_host=self.host_id,
            generation_epoch=1,
            challenge_nonce="http-expired-nonce-0004",
            ts_ms=self.state.now_ms(),
        )
        code, body = await asyncio.to_thread(
            _http_json,
            "POST",
            f"{self.base_url}/stream/input",
            {
                "src_device_id": self.viewer_id,
                "host_device_id": self.host_id,
                "generation_epoch": 1,
                "peer_stream_cert": exp_cert,
                "stream_pop": exp_pop,
            },
            hdrs,
        )
        self.assertEqual(code, 403, body)
        self.assertEqual(body["error_code"], "STREAM_CERT_EXPIRED")

        # /rpc must NEVER accept peer_stream_cert + stream_pop
        rpc_cert, rpc_pop = self._cert_and_pop("stream.start", nonce="http-rpc-denied-0005")
        code, body = await asyncio.to_thread(
            _http_json,
            "POST",
            f"{self.base_url}/rpc",
            {
                "cmd": "desktop.exec",
                "peer_stream_cert": rpc_cert,
                "stream_pop": rpc_pop,
            },
            self.auth_headers,
        )
        self.assertEqual(code, 403, body)
        self.assertFalse(body.get("ok", True))

    async def test_ws_sealed_stream_accepts_cert_pop_and_forwards_intact(self) -> None:
        viewer_w = _FakeWriter()
        host_w = _FakeWriter()
        self.state.fleet_writers[self.viewer_id] = viewer_w  # type: ignore[assignment]
        self.state.fleet_writers[self.host_id] = host_w  # type: ignore[assignment]

        # Without cert+PoP -> UNLEASED_MUTATION_FORBIDDEN
        denied = await relay._handle_ws_stream_message(
            self.state,
            viewer_w,  # type: ignore[arg-type]
            "mobile",
            {"type": "stream.start", "host_device_id": self.host_id, "request_control": True},
            authed_device_id=self.viewer_id,
        )
        self.assertFalse(denied["ok"])
        self.assertEqual(denied["error_code"], "UNLEASED_MUTATION_FORBIDDEN")

        # Valid cert+PoP -> accepted and forwarded intact
        cert, pop = self._cert_and_pop("stream.start", cert_epoch=2, nonce="ws-start-nonce-0001")
        ok_start = await relay._handle_ws_stream_message(
            self.state,
            viewer_w,  # type: ignore[arg-type]
            "mobile",
            {
                "type": "stream.start",
                "host_device_id": self.host_id,
                "request_control": True,
                "peer_stream_cert": cert,
                "stream_pop": pop,
            },
            authed_device_id=self.viewer_id,
        )
        self.assertTrue(ok_start["ok"], ok_start)
        fwd_frames = host_w.decoded_json_frames()
        self.assertEqual(len(fwd_frames), 1)
        self.assertEqual(fwd_frames[0]["peer_stream_cert"], cert)
        self.assertEqual(fwd_frames[0]["stream_pop"], pop)

        # Replay on WS -> STREAM_POP_REPLAYED
        replay_res = await relay._handle_ws_stream_message(
            self.state,
            viewer_w,  # type: ignore[arg-type]
            "mobile",
            {
                "type": "stream.start",
                "host_device_id": self.host_id,
                "request_control": True,
                "peer_stream_cert": cert,
                "stream_pop": pop,
            },
            authed_device_id=self.viewer_id,
        )
        self.assertFalse(replay_res["ok"])
        self.assertEqual(replay_res["error_code"], "STREAM_POP_REPLAYED")

        # Bumped CHAOS_MIN_STREAM_CERT_EPOCH -> STREAM_CERT_EPOCH_REVOKED
        in_cert, in_pop = self._cert_and_pop("stream.input", cert_epoch=2, nonce="ws-input-epoch-0002")
        with mock.patch.dict(os.environ, {"CHAOS_MIN_STREAM_CERT_EPOCH": "3"}, clear=False):
            ep_res = await relay._handle_ws_stream_message(
                self.state,
                viewer_w,  # type: ignore[arg-type]
                "mobile",
                {
                    "type": "stream.input",
                    "host_device_id": self.host_id,
                    "dst_device_id": self.host_id,
                    "generation_epoch": 1,
                    "peer_stream_cert": in_cert,
                    "stream_pop": in_pop,
                },
                authed_device_id=self.viewer_id,
            )
        self.assertFalse(ep_res["ok"])
        self.assertEqual(ep_res["error_code"], "STREAM_CERT_EPOCH_REVOKED")

        # Revoked SPKI env -> STREAM_CERT_REVOKED
        with mock.patch.dict(os.environ, {"CHAOS_REVOKED_SPKIS": self.viewer_sha}, clear=False):
            rev_res = await relay._handle_ws_stream_message(
                self.state,
                viewer_w,  # type: ignore[arg-type]
                "mobile",
                {
                    "type": "stream.input",
                    "host_device_id": self.host_id,
                    "dst_device_id": self.host_id,
                    "generation_epoch": 1,
                    "peer_stream_cert": in_cert,
                    "stream_pop": in_pop,
                },
                authed_device_id=self.viewer_id,
            )
        self.assertFalse(rev_res["ok"])
        self.assertEqual(rev_res["error_code"], "STREAM_CERT_REVOKED")

        # Valid stream.input forwarded intact
        ok_in = await relay._handle_ws_stream_message(
            self.state,
            viewer_w,  # type: ignore[arg-type]
            "mobile",
            {
                "type": "stream.input",
                "host_device_id": self.host_id,
                "dst_device_id": self.host_id,
                "generation_epoch": 1,
                "peer_stream_cert": in_cert,
                "stream_pop": in_pop,
            },
            authed_device_id=self.viewer_id,
        )
        self.assertTrue(ok_in["ok"], ok_in)
        self.assertTrue(ok_in["routed"])
        fwd_frames = host_w.decoded_json_frames()
        self.assertEqual(len(fwd_frames), 2)
        self.assertEqual(fwd_frames[1]["peer_stream_cert"], in_cert)
        self.assertEqual(fwd_frames[1]["stream_pop"], in_pop)

    async def test_ws_mobile_forwarding_stamps_authoritative_src_nickname_and_overwrites_spoof(self) -> None:
        viewer_w = _FakeWriter()
        host_w = _FakeWriter()
        self.state.desktop_writer = host_w  # type: ignore[assignment]
        self.state.fleet_writers[self.host_id] = host_w  # type: ignore[assignment]
        self.state.fleet_writer_identities[self.host_id] = {"slot": "desktop", "writer": host_w}
        self.state.fleet_writers[self.viewer_id] = viewer_w  # type: ignore[assignment]
        self.state.mobile_writers["op13"] = viewer_w  # type: ignore[assignment]
        msess = self.state._ensure_mobile_session("op13", primary=False)
        msess["subslot_device_id"] = "sub-op13"

        # 1. stream.cert_request: server-authoritative src_nickname from state._nickname_for_mobile_writer
        #    overwrites any client-supplied spoofed src_nickname and even stale ws_nickname!
        cert_req_res = await relay._handle_ws_stream_cert_message(
            self.state,
            viewer_w,  # type: ignore[arg-type]
            "mobile",
            {
                "type": "stream.cert_request",
                "request_id": "req-spoof-1",
                "viewer_nickname": "OnePlus CPH2649",
                "viewer_device_spki_b64": "AAAA",
                "nonce": "0123456789abcdef0123456789abcdef",
                "ts_ms": self.state.now_ms(),
                "pop_sig_b64": "BBBB",
                "auth_mac_hex": "a" * 64,
                "host_device_id": self.host_id,
                "src_nickname": "phone-primary",
                "src_subslot_device_id": "spoofed-subslot",
            },
            authed_device_id=self.viewer_id,
            ws_nickname="stale-nick",
        )
        self.assertIsNone(cert_req_res)
        frames = host_w.decoded_json_frames()
        self.assertEqual(len(frames), 1)
        self.assertEqual(frames[0]["type"], "stream.cert_request")
        self.assertEqual(frames[0]["src_nickname"], "op13")
        self.assertEqual(frames[0]["src_subslot_device_id"], "sub-op13")

        # 2. stream.start: overwrites spoofed src_nickname & subslot_device_id with authoritative writer values
        cert, pop = self._cert_and_pop("stream.start", cert_epoch=2, nonce="ws-spoof-start-0001")
        start_res = await relay._handle_ws_stream_message(
            self.state,
            viewer_w,  # type: ignore[arg-type]
            "mobile",
            {
                "type": "stream.start",
                "host_device_id": self.host_id,
                "request_control": True,
                "src_nickname": "phone-primary",
                "src_subslot_device_id": "spoofed-subslot",
                "subslot_device_id": "spoofed-subslot-2",
                "peer_stream_cert": cert,
                "stream_pop": pop,
            },
            authed_device_id=self.viewer_id,
            ws_nickname="stale-nick",
        )
        self.assertTrue(start_res["ok"], start_res)
        frames = host_w.decoded_json_frames()
        self.assertEqual(len(frames), 2)
        self.assertEqual(frames[1]["type"], "stream.start")
        self.assertEqual(frames[1]["src_nickname"], "op13")
        self.assertEqual(frames[1]["src_subslot_device_id"], "sub-op13")
        self.assertNotIn("subslot_device_id", frames[1])

        # 3. Non-WS / unregistered writer (even if stale ws_nickname is passed):
        #    strips spoofed src_nickname / subslot and does NOT leak primary or stale nickname.
        http_w = _FakeWriter()
        cert2, pop2 = self._cert_and_pop("stream.start", cert_epoch=2, nonce="http-strip-start-0002")
        http_res = await relay._handle_ws_stream_message(
            self.state,
            http_w,  # type: ignore[arg-type]
            "mobile",
            {
                "type": "stream.start",
                "host_device_id": self.host_id,
                "request_control": False,
                "src_nickname": "op13",
                "src_subslot_device_id": "spoofed-subslot",
                "subslot_device_id": "spoofed-subslot-2",
                "peer_stream_cert": cert2,
                "stream_pop": pop2,
            },
            authed_device_id=self.viewer_id,
            ws_nickname="stale-evicted-nick",
        )
        self.assertTrue(http_res["ok"], http_res)
        frames = host_w.decoded_json_frames()
        self.assertEqual(len(frames), 3)
        self.assertNotIn("src_nickname", frames[2])
        self.assertNotIn("src_subslot_device_id", frames[2])
        self.assertNotIn("subslot_device_id", frames[2])

        # 4. Unregistered writer on stream.cert_request strips spoofed fields and does NOT leak stale ws_nickname
        unreg_cert_res = await relay._handle_ws_stream_cert_message(
            self.state,
            http_w,  # type: ignore[arg-type]
            "mobile",
            {
                "type": "stream.cert_request",
                "request_id": "req-unreg-1",
                "viewer_nickname": "OnePlus CPH2649",
                "viewer_device_spki_b64": "AAAA",
                "nonce": "0123456789abcdef0123456789abcdef",
                "ts_ms": self.state.now_ms(),
                "pop_sig_b64": "BBBB",
                "auth_mac_hex": "b" * 64,
                "host_device_id": self.host_id,
                "src_nickname": "op13",
                "src_subslot_device_id": "spoofed-subslot",
            },
            authed_device_id=self.viewer_id,
            ws_nickname="stale-evicted-nick",
        )
        self.assertIsNone(unreg_cert_res)
        frames = host_w.decoded_json_frames()
        self.assertEqual(len(frames), 4)
        self.assertEqual(frames[3]["type"], "stream.cert_request")
        self.assertNotIn("src_nickname", frames[3])
        self.assertNotIn("src_subslot_device_id", frames[3])

    def test_dual_key_enrolled_spki_stdlib_and_sender_binding(self) -> None:
        _, enrolled_spki_der = _make_keypair()
        enrolled_sha = hashlib.sha256(enrolled_spki_der).hexdigest()
        _, other_spki_der = _make_keypair()
        other_sha = hashlib.sha256(other_spki_der).hexdigest()
        now_ms = self.state.now_ms()

        cert = _issue_cert_any(
            owner_priv=self.owner_priv_pem,
            owner_spki_der=self.owner_spki_der,
            viewer_spki_der=self.viewer_spki_der,
            host_scope="*",
            allowed_ops=("stream.start", "stream.input", "stream.stop", "stream.status"),
            ttl_ms=600_000,
            cert_epoch=2,
            now_ms=now_ms,
            enrolled_device_spki_sha256=enrolled_sha,
        )
        pop = _sign_pop_any(
            viewer_priv=self.viewer_priv_pem,
            viewer_spki_der=self.viewer_spki_der,
            cmd="stream.start",
            target_host=self.host_id,
            generation_epoch=1,
            ts_ms=now_ms,
            challenge_nonce="dual-key-nonce-0001",
        )

        # Valid dual-key cert verified by stdlib fallback
        stdlib_res = relay._verify_peer_stream_auth_stdlib(
            cert=cert,
            pop=pop,
            owner_spki_b64=self.owner_spki_b64,
            expected_cmd="stream.start",
            expected_host=self.host_id,
            min_cert_epoch=2,
            now_ms=now_ms,
        )
        self.assertTrue(stdlib_res["ok"])
        self.assertEqual(stdlib_res["viewer_device_spki_sha256"], self.viewer_sha)
        self.assertEqual(stdlib_res["enrolled_device_spki_sha256"], enrolled_sha)

        # Revoked enrolled_device_spki_sha256 rejected
        with self.assertRaisesRegex(ValueError, "STREAM_CERT_REVOKED"):
            relay._verify_peer_stream_auth_stdlib(
                cert=cert,
                pop=pop,
                owner_spki_b64=self.owner_spki_b64,
                expected_cmd="stream.start",
                expected_host=self.host_id,
                revoked_spkis={enrolled_sha},
                min_cert_epoch=2,
                now_ms=now_ms,
            )

        # Tampered enrolled_device_spki_sha256 rejected
        bad_cert = dict(cert, enrolled_device_spki_sha256=other_sha)
        with self.assertRaisesRegex(ValueError, "STREAM_CERT_INVALID"):
            relay._verify_peer_stream_auth_stdlib(
                cert=bad_cert,
                pop=pop,
                owner_spki_b64=self.owner_spki_b64,
                expected_cmd="stream.start",
                expected_host=self.host_id,
                min_cert_epoch=2,
                now_ms=now_ms,
            )

        # Sender SPKI binding accepts enrolled SPKI match, rejects unrelated SPKI
        enrolled_dev_id = f"dev-android-{enrolled_sha[:12]}"
        self.state.fleet_peers[enrolled_dev_id] = {
            "device_id": enrolled_dev_id,
            "slot": "mobile",
            "nickname": "dual-key-phone",
            "platform": "android",
            "spki_sha256": enrolled_sha,
            "last_seen_ms": now_ms,
        }
        ok, err_code, _ = relay._verify_peer_cert_sender_spki(self.state, stdlib_res, enrolled_dev_id)
        self.assertTrue(ok, err_code)

        other_dev_id = f"dev-android-{other_sha[:12]}"
        self.state.fleet_peers[other_dev_id] = {
            "device_id": other_dev_id,
            "slot": "mobile",
            "nickname": "other-phone",
            "platform": "android",
            "spki_sha256": other_sha,
            "last_seen_ms": now_ms,
        }
        ok2, err_code2, _ = relay._verify_peer_cert_sender_spki(self.state, stdlib_res, other_dev_id)
        self.assertFalse(ok2)
        self.assertEqual(err_code2, "STREAM_CERT_SENDER_SPKI_MISMATCH")


if __name__ == "__main__":
    unittest.main()
