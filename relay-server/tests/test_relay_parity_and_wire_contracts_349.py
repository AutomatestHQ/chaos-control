# SPDX-License-Identifier: Apache-2.0
"""Cross-boundary wire contract, replay cache, blind E2EE, and relay parity gate tests (#349)."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import http.server
import json
import os
from pathlib import Path
import secrets
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[2]
RELAY_DIR = REPO_ROOT / "relay-server"
CI_DIR = REPO_ROOT / "scripts" / "ci"

for _p in (str(RELAY_DIR), str(CI_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import chaos_control_relay as relay  # noqa: E402
import check_relay_deployment_parity as dep_parity  # noqa: E402
import check_relay_parity as parity_gate  # noqa: E402

TEST_SECRET = secrets.token_hex(24)


def _der_encode_int(val: int) -> bytes:
    raw = val.to_bytes((val.bit_length() + 7) // 8 or 1, "big")
    if raw[0] & 0x80:
        raw = b"\x00" + raw
    return b"\x02" + bytes([len(raw)]) + raw


def _der_encode_sig(r: int, s: int) -> bytes:
    body = _der_encode_int(r) + _der_encode_int(s)
    return b"\x30" + bytes([len(body)]) + body


def _make_stdlib_p256_keypair() -> tuple[int, bytes, str]:
    """Generate a P-256 test keypair using relay's pure-stdlib curve primitives."""
    while True:
        d = secrets.randbelow(relay._P256_N - 1) + 1
        pt = relay._p256_scalar_mul(d, (relay._P256_GX, relay._P256_GY))
        if pt is not None:
            spki_der = relay._P256_SPKI_PREFIX + b"\x04" + pt[0].to_bytes(32, "big") + pt[1].to_bytes(32, "big")
            return d, spki_der, base64.b64encode(spki_der).decode("ascii")


def _stdlib_p256_sign(priv_d: int, msg: bytes) -> bytes:
    z = int.from_bytes(hashlib.sha256(msg).digest(), "big")
    while True:
        k = secrets.randbelow(relay._P256_N - 1) + 1
        R = relay._p256_scalar_mul(k, (relay._P256_GX, relay._P256_GY))
        if R is None:
            continue
        r = R[0] % relay._P256_N
        if r == 0:
            continue
        s = (pow(k, -1, relay._P256_N) * (z + r * priv_d)) % relay._P256_N
        if s == 0:
            continue
        if s > relay._P256_N // 2:
            s = relay._P256_N - s
        return _der_encode_sig(r, s)


def _issue_test_cert_and_pop(
    *,
    owner_d: int,
    owner_spki_der: bytes,
    viewer_d: int,
    viewer_spki_der: bytes,
    cmd: str = "stream.start",
    host_scope: str = "desk-alpha",
    target_host: str = "desk-alpha",
    allowed_ops: list[str] | None = None,
    now_ms: int,
    cert_ttl_ms: int = 3600_000,
    pop_ts_ms: int | None = None,
    challenge_nonce: str | None = None,
    cert_epoch: int = 1,
) -> tuple[dict[str, object], dict[str, object]]:
    ops = sorted(set(allowed_ops or ["stream.start", "stream.stop", "stream.frame", "stream.input", "stream.status"]))
    cert_claims = {
        "allowed_ops": ops,
        "cert_epoch": cert_epoch,
        "expires_at_ms": now_ms + cert_ttl_ms,
        "host_scope": host_scope,
        "issued_at_ms": now_ms,
        "owner_spki_sha256": hashlib.sha256(owner_spki_der).hexdigest(),
        "schema": relay._PEER_STREAM_CERT_SCHEMA,
        "viewer_device_spki_sha256": hashlib.sha256(viewer_spki_der).hexdigest(),
    }
    cert_sig = _stdlib_p256_sign(owner_d, relay._canonical_stream_json_bytes(cert_claims))
    cert = {**cert_claims, "signature_b64": base64.b64encode(cert_sig).decode("ascii")}

    viewer_spki_b64 = base64.b64encode(viewer_spki_der).decode("ascii")
    pop_claims = {
        "challenge_nonce": challenge_nonce or f"nonce-{secrets.token_hex(12)}",
        "cmd": cmd,
        "generation_epoch": 1,
        "target_host": target_host,
        "ts_ms": now_ms if pop_ts_ms is None else pop_ts_ms,
        "viewer_device_spki_b64": viewer_spki_b64,
    }
    pop_sig = _stdlib_p256_sign(viewer_d, relay._canonical_stream_json_bytes(pop_claims))
    pop = {**pop_claims, "pop_sig_b64": base64.b64encode(pop_sig).decode("ascii")}
    return cert, pop


class _MockDriftHandler(http.server.BaseHTTPRequestHandler):
    payload_by_path: dict[str, dict[str, object]] = {}

    def do_GET(self) -> None:  # noqa: N802
        body = self.payload_by_path.get(self.path, {"ok": False})
        raw = json.dumps(body).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        return


class TestRelayParityAndWireContracts349(unittest.TestCase):
    def test_static_relay_parity_gate_passes(self) -> None:
        relay_path = RELAY_DIR / "chaos_control_relay.py"
        result = parity_gate.check_parity(relay_path)
        self.assertTrue(result["ok"], f"check_relay_parity failed: {result}")
        self.assertEqual(result["status"], "ok")
        self.assertTrue(result["relay"]["has_replay_cache_full_marker"])
        self.assertTrue(result["relay"]["has_relay_calver_symbols"])
        self.assertEqual(result["relay"]["forbidden_decrypt_calls"], [])
        self.assertTrue(bool(result["relay"]["blind_e2ee_profile"]))

    def test_static_parity_gate_rejects_decrypt_and_missing_calver(self) -> None:
        relay_path = RELAY_DIR / "chaos_control_relay.py"
        src = relay_path.read_text(encoding="utf-8")
        with tempfile.TemporaryDirectory() as td:
            bad = Path(td) / "relay_bad.py"
            bad.write_text(
                src.replace(
                    "RELAY_VERSION, RELAY_COMMIT_SHA = _resolve_relay_calver()",
                    "LEGACY_VER = '1.3.0'",
                    1,
                )
                + "\ndef _bad_leak(x):\n    return decrypt_envelope(x)\n",
                encoding="utf-8",
            )
            res = parity_gate.check_parity(bad)
            self.assertFalse(res["ok"])
            self.assertTrue(any("RELAY_VERSION" in e for e in res["errors"]))
            self.assertTrue(any("decrypt_envelope" in e for e in res["errors"]))

    def test_peer_stream_cert_pop_stdlib_and_edge_parity(self) -> None:
        now_ms = int(time.time() * 1000)
        owner_d, owner_spki_der, owner_spki_b64 = _make_stdlib_p256_keypair()
        viewer_d, viewer_spki_der, _ = _make_stdlib_p256_keypair()
        other_d, other_spki_der, _ = _make_stdlib_p256_keypair()

        cert, pop = _issue_test_cert_and_pop(
            owner_d=owner_d,
            owner_spki_der=owner_spki_der,
            viewer_d=viewer_d,
            viewer_spki_der=viewer_spki_der,
            cmd="stream.start",
            host_scope="desk-alpha",
            target_host="desk-alpha",
            allowed_ops=["stream.start", "stream.stop"],
            now_ms=now_ms,
        )

        # Valid cert + PoP accepted by stdlib verifier and edge dispatcher (matches chaos_crypto if importable).
        std_res = relay._verify_peer_stream_auth_stdlib(
            cert=cert,
            pop=pop,
            owner_spki_b64=owner_spki_b64,
            expected_cmd="stream.start",
            expected_host="desk-alpha",
            now_ms=now_ms,
        )
        edge_res = relay._verify_peer_stream_auth_at_edge(
            cert=cert,
            pop=pop,
            owner_spki_b64=owner_spki_b64,
            expected_cmd="stream.start",
            expected_host="desk-alpha",
            now_ms=now_ms,
        )
        self.assertTrue(std_res["ok"])
        self.assertTrue(edge_res["ok"])
        self.assertEqual(std_res["viewer_device_spki_sha256"], edge_res["viewer_device_spki_sha256"])

        # Tampered cert signature rejected fail-closed.
        bad_sig_cert = dict(cert)
        sig_bytes = bytearray(base64.b64decode(str(cert["signature_b64"])))
        sig_bytes[-1] ^= 0xFF
        bad_sig_cert["signature_b64"] = base64.b64encode(bytes(sig_bytes)).decode("ascii")
        with self.assertRaises(Exception):
            relay._verify_peer_stream_auth_at_edge(
                cert=bad_sig_cert,
                pop=pop,
                owner_spki_b64=owner_spki_b64,
                expected_cmd="stream.start",
                expected_host="desk-alpha",
                now_ms=now_ms,
            )

        # Wrong host_scope rejected fail-closed.
        with self.assertRaises(Exception):
            relay._verify_peer_stream_auth_at_edge(
                cert=cert,
                pop=pop,
                owner_spki_b64=owner_spki_b64,
                expected_cmd="stream.start",
                expected_host="desk-beta",
                now_ms=now_ms,
            )

        # Wrong op (not in allowed_ops) rejected fail-closed.
        pop_input = dict(pop)
        pop_input["cmd"] = "stream.input"
        with self.assertRaises(Exception):
            relay._verify_peer_stream_auth_at_edge(
                cert=cert,
                pop=pop_input,
                owner_spki_b64=owner_spki_b64,
                expected_cmd="stream.input",
                expected_host="desk-alpha",
                now_ms=now_ms,
            )

        # Expired cert rejected fail-closed.
        exp_cert, exp_pop = _issue_test_cert_and_pop(
            owner_d=owner_d,
            owner_spki_der=owner_spki_der,
            viewer_d=viewer_d,
            viewer_spki_der=viewer_spki_der,
            now_ms=now_ms - 10_000,
            cert_ttl_ms=5_000,
            pop_ts_ms=now_ms,
        )
        with self.assertRaises(Exception):
            relay._verify_peer_stream_auth_at_edge(
                cert=exp_cert,
                pop=exp_pop,
                owner_spki_b64=owner_spki_b64,
                expected_cmd="stream.start",
                expected_host="desk-alpha",
                now_ms=now_ms,
            )

        # Expired PoP rejected fail-closed.
        old_cert, old_pop = _issue_test_cert_and_pop(
            owner_d=owner_d,
            owner_spki_der=owner_spki_der,
            viewer_d=viewer_d,
            viewer_spki_der=viewer_spki_der,
            now_ms=now_ms - 500_000,
            cert_ttl_ms=3600_000,
            pop_ts_ms=now_ms - 500_000,
        )
        with self.assertRaises(Exception):
            relay._verify_peer_stream_auth_at_edge(
                cert=old_cert,
                pop=old_pop,
                owner_spki_b64=owner_spki_b64,
                expected_cmd="stream.start",
                expected_host="desk-alpha",
                now_ms=now_ms,
            )

        # SPKI mismatch (cert issued to viewer, PoP signed by other) rejected fail-closed.
        _, mismatched_pop = _issue_test_cert_and_pop(
            owner_d=owner_d,
            owner_spki_der=owner_spki_der,
            viewer_d=other_d,
            viewer_spki_der=other_spki_der,
            now_ms=now_ms,
        )
        with self.assertRaises(Exception):
            relay._verify_peer_stream_auth_at_edge(
                cert=cert,
                pop=mismatched_pop,
                owner_spki_b64=owner_spki_b64,
                expected_cmd="stream.start",
                expected_host="desk-alpha",
                now_ms=now_ms,
            )

    def test_ttl_replay_cache_single_consume_eviction_and_full_fail_closed(self) -> None:
        state = relay.RelayState(TEST_SECRET)
        now_ms = 1_760_000_000_000
        viewer_sha = "a" * 64
        nonce = "pop-challenge-nonce-349-aaaa"

        # Single-consume stream_pop
        ok1, err1 = relay._record_consumed_stream_pop(state, viewer_sha, nonce, now_ms)
        self.assertTrue(ok1)
        self.assertEqual(err1, "")
        ok2, err2 = relay._record_consumed_stream_pop(state, viewer_sha, nonce, now_ms + 1_000)
        self.assertFalse(ok2)
        self.assertEqual(err2, "STREAM_POP_REPLAYED")

        # TTL expiry eviction allows fresh recording after expiry
        ok3, err3 = relay._record_consumed_stream_pop(state, viewer_sha, nonce, now_ms + 301_000)
        self.assertTrue(ok3)
        self.assertEqual(err3, "")

        # ChaosEnvelope v3 replay rejection and capacity exhaustion fail-closed
        state._consumed_stream_env_nonces.clear()
        with mock.patch.object(relay, "MAX_CONSUMED_STREAM_ENV_NONCES", 2):
            env1 = {"nonce_b64": "n1==", "task_id": "t1", "session_id": "s1", "seq": 1, "expires_at_ms": now_ms + 60_000}
            env2 = {"nonce_b64": "n2==", "task_id": "t2", "session_id": "s1", "seq": 2, "expires_at_ms": now_ms + 60_000}
            env3 = {"nonce_b64": "n3==", "task_id": "t3", "session_id": "s1", "seq": 3, "expires_at_ms": now_ms + 60_000}
            self.assertEqual(relay._record_consumed_stream_env_v3(state, env1, now_ms), (True, ""))
            self.assertEqual(relay._record_consumed_stream_env_v3(state, env1, now_ms + 1), (False, "ERR_STREAM_ENVELOPE_REPLAY"))
            self.assertEqual(relay._record_consumed_stream_env_v3(state, env2, now_ms + 1), (True, ""))
            self.assertEqual(relay._record_consumed_stream_env_v3(state, env3, now_ms + 1), (False, "ERR_STREAM_REPLAY_CACHE_FULL"))
            # Once expired entries evict, new envelope succeeds.
            self.assertEqual(relay._record_consumed_stream_env_v3(state, env3, now_ms + 61_000), (True, ""))

    def test_zero_plaintext_frame_leak_guard_and_sealed_rejection(self) -> None:
        self.assertIsNotNone(relay._stream_payload_has_forbidden_plaintext({"frame_b64": "AAAA"}))
        self.assertIsNotNone(relay._stream_payload_has_forbidden_plaintext({"nested": {"raw_pixels": "00"}}))
        self.assertIsNotNone(relay._stream_payload_has_forbidden_plaintext({"plaintext_keystrokes": "abc"}))
        self.assertIsNone(
            relay._stream_payload_has_forbidden_plaintext(
                {
                    "type": "stream.frame",
                    "e2ee_alg": "AES-256-GCM",
                    "e2ee_nonce_b64": "AAAAAAAAAAAAAAAA",
                    "e2ee_ciphertext_b64": "BBBBBBBBBBBBBBBB",
                }
            )
        )

        # In sealed mode, unsealed stream mutation must be rejected fail-closed.
        state = relay.RelayState(TEST_SECRET)
        _owner_d, _owner_der, owner_spki_b64 = _make_stdlib_p256_keypair()
        with mock.patch.dict(os.environ, {"CHAOS_REQUIRE_E2EE_V2": "1", "OWNER_ECDSA_SPKI_B64": owner_spki_b64}, clear=False):
            ok, err_code, _ = relay._verify_stream_lease_if_sealed(
                state,
                {"type": "stream.start", "host_device_id": "desk-alpha"},
                int(time.time() * 1000),
                host_id="desk-alpha",
            )
            self.assertFalse(ok)
            self.assertEqual(err_code, "UNLEASED_MUTATION_FORBIDDEN")

    def test_deployment_parity_live_relay_pass_and_mock_drift_fail(self) -> None:
        async def _run_live() -> dict[str, object]:
            with tempfile.TemporaryDirectory() as td:
                state = relay.RelayState(TEST_SECRET, access_audit_path=Path(td) / "audit.jsonl")
                server = await asyncio.start_server(
                    lambda r, w: relay.handle_client(state, r, w),
                    host="127.0.0.1",
                    port=0,
                )
                port = server.sockets[0].getsockname()[1]
                base_url = f"http://127.0.0.1:{port}"
                try:
                    # Run blocking urllib parity check on worker thread so event loop stays responsive.
                    res = await asyncio.to_thread(
                        dep_parity.verify_live_relay_parity,
                        base_url,
                        bearer_token=TEST_SECRET,
                        expected_version=relay.RELAY_VERSION,
                        expected_commit=relay.RELAY_COMMIT_SHA or None,
                    )
                    # Also exercise check_relay_parity CLI --live-url end-to-end.
                    env_patch = {"CHAOS_RELAY_SECRET": TEST_SECRET}
                    with mock.patch.dict(os.environ, env_patch, clear=False):
                        cli_args = [
                            "--relay",
                            str(RELAY_DIR / "chaos_control_relay.py"),
                            "--live-url",
                            base_url,
                            "--expected-version",
                            relay.RELAY_VERSION,
                        ]
                        if relay.RELAY_COMMIT_SHA:
                            cli_args.extend(["--expected-commit", relay.RELAY_COMMIT_SHA])
                        rc = await asyncio.to_thread(parity_gate.main, cli_args)
                    return {"res": res, "rc": rc}
                finally:
                    server.close()
                    await server.wait_closed()

        out = asyncio.run(_run_live())
        if dep_parity.is_valid_commit_calver(relay.RELAY_VERSION) and relay.RELAY_COMMIT_SHA:
            self.assertTrue(out["res"]["ok"], f"live relay parity failed: {out['res']}")
            self.assertEqual(out["rc"], 0)
        else:
            # If running in an environment where RELEASE_META/git fell back to static 1.3.0, fail closed.
            self.assertFalse(out["res"]["ok"])
            self.assertNotEqual(out["rc"], 0)

        # Drifted mock server returning static "1.3.0" or fleet=null MUST fail closed.
        httpd = http.server.HTTPServer(("127.0.0.1", 0), _MockDriftHandler)
        port = httpd.server_address[1]
        thread = threading.Thread(target=httpd.serve_forever, daemon=True)
        thread.start()
        try:
            _MockDriftHandler.payload_by_path = {
                "/health": {
                    "ok": True,
                    "relay_version": "1.3.0",
                    "relay_commit_sha": "deadbeef",
                    "blind_e2ee_profile": "1.2.0",
                    "fleet": {},
                },
                "/devices": {
                    "ok": True,
                    "relay_version": "1.3.0",
                    "relay_commit_sha": "deadbeef",
                    "fleet": None,
                },
            }
            drift_res = dep_parity.verify_live_relay_parity(
                f"http://127.0.0.1:{port}",
                bearer_token=TEST_SECRET,
                expected_version="4.20261229.1",
            )
            self.assertFalse(drift_res["ok"])
            # Missing relay_commit_sha on both /health and /devices MUST fail closed even without expected_commit.
            _MockDriftHandler.payload_by_path = {
                "/health": {
                    "ok": True,
                    "relay_version": "4.20261229.1",
                    "relay_commit_sha": "",
                    "blind_e2ee_profile": "1.2.0",
                    "fleet": {},
                },
                "/devices": {
                    "ok": True,
                    "relay_version": "4.20261229.1",
                    "relay_commit_sha": "",
                    "fleet": {},
                },
            }
            missing_sha_res = dep_parity.verify_live_relay_parity(
                f"http://127.0.0.1:{port}",
                bearer_token=TEST_SECRET,
                expected_version="4.20261229.1",
            )
            self.assertFalse(missing_sha_res["ok"])
            self.assertTrue(any("relay_commit_sha" in e for e in missing_sha_res["errors"]))
            # Credential/query-bearing invalid URLs must never echo secrets back in base_url.
            cred_res = dep_parity.verify_live_relay_parity("https://user:supersecret@relay.example.com/?token=leakme")
            self.assertFalse(cred_res["ok"])
            self.assertEqual(cred_res["base_url"], "<invalid-url>")
            self.assertNotIn("supersecret", json.dumps(cred_res))
            self.assertNotIn("leakme", json.dumps(cred_res))
            self.assertTrue(any("1.3.0" in e for e in drift_res["errors"]))
            self.assertTrue(any("fleet" in e for e in drift_res["errors"]))

            # Non-loopback plaintext HTTP URL must also be refused fail-closed.
            insecure_res = dep_parity.verify_live_relay_parity("http://relay.example.com")
            self.assertFalse(insecure_res["ok"])
            self.assertTrue(any("insecure" in e.lower() for e in insecure_res["errors"]))
        finally:
            httpd.shutdown()
            httpd.server_close()
            thread.join(timeout=2.0)


if __name__ == "__main__":
    unittest.main()
