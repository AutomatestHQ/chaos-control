#!/usr/bin/env python3
"""RFC 9449 DPoP P1363 proofs, CSPRNG jti, and replay cache."""
from __future__ import annotations

import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from security.chaos_crypto import generate_p256_keypair
from security.dpop import DPoPClient, DPoPError, ReplayCache, mint_proof, verify_proof


class DpopRfc9449Tests(unittest.TestCase):
    def setUp(self) -> None:
        self.priv, self.pub = generate_p256_keypair()
        self.htu = "https://relay.example.test/health"
        self.cache = ReplayCache()

    def test_mint_verify_roundtrip_and_csprng_jti(self) -> None:
        a = mint_proof(self.priv, self.pub, "GET", self.htu, "tok-1")
        b = mint_proof(self.priv, self.pub, "GET", self.htu, "tok-1")
        self.assertNotEqual(a, b)
        jkt = verify_proof(a, "GET", self.htu, "tok-1", replay_cache=self.cache)
        self.assertTrue(jkt)
        with self.assertRaises(DPoPError) as ctx:
            verify_proof(a, "GET", self.htu, "tok-1", replay_cache=self.cache)
        self.assertEqual(ctx.exception.code, "DPOP_REPLAY_DETECTED")

    def test_htu_and_ath_mismatch(self) -> None:
        proof = mint_proof(self.priv, self.pub, "GET", self.htu, "tok-1")
        with self.assertRaises(DPoPError):
            verify_proof(proof, "GET", "https://other.example.test/health", "tok-1", replay_cache=ReplayCache())
        with self.assertRaises(DPoPError):
            verify_proof(proof, "GET", self.htu, "tok-2", replay_cache=ReplayCache())

    def test_single_nonce_retry_uses_fresh_jti(self) -> None:
        calls: list[str] = []

        def send(headers: dict[str, str]):
            calls.append(headers["DPoP"])
            if len(calls) == 1:
                return 401, {"WWW-Authenticate": "use_dpop_nonce", "DPoP-Nonce": "n-1"}, {}
            return 200, {}, {"ok": True}

        client = DPoPClient(self.priv, self.pub)
        status, _, body = client.request(send, "GET", self.htu, "tok-1")
        self.assertEqual(status, 200)
        self.assertEqual(body["ok"], True)
        self.assertEqual(len(calls), 2)
        self.assertNotEqual(calls[0], calls[1])


if __name__ == "__main__":
    unittest.main()
