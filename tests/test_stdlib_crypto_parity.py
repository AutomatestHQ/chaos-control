#!/usr/bin/env python3
"""
test_stdlib_crypto_parity.py - Pure-stdlib crypto parity & fail-closed DER/SPKI suite.

Verifies `security.chaos_crypto` without requiring `cryptography` or `openssl`:
  - NIST FIPS 197, SP 800-38D (GCM TC13-TC16), RFC 5869 (HKDF), and RFC 6979 (ECDSA P-256) vectors
  - Pure-stdlib AES-256-GCM round-trip, tamper/AAD/length rejection
  - ECDH P-256 shared-key derivation & HKDF-SHA256 parity (plus malformed key rejection)
  - ECDSA P-256 low-S signing, verify bounds, PBKDF2-HMAC-SHA256 identity lock, unsupported alg rejection
  - Strict ASN.1 DER / SPKI / OID / PKCS#8 / SEC1 private key validation
  - ChaosEnvelope v2, v3/v3.2 (Batch & Campaign leases, Phase 0 read-only), and Zero-PC pairing round-trips
  - Scoped blocked-`cryptography` fresh import & one-time fallback diagnostic
  - When `cryptography` is importable locally, asserts cross-tier parity via default `backend=None`
    without ever calling `skipTest()` or passing `backend="cryptography"`.
"""

from __future__ import annotations

import base64
import hashlib
import io
import json
import os
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

from security import chaos_crypto as cc

# RFC 6979 Section A.2.5 (NIST P-256, SHA-256, message=b"sample")
_RFC6979_D = 0xC9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721
_RFC6979_QX = 0x60FED4BA255A9D31C961EB74C6356D68C049B8923B61FA6CE669622E60F29FB6
_RFC6979_QY = 0x7903FE1008B8BC99A41AE9E95628BC64F2F1B20C2D7E9F5177A3C294D4462299
_RFC6979_SAMPLE_R = 0xEFD48B2AACB6A8FD1140DD9CD45E81D69D2C877B56AAF991C34D0EA84EAF3716
_RFC6979_SAMPLE_S = 0xF7CB1C942D657C41D436C7A1B6E29F65F3E900DBB9AFF4064DC4AB2F843ACDA8
_RFC6979_SPKI_SHA256 = "5a7a78cca4a0f420d9bc62bb669c3c2759e39f723d3ae10dcbe0f0815a07ecd4"

# Deterministic ECDH pair (RFC 6979 scalar + scalar 3)
_ECDH_PEER_D = 3
_ECDH_SHARED_Z_HEX = "bb9b87c7303109bafd3e944fb284bd8cc86472b1358804675e10e8970dd597c8"
_ECDH_CTX = b"ChaosControl-v2-ECDH-Device-Seal"
_ECDH_HKDF_HEX = "e9d12dd4e1fd703ba21b37864d67515b721a3cd222ab4c5051b6a568b7072fc7"

# PBKDF2-HMAC-SHA256 deterministic lock vector (salt=bytes(range(32)), 210_000 iterations)
_PBKDF2_OWNER_HASH_HEX = "c76a4c81db34157d8ff980300b6b78fe8c67d9e0129e6c497bc0a193191bd7c5"

# NIST SP 800-38D AES-256-GCM Test Cases 13-16
_GCM_GOLDEN_VECTORS: tuple[tuple[str, str, str, str, str, str, str], ...] = (
    (
        "TC13_empty",
        "00" * 32,
        "00" * 12,
        "",
        "",
        "",
        "530f8afbc74536b9a963b4f1c4cb738b",
    ),
    (
        "TC14_single_zero_block",
        "00" * 32,
        "00" * 12,
        "00" * 16,
        "",
        "cea7403d4d606b6e074ec5d3baf39d18",
        "d0d1c8a799996bf0265b98b5d48ab919",
    ),
    (
        "TC15_multi_block_no_aad",
        "feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308",
        "cafebabefacedbaddecaf888",
        "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72"
        "1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b391aafd255",
        "",
        "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa"
        "8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662898015ad",
        "b094dac5d93471bdec1a502270e3cc6c",
    ),
    (
        "TC16_partial_block_with_aad",
        "feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308",
        "cafebabefacedbaddecaf888",
        "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72"
        "1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39",
        "feedfacedeadbeeffeedfacedeadbeefabaddad2",
        "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa"
        "8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662",
        "76fc6ece0f4e1768cddf8853bb2d551b",
    ),
)

_REPO_ROOT = Path(__file__).resolve().parent.parent


def _encode_sec1_pem(d: int, curve_oid_tlv: bytes | None = cc._P256_SEC1_OID, trailing: bytes = b"") -> str:
    body = b"\x02\x01\x01\x04\x20" + d.to_bytes(32, "big")
    if curve_oid_tlv is not None:
        body += b"\xa0" + cc._asn1_len(len(curve_oid_tlv)) + curve_oid_tlv
    body += trailing
    der = b"\x30" + cc._asn1_len(len(body)) + body
    b64 = base64.b64encode(der).decode("ascii")
    return "\n".join([cc._PEM_EC_BEGIN, b64, cc._PEM_EC_END, ""])


class TestStdlibCryptoParity(unittest.TestCase):
    """Pure-stdlib cryptographic parity tests with zero silent skips."""

    def _assert_security_code(self, code: str, fn, *args, **kwargs) -> None:
        with self.assertRaises(cc.ChaosSecurityError) as ctx:
            fn(*args, **kwargs)
        self.assertEqual(ctx.exception.code, code)

    # ------------------------------------------------------------------
    # Golden NIST / RFC Vectors
    # ------------------------------------------------------------------

    def test_fips197_aes256_block_golden_vector(self) -> None:
        key = bytes.fromhex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
        pt = bytes.fromhex("00112233445566778899aabbccddeeff")
        ct = cc._aes256_encrypt_block(cc._aes256_expand_key(key), pt)
        self.assertEqual(ct.hex(), "8ea2b7ca516745bfeafc49904b496089")

    def test_nist_sp800_38d_aes256_gcm_golden_vectors(self) -> None:
        for name, key_h, iv_h, pt_h, aad_h, exp_ct_h, exp_tag_h in _GCM_GOLDEN_VECTORS:
            with self.subTest(vector=name):
                key = bytes.fromhex(key_h)
                iv = bytes.fromhex(iv_h)
                pt = bytes.fromhex(pt_h)
                aad = bytes.fromhex(aad_h)
                ct, tag = cc.aes256_gcm_encrypt(key, iv, pt, aad, backend="stdlib")
                self.assertEqual(ct.hex(), exp_ct_h)
                self.assertEqual(tag.hex(), exp_tag_h)
                dec = cc.aes256_gcm_decrypt(key, iv, ct, tag, aad, backend="stdlib")
                self.assertEqual(dec, pt)
                if cc._HAS_CRYPTOGRAPHY:
                    ct_def, tag_def = cc.aes256_gcm_encrypt(key, iv, pt, aad)
                    self.assertEqual((ct, tag), (ct_def, tag_def))
                    self.assertEqual(cc.aes256_gcm_decrypt(key, iv, ct, tag, aad), pt)

    def test_rfc5869_hkdf_sha256_golden_vector(self) -> None:
        ikm = bytes.fromhex("0b" * 22)
        salt = bytes.fromhex("000102030405060708090a0b0c")
        info = bytes.fromhex("f0f1f2f3f4f5f6f7f8f9")
        expected = "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
        self.assertEqual(cc.hkdf_sha256(ikm, salt, info, length=42).hex(), expected)
        # RFC 5869 empty salt defaults to HashLen zero octets.
        self.assertEqual(
            cc.hkdf_sha256(b"ikm", b"", b"info", length=32),
            cc.hkdf_sha256(b"ikm", b"\x00" * 32, b"info", length=32),
        )

    def test_rfc6979_p256_ecdsa_golden_vector_and_deterministic_low_s(self) -> None:
        pub_pt = cc._p256_scalar_mul(_RFC6979_D, (cc._P256_GX, cc._P256_GY))
        self.assertEqual(pub_pt, (_RFC6979_QX, _RFC6979_QY))
        self.assertIsNone(cc._p256_scalar_mul(cc._P256_N, (cc._P256_GX, cc._P256_GY)))
        self.assertEqual(cc._p256_scalar_mul(1, (cc._P256_GX, cc._P256_GY)), (cc._P256_GX, cc._P256_GY))

        spki = cc._stdlib_encode_spki_der(pub_pt)
        self.assertEqual(cc.spki_sha256_hex(spki), _RFC6979_SPKI_SHA256)
        priv_pem = cc._stdlib_encode_pkcs8_pem(_RFC6979_D, pub_pt)

        # Verify RFC 6979 A.2.5 high-S signature and canonical low-S normalization.
        sig_high_s = cc._encode_ecdsa_der_sig(_RFC6979_SAMPLE_R, _RFC6979_SAMPLE_S)
        sig_low_s = cc._encode_ecdsa_der_sig(_RFC6979_SAMPLE_R, cc._P256_N - _RFC6979_SAMPLE_S)
        self.assertGreater(_RFC6979_SAMPLE_S, cc._P256_N // 2)
        self.assertTrue(cc.ecdsa_p256_verify(spki, b"sample", sig_high_s, backend="stdlib"))
        self.assertTrue(cc.ecdsa_p256_verify(spki, b"sample", sig_low_s, backend="stdlib"))
        if cc._HAS_CRYPTOGRAPHY:
            self.assertTrue(cc.ecdsa_p256_verify(spki, b"sample", sig_high_s))
            self.assertTrue(cc.ecdsa_p256_verify(spki, b"sample", sig_low_s))

        # Suppress random hedge to prove exact RFC 6979 nonce derivation + low-S output.
        with mock.patch.object(cc.secrets, "token_bytes", return_value=b""):
            produced = cc.ecdsa_p256_sign(priv_pem, b"sample", backend="stdlib")
        self.assertEqual(produced, sig_low_s)

    def test_pbkdf2_hmac_owner_identity_lock_vector(self) -> None:
        salt = bytes(range(32))
        lock = cc.derive_owner_identity_lock("  OWNER@Example.COM ", salt=salt, iterations=210_000)
        self.assertEqual(lock["kdf"], "PBKDF2-HMAC-SHA256")
        self.assertEqual(lock["owner_hash"], _PBKDF2_OWNER_HASH_HEX)
        self.assertTrue(cc.verify_owner_identifier("owner@example.com", lock))
        self.assertFalse(cc.verify_owner_identifier("other@example.com", lock))

    # ------------------------------------------------------------------
    # AES-256-GCM Round-Trip & Tamper Rejection
    # ------------------------------------------------------------------

    def test_aes256_gcm_roundtrip_and_tamper_rejection(self) -> None:
        key = bytes.fromhex("11" * 32)
        iv = bytes.fromhex("22" * 12)
        aad = b"canonical-aad-header"
        for size in (0, 1, 15, 16, 17, 63, 64, 65):
            pt = bytes((i * 7 + 3) % 256 for i in range(size))
            ct, tag = cc.aes256_gcm_encrypt(key, iv, pt, aad, backend="pure_python")
            self.assertEqual(len(ct), size)
            self.assertEqual(len(tag), 16)
            self.assertEqual(cc.aes256_gcm_decrypt(key, iv, ct, tag, aad, backend="stdlib"), pt)

        ct, tag = cc.aes256_gcm_encrypt(key, iv, b"payload-to-authenticate", aad, backend="stdlib")
        bad_ct = bytes([ct[0] ^ 0x01]) + ct[1:]
        bad_tag = bytes([tag[0] ^ 0x80]) + tag[1:]
        self._assert_security_code("GCM_AUTH_FAILED", cc.aes256_gcm_decrypt, key, iv, bad_ct, tag, aad, backend="stdlib")
        self._assert_security_code("GCM_AUTH_FAILED", cc.aes256_gcm_decrypt, key, iv, ct, bad_tag, aad, backend="stdlib")
        self._assert_security_code("GCM_AUTH_FAILED", cc.aes256_gcm_decrypt, key, iv, ct, tag, aad + b"x", backend="stdlib")
        self._assert_security_code("GCM_AUTH_FAILED", cc.aes256_gcm_decrypt, bytes.fromhex("33" * 32), iv, ct, tag, aad, backend="stdlib")
        self._assert_security_code("GCM_AUTH_FAILED", cc.aes256_gcm_decrypt, key, bytes.fromhex("44" * 12), ct, tag, aad, backend="stdlib")
        self._assert_security_code("KEY_INVALID", cc.aes256_gcm_encrypt, b"x" * 16, iv, b"", aad, backend="stdlib")
        self._assert_security_code("IV_INVALID", cc.aes256_gcm_encrypt, key, b"x" * 11, b"", aad, backend="stdlib")
        self._assert_security_code("GCM_AUTH_FAILED", cc.aes256_gcm_decrypt, key, b"x" * 13, ct, tag, aad, backend="stdlib")
        self._assert_security_code("GCM_AUTH_FAILED", cc.aes256_gcm_decrypt, key, iv, ct, tag[:15], aad, backend="stdlib")

    # ------------------------------------------------------------------
    # ECDH P-256 Parity & Validation
    # ------------------------------------------------------------------

    def test_ecdh_p256_golden_symmetry_and_parity(self) -> None:
        g = (cc._P256_GX, cc._P256_GY)
        p1 = cc._p256_scalar_mul(_RFC6979_D, g)
        p2 = cc._p256_scalar_mul(_ECDH_PEER_D, g)
        assert p1 is not None and p2 is not None
        pem1 = cc._stdlib_encode_pkcs8_pem(_RFC6979_D, p1)
        pem2 = cc._stdlib_encode_pkcs8_pem(_ECDH_PEER_D, p2)
        spki1 = cc._stdlib_encode_spki_der(p1)
        spki2 = cc._stdlib_encode_spki_der(p2)
        pub1_b64 = base64.b64encode(spki1).decode("ascii")
        pub2_b64 = base64.b64encode(spki2).decode("ascii")

        # Raw Diffie-Hellman x-coordinate symmetry.
        z12 = cc._p256_scalar_mul(_RFC6979_D, p2)[0].to_bytes(32, "big")
        z21 = cc._p256_scalar_mul(_ECDH_PEER_D, p1)[0].to_bytes(32, "big")
        self.assertEqual(z12, z21)
        self.assertEqual(z12.hex(), _ECDH_SHARED_Z_HEX)

        # HKDF-derived output matches golden vector and salt=SHA256(peer_der).
        derived = cc.derive_ecdh_shared_key(pem1, pub2_b64, _ECDH_CTX, backend="stdlib")
        self.assertEqual(derived.hex(), _ECDH_HKDF_HEX)
        self.assertEqual(
            derived,
            cc.hkdf_sha256(z12, salt=hashlib.sha256(spki2).digest(), info=_ECDH_CTX, length=32),
        )
        # Peer-salted reverse direction matches manual formula.
        derived_rev = cc.derive_ecdh_shared_key(pem2, pub1_b64, _ECDH_CTX, backend="stdlib")
        self.assertEqual(
            derived_rev,
            cc.hkdf_sha256(z21, salt=hashlib.sha256(spki1).digest(), info=_ECDH_CTX, length=32),
        )

        if cc._HAS_CRYPTOGRAPHY:
            self.assertEqual(derived, cc.derive_ecdh_shared_key(pem1, pub2_b64, _ECDH_CTX))
            self.assertEqual(derived_rev, cc.derive_ecdh_shared_key(pem2, pub1_b64, _ECDH_CTX))

        # Malformed inputs fail closed.
        self._assert_security_code("ECDH_INVALID", cc.derive_ecdh_shared_key, 123, pub2_b64, backend="stdlib")
        self._assert_security_code("ECDH_INVALID", cc.derive_ecdh_shared_key, pem1, "not-valid-b64!", backend="stdlib")
        bad_spki = spki2[:-1] + bytes([spki2[-1] ^ 0x01])
        bad_pub_b64 = base64.b64encode(bad_spki).decode("ascii")
        self._assert_security_code("ECDH_INVALID", cc.derive_ecdh_shared_key, pem1, bad_pub_b64, backend="stdlib")
        self._assert_security_code("ECDH_INVALID", cc.derive_ecdh_shared_key, "bad-pem", pub2_b64, backend="stdlib")

    # ------------------------------------------------------------------
    # ECDSA P-256 Low-S Signing & Cross-Tier Parity
    # ------------------------------------------------------------------

    def test_ecdsa_p256_keygen_low_s_and_cross_tier_verify(self) -> None:
        priv_pem, spki_der = cc.generate_p256_keypair(backend="stdlib")
        self.assertEqual(len(spki_der), 91)
        self.assertTrue(spki_der.startswith(cc._P256_SPKI_PREFIX))

        msg = b"chaos-control-stdlib-ecdsa-check"
        for _ in range(8):
            sig = cc.ecdsa_p256_sign(priv_pem, msg, backend="stdlib")
            r, s = cc._decode_ecdsa_der_sig(sig)
            self.assertTrue(1 <= r < cc._P256_N)
            self.assertTrue(1 <= s <= cc._P256_N // 2)
            self.assertTrue(cc.ecdsa_p256_verify(spki_der, msg, sig, backend="stdlib"))
            self.assertFalse(cc.ecdsa_p256_verify(spki_der, msg + b"!", sig, backend="stdlib"))
            if cc._HAS_CRYPTOGRAPHY:
                self.assertTrue(cc.ecdsa_p256_verify(spki_der, msg, sig))

        if cc._HAS_CRYPTOGRAPHY:
            def_priv, def_spki = cc.generate_p256_keypair()
            def_sig = cc.ecdsa_p256_sign(def_priv, msg)
            self.assertTrue(cc.ecdsa_p256_verify(def_spki, msg, def_sig, backend="stdlib"))
            std_sig = cc.ecdsa_p256_sign(def_priv, msg, backend="stdlib")
            self.assertTrue(cc.ecdsa_p256_verify(def_spki, msg, std_sig))

        # Out-of-range r/s and non-bytes inputs return False cleanly.
        self.assertFalse(cc.ecdsa_p256_verify(spki_der, msg, cc._encode_ecdsa_der_sig(0, 1), backend="stdlib"))
        self.assertFalse(cc.ecdsa_p256_verify(spki_der, msg, cc._encode_ecdsa_der_sig(1, 0), backend="stdlib"))
        self.assertFalse(cc.ecdsa_p256_verify(spki_der, msg, cc._encode_ecdsa_der_sig(cc._P256_N, 1), backend="stdlib"))
        self.assertFalse(cc.ecdsa_p256_verify(spki_der, msg, cc._encode_ecdsa_der_sig(1, cc._P256_N), backend="stdlib"))
        self.assertFalse(cc.ecdsa_p256_verify("not-bytes", msg, b"\x30\x00", backend="stdlib"))  # type: ignore[arg-type]

    # ------------------------------------------------------------------
    # Strict DER / SPKI / OID / Private Key Rejection
    # ------------------------------------------------------------------

    def test_strict_der_tlv_and_signature_rejection(self) -> None:
        valid_r = cc._encode_der_int(1)
        valid_s = cc._encode_der_int(2)
        valid_body = valid_r + valid_s
        valid_sig = b"\x30" + cc._asn1_len(len(valid_body)) + valid_body
        self.assertEqual(cc._decode_ecdsa_der_sig(valid_sig), (1, 2))

        bad_tlvs = (
            b"",
            b"\x30",
            b"\x30\x80\x00\x00",  # indefinite length
            b"\x30\x85\x01\x00\x00\x00\x00",  # >4 length octets
            b"\x30\x82\x00\x80" + b"\x00" * 128,  # leading zero in length
            b"\x30\x81\x7f" + b"\x00" * 127,  # overlong length < 0x80
            b"\x30\x05\x01\x02",  # truncated value
        )
        for buf in bad_tlvs:
            with self.subTest(tlv=buf[:8].hex()):
                self._assert_security_code("ASN1_PARSE_ERROR", cc._asn1_read_tlv, buf, 0)

        bad_sigs = (
            b"\x31" + cc._asn1_len(len(valid_body)) + valid_body,  # wrong outer tag (SET)
            b"\x30" + cc._asn1_len(len(valid_body)) + valid_body + b"\x00",  # trailing outer byte
            b"\x30" + cc._asn1_len(len(valid_body) + 1) + valid_body + b"\x00",  # trailing inner byte
            b"\x30\x06\x02\x01\x80\x02\x01\x01",  # negative integer MSB set
            b"\x30\x05\x02\x00\x02\x01\x01",  # zero-length integer
            b"\x30\x07\x02\x02\x00\x01\x02\x01\x01",  # non-canonical leading zero
        )
        for raw in bad_sigs:
            with self.subTest(sig=raw.hex()):
                self._assert_security_code("SIGNATURE_INVALID", cc._decode_ecdsa_der_sig, raw)
        # Missing s integer and non-canonical outer DER length raise ASN1_PARSE_ERROR.
        self._assert_security_code("ASN1_PARSE_ERROR", cc._decode_ecdsa_der_sig, b"\x30\x03\x02\x01\x01")
        overlong_sig = b"\x30\x81" + bytes([len(valid_body)]) + valid_body
        self._assert_security_code("ASN1_PARSE_ERROR", cc._decode_ecdsa_der_sig, overlong_sig)

    def test_strict_spki_oid_and_priv_pem_rejection(self) -> None:
        pub_pt = (_RFC6979_QX, _RFC6979_QY)
        good_spki = cc._stdlib_encode_spki_der(pub_pt)
        self.assertEqual(cc._stdlib_decode_spki_der(good_spki), pub_pt)

        # Replace P-256 curve OID with wrong OID, truncate, extend, compress, off-curve, out-of-field.
        wrong_oid_spki = good_spki[:20] + b"\x02" + good_spki[21:]
        compressed_spki = good_spki[:26] + b"\x02" + good_spki[27:]
        off_curve_spki = good_spki[:-1] + bytes([good_spki[-1] ^ 0x01])
        oob_x_spki = cc._P256_SPKI_PREFIX + b"\x04" + cc._P256_P.to_bytes(32, "big") + _RFC6979_QY.to_bytes(32, "big")
        for label, cand in (
            ("truncated", good_spki[:-1]),
            ("extended", good_spki + b"\x00"),
            ("wrong_oid", wrong_oid_spki),
            ("compressed", compressed_spki),
            ("off_curve", off_curve_spki),
            ("coord_ge_p", oob_x_spki),
        ):
            with self.subTest(spki=label):
                self._assert_security_code("SPKI_INVALID", cc._stdlib_decode_spki_der, cand)
                self.assertFalse(cc.ecdsa_p256_verify(cand, b"msg", cc._encode_ecdsa_der_sig(1, 2), backend="stdlib"))

        # Private key PEM strict checks (PKCS#8 & SEC1).
        good_pkcs8 = cc._stdlib_encode_pkcs8_pem(_RFC6979_D, pub_pt)
        self.assertEqual(cc._stdlib_decode_priv_pem(good_pkcs8), _RFC6979_D)
        good_sec1 = _encode_sec1_pem(_RFC6979_D)
        self.assertEqual(cc._stdlib_decode_priv_pem(good_sec1), _RFC6979_D)

        self._assert_security_code("KEY_INVALID", cc._stdlib_decode_priv_pem, 42)
        self._assert_security_code("KEY_INVALID", cc._stdlib_decode_priv_pem, "only\ntwo")
        self._assert_security_code("KEY_INVALID", cc._stdlib_decode_priv_pem, "-----BEGIN FOO-----\nAA==\n-----END FOO-----")
        # Mismatched label (SEC1 body wrapped with PKCS#8 headers)
        sec1_lines = good_sec1.splitlines()
        mismatched = "\n".join([cc._PEM_PRIV_BEGIN, *sec1_lines[1:-1], cc._PEM_PRIV_END])
        self._assert_security_code("KEY_INVALID", cc._stdlib_decode_priv_pem, mismatched)
        # Extra PEM boundary line
        extra_boundary = "\n".join([cc._PEM_EC_BEGIN, cc._PEM_EC_BEGIN, sec1_lines[1], cc._PEM_EC_END])
        self._assert_security_code("KEY_INVALID", cc._stdlib_decode_priv_pem, extra_boundary)
        # Invalid base64
        bad_b64 = "\n".join([cc._PEM_EC_BEGIN, "!!!invalid!!!", cc._PEM_EC_END])
        self._assert_security_code("KEY_INVALID", cc._stdlib_decode_priv_pem, bad_b64)
        # SEC1 missing curve OID, wrong curve OID, unexpected trailing TLV, scalar 0 / N
        self._assert_security_code("KEY_INVALID", cc._stdlib_decode_priv_pem, _encode_sec1_pem(_RFC6979_D, curve_oid_tlv=None))
        wrong_oid = bytes.fromhex("06052b81040022")  # secp384r1
        self._assert_security_code("KEY_INVALID", cc._stdlib_decode_priv_pem, _encode_sec1_pem(_RFC6979_D, curve_oid_tlv=wrong_oid))
        self._assert_security_code("KEY_INVALID", cc._stdlib_decode_priv_pem, _encode_sec1_pem(_RFC6979_D, trailing=b"\x05\x00"))
        self._assert_security_code("KEY_INVALID", cc._stdlib_decode_priv_pem, _encode_sec1_pem(0))
        self._assert_security_code("KEY_INVALID", cc._stdlib_decode_priv_pem, _encode_sec1_pem(cc._P256_N))

    # ------------------------------------------------------------------
    # Envelope v2, v3/v3.2 & Zero-PC Pairing Round-Trips
    # ------------------------------------------------------------------

    def test_envelope_v2_stdlib_roundtrip_tamper_and_unsupported_alg(self) -> None:
        now_ms = 1_700_000_000_000
        with tempfile.TemporaryDirectory() as td:
            vault = cc.generate_owner_vault(td, owner_identifier="owner@example.com", backend="stdlib")

        task = {"cmd": "tap", "x": 120, "y": 340}
        env = cc.seal_task_envelope(
            task, vault, task_id="task-v2-std", session_id="s1", seq=1, now_ms=now_ms, strict_cmd_check=True, backend="stdlib"
        )
        verified = cc.verify_envelope_signature_only(
            env, vault["owner_pub_spki_b64"], expected_owner_hash=vault["owner_hash"], now_ms=now_ms, backend="stdlib"
        )
        self.assertTrue(verified["verified"])
        cache = cc.BoundedReplayCache()
        opened = cc.open_and_verify_envelope(
            env, vault["owner_pub_spki_b64"], vault["e2ee_master_key"], vault["owner_hash"], cache, now_ms=now_ms, backend="stdlib"
        )
        self.assertEqual(opened, task)

        # Replay detection, AAD tamper, ciphertext tamper, TTL expiry, unsupported alg (Ed25519 / HS256).
        self._assert_security_code(
            "REPLAY_DETECTED",
            cc.open_and_verify_envelope,
            env, vault["owner_pub_spki_b64"], vault["e2ee_master_key"], vault["owner_hash"], cache, now_ms=now_ms, backend="stdlib",
        )
        tampered_ct = dict(env)
        ct_raw = bytearray(base64.b64decode(env["ciphertext_b64"]))
        ct_raw[0] ^= 0x01
        tampered_ct["ciphertext_b64"] = base64.b64encode(bytes(ct_raw)).decode("ascii")
        self._assert_security_code(
            "SIGNATURE_INVALID",
            cc.open_and_verify_envelope,
            tampered_ct, vault["owner_pub_spki_b64"], vault["e2ee_master_key"], vault["owner_hash"], cc.BoundedReplayCache(), now_ms=now_ms, backend="stdlib",
        )
        tampered_seq = dict(env, seq=99)
        self._assert_security_code(
            "AAD_TAMPERED",
            cc.verify_envelope_signature_only,
            tampered_seq, vault["owner_pub_spki_b64"], expected_owner_hash=vault["owner_hash"], now_ms=now_ms, backend="stdlib",
        )
        self._assert_security_code(
            "TTL_EXPIRED",
            cc.verify_envelope_signature_only,
            env, vault["owner_pub_spki_b64"], expected_owner_hash=vault["owner_hash"], now_ms=now_ms + cc.DEFAULT_ENVELOPE_TTL_MS + 1, backend="stdlib",
        )
        for bad_alg in ("Ed25519", "HS256"):
            self._assert_security_code(
                "ALG_UNSUPPORTED",
                cc.verify_envelope_signature_only,
                dict(env, alg=bad_alg), vault["owner_pub_spki_b64"], expected_owner_hash=vault["owner_hash"], now_ms=now_ms, backend="stdlib",
            )

        if cc._HAS_CRYPTOGRAPHY:
            self.assertEqual(
                cc.open_and_verify_envelope(
                    env, vault["owner_pub_spki_b64"], vault["e2ee_master_key"], vault["owner_hash"], cc.BoundedReplayCache(), now_ms=now_ms
                ),
                task,
            )
            env_def = cc.seal_task_envelope(task, vault, task_id="task-v2-def", session_id="s1", seq=2, now_ms=now_ms)
            self.assertEqual(
                cc.open_and_verify_envelope(
                    env_def, vault["owner_pub_spki_b64"], vault["e2ee_master_key"], vault["owner_hash"], cc.BoundedReplayCache(), now_ms=now_ms, backend="stdlib"
                ),
                task,
            )

    def test_envelope_v3_campaign_lease_batch_and_isolation(self) -> None:
        now_ms = 1_700_000_000_000
        with tempfile.TemporaryDirectory() as td:
            vault = cc.generate_owner_vault(td, owner_identifier="owner@example.com", backend="stdlib")
        _, dev_spki = cc.generate_p256_keypair(backend="stdlib")
        dev_pin = cc.spki_sha256_hex(dev_spki)
        task = {"steps": [{"cmd": "tree"}, {"cmd": "tap", "x": 10, "y": 20}]}
        steps_sha = cc.compute_steps_sha256(task)
        lease_dict = {
            "campaign_id": "camp-std-01",
            "plan_digest_sha256": cc.compute_plan_digest_sha256(task["steps"]),
            "steps_sha256": steps_sha,
            "issued_at_ms": now_ms,
            "expires_at_ms": now_ms + 300_000,
            "wave_index": 0,
            "max_waves": 2,
            "max_approval_budget": 1,
            "approvals_consumed": 1,
            "mid_run_approval_policy": "FORBIDDEN",
            "post_run_approval_policy": "FORBIDDEN",
            "unexpected_policy": "SKIP_AND_DEFER_TO_END_REPORT",
        }
        env = cc.seal_task_envelope_v3(
            task,
            vault,
            target_nickname="lab-phone",
            target_slot="mobile",
            target_device_spki_sha256=dev_pin,
            task_id="task-v3-std",
            session_id="s3",
            seq=1,
            now_ms=now_ms,
            strict_cmd_check=True,
            backend="stdlib",
            phase="EXECUTE_SILENTLY",
            campaign_lease=lease_dict,
        )
        self.assertTrue(cc.is_chaos_envelope_v3(env))
        self.assertTrue(
            cc.verify_envelope_v3_signature_only(
                env, vault["owner_pub_spki_b64"], expected_owner_hash=vault["owner_hash"], now_ms=now_ms, backend="stdlib"
            )["verified"]
        )
        executed: list[tuple[int, dict]] = []
        summary = cc.execute_preauthorized_batch_v3(
            env,
            step_executor=lambda idx, step: (executed.append((idx, step)), {"ok": True})[1],
            owner_pub_spki_b64=vault["owner_pub_spki_b64"],
            e2ee_key=vault["e2ee_master_key"],
            expected_owner_hash=vault["owner_hash"],
            expected_target_nickname="lab-phone",
            expected_target_slot="mobile",
            expected_device_spki_sha256=dev_pin,
            replay_cache=cc.BoundedReplayCache(),
            now_ms=now_ms,
            backend="stdlib",
        )
        self.assertEqual(summary["steps_executed"], 2)
        self.assertEqual(summary["hitl_prompts_triggered"], 0)
        self.assertEqual(len(executed), 2)

        # Cross-device mismatch and revoked device SPKI fail closed.
        self._assert_security_code(
            "TARGET_DEVICE_MISMATCH",
            cc.open_and_verify_envelope_v3,
            env, vault["owner_pub_spki_b64"], vault["e2ee_master_key"], vault["owner_hash"], cc.BoundedReplayCache(),
            expected_target_nickname="other-phone", expected_target_slot="mobile", expected_device_spki_sha256=dev_pin, now_ms=now_ms, backend="stdlib",
        )
        self._assert_security_code(
            "DEVICE_SPKI_REVOKED",
            cc.open_and_verify_envelope_v3,
            env, vault["owner_pub_spki_b64"], vault["e2ee_master_key"], vault["owner_hash"], cc.BoundedReplayCache(),
            expected_target_nickname="lab-phone", expected_target_slot="mobile", expected_device_spki_sha256=dev_pin,
            revoked_spkis={dev_pin}, now_ms=now_ms, backend="stdlib",
        )

        # Read-only Phase 0 INVESTIGATE envelope round-trip.
        inv_task = {"steps": [{"cmd": "tree"}, {"cmd": "screenshot"}]}
        inv_env = cc.seal_task_envelope_v3(
            inv_task, vault, target_nickname="lab-phone", target_slot="mobile", target_device_spki_sha256=dev_pin,
            batch_preauthorized=False, task_id="task-v3-inv", session_id="s3", seq=2, now_ms=now_ms,
            strict_cmd_check=True, backend="stdlib", phase="INVESTIGATE",
        )
        self.assertEqual(
            cc.open_and_verify_envelope_v3(
                inv_env, vault["owner_pub_spki_b64"], vault["e2ee_master_key"], vault["owner_hash"], cc.BoundedReplayCache(),
                expected_target_nickname="lab-phone", expected_target_slot="mobile", expected_device_spki_sha256=dev_pin, now_ms=now_ms, backend="stdlib",
            ),
            inv_task,
        )

        if cc._HAS_CRYPTOGRAPHY:
            self.assertEqual(
                cc.open_and_verify_envelope_v3(
                    env, vault["owner_pub_spki_b64"], vault["e2ee_master_key"], vault["owner_hash"], cc.BoundedReplayCache(),
                    expected_target_nickname="lab-phone", expected_target_slot="mobile", expected_device_spki_sha256=dev_pin, now_ms=now_ms,
                ),
                task,
            )

    def test_zero_pc_pairing_request_and_ack_stdlib(self) -> None:
        now_ms = 1_700_000_000_000
        with tempfile.TemporaryDirectory() as td:
            vault = cc.generate_owner_vault(td, owner_identifier="owner@example.com", backend="stdlib")
        dev_priv, dev_spki = cc.generate_p256_keypair(backend="stdlib")
        dev_spki_b64 = base64.b64encode(dev_spki).decode("ascii")
        dev_sha = cc.spki_sha256_hex(dev_spki)
        body = {
            "challenge_nonce": "nonce-zero-pc-01",
            "device_spki_b64": dev_spki_b64,
            "device_spki_sha256": dev_sha,
            "issued_at_ms": now_ms,
            "nickname": "pixel-lab",
            "platform": "android",
            "schema": "chaos-zero-pc-pairing-request/v3",
            "slot": "mobile",
        }
        canonical = json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
        req = {
            **body,
            "device_sig_b64": base64.b64encode(
                cc.ecdsa_p256_sign(dev_priv, cc.ZERO_PC_PAIR_REQ_PREFIX + canonical, backend="stdlib")
            ).decode("ascii"),
        }
        verified = cc.verify_zero_pc_pairing_request(req, now_ms=now_ms, backend="stdlib")
        ack = cc.sign_zero_pc_pairing_ack(verified, vault, now_ms=now_ms, backend="stdlib")
        owner_sig = base64.b64decode(ack.pop("owner_sig_b64"))
        ack_canon = json.dumps(ack, sort_keys=True, separators=(",", ":")).encode("utf-8")
        owner_spki = base64.b64decode(vault["owner_pub_spki_b64"])
        self.assertTrue(cc.ecdsa_p256_verify(owner_spki, cc.ZERO_PC_PAIR_ACK_PREFIX + ack_canon, owner_sig, backend="stdlib"))
        self._assert_security_code(
            "SIGNATURE_INVALID",
            cc.verify_zero_pc_pairing_request,
            dict(req, challenge_nonce="tampered"),
            now_ms=now_ms,
            backend="stdlib",
        )

    # ------------------------------------------------------------------
    # Blocked `cryptography` Import & One-Time Fallback Diagnostic
    # ------------------------------------------------------------------

    def test_blocked_cryptography_fresh_import_emits_single_fallback_diagnostic(self) -> None:
        script = (
            "import base64, io, json, shutil, sys\n"
            "class _BlockCrypto:\n"
            "    def find_spec(self, fullname, path, target=None):\n"
            "        if fullname == 'cryptography' or fullname.startswith('cryptography.'):\n"
            "            raise ModuleNotFoundError('blocked')\n"
            "        return None\n"
            "orig_meta = list(sys.meta_path)\n"
            "orig_mods = {k: v for k, v in sys.modules.items() if k.startswith('security') or k.startswith('cryptography')}\n"
            "orig_stderr = sys.stderr\n"
            "orig_which = shutil.which\n"
            "buf = io.StringIO()\n"
            "try:\n"
            "    for k in list(orig_mods):\n"
            "        sys.modules.pop(k, None)\n"
            "    sys.meta_path.insert(0, _BlockCrypto())\n"
            "    shutil.which = lambda _cmd: None\n"
            "    sys.stderr = buf\n"
            "    from security import chaos_crypto as cc\n"
            "    assert cc._HAS_CRYPTOGRAPHY is False\n"
            "    assert cc._resolve_backend(None) == 'stdlib'\n"
            "    assert cc._resolve_backend(None) == 'stdlib'\n"
            "    priv, spki = cc.generate_p256_keypair()\n"
            "    sig = cc.ecdsa_p256_sign(priv, b'msg')\n"
            "    assert cc.ecdsa_p256_verify(spki, b'msg', sig)\n"
            "    ct, tag = cc.aes256_gcm_encrypt(b'\\x00'*32, b'\\x00'*12, b'hi', b'aad')\n"
            "    assert cc.aes256_gcm_decrypt(b'\\x00'*32, b'\\x00'*12, ct, tag, b'aad') == b'hi'\n"
            "    key = cc.derive_ecdh_shared_key(priv, base64.b64encode(spki).decode('ascii'))\n"
            "    assert len(key) == 32\n"
            "finally:\n"
            "    sys.stderr = orig_stderr\n"
            "    shutil.which = orig_which\n"
            "    sys.meta_path[:] = orig_meta\n"
            "    for k in [m for m in list(sys.modules) if m.startswith('security') or m.startswith('cryptography')]:\n"
            "        sys.modules.pop(k, None)\n"
            "    sys.modules.update(orig_mods)\n"
            "lines = [ln for ln in buf.getvalue().splitlines() if ln.strip()]\n"
            "assert len(lines) == 1, lines\n"
            "rec = json.loads(lines[0])\n"
            "assert rec['event'] == 'crypto_backend_fallback' and rec['backend'] == 'stdlib', rec\n"
        )
        env = dict(os.environ)
        env["PYTHONPATH"] = f"{_REPO_ROOT}{os.pathsep}{_REPO_ROOT / 'relay-server'}"
        proc = subprocess.run([sys.executable, "-W", "error::SyntaxWarning", "-c", script], capture_output=True, text=True, env=env, check=False)
        self.assertEqual(proc.returncode, 0, msg=f"stderr={proc.stderr}\nstdout={proc.stdout}")

    def test_in_process_fallback_warning_emits_once_concurrently(self) -> None:
        buf = io.StringIO()
        barrier = threading.Barrier(4)

        def _worker() -> None:
            barrier.wait()
            cc._emit_pure_python_fallback_warning("unit-test-once")

        with (
            mock.patch.object(cc, "_PURE_PYTHON_FALLBACK_WARNED", False),
            mock.patch.object(cc, "_HAS_CRYPTOGRAPHY", False),
            mock.patch.object(cc.shutil, "which", return_value=None),
            mock.patch.object(sys, "stderr", buf),
        ):
            self.assertEqual(cc._resolve_backend(None), "stdlib")
            threads = [threading.Thread(target=_worker) for _ in range(4)]
            for t in threads:
                t.start()
            for t in threads:
                t.join(timeout=2.0)

        lines = [ln for ln in buf.getvalue().splitlines() if ln.strip()]
        self.assertEqual(len(lines), 1)
        payload = json.loads(lines[0])
        self.assertEqual(payload["event"], "crypto_backend_fallback")
        self.assertEqual(payload["backend"], "stdlib")


if __name__ == "__main__":
    unittest.main()
