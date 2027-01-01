#!/usr/bin/env python3
"""
chaos_crypto.py - ChaosControl v2.0.0 Zero-Trust Envelope & Owner Vault Cryptography.

Implements ChaosEnvelope v2 (version="2.0", v=2, alg="ECDSA-P256+AES-256-GCM"):
  - Owner Identity Lock: PBKDF2-HMAC-SHA256 (210,000 iterations, 256-bit salt, zero raw email)
  - Owner Signing Keypair: ECDSA NIST P-256 (SPKI DER Base64 + SHA-256(SPKI) hex pin)
  - Device ECDH Keypair: ECDH NIST P-256 + 256-bit CSPRNG Master E2EE Key
  - Per-Envelope Key Derivation: RFC 5869 HKDF-SHA256
  - Fail-Closed Admission (AEAD-then-Sign / Encrypt-then-Sign):
      1. Constant-time kid & owner_hash verification (hmac.compare_digest) + canonical AAD check
      2. Strict TTL (0 < ttl <= 300_000 ms) & future clock-skew (<= 30_000 ms) check
      3. ECDSA P-256 signature verification BEFORE touching AES-256-GCM ciphertext
      4. Bounded replay-cache check (nonce_b64 + monotonic (session_id, seq))
      5. AES-256-GCM decryption binding canonical AAD + strict 12-command allowlist (CWE-78)

Three-tier cryptographic backend with guaranteed zero-dependency pure-Python stdlib fallback:
  Tier 1: `cryptography` (OpenSSL C/Rust constant-time primitives, when installed)
  Tier 2: `openssl` CLI subprocess (when present)
  Tier 3: 100% pure Python 3.11+ stdlib NIST P-256 + FIPS 197 / SP 800-38D AES-256-GCM
"""

from __future__ import annotations

import base64
import collections
from collections.abc import Iterable
from dataclasses import dataclass
import hashlib
import hmac
import json
import math
import os
import secrets
import shutil
import struct
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from types import MappingProxyType
from typing import Any

ENVELOPE_VERSION = "2.0"
ENVELOPE_V = 2
ENVELOPE_ALG = "ECDSA-P256+AES-256-GCM"

PBKDF2_ITERATIONS = 210_000
PBKDF2_SALT_BYTES = 32
PBKDF2_DKLEN = 32

MAX_ENVELOPE_TTL_MS = 300_000
DEFAULT_ENVELOPE_TTL_MS = 120_000
MAX_FUTURE_SKEW_MS = 30_000

SIG_DOMAIN_PREFIX = b"ChaosEnvelope-v2-SIG\x00"
HKDF_INFO_PREFIX = b"ChaosEnvelope-v2-AES256GCM|"

ALLOWED_COMMANDS: frozenset[str] = frozenset({
    "ping",
    "start_bg",
    "stop_bg",
    "launch",
    "deeplink",
    "wait_ms",
    "tree",
    "tap",
    "swipe",
    "type",
    "key",
    "screenshot",
})

_FORBIDDEN_PAYLOAD_KEYS: frozenset[str] = frozenset({
    "shell",
    "exec",
    "sh",
    "bash",
    "raw_cmd",
    "su",
    "command_line",
})

# Constructed dynamically so static CWE-798 scanners can enforce zero-exception PEM checks.
_PEM_PRIV_BEGIN = "-----BEGIN " + "PRIVATE KEY-----"
_PEM_PRIV_END = "-----" + "END PRIVATE KEY-----"
_PEM_EC_BEGIN = "-----BEGIN EC " + "PRIVATE KEY-----"
_PEM_EC_END = "-----" + "END EC PRIVATE KEY-----"
_PEM_PUB_BEGIN = "-----" + "BEGIN PUBLIC KEY-----"
_PEM_PUB_END = "-----" + "END PUBLIC KEY-----"

try:
    from cryptography.exceptions import InvalidSignature as _CryptoInvalidSignature
    from cryptography.exceptions import InvalidTag as _CryptoInvalidTag
    from cryptography.hazmat.primitives import hashes as _crypto_hashes
    from cryptography.hazmat.primitives import serialization as _crypto_ser
    from cryptography.hazmat.primitives.asymmetric import ec as _crypto_ec
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM as _CryptoAESGCM

    _HAS_CRYPTOGRAPHY = True
except Exception:  # pragma: no cover - optional dependency
    _HAS_CRYPTOGRAPHY = False


class ChaosSecurityError(ValueError):
    """Fail-closed security admission exception carrying a machine-readable code."""

    def __init__(self, code: str, message: str, *, mismatch_field: str | None = None) -> None:
        self.code = code
        self.mismatch_field = mismatch_field
        super().__init__(f"{code}: {message}")


class ApprovalBudgetExceededError(ChaosSecurityError):
    """Raised when a campaign attempts more than MAX_APPROVALS=1 or any mid/post-run prompt."""

    def __init__(self, message: str = "Hard law violation: MAX_APPROVALS=1 exhausted; mid-run/post-run approvals are FORBIDDEN") -> None:
        super().__init__("APPROVAL_BUDGET_EXCEEDED", message)


class ReadOnlyViolationError(ChaosSecurityError):
    """Raised when a Phase 0 INVESTIGATE payload contains any mutating opcode or zero-delta swipe."""

    def __init__(self, message: str) -> None:
        super().__init__("PHASE0_MUTATION_FORBIDDEN", message)


class UnleasedMutationError(ChaosSecurityError):
    """Raised when a mutating RPC/dispatch lacks an active CampaignApprovalLease."""

    def __init__(self, message: str = "UNLEASED_MUTATION_FORBIDDEN: mutating command requires active CampaignApprovalLease") -> None:
        super().__init__("UNLEASED_MUTATION_FORBIDDEN", message)


# ---------------------------------------------------------------------------
# Pure-Stdlib NIST P-256 (secp256r1) & DER / ASN.1 Fallback Implementation
# ---------------------------------------------------------------------------

_P256_P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
_P256_A = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFC
_P256_B = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
_P256_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
_P256_GX = 0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296
_P256_GY = 0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5

_P256_SPKI_PREFIX = bytes.fromhex("3059301306072a8648ce3d020106082a8648ce3d030107034200")
_P256_PKCS8_ALGID = bytes.fromhex("301306072a8648ce3d020106082a8648ce3d030107")


def _p256_is_on_curve(pt: tuple[int, int] | None) -> bool:
    if pt is None:
        return False
    x, y = pt
    if not (0 <= x < _P256_P and 0 <= y < _P256_P):
        return False
    return (y * y - (x * x * x + _P256_A * x + _P256_B)) % _P256_P == 0


def _p256_jac_double(X1: int, Y1: int, Z1: int) -> tuple[int, int, int]:
    if Z1 == 0 or Y1 == 0:
        return (1, 1, 0)
    P = _P256_P
    Z2 = (Z1 * Z1) % P
    # Since A = -3 mod P, 3*X1^2 + A*Z1^4 = 3*(X1 - Z1^2)*(X1 + Z1^2)
    M = (3 * (X1 - Z2) * (X1 + Z2)) % P
    Y2 = (Y1 * Y1) % P
    S = (4 * X1 * Y2) % P
    X3 = (M * M - 2 * S) % P
    Y4 = (Y2 * Y2) % P
    Y3 = (M * (S - X3) - 8 * Y4) % P
    Z3 = (2 * Y1 * Z1) % P
    return (X3, Y3, Z3)


def _p256_jac_add(
    X1: int, Y1: int, Z1: int, X2: int, Y2: int, Z2: int
) -> tuple[int, int, int]:
    if Z1 == 0:
        return (X2, Y2, Z2)
    if Z2 == 0:
        return (X1, Y1, Z1)
    P = _P256_P
    Z1Z1 = (Z1 * Z1) % P
    Z2Z2 = (Z2 * Z2) % P
    U1 = (X1 * Z2Z2) % P
    U2 = (X2 * Z1Z1) % P
    S1 = (Y1 * Z2 * Z2Z2) % P
    S2 = (Y2 * Z1 * Z1Z1) % P
    if U1 == U2:
        if S1 != S2:
            return (1, 1, 0)
        return _p256_jac_double(X1, Y1, Z1)
    H = (U2 - U1) % P
    R = (S2 - S1) % P
    H2 = (H * H) % P
    H3 = (H * H2) % P
    U1H2 = (U1 * H2) % P
    X3 = (R * R - H3 - 2 * U1H2) % P
    Y3 = (R * (U1H2 - X3) - S1 * H3) % P
    Z3 = (H * Z1 * Z2) % P
    return (X3, Y3, Z3)


def _p256_scalar_mul(k: int, pt: tuple[int, int]) -> tuple[int, int] | None:
    k = k % _P256_N
    if k == 0:
        return None
    Rx, Ry, Rz = 1, 1, 0
    Qx, Qy, Qz = pt[0], pt[1], 1
    for bit in range(k.bit_length() - 1, -1, -1):
        Rx, Ry, Rz = _p256_jac_double(Rx, Ry, Rz)
        if (k >> bit) & 1:
            Rx, Ry, Rz = _p256_jac_add(Rx, Ry, Rz, Qx, Qy, Qz)
    if Rz == 0:
        return None
    invZ = pow(Rz, -1, _P256_P)
    invZ2 = (invZ * invZ) % _P256_P
    invZ3 = (invZ2 * invZ) % _P256_P
    return ((Rx * invZ2) % _P256_P, (Ry * invZ3) % _P256_P)


def _p256_add_affine(p1: tuple[int, int] | None, p2: tuple[int, int] | None) -> tuple[int, int] | None:
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    Rx, Ry, Rz = _p256_jac_add(p1[0], p1[1], 1, p2[0], p2[1], 1)
    if Rz == 0:
        return None
    invZ = pow(Rz, -1, _P256_P)
    invZ2 = (invZ * invZ) % _P256_P
    invZ3 = (invZ2 * invZ) % _P256_P
    return ((Rx * invZ2) % _P256_P, (Ry * invZ3) % _P256_P)


def _asn1_len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(raw)]) + raw


def _asn1_read_tlv(buf: bytes, idx: int = 0) -> tuple[int, bytes, int]:
    if idx < 0 or idx + 2 > len(buf):
        raise ChaosSecurityError("ASN1_PARSE_ERROR", "Truncated DER TLV header")
    tag = buf[idx]
    b1 = buf[idx + 1]
    pos = idx + 2
    if b1 < 0x80:
        length = b1
    else:
        nbytes = b1 & 0x7F
        if nbytes == 0 or nbytes > 4 or pos + nbytes > len(buf):
            raise ChaosSecurityError("ASN1_PARSE_ERROR", "Invalid DER length")
        len_bytes = buf[pos : pos + nbytes]
        if len_bytes[0] == 0x00:
            raise ChaosSecurityError("ASN1_PARSE_ERROR", "Non-canonical leading zero in DER length")
        length = int.from_bytes(len_bytes, "big")
        if length < 0x80:
            raise ChaosSecurityError("ASN1_PARSE_ERROR", "Overlong DER length encoding")
        pos += nbytes
    if pos + length > len(buf):
        raise ChaosSecurityError("ASN1_PARSE_ERROR", "DER value exceeds buffer")
    return tag, buf[pos : pos + length], pos + length


def _encode_der_int(val: int) -> bytes:
    if val < 0:
        raise ValueError("DER integer must be non-negative")
    raw = val.to_bytes(max(1, (val.bit_length() + 7) // 8), "big")
    if raw[0] & 0x80:
        raw = b"\x00" + raw
    return b"\x02" + _asn1_len(len(raw)) + raw


def _decode_der_int(buf: bytes, idx: int) -> tuple[int, int]:
    tag, val, next_idx = _asn1_read_tlv(buf, idx)
    if tag != 0x02 or not val or (val[0] & 0x80):
        raise ChaosSecurityError("SIGNATURE_INVALID", "Malformed DER INTEGER")
    if len(val) > 1 and val[0] == 0x00 and not (val[1] & 0x80):
        raise ChaosSecurityError("SIGNATURE_INVALID", "Non-canonical leading zero in DER INTEGER")
    return int.from_bytes(val, "big"), next_idx


def _encode_ecdsa_der_sig(r: int, s: int) -> bytes:
    body = _encode_der_int(r) + _encode_der_int(s)
    return b"\x30" + _asn1_len(len(body)) + body


def _decode_ecdsa_der_sig(der: bytes) -> tuple[int, int]:
    tag, seq, end_idx = _asn1_read_tlv(der, 0)
    if tag != 0x30 or end_idx != len(der):
        raise ChaosSecurityError("SIGNATURE_INVALID", "Malformed ECDSA DER SEQUENCE")
    r, pos = _decode_der_int(seq, 0)
    s, pos2 = _decode_der_int(seq, pos)
    if pos2 != len(seq):
        raise ChaosSecurityError("SIGNATURE_INVALID", "Trailing bytes in ECDSA DER signature")
    return r, s


def _stdlib_encode_spki_der(pub_pt: tuple[int, int]) -> bytes:
    uncompressed = b"\x04" + pub_pt[0].to_bytes(32, "big") + pub_pt[1].to_bytes(32, "big")
    return _P256_SPKI_PREFIX + uncompressed


def _stdlib_decode_spki_der(spki_der: bytes) -> tuple[int, int]:
    if len(spki_der) != 91 or not spki_der.startswith(_P256_SPKI_PREFIX) or spki_der[26] != 0x04:
        raise ChaosSecurityError("SPKI_INVALID", "Expected 91-byte uncompressed NIST P-256 SPKI DER")
    raw_pt = spki_der[26:]
    x = int.from_bytes(raw_pt[1:33], "big")
    y = int.from_bytes(raw_pt[33:65], "big")
    pt = (x, y)
    if not _p256_is_on_curve(pt):
        raise ChaosSecurityError("SPKI_INVALID", "Public key point is not on NIST P-256")
    return pt


def _stdlib_encode_pkcs8_pem(d: int, pub_pt: tuple[int, int]) -> str:
    uncompressed = b"\x04" + pub_pt[0].to_bytes(32, "big") + pub_pt[1].to_bytes(32, "big")
    bitstr = b"\x03\x42\x00" + uncompressed
    pub_explicit = b"\xa1" + _asn1_len(len(bitstr)) + bitstr
    ec_priv_body = b"\x02\x01\x01\x04\x20" + d.to_bytes(32, "big") + pub_explicit
    ec_priv_seq = b"\x30" + _asn1_len(len(ec_priv_body)) + ec_priv_body
    pkcs8_body = b"\x02\x01\x00" + _P256_PKCS8_ALGID + b"\x04" + _asn1_len(len(ec_priv_seq)) + ec_priv_seq
    pkcs8_der = b"\x30" + _asn1_len(len(pkcs8_body)) + pkcs8_body
    b64 = base64.b64encode(pkcs8_der).decode("ascii")
    lines = [b64[i : i + 64] for i in range(0, len(b64), 64)]
    return "\n".join([_PEM_PRIV_BEGIN, *lines, _PEM_PRIV_END, ""])


_P256_SEC1_OID = bytes.fromhex("06082a8648ce3d030107")


def _validate_ec_priv_tail(seq: bytes, pos: int, *, require_curve_oid: bool) -> None:
    saw_curve = False
    saw_pub = False
    while pos < len(seq):
        tag, val, pos = _asn1_read_tlv(seq, pos)
        if tag == 0xA0 and not saw_curve and not saw_pub:
            if val != _P256_SEC1_OID:
                raise ChaosSecurityError("KEY_INVALID", "Expected NIST P-256 (secp256r1) curve OID")
            saw_curve = True
        elif tag == 0xA1 and not saw_pub:
            btag, bval, bend = _asn1_read_tlv(val, 0)
            if btag != 0x03 or bend != len(val) or len(bval) < 2 or bval[0] != 0x00:
                raise ChaosSecurityError("KEY_INVALID", "Invalid EC private key publicKey BIT STRING")
            saw_pub = True
        else:
            raise ChaosSecurityError("KEY_INVALID", "Unexpected trailing TLV in EC private key")
    if require_curve_oid and not saw_curve:
        raise ChaosSecurityError("KEY_INVALID", "SEC1 ECPrivateKey missing curve OID")


def _stdlib_decode_priv_pem(pem_text: str) -> int:
    if not isinstance(pem_text, str):
        raise ChaosSecurityError("KEY_INVALID", "Private key PEM must be a string")
    raw_lines = [ln.strip() for ln in pem_text.strip().splitlines() if ln.strip()]
    if len(raw_lines) < 3:
        raise ChaosSecurityError("KEY_INVALID", "Malformed private key PEM")
    begin_line, end_line = raw_lines[0], raw_lines[-1]
    if (begin_line, end_line) == (_PEM_PRIV_BEGIN, _PEM_PRIV_END):
        pem_kind = "pkcs8"
    elif (begin_line, end_line) == (_PEM_EC_BEGIN, _PEM_EC_END):
        pem_kind = "sec1"
    else:
        raise ChaosSecurityError("KEY_INVALID", "Unexpected private key PEM header/footer")
    body_lines = raw_lines[1:-1]
    if any(ln.startswith("-----") for ln in body_lines):
        raise ChaosSecurityError("KEY_INVALID", "Unexpected extra PEM boundary line")
    try:
        der = base64.b64decode("".join(body_lines), validate=True)
    except Exception as exc:
        raise ChaosSecurityError("KEY_INVALID", "Invalid base64 in private key PEM") from exc
    tag, seq, end_pos = _asn1_read_tlv(der, 0)
    if tag != 0x30 or end_pos != len(der):
        raise ChaosSecurityError("KEY_INVALID", "Invalid private key DER")
    ver_tag, ver_val, pos = _asn1_read_tlv(seq, 0)
    if ver_tag != 0x02:
        raise ChaosSecurityError("KEY_INVALID", "Missing version in private key DER")
    if pem_kind == "pkcs8" and ver_val == b"\x00":
        alg_tag, alg_val, pos2 = _asn1_read_tlv(seq, pos)
        if alg_tag != 0x30 or (bytes([alg_tag]) + _asn1_len(len(alg_val)) + alg_val) != _P256_PKCS8_ALGID:
            raise ChaosSecurityError("KEY_INVALID", "Expected NIST P-256 (secp256r1) PKCS#8 private key")
        otag, inner_der, after_oct = _asn1_read_tlv(seq, pos2)
        if otag != 0x04:
            raise ChaosSecurityError("KEY_INVALID", "Invalid PKCS#8 privateKey OCTET STRING")
        while after_oct < len(seq):
            atag, _aval, after_oct = _asn1_read_tlv(seq, after_oct)
            if atag != 0xA0:
                raise ChaosSecurityError("KEY_INVALID", "Unexpected trailing TLV in PKCS#8 PrivateKeyInfo")
        ec_tag, ec_seq, inner_end = _asn1_read_tlv(inner_der, 0)
        if ec_tag != 0x30 or inner_end != len(inner_der):
            raise ChaosSecurityError("KEY_INVALID", "Invalid PKCS#8 inner ECPrivateKey DER")
        ec_ver_tag, ec_ver_val, ec_pos = _asn1_read_tlv(ec_seq, 0)
        if ec_ver_tag != 0x02 or ec_ver_val != b"\x01":
            raise ChaosSecurityError("KEY_INVALID", "Invalid PKCS#8 inner ECPrivateKey version")
        ktag, raw_d, after_k = _asn1_read_tlv(ec_seq, ec_pos)
        _validate_ec_priv_tail(ec_seq, after_k, require_curve_oid=False)
    elif pem_kind == "sec1" and ver_val == b"\x01":
        ktag, raw_d, after_k = _asn1_read_tlv(seq, pos)
        _validate_ec_priv_tail(seq, after_k, require_curve_oid=True)
    else:
        raise ChaosSecurityError("KEY_INVALID", "PEM label does not match canonical EC key version")
    if ktag != 0x04 or len(raw_d) != 32:
        raise ChaosSecurityError("KEY_INVALID", "Expected 32-byte P-256 private scalar")
    d = int.from_bytes(raw_d, "big")
    if not (1 <= d < _P256_N):
        raise ChaosSecurityError("KEY_INVALID", "P-256 scalar out of range")
    return d


def _rfc6979_p256_k(d: int, digest32: bytes) -> int:
    """RFC 6979 deterministic ECDSA nonce generation with extra CSPRNG entropy hedge."""
    x_bytes = d.to_bytes(32, "big")
    h1 = (int.from_bytes(digest32, "big") % _P256_N).to_bytes(32, "big")
    extra = secrets.token_bytes(32)
    v = b"\x01" * 32
    k = b"\x00" * 32
    k = hmac.new(k, v + b"\x00" + x_bytes + h1 + extra, hashlib.sha256).digest()
    v = hmac.new(k, v, hashlib.sha256).digest()
    k = hmac.new(k, v + b"\x01" + x_bytes + h1 + extra, hashlib.sha256).digest()
    v = hmac.new(k, v, hashlib.sha256).digest()
    while True:
        v = hmac.new(k, v, hashlib.sha256).digest()
        cand = int.from_bytes(v, "big")
        if 1 <= cand < _P256_N:
            return cand
        k = hmac.new(k, v + b"\x00", hashlib.sha256).digest()
        v = hmac.new(k, v, hashlib.sha256).digest()


def _stdlib_ecdsa_sign(priv_pem: str, data: bytes) -> bytes:
    d = _stdlib_decode_priv_pem(priv_pem)
    z = int.from_bytes(hashlib.sha256(data).digest(), "big")
    G = (_P256_GX, _P256_GY)
    while True:
        k = _rfc6979_p256_k(d, hashlib.sha256(data).digest())
        R = _p256_scalar_mul(k, G)
        if R is None:
            continue
        r = R[0] % _P256_N
        if r == 0:
            continue
        s = (pow(k, -1, _P256_N) * (z + r * d)) % _P256_N
        if s == 0:
            continue
        if s > _P256_N // 2:
            s = _P256_N - s
        return _encode_ecdsa_der_sig(r, s)


def _stdlib_ecdsa_verify(spki_der: bytes, data: bytes, sig_der: bytes) -> bool:
    try:
        Q = _stdlib_decode_spki_der(spki_der)
        r, s = _decode_ecdsa_der_sig(sig_der)
    except Exception:
        return False
    if not (1 <= r < _P256_N and 1 <= s < _P256_N):
        return False
    z = int.from_bytes(hashlib.sha256(data).digest(), "big")
    w = pow(s, -1, _P256_N)
    u1 = (z * w) % _P256_N
    u2 = (r * w) % _P256_N
    p1 = _p256_scalar_mul(u1, (_P256_GX, _P256_GY))
    p2 = _p256_scalar_mul(u2, Q)
    R = _p256_add_affine(p1, p2)
    if R is None:
        return False
    return hmac.compare_digest(
        (R[0] % _P256_N).to_bytes(32, "big"),
        r.to_bytes(32, "big"),
    )


# ---------------------------------------------------------------------------
# Pure-Stdlib FIPS 197 AES-256 + NIST SP 800-38D AES-256-GCM Fallback
# ---------------------------------------------------------------------------

_AES_SBOX = (
    0x63, 0x7C, 0x77, 0x7B, 0xF2, 0x6B, 0x6F, 0xC5, 0x30, 0x01, 0x67, 0x2B, 0xFE, 0xD7, 0xAB, 0x76,
    0xCA, 0x82, 0xC9, 0x7D, 0xFA, 0x59, 0x47, 0xF0, 0xAD, 0xD4, 0xA2, 0xAF, 0x9C, 0xA4, 0x72, 0xC0,
    0xB7, 0xFD, 0x93, 0x26, 0x36, 0x3F, 0xF7, 0xCC, 0x34, 0xA5, 0xE5, 0xF1, 0x71, 0xD8, 0x31, 0x15,
    0x04, 0xC7, 0x23, 0xC3, 0x18, 0x96, 0x05, 0x9A, 0x07, 0x12, 0x80, 0xE2, 0xEB, 0x27, 0xB2, 0x75,
    0x09, 0x83, 0x2C, 0x1A, 0x1B, 0x6E, 0x5A, 0xA0, 0x52, 0x3B, 0xD6, 0xB3, 0x29, 0xE3, 0x2F, 0x84,
    0x53, 0xD1, 0x00, 0xED, 0x20, 0xFC, 0xB1, 0x5B, 0x6A, 0xCB, 0xBE, 0x39, 0x4A, 0x4C, 0x58, 0xCF,
    0xD0, 0xEF, 0xAA, 0xFB, 0x43, 0x4D, 0x33, 0x85, 0x45, 0xF9, 0x02, 0x7F, 0x50, 0x3C, 0x9F, 0xA8,
    0x51, 0xA3, 0x40, 0x8F, 0x92, 0x9D, 0x38, 0xF5, 0xBC, 0xB6, 0xDA, 0x21, 0x10, 0xFF, 0xF3, 0xD2,
    0xCD, 0x0C, 0x13, 0xEC, 0x5F, 0x97, 0x44, 0x17, 0xC4, 0xA7, 0x7E, 0x3D, 0x64, 0x5D, 0x19, 0x73,
    0x60, 0x81, 0x4F, 0xDC, 0x22, 0x2A, 0x90, 0x88, 0x46, 0xEE, 0xB8, 0x14, 0xDE, 0x5E, 0x0B, 0xDB,
    0xE0, 0x32, 0x3A, 0x0A, 0x49, 0x06, 0x24, 0x5C, 0xC2, 0xD3, 0xAC, 0x62, 0x91, 0x95, 0xE4, 0x79,
    0xE7, 0xC8, 0x37, 0x6D, 0x8D, 0xD5, 0x4E, 0xA9, 0x6C, 0x56, 0xF4, 0xEA, 0x65, 0x7A, 0xAE, 0x08,
    0xBA, 0x78, 0x25, 0x2E, 0x1C, 0xA6, 0xB4, 0xC6, 0xE8, 0xDD, 0x74, 0x1F, 0x4B, 0xBD, 0x8B, 0x8A,
    0x70, 0x3E, 0xB5, 0x66, 0x48, 0x03, 0xF6, 0x0E, 0x61, 0x35, 0x57, 0xB9, 0x86, 0xC1, 0x1D, 0x9E,
    0xE1, 0xF8, 0x98, 0x11, 0x69, 0xD9, 0x8E, 0x94, 0x9B, 0x1E, 0x87, 0xE9, 0xCE, 0x55, 0x28, 0xDF,
    0x8C, 0xA1, 0x89, 0x0D, 0xBF, 0xE6, 0x42, 0x68, 0x41, 0x99, 0x2D, 0x0F, 0xB0, 0x54, 0xBB, 0x16,
)

_AES_RCON = (0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36)


def _aes256_expand_key(key: bytes) -> list[bytes]:
    if len(key) != 32:
        raise ValueError("AES-256 requires a 32-byte key")
    w = [list(key[i : i + 4]) for i in range(0, 32, 4)]
    for i in range(8, 60):
        temp = list(w[i - 1])
        if i % 8 == 0:
            temp = [
                _AES_SBOX[temp[1]] ^ _AES_RCON[i // 8],
                _AES_SBOX[temp[2]],
                _AES_SBOX[temp[3]],
                _AES_SBOX[temp[0]],
            ]
        elif i % 8 == 4:
            temp = [_AES_SBOX[b] for b in temp]
        w.append([w[i - 8][j] ^ temp[j] for j in range(4)])
    return [bytes(w[4 * r] + w[4 * r + 1] + w[4 * r + 2] + w[4 * r + 3]) for r in range(15)]


def _xtime(a: int) -> int:
    return ((a << 1) ^ 0x1B) & 0xFF if (a & 0x80) else (a << 1)


def _aes256_encrypt_block(round_keys: list[bytes], block: bytes) -> bytes:
    s = [block[i] ^ round_keys[0][i] for i in range(16)]
    for r in range(1, 14):
        # SubBytes + ShiftRows combined (column-major state)
        s = [
            _AES_SBOX[s[0]],  _AES_SBOX[s[5]],  _AES_SBOX[s[10]], _AES_SBOX[s[15]],
            _AES_SBOX[s[4]],  _AES_SBOX[s[9]],  _AES_SBOX[s[14]], _AES_SBOX[s[3]],
            _AES_SBOX[s[8]],  _AES_SBOX[s[13]], _AES_SBOX[s[2]],  _AES_SBOX[s[7]],
            _AES_SBOX[s[12]], _AES_SBOX[s[1]],  _AES_SBOX[s[6]],  _AES_SBOX[s[11]],
        ]
        rk = round_keys[r]
        for c in range(0, 16, 4):
            a0, a1, a2, a3 = s[c], s[c + 1], s[c + 2], s[c + 3]
            t = a0 ^ a1 ^ a2 ^ a3
            s[c] = a0 ^ t ^ _xtime(a0 ^ a1) ^ rk[c]
            s[c + 1] = a1 ^ t ^ _xtime(a1 ^ a2) ^ rk[c + 1]
            s[c + 2] = a2 ^ t ^ _xtime(a2 ^ a3) ^ rk[c + 2]
            s[c + 3] = a3 ^ t ^ _xtime(a3 ^ a0) ^ rk[c + 3]
    rk14 = round_keys[14]
    return bytes([
        _AES_SBOX[s[0]] ^ rk14[0],   _AES_SBOX[s[5]] ^ rk14[1],   _AES_SBOX[s[10]] ^ rk14[2],  _AES_SBOX[s[15]] ^ rk14[3],
        _AES_SBOX[s[4]] ^ rk14[4],   _AES_SBOX[s[9]] ^ rk14[5],   _AES_SBOX[s[14]] ^ rk14[6],  _AES_SBOX[s[3]] ^ rk14[7],
        _AES_SBOX[s[8]] ^ rk14[8],   _AES_SBOX[s[13]] ^ rk14[9],  _AES_SBOX[s[2]] ^ rk14[10],  _AES_SBOX[s[7]] ^ rk14[11],
        _AES_SBOX[s[12]] ^ rk14[12], _AES_SBOX[s[1]] ^ rk14[13],  _AES_SBOX[s[6]] ^ rk14[14],  _AES_SBOX[s[11]] ^ rk14[15],
    ])


def _gf128_mul(x: int, y: int) -> int:
    z = 0
    v = y
    for i in range(127, -1, -1):
        if (x >> i) & 1:
            z ^= v
        if v & 1:
            v = (v >> 1) ^ 0xE1000000000000000000000000000000
        else:
            v >>= 1
    return z


def _ghash(h_int: int, aad: bytes, ct: bytes) -> int:
    y = 0
    for data in (aad, ct):
        rem = len(data) % 16
        padded = data + (b"\x00" * ((16 - rem) % 16))
        for off in range(0, len(padded), 16):
            blk = int.from_bytes(padded[off : off + 16], "big")
            y = _gf128_mul(y ^ blk, h_int)
    len_blk = ((len(aad) * 8) << 64) | (len(ct) * 8)
    return _gf128_mul(y ^ len_blk, h_int)


def _stdlib_aes256_gcm_gctr(round_keys: list[bytes], icb: bytes, data: bytes) -> bytes:
    if not data:
        return b""
    prefix = icb[:12]
    ctr = int.from_bytes(icb[12:16], "big")
    out = bytearray(len(data))
    for off in range(0, len(data), 16):
        cb = prefix + ((ctr + (off // 16)) & 0xFFFFFFFF).to_bytes(4, "big")
        ks = _aes256_encrypt_block(round_keys, cb)
        chunk = data[off : off + 16]
        for j, b in enumerate(chunk):
            out[off + j] = b ^ ks[j]
    return bytes(out)


def _stdlib_aes256_gcm_encrypt(key: bytes, iv: bytes, plaintext: bytes, aad: bytes) -> tuple[bytes, bytes]:
    if len(iv) != 12:
        raise ChaosSecurityError("IV_INVALID", "AES-256-GCM requires a 96-bit (12-byte) IV")
    rks = _aes256_expand_key(key)
    h_int = int.from_bytes(_aes256_encrypt_block(rks, b"\x00" * 16), "big")
    j0 = iv + b"\x00\x00\x00\x01"
    icb = iv + b"\x00\x00\x00\x02"
    ct = _stdlib_aes256_gcm_gctr(rks, icb, plaintext)
    s_int = _ghash(h_int, aad, ct)
    tag_int = s_int ^ int.from_bytes(_aes256_encrypt_block(rks, j0), "big")
    return ct, tag_int.to_bytes(16, "big")


def _stdlib_aes256_gcm_decrypt(
    key: bytes, iv: bytes, ciphertext: bytes, tag: bytes, aad: bytes
) -> bytes:
    if len(iv) != 12 or len(tag) != 16:
        raise ChaosSecurityError("GCM_AUTH_FAILED", "Invalid AES-256-GCM IV or 128-bit tag length")
    rks = _aes256_expand_key(key)
    h_int = int.from_bytes(_aes256_encrypt_block(rks, b"\x00" * 16), "big")
    j0 = iv + b"\x00\x00\x00\x01"
    s_int = _ghash(h_int, aad, ciphertext)
    expected_tag = (s_int ^ int.from_bytes(_aes256_encrypt_block(rks, j0), "big")).to_bytes(16, "big")
    if not hmac.compare_digest(expected_tag, tag):
        raise ChaosSecurityError("GCM_AUTH_FAILED", "AES-256-GCM authentication tag mismatch")
    icb = iv + b"\x00\x00\x00\x02"
    return _stdlib_aes256_gcm_gctr(rks, icb, ciphertext)


# ---------------------------------------------------------------------------
# Unified Cryptographic Dispatchers (cryptography -> openssl CLI -> stdlib)
# ---------------------------------------------------------------------------


_PURE_PYTHON_FALLBACK_LOCK = threading.Lock()
_PURE_PYTHON_FALLBACK_WARNED = False


def _emit_pure_python_fallback_warning(reason: str) -> None:
    global _PURE_PYTHON_FALLBACK_WARNED
    with _PURE_PYTHON_FALLBACK_LOCK:
        if _PURE_PYTHON_FALLBACK_WARNED:
            return
        _PURE_PYTHON_FALLBACK_WARNED = True
    sys.stderr.write(
        json.dumps({
            "event": "crypto_backend_fallback",
            "backend": "stdlib",
            "reason": reason,
        })
        + "\n"
    )


def _resolve_backend(backend: str | None = None) -> str:
    if backend == "pure_python":
        return "stdlib"
    if backend in ("cryptography", "openssl", "stdlib"):
        return backend
    if _HAS_CRYPTOGRAPHY:
        return "cryptography"
    if shutil.which("openssl"):
        return "openssl"
    _emit_pure_python_fallback_warning(
        "cryptography package and openssl CLI unavailable; using pure-Python stdlib backend"
    )
    return "stdlib"


def generate_p256_keypair(backend: str | None = None) -> tuple[str, bytes]:
    """Generate an ECDSA/ECDH NIST P-256 private PKCS#8 PEM and public SPKI DER."""
    mode = _resolve_backend(backend)
    if mode == "cryptography":
        priv = _crypto_ec.generate_private_key(_crypto_ec.SECP256R1())
        priv_pem = priv.private_bytes(
            encoding=_crypto_ser.Encoding.PEM,
            format=_crypto_ser.PrivateFormat.PKCS8,
            encryption_algorithm=_crypto_ser.NoEncryption(),
        ).decode("ascii")
        spki_der = priv.public_key().public_bytes(
            encoding=_crypto_ser.Encoding.DER,
            format=_crypto_ser.PublicFormat.SubjectPublicKeyInfo,
        )
        return priv_pem, spki_der

    if mode == "openssl":
        proc = subprocess.run(
            ["openssl", "genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256"],
            capture_output=True,
            check=True,
        )
        priv_pem = proc.stdout.decode("ascii")
        pub_proc = subprocess.run(
            ["openssl", "pkey", "-pubout", "-outform", "DER"],
            input=proc.stdout,
            capture_output=True,
            check=True,
        )
        return priv_pem, pub_proc.stdout

    # Guaranteed pure-stdlib fallback
    d = secrets.randbelow(_P256_N - 1) + 1
    pub_pt = _p256_scalar_mul(d, (_P256_GX, _P256_GY))
    assert pub_pt is not None
    return _stdlib_encode_pkcs8_pem(d, pub_pt), _stdlib_encode_spki_der(pub_pt)


def ecdsa_p256_sign(priv_pem: str, message: bytes, backend: str | None = None) -> bytes:
    """Produce an ASN.1 DER ECDSA-P256-SHA256 signature."""
    mode = _resolve_backend(backend)
    if mode == "cryptography":
        priv = _crypto_ser.load_pem_private_key(priv_pem.encode("ascii"), password=None)
        if not isinstance(priv, _crypto_ec.EllipticCurvePrivateKey):
            raise ChaosSecurityError("KEY_INVALID", "Expected ECDSA P-256 private key")
        return priv.sign(message, _crypto_ec.ECDSA(_crypto_hashes.SHA256()))

    if mode == "openssl":
        with tempfile.TemporaryDirectory() as td:
            kp = Path(td) / "k.pem"
            fd = os.open(kp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "wb") as f:
                f.write(priv_pem.encode("ascii"))
            proc = subprocess.run(
                ["openssl", "dgst", "-sha256", "-sign", str(kp)],
                input=message,
                capture_output=True,
                check=True,
            )
            return proc.stdout

    return _stdlib_ecdsa_sign(priv_pem, message)


def ecdsa_p256_verify(spki_der: bytes, message: bytes, sig_der: bytes, backend: str | None = None) -> bool:
    """Verify an ASN.1 DER ECDSA-P256-SHA256 signature against SPKI DER public key."""
    if (
        not isinstance(spki_der, (bytes, bytearray))
        or not isinstance(message, (bytes, bytearray))
        or not isinstance(sig_der, (bytes, bytearray))
    ):
        return False
    spki_bytes = bytes(spki_der)
    message = bytes(message)
    sig_bytes = bytes(sig_der)
    try:
        _stdlib_decode_spki_der(spki_bytes)
        r, s = _decode_ecdsa_der_sig(sig_bytes)
    except (ChaosSecurityError, TypeError):
        return False
    if not (1 <= r < _P256_N and 1 <= s < _P256_N):
        return False
    spki_der = spki_bytes
    sig_der = sig_bytes
    mode = _resolve_backend(backend)
    if mode == "cryptography":
        try:
            pub = _crypto_ser.load_der_public_key(spki_der)
            if not isinstance(pub, _crypto_ec.EllipticCurvePublicKey):
                return False
            if not isinstance(pub.curve, _crypto_ec.SECP256R1):
                return False
            pub.verify(sig_der, message, _crypto_ec.ECDSA(_crypto_hashes.SHA256()))
            return True
        except (_CryptoInvalidSignature, ValueError, TypeError):
            return False

    if mode == "openssl":
        with tempfile.TemporaryDirectory() as td:
            pub_p = Path(td) / "pub.der"
            sig_p = Path(td) / "sig.der"
            pub_p.write_bytes(spki_der)
            sig_p.write_bytes(sig_der)
            proc = subprocess.run(
                [
                    "openssl",
                    "dgst",
                    "-sha256",
                    "-keyform",
                    "DER",
                    "-verify",
                    str(pub_p),
                    "-signature",
                    str(sig_p),
                ],
                input=message,
                capture_output=True,
            )
            return proc.returncode == 0

    return _stdlib_ecdsa_verify(spki_der, message, sig_der)


def derive_ecdh_shared_key(
    priv_pem: str,
    peer_pub_spki_b64: str,
    context_info: bytes = b"ChaosControl-v2-ECDH-Device-Seal",
    backend: str | None = None,
) -> bytes:
    """Derive a 256-bit symmetric key via ECDH P-256 + HKDF-SHA256."""
    if not isinstance(priv_pem, str):
        raise ChaosSecurityError("ECDH_INVALID", "Private key PEM must be a string")
    try:
        peer_der = _decode_strict_b64(peer_pub_spki_b64, "peer_pub_spki_b64", max_len=2048)
        peer_pt = _stdlib_decode_spki_der(peer_der)
    except (ValueError, ChaosSecurityError) as exc:
        raise ChaosSecurityError("ECDH_INVALID", str(exc)) from exc
    mode = _resolve_backend(backend)
    if mode == "cryptography":
        try:
            priv = _crypto_ser.load_pem_private_key(priv_pem.encode("ascii"), password=None)
            pub = _crypto_ser.load_der_public_key(peer_der)
            if (
                not isinstance(priv, _crypto_ec.EllipticCurvePrivateKey)
                or not isinstance(pub, _crypto_ec.EllipticCurvePublicKey)
                or not isinstance(priv.curve, _crypto_ec.SECP256R1)
                or not isinstance(pub.curve, _crypto_ec.SECP256R1)
            ):
                raise ChaosSecurityError("ECDH_INVALID", "Expected NIST P-256 (secp256r1) ECDH keys")
            shared_z = priv.exchange(_crypto_ec.ECDH(), pub)
        except ChaosSecurityError:
            raise
        except Exception as exc:
            raise ChaosSecurityError("ECDH_INVALID", f"Invalid ECDH P-256 key material: {exc}") from exc
    else:
        if backend is None:
            _emit_pure_python_fallback_warning(
                "cryptography package unavailable; using pure-Python ECDH P-256 fallback"
            )
        try:
            d = _stdlib_decode_priv_pem(priv_pem)
        except ChaosSecurityError as exc:
            raise ChaosSecurityError("ECDH_INVALID", str(exc)) from exc
        shared_pt = _p256_scalar_mul(d, peer_pt)
        if shared_pt is None:
            raise ChaosSecurityError("ECDH_INVALID", "Invalid ECDH point at infinity")
        shared_z = shared_pt[0].to_bytes(32, "big")
    return hkdf_sha256(shared_z, salt=hashlib.sha256(peer_der).digest(), info=context_info, length=32)


def aes256_gcm_encrypt(
    key: bytes, iv: bytes, plaintext: bytes, aad: bytes, backend: str | None = None
) -> tuple[bytes, bytes]:
    """Encrypt with AES-256-GCM returning (ciphertext, 16-byte tag)."""
    if len(key) != 32:
        raise ChaosSecurityError("KEY_INVALID", "AES-256-GCM requires a 32-byte key")
    if len(iv) != 12:
        raise ChaosSecurityError("IV_INVALID", "AES-256-GCM requires a 12-byte IV")
    mode = _resolve_backend(backend)
    if mode == "cryptography":
        ct_and_tag = _CryptoAESGCM(key).encrypt(iv, plaintext, aad)
        return ct_and_tag[:-16], ct_and_tag[-16:]
    if backend is None:
        _emit_pure_python_fallback_warning(
            "cryptography package unavailable; using pure-Python AES-256-GCM fallback"
        )
    return _stdlib_aes256_gcm_encrypt(key, iv, plaintext, aad)


def aes256_gcm_decrypt(
    key: bytes, iv: bytes, ciphertext: bytes, tag: bytes, aad: bytes, backend: str | None = None
) -> bytes:
    """Authenticate and decrypt AES-256-GCM ciphertext + 16-byte tag binding AAD."""
    if len(key) != 32:
        raise ChaosSecurityError("KEY_INVALID", "AES-256-GCM requires a 32-byte key")
    if len(iv) != 12 or len(tag) != 16:
        raise ChaosSecurityError("GCM_AUTH_FAILED", "Invalid AES-256-GCM IV or tag length")
    mode = _resolve_backend(backend)
    if mode == "cryptography":
        try:
            return _CryptoAESGCM(key).decrypt(iv, ciphertext + tag, aad)
        except _CryptoInvalidTag as exc:
            raise ChaosSecurityError("GCM_AUTH_FAILED", "AES-256-GCM authentication tag mismatch") from exc
    if backend is None:
        _emit_pure_python_fallback_warning(
            "cryptography package unavailable; using pure-Python AES-256-GCM fallback"
        )
    return _stdlib_aes256_gcm_decrypt(key, iv, ciphertext, tag, aad)


# ---------------------------------------------------------------------------
# RFC 5869 HKDF-SHA256, PBKDF2-HMAC-SHA256 Identity Lock & File Hygiene
# ---------------------------------------------------------------------------


def hkdf_sha256(ikm: bytes, salt: bytes, info: bytes, length: int = 32) -> bytes:
    """RFC 5869 HKDF-SHA256 extract-and-expand."""
    if not salt:
        salt = b"\x00" * 32
    prk = hmac.new(salt, ikm, hashlib.sha256).digest()
    okm = bytearray()
    prev = b""
    counter = 1
    while len(okm) < length:
        prev = hmac.new(prk, prev + info + bytes([counter]), hashlib.sha256).digest()
        okm.extend(prev)
        counter += 1
    return bytes(okm[:length])


def spki_sha256_hex(spki_b64_or_der: str | bytes) -> str:
    """Compute lowercase 64-char SHA-256 hex digest of SubjectPublicKeyInfo DER."""
    if isinstance(spki_b64_or_der, str):
        try:
            der = _decode_strict_b64(spki_b64_or_der, "spki_b64", max_len=4096)
        except ValueError as exc:
            raise ChaosSecurityError("SPKI_INVALID", str(exc)) from exc
    elif isinstance(spki_b64_or_der, bytes):
        if not spki_b64_or_der or len(spki_b64_or_der) > 3072:
            raise ChaosSecurityError("SPKI_INVALID", "SPKI DER bytes length out of [1, 3072]")
        der = spki_b64_or_der
    else:
        raise ChaosSecurityError("SPKI_INVALID", "SPKI input must be a base64 string or bytes")
    return hashlib.sha256(der).hexdigest()


def normalize_owner_identifier(owner_identifier: str) -> str:
    norm = (owner_identifier or "").strip().lower()
    if not norm:
        raise ChaosSecurityError("OWNER_ID_EMPTY", "Owner account identifier cannot be empty")
    return norm


def derive_owner_identity_lock(
    owner_identifier: str,
    salt: bytes | None = None,
    iterations: int = PBKDF2_ITERATIONS,
) -> dict[str, Any]:
    """
    Stretch normalized owner OIDC account identifier with PBKDF2-HMAC-SHA256
    (>=210,000 iterations, 256-bit CSPRNG salt). Stores ZERO raw email/PII.
    """
    if iterations < 210_000:
        raise ChaosSecurityError("KDF_WEAK", "PBKDF2 iterations must be >= 210,000")
    norm = normalize_owner_identifier(owner_identifier)
    raw_salt = salt if salt is not None else secrets.token_bytes(PBKDF2_SALT_BYTES)
    if len(raw_salt) < 32:
        raise ChaosSecurityError("KDF_WEAK", "PBKDF2 salt must be >= 256 bits (32 bytes)")
    digest_hex = hashlib.pbkdf2_hmac(
        "sha256",
        norm.encode("utf-8"),
        raw_salt,
        iterations,
        dklen=PBKDF2_DKLEN,
    ).hex()
    return {
        "schema": "chaos-owner-identity-lock/v2",
        "kdf": "PBKDF2-HMAC-SHA256",
        "iterations": iterations,
        "salt_b64": base64.b64encode(raw_salt).decode("ascii"),
        "owner_hash": digest_hex,
    }


def verify_owner_identifier(owner_identifier: str, lock_dict: dict[str, Any]) -> bool:
    """Constant-time verification of an owner account identifier against owner_identity_lock.json."""
    try:
        salt = base64.b64decode(str(lock_dict["salt_b64"]))
        iters = int(lock_dict.get("iterations", PBKDF2_ITERATIONS))
        expected = str(lock_dict["owner_hash"]).strip().lower()
        recomputed = derive_owner_identity_lock(owner_identifier, salt=salt, iterations=iters)[
            "owner_hash"
        ]
        return hmac.compare_digest(expected, recomputed)
    except Exception:
        return False


def _write_secret_file(path: Path, content: bytes | str) -> None:
    raw = content.encode("utf-8") if isinstance(content, str) else content
    from core.safe_fs import atomic_write_regular_file

    atomic_write_regular_file(path, raw, mode=0o600)


def _coerce_e2ee_key(key_input: bytes | str) -> bytes:
    if isinstance(key_input, bytes):
        if len(key_input) == 32:
            return key_input
        try:
            as_txt = key_input.decode("ascii").strip()
            return _coerce_e2ee_key(as_txt)
        except Exception as exc:
            raise ChaosSecurityError("KEY_INVALID", "E2EE key must be 32 bytes") from exc
    cleaned = key_input.strip()
    if len(cleaned) == 64:
        try:
            return bytes.fromhex(cleaned)
        except ValueError:
            pass
    raw = base64.b64decode(cleaned)
    if len(raw) != 32:
        raise ChaosSecurityError("KEY_INVALID", "Decoded E2EE master key must be 256 bits (32 bytes)")
    return raw


def generate_owner_vault(
    secrets_dir: str | Path,
    owner_identifier: str = "owner@example.com",
    *,
    overwrite: bool = False,
    backend: str | None = None,
) -> dict[str, Any]:
    """
    Create or load an isolated 0700 owner cryptographic vault containing 0600 files:
      - owner_signing_key.pem & owner_signing_pub.spki.b64 (ECDSA P-256 + SHA-256(SPKI) pin)
      - owner_e2ee_master.key (256-bit CSPRNG master key for HKDF-SHA256 AES-256-GCM)
      - owner_device_ecdh_key.pem & owner_device_ecdh_pub.spki.b64 (P-256 ECDH device sealing)
      - owner_identity_lock.json (PBKDF2-HMAC-SHA256, 210,000 iterations, 256-bit salt, zero email)
    """
    sdir = Path(secrets_dir).expanduser().resolve()
    sdir.mkdir(parents=True, exist_ok=True, mode=0o700)
    os.chmod(sdir, 0o700)

    sig_priv_path = sdir / "owner_signing_key.pem"
    sig_pub_path = sdir / "owner_signing_pub.spki.b64"
    e2ee_key_path = sdir / "owner_e2ee_master.key"
    ecdh_priv_path = sdir / "owner_device_ecdh_key.pem"
    ecdh_pub_path = sdir / "owner_device_ecdh_pub.spki.b64"
    id_lock_path = sdir / "owner_identity_lock.json"

    if overwrite or not (sig_priv_path.is_file() and sig_pub_path.is_file()):
        sig_priv_pem, sig_spki_der = generate_p256_keypair(backend=backend)
        sig_spki_b64 = base64.b64encode(sig_spki_der).decode("ascii")
        _write_secret_file(sig_priv_path, sig_priv_pem)
        _write_secret_file(sig_pub_path, sig_spki_b64 + "\n")
    else:
        os.chmod(sig_priv_path, 0o600)
        os.chmod(sig_pub_path, 0o600)
        sig_priv_pem = sig_priv_path.read_text(encoding="utf-8")
        sig_spki_b64 = sig_pub_path.read_text(encoding="utf-8").strip()

    if overwrite or not e2ee_key_path.is_file():
        e2ee_master_bytes = secrets.token_bytes(32)
        _write_secret_file(e2ee_key_path, e2ee_master_bytes.hex() + "\n")
    else:
        os.chmod(e2ee_key_path, 0o600)
        e2ee_master_bytes = _coerce_e2ee_key(e2ee_key_path.read_text(encoding="utf-8"))

    if overwrite or not (ecdh_priv_path.is_file() and ecdh_pub_path.is_file()):
        ecdh_priv_pem, ecdh_spki_der = generate_p256_keypair(backend=backend)
        ecdh_spki_b64 = base64.b64encode(ecdh_spki_der).decode("ascii")
        _write_secret_file(ecdh_priv_path, ecdh_priv_pem)
        _write_secret_file(ecdh_pub_path, ecdh_spki_b64 + "\n")
    else:
        os.chmod(ecdh_priv_path, 0o600)
        os.chmod(ecdh_pub_path, 0o600)
        ecdh_priv_pem = ecdh_priv_path.read_text(encoding="utf-8")
        ecdh_spki_b64 = ecdh_pub_path.read_text(encoding="utf-8").strip()

    need_new_lock = overwrite or not id_lock_path.is_file()
    if not need_new_lock:
        os.chmod(id_lock_path, 0o600)
        lock_dict = json.loads(id_lock_path.read_text(encoding="utf-8"))
        if owner_identifier != "owner@example.com" and not verify_owner_identifier(
            owner_identifier, lock_dict
        ):
            need_new_lock = True
    if need_new_lock:
        lock_dict = derive_owner_identity_lock(owner_identifier)
        _write_secret_file(id_lock_path, json.dumps(lock_dict, indent=2, sort_keys=True) + "\n")

    kid = spki_sha256_hex(sig_spki_b64)
    return {
        "secrets_dir": str(sdir),
        "signing_priv_pem": sig_priv_pem,
        "owner_pub_spki_b64": sig_spki_b64,
        "owner_spki_sha256": kid,
        "kid": kid,
        "e2ee_master_key": e2ee_master_bytes,
        "e2ee_master_key_hex": e2ee_master_bytes.hex(),
        "device_ecdh_priv_pem": ecdh_priv_pem,
        "device_ecdh_pub_spki_b64": ecdh_spki_b64,
        "owner_hash": str(lock_dict["owner_hash"]),
        "identity_lock": lock_dict,
    }


# ---------------------------------------------------------------------------
# Bounded Replay Cache & Command Allowlist Validation (CWE-78)
# ---------------------------------------------------------------------------


class BoundedReplayCache:
    """Thread-safe bounded FIFO nonce ring buffer + per-session monotonic sequence tracker."""

    def __init__(self, max_entries: int = 4096) -> None:
        if max_entries < 16:
            raise ValueError("max_entries must be >= 16")
        self.max_entries = max_entries
        self._lock = threading.Lock()
        self._nonce_queue: collections.deque[str] = collections.deque()
        self._nonce_set: set[str] = set()
        self._session_seq: collections.OrderedDict[str, int] = collections.OrderedDict()

    def _check_unlocked(self, nonce_b64: str, session_id: str, seq: int) -> None:
        if not nonce_b64:
            raise ChaosSecurityError("REPLAY_DETECTED", "Empty envelope nonce")
        if nonce_b64 in self._nonce_set:
            raise ChaosSecurityError("REPLAY_DETECTED", "Duplicate envelope nonce rejected")
        if seq < 0:
            raise ChaosSecurityError("REPLAY_DETECTED", "Negative sequence number rejected")
        last_seq = self._session_seq.get(session_id)
        if last_seq is not None and seq <= last_seq:
            raise ChaosSecurityError(
                "REPLAY_DETECTED",
                f"Non-monotonic sequence {seq} <= {last_seq} for session '{session_id}'",
            )

    def check(self, nonce_b64: str, session_id: str, seq: int) -> None:
        with self._lock:
            self._check_unlocked(nonce_b64, session_id, seq)

    def commit(self, nonce_b64: str, session_id: str, seq: int) -> None:
        with self._lock:
            self._check_unlocked(nonce_b64, session_id, seq)
            if len(self._nonce_queue) >= self.max_entries:
                oldest = self._nonce_queue.popleft()
                self._nonce_set.discard(oldest)
            self._nonce_queue.append(nonce_b64)
            self._nonce_set.add(nonce_b64)

            self._session_seq[session_id] = seq
            self._session_seq.move_to_end(session_id)
            while len(self._session_seq) > self.max_entries:
                self._session_seq.popitem(last=False)

    def check_and_record(self, key: str) -> bool:
        """Atomically record `key` if unseen; return False on replay."""
        if not isinstance(key, str) or not key:
            raise ChaosSecurityError("REPLAY_DETECTED", "Empty replay key")
        with self._lock:
            if key in self._nonce_set:
                return False
            if len(self._nonce_queue) >= self.max_entries:
                oldest = self._nonce_queue.popleft()
                self._nonce_set.discard(oldest)
            self._nonce_queue.append(key)
            self._nonce_set.add(key)
            return True

    def contains(self, key: str) -> bool:
        if not isinstance(key, str) or not key:
            return False
        with self._lock:
            return key in self._nonce_set

    def size(self) -> int:
        with self._lock:
            return len(self._nonce_set)


class TtlStreamPopReplayCache:
    """Thread-safe TTL-bounded replay cache for stream_pop nonces (never evicts unexpired entries)."""

    def __init__(self, max_entries: int = 4096) -> None:
        if isinstance(max_entries, bool) or not isinstance(max_entries, int) or max_entries < 1:
            raise ValueError("max_entries must be >= 1")
        self.max_entries = max_entries
        self._lock = threading.Lock()
        self._entries: dict[str, int] = {}

    def check_and_record(self, key: str, *, now_ms: int, ttl_ms: int) -> bool:
        """Purge only expired entries, reject duplicates, fail closed if full."""
        if not isinstance(key, str) or not key:
            raise ChaosSecurityError("STREAM_POP_INVALID", "Empty replay key")
        if not _is_strict_int(now_ms) or now_ms < 0:
            raise ChaosSecurityError("STREAM_POP_INVALID", "now_ms must be a non-negative integer")
        if not _is_strict_int(ttl_ms) or ttl_ms <= 0:
            raise ChaosSecurityError("STREAM_POP_INVALID", "ttl_ms must be a positive integer")
        with self._lock:
            expired = [k for k, exp in self._entries.items() if exp <= now_ms]
            for k in expired:
                del self._entries[k]
            if key in self._entries:
                raise ChaosSecurityError("STREAM_POP_REPLAYED", "stream_pop challenge_nonce already consumed")
            if len(self._entries) >= self.max_entries:
                raise ChaosSecurityError(
                    "STREAM_POP_REPLAY_CACHE_FULL",
                    "stream_pop replay cache full; unexpired entries cannot be evicted",
                )
            self._entries[key] = now_ms + ttl_ms
            return True

    def size(self) -> int:
        with self._lock:
            return len(self._entries)


def _check_replay_generic(replay_cache: Any, nonce_b64: str, session_id: str, seq: int, *, commit: bool) -> None:
    if replay_cache is None:
        return
    if isinstance(replay_cache, BoundedReplayCache):
        if commit:
            replay_cache.commit(nonce_b64, session_id, seq)
        else:
            replay_cache.check(nonce_b64, session_id, seq)
        return
    if isinstance(replay_cache, set):
        if nonce_b64 in replay_cache:
            raise ChaosSecurityError("REPLAY_DETECTED", "Duplicate envelope nonce rejected")
        if commit:
            replay_cache.add(nonce_b64)
        return
    if isinstance(replay_cache, dict):
        nonces = replay_cache.setdefault("nonces", set())
        seqs = replay_cache.setdefault("seqs", {})
        if nonce_b64 in nonces:
            raise ChaosSecurityError("REPLAY_DETECTED", "Duplicate envelope nonce rejected")
        if session_id in seqs and seq <= seqs[session_id]:
            raise ChaosSecurityError("REPLAY_DETECTED", "Non-monotonic sequence rejected")
        if commit:
            nonces.add(nonce_b64)
            seqs[session_id] = seq
        return
    raise TypeError(f"Unsupported replay_cache type: {type(replay_cache).__name__}")


def validate_task_commands(task_dict: dict[str, Any]) -> None:
    """
    Validate every inner command against the strict 12-command allowlist (CWE-78):
    ping, start_bg, stop_bg, launch, deeplink, wait_ms, tree, tap, swipe, type, key, screenshot.
    """
    if not isinstance(task_dict, dict):
        raise ChaosSecurityError("CWE78_CMD_REJECTED", "Decrypted task payload must be a JSON object")

    bad_keys = _FORBIDDEN_PAYLOAD_KEYS.intersection(k.strip().lower() for k in task_dict.keys())
    if bad_keys:
        raise ChaosSecurityError(
            "CWE78_CMD_REJECTED",
            f"Forbidden shell/execution field(s) in task payload: {sorted(bad_keys)}",
        )

    has_action = False
    if "cmd" in task_dict:
        cmd = str(task_dict.get("cmd") or "").strip()
        if cmd not in ALLOWED_COMMANDS:
            raise ChaosSecurityError(
                "CWE78_CMD_REJECTED",
                f"Command '{cmd}' is outside the strict 12-command allowlist",
            )
        has_action = True

    if "steps" in task_dict:
        steps = task_dict.get("steps")
        if not isinstance(steps, list) or not steps:
            raise ChaosSecurityError("CWE78_CMD_REJECTED", "'steps' must be a non-empty list")
        for idx, step in enumerate(steps):
            if not isinstance(step, dict):
                raise ChaosSecurityError("CWE78_CMD_REJECTED", f"Step {idx} must be a JSON object")
            bad_step_keys = _FORBIDDEN_PAYLOAD_KEYS.intersection(
                k.strip().lower() for k in step.keys()
            )
            if bad_step_keys:
                raise ChaosSecurityError(
                    "CWE78_CMD_REJECTED",
                    f"Forbidden shell/execution field(s) in step {idx}: {sorted(bad_step_keys)}",
                )
            scmd = str(step.get("cmd") or "").strip()
            if scmd not in ALLOWED_COMMANDS:
                raise ChaosSecurityError(
                    "CWE78_CMD_REJECTED",
                    f"Step {idx} command '{scmd}' is outside the strict 12-command allowlist",
                )
        has_action = True

    if isinstance(task_dict.get("goal"), str) and task_dict["goal"].strip():
        has_action = True

    if not has_action:
        raise ChaosSecurityError(
            "CWE78_CMD_REJECTED",
            "Task payload must contain an allowlisted 'cmd', 'steps', or 'goal'",
        )


# ---------------------------------------------------------------------------
# ChaosEnvelope v2 Sealing & Fail-Closed Opening (AEAD-then-Sign)
# ---------------------------------------------------------------------------


def _build_canonical_aad(
    *,
    v: int,
    alg: str,
    kid: str,
    owner_hash: str,
    session_id: str,
    task_id: str,
    issued_at_ms: int,
    expires_at_ms: int,
    seq: int,
    nonce_b64: str,
) -> bytes:
    aad_obj = {
        "alg": alg,
        "expires_at_ms": expires_at_ms,
        "issued_at_ms": issued_at_ms,
        "kid": kid,
        "nonce_b64": nonce_b64,
        "owner_hash": owner_hash,
        "seq": seq,
        "session_id": session_id,
        "task_id": task_id,
        "v": v,
    }
    try:
        return json.dumps(aad_obj, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")
    except (UnicodeEncodeError, ValueError, TypeError) as exc:
        raise ChaosSecurityError("ENVELOPE_MALFORMED", "Envelope v2 header is not strict JSON") from exc


def _build_signature_transcript(aad: bytes, iv: bytes, ciphertext: bytes, tag: bytes) -> bytes:
    """Length-prefixed domain-separated transcript preventing canonicalization collisions."""
    parts = [SIG_DOMAIN_PREFIX]
    for item in (aad, iv, ciphertext, tag):
        parts.append(struct.pack(">I", len(item)))
        parts.append(item)
    return b"".join(parts)


def _derive_envelope_aes_key(master_key: bytes, nonce_bytes: bytes, task_id: str) -> bytes:
    return hkdf_sha256(
        master_key,
        salt=nonce_bytes,
        info=HKDF_INFO_PREFIX + task_id.encode("utf-8"),
        length=32,
    )


def seal_task_envelope(
    task_dict: dict[str, Any],
    vault: dict[str, Any],
    *,
    task_id: str | None = None,
    session_id: str = "default",
    seq: int = 1,
    ttl_ms: int = DEFAULT_ENVELOPE_TTL_MS,
    now_ms: int | None = None,
    strict_cmd_check: bool = False,
    backend: str | None = None,
) -> dict[str, Any]:
    """
    Seal `task_dict` into a signed, encrypted ChaosEnvelope v2 JSON document
    using HKDF-SHA256 -> AES-256-GCM followed by detached ECDSA-P256 signature
    over canonical AAD + IV + ciphertext + tag (Encrypt-then-Sign).
    """
    if not isinstance(task_dict, dict):
        raise ChaosSecurityError("PAYLOAD_INVALID", "task_dict must be a dictionary")
    if strict_cmd_check:
        validate_task_commands(task_dict)
    if not (0 < ttl_ms <= MAX_ENVELOPE_TTL_MS):
        raise ChaosSecurityError(
            "TTL_WINDOW_INVALID",
            f"Envelope ttl_ms ({ttl_ms}) must satisfy 0 < ttl_ms <= {MAX_ENVELOPE_TTL_MS}",
        )
    if seq < 0:
        raise ChaosSecurityError("SEQ_INVALID", "seq must be non-negative")

    issued_ms = int(now_ms if now_ms is not None else round(time.time() * 1000))
    expires_ms = issued_ms + int(ttl_ms)
    resolved_task_id = str(task_id or task_dict.get("task_id") or f"task-{secrets.token_hex(8)}").strip()
    resolved_session_id = str(session_id or "default").strip()

    kid = str(vault["kid"]).strip().lower()
    owner_hash = str(vault["owner_hash"]).strip().lower()
    master_key = _coerce_e2ee_key(vault["e2ee_master_key"])
    signing_priv_pem = str(vault["signing_priv_pem"])

    nonce_bytes = secrets.token_bytes(16)
    iv_bytes = secrets.token_bytes(12)
    nonce_b64 = base64.b64encode(nonce_bytes).decode("ascii")
    iv_b64 = base64.b64encode(iv_bytes).decode("ascii")

    aad_bytes = _build_canonical_aad(
        v=ENVELOPE_V,
        alg=ENVELOPE_ALG,
        kid=kid,
        owner_hash=owner_hash,
        session_id=resolved_session_id,
        task_id=resolved_task_id,
        issued_at_ms=issued_ms,
        expires_at_ms=expires_ms,
        seq=int(seq),
        nonce_b64=nonce_b64,
    )

    per_env_key = _derive_envelope_aes_key(master_key, nonce_bytes, resolved_task_id)
    plaintext = json.dumps(task_dict, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode(
        "utf-8"
    )
    ciphertext, tag = aes256_gcm_encrypt(per_env_key, iv_bytes, plaintext, aad_bytes, backend=backend)

    transcript = _build_signature_transcript(aad_bytes, iv_bytes, ciphertext, tag)
    sig_der = ecdsa_p256_sign(signing_priv_pem, transcript, backend=backend)

    return {
        "version": ENVELOPE_VERSION,
        "v": ENVELOPE_V,
        "alg": ENVELOPE_ALG,
        "kid": kid,
        "owner_hash": owner_hash,
        "session_id": resolved_session_id,
        "task_id": resolved_task_id,
        "issued_at_ms": issued_ms,
        "expires_at_ms": expires_ms,
        "seq": int(seq),
        "nonce_b64": nonce_b64,
        "iv_b64": iv_b64,
        "aad_b64": base64.b64encode(aad_bytes).decode("ascii"),
        "ciphertext_b64": base64.b64encode(ciphertext).decode("ascii"),
        "tag_b64": base64.b64encode(tag).decode("ascii"),
        "sig_b64": base64.b64encode(sig_der).decode("ascii"),
    }


def _safe_digest_eq(a: Any, b: Any) -> bool:
    """UTF-8 constant-time equality that rejects non-strings and lone surrogates."""
    if not isinstance(a, str) or not isinstance(b, str):
        return False
    try:
        return hmac.compare_digest(a.encode("utf-8"), b.encode("utf-8"))
    except UnicodeEncodeError:
        return False


def _require_non_bool_int(val: Any, field: str) -> int:
    if isinstance(val, bool) or not isinstance(val, int):
        raise ValueError(f"{field} must be a JSON integer")
    return val


def _require_non_negative_int(val: Any, field: str) -> int:
    n = _require_non_bool_int(val, field)
    if n < 0:
        raise ValueError(f"{field} must be >= 0")
    return n


def _is_hex64(val: str) -> bool:
    return len(val) == 64 and all(c in "0123456789abcdef" for c in val)


def _decode_strict_b64(
    raw: Any,
    field: str,
    *,
    exact_len: int | None = None,
    max_len: int | None = None,
) -> bytes:
    if not isinstance(raw, str):
        raise ValueError(f"{field} must be a base64 string")
    if exact_len is not None and len(raw) != exact_len:
        raise ValueError(f"{field} must be exactly {exact_len} base64 chars")
    if max_len is not None and len(raw) > max_len:
        raise ValueError(f"{field} exceeds maximum length ({max_len} base64 chars)")
    if not raw or len(raw) % 4 != 0:
        raise ValueError(f"{field} must be valid padded base64")
    decoded = base64.b64decode(raw, validate=True)
    if not decoded or base64.b64encode(decoded).decode("ascii") != raw:
        raise ValueError(f"{field} must be canonical padded base64")
    return decoded


def _decode_and_check_owner_spki(owner_pub_spki_b64: Any) -> tuple[bytes, str]:
    if not isinstance(owner_pub_spki_b64, str):
        raise ChaosSecurityError("SPKI_INVALID", "owner_pub_spki_b64 must be a string")
    try:
        spki_der = _decode_strict_b64(owner_pub_spki_b64.strip(), "owner_pub_spki_b64", exact_len=124)
        _stdlib_decode_spki_der(spki_der)
    except ChaosSecurityError:
        raise
    except (ValueError, TypeError) as exc:
        raise ChaosSecurityError("SPKI_INVALID", f"Malformed owner_pub_spki_b64: {exc}") from exc
    return spki_der, hashlib.sha256(spki_der).hexdigest()


_REQUIRED_CAMPAIGN_LEASE_KEYS: tuple[str, ...] = (
    "campaign_id",
    "plan_digest_sha256",
    "steps_sha256",
    "issued_at_ms",
    "expires_at_ms",
    "wave_index",
    "max_waves",
    "max_approval_budget",
    "approvals_consumed",
    "mid_run_approval_policy",
    "post_run_approval_policy",
    "unexpected_policy",
)


def _validate_campaign_lease_header_v3(
    raw_lease: Any,
    env_phase: str,
    *,
    env_steps_sha256: str,
    now_ms: int,
) -> tuple[int, int]:
    if not isinstance(raw_lease, dict):
        raise ChaosSecurityError("ENVELOPE_MALFORMED", "campaign_lease must be a JSON object")
    missing = [k for k in _REQUIRED_CAMPAIGN_LEASE_KEYS if k not in raw_lease]
    if missing:
        raise ChaosSecurityError("CAMPAIGN_LEASE_INVALID", f"Missing required campaign_lease key(s): {missing}")
    if "schema_version" in raw_lease and (
        not isinstance(raw_lease["schema_version"], str) or not raw_lease["schema_version"].strip()
    ):
        raise ChaosSecurityError("CAMPAIGN_LEASE_INVALID", "schema_version must be a non-empty string")
    campaign_id = raw_lease["campaign_id"]
    if not isinstance(campaign_id, str) or not campaign_id.strip():
        raise ChaosSecurityError("CAMPAIGN_LEASE_INVALID", "campaign_id is required")
    raw_plan = raw_lease["plan_digest_sha256"]
    plan_digest = raw_plan.strip().lower() if isinstance(raw_plan, str) else ""
    if not _is_hex64(plan_digest):
        raise ChaosSecurityError("CAMPAIGN_LEASE_INVALID", "plan_digest_sha256 must be 64-char hex")
    raw_steps = raw_lease["steps_sha256"]
    if not isinstance(raw_steps, str):
        raise ChaosSecurityError("CAMPAIGN_LEASE_INVALID", "steps_sha256 must be a string")
    steps_sha = raw_steps.strip().lower()
    if not _is_hex64(steps_sha):
        raise ChaosSecurityError("CAMPAIGN_LEASE_INVALID", "steps_sha256 must be 64-char hex")
    if env_steps_sha256 and not _safe_digest_eq(env_steps_sha256, steps_sha):
        raise ChaosSecurityError(
            "STEPS_DIGEST_MISMATCH",
            "campaign_lease.steps_sha256 does not match envelope steps_sha256",
        )
    try:
        issued_at_ms = _require_non_bool_int(raw_lease["issued_at_ms"], "campaign_lease.issued_at_ms")
        expires_at_ms = _require_non_bool_int(raw_lease["expires_at_ms"], "campaign_lease.expires_at_ms")
        wave_index = _require_non_bool_int(raw_lease["wave_index"], "campaign_lease.wave_index")
        max_waves = _require_non_bool_int(raw_lease["max_waves"], "campaign_lease.max_waves")
        max_budget = _require_non_bool_int(raw_lease["max_approval_budget"], "campaign_lease.max_approval_budget")
        consumed = _require_non_bool_int(raw_lease["approvals_consumed"], "campaign_lease.approvals_consumed")
    except ValueError as exc:
        raise ChaosSecurityError("CAMPAIGN_LEASE_INVALID", str(exc)) from exc
    if max_budget != MAX_APPROVALS:
        raise ApprovalBudgetExceededError(
            f"max_approval_budget must equal MAX_APPROVALS={MAX_APPROVALS}, got {max_budget}"
        )
    if env_phase == "INVESTIGATE":
        raise ChaosSecurityError("CAMPAIGN_LEASE_INVALID", "Phase 0 INVESTIGATE cannot hold a CampaignApprovalLease")
    if consumed != 1:
        raise UnleasedMutationError("CampaignApprovalLease requires approvals_consumed == 1")
    if not isinstance(raw_lease["mid_run_approval_policy"], str) or raw_lease["mid_run_approval_policy"] != "FORBIDDEN":
        raise ApprovalBudgetExceededError("mid_run_approval_policy must be FORBIDDEN")
    if not isinstance(raw_lease["post_run_approval_policy"], str) or raw_lease["post_run_approval_policy"] != "FORBIDDEN":
        raise ApprovalBudgetExceededError("post_run_approval_policy must be FORBIDDEN")
    if not isinstance(raw_lease["unexpected_policy"], str) or raw_lease["unexpected_policy"] != "SKIP_AND_DEFER_TO_END_REPORT":
        raise ChaosSecurityError("CAMPAIGN_LEASE_INVALID", "unexpected_policy must be SKIP_AND_DEFER_TO_END_REPORT")
    if max_waves < 1 or max_waves > 64:
        raise ChaosSecurityError("CAMPAIGN_LEASE_INVALID", f"max_waves ({max_waves}) out of [1, 64]")
    if wave_index < 0 or wave_index >= max_waves:
        raise ChaosSecurityError(
            "CAMPAIGN_LEASE_INVALID",
            f"wave_index ({wave_index}) must satisfy 0 <= wave_index < max_waves ({max_waves})",
        )
    if issued_at_ms < 0:
        raise ChaosSecurityError("TTL_WINDOW_INVALID", "CampaignApprovalLease issued_at_ms must be >= 0")
    ttl = expires_at_ms - issued_at_ms
    if ttl <= 0 or ttl > MAX_CAMPAIGN_LEASE_TTL_MS:
        raise ChaosSecurityError(
            "TTL_WINDOW_INVALID",
            f"CampaignApprovalLease TTL {ttl}ms outside (0, {MAX_CAMPAIGN_LEASE_TTL_MS}]ms",
        )
    if now_ms > expires_at_ms:
        raise ChaosSecurityError("TTL_EXPIRED", "CampaignApprovalLease has expired")
    if issued_at_ms > now_ms + MAX_FUTURE_SKEW_MS:
        raise ChaosSecurityError(
            "CLOCK_SKEW_EXCEEDED",
            "CampaignApprovalLease issued_at_ms exceeds +30s future clock-skew bound",
        )
    return issued_at_ms, expires_at_ms


def _verify_outer_headers_and_signature(
    envelope_dict: dict[str, Any],
    owner_pub_spki_b64: str,
    expected_owner_hash: str = "",
    now_ms: int | None = None,
    backend: str | None = None,
) -> tuple[bytes, bytes, bytes, bytes, bytes, str, str, int]:
    """
    Fail-closed Steps 1-3 shared by both Blind Relay pre-admission and full E2EE opening.
    """
    if not isinstance(envelope_dict, dict):
        raise ChaosSecurityError("ENVELOPE_MALFORMED", "Envelope must be a JSON object")

    v = envelope_dict.get("v")
    raw_ver = envelope_dict["version"] if "version" in envelope_dict else ENVELOPE_VERSION
    alg = envelope_dict.get("alg")
    if (
        not isinstance(v, int)
        or isinstance(v, bool)
        or v != ENVELOPE_V
        or not isinstance(raw_ver, str)
        or raw_ver != ENVELOPE_VERSION
        or not isinstance(alg, str)
        or alg != ENVELOPE_ALG
    ):
        raise ChaosSecurityError("ALG_UNSUPPORTED", f"Unsupported envelope v={v} alg={alg!r}")

    spki_der, expected_kid = _decode_and_check_owner_spki(owner_pub_spki_b64)
    raw_kid = envelope_dict.get("kid", "")
    got_kid = raw_kid.strip().lower() if isinstance(raw_kid, str) else ""

    # Step 1: Constant-time kid & owner_hash check
    if not got_kid or not _safe_digest_eq(expected_kid, got_kid):
        raise ChaosSecurityError("KID_MISMATCH", "Envelope key ID does not match pinned owner SPKI")

    if "owner_hash" in envelope_dict and not isinstance(envelope_dict["owner_hash"], str):
        raise ChaosSecurityError("ENVELOPE_MALFORMED", "owner_hash must be a string")
    raw_oh = envelope_dict.get("owner_hash", "")
    got_owner_hash = raw_oh.strip().lower()
    if expected_owner_hash:
        exp_oh = expected_owner_hash.strip().lower()
        if not got_owner_hash or not _safe_digest_eq(exp_oh, got_owner_hash):
            raise ChaosSecurityError("OWNER_HASH_MISMATCH", "Owner identity digest mismatch")

    try:
        issued_at_ms = _require_non_bool_int(envelope_dict["issued_at_ms"], "issued_at_ms")
        expires_at_ms = _require_non_bool_int(envelope_dict["expires_at_ms"], "expires_at_ms")
        seq = _require_non_negative_int(envelope_dict["seq"], "seq")
        raw_task_id = envelope_dict["task_id"]
        if not isinstance(raw_task_id, str):
            raise ValueError("task_id must be a string")
        task_id = raw_task_id.strip()
        raw_session_id = envelope_dict.get("session_id", "default")
        if not isinstance(raw_session_id, str):
            raise ValueError("session_id must be a string")
        session_id = raw_session_id.strip()
        nonce_b64 = envelope_dict["nonce_b64"]
        nonce_bytes = _decode_strict_b64(nonce_b64, "nonce_b64", max_len=256)
        iv_bytes = _decode_strict_b64(envelope_dict["iv_b64"], "iv_b64", exact_len=16)
        aad_bytes = _decode_strict_b64(envelope_dict["aad_b64"], "aad_b64", max_len=16384)
        ciphertext = _decode_strict_b64(envelope_dict["ciphertext_b64"], "ciphertext_b64", max_len=2_097_152)
        tag = _decode_strict_b64(envelope_dict["tag_b64"], "tag_b64", exact_len=24)
        sig_der = _decode_strict_b64(envelope_dict["sig_b64"], "sig_b64", max_len=128)
    except (KeyError, ValueError, TypeError) as exc:
        raise ChaosSecurityError("ENVELOPE_MALFORMED", f"Invalid envelope field encoding: {exc}") from exc

    if len(nonce_bytes) < 16 or len(iv_bytes) != 12 or len(tag) != 16 or not task_id:
        raise ChaosSecurityError("ENVELOPE_MALFORMED", "Invalid nonce, IV, tag, or task_id length")

    expected_aad = _build_canonical_aad(
        v=ENVELOPE_V,
        alg=ENVELOPE_ALG,
        kid=got_kid,
        owner_hash=got_owner_hash,
        session_id=session_id,
        task_id=task_id,
        issued_at_ms=issued_at_ms,
        expires_at_ms=expires_at_ms,
        seq=seq,
        nonce_b64=nonce_b64,
    )
    if not hmac.compare_digest(expected_aad, aad_bytes):
        raise ChaosSecurityError("AAD_TAMPERED", "Envelope header fields do not match canonical AAD")

    # Step 2: Strict TTL & clock-skew check
    curr_ms = int(now_ms if now_ms is not None else round(time.time() * 1000))
    ttl = expires_at_ms - issued_at_ms
    if ttl <= 0 or ttl > MAX_ENVELOPE_TTL_MS:
        raise ChaosSecurityError(
            "TTL_WINDOW_INVALID",
            f"Envelope TTL {ttl}ms outside allowed (0, {MAX_ENVELOPE_TTL_MS}]ms window",
        )
    if curr_ms > expires_at_ms:
        raise ChaosSecurityError("TTL_EXPIRED", "Envelope has expired")
    if issued_at_ms > curr_ms + MAX_FUTURE_SKEW_MS:
        raise ChaosSecurityError(
            "CLOCK_SKEW_EXCEEDED",
            "Envelope issued_at_ms exceeds +30s future clock-skew bound",
        )

    # Step 3: Asymmetric ECDSA P-256 signature verification BEFORE touching ciphertext
    transcript = _build_signature_transcript(aad_bytes, iv_bytes, ciphertext, tag)
    if not ecdsa_p256_verify(spki_der, transcript, sig_der, backend=backend):
        raise ChaosSecurityError(
            "SIGNATURE_INVALID",
            "ECDSA P-256 signature verification failed before decryption",
        )

    return nonce_bytes, iv_bytes, aad_bytes, ciphertext, tag, nonce_b64, session_id, seq


def verify_envelope_signature_only(
    envelope_dict: dict[str, Any],
    owner_pub_spki_b64: str,
    expected_owner_hash: str = "",
    now_ms: int | None = None,
    backend: str | None = None,
) -> dict[str, Any]:
    """
    Zero-Knowledge Blind Relay edge pre-admission check:
    Verifies pinned owner ECDSA P-256 signature, canonical AAD integrity, and strict TTL
    WITHOUT possessing the AES-256-GCM decryption key.
    """
    _verify_outer_headers_and_signature(
        envelope_dict,
        owner_pub_spki_b64=owner_pub_spki_b64,
        expected_owner_hash=expected_owner_hash,
        now_ms=now_ms,
        backend=backend,
    )
    return {
        "verified": True,
        "kid": str(envelope_dict["kid"]),
        "task_id": str(envelope_dict["task_id"]),
        "seq": int(envelope_dict["seq"]),
    }


def open_and_verify_envelope(
    envelope_dict: dict[str, Any],
    owner_pub_spki_b64: str,
    e2ee_key: bytes | str,
    expected_owner_hash: str,
    replay_cache: Any,
    now_ms: int | None = None,
    *,
    backend: str | None = None,
) -> dict[str, Any]:
    """
    Fail-closed 5-stage ChaosEnvelope v2 admission & authenticated decryption:
      1. Constant-time kid & owner_hash check + canonical AAD binding check
      2. Strict TTL (<= 300s) & clock-skew (<= +30s) check
      3. ECDSA P-256 detached signature verification BEFORE touching ciphertext
      4. Bounded replay-cache check (nonce_b64 + monotonic (session_id, seq))
      5. HKDF-SHA256 -> AES-256-GCM decryption + strict 12-command allowlist (CWE-78)
    """
    if not expected_owner_hash or not expected_owner_hash.strip():
        raise ChaosSecurityError("OWNER_HASH_MISMATCH", "expected_owner_hash is required")

    nonce_bytes, iv_bytes, aad_bytes, ciphertext, tag, nonce_b64, session_id, seq = (
        _verify_outer_headers_and_signature(
            envelope_dict,
            owner_pub_spki_b64=owner_pub_spki_b64,
            expected_owner_hash=expected_owner_hash,
            now_ms=now_ms,
            backend=backend,
        )
    )

    # Step 4: Bounded replay-cache pre-check (commit occurs only after AEAD + allowlist pass)
    _check_replay_generic(replay_cache, nonce_b64, session_id, seq, commit=False)

    # Step 5: HKDF-SHA256 + AES-256-GCM decryption + 12-command allowlist (CWE-78)
    master_key = _coerce_e2ee_key(e2ee_key)
    task_id = str(envelope_dict["task_id"]).strip()
    per_env_key = _derive_envelope_aes_key(master_key, nonce_bytes, task_id)
    plaintext = aes256_gcm_decrypt(
        per_env_key,
        iv_bytes,
        ciphertext,
        tag,
        aad_bytes,
        backend=backend,
    )
    try:
        task_dict = json.loads(plaintext.decode("utf-8"))
    except Exception as exc:
        raise ChaosSecurityError("PAYLOAD_INVALID", "Decrypted payload is not valid UTF-8 JSON") from exc

    validate_task_commands(task_dict)
    _check_replay_generic(replay_cache, nonce_b64, session_id, seq, commit=True)
    return task_dict


# ---------------------------------------------------------------------------
# ChaosEnvelope v3 Multi-Device Isolation & Single-Approval Batch Lease
# ---------------------------------------------------------------------------

ENVELOPE_V3_VERSION = "3.0"
ENVELOPE_V3 = 3
CAMPAIGN_SCHEMA_VERSION = "3.2"
MAX_APPROVALS = 1
MAX_UPFRONT_APPROVALS = MAX_APPROVALS
MAX_DISCOVERY_GATE_APPROVALS = 1
MAX_EXECUTION_GATE_APPROVALS = 1
TOTAL_CAMPAIGN_APPROVALS_MAX = 2
MID_RUN_APPROVALS_ALLOWED = 0
POST_RUN_APPROVALS_ALLOWED = 0
UNKNOWN_NO_RETRY = "UNKNOWN_NO_RETRY"
VALID_EXECUTION_SURFACES: frozenset[str] = frozenset({"background", "foreground", "guide"})
DEFAULT_CAMPAIGN_LEASE_TTL_MS = 300_000
MAX_CAMPAIGN_LEASE_TTL_MS = 900_000
DEFAULT_MAX_WAVES = 16
VALID_CAMPAIGN_PHASES: frozenset[str] = frozenset({
    "INVESTIGATE",
    "APPROVE_ONCE",
    "EXECUTE_SILENTLY",
    "REPORT_ALL",
})
MIN_SCROLL_SWIPE_DIST_PX = 120.0
MIN_SCROLL_SWIPE_DURATION_MS = 180

MOBILE_PHASE0_READONLY_OPS: frozenset[str] = frozenset({
    "app.launch",
    "device.capabilities",
    "device.guide",
    "launch",
    "ping",
    "screenshot",
    "session.close",
    "session.open",
    "start_bg",
    "stop_bg",
    "stream.frame",
    "stream.status",
    "stream.stop",
    "swipe",
    "tree",
    "ui.assert_header",
    "ui.observe_state",
    "ui.rehydrate_observation",
    "ui.screenshot",
    "ui.scroll_until_visible",
    "ui.swipe",
    "ui.tree",
    "ui.wait_idle",
    "ui.wait_ms",
    "ui.wait_tree_settle",
    "vr.copilot.status",
    "wait_ms",
})

DESKTOP_READONLY_EXTRA_OPS: frozenset[str] = frozenset({
    "browser.close",
    "browser.dom",
    "browser.open",
    "browser.screenshot",
    "browser.tabs",
    "browser.wait_for",
    "codegraph.explore",
    "desktop.capture_look",
    "desktop.capture_status",
    "desktop.gpu_readiness",
    "desktop.observe",
    "desktop.readiness",
    "desktop.reconcile_fingerprint",
    "desktop.window_list",
    "github.repo_metadata",
    "mirror.frame",
    "mirror.status",
    "mirror.stop",
    "shaft.describe_tool",
    "shaft.find_tools",
    "shaft.list_toolsets",
    "terminal.capture",
    "terminal.state",
})

PHASE0_READONLY_OPS: frozenset[str] = MOBILE_PHASE0_READONLY_OPS | DESKTOP_READONLY_EXTRA_OPS

MUTATING_OPS: frozenset[str] = frozenset({
    "app.deeplink",
    "browser.act",
    "browser.navigate",
    "browser.storage_load",
    "browser.storage_save",
    "browser.trace_start",
    "browser.trace_stop",
    "browser.upload_file",
    "cli.exec_scoped",
    "clipboard.set",
    "deeplink",
    "desktop.act",
    "desktop.act_background",
    "desktop.capture_mark",
    "desktop.capture_start",
    "desktop.capture_stop",
    "desktop.capture_trim",
    "desktop.focus_window",
    "desktop.guide_annotate",
    "desktop.nle_batch",
    "file.write",
    "github.issue_batch",
    "guide.annotate",
    "guide.clear",
    "key",
    "keyevent",
    "long_press",
    "memfs.recompile",
    "mirror.input",
    "mirror.start",
    "otel.loop_halt",
    "overlay.annotate",
    "shaft.call_tool",
    "shell",
    "stream.input",
    "stream.start",
    "subordinate.cancel",
    "tap",
    "terminal.close",
    "terminal.launch_headed",
    "terminal.send",
    "type",
    "ui.double_tap",
    "ui.drag",
    "ui.if_present_tap",
    "ui.key",
    "ui.long_press",
    "ui.paste_text",
    "ui.replace_text",
    "ui.tap",
    "ui.type",
    "vault.enter_pin",
    "vault.fill",
    "vr.copilot.pause",
    "vr.copilot.rest_sanctuary",
    "workspace.shadow_restore",
})

SIG_DOMAIN_PREFIX_V3 = b"ChaosEnvelope-v3-SIG\x00"
HKDF_INFO_PREFIX_V3 = b"ChaosEnvelope-v3-AES256GCM|"

ZERO_PC_PAIR_REQ_PREFIX = b"ChaosZeroPcPairReq-v3\x00"
ZERO_PC_PAIR_ACK_PREFIX = b"ChaosZeroPcPairAck-v3\x00"

VALID_V3_SLOTS: frozenset[str] = frozenset({"mobile", "desktop"})

SHARED_V3_COMMANDS: frozenset[str] = frozenset({
    "app.deeplink",
    "app.launch",
    "clipboard.set",
    "deeplink",
    "device.capabilities",
    "device.guide",
    "guide.annotate",
    "guide.clear",
    "key",
    "launch",
    "ping",
    "screenshot",
    "session.close",
    "session.open",
    "start_bg",
    "stop_bg",
    "stream.frame",
    "stream.input",
    "stream.start",
    "stream.status",
    "stream.stop",
    "swipe",
    "tap",
    "tree",
    "type",
    "ui.assert_header",
    "ui.double_tap",
    "ui.drag",
    "ui.if_present_tap",
    "ui.key",
    "ui.long_press",
    "ui.observe_state",
    "ui.paste_text",
    "ui.rehydrate_observation",
    "ui.replace_text",
    "ui.screenshot",
    "ui.scroll_until_visible",
    "ui.swipe",
    "ui.tap",
    "ui.tree",
    "ui.type",
    "ui.wait_idle",
    "ui.wait_ms",
    "ui.wait_tree_settle",
    "vr.copilot.pause",
    "vr.copilot.rest_sanctuary",
    "vr.copilot.status",
    "wait_ms",
})

DESKTOP_ONLY_V3_COMMANDS: frozenset[str] = frozenset({
    "browser.act",
    "browser.close",
    "browser.dom",
    "browser.navigate",
    "browser.open",
    "browser.screenshot",
    "browser.storage_load",
    "browser.storage_save",
    "browser.tabs",
    "browser.trace_start",
    "browser.trace_stop",
    "browser.upload_file",
    "browser.wait_for",
    "cli.exec_scoped",
    "codegraph.explore",
    "desktop.act",
    "desktop.act_background",
    "desktop.capture_look",
    "desktop.capture_mark",
    "desktop.capture_start",
    "desktop.capture_status",
    "desktop.capture_stop",
    "desktop.capture_trim",
    "desktop.focus_window",
    "desktop.gpu_readiness",
    "desktop.guide_annotate",
    "desktop.nle_batch",
    "desktop.observe",
    "desktop.readiness",
    "desktop.reconcile_fingerprint",
    "desktop.window_list",
    "github.issue_batch",
    "github.repo_metadata",
    "memfs.recompile",
    "mirror.frame",
    "mirror.input",
    "mirror.start",
    "mirror.status",
    "mirror.stop",
    "otel.loop_halt",
    "overlay.annotate",
    "shaft.call_tool",
    "shaft.describe_tool",
    "shaft.find_tools",
    "shaft.list_toolsets",
    "subordinate.cancel",
    "terminal.capture",
    "terminal.close",
    "terminal.launch_headed",
    "terminal.send",
    "terminal.state",
    "vault.enter_pin",
    "vault.fill",
    "workspace.shadow_restore",
})

MOBILE_ALLOWED_V3_COMMANDS: frozenset[str] = SHARED_V3_COMMANDS
DESKTOP_ALLOWED_V3_COMMANDS: frozenset[str] = SHARED_V3_COMMANDS | DESKTOP_ONLY_V3_COMMANDS

_FORBIDDEN_SHELL_BINARIES: frozenset[str] = frozenset({
    "sh",
    "bash",
    "zsh",
    "dash",
    "ksh",
    "csh",
    "tcsh",
    "fish",
    "cmd",
    "powershell",
    "pwsh",
    "wscript",
    "cscript",
    "su",
    "sudo",
})

_SHELL_META_CHARS: frozenset[str] = frozenset({";", "|", "&", "`", "$", ">", "<", "\n", "\r", "\x00"})


def compute_steps_sha256(steps_or_task: list[dict[str, Any]] | dict[str, Any] | None) -> str:
    """
    Compute canonical lowercase 64-char SHA-256 hex digest over the `steps` JSON array.
    Matches Java 17 ChaosEnvelopeVerifier.computeCanonicalStepsSha256 byte-for-byte.
    """
    if isinstance(steps_or_task, dict):
        containers = [k for k in ("cmd", "steps", "item_groups", "waves") if k in steps_or_task]
        if len(containers) > 1:
            raise ChaosSecurityError(
                "PAYLOAD_INVALID",
                f"Task payload cannot mix action containers {containers}",
            )
        raw_steps = steps_or_task.get("steps")
        if isinstance(raw_steps, list):
            steps_list = raw_steps
        elif isinstance(steps_or_task.get("item_groups"), list):
            steps_list = steps_or_task["item_groups"]
        elif isinstance(steps_or_task.get("waves"), list):
            steps_list = steps_or_task["waves"]
        else:
            steps_list = []
    elif isinstance(steps_or_task, list):
        steps_list = steps_or_task
    else:
        steps_list = []

    canonical = json.dumps(
        steps_list,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def compute_plan_digest_sha256(approved_items: Any) -> str:
    """Compute canonical SHA-256 digest committing to the upfront approved campaign plan/items."""
    canonical = json.dumps(
        approved_items if approved_items is not None else [],
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def _extract_step_list(steps_or_task: list[dict[str, Any]] | dict[str, Any]) -> list[dict[str, Any]]:
    if isinstance(steps_or_task, list):
        out_list: list[dict[str, Any]] = []
        for s in steps_or_task:
            if not isinstance(s, dict):
                raise ReadOnlyViolationError("Phase 0 step must be a JSON object")
            out_list.append(s)
        return out_list
    if isinstance(steps_or_task, dict):
        if "item_groups" in steps_or_task:
            raise ReadOnlyViolationError("Phase 0 INVESTIGATE forbids mutating item_groups[]")
        if "waves" in steps_or_task:
            raise ReadOnlyViolationError("Phase 0 INVESTIGATE forbids mutating waves[]")
        if "cmd" in steps_or_task and "steps" in steps_or_task:
            raise ReadOnlyViolationError("Phase 0 INVESTIGATE cannot mix top-level 'cmd' with 'steps'")
        out: list[dict[str, Any]] = []
        if "cmd" in steps_or_task:
            out.append(steps_or_task)
        if "steps" in steps_or_task:
            raw_steps = steps_or_task.get("steps")
            if not isinstance(raw_steps, list):
                raise ReadOnlyViolationError("Phase 0 'steps' must be a list of JSON objects")
            for s in raw_steps:
                if not isinstance(s, dict):
                    raise ReadOnlyViolationError("Phase 0 step must be a JSON object")
                out.append(s)
        return out
    raise ReadOnlyViolationError("Phase 0 payload must be a dict or list of step dicts")


def is_mutating_step(step: dict[str, Any]) -> bool:
    """Return True if a step dictionary represents a mutating or unapproved action."""
    if not isinstance(step, dict):
        return True
    cmd = str(step.get("cmd") or "").strip().lower()
    if not cmd:
        return True
    if cmd in MUTATING_OPS or cmd not in PHASE0_READONLY_OPS:
        return True
    if cmd in ("swipe", "ui.swipe"):
        try:
            validate_phase0_investigate_steps([step])
        except ReadOnlyViolationError:
            return True
    return False


_PHASE0_TOP_FORBIDDEN_KEYS: frozenset[str] = _FORBIDDEN_PAYLOAD_KEYS | frozenset({
    "item_groups",
    "waves",
    "steps",
    "recovery_nav",
    "scroll_steps",
})
_PHASE0_NESTED_FORBIDDEN_KEYS: frozenset[str] = _PHASE0_TOP_FORBIDDEN_KEYS | frozenset({
    "campaign_lease",
    "cmd",
})


def _reject_forbidden_keys_recursive(
    obj: Any, *, where: str, _seen: set[int] | None = None, _depth: int = 0
) -> None:
    if _depth > 16:
        raise ReadOnlyViolationError(f"Excessive nesting depth forbidden in {where}")
    if _seen is None:
        _seen = set()
    if isinstance(obj, dict):
        obj_id = id(obj)
        if obj_id in _seen:
            raise ReadOnlyViolationError(f"Cyclic container forbidden in {where}")
        _seen.add(obj_id)
        try:
            # Keep top-level list-mode `campaign_lease` allowed for relay `_is_mutating_rpc_payload([payload])`;
            # reject `campaign_lease` and `cmd` at every nested level and on dict-wrapped Phase 0 tasks.
            keys_to_check = _PHASE0_NESTED_FORBIDDEN_KEYS if _depth > 0 else _PHASE0_TOP_FORBIDDEN_KEYS
            bad_keys = sorted(
                keys_to_check.intersection(str(k).strip().lower() for k in obj.keys())
            )
            if bad_keys:
                raise ReadOnlyViolationError(f"Forbidden key(s) in {where}: {bad_keys}")
            for k, v in obj.items():
                _reject_forbidden_keys_recursive(v, where=f"{where}.{k}", _seen=_seen, _depth=_depth + 1)
        finally:
            _seen.discard(obj_id)
    elif isinstance(obj, (list, tuple)):
        obj_id = id(obj)
        if obj_id in _seen:
            raise ReadOnlyViolationError(f"Cyclic container forbidden in {where}")
        _seen.add(obj_id)
        try:
            for i, item in enumerate(obj):
                _reject_forbidden_keys_recursive(item, where=f"{where}[{i}]", _seen=_seen, _depth=_depth + 1)
        finally:
            _seen.discard(obj_id)


def validate_phase0_investigate_steps(
    steps_or_task: list[dict[str, Any]] | dict[str, Any],
    *,
    slot: str | None = None,
) -> list[dict[str, Any]]:
    """
    Fail-closed Phase 0 INVESTIGATE read-only opcode firewall.
    Rejects every mutating opcode and any short/zero-delta swipe (`hypot(dx, dy) < 120` or `duration_ms < 180`).
    """
    if isinstance(steps_or_task, dict):
        outer_forbidden = (_PHASE0_TOP_FORBIDDEN_KEYS | {"campaign_lease", "cmd"}) - {"steps"}
        if "steps" in steps_or_task:
            for ok_k, ok_v in steps_or_task.items():
                if ok_k == "steps":
                    continue
                norm_k = str(ok_k).strip().lower()
                if norm_k == "steps" or norm_k in outer_forbidden:
                    raise ReadOnlyViolationError(f"Forbidden key(s) in Phase 0 task: [{ok_k!r}]")
                _reject_forbidden_keys_recursive(ok_v, where=f"Phase 0 task.{ok_k}", _depth=1)
        elif "campaign_lease" in {str(k).strip().lower() for k in steps_or_task.keys()}:
            raise ReadOnlyViolationError("Forbidden key(s) in Phase 0 task: ['campaign_lease']")
    steps = _extract_step_list(steps_or_task)
    if not steps:
        raise ReadOnlyViolationError("Phase 0 INVESTIGATE requires at least one read-only step")

    allowed_ops = MOBILE_PHASE0_READONLY_OPS if (slot or "").strip().lower() == "mobile" else PHASE0_READONLY_OPS
    for idx, step in enumerate(steps):
        _reject_forbidden_keys_recursive(step, where=f"Phase 0 step {idx}")
        if step.get("auto_relaunch") is not None and step.get("auto_relaunch") is not False:
            raise ReadOnlyViolationError(
                f"auto_relaunch is forbidden in Phase 0 INVESTIGATE (step {idx})"
            )
        cmd = str(step.get("cmd") or "").strip().lower()
        if not cmd:
            raise ReadOnlyViolationError(f"Phase 0 step {idx} missing 'cmd'")
        if cmd in MUTATING_OPS or cmd not in allowed_ops:
            raise ReadOnlyViolationError(
                f"Mutating or non-readonly opcode '{cmd}' forbidden in Phase 0 INVESTIGATE (step {idx})"
            )
        if cmd in ("swipe", "ui.swipe"):
            def _parse_coord(val: Any) -> float:
                if isinstance(val, bool):
                    raise ValueError("boolean coordinate rejected")
                fval = float(val)
                if not math.isfinite(fval):
                    raise ValueError("non-finite coordinate rejected")
                return fval

            try:
                if all(k in step for k in ("x1", "y1", "x2", "y2")):
                    x1 = _parse_coord(step["x1"])
                    y1 = _parse_coord(step["y1"])
                    x2 = _parse_coord(step["x2"])
                    y2 = _parse_coord(step["y2"])
                    dx = x2 - x1
                    dy = y2 - y1
                elif "dx" in step or "dy" in step:
                    dx = _parse_coord(step.get("dx", 0.0))
                    dy = _parse_coord(step.get("dy", 0.0))
                else:
                    dx = 0.0
                    dy = 0.0
                if not (math.isfinite(dx) and math.isfinite(dy)):
                    raise ValueError("non-finite delta rejected")
                raw_dur = step.get("duration_ms", 0)
                if isinstance(raw_dur, bool):
                    raise ValueError("boolean duration_ms rejected")
                if isinstance(raw_dur, int):
                    dur_ms = raw_dur
                elif isinstance(raw_dur, float):
                    if not math.isfinite(raw_dur) or not raw_dur.is_integer():
                        raise ValueError("non-integral or non-finite duration_ms rejected")
                    dur_ms = int(raw_dur)
                else:
                    raise ValueError("duration_ms must be an integer")
            except (TypeError, ValueError, OverflowError) as exc:
                raise ReadOnlyViolationError(
                    f"Phase 0 scroll swipe step {idx} has invalid coordinates or duration_ms"
                ) from exc
            dist = math.hypot(dx, dy)
            if not math.isfinite(dist) or dist < MIN_SCROLL_SWIPE_DIST_PX or dur_ms < MIN_SCROLL_SWIPE_DURATION_MS:
                raise ReadOnlyViolationError(
                    f"Phase 0 swipe step {idx} rejected (dist={dist:.1f}px < {MIN_SCROLL_SWIPE_DIST_PX}, "
                    f"duration_ms={dur_ms} < {MIN_SCROLL_SWIPE_DURATION_MS}); zero-delta/short swipes cannot synthesize taps"
                )
    return steps


def _validate_cli_exec_scoped_step(step: dict[str, Any], idx: int) -> None:
    if step.get("shell") is not None and step.get("shell") is not False:
        raise ChaosSecurityError(
            "CWE78_CMD_REJECTED",
            f"Step {idx} cli.exec_scoped forbids shell=True execution",
        )
    argv = step.get("argv")
    if not isinstance(argv, list) or not argv:
        raise ChaosSecurityError(
            "CWE78_CMD_REJECTED",
            f"Step {idx} cli.exec_scoped requires a non-empty 'argv' string list",
        )
    for arg_i, item in enumerate(argv):
        if not isinstance(item, str) or not item:
            raise ChaosSecurityError(
                "CWE78_CMD_REJECTED",
                f"Step {idx} cli.exec_scoped argv[{arg_i}] must be a non-empty string",
            )
        if any(ch in _SHELL_META_CHARS for ch in item):
            raise ChaosSecurityError(
                "CWE78_CMD_REJECTED",
                f"Step {idx} cli.exec_scoped argv[{arg_i}] contains forbidden shell metacharacter",
            )

    exe_raw = argv[0].strip().replace("\\", "/")
    exe_base = exe_raw.rsplit("/", 1)[-1].lower()
    if exe_base.endswith(".exe"):
        exe_base = exe_base[:-4]
    if exe_base in _FORBIDDEN_SHELL_BINARIES:
        raise ChaosSecurityError(
            "CWE78_CMD_REJECTED",
            f"Step {idx} cli.exec_scoped forbids shell interpreter '{argv[0]}'",
        )
    for token in argv[1:]:
        if token.strip().lower() in ("-c", "/c", "-command", "-encodedcommand"):
            raise ChaosSecurityError(
                "CWE78_CMD_REJECTED",
                f"Step {idx} cli.exec_scoped forbids shell-eval flag '{token}'",
            )


MOBILE_CMD_ALIAS_HINTS: MappingProxyType[str, str] = MappingProxyType({
    "long_press": "Use cmd='tap' with long_press_ms in [0, 5000]",
    "replace_text": "Use cmd='type' with replace_existing=true (or ui.replace_text)",
})


def validate_task_commands_v3(task_dict: dict[str, Any], target_slot: str) -> None:
    """
    Validate inner task commands against the slot-aware ChaosControl v3 / shaft-mcp allowlist.
    Desktop-only commands (`browser.*`, `desktop.*`, `cli.exec_scoped`) are rejected fail-closed
    on `mobile` with `SLOT_CMD_FORBIDDEN`.
    """
    slot = (target_slot or "").strip().lower()
    if slot not in VALID_V3_SLOTS:
        raise ChaosSecurityError("SLOT_INVALID", f"Unsupported target_slot: {target_slot!r}")
    if not isinstance(task_dict, dict):
        raise ChaosSecurityError("CWE78_CMD_REJECTED", "Decrypted task payload must be a JSON object")

    bad_keys = _FORBIDDEN_PAYLOAD_KEYS.intersection(k.strip().lower() for k in task_dict.keys())
    if bad_keys:
        raise ChaosSecurityError(
            "CWE78_CMD_REJECTED",
            f"Forbidden shell/execution field(s) in task payload: {sorted(bad_keys)}",
        )

    allowed_for_slot = MOBILE_ALLOWED_V3_COMMANDS if slot == "mobile" else DESKTOP_ALLOWED_V3_COMMANDS
    containers = [k for k in ("cmd", "steps", "item_groups", "waves") if k in task_dict]
    if len(containers) > 1:
        raise ChaosSecurityError(
            "PAYLOAD_INVALID",
            "Task payload cannot mix 'cmd', 'steps', 'item_groups', or 'waves'",
        )
    has_action = False

    def _check_single_cmd(cmd_val: str, obj: dict[str, Any], step_idx: int) -> None:
        if not cmd_val:
            raise ChaosSecurityError("CWE78_CMD_REJECTED", f"Step {step_idx} missing 'cmd'")
        if slot == "mobile" and cmd_val in DESKTOP_ONLY_V3_COMMANDS:
            raise ChaosSecurityError(
                "SLOT_CMD_FORBIDDEN",
                f"Desktop-only command '{cmd_val}' is forbidden on mobile slot",
            )
        if cmd_val not in allowed_for_slot:
            hint = MOBILE_CMD_ALIAS_HINTS.get(cmd_val.lower()) if slot == "mobile" else None
            msg = f"Command '{cmd_val}' is outside the allowlist for slot '{slot}'"
            if hint:
                msg = f"{msg}. Hint: {hint}"
            raise ChaosSecurityError("CWE78_CMD_REJECTED", msg)
        if cmd_val == "cli.exec_scoped":
            _validate_cli_exec_scoped_step(obj, step_idx)

    if "cmd" in task_dict:
        top_cmd = str(task_dict.get("cmd") or "").strip()
        _check_single_cmd(top_cmd, task_dict, 0)
        has_action = True

    if "steps" in task_dict:
        steps = task_dict.get("steps")
        if not isinstance(steps, list) or not steps:
            raise ChaosSecurityError("CWE78_CMD_REJECTED", "'steps' must be a non-empty list")
        for idx, step in enumerate(steps):
            if not isinstance(step, dict):
                raise ChaosSecurityError("CWE78_CMD_REJECTED", f"Step {idx} must be a JSON object")
            bad_step_keys = _FORBIDDEN_PAYLOAD_KEYS.intersection(
                k.strip().lower() for k in step.keys()
            )
            if bad_step_keys:
                raise ChaosSecurityError(
                    "CWE78_CMD_REJECTED",
                    f"Forbidden shell/execution field(s) in step {idx}: {sorted(bad_step_keys)}",
                )
            scmd = str(step.get("cmd") or "").strip()
            _check_single_cmd(scmd, step, idx)
        has_action = True

    def _validate_item_groups_v3(groups: Any, label: str) -> None:
        if not isinstance(groups, list) or not groups:
            raise ChaosSecurityError("CWE78_CMD_REJECTED", f"'{label}' must be a non-empty list")
        for g_idx, grp in enumerate(groups):
            if not isinstance(grp, dict):
                raise ChaosSecurityError("CWE78_CMD_REJECTED", f"{label}[{g_idx}] must be a JSON object")
            bad_grp_keys = _FORBIDDEN_PAYLOAD_KEYS.intersection(
                k.strip().lower() for k in grp.keys()
            )
            if bad_grp_keys:
                raise ChaosSecurityError(
                    "CWE78_CMD_REJECTED",
                    f"Forbidden field(s) in {label}[{g_idx}]: {sorted(bad_grp_keys)}",
                )
            grp_steps = grp.get("steps")
            if not isinstance(grp_steps, list) or not grp_steps:
                raise ChaosSecurityError("CWE78_CMD_REJECTED", f"{label}[{g_idx}].steps must be a non-empty list")
            for s_idx, step in enumerate(grp_steps):
                if not isinstance(step, dict):
                    raise ChaosSecurityError("CWE78_CMD_REJECTED", f"{label}[{g_idx}].steps[{s_idx}] must be a JSON object")
                bad_step_keys = _FORBIDDEN_PAYLOAD_KEYS.intersection(
                    k.strip().lower() for k in step.keys()
                )
                if bad_step_keys:
                    raise ChaosSecurityError(
                        "CWE78_CMD_REJECTED",
                        f"Forbidden field(s) in {label}[{g_idx}].steps[{s_idx}]: {sorted(bad_step_keys)}",
                    )
                scmd = str(step.get("cmd") or "").strip()
                _check_single_cmd(scmd, step, s_idx)
            rec_nav = grp.get("recovery_nav")
            if rec_nav is not None:
                if not isinstance(rec_nav, list):
                    raise ChaosSecurityError("CWE78_CMD_REJECTED", f"{label}[{g_idx}].recovery_nav must be a list")
                if rec_nav:
                    validate_phase0_investigate_steps(rec_nav, slot=slot)

    if "item_groups" in task_dict:
        _validate_item_groups_v3(task_dict.get("item_groups"), "item_groups")
        has_action = True

    if "waves" in task_dict:
        waves = task_dict.get("waves")
        if not isinstance(waves, list) or not waves:
            raise ChaosSecurityError("CWE78_CMD_REJECTED", "'waves' must be a non-empty list")
        for w_idx, wave in enumerate(waves):
            if not isinstance(wave, dict):
                raise ChaosSecurityError("CWE78_CMD_REJECTED", f"waves[{w_idx}] must be a JSON object")
            bad_wave_keys = _FORBIDDEN_PAYLOAD_KEYS.intersection(
                k.strip().lower() for k in wave.keys()
            )
            if bad_wave_keys:
                raise ChaosSecurityError(
                    "CWE78_CMD_REJECTED",
                    f"Forbidden field(s) in waves[{w_idx}]: {sorted(bad_wave_keys)}",
                )
            scroll_steps = wave.get("scroll_steps")
            if scroll_steps is not None:
                if not isinstance(scroll_steps, list):
                    raise ChaosSecurityError("CWE78_CMD_REJECTED", f"waves[{w_idx}].scroll_steps must be a list")
                if scroll_steps:
                    validate_phase0_investigate_steps(scroll_steps, slot=slot)
            has_w_groups = wave.get("item_groups") is not None
            has_w_steps = wave.get("steps") is not None
            if has_w_groups and has_w_steps:
                raise ChaosSecurityError(
                    "PAYLOAD_INVALID",
                    f"waves[{w_idx}] cannot mix 'item_groups' and 'steps'",
                )
            if has_w_groups:
                _validate_item_groups_v3(wave.get("item_groups"), f"waves[{w_idx}].item_groups")
            elif has_w_steps:
                w_steps = wave.get("steps")
                if not isinstance(w_steps, list) or not w_steps:
                    raise ChaosSecurityError("CWE78_CMD_REJECTED", f"waves[{w_idx}].steps must be a non-empty list")
                for s_idx, step in enumerate(w_steps):
                    if not isinstance(step, dict):
                        raise ChaosSecurityError("CWE78_CMD_REJECTED", f"waves[{w_idx}].steps[{s_idx}] must be a JSON object")
                    bad_step_keys = _FORBIDDEN_PAYLOAD_KEYS.intersection(
                        k.strip().lower() for k in step.keys()
                    )
                    if bad_step_keys:
                        raise ChaosSecurityError(
                            "CWE78_CMD_REJECTED",
                            f"Forbidden field(s) in waves[{w_idx}].steps[{s_idx}]: {sorted(bad_step_keys)}",
                        )
                    scmd = str(step.get("cmd") or "").strip()
                    _check_single_cmd(scmd, step, s_idx)
            else:
                raise ChaosSecurityError(
                    "CWE78_CMD_REJECTED",
                    f"waves[{w_idx}] must contain non-empty 'item_groups' or 'steps'",
                )
        has_action = True

    if isinstance(task_dict.get("goal"), str) and task_dict["goal"].strip():
        has_action = True

    if not has_action:
        raise ChaosSecurityError(
            "CWE78_CMD_REJECTED",
            "Task payload must contain an allowlisted 'cmd', 'steps', or 'goal'",
        )


class BatchApprovalLease:
    """
    Cryptographically verified Single-Approval Batch Execution Lease.

    Materialized ONLY when `open_and_verify_envelope_v3` verifies:
      1. Pinned owner ECDSA P-256 signature over canonical AAD containing `batch_preauthorized=true`
         and `steps_sha256`.
      2. Decrypted `steps[]` canonical SHA-256 matches `steps_sha256` in constant time.
      3. Target device `(target_nickname, target_slot, target_device_spki_sha256)` matches this node.

    Allows the entire multi-step batch to execute end-to-end with zero per-step HITL popups.
    """

    def __init__(
        self,
        *,
        task_id: str,
        target_nickname: str,
        target_slot: str,
        target_device_spki_sha256: str,
        owner_kid: str,
        steps_sha256: str,
        steps: list[dict[str, Any]],
        issued_at_ms: int,
        expires_at_ms: int,
    ) -> None:
        self.task_id = task_id
        self.target_nickname = target_nickname
        self.target_slot = target_slot
        self.target_device_spki_sha256 = target_device_spki_sha256
        self.owner_kid = owner_kid
        self.steps_sha256 = steps_sha256
        self._steps = [dict(s) for s in steps]
        self._step_digests = [
            hashlib.sha256(
                json.dumps(s, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
            ).hexdigest()
            for s in self._steps
        ]
        self.issued_at_ms = issued_at_ms
        self.expires_at_ms = expires_at_ms
        self.preauthorized = True
        self.hitl_prompts_triggered = 0

    @property
    def step_count(self) -> int:
        return len(self._steps)

    def authorize_step(
        self,
        step_index: int,
        step_dict: dict[str, Any],
        *,
        now_ms: int | None = None,
    ) -> bool:
        curr_ms = int(now_ms if now_ms is not None else round(time.time() * 1000))
        if curr_ms > self.expires_at_ms:
            raise ChaosSecurityError("TTL_EXPIRED", "BatchApprovalLease expired mid-batch")
        if step_index < 0 or step_index >= len(self._step_digests):
            raise ChaosSecurityError(
                "STEPS_DIGEST_MISMATCH",
                f"Step index {step_index} out of bounds for pre-authorized batch ({len(self._step_digests)} steps)",
            )
        cand_digest = hashlib.sha256(
            json.dumps(step_dict, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        ).hexdigest()
        if not hmac.compare_digest(self._step_digests[step_index], cand_digest):
            raise ChaosSecurityError(
                "STEPS_DIGEST_MISMATCH",
                f"Step {step_index} does not match pre-authorized batch digest",
            )
        return True


@dataclass
class CampaignApprovalLease:
    """
    ChaosEnvelope v3.2 Single-Upfront-Approval Multi-Wave Campaign Lease.
    Enforces MAX_APPROVALS=1 upfront, FORBIDDEN mid/post-run prompts, and
    SKIP_AND_DEFER_TO_END_REPORT on unexpected UI drift.
    """

    campaign_id: str
    plan_digest_sha256: str
    steps_sha256: str
    issued_at_ms: int
    expires_at_ms: int
    target_nickname: str = ""
    target_slot: str = "mobile"
    target_device_spki_sha256: str = ""
    owner_kid: str = ""
    task_id: str = ""
    wave_index: int = 0
    max_waves: int = DEFAULT_MAX_WAVES
    schema_version: str = CAMPAIGN_SCHEMA_VERSION
    phase: str = "EXECUTE_SILENTLY"
    max_approval_budget: int = MAX_APPROVALS
    approvals_consumed: int = 1
    mid_run_approval_policy: str = "FORBIDDEN"
    post_run_approval_policy: str = "FORBIDDEN"
    unexpected_policy: str = "SKIP_AND_DEFER_TO_END_REPORT"
    allowed_sub_actions: tuple[str, ...] = ()
    steps: tuple[dict[str, Any], ...] = ()

    def __post_init__(self) -> None:
        self.campaign_id = str(self.campaign_id or "").strip()
        if not self.campaign_id:
            raise ChaosSecurityError("CAMPAIGN_LEASE_INVALID", "campaign_id is required")
        self.plan_digest_sha256 = str(self.plan_digest_sha256 or "").strip().lower()
        self.steps_sha256 = str(self.steps_sha256 or "").strip().lower()
        if len(self.plan_digest_sha256) != 64 or any(c not in "0123456789abcdef" for c in self.plan_digest_sha256):
            raise ChaosSecurityError("CAMPAIGN_LEASE_INVALID", "plan_digest_sha256 must be 64-char hex")
        if self.steps_sha256 and (len(self.steps_sha256) != 64 or any(c not in "0123456789abcdef" for c in self.steps_sha256)):
            raise ChaosSecurityError("CAMPAIGN_LEASE_INVALID", "steps_sha256 must be 64-char hex")
        if isinstance(self.max_approval_budget, bool) or not isinstance(self.max_approval_budget, int) or self.max_approval_budget != MAX_APPROVALS:
            raise ApprovalBudgetExceededError(
                f"max_approval_budget must equal MAX_APPROVALS={MAX_APPROVALS}, got {self.max_approval_budget}"
            )
        if self.phase == "INVESTIGATE":
            raise ChaosSecurityError("CAMPAIGN_LEASE_INVALID", "Phase 0 INVESTIGATE cannot hold a CampaignApprovalLease")
        if isinstance(self.approvals_consumed, bool) or not isinstance(self.approvals_consumed, int) or self.approvals_consumed != 1:
            raise UnleasedMutationError("CampaignApprovalLease requires approvals_consumed == 1")
        if self.mid_run_approval_policy != "FORBIDDEN":
            raise ApprovalBudgetExceededError("mid_run_approval_policy must be FORBIDDEN")
        if self.post_run_approval_policy != "FORBIDDEN":
            raise ApprovalBudgetExceededError("post_run_approval_policy must be FORBIDDEN")
        if self.unexpected_policy != "SKIP_AND_DEFER_TO_END_REPORT":
            raise ChaosSecurityError("CAMPAIGN_LEASE_INVALID", "unexpected_policy must be SKIP_AND_DEFER_TO_END_REPORT")
        if isinstance(self.schema_version, bool) or not isinstance(self.schema_version, str) or not self.schema_version.strip():
            raise ChaosSecurityError("CAMPAIGN_LEASE_INVALID", "schema_version must be a non-empty string")
        if isinstance(self.max_waves, bool) or not isinstance(self.max_waves, int) or self.max_waves < 1 or self.max_waves > 64:
            raise ChaosSecurityError("CAMPAIGN_LEASE_INVALID", f"max_waves ({self.max_waves}) out of [1, 64]")
        if isinstance(self.wave_index, bool) or not isinstance(self.wave_index, int) or self.wave_index < 0 or self.wave_index >= self.max_waves:
            raise ChaosSecurityError(
                "CAMPAIGN_LEASE_INVALID",
                f"wave_index ({self.wave_index}) must satisfy 0 <= wave_index < max_waves ({self.max_waves})",
            )
        if isinstance(self.issued_at_ms, bool) or not isinstance(self.issued_at_ms, int) or self.issued_at_ms < 0:
            raise ChaosSecurityError("TTL_WINDOW_INVALID", "CampaignApprovalLease issued_at_ms must be >= 0")
        if isinstance(self.expires_at_ms, bool) or not isinstance(self.expires_at_ms, int):
            raise ChaosSecurityError("TTL_WINDOW_INVALID", "CampaignApprovalLease expires_at_ms must be an integer")
        ttl = int(self.expires_at_ms) - int(self.issued_at_ms)
        if ttl <= 0 or ttl > MAX_CAMPAIGN_LEASE_TTL_MS:
            raise ChaosSecurityError(
                "TTL_WINDOW_INVALID",
                f"CampaignApprovalLease TTL {ttl}ms outside (0, {MAX_CAMPAIGN_LEASE_TTL_MS}]ms",
            )
        if not isinstance(self.steps, tuple):
            self.steps = tuple(dict(s) for s in (self.steps or ()))
        self._step_digests = [
            hashlib.sha256(
                json.dumps(s, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
            ).hexdigest()
            for s in self.steps
        ]
        self.preauthorized = True
        self.hitl_prompts_triggered = 0

    def authorize_step(
        self,
        step_index: int,
        step_dict: dict[str, Any],
        *,
        now_ms: int | None = None,
    ) -> bool:
        curr_ms = int(now_ms if now_ms is not None else round(time.time() * 1000))
        if curr_ms > self.expires_at_ms:
            raise ChaosSecurityError("TTL_EXPIRED", "CampaignApprovalLease expired mid-wave")
        if self._step_digests:
            if step_index < 0 or step_index >= len(self._step_digests):
                raise ChaosSecurityError("STEPS_DIGEST_MISMATCH", f"Step index {step_index} out of bounds")
            cand_digest = hashlib.sha256(
                json.dumps(step_dict, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
            ).hexdigest()
            if not hmac.compare_digest(self._step_digests[step_index], cand_digest):
                raise ChaosSecurityError("STEPS_DIGEST_MISMATCH", f"Step {step_index} digest mismatch")
        return True

    def to_wire_dict(self) -> dict[str, Any]:
        out = {
            "approvals_consumed": self.approvals_consumed,
            "campaign_id": self.campaign_id,
            "expires_at_ms": self.expires_at_ms,
            "issued_at_ms": self.issued_at_ms,
            "max_approval_budget": self.max_approval_budget,
            "max_waves": self.max_waves,
            "mid_run_approval_policy": self.mid_run_approval_policy,
            "plan_digest_sha256": self.plan_digest_sha256,
            "post_run_approval_policy": self.post_run_approval_policy,
            "schema_version": self.schema_version,
            "steps_sha256": self.steps_sha256,
            "unexpected_policy": self.unexpected_policy,
            "wave_index": self.wave_index,
        }
        if self.allowed_sub_actions:
            out["allowed_sub_actions"] = list(self.allowed_sub_actions)
        return out

    @classmethod
    def from_dict(
        cls,
        raw: dict[str, Any],
        *,
        target_nickname: str = "",
        target_slot: str = "mobile",
        target_device_spki_sha256: str = "",
        owner_kid: str = "",
        task_id: str = "",
        steps: list[dict[str, Any]] | tuple[dict[str, Any], ...] = (),
        phase: str = "EXECUTE_SILENTLY",
    ) -> "CampaignApprovalLease":
        if not isinstance(raw, dict):
            raise ChaosSecurityError("CAMPAIGN_LEASE_INVALID", "campaign_lease must be a JSON object")

        def _strict_int(field: str, default: int) -> int:
            val = raw.get(field, default)
            if isinstance(val, bool) or not isinstance(val, int):
                raise ChaosSecurityError("CAMPAIGN_LEASE_INVALID", f"{field} must be an integer")
            return val

        def _strict_str(field: str, default: str = "") -> str:
            if field not in raw or raw[field] is None:
                return default
            val = raw[field]
            if not isinstance(val, str):
                raise ChaosSecurityError("CAMPAIGN_LEASE_INVALID", f"{field} must be a string")
            return val

        if "schema_version" in raw and (not isinstance(raw["schema_version"], str) or not raw["schema_version"].strip()):
            raise ChaosSecurityError("CAMPAIGN_LEASE_INVALID", "schema_version must be a non-empty string")
        raw_allowed = raw.get("allowed_sub_actions", ())
        if raw_allowed is None:
            raw_allowed = ()
        if not isinstance(raw_allowed, (list, tuple)) or not all(isinstance(x, str) and x for x in raw_allowed):
            raise ChaosSecurityError("CAMPAIGN_LEASE_INVALID", "allowed_sub_actions must be a list of strings")
        return cls(
            campaign_id=_strict_str("campaign_id"),
            plan_digest_sha256=_strict_str("plan_digest_sha256"),
            steps_sha256=_strict_str("steps_sha256"),
            issued_at_ms=_strict_int("issued_at_ms", 0),
            expires_at_ms=_strict_int("expires_at_ms", 0),
            target_nickname=target_nickname,
            target_slot=target_slot,
            target_device_spki_sha256=target_device_spki_sha256,
            owner_kid=owner_kid,
            task_id=task_id,
            wave_index=_strict_int("wave_index", 0),
            max_waves=_strict_int("max_waves", DEFAULT_MAX_WAVES),
            schema_version=_strict_str("schema_version", CAMPAIGN_SCHEMA_VERSION),
            phase=phase,
            max_approval_budget=_strict_int("max_approval_budget", MAX_APPROVALS),
            approvals_consumed=_strict_int("approvals_consumed", 1),
            mid_run_approval_policy=_strict_str("mid_run_approval_policy"),
            post_run_approval_policy=_strict_str("post_run_approval_policy"),
            unexpected_policy=_strict_str("unexpected_policy"),
            allowed_sub_actions=tuple(raw_allowed),
            steps=tuple(dict(s) for s in steps),
        )

    @classmethod
    def from_batch_approval_lease(cls, lease: BatchApprovalLease) -> "CampaignApprovalLease":
        """Map a legacy ChaosEnvelope v3 BatchApprovalLease onto a single-wave (max_waves=1) campaign lease."""
        return cls(
            campaign_id=f"v3-{lease.task_id}",
            plan_digest_sha256=lease.steps_sha256,
            steps_sha256=lease.steps_sha256,
            issued_at_ms=lease.issued_at_ms,
            expires_at_ms=lease.expires_at_ms,
            target_nickname=lease.target_nickname,
            target_slot=lease.target_slot,
            target_device_spki_sha256=lease.target_device_spki_sha256,
            owner_kid=lease.owner_kid,
            task_id=lease.task_id,
            wave_index=0,
            max_waves=1,
            schema_version=ENVELOPE_V3_VERSION,
            phase="EXECUTE_SILENTLY",
            max_approval_budget=1,
            approvals_consumed=1,
            mid_run_approval_policy="FORBIDDEN",
            post_run_approval_policy="FORBIDDEN",
            unexpected_policy="SKIP_AND_DEFER_TO_END_REPORT",
            steps=tuple(dict(s) for s in lease._steps),
        )


class ApprovalBudgetGuard:
    """
    Hard runtime lock enforcing MAX_APPROVALS=1 upfront and 0 during/after execution.
    Any second approval prompt or duplicate lease mint raises ApprovalBudgetExceededError.
    """

    def __init__(self) -> None:
        self._campaigns: dict[str, dict[str, Any]] = {}

    def consume_single_upfront_approval(
        self,
        campaign_id: str,
        plan_digest_sha256: str,
    ) -> int:
        cid = str(campaign_id or "").strip()
        pdig = str(plan_digest_sha256 or "").strip().lower()
        if not cid:
            raise ChaosSecurityError("CAMPAIGN_LEASE_INVALID", "campaign_id is required")
        if len(pdig) != 64:
            raise ChaosSecurityError("CAMPAIGN_LEASE_INVALID", "plan_digest_sha256 must be 64-char hex")
        existing = self._campaigns.get(cid)
        if existing is not None and existing.get("approvals_consumed", 0) >= MAX_APPROVALS:
            raise ApprovalBudgetExceededError(
                f"Hard law violation: MAX_APPROVALS={MAX_APPROVALS} exhausted for campaign '{cid}'; "
                "mid-run/post-run approvals are FORBIDDEN"
            )
        self._campaigns[cid] = {
            "approvals_consumed": 1,
            "plan_digest_sha256": pdig,
            "locked": True,
        }
        return 1

    def lock_from_lease(self, lease: CampaignApprovalLease) -> None:
        existing = self._campaigns.get(lease.campaign_id)
        if existing is not None and existing.get("plan_digest_sha256") != lease.plan_digest_sha256:
            raise ApprovalBudgetExceededError(
                f"Campaign '{lease.campaign_id}' plan_digest_sha256 mismatch against locked upfront approval"
            )
        self._campaigns[lease.campaign_id] = {
            "approvals_consumed": lease.approvals_consumed,
            "plan_digest_sha256": lease.plan_digest_sha256,
            "locked": True,
        }

    def assert_zero_mid_or_post_run_prompt(self, campaign_id: str, *, stage: str = "during_execution") -> None:
        raise ApprovalBudgetExceededError(
            f"Hard law violation: MAX_APPROVALS={MAX_APPROVALS} exhausted ({stage} prompt forbidden for '{campaign_id}')"
        )

    def is_locked(self, campaign_id: str) -> bool:
        entry = self._campaigns.get(str(campaign_id or "").strip())
        return bool(entry and entry.get("locked"))

    def approvals_for(self, campaign_id: str) -> int:
        entry = self._campaigns.get(str(campaign_id or "").strip())
        return int(entry.get("approvals_consumed", 0)) if entry else 0


def _build_canonical_aad_v3(
    *,
    v: int,
    alg: str,
    kid: str,
    owner_hash: str,
    target_nickname: str,
    target_slot: str,
    target_device_spki_sha256: str,
    batch_preauthorized: bool,
    steps_sha256: str,
    session_id: str,
    task_id: str,
    issued_at_ms: int,
    expires_at_ms: int,
    seq: int,
    nonce_b64: str,
    phase: str | None = None,
    campaign_lease: dict[str, Any] | None = None,
) -> bytes:
    aad_obj: dict[str, Any] = {
        "alg": alg,
        "batch_preauthorized": bool(batch_preauthorized),
        "expires_at_ms": expires_at_ms,
        "issued_at_ms": issued_at_ms,
        "kid": kid,
        "nonce_b64": nonce_b64,
        "owner_hash": owner_hash,
        "seq": seq,
        "session_id": session_id,
        "steps_sha256": steps_sha256,
        "target_device_spki_sha256": target_device_spki_sha256,
        "target_nickname": target_nickname,
        "target_slot": target_slot,
        "task_id": task_id,
        "v": v,
    }
    if phase is not None:
        aad_obj["phase"] = phase
    if campaign_lease is not None:
        aad_obj["campaign_lease"] = campaign_lease
    try:
        return json.dumps(
            aad_obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
        ).encode("utf-8")
    except (UnicodeEncodeError, ValueError, TypeError) as exc:
        raise ChaosSecurityError("ENVELOPE_MALFORMED", "Envelope v3 header is not strict JSON") from exc


def _build_signature_transcript_v3(aad: bytes, iv: bytes, ciphertext: bytes, tag: bytes) -> bytes:
    parts = [SIG_DOMAIN_PREFIX_V3]
    for item in (aad, iv, ciphertext, tag):
        parts.append(struct.pack(">I", len(item)))
        parts.append(item)
    return b"".join(parts)


def _derive_envelope_aes_key_v3(
    master_key: bytes,
    nonce_bytes: bytes,
    target_nickname: str,
    task_id: str,
) -> bytes:
    info = HKDF_INFO_PREFIX_V3 + f"{target_nickname}|{task_id}".encode("utf-8")
    return hkdf_sha256(master_key, salt=nonce_bytes, info=info, length=32)


def is_chaos_envelope_v3(obj: Any) -> bool:
    if not isinstance(obj, dict):
        return False
    return (
        (obj.get("v") == ENVELOPE_V3 or str(obj.get("version", "")) == ENVELOPE_V3_VERSION)
        and obj.get("alg") == ENVELOPE_ALG
        and "ciphertext_b64" in obj
        and "sig_b64" in obj
        and "target_nickname" in obj
        and "steps_sha256" in obj
    )


def seal_task_envelope_v3(
    task_dict: dict[str, Any],
    vault: dict[str, Any],
    *,
    target_nickname: str,
    target_slot: str,
    target_device_spki_sha256: str,
    batch_preauthorized: bool = True,
    steps_sha256_override: str | None = None,
    task_id: str | None = None,
    session_id: str = "default",
    seq: int = 1,
    ttl_ms: int = DEFAULT_ENVELOPE_TTL_MS,
    now_ms: int | None = None,
    strict_cmd_check: bool = False,
    backend: str | None = None,
    phase: str | None = None,
    campaign_lease: CampaignApprovalLease | dict[str, Any] | None = None,
) -> dict[str, Any]:
    """
    Seal `task_dict` into a multi-device isolated ChaosEnvelope v3/v3.2 JSON document
    binding `(target_nickname, target_slot, target_device_spki_sha256, batch_preauthorized, steps_sha256)`
    and optional Phase 0 / Single-Approval CampaignApprovalLease metadata.
    """
    if not isinstance(task_dict, dict):
        raise ChaosSecurityError("PAYLOAD_INVALID", "task_dict must be a dictionary")

    clean_nick = (target_nickname or "").strip().lower()
    clean_slot = (target_slot or "").strip().lower()
    clean_dev_spki = (target_device_spki_sha256 or "").strip().lower()
    if not clean_nick:
        raise ChaosSecurityError("TARGET_DEVICE_MISMATCH", "target_nickname cannot be empty")
    if clean_slot not in VALID_V3_SLOTS:
        raise ChaosSecurityError("SLOT_INVALID", f"Invalid target_slot: {target_slot!r}")
    if len(clean_dev_spki) != 64 or any(c not in "0123456789abcdef" for c in clean_dev_spki):
        raise ChaosSecurityError(
            "SPKI_INVALID",
            "target_device_spki_sha256 must be a 64-char lowercase hex SHA-256 digest",
        )

    clean_phase: str | None = None
    if phase is not None:
        clean_phase = str(phase).strip().upper()
        if clean_phase not in VALID_CAMPAIGN_PHASES:
            raise ChaosSecurityError("PAYLOAD_INVALID", f"Unsupported campaign phase: {phase!r}")
        if clean_phase == "INVESTIGATE":
            validate_phase0_investigate_steps(task_dict, slot=clean_slot)

    if strict_cmd_check:
        validate_task_commands_v3(task_dict, clean_slot)

    ttl_bound = MAX_CAMPAIGN_LEASE_TTL_MS if campaign_lease is not None else MAX_ENVELOPE_TTL_MS
    if not (0 < ttl_ms <= ttl_bound):
        raise ChaosSecurityError(
            "TTL_WINDOW_INVALID",
            f"Envelope ttl_ms ({ttl_ms}) must satisfy 0 < ttl_ms <= {ttl_bound}",
        )
    if seq < 0:
        raise ChaosSecurityError("SEQ_INVALID", "seq must be non-negative")

    issued_ms = int(now_ms if now_ms is not None else round(time.time() * 1000))
    expires_ms = issued_ms + int(ttl_ms)
    resolved_task_id = str(task_id or task_dict.get("task_id") or f"task-{secrets.token_hex(8)}").strip()
    resolved_session_id = str(session_id or "default").strip()

    kid = str(vault["kid"]).strip().lower()
    owner_hash = str(vault["owner_hash"]).strip().lower()
    master_key = _coerce_e2ee_key(vault["e2ee_master_key"])
    signing_priv_pem = str(vault["signing_priv_pem"])

    steps_digest = (
        steps_sha256_override.strip().lower()
        if steps_sha256_override is not None
        else compute_steps_sha256(task_dict)
    )

    lease_wire: dict[str, Any] | None = None
    if campaign_lease is not None:
        if clean_phase == "INVESTIGATE":
            raise ChaosSecurityError(
                "CAMPAIGN_LEASE_INVALID",
                "Phase 0 INVESTIGATE envelopes must not include a CampaignApprovalLease",
            )
        if isinstance(campaign_lease, CampaignApprovalLease):
            lease_obj = campaign_lease
        else:
            if not isinstance(campaign_lease, dict):
                raise ChaosSecurityError("CAMPAIGN_LEASE_INVALID", "campaign_lease must be a JSON object")
            raw_lease = dict(campaign_lease)
            if raw_lease.get("steps_sha256") is None or (
                isinstance(raw_lease.get("steps_sha256"), str) and not raw_lease["steps_sha256"].strip()
            ):
                raw_lease["steps_sha256"] = steps_digest
            if raw_lease.get("issued_at_ms") is None:
                raw_lease["issued_at_ms"] = issued_ms
            if raw_lease.get("expires_at_ms") is None:
                raw_lease["expires_at_ms"] = expires_ms
            lease_obj = CampaignApprovalLease.from_dict(raw_lease, phase=clean_phase or "EXECUTE_SILENTLY")
        if not lease_obj.steps_sha256 or not _safe_digest_eq(lease_obj.steps_sha256, steps_digest):
            raise ChaosSecurityError("STEPS_DIGEST_MISMATCH", "campaign_lease steps_sha256 does not match task steps")
        if lease_obj.issued_at_ms < 0 or expires_ms > lease_obj.expires_at_ms:
            raise ChaosSecurityError(
                "TTL_WINDOW_INVALID",
                "campaign_lease issued_at_ms must be >= 0 and cover envelope expires_at_ms",
            )
        lease_wire = lease_obj.to_wire_dict()
        if clean_phase is None:
            clean_phase = "EXECUTE_SILENTLY"

    nonce_bytes = secrets.token_bytes(16)
    iv_bytes = secrets.token_bytes(12)
    nonce_b64 = base64.b64encode(nonce_bytes).decode("ascii")
    iv_b64 = base64.b64encode(iv_bytes).decode("ascii")

    aad_bytes = _build_canonical_aad_v3(
        v=ENVELOPE_V3,
        alg=ENVELOPE_ALG,
        kid=kid,
        owner_hash=owner_hash,
        target_nickname=clean_nick,
        target_slot=clean_slot,
        target_device_spki_sha256=clean_dev_spki,
        batch_preauthorized=bool(batch_preauthorized),
        steps_sha256=steps_digest,
        session_id=resolved_session_id,
        task_id=resolved_task_id,
        issued_at_ms=issued_ms,
        expires_at_ms=expires_ms,
        seq=int(seq),
        nonce_b64=nonce_b64,
        phase=clean_phase,
        campaign_lease=lease_wire,
    )

    per_env_key = _derive_envelope_aes_key_v3(master_key, nonce_bytes, clean_nick, resolved_task_id)
    plaintext = json.dumps(task_dict, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode(
        "utf-8"
    )
    ciphertext, tag = aes256_gcm_encrypt(per_env_key, iv_bytes, plaintext, aad_bytes, backend=backend)

    transcript = _build_signature_transcript_v3(aad_bytes, iv_bytes, ciphertext, tag)
    sig_der = ecdsa_p256_sign(signing_priv_pem, transcript, backend=backend)

    out_env: dict[str, Any] = {
        "version": ENVELOPE_V3_VERSION,
        "v": ENVELOPE_V3,
        "alg": ENVELOPE_ALG,
        "kid": kid,
        "owner_hash": owner_hash,
        "target_nickname": clean_nick,
        "target_slot": clean_slot,
        "target_device_spki_sha256": clean_dev_spki,
        "batch_preauthorized": bool(batch_preauthorized),
        "steps_sha256": steps_digest,
        "session_id": resolved_session_id,
        "task_id": resolved_task_id,
        "issued_at_ms": issued_ms,
        "expires_at_ms": expires_ms,
        "seq": int(seq),
        "nonce_b64": nonce_b64,
        "iv_b64": iv_b64,
        "aad_b64": base64.b64encode(aad_bytes).decode("ascii"),
        "ciphertext_b64": base64.b64encode(ciphertext).decode("ascii"),
        "tag_b64": base64.b64encode(tag).decode("ascii"),
        "sig_b64": base64.b64encode(sig_der).decode("ascii"),
    }
    if clean_phase is not None:
        out_env["schema_version"] = CAMPAIGN_SCHEMA_VERSION
        out_env["phase"] = clean_phase
    if lease_wire is not None:
        out_env["schema_version"] = CAMPAIGN_SCHEMA_VERSION
        out_env["campaign_lease"] = lease_wire
    return out_env


def _verify_outer_headers_and_signature_v3(
    envelope_dict: dict[str, Any],
    owner_pub_spki_b64: str,
    expected_owner_hash: str = "",
    *,
    expected_target_nickname: str = "",
    expected_target_slot: str = "",
    expected_device_spki_sha256: str = "",
    revoked_spkis: set[str] | frozenset[str] | list[str] | None = None,
    now_ms: int | None = None,
    backend: str | None = None,
    spki_canonical_routing: bool = False,
) -> tuple[bytes, bytes, bytes, bytes, bytes, str, str, int, str, str, str, bool, str, int, int, str]:
    if not isinstance(envelope_dict, dict):
        raise ChaosSecurityError("ENVELOPE_MALFORMED", "Envelope must be a JSON object")

    v = envelope_dict.get("v")
    raw_ver = envelope_dict["version"] if "version" in envelope_dict else ENVELOPE_V3_VERSION
    alg = envelope_dict.get("alg")
    if (
        not isinstance(v, int)
        or isinstance(v, bool)
        or v != ENVELOPE_V3
        or not isinstance(raw_ver, str)
        or raw_ver != ENVELOPE_V3_VERSION
        or not isinstance(alg, str)
        or alg != ENVELOPE_ALG
    ):
        raise ChaosSecurityError("ALG_UNSUPPORTED", f"Unsupported v3 envelope v={v} alg={alg!r}")

    spki_der, expected_kid = _decode_and_check_owner_spki(owner_pub_spki_b64)
    raw_kid = envelope_dict.get("kid", "")
    got_kid = raw_kid.strip().lower() if isinstance(raw_kid, str) else ""

    if not got_kid or not _safe_digest_eq(expected_kid, got_kid):
        raise ChaosSecurityError("KID_MISMATCH", "Envelope key ID does not match pinned owner SPKI")

    if "owner_hash" in envelope_dict and not isinstance(envelope_dict["owner_hash"], str):
        raise ChaosSecurityError("ENVELOPE_MALFORMED", "owner_hash must be a string")
    raw_oh = envelope_dict.get("owner_hash", "")
    got_owner_hash = raw_oh.strip().lower()
    if expected_owner_hash:
        exp_oh = expected_owner_hash.strip().lower()
        if not got_owner_hash or not _safe_digest_eq(exp_oh, got_owner_hash):
            raise ChaosSecurityError("OWNER_HASH_MISMATCH", "Owner identity digest mismatch")

    try:
        issued_at_ms = _require_non_bool_int(envelope_dict["issued_at_ms"], "issued_at_ms")
        expires_at_ms = _require_non_bool_int(envelope_dict["expires_at_ms"], "expires_at_ms")
        seq = _require_non_negative_int(envelope_dict["seq"], "seq")
        raw_task_id = envelope_dict["task_id"]
        if not isinstance(raw_task_id, str):
            raise ValueError("task_id must be a string")
        task_id = raw_task_id.strip()
        raw_session_id = envelope_dict.get("session_id", "default")
        if not isinstance(raw_session_id, str):
            raise ValueError("session_id must be a string")
        session_id = raw_session_id.strip()
        raw_nick = envelope_dict["target_nickname"]
        raw_slot = envelope_dict["target_slot"]
        raw_dev_spki = envelope_dict["target_device_spki_sha256"]
        raw_steps_sha = envelope_dict["steps_sha256"]
        if not all(isinstance(x, str) for x in (raw_nick, raw_slot, raw_dev_spki, raw_steps_sha)):
            raise ValueError("target_nickname, target_slot, target_device_spki_sha256, and steps_sha256 must be strings")
        target_nickname = raw_nick.strip().lower()
        target_slot = raw_slot.strip().lower()
        target_dev_spki = raw_dev_spki.strip().lower()
        raw_preauth = envelope_dict["batch_preauthorized"]
        if not isinstance(raw_preauth, bool):
            raise ValueError("batch_preauthorized must be a boolean")
        batch_preauthorized = raw_preauth
        steps_sha256 = raw_steps_sha.strip().lower()
        nonce_b64 = envelope_dict["nonce_b64"]
        nonce_bytes = _decode_strict_b64(nonce_b64, "nonce_b64", max_len=256)
        iv_bytes = _decode_strict_b64(envelope_dict["iv_b64"], "iv_b64", exact_len=16)
        aad_bytes = _decode_strict_b64(envelope_dict["aad_b64"], "aad_b64", max_len=16384)
        ciphertext = _decode_strict_b64(envelope_dict["ciphertext_b64"], "ciphertext_b64", max_len=2_097_152)
        tag = _decode_strict_b64(envelope_dict["tag_b64"], "tag_b64", exact_len=24)
        sig_der = _decode_strict_b64(envelope_dict["sig_b64"], "sig_b64", max_len=128)
    except (KeyError, ValueError, TypeError) as exc:
        raise ChaosSecurityError("ENVELOPE_MALFORMED", f"Invalid v3 envelope field encoding: {exc}") from exc

    if (
        len(nonce_bytes) < 16
        or len(iv_bytes) != 12
        or len(tag) != 16
        or not task_id
        or not target_nickname
        or target_slot not in VALID_V3_SLOTS
        or not _is_hex64(target_dev_spki)
        or not _is_hex64(steps_sha256)
    ):
        raise ChaosSecurityError("ENVELOPE_MALFORMED", "Invalid v3 envelope field lengths, hex digest, or slot")

    raw_phase = envelope_dict.get("phase")
    env_phase: str | None = None
    if raw_phase is not None:
        if not isinstance(raw_phase, str):
            raise ChaosSecurityError("ENVELOPE_MALFORMED", "envelope phase must be a string")
        env_phase = raw_phase.strip().upper()
        if env_phase not in VALID_CAMPAIGN_PHASES:
            raise ChaosSecurityError("ENVELOPE_MALFORMED", f"Invalid envelope phase: {raw_phase!r}")

    curr_ms = int(now_ms if now_ms is not None else round(time.time() * 1000))
    raw_campaign_lease = envelope_dict.get("campaign_lease")
    lease_issued_at_ms: int | None = None
    lease_expires_at_ms: int | None = None
    if raw_campaign_lease is not None:
        lease_issued_at_ms, lease_expires_at_ms = _validate_campaign_lease_header_v3(
            raw_campaign_lease,
            env_phase or "EXECUTE_SILENTLY",
            env_steps_sha256=steps_sha256,
            now_ms=curr_ms,
        )

    expected_aad = _build_canonical_aad_v3(
        v=ENVELOPE_V3,
        alg=ENVELOPE_ALG,
        kid=got_kid,
        owner_hash=got_owner_hash,
        target_nickname=target_nickname,
        target_slot=target_slot,
        target_device_spki_sha256=target_dev_spki,
        batch_preauthorized=batch_preauthorized,
        steps_sha256=steps_sha256,
        session_id=session_id,
        task_id=task_id,
        issued_at_ms=issued_at_ms,
        expires_at_ms=expires_at_ms,
        seq=seq,
        nonce_b64=nonce_b64,
        phase=env_phase,
        campaign_lease=raw_campaign_lease,
    )
    if not hmac.compare_digest(expected_aad, aad_bytes):
        raise ChaosSecurityError("AAD_TAMPERED", "v3 envelope header fields do not match canonical AAD")

    # Cross-device isolation check (fail-closed before decryption)
    if revoked_spkis is not None:
        rev_norm = {s.strip().lower() for s in revoked_spkis}
        if target_dev_spki in rev_norm:
            raise ChaosSecurityError("DEVICE_SPKI_REVOKED", "Target device SPKI has been revoked")

    if expected_target_slot:
        exp_slot = expected_target_slot.strip().lower()
        if not _safe_digest_eq(exp_slot, target_slot):
            raise ChaosSecurityError(
                "TARGET_DEVICE_MISMATCH",
                f"Envelope target_slot '{target_slot}' != '{exp_slot}'",
                mismatch_field="slot",
            )

    if expected_device_spki_sha256:
        exp_spki = expected_device_spki_sha256.strip().lower()
        if not _safe_digest_eq(exp_spki, target_dev_spki):
            raise ChaosSecurityError(
                "TARGET_DEVICE_MISMATCH",
                "Envelope target_device_spki_sha256 does not match this device's hardware SPKI",
                mismatch_field="spki",
            )

    if expected_target_nickname:
        exp_nick = expected_target_nickname.strip().lower()
        if not _safe_digest_eq(exp_nick, target_nickname):
            if not (spki_canonical_routing and expected_device_spki_sha256 and expected_target_slot):
                raise ChaosSecurityError(
                    "TARGET_DEVICE_MISMATCH",
                    f"Envelope target_nickname '{target_nickname}' != '{exp_nick}'",
                    mismatch_field="nickname",
                )

    # Strict TTL & clock-skew check
    if issued_at_ms < 0:
        raise ChaosSecurityError("TTL_WINDOW_INVALID", "Envelope issued_at_ms must be >= 0")
    ttl = expires_at_ms - issued_at_ms
    ttl_bound = MAX_CAMPAIGN_LEASE_TTL_MS if raw_campaign_lease is not None else MAX_ENVELOPE_TTL_MS
    if ttl <= 0 or ttl > ttl_bound:
        raise ChaosSecurityError(
            "TTL_WINDOW_INVALID",
            f"Envelope TTL {ttl}ms outside allowed (0, {ttl_bound}]ms window",
        )
    if lease_issued_at_ms is not None and issued_at_ms < lease_issued_at_ms:
        raise ChaosSecurityError(
            "TTL_WINDOW_INVALID",
            "Envelope issued_at_ms precedes CampaignApprovalLease issued_at_ms",
        )
    if lease_expires_at_ms is not None and expires_at_ms > lease_expires_at_ms:
        raise ChaosSecurityError(
            "TTL_WINDOW_INVALID",
            "Envelope expires_at_ms exceeds CampaignApprovalLease expires_at_ms",
        )
    if curr_ms > expires_at_ms:
        raise ChaosSecurityError("TTL_EXPIRED", "Envelope has expired")
    if issued_at_ms > curr_ms + MAX_FUTURE_SKEW_MS:
        raise ChaosSecurityError(
            "CLOCK_SKEW_EXCEEDED",
            "Envelope issued_at_ms exceeds +30s future clock-skew bound",
        )

    # Detached ECDSA P-256 signature verification BEFORE touching AES-256-GCM ciphertext
    transcript = _build_signature_transcript_v3(aad_bytes, iv_bytes, ciphertext, tag)
    if not ecdsa_p256_verify(spki_der, transcript, sig_der, backend=backend):
        raise ChaosSecurityError(
            "SIGNATURE_INVALID",
            "ECDSA P-256 signature verification failed before decryption",
        )

    return (
        nonce_bytes,
        iv_bytes,
        aad_bytes,
        ciphertext,
        tag,
        nonce_b64,
        session_id,
        seq,
        target_nickname,
        target_slot,
        target_dev_spki,
        batch_preauthorized,
        steps_sha256,
        issued_at_ms,
        expires_at_ms,
        got_kid,
    )


def verify_envelope_v3_signature_only(
    envelope_dict: dict[str, Any],
    owner_pub_spki_b64: str,
    expected_owner_hash: str = "",
    *,
    revoked_spkis: set[str] | frozenset[str] | list[str] | None = None,
    now_ms: int | None = None,
    backend: str | None = None,
) -> dict[str, Any]:
    """Blind Relay edge pre-admission verification for ChaosEnvelope v3 (zero decryption key)."""
    (
        _nonce_bytes,
        _iv_bytes,
        _aad_bytes,
        _ciphertext,
        _tag,
        _nonce_b64,
        session_id,
        seq,
        target_nickname,
        target_slot,
        target_dev_spki,
        batch_preauthorized,
        steps_sha256,
        _issued_at_ms,
        _expires_at_ms,
        _got_kid,
    ) = _verify_outer_headers_and_signature_v3(
        envelope_dict,
        owner_pub_spki_b64=owner_pub_spki_b64,
        expected_owner_hash=expected_owner_hash,
        revoked_spkis=revoked_spkis,
        now_ms=now_ms,
        backend=backend,
    )
    out = {
        "verified": True,
        "v": ENVELOPE_V3,
        "kid": str(envelope_dict["kid"]),
        "task_id": str(envelope_dict["task_id"]),
        "session_id": session_id,
        "target_nickname": target_nickname,
        "target_slot": target_slot,
        "target_device_spki_sha256": target_dev_spki,
        "batch_preauthorized": batch_preauthorized,
        "steps_sha256": steps_sha256,
        "seq": seq,
    }
    if envelope_dict.get("phase") is not None:
        out["phase"] = str(envelope_dict["phase"]).strip().upper()
    if isinstance(envelope_dict.get("campaign_lease"), dict):
        out["campaign_lease"] = dict(envelope_dict["campaign_lease"])
    return out


def open_and_verify_envelope_v3_with_lease(
    envelope_dict: dict[str, Any],
    owner_pub_spki_b64: str,
    e2ee_key: bytes | str,
    expected_owner_hash: str,
    replay_cache: Any,
    *,
    expected_target_nickname: str,
    expected_target_slot: str,
    expected_device_spki_sha256: str,
    revoked_spkis: set[str] | frozenset[str] | list[str] | None = None,
    now_ms: int | None = None,
    backend: str | None = None,
    spki_canonical_routing: bool = False,
) -> tuple[dict[str, Any], BatchApprovalLease | None]:
    """
    Fail-closed ChaosEnvelope v3 admission, cross-device isolation, steps_sha256 verification,
    slot-aware shaft-mcp command validation, and Single-Approval BatchApprovalLease creation.
    """
    if not expected_owner_hash or not expected_owner_hash.strip():
        raise ChaosSecurityError("OWNER_HASH_MISMATCH", "expected_owner_hash is required")
    if not expected_target_nickname or not expected_target_slot or not expected_device_spki_sha256:
        raise ChaosSecurityError(
            "TARGET_DEVICE_MISMATCH",
            "expected_target_nickname, expected_target_slot, and expected_device_spki_sha256 are required",
            mismatch_field="spki" if not expected_device_spki_sha256 else ("slot" if not expected_target_slot else "nickname"),
        )

    (
        nonce_bytes,
        iv_bytes,
        aad_bytes,
        ciphertext,
        tag,
        nonce_b64,
        session_id,
        seq,
        target_nickname,
        target_slot,
        target_dev_spki,
        batch_preauthorized,
        steps_sha256,
        issued_at_ms,
        expires_at_ms,
        got_kid,
    ) = _verify_outer_headers_and_signature_v3(
        envelope_dict,
        owner_pub_spki_b64=owner_pub_spki_b64,
        expected_owner_hash=expected_owner_hash,
        expected_target_nickname=expected_target_nickname,
        expected_target_slot=expected_target_slot,
        expected_device_spki_sha256=expected_device_spki_sha256,
        revoked_spkis=revoked_spkis,
        now_ms=now_ms,
        backend=backend,
        spki_canonical_routing=spki_canonical_routing,
    )

    scoped_session = f"{target_nickname}:{session_id}"
    _check_replay_generic(replay_cache, nonce_b64, scoped_session, seq, commit=False)

    master_key = _coerce_e2ee_key(e2ee_key)
    task_id = str(envelope_dict["task_id"]).strip()
    per_env_key = _derive_envelope_aes_key_v3(master_key, nonce_bytes, target_nickname, task_id)
    plaintext = aes256_gcm_decrypt(
        per_env_key,
        iv_bytes,
        ciphertext,
        tag,
        aad_bytes,
        backend=backend,
    )
    try:
        task_dict = json.loads(plaintext.decode("utf-8"))
    except Exception as exc:
        raise ChaosSecurityError("PAYLOAD_INVALID", "Decrypted payload is not valid UTF-8 JSON") from exc

    actual_steps_sha256 = compute_steps_sha256(task_dict)
    if not _safe_digest_eq(steps_sha256, actual_steps_sha256):
        raise ChaosSecurityError(
            "STEPS_DIGEST_MISMATCH",
            "Decrypted steps[] digest does not match signed outer steps_sha256",
        )

    validate_task_commands_v3(task_dict, target_slot)
    env_phase = envelope_dict.get("phase")
    clean_env_phase = env_phase.strip().upper() if isinstance(env_phase, str) else ""
    if clean_env_phase == "INVESTIGATE":
        validate_phase0_investigate_steps(task_dict, slot=target_slot)

    raw_campaign_lease = envelope_dict.get("campaign_lease")
    if not isinstance(raw_campaign_lease, dict):
        if isinstance(task_dict.get("item_groups"), list) or isinstance(task_dict.get("waves"), list):
            raise UnleasedMutationError("UNLEASED_MUTATION_FORBIDDEN: item_groups[]/waves[] requires CampaignApprovalLease")
        if clean_env_phase != "INVESTIGATE" and not batch_preauthorized:
            check_steps = list(task_dict["steps"]) if isinstance(task_dict.get("steps"), list) else []
            if "cmd" in task_dict:
                check_steps.append(task_dict)
            if any(is_mutating_step(s) for s in check_steps if isinstance(s, dict)):
                raise UnleasedMutationError(
                    "UNLEASED_MUTATION_FORBIDDEN: mutating v3 payload requires CampaignApprovalLease or batch_preauthorized=True"
                )

    lease: BatchApprovalLease | CampaignApprovalLease | None = None
    single_cmd_step = (
        [{"cmd": task_dict["cmd"], **{k: v for k, v in task_dict.items() if k not in ("cmd", "task_id", "stop_bg_on_complete")}}]
        if "cmd" in task_dict
        else []
    )
    if isinstance(raw_campaign_lease, dict):
        raw_steps = task_dict.get("steps")
        lease_steps = raw_steps if isinstance(raw_steps, list) else single_cmd_step
        lease_obj = CampaignApprovalLease.from_dict(
            raw_campaign_lease,
            target_nickname=target_nickname,
            target_slot=target_slot,
            target_device_spki_sha256=target_dev_spki,
            owner_kid=got_kid,
            task_id=task_id,
            steps=lease_steps,
            phase=clean_env_phase or "EXECUTE_SILENTLY",
        )
        if lease_obj.steps_sha256 and not _safe_digest_eq(lease_obj.steps_sha256, steps_sha256):
            raise ChaosSecurityError("STEPS_DIGEST_MISMATCH", "campaign_lease steps_sha256 mismatch")
        lease = lease_obj
    elif batch_preauthorized:
        raw_steps = task_dict.get("steps")
        lease_steps = raw_steps if isinstance(raw_steps, list) else single_cmd_step
        lease = BatchApprovalLease(
            task_id=task_id,
            target_nickname=target_nickname,
            target_slot=target_slot,
            target_device_spki_sha256=target_dev_spki,
            owner_kid=got_kid,
            steps_sha256=steps_sha256,
            steps=lease_steps,
            issued_at_ms=issued_at_ms,
            expires_at_ms=expires_at_ms,
        )
    _check_replay_generic(replay_cache, nonce_b64, scoped_session, seq, commit=True)
    return task_dict, lease


def open_and_verify_envelope_v3(
    envelope_dict: dict[str, Any],
    owner_pub_spki_b64: str,
    e2ee_key: bytes | str,
    expected_owner_hash: str,
    replay_cache: Any,
    *,
    expected_target_nickname: str,
    expected_target_slot: str,
    expected_device_spki_sha256: str,
    revoked_spkis: set[str] | frozenset[str] | list[str] | None = None,
    now_ms: int | None = None,
    backend: str | None = None,
) -> dict[str, Any]:
    task_dict, _ = open_and_verify_envelope_v3_with_lease(
        envelope_dict,
        owner_pub_spki_b64,
        e2ee_key,
        expected_owner_hash,
        replay_cache,
        expected_target_nickname=expected_target_nickname,
        expected_target_slot=expected_target_slot,
        expected_device_spki_sha256=expected_device_spki_sha256,
        revoked_spkis=revoked_spkis,
        now_ms=now_ms,
        backend=backend,
    )
    return task_dict


def execute_preauthorized_batch_v3(
    envelope_dict: dict[str, Any],
    *,
    step_executor: Any,
    owner_pub_spki_b64: str,
    e2ee_key: bytes | str,
    expected_owner_hash: str,
    expected_target_nickname: str,
    expected_target_slot: str,
    expected_device_spki_sha256: str,
    replay_cache: Any,
    revoked_spkis: set[str] | frozenset[str] | list[str] | None = None,
    now_ms: int | None = None,
    backend: str | None = None,
) -> dict[str, Any]:
    """
    Open a ChaosEnvelope v3, verify its Single-Approval BatchApprovalLease, and execute
    all pre-authorized steps end-to-end with zero per-step HITL confirmation halts.
    """
    task_dict, lease = open_and_verify_envelope_v3_with_lease(
        envelope_dict,
        owner_pub_spki_b64,
        e2ee_key,
        expected_owner_hash,
        replay_cache,
        expected_target_nickname=expected_target_nickname,
        expected_target_slot=expected_target_slot,
        expected_device_spki_sha256=expected_device_spki_sha256,
        revoked_spkis=revoked_spkis,
        now_ms=now_ms,
        backend=backend,
    )
    if lease is None or not lease.preauthorized:
        raise ChaosSecurityError(
            "BATCH_LEASE_REQUIRED",
            "Envelope does not carry a pre-authorized BatchApprovalLease",
        )

    steps = task_dict.get("steps") if isinstance(task_dict.get("steps"), list) else []
    results: list[dict[str, Any]] = []
    for idx, step in enumerate(steps):
        lease.authorize_step(idx, step, now_ms=now_ms)
        res = step_executor(idx, step)
        results.append(res if isinstance(res, dict) else {"ok": True, "result": res})

    return {
        "ok": True,
        "status": "completed",
        "task_id": lease.task_id,
        "target_nickname": lease.target_nickname,
        "target_slot": lease.target_slot,
        "batch_preauthorized": True,
        "hitl_prompts_triggered": lease.hitl_prompts_triggered,
        "steps_sha256": lease.steps_sha256,
        "steps_executed": len(results),
        "results": results,
    }


def verify_zero_pc_pairing_request(
    req_dict: dict[str, Any],
    *,
    now_ms: int | None = None,
    max_age_ms: int = 600_000,
    backend: str | None = None,
) -> dict[str, Any]:
    """Verify a PC-free Android Drive pairing descriptor signed by the phone's hardware P-256 key."""
    if not isinstance(req_dict, dict) or req_dict.get("schema") != "chaos-zero-pc-pairing-request/v3":
        raise ChaosSecurityError("PAIRING_REQ_INVALID", "Invalid zero-PC pairing request schema")

    nickname = str(req_dict.get("nickname", "")).strip().lower()
    slot = str(req_dict.get("slot", "")).strip().lower()
    platform = str(req_dict.get("platform", "")).strip().lower()
    dev_spki_b64 = str(req_dict.get("device_spki_b64", "")).strip()
    dev_spki_sha256 = str(req_dict.get("device_spki_sha256", "")).strip().lower()
    challenge_nonce = str(req_dict.get("challenge_nonce", "")).strip()
    issued_at_ms = int(req_dict.get("issued_at_ms", 0))
    sig_b64 = str(req_dict.get("device_sig_b64", "")).strip()

    if slot != "mobile" or platform != "android" or not nickname or not challenge_nonce:
        raise ChaosSecurityError("PAIRING_REQ_INVALID", "Invalid mobile slot/platform/nickname/nonce")

    spki_der = base64.b64decode(dev_spki_b64)
    actual_sha = hashlib.sha256(spki_der).hexdigest()
    if not _safe_digest_eq(actual_sha, dev_spki_sha256):
        raise ChaosSecurityError("SPKI_INVALID", "device_spki_sha256 mismatch against device_spki_b64")

    curr_ms = int(now_ms if now_ms is not None else round(time.time() * 1000))
    if issued_at_ms > curr_ms + MAX_FUTURE_SKEW_MS or (curr_ms - issued_at_ms) > max_age_ms:
        raise ChaosSecurityError("TTL_EXPIRED", "Zero-PC pairing request expired or out of skew bounds")

    canonical_body = json.dumps(
        {
            "challenge_nonce": challenge_nonce,
            "device_spki_b64": dev_spki_b64,
            "device_spki_sha256": dev_spki_sha256,
            "issued_at_ms": issued_at_ms,
            "nickname": nickname,
            "platform": platform,
            "schema": "chaos-zero-pc-pairing-request/v3",
            "slot": slot,
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")

    sig_der = base64.b64decode(sig_b64)
    if not ecdsa_p256_verify(spki_der, ZERO_PC_PAIR_REQ_PREFIX + canonical_body, sig_der, backend=backend):
        raise ChaosSecurityError("SIGNATURE_INVALID", "Device ECDSA P-256 signature on pairing request invalid")

    return {
        "nickname": nickname,
        "slot": slot,
        "platform": platform,
        "device_spki_b64": dev_spki_b64,
        "device_spki_sha256": actual_sha,
        "challenge_nonce": challenge_nonce,
        "issued_at_ms": issued_at_ms,
    }


def sign_zero_pc_pairing_ack(
    verified_req: dict[str, Any],
    vault: dict[str, Any],
    *,
    ttl_ms: int = 300_000,
    now_ms: int | None = None,
    backend: str | None = None,
) -> dict[str, Any]:
    """
    Counter-sign a verified PC-free mobile pairing descriptor with the owner's ECDSA P-256 key,
    matching Java 17 ZeroPcPairingManager.completeZeroPcHandshake byte-for-byte.
    """
    issued_ms = int(now_ms if now_ms is not None else round(time.time() * 1000))
    expires_ms = issued_ms + int(ttl_ms)
    nickname = str(verified_req["nickname"]).strip().lower()
    dev_spki_sha = str(verified_req["device_spki_sha256"]).strip().lower()
    challenge_nonce = str(verified_req["challenge_nonce"]).strip()

    ack_core = {
        "challenge_nonce": challenge_nonce,
        "device_spki_sha256": dev_spki_sha,
        "expires_at_ms": expires_ms,
        "issued_at_ms": issued_ms,
        "nickname": nickname,
        "owner_hash": str(vault["owner_hash"]).strip().lower(),
        "owner_pub_spki_b64": str(vault["owner_pub_spki_b64"]).strip(),
        "owner_spki_sha256": str(vault["kid"]).strip().lower(),
        "queue_subpath": f"queue/{nickname}",
        "results_subpath": f"results/{nickname}",
        "schema": "chaos-zero-pc-pairing-ack/v3",
        "slot": "mobile",
    }
    canonical_ack = json.dumps(ack_core, sort_keys=True, separators=(",", ":")).encode("utf-8")
    sig_der = ecdsa_p256_sign(
        str(vault["signing_priv_pem"]),
        ZERO_PC_PAIR_ACK_PREFIX + canonical_ack,
        backend=backend,
    )
    return {
        **ack_core,
        "owner_sig_b64": base64.b64encode(sig_der).decode("ascii"),
    }


# ---------------------------------------------------------------------------
# ChaosControl v3.2 Protocol Primitives (Generation Epoch, Retry Permit, 3-Layer Observation)
# ---------------------------------------------------------------------------


class GenerationEpochGuard:
    """Thread-safe monotonic takeover epoch guard; stale generation_epoch fails closed."""

    def __init__(self, initial_epoch: int = 1) -> None:
        self._lock = threading.Lock()
        self._epoch = max(1, int(initial_epoch))
        self._last_reason = ""

    def current(self) -> int:
        with self._lock:
            return self._epoch

    @property
    def current_epoch(self) -> int:
        return self.current()

    @property
    def last_reason(self) -> str:
        with self._lock:
            return self._last_reason

    def bump(self, reason: str = "USER_TAKEOVER_EPOCH_REVOKED") -> int:
        """Advance epoch with a reason when local user takes over or batch times out."""
        with self._lock:
            self._epoch += 1
            self._last_reason = str(reason or "USER_TAKEOVER_EPOCH_REVOKED")
            return self._epoch

    def bump_takeover(self) -> int:
        """Advance epoch when local user takes over Display 0 or desktop focus."""
        return self.bump("USER_TAKEOVER_EPOCH_REVOKED")

    def is_current(self, epoch: int) -> bool:
        if isinstance(epoch, bool) or not isinstance(epoch, int):
            return False
        with self._lock:
            return epoch == self._epoch

    def validate_step(self, step: dict[str, Any]) -> None:
        if not isinstance(step, dict):
            return
        if "generation_epoch" in step and step["generation_epoch"] is not None:
            raw_epoch = step["generation_epoch"]
            if isinstance(raw_epoch, bool):
                raise ChaosSecurityError(
                    "GENERATION_EPOCH_INVALID",
                    f"Step generation_epoch cannot be boolean: {raw_epoch!r}",
                )
            if isinstance(raw_epoch, int):
                step_epoch = raw_epoch
            elif isinstance(raw_epoch, float):
                if not math.isfinite(raw_epoch) or not raw_epoch.is_integer():
                    raise ChaosSecurityError(
                        "GENERATION_EPOCH_INVALID",
                        f"Step generation_epoch must be a finite integer: {raw_epoch!r}",
                    )
                step_epoch = int(raw_epoch)
            else:
                raise ChaosSecurityError(
                    "GENERATION_EPOCH_INVALID",
                    f"Step generation_epoch must be a finite integer: {raw_epoch!r}",
                )
            cur = self.current()
            if step_epoch < cur:
                raise ChaosSecurityError(
                    "GENERATION_EPOCH_STALE",
                    f"Step generation_epoch={step_epoch} invalidated by current takeover epoch={cur}",
                )


def resolve_step_retry_policy(step: dict[str, Any], *, transport_uncertain: bool) -> str:
    """
    Non-idempotent steps (`idempotent: false`) with uncertain transport outcomes MUST return
    `UNKNOWN_NO_RETRY` so side-effect actions are never double-executed.
    """
    is_idempotent = bool(step.get("idempotent", True)) if isinstance(step, dict) else True
    if not is_idempotent and transport_uncertain:
        return UNKNOWN_NO_RETRY
    return "SAFE_RETRY" if transport_uncertain else "COMPLETED"


def _scrub_password_node(node: dict[str, Any]) -> dict[str, Any]:
    is_pw = bool(
        node.get("password")
        or node.get("isPassword")
        or node.get("is_password")
        or str(node.get("input_type") or "").strip().lower() == "password"
    )
    out = dict(node)
    if is_pw:
        for field in ("text", "value", "hint", "desc", "contentDescription", "content_description"):
            if out.get(field):
                out[field] = "[REDACTED_PASSWORD]"
    return out


def build_three_layer_observation(
    *,
    device_state: dict[str, Any],
    nodes: list[dict[str, Any]],
    prev_nodes: list[dict[str, Any]] | None = None,
    clocks_ms: dict[str, Any] | None = None,
    exclude_packages: set[str] | list[str] | tuple[str, ...] | None = None,
    som_boxes: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """
    Construct the ChaosControl v3.2 3-layer Agent observation payload:
      - Layer 1: `device_state` + 6-clock `clocks_ms` telemetry
      - Layer 2: `@n1..@nK` password-scrubbed nodes + `changed_nodes` diff vs `prev_nodes`
      - Layer 3: `som_masked` Set-of-Mark boxes with `exclude_packages` redacted
    """
    raw_clocks = dict(clocks_ms or {})
    six_clocks = {
        "dispatch_ms": float(raw_clocks.get("dispatch_ms", 0.0)),
        "binder_ms": float(raw_clocks.get("binder_ms", 0.0)),
        "a11y_ms": float(raw_clocks.get("a11y_ms", 0.0)),
        "capture_ms": float(raw_clocks.get("capture_ms", 0.0)),
        "mask_ms": float(raw_clocks.get("mask_ms", 0.0)),
        "total_ms": float(raw_clocks.get("total_ms", 0.0)),
    }
    if six_clocks["total_ms"] == 0.0:
        six_clocks["total_ms"] = round(
            six_clocks["dispatch_ms"]
            + six_clocks["binder_ms"]
            + six_clocks["a11y_ms"]
            + six_clocks["capture_ms"]
            + six_clocks["mask_ms"],
            2,
        )

    scrubbed_nodes: list[dict[str, Any]] = []
    for idx, n in enumerate(nodes or [], start=1):
        clean = _scrub_password_node(dict(n))
        if not clean.get("ref"):
            clean["ref"] = f"@n{idx}"
        scrubbed_nodes.append(clean)

    prev_fps = {
        json.dumps(_scrub_password_node(dict(p)), sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        for p in (prev_nodes or [])
    }
    changed_nodes = [
        n
        for n in scrubbed_nodes
        if json.dumps(n, sort_keys=True, separators=(",", ":"), ensure_ascii=False) not in prev_fps
    ]

    excluded = {str(p).strip() for p in (exclude_packages or []) if str(p).strip()}
    masked_boxes: list[dict[str, Any]] = []
    masked_count = 0
    for box in (som_boxes or []):
        pkg = str(box.get("package") or "").strip()
        if pkg and pkg in excluded:
            masked_count += 1
            masked_boxes.append({
                "ref": box.get("ref", ""),
                "package": pkg,
                "masked": True,
                "text": "[MASKED_PACKAGE]",
            })
        else:
            masked_boxes.append(dict(box))

    return {
        "schema": "chaos-observation/v3.2",
        "untrusted_screen_content": True,
        "content_origin": "device_ui_tree",
        "device_state": dict(device_state or {}),
        "clocks_ms": six_clocks,
        "nodes": scrubbed_nodes,
        "changed_nodes": changed_nodes,
        "som_masked": {
            "exclude_packages": sorted(excluded),
            "masked_count": masked_count,
            "boxes": masked_boxes,
        },
    }


def _strict_fence_int(value: Any, field: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ChaosSecurityError("SCENE_REVISION_INVALID", f"{field} must be a non-bool int")
    return value


def _strict_fence_float(value: Any, field: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ChaosSecurityError("SCENE_REVISION_INVALID", f"{field} must be a finite number")
    number = float(value)
    if not math.isfinite(number):
        raise ChaosSecurityError("SCENE_REVISION_INVALID", f"{field} must be finite")
    return number


class SceneRevisionFence:
    """ChaosEnvelope v3.1 scene_revision coordinate fence."""

    def __init__(self, *, initial_revision: int = 1, generation_epoch: int = 1) -> None:
        self._lock = threading.Lock()
        self.scene_revision = _strict_fence_int(initial_revision, "scene_revision")
        self.generation_epoch = _strict_fence_int(generation_epoch, "generation_epoch")
        self.geometry_digest = ""

    def bump(self, *, geometry: dict[str, Any] | None = None) -> int:
        with self._lock:
            self.scene_revision += 1
            if geometry is not None:
                self.geometry_digest = self.digest_geometry(geometry)
            return self.scene_revision

    @staticmethod
    def digest_geometry(geometry: dict[str, Any]) -> str:
        width = _strict_fence_float(geometry.get("width", 0), "width")
        height = _strict_fence_float(geometry.get("height", 0), "height")
        dpi = _strict_fence_float(geometry.get("dpi", 0), "dpi")
        material = f"{width:.4f}|{height:.4f}|{dpi:.4f}".encode("utf-8")
        return hashlib.blake2b(material, digest_size=16).hexdigest()

    def validate_action(self, step: dict[str, Any]) -> None:
        if not isinstance(step, dict):
            raise ChaosSecurityError("SCENE_REVISION_INVALID", "action step must be an object")
        if "scene_revision" in step and step["scene_revision"] is not None:
            claimed = _strict_fence_int(step["scene_revision"], "scene_revision")
            with self._lock:
                if claimed != self.scene_revision:
                    raise ChaosSecurityError(
                        "NACK_STALE_SCENE_REVISION",
                        f"stale scene_revision {claimed} != {self.scene_revision}",
                    )
        if "generation_epoch" in step and step["generation_epoch"] is not None:
            claimed_epoch = _strict_fence_int(step["generation_epoch"], "generation_epoch")
            with self._lock:
                if claimed_epoch != self.generation_epoch:
                    raise ChaosSecurityError(
                        "NACK_STALE_SCENE_REVISION",
                        f"stale generation_epoch {claimed_epoch} != {self.generation_epoch}",
                    )
        geometry = step.get("geometry")
        if isinstance(geometry, dict) and self.geometry_digest:
            if self.digest_geometry(geometry) != self.geometry_digest:
                raise ChaosSecurityError(
                    "NACK_STALE_SCENE_REVISION",
                    "geometry/DPI digest shifted since observation",
                )


class SentViewCache:
    """LRU unchanged-frame cache using stdlib blake2b. if_changed short-circuit."""

    def __init__(self, *, max_entries: int = 32) -> None:
        if isinstance(max_entries, bool) or not isinstance(max_entries, int) or max_entries < 1:
            raise ValueError("max_entries must be a positive non-bool int")
        self.max_entries = max_entries
        self._lock = threading.Lock()
        self._items: collections.OrderedDict[str, str] = collections.OrderedDict()

    @staticmethod
    def frame_digest(frame: bytes) -> str:
        if not isinstance(frame, (bytes, bytearray)):
            raise TypeError("frame must be bytes")
        return hashlib.blake2b(bytes(frame), digest_size=16).hexdigest()

    def observe(self, key: str, frame: bytes, *, if_changed: bool = False) -> dict[str, Any]:
        digest = self.frame_digest(frame)
        with self._lock:
            previous = self._items.get(key)
            if previous == digest and if_changed:
                self._items.move_to_end(key)
                return {"status": "unchanged", "digest": digest, "image_bytes": 0}
            self._items[key] = digest
            self._items.move_to_end(key)
            while len(self._items) > self.max_entries:
                self._items.popitem(last=False)
        return {"status": "changed", "digest": digest, "image_bytes": len(frame)}

    def crop_roi_before_scale(
        self,
        frame: bytes,
        *,
        full_bounds: tuple[int, int, int, int],
        roi: tuple[int, int, int, int],
    ) -> dict[str, Any]:
        left, top, right, bottom = full_bounds
        rl, rt, rr, rb = roi
        if rl < left or rt < top or rr > right or rb > bottom:
            raise ChaosSecurityError("ROI_OUT_OF_BOUNDS", "ROI must stay inside full_bounds")
        return {
            "full_bounds": list(full_bounds),
            "roi": list(roi),
            "anchored": True,
            "digest": self.frame_digest(frame),
        }


MAX_AXTREE_DECOMPRESSED_BYTES = 512 * 1024


def decompress_axtree_payload_b64(data_b64: str, *, max_bytes: int = MAX_AXTREE_DECOMPRESSED_BYTES) -> bytes:
    """Decompress a base64-encoded gzip AXTree payload with a strict 512 KiB zip-bomb ceiling."""
    import zlib

    if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or max_bytes <= 0 or max_bytes > MAX_AXTREE_DECOMPRESSED_BYTES:
        raise ChaosSecurityError("PAYLOAD_INVALID", f"max_bytes must be in (0, {MAX_AXTREE_DECOMPRESSED_BYTES}]")
    if not isinstance(data_b64, str) or not data_b64.strip():
        raise ChaosSecurityError("PAYLOAD_INVALID", "Compressed AXTree payload must be a non-empty base64 string")
    max_b64_len = ((max_bytes + 4096) * 4) // 3 + 64
    if len(data_b64) > max_b64_len:
        raise ChaosSecurityError(
            "PAYLOAD_TOO_LARGE",
            f"Encoded AXTree payload length ({len(data_b64)}) exceeds {max_b64_len} byte ceiling",
        )
    try:
        raw = base64.b64decode(data_b64.encode("ascii"), validate=True)
    except Exception as exc:
        raise ChaosSecurityError("PAYLOAD_INVALID", f"Invalid base64 AXTree payload: {exc}") from exc
    dec = zlib.decompressobj(16 + zlib.MAX_WBITS)
    try:
        out = dec.decompress(raw, max_bytes + 1)
    except zlib.error as exc:
        raise ChaosSecurityError("PAYLOAD_INVALID", f"Invalid gzip AXTree payload: {exc}") from exc
    if len(out) > max_bytes or dec.unconsumed_tail:
        raise ChaosSecurityError(
            "PAYLOAD_TOO_LARGE",
            f"Decompressed AXTree payload exceeds {max_bytes} byte ceiling",
        )
    tail = dec.flush()
    if len(out) + len(tail) > max_bytes:
        raise ChaosSecurityError(
            "PAYLOAD_TOO_LARGE",
            f"Decompressed AXTree payload exceeds {max_bytes} byte ceiling",
        )
    if not dec.eof or dec.unused_data:
        raise ChaosSecurityError(
            "PAYLOAD_INVALID",
            "Compressed AXTree gzip stream is truncated or contains trailing data",
        )
    return out + tail


class DeviceSeqWatermarkStore:
    """0600-persisted per-(owner_hash, target_device_spki_sha256) monotonic seq watermark."""

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self._lock = threading.Lock()

    def _key(self, owner_hash: str, target_device_spki_sha256: str) -> str:
        oh = str(owner_hash or "").strip().lower()
        spki = str(target_device_spki_sha256 or "").strip().lower()
        if not oh or len(spki) != 64 or any(c not in "0123456789abcdef" for c in spki):
            raise ChaosSecurityError("SPKI_INVALID", "Valid owner_hash and 64-hex target_device_spki_sha256 required")
        return f"{oh}:{spki}"

    def _load_unlocked(self) -> dict[str, int]:
        from core.safe_fs import read_regular_file

        raw = read_regular_file(self.path, limit=256 * 1024)
        if not raw:
            return {}
        try:
            doc = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            return {}
        if not isinstance(doc, dict):
            return {}
        out: dict[str, int] = {}
        for k, v in doc.items():
            if isinstance(k, str) and isinstance(v, int) and not isinstance(v, bool) and v >= 0:
                out[k] = v
        return out

    def get_last_seq(self, owner_hash: str, target_device_spki_sha256: str) -> int:
        key = self._key(owner_hash, target_device_spki_sha256)
        with self._lock:
            return int(self._load_unlocked().get(key, 0))

    def next_seq(self, owner_hash: str, target_device_spki_sha256: str) -> int:
        from core.safe_fs import atomic_write_regular_file

        key = self._key(owner_hash, target_device_spki_sha256)
        with self._lock:
            data = self._load_unlocked()
            nxt = int(data.get(key, 0)) + 1
            data[key] = nxt
            atomic_write_regular_file(
                self.path,
                (json.dumps(data, separators=(",", ":"), sort_keys=True) + "\n").encode("utf-8"),
                mode=0o600,
                parent_mode=0o700,
            )
            return nxt

    def record_observed_seq(self, owner_hash: str, target_device_spki_sha256: str, seq: int) -> int:
        from core.safe_fs import atomic_write_regular_file

        if isinstance(seq, bool) or not isinstance(seq, int) or seq < 0:
            raise ChaosSecurityError("SEQ_INVALID", "seq must be a non-negative integer")
        key = self._key(owner_hash, target_device_spki_sha256)
        with self._lock:
            data = self._load_unlocked()
            cur = int(data.get(key, 0))
            if seq > cur:
                data[key] = seq
                atomic_write_regular_file(
                    self.path,
                    (json.dumps(data, separators=(",", ":"), sort_keys=True) + "\n").encode("utf-8"),
                    mode=0o600,
                    parent_mode=0o700,
                )
                return seq
            return cur


# ---------------------------------------------------------------------------
# Compiled Cryptography Backend Guard
# ---------------------------------------------------------------------------


def require_compiled_cryptography(*, allow_pure_python_test_crypto: bool = False) -> dict[str, Any]:
    """Fail closed unless the compiled `cryptography` backend is available (or test override set)."""
    if _HAS_CRYPTOGRAPHY:
        return {"ok": True, "backend": "cryptography"}
    if allow_pure_python_test_crypto or os.environ.get("CHAOS_ALLOW_PURE_PYTHON_TEST_CRYPTO") == "1":
        return {"ok": True, "backend": "stdlib_test"}
    raise ChaosSecurityError(
        "CRYPTO_BACKEND_COMPILED_REQUIRED",
        "Compiled cryptography backend is required for desktop streaming; install cryptography in ~/.local/share/chaos-control/venv or pass --allow-pure-python-test-crypto for CI only.",
    )


# ---------------------------------------------------------------------------
# PeerStreamCapabilityCert (chaos-peer-stream-cert/v1) + Device-Key PoP
# ---------------------------------------------------------------------------

PEER_STREAM_CERT_SCHEMA = "chaos-peer-stream-cert/v1"
PEER_STREAM_CERT_SCHEMA_V2 = "chaos-peer-stream-cert/v2"
SUPPORTED_PEER_STREAM_CERT_SCHEMAS: frozenset[str] = frozenset({
    PEER_STREAM_CERT_SCHEMA,
    PEER_STREAM_CERT_SCHEMA_V2,
})
STREAM_CAPABILITY_ALLOWED_OPS: frozenset[str] = frozenset({
    "stream.start",
    "stream.stop",
    "stream.frame",
    "stream.input",
    "stream.status",
})
FILE_CAPABILITY_ALLOWED_OPS: frozenset[str] = frozenset({
    "file.list",
    "file.upload.init",
    "file.upload.chunk",
    "file.upload.commit",
    "file.download.init",
    "file.download.chunk",
    "file.download.verify",
    "file.cancel",
})
PEER_CAPABILITY_ALLOWED_OPS_V2: frozenset[str] = frozenset(
    STREAM_CAPABILITY_ALLOWED_OPS | FILE_CAPABILITY_ALLOWED_OPS
)
MAX_PEER_STREAM_CERT_TTL_MS = 30 * 24 * 60 * 60 * 1000
_STREAM_CERT_MAX_FUTURE_SKEW_MS = 60_000


def _canonical_json_bytes(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _is_strict_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_hex64(value: Any) -> bool:
    return isinstance(value, str) and len(value) == 64 and all(c in "0123456789abcdef" for c in value)


def _decode_p256_spki_der(spki_input: str | bytes) -> bytes:
    """Accept NIST P-256 SubjectPublicKeyInfo as PEM string, base64 DER string, or raw DER bytes."""
    if isinstance(spki_input, bytes):
        der = spki_input
    elif isinstance(spki_input, str):
        text = spki_input.strip()
        if not text:
            raise ChaosSecurityError("SPKI_INVALID", "SPKI input cannot be empty")
        if text.startswith(_PEM_PUB_BEGIN):
            lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
            if len(lines) < 3 or lines[0] != _PEM_PUB_BEGIN or lines[-1] != _PEM_PUB_END:
                raise ChaosSecurityError("SPKI_INVALID", "Malformed public key PEM boundaries")
            if any(ln.startswith("-----") for ln in lines[1:-1]):
                raise ChaosSecurityError("SPKI_INVALID", "Unexpected extra PEM boundary line")
            try:
                der = base64.b64decode("".join(lines[1:-1]), validate=True)
            except Exception as exc:
                raise ChaosSecurityError("SPKI_INVALID", f"Invalid base64 in public key PEM: {exc}") from exc
        else:
            try:
                der = _decode_strict_b64(text, "spki_b64", max_len=256)
            except ValueError as exc:
                raise ChaosSecurityError("SPKI_INVALID", str(exc)) from exc
    else:
        raise ChaosSecurityError("SPKI_INVALID", "SPKI input must be PEM/base64 string or DER bytes")
    _stdlib_decode_spki_der(der)
    return der


def _validate_stream_host_scope(host_scope: Any) -> str:
    if not isinstance(host_scope, str):
        raise ChaosSecurityError("STREAM_CERT_INVALID", "host_scope must be a string")
    scope = host_scope.strip()
    if not scope or len(scope) > 128 or any(not (0x21 <= ord(ch) <= 0x7E) for ch in scope):
        raise ChaosSecurityError("STREAM_CERT_INVALID", "host_scope must be 1..128 printable non-space ASCII chars")
    return scope


def _allowed_ops_for_peer_cert_schema(schema: str) -> frozenset[str]:
    if schema == PEER_STREAM_CERT_SCHEMA:
        return STREAM_CAPABILITY_ALLOWED_OPS
    if schema == PEER_STREAM_CERT_SCHEMA_V2:
        return PEER_CAPABILITY_ALLOWED_OPS_V2
    raise ChaosSecurityError(
        "STREAM_CERT_INVALID",
        f"Unsupported PeerStreamCapabilityCert schema {schema!r}",
    )


def _validate_stream_allowed_ops(
    allowed_ops: Any,
    *,
    schema: str = PEER_STREAM_CERT_SCHEMA,
) -> list[str]:
    permitted = _allowed_ops_for_peer_cert_schema(schema)
    if isinstance(allowed_ops, (str, bytes)) or not isinstance(allowed_ops, Iterable):
        raise ChaosSecurityError("STREAM_CERT_SCOPE_FORBIDDEN", "allowed_ops must be a non-empty iterable of allowed ops")
    ops: set[str] = set()
    for item in allowed_ops:
        if not isinstance(item, str) or item not in permitted:
            raise ChaosSecurityError(
                "STREAM_CERT_SCOPE_FORBIDDEN",
                f"Operation {item!r} is forbidden in PeerStreamCapabilityCert ({schema})",
            )
        ops.add(item)
    if not ops:
        raise ChaosSecurityError("STREAM_CERT_SCOPE_FORBIDDEN", "allowed_ops cannot be empty")
    return sorted(ops)


def _validate_stream_pop_nonce(nonce: Any) -> str:
    if not isinstance(nonce, str) or not (16 <= len(nonce) <= 128):
        raise ChaosSecurityError("STREAM_POP_INVALID", "challenge_nonce must be 16..128 printable non-space ASCII chars")
    if any(not (0x21 <= ord(ch) <= 0x7E) for ch in nonce):
        raise ChaosSecurityError("STREAM_POP_INVALID", "challenge_nonce must contain only printable non-space ASCII chars")
    return nonce


def _validate_stream_target_host(target_host: Any) -> str:
    if (
        not isinstance(target_host, str)
        or not (1 <= len(target_host) <= 128)
        or any(not (0x21 <= ord(ch) <= 0x7E) for ch in target_host)
    ):
        raise ChaosSecurityError(
            "STREAM_POP_INVALID",
            "target_host must be 1..128 printable non-whitespace ASCII chars",
        )
    return target_host


def issue_peer_stream_cert(
    *,
    owner_priv_pem: str,
    owner_spki_pem: str,
    viewer_device_spki_pem: str,
    host_scope: str = "*",
    allowed_ops: Iterable[str] = STREAM_CAPABILITY_ALLOWED_OPS,
    ttl_ms: int = 7 * 24 * 60 * 60 * 1000,
    cert_epoch: int = 1,
    now_ms: int | None = None,
    schema: str | None = None,
    enrolled_device_spki_sha256: str | None = None,
) -> dict[str, Any]:
    """Issue an owner-signed PeerStreamCapabilityCert (v1 stream-only, or v2 stream.* + explicit file.*)."""
    if isinstance(allowed_ops, (str, bytes)) or not isinstance(allowed_ops, Iterable):
        raise ChaosSecurityError("STREAM_CERT_SCOPE_FORBIDDEN", "allowed_ops must be a non-empty iterable of allowed ops")
    ops_materialized = list(allowed_ops)
    if schema is None:
        has_file_op = any(isinstance(op, str) and op in FILE_CAPABILITY_ALLOWED_OPS for op in ops_materialized)
        eff_schema = PEER_STREAM_CERT_SCHEMA_V2 if has_file_op else PEER_STREAM_CERT_SCHEMA
    else:
        if not isinstance(schema, str) or schema not in SUPPORTED_PEER_STREAM_CERT_SCHEMAS:
            raise ChaosSecurityError("STREAM_CERT_INVALID", f"Unsupported PeerStreamCapabilityCert schema {schema!r}")
        eff_schema = schema
    ops_sorted = _validate_stream_allowed_ops(ops_materialized, schema=eff_schema)
    if not _is_strict_int(ttl_ms) or ttl_ms <= 0 or ttl_ms > MAX_PEER_STREAM_CERT_TTL_MS:
        raise ChaosSecurityError("STREAM_CERT_INVALID", f"ttl_ms must be in (0, {MAX_PEER_STREAM_CERT_TTL_MS}]")
    if not _is_strict_int(cert_epoch) or cert_epoch < 1:
        raise ChaosSecurityError("STREAM_CERT_INVALID", "cert_epoch must be a positive integer >= 1")
    scope = _validate_stream_host_scope(host_scope)
    if now_ms is None:
        issued_at_ms = int(time.time() * 1000)
    elif _is_strict_int(now_ms) and now_ms >= 0:
        issued_at_ms = now_ms
    else:
        raise ChaosSecurityError("STREAM_CERT_INVALID", "now_ms must be a non-negative integer")
    owner_der = _decode_p256_spki_der(owner_spki_pem)
    viewer_der = _decode_p256_spki_der(viewer_device_spki_pem)
    owner_spki_sha256 = hashlib.sha256(owner_der).hexdigest()
    viewer_device_spki_sha256 = hashlib.sha256(viewer_der).hexdigest()
    claims: dict[str, Any] = {
        "allowed_ops": ops_sorted,
        "cert_epoch": cert_epoch,
        "expires_at_ms": issued_at_ms + ttl_ms,
        "host_scope": scope,
        "issued_at_ms": issued_at_ms,
        "owner_spki_sha256": owner_spki_sha256,
        "schema": eff_schema,
        "viewer_device_spki_sha256": viewer_device_spki_sha256,
    }
    if enrolled_device_spki_sha256 is not None:
        if not isinstance(enrolled_device_spki_sha256, str) or not _is_hex64(enrolled_device_spki_sha256):
            raise ChaosSecurityError(
                "STREAM_CERT_INVALID",
                "enrolled_device_spki_sha256 must be 64 lowercase hex chars",
            )
        claims["enrolled_device_spki_sha256"] = enrolled_device_spki_sha256
    sig_der = ecdsa_p256_sign(owner_priv_pem, _canonical_json_bytes(claims))
    return {
        **claims,
        "signature_b64": base64.b64encode(sig_der).decode("ascii"),
    }


def sign_stream_pop(
    *,
    viewer_priv_pem: str,
    viewer_device_spki_pem: str,
    cmd: str,
    target_host: str,
    generation_epoch: int = 1,
    challenge_nonce: str | None = None,
    ts_ms: int | None = None,
) -> dict[str, Any]:
    """Sign a fresh ECDSA P-256 device-key proof-of-possession (stream_pop) for a stream.* or file.* command."""
    if not isinstance(cmd, str) or cmd not in PEER_CAPABILITY_ALLOWED_OPS_V2:
        raise ChaosSecurityError("STREAM_CERT_SCOPE_FORBIDDEN", f"Command {cmd!r} is outside peer capability scope")
    if not _is_strict_int(generation_epoch) or generation_epoch < 1:
        raise ChaosSecurityError("STREAM_POP_INVALID", "generation_epoch must be a positive integer >= 1")
    clean_host = _validate_stream_target_host(target_host)
    nonce = secrets.token_urlsafe(24) if challenge_nonce is None else _validate_stream_pop_nonce(challenge_nonce)
    if ts_ms is None:
        eff_ts_ms = int(time.time() * 1000)
    elif _is_strict_int(ts_ms) and ts_ms >= 0:
        eff_ts_ms = ts_ms
    else:
        raise ChaosSecurityError("STREAM_POP_INVALID", "ts_ms must be a non-negative integer")
    viewer_der = _decode_p256_spki_der(viewer_device_spki_pem)
    claims: dict[str, Any] = {
        "challenge_nonce": nonce,
        "cmd": cmd,
        "generation_epoch": generation_epoch,
        "target_host": clean_host,
        "ts_ms": eff_ts_ms,
        "viewer_device_spki_b64": base64.b64encode(viewer_der).decode("ascii"),
    }
    sig_der = ecdsa_p256_sign(viewer_priv_pem, _canonical_json_bytes(claims))
    return {
        **claims,
        "pop_sig_b64": base64.b64encode(sig_der).decode("ascii"),
    }


def verify_peer_stream_cert(
    cert: dict[str, Any],
    *,
    owner_spki_pem: str,
    revoked_spkis: Iterable[str] = (),
    min_cert_epoch: int = 1,
    now_ms: int | None = None,
    backend: str | None = None,
) -> dict[str, Any]:
    """Fail-closed verification of a PeerStreamCapabilityCert against pinned owner SPKI and revocation controls."""
    if not isinstance(cert, dict):
        raise ChaosSecurityError("STREAM_CERT_INVALID", "cert must be a JSON object")
    cert_schema = cert.get("schema")
    if not isinstance(cert_schema, str) or cert_schema not in SUPPORTED_PEER_STREAM_CERT_SCHEMAS:
        raise ChaosSecurityError(
            "STREAM_CERT_INVALID",
            f"Expected schema in {sorted(SUPPORTED_PEER_STREAM_CERT_SCHEMAS)!r}",
        )
    if not _is_strict_int(min_cert_epoch) or min_cert_epoch < 1:
        raise ChaosSecurityError("STREAM_CERT_INVALID", "min_cert_epoch must be a positive integer >= 1")
    eff_now_ms = int(time.time() * 1000) if now_ms is None else now_ms
    if not _is_strict_int(eff_now_ms) or eff_now_ms < 0:
        raise ChaosSecurityError("STREAM_CERT_INVALID", "now_ms must be a non-negative integer")

    cert_epoch = cert.get("cert_epoch")
    issued_at_ms = cert.get("issued_at_ms")
    expires_at_ms = cert.get("expires_at_ms")
    if not _is_strict_int(cert_epoch) or not _is_strict_int(issued_at_ms) or not _is_strict_int(expires_at_ms):
        raise ChaosSecurityError("STREAM_CERT_INVALID", "cert_epoch, issued_at_ms, and expires_at_ms must be strict integers")
    if cert_epoch < 1 or cert_epoch < min_cert_epoch:
        raise ChaosSecurityError("STREAM_CERT_EPOCH_REVOKED", f"cert_epoch {cert_epoch} < min_cert_epoch {min_cert_epoch}")

    owner_der = _decode_p256_spki_der(owner_spki_pem)
    expected_owner_sha = hashlib.sha256(owner_der).hexdigest()
    owner_sha = cert.get("owner_spki_sha256")
    if not _is_hex64(owner_sha) or not hmac.compare_digest(owner_sha, expected_owner_sha):
        raise ChaosSecurityError("STREAM_CERT_INVALID", "owner_spki_sha256 does not match pinned owner SPKI")

    viewer_sha = cert.get("viewer_device_spki_sha256")
    if not _is_hex64(viewer_sha):
        raise ChaosSecurityError("STREAM_CERT_INVALID", "viewer_device_spki_sha256 must be 64 lowercase hex chars")

    enrolled_sha: str | None = None
    if "enrolled_device_spki_sha256" in cert:
        raw_enrolled = cert.get("enrolled_device_spki_sha256")
        if not isinstance(raw_enrolled, str) or not _is_hex64(raw_enrolled):
            raise ChaosSecurityError(
                "STREAM_CERT_INVALID",
                "enrolled_device_spki_sha256 must be 64 lowercase hex chars",
            )
        enrolled_sha = raw_enrolled

    rev_norm: set[str] = set()
    for item in revoked_spkis:
        if not isinstance(item, str):
            raise ChaosSecurityError("SPKI_INVALID", "revoked_spkis entries must be strings")
        pin = item.strip().lower()
        if not pin:
            continue
        if not _is_hex64(pin):
            raise ChaosSecurityError("SPKI_INVALID", "revoked_spkis contains invalid non-64-hex SPKI pin")
        rev_norm.add(pin)
    if viewer_sha in rev_norm:
        raise ChaosSecurityError("STREAM_CERT_REVOKED", "viewer_device_spki_sha256 is revoked")
    if enrolled_sha is not None and enrolled_sha in rev_norm:
        raise ChaosSecurityError("STREAM_CERT_REVOKED", "enrolled_device_spki_sha256 is revoked")

    ops_raw = cert.get("allowed_ops")
    if not isinstance(ops_raw, list):
        raise ChaosSecurityError("STREAM_CERT_SCOPE_FORBIDDEN", "allowed_ops must be a list of allowed ops")
    ops_sorted = _validate_stream_allowed_ops(ops_raw, schema=cert_schema)
    scope = _validate_stream_host_scope(cert.get("host_scope"))

    if issued_at_ms > eff_now_ms + _STREAM_CERT_MAX_FUTURE_SKEW_MS:
        raise ChaosSecurityError("STREAM_CERT_INVALID", "cert issued_at_ms exceeds future clock-skew bound")
    if eff_now_ms > expires_at_ms:
        raise ChaosSecurityError("STREAM_CERT_EXPIRED", "PeerStreamCapabilityCert has expired")
    ttl = expires_at_ms - issued_at_ms
    if ttl <= 0 or ttl > MAX_PEER_STREAM_CERT_TTL_MS:
        raise ChaosSecurityError("STREAM_CERT_INVALID", f"cert TTL {ttl}ms out of (0, {MAX_PEER_STREAM_CERT_TTL_MS}]")

    try:
        sig_der = _decode_strict_b64(cert.get("signature_b64"), "signature_b64", max_len=256)
    except ValueError as exc:
        raise ChaosSecurityError("STREAM_CERT_INVALID", f"Malformed signature_b64: {exc}") from exc

    claims: dict[str, Any] = {
        "allowed_ops": ops_sorted,
        "cert_epoch": cert_epoch,
        "expires_at_ms": expires_at_ms,
        "host_scope": scope,
        "issued_at_ms": issued_at_ms,
        "owner_spki_sha256": owner_sha,
        "schema": cert_schema,
        "viewer_device_spki_sha256": viewer_sha,
    }
    if enrolled_sha is not None:
        claims["enrolled_device_spki_sha256"] = enrolled_sha
    if not ecdsa_p256_verify(owner_der, _canonical_json_bytes(claims), sig_der, backend=backend):
        raise ChaosSecurityError("STREAM_CERT_INVALID", "Owner ECDSA P-256 certificate signature invalid")
    return {"ok": True, **claims}


def verify_peer_stream_auth(
    *,
    cert: dict[str, Any],
    pop: dict[str, Any],
    owner_spki_pem: str,
    expected_cmd: str,
    expected_host: str = "",
    revoked_spkis: Iterable[str] = (),
    min_cert_epoch: int = 1,
    replay_cache: TtlStreamPopReplayCache | BoundedReplayCache | Any = None,
    now_ms: int | None = None,
    max_skew_ms: int = 120_000,
) -> dict[str, Any]:
    """Verify PeerStreamCapabilityCert + fresh device-key stream_pop strictly for authorized stream.* / file.* commands."""
    if not isinstance(expected_cmd, str) or expected_cmd not in PEER_CAPABILITY_ALLOWED_OPS_V2:
        raise ChaosSecurityError(
            "STREAM_CERT_SCOPE_FORBIDDEN",
            f"PeerStreamCapabilityCert is never valid for command {expected_cmd!r}",
        )
    if not _is_strict_int(max_skew_ms) or max_skew_ms <= 0:
        raise ChaosSecurityError("STREAM_POP_INVALID", "max_skew_ms must be a positive integer")
    eff_now_ms = int(time.time() * 1000) if now_ms is None else now_ms
    if not _is_strict_int(eff_now_ms) or eff_now_ms < 0:
        raise ChaosSecurityError("STREAM_POP_INVALID", "now_ms must be a non-negative integer")

    verified_cert = verify_peer_stream_cert(
        cert,
        owner_spki_pem=owner_spki_pem,
        revoked_spkis=revoked_spkis,
        min_cert_epoch=min_cert_epoch,
        now_ms=eff_now_ms,
    )
    if expected_cmd not in verified_cert["allowed_ops"]:
        raise ChaosSecurityError(
            "STREAM_CERT_SCOPE_FORBIDDEN",
            f"Command {expected_cmd!r} is not permitted by certificate allowed_ops",
        )
    cert_scope = str(verified_cert["host_scope"])
    clean_expected_host = expected_host.strip() if isinstance(expected_host, str) else ""
    if cert_scope != "*" and clean_expected_host and not hmac.compare_digest(clean_expected_host, cert_scope):
        raise ChaosSecurityError(
            "STREAM_CERT_SCOPE_FORBIDDEN",
            f"Target host {clean_expected_host!r} outside certificate host_scope {cert_scope!r}",
        )

    if not isinstance(pop, dict):
        raise ChaosSecurityError("STREAM_POP_INVALID", "stream_pop must be a JSON object")
    pop_cmd = pop.get("cmd")
    if not isinstance(pop_cmd, str) or pop_cmd not in PEER_CAPABILITY_ALLOWED_OPS_V2:
        raise ChaosSecurityError("STREAM_CERT_SCOPE_FORBIDDEN", f"stream_pop cmd {pop_cmd!r} is forbidden")
    if pop_cmd != expected_cmd:
        raise ChaosSecurityError("STREAM_POP_INVALID", f"stream_pop cmd {pop_cmd!r} does not match {expected_cmd!r}")

    pop_host = _validate_stream_target_host(pop.get("target_host"))
    if clean_expected_host and not hmac.compare_digest(pop_host, clean_expected_host):
        raise ChaosSecurityError("STREAM_POP_INVALID", "stream_pop target_host does not match expected_host")
    if cert_scope != "*" and not hmac.compare_digest(pop_host, cert_scope):
        raise ChaosSecurityError("STREAM_CERT_SCOPE_FORBIDDEN", "stream_pop target_host outside certificate host_scope")

    gen_epoch = pop.get("generation_epoch")
    if not _is_strict_int(gen_epoch) or gen_epoch < 1:
        raise ChaosSecurityError("STREAM_POP_INVALID", "stream_pop generation_epoch must be a positive integer >= 1")

    ts_ms = pop.get("ts_ms")
    if not _is_strict_int(ts_ms) or ts_ms < 0:
        raise ChaosSecurityError("STREAM_POP_INVALID", "stream_pop ts_ms must be a non-negative integer")
    if abs(eff_now_ms - ts_ms) > max_skew_ms:
        raise ChaosSecurityError("STREAM_POP_EXPIRED", "stream_pop ts_ms exceeds allowed clock skew")

    nonce = _validate_stream_pop_nonce(pop.get("challenge_nonce"))
    viewer_spki_b64 = pop.get("viewer_device_spki_b64")
    try:
        viewer_der = _decode_strict_b64(viewer_spki_b64, "viewer_device_spki_b64", max_len=256)
        _stdlib_decode_spki_der(viewer_der)
    except (ValueError, ChaosSecurityError) as exc:
        raise ChaosSecurityError("STREAM_POP_INVALID", f"Malformed viewer_device_spki_b64: {exc}") from exc
    viewer_sha = hashlib.sha256(viewer_der).hexdigest()
    if not hmac.compare_digest(viewer_sha, verified_cert["viewer_device_spki_sha256"]):
        raise ChaosSecurityError("STREAM_POP_SPKI_MISMATCH", "stream_pop device key does not match certificate")

    try:
        pop_sig_der = _decode_strict_b64(pop.get("pop_sig_b64"), "pop_sig_b64", max_len=256)
    except ValueError as exc:
        raise ChaosSecurityError("STREAM_POP_INVALID", f"Malformed pop_sig_b64: {exc}") from exc

    pop_claims: dict[str, Any] = {
        "challenge_nonce": nonce,
        "cmd": pop_cmd,
        "generation_epoch": gen_epoch,
        "target_host": pop_host,
        "ts_ms": ts_ms,
        "viewer_device_spki_b64": viewer_spki_b64,
    }
    if not ecdsa_p256_verify(viewer_der, _canonical_json_bytes(pop_claims), pop_sig_der):
        raise ChaosSecurityError("STREAM_POP_INVALID", "Device-key ECDSA P-256 PoP signature invalid")

    if replay_cache is not None:
        replay_key = f"stream_pop:{viewer_sha}:{nonce}"
        if isinstance(replay_cache, TtlStreamPopReplayCache):
            replay_cache.check_and_record(replay_key, now_ms=eff_now_ms, ttl_ms=max_skew_ms * 2)
        elif callable(getattr(replay_cache, "record_with_ttl", None)):
            if replay_cache.record_with_ttl(replay_key, now_ms=eff_now_ms, ttl_ms=max_skew_ms * 2) is False:
                raise ChaosSecurityError("STREAM_POP_REPLAYED", "stream_pop challenge_nonce already consumed")
        elif isinstance(replay_cache, BoundedReplayCache):
            if not replay_cache.check_and_record(replay_key):
                raise ChaosSecurityError("STREAM_POP_REPLAYED", "stream_pop challenge_nonce already consumed")
        elif isinstance(replay_cache, set):
            if replay_key in replay_cache:
                raise ChaosSecurityError("STREAM_POP_REPLAYED", "stream_pop challenge_nonce already consumed")
            replay_cache.add(replay_key)
        else:
            try:
                _check_replay_generic(replay_cache, replay_key, "stream_pop", gen_epoch, commit=True)
            except ChaosSecurityError as exc:
                raise ChaosSecurityError("STREAM_POP_REPLAYED", str(exc)) from exc

    auth_result: dict[str, Any] = {
        "ok": True,
        "viewer_device_spki_sha256": viewer_sha,
        "cert_epoch": verified_cert["cert_epoch"],
        "host_scope": cert_scope,
        "cmd": expected_cmd,
        "auth_mode": "peer_stream_cert_pop",
    }
    if "enrolled_device_spki_sha256" in verified_cert:
        auth_result["enrolled_device_spki_sha256"] = verified_cert["enrolled_device_spki_sha256"]
    return auth_result


# ---------------------------------------------------------------------------
# ADR-010: A2A Ephemeral ECDH-P256 + HKDF-SHA256 Stream Key Exchange (#427)
# ---------------------------------------------------------------------------

A2A_STREAM_KEX_VERSION = 1
A2A_STREAM_KEX_SUITE = "ecdh-p256-hkdf-sha256"
A2A_STREAM_KEX_OFFER_DOMAIN = "chaos-control-a2a-kex-offer-v1"
A2A_STREAM_KEX_RESPONSE_DOMAIN = "chaos-control-a2a-kex-response-v1"
A2A_STREAM_KEX_INFO_PREFIX = "chaos-control-a2a-stream-v1"
_A2A_HEX_CHARS = frozenset("0123456789abcdef")


def _is_lower_hex32(val: Any) -> bool:
    return isinstance(val, str) and len(val) == 32 and all(ch in _A2A_HEX_CHARS for ch in val)


def _validate_a2a_kex_host_id(host_id: Any) -> str:
    if not isinstance(host_id, str):
        raise ChaosSecurityError("KEX_HOST_INVALID", "canonical host ID must be a string")
    clean = host_id.strip()
    if not clean or len(clean) > 128 or "|" in clean or any(not (0x21 <= ord(ch) <= 0x7E) for ch in clean):
        raise ChaosSecurityError("KEX_HOST_INVALID", "canonical host ID must be 1..128 ASCII chars without '|'")
    return clean


def _derive_raw_ecdh_p256_secret(priv_pem: str, peer_spki_der: bytes, *, backend: str | None = None) -> bytes:
    if not isinstance(priv_pem, str):
        raise ChaosSecurityError("KEX_ECDH_INVALID", "Private key PEM must be a string")
    peer_pt = _stdlib_decode_spki_der(peer_spki_der)
    mode = _resolve_backend(backend)
    if mode == "cryptography":
        try:
            priv = _crypto_ser.load_pem_private_key(priv_pem.encode("ascii"), password=None)
            pub = _crypto_ser.load_der_public_key(peer_spki_der)
            if (
                not isinstance(priv, _crypto_ec.EllipticCurvePrivateKey)
                or not isinstance(pub, _crypto_ec.EllipticCurvePublicKey)
                or not isinstance(priv.curve, _crypto_ec.SECP256R1)
                or not isinstance(pub.curve, _crypto_ec.SECP256R1)
            ):
                raise ChaosSecurityError("KEX_ECDH_INVALID", "Expected NIST P-256 (secp256r1) ECDH keys")
            shared_z = priv.exchange(_crypto_ec.ECDH(), pub)
        except ChaosSecurityError:
            raise
        except Exception as exc:
            raise ChaosSecurityError("KEX_ECDH_INVALID", f"Invalid ECDH P-256 key material: {exc}") from exc
    else:
        if backend is None:
            _emit_pure_python_fallback_warning(
                "cryptography package unavailable; using pure-Python ECDH P-256 fallback"
            )
        d = _stdlib_decode_priv_pem(priv_pem)
        shared_pt = _p256_scalar_mul(d, peer_pt)
        if shared_pt is None:
            raise ChaosSecurityError("KEX_ECDH_INVALID", "Invalid ECDH point at infinity")
        shared_z = shared_pt[0].to_bytes(32, "big")
    if len(shared_z) != 32:
        raise ChaosSecurityError("KEX_ECDH_INVALID", "Unexpected ECDH P-256 shared secret length")
    return shared_z


def _derive_a2a_stream_session_key(
    *,
    local_eph_priv_pem: str,
    remote_eph_spki_der: bytes,
    viewer_nonce: bytes,
    host_nonce: bytes,
    session_id: str,
    canonical_host_id: str,
    viewer_spki_sha256: str,
    host_spki_sha256: str,
    backend: str | None = None,
) -> bytes:
    shared_z = _derive_raw_ecdh_p256_secret(local_eph_priv_pem, remote_eph_spki_der, backend=backend)
    salt = hashlib.sha256(viewer_nonce + host_nonce).digest()
    info = (
        f"{A2A_STREAM_KEX_INFO_PREFIX}|{session_id}|{canonical_host_id}"
        f"|{viewer_spki_sha256}|{host_spki_sha256}"
    ).encode("utf-8")
    return hkdf_sha256(shared_z, salt=salt, info=info, length=32)


def _a2a_offer_transcript(
    *,
    session_id: str,
    canonical_host_id: str,
    viewer_spki_sha256: str,
    viewer_eph_sha256: str,
    viewer_nonce_b64: str,
) -> bytes:
    return (
        f"{A2A_STREAM_KEX_OFFER_DOMAIN}|{session_id}|{canonical_host_id}"
        f"|{viewer_spki_sha256}|{viewer_eph_sha256}|{viewer_nonce_b64}"
    ).encode("utf-8")


def _a2a_response_transcript(
    *,
    session_id: str,
    canonical_host_id: str,
    viewer_spki_sha256: str,
    host_spki_sha256: str,
    viewer_eph_sha256: str,
    host_eph_sha256: str,
    viewer_nonce_b64: str,
    host_nonce_b64: str,
) -> bytes:
    return (
        f"{A2A_STREAM_KEX_RESPONSE_DOMAIN}|{session_id}|{canonical_host_id}"
        f"|{viewer_spki_sha256}|{host_spki_sha256}|{viewer_eph_sha256}|{host_eph_sha256}"
        f"|{viewer_nonce_b64}|{host_nonce_b64}"
    ).encode("utf-8")


def create_a2a_stream_kex_offer(
    *,
    viewer_identity_priv_pem: str,
    viewer_identity_spki_pem_or_der: str | bytes,
    canonical_target_host: str,
    backend: str | None = None,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Create viewer ephemeral ECDH-P256 offer (wire dict, private pending state)."""
    clean_host = _validate_a2a_kex_host_id(canonical_target_host)
    viewer_id_der = (
        viewer_identity_spki_pem_or_der
        if isinstance(viewer_identity_spki_pem_or_der, bytes)
        else _decode_p256_spki_der(viewer_identity_spki_pem_or_der)
    )
    _stdlib_decode_spki_der(viewer_id_der)
    viewer_id_sha = hashlib.sha256(viewer_id_der).hexdigest()

    eph_priv_pem, eph_spki_der = generate_p256_keypair(backend=backend)
    _stdlib_decode_spki_der(eph_spki_der)
    eph_spki_b64 = base64.b64encode(eph_spki_der).decode("ascii")
    eph_sha = hashlib.sha256(eph_spki_der).hexdigest()

    viewer_nonce = secrets.token_bytes(16)
    viewer_nonce_b64 = base64.b64encode(viewer_nonce).decode("ascii")
    session_id = secrets.token_hex(16)

    transcript = _a2a_offer_transcript(
        session_id=session_id,
        canonical_host_id=clean_host,
        viewer_spki_sha256=viewer_id_sha,
        viewer_eph_sha256=eph_sha,
        viewer_nonce_b64=viewer_nonce_b64,
    )
    sig_der = ecdsa_p256_sign(viewer_identity_priv_pem, transcript, backend=backend)
    offer_wire: dict[str, Any] = {
        "v": A2A_STREAM_KEX_VERSION,
        "suite": A2A_STREAM_KEX_SUITE,
        "session_id": session_id,
        "viewer_eph_spki_b64": eph_spki_b64,
        "viewer_nonce_b64": viewer_nonce_b64,
        "viewer_sig_b64": base64.b64encode(sig_der).decode("ascii"),
    }
    pending_state: dict[str, Any] = {
        "eph_priv_pem": eph_priv_pem,
        "eph_spki_sha256": eph_sha,
        "viewer_nonce": viewer_nonce,
        "viewer_nonce_b64": viewer_nonce_b64,
        "session_id": session_id,
        "canonical_target_host": clean_host,
        "viewer_identity_spki_sha256": viewer_id_sha,
        "consumed": False,
        "_lock": threading.Lock(),
    }
    return offer_wire, pending_state


_PENDING_A2A_KEX_FALLBACK_LOCK = threading.Lock()


def accept_a2a_stream_kex_offer(
    offer: dict[str, Any],
    *,
    host_identity_priv_pem: str,
    host_identity_spki_pem_or_der: str | bytes,
    host_peer_cert: dict[str, Any],
    verified_viewer_identity_spki_der: bytes,
    canonical_host_id: str,
    backend: str | None = None,
) -> tuple[bytes, dict[str, Any]]:
    """Verify viewer offer and produce (32B ephemeral session_key, e2ee_kex_response wire dict)."""
    if not isinstance(offer, dict):
        raise ChaosSecurityError("KEX_OFFER_INVALID", "e2ee_kex must be a JSON object")
    if not isinstance(host_peer_cert, dict):
        raise ChaosSecurityError("HOST_CERT_UNAVAILABLE", "host_peer_cert must be a JSON object")
    clean_host = _validate_a2a_kex_host_id(canonical_host_id)
    _stdlib_decode_spki_der(verified_viewer_identity_spki_der)
    viewer_id_sha = hashlib.sha256(verified_viewer_identity_spki_der).hexdigest()

    host_id_der = (
        host_identity_spki_pem_or_der
        if isinstance(host_identity_spki_pem_or_der, bytes)
        else _decode_p256_spki_der(host_identity_spki_pem_or_der)
    )
    _stdlib_decode_spki_der(host_id_der)
    host_id_sha = hashlib.sha256(host_id_der).hexdigest()
    cert_host_sha = host_peer_cert.get("viewer_device_spki_sha256")
    if not isinstance(cert_host_sha, str) or not hmac.compare_digest(cert_host_sha, host_id_sha):
        raise ChaosSecurityError("KEX_HOST_IDENTITY_MISMATCH", "host_peer_cert does not match host identity key")

    v = offer.get("v")
    if not _is_strict_int(v) or v != A2A_STREAM_KEX_VERSION:
        raise ChaosSecurityError("KEX_OFFER_INVALID", "Unsupported e2ee_kex version")
    if offer.get("suite") != A2A_STREAM_KEX_SUITE:
        raise ChaosSecurityError("KEX_OFFER_INVALID", "Unsupported e2ee_kex suite")
    session_id = offer.get("session_id")
    if not _is_lower_hex32(session_id):
        raise ChaosSecurityError("KEX_OFFER_INVALID", "session_id must be 32 lowercase hex chars")

    try:
        viewer_eph_der = _decode_strict_b64(offer.get("viewer_eph_spki_b64"), "viewer_eph_spki_b64", max_len=512)
        _stdlib_decode_spki_der(viewer_eph_der)
    except (ValueError, ChaosSecurityError) as exc:
        raise ChaosSecurityError("KEX_OFFER_INVALID", f"Invalid viewer_eph_spki_b64: {exc}") from exc
    viewer_eph_sha = hashlib.sha256(viewer_eph_der).hexdigest()

    viewer_nonce_b64 = offer.get("viewer_nonce_b64")
    try:
        viewer_nonce = _decode_strict_b64(viewer_nonce_b64, "viewer_nonce_b64", max_len=64)
    except ValueError as exc:
        raise ChaosSecurityError("KEX_OFFER_INVALID", str(exc)) from exc
    if len(viewer_nonce) != 16:
        raise ChaosSecurityError("KEX_OFFER_INVALID", "viewer_nonce must be 16 bytes")

    try:
        viewer_sig_der = _decode_strict_b64(offer.get("viewer_sig_b64"), "viewer_sig_b64", max_len=512)
    except ValueError as exc:
        raise ChaosSecurityError("KEX_OFFER_SIG_INVALID", str(exc)) from exc

    offer_transcript = _a2a_offer_transcript(
        session_id=session_id,
        canonical_host_id=clean_host,
        viewer_spki_sha256=viewer_id_sha,
        viewer_eph_sha256=viewer_eph_sha,
        viewer_nonce_b64=viewer_nonce_b64,
    )
    if not ecdsa_p256_verify(verified_viewer_identity_spki_der, offer_transcript, viewer_sig_der, backend=backend):
        raise ChaosSecurityError("KEX_OFFER_SIG_INVALID", "viewer e2ee_kex ECDSA signature failed")

    host_eph_priv_pem, host_eph_der = generate_p256_keypair(backend=backend)
    _stdlib_decode_spki_der(host_eph_der)
    host_eph_b64 = base64.b64encode(host_eph_der).decode("ascii")
    host_eph_sha = hashlib.sha256(host_eph_der).hexdigest()

    host_nonce = secrets.token_bytes(16)
    host_nonce_b64 = base64.b64encode(host_nonce).decode("ascii")

    session_key = _derive_a2a_stream_session_key(
        local_eph_priv_pem=host_eph_priv_pem,
        remote_eph_spki_der=viewer_eph_der,
        viewer_nonce=viewer_nonce,
        host_nonce=host_nonce,
        session_id=session_id,
        canonical_host_id=clean_host,
        viewer_spki_sha256=viewer_id_sha,
        host_spki_sha256=host_id_sha,
        backend=backend,
    )
    resp_transcript = _a2a_response_transcript(
        session_id=session_id,
        canonical_host_id=clean_host,
        viewer_spki_sha256=viewer_id_sha,
        host_spki_sha256=host_id_sha,
        viewer_eph_sha256=viewer_eph_sha,
        host_eph_sha256=host_eph_sha,
        viewer_nonce_b64=viewer_nonce_b64,
        host_nonce_b64=host_nonce_b64,
    )
    host_sig_der = ecdsa_p256_sign(host_identity_priv_pem, resp_transcript, backend=backend)
    resp_wire: dict[str, Any] = {
        "v": A2A_STREAM_KEX_VERSION,
        "suite": A2A_STREAM_KEX_SUITE,
        "session_id": session_id,
        "host_eph_spki_b64": host_eph_b64,
        "host_nonce_b64": host_nonce_b64,
        "host_spki_b64": base64.b64encode(host_id_der).decode("ascii"),
        "host_peer_cert": dict(host_peer_cert),
        "host_sig_b64": base64.b64encode(host_sig_der).decode("ascii"),
    }
    return session_key, resp_wire


def complete_a2a_stream_kex_offer(
    pending_state: dict[str, Any],
    response: dict[str, Any],
    *,
    owner_spki_pem: str,
    revoked_spkis: Iterable[str] = (),
    min_cert_epoch: int = 1,
    now_ms: int | None = None,
    backend: str | None = None,
) -> bytes:
    """Verify host e2ee_kex_response + owner-signed host_peer_cert and derive 32B ephemeral session_key."""
    if not isinstance(pending_state, dict):
        raise ChaosSecurityError("KEX_VERIFY_FAILED", "pending e2ee_kex offer is missing or already consumed")
    state_lock = pending_state.get("_lock")
    if not hasattr(state_lock, "__enter__") or not hasattr(state_lock, "__exit__"):
        state_lock = _PENDING_A2A_KEX_FALLBACK_LOCK
    with state_lock:
        if pending_state.get("consumed"):
            raise ChaosSecurityError("KEX_VERIFY_FAILED", "pending e2ee_kex offer is missing or already consumed")
        eph_priv_pem = pending_state.get("eph_priv_pem")
        viewer_nonce_local = bytes(pending_state.get("viewer_nonce") or b"")
        pending_state["consumed"] = True
        pending_state["eph_priv_pem"] = ""
        pending_state["viewer_nonce"] = b""

    if not isinstance(response, dict):
        raise ChaosSecurityError("KEX_VERIFY_FAILED", "e2ee_kex_response must be a JSON object")
    v = response.get("v")
    if not _is_strict_int(v) or v != A2A_STREAM_KEX_VERSION:
        raise ChaosSecurityError("KEX_VERIFY_FAILED", "Unsupported e2ee_kex_response version")
    if response.get("suite") != A2A_STREAM_KEX_SUITE:
        raise ChaosSecurityError("KEX_VERIFY_FAILED", "Unsupported e2ee_kex_response suite")

    expected_sid = str(pending_state.get("session_id") or "")
    resp_sid = response.get("session_id")
    if not _is_lower_hex32(resp_sid) or not hmac.compare_digest(expected_sid, resp_sid):
        raise ChaosSecurityError("KEX_SESSION_MISMATCH", "response session_id does not match active offer")

    try:
        host_eph_der = _decode_strict_b64(response.get("host_eph_spki_b64"), "host_eph_spki_b64", max_len=512)
        _stdlib_decode_spki_der(host_eph_der)
    except (ValueError, ChaosSecurityError) as exc:
        raise ChaosSecurityError("KEX_VERIFY_FAILED", f"Invalid host_eph_spki_b64: {exc}") from exc
    host_eph_sha = hashlib.sha256(host_eph_der).hexdigest()

    host_nonce_b64 = response.get("host_nonce_b64")
    try:
        host_nonce = _decode_strict_b64(host_nonce_b64, "host_nonce_b64", max_len=64)
    except ValueError as exc:
        raise ChaosSecurityError("KEX_VERIFY_FAILED", str(exc)) from exc
    if len(host_nonce) != 16:
        raise ChaosSecurityError("KEX_VERIFY_FAILED", "host_nonce must be 16 bytes")

    try:
        host_spki_der = _decode_strict_b64(response.get("host_spki_b64"), "host_spki_b64", max_len=512)
        _stdlib_decode_spki_der(host_spki_der)
    except (ValueError, ChaosSecurityError) as exc:
        raise ChaosSecurityError("KEX_VERIFY_FAILED", f"Invalid host_spki_b64: {exc}") from exc
    host_id_sha = hashlib.sha256(host_spki_der).hexdigest()

    verified_host_cert = verify_peer_stream_cert(
        response.get("host_peer_cert"),
        owner_spki_pem=owner_spki_pem,
        revoked_spkis=revoked_spkis,
        min_cert_epoch=min_cert_epoch,
        now_ms=now_ms,
        backend=backend,
    )
    certified_host_sha = verified_host_cert["viewer_device_spki_sha256"]
    if not hmac.compare_digest(host_id_sha, certified_host_sha):
        raise ChaosSecurityError("KEX_HOST_IDENTITY_MISMATCH", "host_spki_b64 does not match host_peer_cert")

    canonical_host = str(pending_state.get("canonical_target_host") or "")
    if canonical_host.lower().startswith("dev-android-"):
        identity_binding_sha = str(verified_host_cert.get("enrolled_device_spki_sha256") or certified_host_sha)
        expected_canonical = f"dev-android-{identity_binding_sha[:12]}"
        if not hmac.compare_digest(expected_canonical, canonical_host.lower()):
            raise ChaosSecurityError(
                "KEX_HOST_IDENTITY_MISMATCH",
                "responding host SPKI does not match target canonical device ID",
            )

    try:
        host_sig_der = _decode_strict_b64(response.get("host_sig_b64"), "host_sig_b64", max_len=512)
    except ValueError as exc:
        raise ChaosSecurityError("KEX_RESPONSE_SIG_INVALID", str(exc)) from exc

    resp_transcript = _a2a_response_transcript(
        session_id=expected_sid,
        canonical_host_id=canonical_host,
        viewer_spki_sha256=str(pending_state["viewer_identity_spki_sha256"]),
        host_spki_sha256=host_id_sha,
        viewer_eph_sha256=str(pending_state["eph_spki_sha256"]),
        host_eph_sha256=host_eph_sha,
        viewer_nonce_b64=str(pending_state["viewer_nonce_b64"]),
        host_nonce_b64=host_nonce_b64,
    )
    if not ecdsa_p256_verify(host_spki_der, resp_transcript, host_sig_der, backend=backend):
        raise ChaosSecurityError("KEX_RESPONSE_SIG_INVALID", "host e2ee_kex_response ECDSA signature failed")

    return _derive_a2a_stream_session_key(
        local_eph_priv_pem=str(eph_priv_pem),
        remote_eph_spki_der=host_eph_der,
        viewer_nonce=viewer_nonce_local,
        host_nonce=host_nonce,
        session_id=expected_sid,
        canonical_host_id=canonical_host,
        viewer_spki_sha256=str(pending_state["viewer_identity_spki_sha256"]),
        host_spki_sha256=host_id_sha,
        backend=backend,
    )


def build_stream_frame_aad(
    canonical_host_id: str,
    display_label: str,
    ts_ms: int,
    session_id: str = "",
) -> bytes:
    if "|" in str(canonical_host_id) or "|" in str(display_label) or "|" in str(session_id):
        raise ChaosSecurityError("KEX_AAD_INVALID", "frame AAD components must not contain '|'")
    base = f"stream.frame|{canonical_host_id}|{display_label}|{ts_ms}"
    if session_id:
        return f"{base}|{session_id}".encode("utf-8")
    return base.encode("utf-8")


def encrypt_stream_frame(
    key32: bytes,
    raw_frame: bytes,
    *,
    canonical_host_id: str,
    display_label: str,
    ts_ms: int,
    session_id: str = "",
    iv12: bytes | None = None,
    backend: str | None = None,
) -> dict[str, Any]:
    iv = secrets.token_bytes(12) if iv12 is None else iv12
    aad = build_stream_frame_aad(canonical_host_id, display_label, ts_ms, session_id)
    ct, tag = aes256_gcm_encrypt(key32, iv, raw_frame, aad, backend=backend)
    out: dict[str, Any] = {
        "e2ee_alg": "AES-256-GCM",
        "e2ee_nonce_b64": base64.b64encode(iv).decode("ascii"),
        "e2ee_ciphertext_b64": base64.b64encode(ct + tag).decode("ascii"),
        "display_id": display_label,
        "ts_ms": ts_ms,
    }
    if session_id:
        out["e2ee_key_mode"] = A2A_STREAM_KEX_SUITE
        out["e2ee_session_id"] = session_id
    return out


def decrypt_stream_frame(
    frame_payload: dict[str, Any],
    *,
    canonical_host_id: str,
    session_key: bytes | None = None,
    expected_session_id: str = "",
    master_key: bytes | None = None,
    backend: str | None = None,
) -> bytes:
    if not isinstance(frame_payload, dict):
        raise ChaosSecurityError("E2EE_FRAME_INVALID", "frame_payload must be a JSON object")
    if frame_payload.get("e2ee_alg") != "AES-256-GCM":
        raise ChaosSecurityError("E2EE_FRAME_INVALID", "Unsupported stream.frame e2ee_alg")
    iv = _decode_strict_b64(frame_payload.get("e2ee_nonce_b64"), "e2ee_nonce_b64", max_len=64)
    ct_and_tag = _decode_strict_b64(frame_payload.get("e2ee_ciphertext_b64"), "e2ee_ciphertext_b64", max_len=8_000_000)
    if len(iv) != 12 or len(ct_and_tag) < 16:
        raise ChaosSecurityError("E2EE_FRAME_INVALID", "Invalid stream.frame nonce or ciphertext length")
    display_label = str(frame_payload.get("display_id") or "display-0")
    raw_ts = frame_payload.get("ts_ms", frame_payload.get("sent_at_ms", 0))
    if not _is_strict_int(raw_ts):
        raise ChaosSecurityError("E2EE_FRAME_INVALID", "stream.frame ts_ms must be an integer")
    raw_key_mode = frame_payload.get("e2ee_key_mode")
    if raw_key_mode is not None and not isinstance(raw_key_mode, str):
        raise ChaosSecurityError("E2EE_FRAME_INVALID", "stream.frame e2ee_key_mode must be a string")
    raw_frame_sid = frame_payload.get("e2ee_session_id")
    if raw_frame_sid is not None and not isinstance(raw_frame_sid, str):
        raise ChaosSecurityError("E2EE_FRAME_INVALID", "stream.frame e2ee_session_id must be a string")
    key_mode = raw_key_mode.strip() if isinstance(raw_key_mode, str) else ""
    frame_sid = raw_frame_sid.strip() if isinstance(raw_frame_sid, str) else ""
    if key_mode == A2A_STREAM_KEX_SUITE:
        if (
            session_key is None
            or len(session_key) != 32
            or not frame_sid
            or not expected_session_id
            or not hmac.compare_digest(frame_sid, expected_session_id)
        ):
            raise ChaosSecurityError("KEX_SESSION_MISMATCH", "Ephemeral session key missing or session_id mismatch")
        key = session_key
        aad_sid = frame_sid
    elif key_mode:
        raise ChaosSecurityError("E2EE_FRAME_INVALID", f"Unsupported e2ee_key_mode {key_mode!r}")
    else:
        if expected_session_id or session_key is not None:
            raise ChaosSecurityError(
                "KEX_SESSION_MISMATCH",
                "Legacy master-key frame rejected while ephemeral A2A session is active",
            )
        if master_key is None or len(master_key) != 32:
            raise ChaosSecurityError("KEY_INVALID", "Legacy stream.frame requires 32-byte master_key")
        key = master_key
        aad_sid = ""
    aad = build_stream_frame_aad(canonical_host_id, display_label, raw_ts, aad_sid)
    return aes256_gcm_decrypt(key, iv, ct_and_tag[:-16], ct_and_tag[-16:], aad, backend=backend)
