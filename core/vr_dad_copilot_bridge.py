# SPDX-License-Identifier: MIT
"""
vr_dad_copilot_bridge.py - Zero-Trust mTLS + ECDSA-P256 Dad Co-Pilot Bridge for Chaos VR (#384).

Implements ADR-003 (MAX_APPROVALS = 1, MID_RUN_APPROVALS_ALLOWED = 0, POST_RUN_APPROVALS_ALLOWED = 0)
and ADR-007 (Chaos VR Kid-Safety Co-Pilot over TLSv1.3 dual-pin leaf-SPKI mTLS + ChaosEnvelope v3):
  - `vr.copilot.status`         : Phase 0 read-only telemetry readback (session duration, <= 82 dBA
                                  audio headroom, pause/rest-sanctuary state, 0 approvals).
  - `vr.copilot.pause`          : Signed, lease-governed remote VR pause/resume without physical
                                  interruption.
  - `vr.copilot.rest_sanctuary` : Signed, lease-governed 20-20-20 eye-rest sanctuary trigger.

Security invariants:
  - Pure Python stdlib (zero pip dependencies, zero external `openssl` subprocess, zero `input()`).
  - Loopback-only server/client transport guard (`127.0.0.1` / `::1` / `localhost` fail-closed).
  - Mandatory TLSv1.3 mutual authentication (`CERT_REQUIRED` + `VERIFY_X509_STRICT`, zero public CAs).
  - Dual-pin leaf-SPKI SHA-256 verification (`chain_length == 1`, `BasicConstraints CA:FALSE`,
    constant-time `{current_pin_sha256, next_pin_sha256}` match).
  - Every command travels inside a signed `ChaosEnvelope v3` (`ECDSA-P256 + HKDF-SHA256 + AES-256-GCM`)
    with monotonic replay protection (`BoundedReplayCache`), and mutating commands require an active
    `CampaignApprovalLease` (`MAX_APPROVALS = 1`, `mid_run_approval_policy == "FORBIDDEN"`,
    `post_run_approval_policy == "FORBIDDEN"`).
"""

from __future__ import annotations

import base64
import datetime
import hashlib
import hmac
import json
import math
import os
import secrets
import socket
import ssl
import struct
import tempfile
import threading
import time
import unicodedata
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Mapping

from security import chaos_crypto as cc

MAX_APPROVALS: int = 1
MID_RUN_APPROVALS_ALLOWED: int = 0
POST_RUN_APPROVALS_ALLOWED: int = 0

VR_COPILOT_REQUIRED_TLS_PROTOCOL: str = "TLSv1.3"
VR_COPILOT_LOOPBACK_HOST: str = "127.0.0.1"
_ALLOWED_LOOPBACK_HOSTS: frozenset[str] = frozenset({"127.0.0.1", "localhost", "::1"})

AUDIO_CAP_MIN_DBA: float = 50.0
AUDIO_CAP_MAX_DBA: float = 82.0
SESSION_CAP_ALLOWED_MIN: frozenset[int] = frozenset({20, 30, 40})
REST_SANCTUARY_MIN_S: int = 20
REST_SANCTUARY_MAX_S: int = 60
DEFAULT_SANCTUARY_WORLD: str = "09-zen-lantern-courtyard"
ALLOWED_SANCTUARY_WORLDS: frozenset[str] = frozenset({
    "09-zen-lantern-courtyard",
    "01-caliber-obsidian-cinema",
})
ALLOWED_REST_MODES: frozenset[str] = frozenset({
    "ACTIVE",
    "REST_BREAK_20S",
    "SESSION_CAP_REACHED",
})
ALLOWED_THERMAL_TIERS: frozenset[str] = frozenset({
    "NOMINAL",
    "MODERATE",
    "SEVERE",
    "CRITICAL",
})

VR_COPILOT_READONLY_OPS: frozenset[str] = frozenset({
    "vr.copilot.status",
})
VR_COPILOT_MUTATING_OPS: frozenset[str] = frozenset({
    "vr.copilot.pause",
    "vr.copilot.rest_sanctuary",
})
VR_COPILOT_ALLOWED_OPS: frozenset[str] = VR_COPILOT_READONLY_OPS | VR_COPILOT_MUTATING_OPS

_ALLOWED_PARAM_KEYS: dict[str, frozenset[str]] = {
    "vr.copilot.status": frozenset({"peer_id", "include_audio_headroom"}),
    "vr.copilot.pause": frozenset({"paused", "reason"}),
    "vr.copilot.rest_sanctuary": frozenset({"duration_s", "sanctuary_world", "reason"}),
}

MAX_WIRE_MESSAGE_BYTES: int = 65_536
MAX_REASON_LEN: int = 128
MAX_PEER_ID_LEN: int = 64

# DER OIDs for X.509 v3 leaf certificates (ECDSA-P256 + SHA-256).
_OID_ECDSA_WITH_SHA256 = bytes.fromhex("06082a8648ce3d040302")
_OID_COMMON_NAME = bytes.fromhex("0603550403")
_OID_BASIC_CONSTRAINTS = bytes.fromhex("0603551d13")
_OID_KEY_USAGE = bytes.fromhex("0603551d0f")
_OID_EXT_KEY_USAGE = bytes.fromhex("0603551d25")
_OID_EKU_SERVER_AUTH = bytes.fromhex("06082b06010505070301")
_OID_EKU_CLIENT_AUTH = bytes.fromhex("06082b06010505070302")
_OID_SUBJECT_ALT_NAME = bytes.fromhex("0603551d11")

_CERT_PEM_BEGIN = "-----BEGIN " + "CERTIFICATE-----"
_CERT_PEM_END = "-----" + "END CERTIFICATE-----"


class VrCopilotBridgeError(PermissionError):
    """Fail-closed error carrying a machine-readable security/policy code."""

    def __init__(self, code: str, message: str) -> None:
        self.code = str(code)
        super().__init__(f"{self.code}: {message}")


def _is_hex64(value: Any) -> bool:
    return (
        type(value) is str
        and len(value) == 64
        and all(ch in "0123456789abcdef" for ch in value)
    )


def _has_forbidden_chars(text: str) -> bool:
    return any(
        ord(ch) < 32
        or 0x7F <= ord(ch) <= 0x9F
        or unicodedata.category(ch) in ("Cf", "Cs", "Zl", "Zp")
        for ch in text
    )


def _validate_ascii_token(val: Any, name: str, *, max_len: int) -> str:
    if type(val) is not str:
        raise VrCopilotBridgeError("INVALID_COPILOT_PAYLOAD", f"{name} must be a string")
    if not val or len(val) > max_len or not val.isascii() or _has_forbidden_chars(val) or val != val.strip():
        raise VrCopilotBridgeError("INVALID_COPILOT_PAYLOAD", f"{name} must be trimmed printable ASCII (1..{max_len})")
    return val


def _validate_loopback_host(host: str, *, bind_mode: bool = False) -> str:
    if type(host) is not str:
        raise VrCopilotBridgeError("LOOPBACK_BIND_REQUIRED", "Host must be a string")
    clean = host.strip().lower()
    if bind_mode:
        if clean != VR_COPILOT_LOOPBACK_HOST:
            raise VrCopilotBridgeError("LOOPBACK_BIND_REQUIRED", f"Server bind host must be {VR_COPILOT_LOOPBACK_HOST}")
        return clean
    if clean not in _ALLOWED_LOOPBACK_HOSTS:
        raise VrCopilotBridgeError("LOOPBACK_BIND_REQUIRED", f"Non-loopback Co-Pilot host rejected: {host!r}")
    return clean


# ---------------------------------------------------------------------------
# Pure-Stdlib X.509 v3 Leaf Certificate Builder & Strict DER Parser
# ---------------------------------------------------------------------------

def _der_len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(raw)]) + raw


def _der_tlv(tag: int, body: bytes) -> bytes:
    return bytes([tag]) + _der_len(len(body)) + body


def _der_seq(*parts: bytes) -> bytes:
    return _der_tlv(0x30, b"".join(parts))


def _der_set(*parts: bytes) -> bytes:
    return _der_tlv(0x31, b"".join(parts))


def _der_int(val: int) -> bytes:
    if val < 0:
        raise ValueError("DER integer must be non-negative")
    raw = val.to_bytes(max(1, (val.bit_length() + 7) // 8), "big")
    if raw[0] & 0x80:
        raw = b"\x00" + raw
    return _der_tlv(0x02, raw)


def _der_bit_string(data: bytes, unused_bits: int = 0) -> bytes:
    return _der_tlv(0x03, bytes([unused_bits]) + data)


def _der_octet_string(data: bytes) -> bytes:
    return _der_tlv(0x04, data)


def _der_utf8(text: str) -> bytes:
    return _der_tlv(0x0C, text.encode("utf-8"))


def _der_utc_time(dt: datetime.datetime) -> bytes:
    utc = dt.astimezone(datetime.timezone.utc)
    if not (1950 <= utc.year <= 2049):
        raise ValueError("UTCTime requires year in [1950, 2049]")
    return _der_tlv(0x17, utc.strftime("%y%m%d%H%M%SZ").encode("ascii"))


def _der_read_tlv(buf: bytes, idx: int = 0) -> tuple[int, bytes, int, int]:
    """Read one strict DER TLV returning (tag, value_bytes, tlv_start, next_idx)."""
    if idx < 0 or idx + 2 > len(buf):
        raise VrCopilotBridgeError("CERT_DER_INVALID", "Truncated DER TLV header")
    tag = buf[idx]
    b1 = buf[idx + 1]
    pos = idx + 2
    if b1 < 0x80:
        length = b1
    else:
        nbytes = b1 & 0x7F
        if nbytes == 0 or nbytes > 4 or pos + nbytes > len(buf):
            raise VrCopilotBridgeError("CERT_DER_INVALID", "Invalid DER length header")
        len_bytes = buf[pos : pos + nbytes]
        if len_bytes[0] == 0x00:
            raise VrCopilotBridgeError("CERT_DER_INVALID", "Non-canonical leading zero in DER length")
        length = int.from_bytes(len_bytes, "big")
        if length < 0x80:
            raise VrCopilotBridgeError("CERT_DER_INVALID", "Overlong DER length encoding")
        pos += nbytes
    end = pos + length
    if end > len(buf):
        raise VrCopilotBridgeError("CERT_DER_INVALID", "DER TLV exceeds buffer")
    return tag, buf[pos:end], idx, end


def _pem_wrap_cert(cert_der: bytes) -> str:
    b64 = base64.b64encode(cert_der).decode("ascii")
    lines = [b64[i : i + 64] for i in range(0, len(b64), 64)]
    return "\n".join([_CERT_PEM_BEGIN, *lines, _CERT_PEM_END, ""])


@dataclass(frozen=True)
class VrPeerIdentity:
    """Self-signed ECDSA-P256 leaf identity for pairwise TLSv1.3 mTLS."""

    peer_id: str
    priv_pem: str
    spki_der: bytes
    spki_sha256_hex: str
    cert_der: bytes
    cert_pem: str


@dataclass(frozen=True)
class ParsedLeafCert:
    """Strict DER parse result for a peer X.509 v3 leaf certificate."""

    version: int
    spki_der: bytes
    spki_sha256_hex: str
    has_basic_constraints: bool
    is_ca: bool


def build_self_signed_p256_leaf_cert(
    priv_pem: str,
    spki_der: bytes,
    *,
    common_name: str,
    is_ca: bool = False,
    validity_days: int = 1,
    backend: str | None = None,
) -> tuple[str, bytes, str]:
    """Build a pure-stdlib X.509 v3 self-signed ECDSA-P256 leaf certificate (CA:FALSE by default)."""
    cn = _validate_ascii_token(common_name, "common_name", max_len=MAX_PEER_ID_LEN)
    if type(is_ca) is not bool:
        raise VrCopilotBridgeError("INVALID_COPILOT_PAYLOAD", "is_ca must be a bool")
    if type(validity_days) is not int or validity_days < 1 or validity_days > 365:
        raise VrCopilotBridgeError("INVALID_COPILOT_PAYLOAD", "validity_days out of [1, 365]")

    # Validate SPKI is a canonical 91-byte uncompressed NIST P-256 point.
    cc._stdlib_decode_spki_der(spki_der)

    version_ext = _der_tlv(0xA0, _der_int(2))  # v3
    serial_bytes = bytearray(secrets.token_bytes(16))
    serial_bytes[0] = (serial_bytes[0] & 0x7F) | 0x01
    serial_num = _der_int(int.from_bytes(serial_bytes, "big"))
    sig_alg = _der_seq(_OID_ECDSA_WITH_SHA256)
    name_dn = _der_seq(_der_set(_der_seq(_OID_COMMON_NAME, _der_utf8(cn))))

    now = datetime.datetime.now(datetime.timezone.utc)
    validity = _der_seq(
        _der_utc_time(now - datetime.timedelta(minutes=5)),
        _der_utc_time(now + datetime.timedelta(days=validity_days)),
    )

    bc_val = _der_seq(_der_tlv(0x01, b"\xff")) if is_ca else _der_seq()
    ext_bc = _der_seq(_OID_BASIC_CONSTRAINTS, _der_tlv(0x01, b"\xff"), _der_octet_string(bc_val))

    # KeyUsage: digitalSignature (bit 0) for leaf; + keyCertSign (bit 5) when is_ca=True.
    ku_bits = _der_bit_string(b"\x84", unused_bits=2) if is_ca else _der_bit_string(b"\x80", unused_bits=7)
    ext_ku = _der_seq(_OID_KEY_USAGE, _der_tlv(0x01, b"\xff"), _der_octet_string(ku_bits))

    ext_eku = _der_seq(
        _OID_EXT_KEY_USAGE,
        _der_octet_string(_der_seq(_OID_EKU_SERVER_AUTH, _OID_EKU_CLIENT_AUTH)),
    )
    ext_san = _der_seq(
        _OID_SUBJECT_ALT_NAME,
        _der_octet_string(_der_seq(_der_tlv(0x87, b"\x7f\x00\x00\x01"))),
    )
    extensions = _der_tlv(0xA3, _der_seq(ext_bc, ext_ku, ext_eku, ext_san))

    tbs = _der_seq(
        version_ext,
        serial_num,
        sig_alg,
        name_dn,
        validity,
        name_dn,
        spki_der,
        extensions,
    )
    sig_der = cc.ecdsa_p256_sign(priv_pem, tbs, backend=backend)
    cert_der = _der_seq(tbs, sig_alg, _der_bit_string(sig_der, unused_bits=0))
    cert_pem = _pem_wrap_cert(cert_der)
    spki_hex = cc.spki_sha256_hex(spki_der)
    return cert_pem, cert_der, spki_hex


def generate_vr_peer_identity(
    peer_id: str,
    *,
    is_ca: bool = False,
    validity_days: int = 1,
    backend: str | None = None,
) -> VrPeerIdentity:
    """Generate a fresh ECDSA-P256 keypair and X.509 v3 leaf certificate for mTLS."""
    clean_id = _validate_ascii_token(peer_id, "peer_id", max_len=MAX_PEER_ID_LEN)
    priv_pem, spki_der = cc.generate_p256_keypair(backend=backend)
    cert_pem, cert_der, spki_hex = build_self_signed_p256_leaf_cert(
        priv_pem,
        spki_der,
        common_name=clean_id,
        is_ca=is_ca,
        validity_days=validity_days,
        backend=backend,
    )
    return VrPeerIdentity(
        peer_id=clean_id,
        priv_pem=priv_pem,
        spki_der=spki_der,
        spki_sha256_hex=spki_hex,
        cert_der=cert_der,
        cert_pem=cert_pem,
    )


def parse_x509_leaf_der(cert_der: bytes) -> ParsedLeafCert:
    """Strictly parse X.509 v3 DER certificate to extract SPKI SHA-256 and BasicConstraints."""
    if not isinstance(cert_der, (bytes, bytearray)) or not cert_der:
        raise VrCopilotBridgeError("CERT_DER_INVALID", "Peer certificate DER is empty")
    raw = bytes(cert_der)
    tag, cert_seq, _, end = _der_read_tlv(raw, 0)
    if tag != 0x30 or end != len(raw):
        raise VrCopilotBridgeError("CERT_DER_INVALID", "Malformed outer X.509 Certificate SEQUENCE")

    tbs_tag, tbs, _, pos = _der_read_tlv(cert_seq, 0)
    if tbs_tag != 0x30:
        raise VrCopilotBridgeError("CERT_DER_INVALID", "Missing tbsCertificate SEQUENCE")
    # Ensure signatureAlgorithm + signatureValue follow cleanly with no trailing garbage.
    sig_alg_tag, _, _, pos = _der_read_tlv(cert_seq, pos)
    if sig_alg_tag != 0x30:
        raise VrCopilotBridgeError("CERT_DER_INVALID", "Missing Certificate signatureAlgorithm")
    sig_val_tag, _, _, pos = _der_read_tlv(cert_seq, pos)
    if sig_val_tag != 0x03 or pos != len(cert_seq):
        raise VrCopilotBridgeError("CERT_DER_INVALID", "Malformed Certificate signatureValue")

    tpos = 0
    first_tag, first_val, _, next_tpos = _der_read_tlv(tbs, tpos)
    if first_tag == 0xA0:
        vtag, vval, _, vend = _der_read_tlv(first_val, 0)
        if vtag != 0x02 or vend != len(first_val) or len(vval) != 1:
            raise VrCopilotBridgeError("CERT_DER_INVALID", "Invalid X.509 version tag")
        version = vval[0]
        tpos = next_tpos
    else:
        version = 0  # v1

    if version != 2:
        raise VrCopilotBridgeError("CERT_VERSION_INVALID", f"Expected X.509 v3 certificate, got version={version}")

    # Skip serialNumber (INTEGER), signature (SEQUENCE), issuer (SEQUENCE), validity (SEQUENCE), subject (SEQUENCE).
    for expected_tag, label in (
        (0x02, "serialNumber"),
        (0x30, "signature"),
        (0x30, "issuer"),
        (0x30, "validity"),
        (0x30, "subject"),
    ):
        ftag, _, _, tpos = _der_read_tlv(tbs, tpos)
        if ftag != expected_tag:
            raise VrCopilotBridgeError("CERT_DER_INVALID", f"Unexpected tag for {label}")

    spki_tag, _, spki_start, spki_end = _der_read_tlv(tbs, tpos)
    if spki_tag != 0x30:
        raise VrCopilotBridgeError("CERT_DER_INVALID", "Missing SubjectPublicKeyInfo SEQUENCE")
    spki_der = tbs[spki_start:spki_end]
    # Enforce canonical NIST P-256 curve point.
    try:
        cc._stdlib_decode_spki_der(spki_der)
    except Exception as exc:
        raise VrCopilotBridgeError("SPKI_INVALID", f"Invalid peer SPKI: {exc}") from exc
    spki_hex = hashlib.sha256(spki_der).hexdigest()
    tpos = spki_end

    has_bc = False
    is_ca = False
    while tpos < len(tbs):
        etag, eval_bytes, _, tpos = _der_read_tlv(tbs, tpos)
        if etag in (0x81, 0x82):
            continue  # optional issuerUniqueID / subjectUniqueID
        if etag == 0xA3:
            seq_tag, ext_seq, _, seq_end = _der_read_tlv(eval_bytes, 0)
            if seq_tag != 0x30 or seq_end != len(eval_bytes):
                raise VrCopilotBridgeError("CERT_DER_INVALID", "Malformed X.509 extensions SEQUENCE")
            epos = 0
            while epos < len(ext_seq):
                xtag, xbody, _, epos = _der_read_tlv(ext_seq, epos)
                if xtag != 0x30:
                    raise VrCopilotBridgeError("CERT_DER_INVALID", "Malformed X.509 Extension entry")
                oid_tag, _, oid_start, xpos = _der_read_tlv(xbody, 0)
                if oid_tag != 0x06:
                    raise VrCopilotBridgeError("CERT_DER_INVALID", "Extension missing OID")
                oid_tlv = xbody[oid_start:xpos]
                ntag, nval, _, xpos = _der_read_tlv(xbody, xpos)
                if ntag == 0x01:
                    if len(nval) != 1 or nval[0] not in (0x00, 0xFF):
                        raise VrCopilotBridgeError("CERT_DER_INVALID", "Non-canonical Extension critical BOOLEAN")
                    ntag, nval, _, xpos = _der_read_tlv(xbody, xpos)
                if ntag != 0x04 or xpos != len(xbody):
                    raise VrCopilotBridgeError("CERT_DER_INVALID", "Extension missing extnValue OCTET STRING")
                if oid_tlv == _OID_BASIC_CONSTRAINTS:
                    if has_bc:
                        raise VrCopilotBridgeError("CERT_DER_INVALID", "Duplicate BasicConstraints extension")
                    has_bc = True
                    bc_tag, bc_body, _, bc_end = _der_read_tlv(nval, 0)
                    if bc_tag != 0x30 or bc_end != len(nval):
                        raise VrCopilotBridgeError("CERT_DER_INVALID", "Malformed BasicConstraints SEQUENCE")
                    if bc_body:
                        btag, bval, _, _ = _der_read_tlv(bc_body, 0)
                        if btag == 0x01:
                            if len(bval) != 1 or bval[0] not in (0x00, 0xFF):
                                raise VrCopilotBridgeError("CERT_DER_INVALID", "Non-canonical BasicConstraints cA")
                            is_ca = bval[0] == 0xFF
            if tpos != len(tbs):
                raise VrCopilotBridgeError("CERT_DER_INVALID", "Trailing bytes after X.509 extensions")
            break
        raise VrCopilotBridgeError("CERT_DER_INVALID", f"Unexpected TBS field tag 0x{etag:02x}")

    return ParsedLeafCert(
        version=version,
        spki_der=spki_der,
        spki_sha256_hex=spki_hex,
        has_basic_constraints=has_bc,
        is_ca=is_ca,
    )


class DualPinSpkiVerifier:
    """
    Pairwise Dual-Pin leaf-SPKI verifier (ADR-007).
    Enforces chain_length == 1, BasicConstraints CA:FALSE, and constant-time
    {current_pin_sha256, next_pin_sha256} match with zero public CA fallback.
    """

    def __init__(self, current_pin_sha256: str, next_pin_sha256: str | None = None) -> None:
        cur = str(current_pin_sha256 or "").strip().lower()
        nxt = str(next_pin_sha256 if next_pin_sha256 is not None else cur).strip().lower()
        if not _is_hex64(cur) or not _is_hex64(nxt):
            raise VrCopilotBridgeError("SPKI_PIN_INVALID", "SPKI SHA-256 pins must be 64-char lowercase hex")
        self.current_pin_sha256 = cur
        self.next_pin_sha256 = nxt

    def verify_peer_cert_der(self, cert_der: bytes, *, chain_length: int = 1) -> ParsedLeafCert:
        if type(chain_length) is not int or chain_length != 1:
            raise VrCopilotBridgeError(
                "CERT_CHAIN_LEN_INVALID",
                f"FAIL-CLOSED: expected peer chain_length == 1, got {chain_length!r}",
            )
        parsed = parse_x509_leaf_der(cert_der)
        if not parsed.has_basic_constraints or parsed.is_ca:
            raise VrCopilotBridgeError(
                "CA_CERT_FORBIDDEN",
                "FAIL-CLOSED: peer certificate must assert BasicConstraints CA:FALSE",
            )
        match_cur = hmac.compare_digest(parsed.spki_sha256_hex, self.current_pin_sha256)
        match_nxt = hmac.compare_digest(parsed.spki_sha256_hex, self.next_pin_sha256)
        if not (match_cur or match_nxt):
            raise VrCopilotBridgeError(
                "SPKI_PIN_MISMATCH",
                "FAIL-CLOSED: peer leaf SPKI SHA-256 does not match pinned pair",
            )
        return parsed


# ---------------------------------------------------------------------------
# ADR-003 / ADR-007 Safety Telemetry & Command Payload Contracts
# ---------------------------------------------------------------------------

def _require_strict_int(val: Any, name: str, *, min_val: int, max_val: int) -> int:
    if type(val) is not int or val < min_val or val > max_val:
        raise VrCopilotBridgeError("INVALID_COPILOT_PAYLOAD", f"{name} must be int in [{min_val}, {max_val}]")
    return val


def _require_finite_float(val: Any, name: str, *, min_val: float, max_val: float, err_code: str = "INVALID_COPILOT_PAYLOAD") -> float:
    if type(val) is bool or not isinstance(val, (int, float)):
        raise VrCopilotBridgeError(err_code, f"{name} must be a finite number")
    f = float(val)
    if not math.isfinite(f) or f < min_val or f > max_val:
        raise VrCopilotBridgeError(err_code, f"{name}={f!r} outside [{min_val}, {max_val}]")
    return round(0.0 if f == 0.0 else f, 2)


def validate_vr_telemetry(raw: Mapping[str, Any]) -> dict[str, Any]:
    """Validate and normalize Chaos VR safety telemetry enforcing <= 82.0 dBA cap & 0 new permissions."""
    if not isinstance(raw, Mapping):
        raise VrCopilotBridgeError("INVALID_TELEMETRY", "Telemetry must be a mapping")
    audio_cap = _require_finite_float(
        raw.get("audio_cap_dba", AUDIO_CAP_MAX_DBA),
        "audio_cap_dba",
        min_val=AUDIO_CAP_MIN_DBA,
        max_val=AUDIO_CAP_MAX_DBA,
        err_code="AUDIO_CAP_82_DBA_EXCEEDED",
    )
    audio_dba = _require_finite_float(
        raw.get("audio_dba"),
        "audio_dba",
        min_val=0.0,
        max_val=AUDIO_CAP_MAX_DBA,
        err_code="AUDIO_CAP_82_DBA_EXCEEDED",
    )
    if audio_dba > audio_cap:
        raise VrCopilotBridgeError(
            "AUDIO_CAP_82_DBA_EXCEEDED",
            f"Active audio_dba ({audio_dba}) exceeds configured audio_cap_dba ({audio_cap})",
        )
    headroom = round(max(0.0, audio_cap - audio_dba), 2)
    session_duration_s = _require_strict_int(raw.get("session_duration_s", 0), "session_duration_s", min_val=0, max_val=86_400)
    session_cap_min = _require_strict_int(raw.get("session_cap_min", 30), "session_cap_min", min_val=20, max_val=40)
    if session_cap_min not in SESSION_CAP_ALLOWED_MIN:
        raise VrCopilotBridgeError("INVALID_TELEMETRY", f"session_cap_min must be in {sorted(SESSION_CAP_ALLOWED_MIN)}")

    paused = raw.get("paused", False)
    if type(paused) is not bool:
        raise VrCopilotBridgeError("INVALID_TELEMETRY", "paused must be a bool")

    rest_mode = _validate_ascii_token(raw.get("rest_mode", "ACTIVE"), "rest_mode", max_len=32)
    if rest_mode not in ALLOWED_REST_MODES:
        raise VrCopilotBridgeError("INVALID_TELEMETRY", f"Unsupported rest_mode: {rest_mode!r}")

    rest_remaining_s = _require_strict_int(raw.get("rest_remaining_s", 0), "rest_remaining_s", min_val=0, max_val=REST_SANCTUARY_MAX_S)
    sanctuary_world = _validate_ascii_token(raw.get("sanctuary_world", DEFAULT_SANCTUARY_WORLD), "sanctuary_world", max_len=64)
    if sanctuary_world not in ALLOWED_SANCTUARY_WORLDS:
        raise VrCopilotBridgeError("INVALID_TELEMETRY", f"Unsupported sanctuary_world: {sanctuary_world!r}")

    active_world = _validate_ascii_token(raw.get("active_world", "01-caliber-obsidian-cinema"), "active_world", max_len=64)
    thermal_tier = _validate_ascii_token(raw.get("thermal_tier", "NOMINAL"), "thermal_tier", max_len=16)
    if thermal_tier not in ALLOWED_THERMAL_TIERS:
        raise VrCopilotBridgeError("INVALID_TELEMETRY", f"Unsupported thermal_tier: {thermal_tier!r}")

    battery_pct = _require_strict_int(raw.get("battery_pct", 85), "battery_pct", min_val=0, max_val=100)
    fps = _require_strict_int(raw.get("fps", 90), "fps", min_val=0, max_val=240)
    new_perms = raw.get("new_permissions_requested", 0)
    if type(new_perms) is not int or new_perms != 0:
        raise VrCopilotBridgeError("COPPA_NEW_PERMISSION_FORBIDDEN", "Chaos VR permits 0 new camera/mic permissions")

    return {
        "session_duration_s": session_duration_s,
        "session_cap_min": session_cap_min,
        "audio_dba": audio_dba,
        "audio_cap_dba": audio_cap,
        "audio_headroom_dba": headroom,
        "audio_within_82_dba_cap": audio_dba <= AUDIO_CAP_MAX_DBA,
        "paused": paused,
        "rest_mode": rest_mode,
        "rest_remaining_s": rest_remaining_s,
        "sanctuary_world": sanctuary_world,
        "active_world": active_world,
        "thermal_tier": thermal_tier,
        "battery_pct": battery_pct,
        "fps": fps,
        "new_permissions_requested": 0,
    }


def validate_copilot_command_payload(cmd: str, params: Mapping[str, Any] | None = None) -> dict[str, Any]:
    """Validate Dad Co-Pilot command opcode and payload keys fail-closed."""
    clean_cmd = _validate_ascii_token(cmd, "cmd", max_len=64)
    if clean_cmd not in VR_COPILOT_ALLOWED_OPS:
        raise VrCopilotBridgeError("UNKNOWN_COPILOT_COMMAND", f"Command not allowlisted: {clean_cmd!r}")
    raw = {} if params is None else dict(params)
    allowed = _ALLOWED_PARAM_KEYS[clean_cmd]
    extra = sorted(k for k in raw if k not in allowed)
    if extra:
        raise VrCopilotBridgeError("INVALID_COPILOT_PAYLOAD", f"Unknown keys for {clean_cmd}: {extra}")

    normalized: dict[str, Any] = {}
    if clean_cmd == "vr.copilot.status":
        if "peer_id" in raw:
            normalized["peer_id"] = _validate_ascii_token(raw["peer_id"], "peer_id", max_len=MAX_PEER_ID_LEN)
        if "include_audio_headroom" in raw:
            if type(raw["include_audio_headroom"]) is not bool:
                raise VrCopilotBridgeError("INVALID_COPILOT_PAYLOAD", "include_audio_headroom must be bool")
            normalized["include_audio_headroom"] = raw["include_audio_headroom"]
        else:
            normalized["include_audio_headroom"] = True
    elif clean_cmd == "vr.copilot.pause":
        paused = raw.get("paused", True)
        if type(paused) is not bool:
            raise VrCopilotBridgeError("INVALID_COPILOT_PAYLOAD", "paused must be a bool")
        normalized["paused"] = paused
        if "reason" in raw:
            normalized["reason"] = _validate_ascii_token(raw["reason"], "reason", max_len=MAX_REASON_LEN)
    elif clean_cmd == "vr.copilot.rest_sanctuary":
        duration_s = _require_strict_int(
            raw.get("duration_s", REST_SANCTUARY_MIN_S),
            "duration_s",
            min_val=REST_SANCTUARY_MIN_S,
            max_val=REST_SANCTUARY_MAX_S,
        )
        sanctuary_world = _validate_ascii_token(
            raw.get("sanctuary_world", DEFAULT_SANCTUARY_WORLD),
            "sanctuary_world",
            max_len=64,
        )
        if sanctuary_world not in ALLOWED_SANCTUARY_WORLDS:
            raise VrCopilotBridgeError("INVALID_COPILOT_PAYLOAD", f"Unsupported sanctuary_world: {sanctuary_world!r}")
        normalized["duration_s"] = duration_s
        normalized["sanctuary_world"] = sanctuary_world
        if "reason" in raw:
            normalized["reason"] = _validate_ascii_token(raw["reason"], "reason", max_len=MAX_REASON_LEN)
    return normalized


# ---------------------------------------------------------------------------
# Signed ChaosEnvelope v3 + ADR-003 Lease Sealing & Admission
# ---------------------------------------------------------------------------

def build_copilot_campaign_lease(
    *,
    campaign_id: str,
    steps: list[dict[str, Any]],
    target_nickname: str,
    target_device_spki_sha256: str,
    owner_kid: str = "",
    ttl_ms: int = 120_000,
    now_ms: int | None = None,
    allowed_sub_actions: tuple[str, ...] = ("vr.copilot.pause", "vr.copilot.rest_sanctuary"),
) -> cc.CampaignApprovalLease:
    """Create an ADR-003 single-upfront-approval CampaignApprovalLease for Dad Co-Pilot mutations."""
    issued = int(now_ms if now_ms is not None else round(time.time() * 1000))
    steps_sha = cc.compute_steps_sha256({"steps": steps})
    plan_sha = cc.compute_plan_digest_sha256({"campaign_id": campaign_id, "steps_sha256": steps_sha})
    return cc.CampaignApprovalLease(
        campaign_id=campaign_id,
        plan_digest_sha256=plan_sha,
        steps_sha256=steps_sha,
        issued_at_ms=issued,
        expires_at_ms=issued + int(ttl_ms),
        target_nickname=target_nickname.strip().lower(),
        target_slot="mobile",
        target_device_spki_sha256=target_device_spki_sha256.strip().lower(),
        owner_kid=owner_kid,
        phase="EXECUTE_SILENTLY",
        max_approval_budget=MAX_APPROVALS,
        approvals_consumed=1,
        mid_run_approval_policy="FORBIDDEN",
        post_run_approval_policy="FORBIDDEN",
        unexpected_policy="SKIP_AND_DEFER_TO_END_REPORT",
        allowed_sub_actions=tuple(allowed_sub_actions),
        steps=tuple(steps),
    )


def seal_copilot_command(
    cmd: str,
    params: Mapping[str, Any] | None,
    vault: dict[str, Any],
    *,
    target_nickname: str,
    target_device_spki_sha256: str,
    session_id: str,
    seq: int,
    campaign_lease: cc.CampaignApprovalLease | dict[str, Any] | None = None,
    ttl_ms: int = 60_000,
    now_ms: int | None = None,
    backend: str | None = None,
) -> dict[str, Any]:
    """Seal a validated Dad Co-Pilot command into a signed ChaosEnvelope v3."""
    normalized = validate_copilot_command_payload(cmd, params)
    step = {"cmd": cmd, **normalized}
    task_dict = {"steps": [step]}

    if cmd in VR_COPILOT_READONLY_OPS:
        return cc.seal_task_envelope_v3(
            task_dict,
            vault,
            target_nickname=target_nickname,
            target_slot="mobile",
            target_device_spki_sha256=target_device_spki_sha256,
            batch_preauthorized=False,
            session_id=session_id,
            seq=seq,
            ttl_ms=ttl_ms,
            now_ms=now_ms,
            strict_cmd_check=True,
            backend=backend,
            phase="INVESTIGATE",
            campaign_lease=None,
        )

    if campaign_lease is None:
        raise VrCopilotBridgeError(
            "UNLEASED_MUTATION_FORBIDDEN",
            f"Mutating Dad Co-Pilot command {cmd!r} requires an active CampaignApprovalLease",
        )

    return cc.seal_task_envelope_v3(
        task_dict,
        vault,
        target_nickname=target_nickname,
        target_slot="mobile",
        target_device_spki_sha256=target_device_spki_sha256,
        batch_preauthorized=True,
        session_id=session_id,
        seq=seq,
        ttl_ms=ttl_ms,
        now_ms=now_ms,
        strict_cmd_check=True,
        backend=backend,
        phase="EXECUTE_SILENTLY",
        campaign_lease=campaign_lease,
    )


def open_and_authorize_copilot_command(
    envelope_dict: Any,
    *,
    owner_pub_spki_b64: str,
    e2ee_key: bytes | str,
    expected_owner_hash: str,
    expected_target_nickname: str,
    expected_device_spki_sha256: str,
    replay_cache: cc.BoundedReplayCache,
    revoked_spkis: set[str] | frozenset[str] | None = None,
    now_ms: int | None = None,
    backend: str | None = None,
) -> tuple[str, dict[str, Any], int]:
    """
    Fail-closed ChaosEnvelope v3 verification & ADR-003 lease enforcement for Dad Co-Pilot commands.
    Returns (cmd, normalized_params, approvals_consumed).
    """
    if not isinstance(envelope_dict, dict):
        raise VrCopilotBridgeError("UNSIGNED_ENVELOPE_FORBIDDEN", "Envelope must be a signed ChaosEnvelope v3 object")
    if envelope_dict.get("v") != 3 or not isinstance(envelope_dict.get("sig_b64"), str) or not envelope_dict["sig_b64"].strip():
        raise VrCopilotBridgeError(
            "UNSIGNED_ENVELOPE_FORBIDDEN",
            "Unsigned or non-v3 Dad Co-Pilot command rejected fail-closed",
        )

    raw_phase = envelope_dict.get("phase")
    clean_phase = raw_phase.strip().upper() if isinstance(raw_phase, str) else ""
    if clean_phase not in ("INVESTIGATE", "EXECUTE_SILENTLY"):
        raise VrCopilotBridgeError(
            "UNLEASED_MUTATION_FORBIDDEN",
            f"Unsupported or missing envelope phase: {raw_phase!r}",
        )

    raw_lease = envelope_dict.get("campaign_lease")
    if clean_phase == "EXECUTE_SILENTLY" and not isinstance(raw_lease, dict):
        raise VrCopilotBridgeError(
            "UNLEASED_MUTATION_FORBIDDEN",
            "EXECUTE_SILENTLY Dad Co-Pilot command requires a signed CampaignApprovalLease",
        )

    try:
        task_dict, _ = cc.open_and_verify_envelope_v3_with_lease(
            envelope_dict,
            owner_pub_spki_b64=owner_pub_spki_b64,
            e2ee_key=e2ee_key,
            expected_owner_hash=expected_owner_hash,
            replay_cache=replay_cache,
            expected_target_nickname=expected_target_nickname,
            expected_target_slot="mobile",
            expected_device_spki_sha256=expected_device_spki_sha256,
            revoked_spkis=revoked_spkis,
            now_ms=now_ms,
            backend=backend,
        )
    except cc.ChaosSecurityError as exc:
        raise VrCopilotBridgeError(exc.code, str(exc)) from exc

    steps = task_dict.get("steps")
    if not isinstance(steps, list) or len(steps) != 1 or not isinstance(steps[0], dict):
        raise VrCopilotBridgeError("INVALID_COPILOT_PAYLOAD", "Dad Co-Pilot envelope must carry exactly one command step")

    step = dict(steps[0])
    cmd = step.pop("cmd", "")
    normalized = validate_copilot_command_payload(cmd, step)

    if cmd in VR_COPILOT_READONLY_OPS:
        return cmd, normalized, 0

    # Mutating command: enforce ADR-003 lease strictly (never allowed under Phase 0 INVESTIGATE).
    if clean_phase != "EXECUTE_SILENTLY" or not isinstance(raw_lease, dict):
        raise VrCopilotBridgeError(
            "UNLEASED_MUTATION_FORBIDDEN",
            f"Mutating command {cmd!r} requires EXECUTE_SILENTLY + CampaignApprovalLease",
        )
    try:
        lease_obj = cc.CampaignApprovalLease.from_dict(
            raw_lease,
            target_nickname=expected_target_nickname,
            target_slot="mobile",
            target_device_spki_sha256=expected_device_spki_sha256,
            phase="EXECUTE_SILENTLY",
        )
    except cc.ChaosSecurityError as exc:
        raise VrCopilotBridgeError(exc.code, str(exc)) from exc

    if lease_obj.allowed_sub_actions and cmd not in lease_obj.allowed_sub_actions:
        raise VrCopilotBridgeError(
            "LEASE_SCOPE_VIOLATION",
            f"Command {cmd!r} outside CampaignApprovalLease allowed_sub_actions",
        )
    return cmd, normalized, 1


# ---------------------------------------------------------------------------
# Live Chaos VR Safety Session State & Loopback TLSv1.3 mTLS Server / Client
# ---------------------------------------------------------------------------

@dataclass
class VrCopilotSessionState:
    """Thread-safe Chaos VR safety state governed by Dad Co-Pilot commands."""

    peer_id: str = "dev-vr-000000000001"
    session_duration_s: int = 840
    session_cap_min: int = 30
    audio_dba: float = 74.5
    audio_cap_dba: float = AUDIO_CAP_MAX_DBA
    paused: bool = False
    rest_mode: str = "ACTIVE"
    rest_remaining_s: int = 0
    sanctuary_world: str = DEFAULT_SANCTUARY_WORLD
    active_world: str = "01-caliber-obsidian-cinema"
    thermal_tier: str = "NOMINAL"
    battery_pct: int = 86
    fps: int = 90
    last_reason: str = ""
    _lock: threading.Lock = field(default_factory=threading.Lock, init=False, repr=False)

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            return validate_vr_telemetry({
                "session_duration_s": self.session_duration_s,
                "session_cap_min": self.session_cap_min,
                "audio_dba": self.audio_dba,
                "audio_cap_dba": self.audio_cap_dba,
                "paused": self.paused,
                "rest_mode": self.rest_mode,
                "rest_remaining_s": self.rest_remaining_s,
                "sanctuary_world": self.sanctuary_world,
                "active_world": self.active_world,
                "thermal_tier": self.thermal_tier,
                "battery_pct": self.battery_pct,
                "fps": self.fps,
                "new_permissions_requested": 0,
            })

    def apply_command(self, cmd: str, params: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            if cmd == "vr.copilot.pause":
                self.paused = bool(params["paused"])
                if not self.paused and self.rest_mode == "REST_BREAK_20S":
                    self.rest_mode = "ACTIVE"
                    self.rest_remaining_s = 0
                if "reason" in params:
                    self.last_reason = str(params["reason"])
            elif cmd == "vr.copilot.rest_sanctuary":
                self.rest_mode = "REST_BREAK_20S"
                self.rest_remaining_s = int(params["duration_s"])
                self.sanctuary_world = str(params["sanctuary_world"])
                self.active_world = self.sanctuary_world
                self.paused = True
                if "reason" in params:
                    self.last_reason = str(params["reason"])
            elif cmd != "vr.copilot.status":
                raise VrCopilotBridgeError("UNKNOWN_COPILOT_COMMAND", f"Unsupported command: {cmd!r}")
        return self.snapshot()


def _recv_exact(sock: socket.socket, count: int) -> bytes:
    chunks: list[bytes] = []
    remaining = count
    while remaining > 0:
        data = sock.recv(remaining)
        if not data:
            raise VrCopilotBridgeError("WIRE_EOF", "Connection closed before frame completed")
        chunks.append(data)
        remaining -= len(data)
    return b"".join(chunks)


def _recv_json_frame(sock: socket.socket) -> Any:
    header = _recv_exact(sock, 4)
    (length,) = struct.unpack("!I", header)
    if length == 0 or length > MAX_WIRE_MESSAGE_BYTES:
        raise VrCopilotBridgeError("WIRE_FRAME_SIZE_INVALID", f"Frame length {length} outside (0, {MAX_WIRE_MESSAGE_BYTES}]")
    payload = _recv_exact(sock, length)
    try:
        return json.loads(payload.decode("utf-8"))
    except Exception as exc:
        raise VrCopilotBridgeError("WIRE_JSON_INVALID", f"Invalid UTF-8 JSON frame: {exc}") from exc


def _send_json_frame(sock: socket.socket, obj: Mapping[str, Any]) -> None:
    raw = json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    if len(raw) > MAX_WIRE_MESSAGE_BYTES:
        raise VrCopilotBridgeError("WIRE_FRAME_SIZE_INVALID", "Outgoing frame exceeds MAX_WIRE_MESSAGE_BYTES")
    sock.sendall(struct.pack("!I", len(raw)) + raw)


def _write_temp_pem_pair(tmp_dir: Path, prefix: str, cert_pem: str, priv_pem: str) -> tuple[Path, Path]:
    cert_path = tmp_dir / f"{prefix}.crt"
    key_path = tmp_dir / f"{prefix}.key"
    cert_path.write_text(cert_pem, encoding="utf-8")
    fd = os.open(str(key_path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, priv_pem.encode("utf-8"))
    finally:
        os.close(fd)
    return cert_path, key_path


def _verify_tls_peer_socket(tls_sock: ssl.SSLSocket, verifier: DualPinSpkiVerifier) -> ParsedLeafCert:
    proto = tls_sock.version()
    if proto != VR_COPILOT_REQUIRED_TLS_PROTOCOL:
        raise VrCopilotBridgeError(
            "TLS_PROTOCOL_INVALID",
            f"FAIL-CLOSED: required {VR_COPILOT_REQUIRED_TLS_PROTOCOL}, got {proto!r}",
        )
    peer_der = tls_sock.getpeercert(binary_form=True)
    if not peer_der:
        raise VrCopilotBridgeError("CERT_DER_INVALID", "Peer failed to present mTLS leaf certificate")
    chain_len = 1
    get_chain = getattr(tls_sock, "get_verified_chain", None)
    if callable(get_chain):
        chain = get_chain()
        chain_len = len(chain) if chain is not None else 0
    return verifier.verify_peer_cert_der(peer_der, chain_length=chain_len)


class VrDadCopilotBridgeServer:
    """
    Loopback-only TLSv1.3 mTLS Chaos VR Dad Co-Pilot Server Fixture / Runtime.

    Enforces pairwise dual-pin leaf-SPKI mTLS (`TLSv1.3`, `CERT_REQUIRED`, `CA:FALSE`,
    zero public CAs) AND `ChaosEnvelope v3` + ADR-003 `CampaignApprovalLease` admission.
    """

    def __init__(
        self,
        *,
        server_identity: VrPeerIdentity,
        pinned_client_certs_pem: tuple[str, ...],
        client_spki_verifier: DualPinSpkiVerifier,
        owner_pub_spki_b64: str,
        e2ee_key: bytes | str,
        expected_owner_hash: str,
        target_nickname: str,
        state: VrCopilotSessionState | None = None,
        host: str = VR_COPILOT_LOOPBACK_HOST,
        port: int = 0,
        socket_timeout_s: float = 5.0,
        revoked_spkis: set[str] | frozenset[str] | None = None,
    ) -> None:
        self._bind_host = _validate_loopback_host(host, bind_mode=True)
        self._requested_port = int(port)
        self._server_identity = server_identity
        self._client_verifier = client_spki_verifier
        self._owner_pub_spki_b64 = owner_pub_spki_b64
        self._e2ee_key = e2ee_key
        self._expected_owner_hash = expected_owner_hash
        self._target_nickname = target_nickname.strip().lower()
        self._revoked_spkis = frozenset(revoked_spkis or ())
        self._socket_timeout_s = float(socket_timeout_s)
        self.state = state if state is not None else VrCopilotSessionState(peer_id=server_identity.peer_id)
        self.replay_cache = cc.BoundedReplayCache(max_entries=512)
        self.rejected_handshakes: int = 0

        self._tmp_dir = Path(tempfile.mkdtemp(prefix="cc_vr_copilot_srv_"))
        os.chmod(self._tmp_dir, 0o700)
        try:
            cert_path, key_path = _write_temp_pem_pair(
                self._tmp_dir, "server", server_identity.cert_pem, server_identity.priv_pem
            )
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.minimum_version = ssl.TLSVersion.TLSv1_3
            ctx.maximum_version = ssl.TLSVersion.TLSv1_3
            ctx.load_cert_chain(str(cert_path), str(key_path))
            cadata = "\n".join(c.strip() for c in pinned_client_certs_pem if c and c.strip())
            if not cadata:
                raise VrCopilotBridgeError("SPKI_PIN_INVALID", "At least one pinned client leaf cert PEM is required")
            ctx.load_verify_locations(cadata=cadata)
            ctx.verify_mode = ssl.CERT_REQUIRED
            ctx.verify_flags |= ssl.VERIFY_X509_STRICT
            self._ssl_ctx = ctx
        except Exception:
            self._cleanup_tmp()
            raise

        self._listen_sock: socket.socket | None = None
        self._stop_event = threading.Event()
        self._accept_thread: threading.Thread | None = None
        self._worker_threads: list[threading.Thread] = []
        self._worker_lock = threading.Lock()
        self.port: int = 0

    def _cleanup_tmp(self) -> None:
        try:
            for item in self._tmp_dir.iterdir():
                try:
                    item.unlink()
                except OSError:
                    pass
            self._tmp_dir.rmdir()
        except OSError:
            pass

    def start(self) -> tuple[str, int]:
        if self._listen_sock is not None:
            return self._bind_host, self.port
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((self._bind_host, self._requested_port))
        sock.listen(16)
        sock.settimeout(0.25)
        self._listen_sock = sock
        self.port = int(sock.getsockname()[1])
        self._stop_event.clear()
        self._accept_thread = threading.Thread(target=self._accept_loop, name="vr-copilot-mtls-accept", daemon=True)
        self._accept_thread.start()
        return self._bind_host, self.port

    def _accept_loop(self) -> None:
        assert self._listen_sock is not None
        while not self._stop_event.is_set():
            try:
                raw_conn, _ = self._listen_sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            worker = threading.Thread(
                target=self._handle_connection,
                args=(raw_conn,),
                name="vr-copilot-mtls-conn",
                daemon=True,
            )
            with self._worker_lock:
                self._worker_threads = [t for t in self._worker_threads if t.is_alive()]
                self._worker_threads.append(worker)
            worker.start()

    def _handle_connection(self, raw_conn: socket.socket) -> None:
        raw_conn.settimeout(self._socket_timeout_s)
        try:
            with self._ssl_ctx.wrap_socket(raw_conn, server_side=True) as tls_sock:
                try:
                    _verify_tls_peer_socket(tls_sock, self._client_verifier)
                except VrCopilotBridgeError as exc:
                    self.rejected_handshakes += 1
                    _send_json_frame(tls_sock, {"ok": False, "error_code": exc.code, "error": str(exc)})
                    return

                try:
                    envelope = _recv_json_frame(tls_sock)
                    cmd, params, approvals_used = open_and_authorize_copilot_command(
                        envelope,
                        owner_pub_spki_b64=self._owner_pub_spki_b64,
                        e2ee_key=self._e2ee_key,
                        expected_owner_hash=self._expected_owner_hash,
                        expected_target_nickname=self._target_nickname,
                        expected_device_spki_sha256=self._server_identity.spki_sha256_hex,
                        replay_cache=self.replay_cache,
                        revoked_spkis=self._revoked_spkis,
                    )
                    telemetry = self.state.apply_command(cmd, params)
                    response: dict[str, Any] = {
                        "ok": True,
                        "cmd": cmd,
                        "approvals_consumed": approvals_used,
                        "max_approvals": MAX_APPROVALS,
                        "mid_run_approvals_allowed": MID_RUN_APPROVALS_ALLOWED,
                        "post_run_approvals_allowed": POST_RUN_APPROVALS_ALLOWED,
                        "telemetry": telemetry,
                    }
                except VrCopilotBridgeError as exc:
                    response = {
                        "ok": False,
                        "error_code": exc.code,
                        "error": str(exc),
                    }
                _send_json_frame(tls_sock, response)
        except (ssl.SSLError, OSError):
            self.rejected_handshakes += 1
        finally:
            try:
                raw_conn.close()
            except OSError:
                pass

    def close(self) -> None:
        self._stop_event.set()
        if self._listen_sock is not None:
            try:
                self._listen_sock.close()
            except OSError:
                pass
            self._listen_sock = None
        if self._accept_thread is not None:
            self._accept_thread.join(timeout=2.0)
            self._accept_thread = None
        with self._worker_lock:
            workers = list(self._worker_threads)
            self._worker_threads.clear()
        for w in workers:
            w.join(timeout=2.0)
        self._cleanup_tmp()

    def __enter__(self) -> "VrDadCopilotBridgeServer":
        self.start()
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()


class VrDadCopilotBridgeClient:
    """
    Zero-Trust TLSv1.3 mTLS Dad Co-Pilot Client for Chaos Control.

    Pins server leaf SPKI via DualPinSpkiVerifier (zero public CAs) and seals every
    command into a signed `ChaosEnvelope v3` with ADR-003 single-upfront-approval leases.
    """

    def __init__(
        self,
        *,
        host: str = VR_COPILOT_LOOPBACK_HOST,
        port: int,
        client_identity: VrPeerIdentity,
        pinned_server_certs_pem: tuple[str, ...],
        server_spki_verifier: DualPinSpkiVerifier,
        vault: dict[str, Any],
        target_nickname: str,
        target_device_spki_sha256: str,
        session_id: str = "vr-copilot-session",
        timeout_s: float = 5.0,
    ) -> None:
        self._host = _validate_loopback_host(host, bind_mode=False)
        self._port = _require_strict_int(port, "port", min_val=1, max_val=65_535)
        self._client_identity = client_identity
        self._server_verifier = server_spki_verifier
        self._vault = vault
        self._target_nickname = target_nickname.strip().lower()
        self._target_device_spki_sha256 = target_device_spki_sha256.strip().lower()
        self._session_id = _validate_ascii_token(session_id, "session_id", max_len=64)
        self._timeout_s = float(timeout_s)
        self._seq_lock = threading.Lock()
        self._seq = 0

        self._tmp_dir = Path(tempfile.mkdtemp(prefix="cc_vr_copilot_cli_"))
        os.chmod(self._tmp_dir, 0o700)
        try:
            cert_path, key_path = _write_temp_pem_pair(
                self._tmp_dir, "client", client_identity.cert_pem, client_identity.priv_pem
            )
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.minimum_version = ssl.TLSVersion.TLSv1_3
            ctx.maximum_version = ssl.TLSVersion.TLSv1_3
            ctx.check_hostname = False
            ctx.load_cert_chain(str(cert_path), str(key_path))
            cadata = "\n".join(c.strip() for c in pinned_server_certs_pem if c and c.strip())
            if not cadata:
                raise VrCopilotBridgeError("SPKI_PIN_INVALID", "At least one pinned server leaf cert PEM is required")
            ctx.load_verify_locations(cadata=cadata)
            ctx.verify_mode = ssl.CERT_REQUIRED
            ctx.verify_flags |= ssl.VERIFY_X509_STRICT
            self._ssl_ctx = ctx
        except Exception:
            self._cleanup_tmp()
            raise

    def _cleanup_tmp(self) -> None:
        try:
            for item in self._tmp_dir.iterdir():
                try:
                    item.unlink()
                except OSError:
                    pass
            self._tmp_dir.rmdir()
        except OSError:
            pass

    def close(self) -> None:
        self._cleanup_tmp()

    def __enter__(self) -> "VrDadCopilotBridgeClient":
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()

    def _next_seq(self) -> int:
        with self._seq_lock:
            self._seq += 1
            return self._seq

    def send_raw_envelope(self, envelope: Mapping[str, Any]) -> dict[str, Any]:
        """Send an already-constructed envelope over real TLSv1.3 dual-pin mTLS."""
        with socket.create_connection((self._host, self._port), timeout=self._timeout_s) as raw:
            with self._ssl_ctx.wrap_socket(raw, server_hostname=self._host) as tls_sock:
                _verify_tls_peer_socket(tls_sock, self._server_verifier)
                _send_json_frame(tls_sock, envelope)
                resp = _recv_json_frame(tls_sock)
                if not isinstance(resp, dict):
                    raise VrCopilotBridgeError("WIRE_JSON_INVALID", "Server response must be a JSON object")
                if resp.get("ok") is True and isinstance(resp.get("telemetry"), dict):
                    resp["telemetry"] = validate_vr_telemetry(resp["telemetry"])
                return resp

    def get_status(self, *, peer_id: str | None = None, include_audio_headroom: bool = True) -> dict[str, Any]:
        params: dict[str, Any] = {"include_audio_headroom": include_audio_headroom}
        if peer_id is not None:
            params["peer_id"] = peer_id
        env = seal_copilot_command(
            "vr.copilot.status",
            params,
            self._vault,
            target_nickname=self._target_nickname,
            target_device_spki_sha256=self._target_device_spki_sha256,
            session_id=self._session_id,
            seq=self._next_seq(),
        )
        return self.send_raw_envelope(env)

    def set_pause(
        self,
        *,
        paused: bool = True,
        reason: str = "parent_remote_pause",
        campaign_lease: cc.CampaignApprovalLease | dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        params: dict[str, Any] = {"paused": paused, "reason": reason}
        env = seal_copilot_command(
            "vr.copilot.pause",
            params,
            self._vault,
            target_nickname=self._target_nickname,
            target_device_spki_sha256=self._target_device_spki_sha256,
            session_id=self._session_id,
            seq=self._next_seq(),
            campaign_lease=campaign_lease,
        )
        return self.send_raw_envelope(env)

    def trigger_rest_sanctuary(
        self,
        *,
        duration_s: int = REST_SANCTUARY_MIN_S,
        sanctuary_world: str = DEFAULT_SANCTUARY_WORLD,
        reason: str = "parent_20_20_20_rest",
        campaign_lease: cc.CampaignApprovalLease | dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        params: dict[str, Any] = {
            "duration_s": duration_s,
            "sanctuary_world": sanctuary_world,
            "reason": reason,
        }
        env = seal_copilot_command(
            "vr.copilot.rest_sanctuary",
            params,
            self._vault,
            target_nickname=self._target_nickname,
            target_device_spki_sha256=self._target_device_spki_sha256,
            session_id=self._session_id,
            seq=self._next_seq(),
            campaign_lease=campaign_lease,
        )
        return self.send_raw_envelope(env)
