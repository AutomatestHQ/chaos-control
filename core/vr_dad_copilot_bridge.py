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
  - Loopback-only server/client transport guard (`127.0.0.1` / `::1` with post-connect peer-IP
    `ipaddress.is_loopback` verification; `SO_EXCLUSIVEADDRUSE` on Windows).
  - Mandatory TLSv1.3 mutual authentication (`CERT_REQUIRED` + `VERIFY_X509_STRICT`, zero public CAs).
  - Temp PEM material written with `O_CREAT|O_EXCL|O_NOFOLLOW`, write-all loop, `0600` permissions,
    and immediately purged in `finally:` right after `SSLContext.load_cert_chain()` copies it into
    OpenSSL memory (zero persistent key files on disk).
  - Dual-pin leaf-SPKI SHA-256 verification (`chain_length == 1`, `BasicConstraints critical CA:FALSE`,
    `KeyUsage` without `keyCertSign`, UTC validity window, canonical P-256 ECDSA self-signature,
    `revoked_spkis` fail-closed check, and constant-time `{current_pin_sha256, next_pin_sha256}` match).
  - Every command travels inside a signed `ChaosEnvelope v3` (`ECDSA-P256 + HKDF-SHA256 + AES-256-GCM`;
    ChaosEnvelope v3 slot taxonomy binds VR headsets to `target_slot="mobile"` while fleet metadata
    classifies them as `slot="vr"`).
  - Non-evicting TTL-bounded replay guard + `ApprovalBudgetGuard` enforce `MAX_APPROVALS = 1` per
    campaign and fail closed on replay, cache saturation, or plan-digest drift.
"""

from __future__ import annotations

import base64
import datetime
import hashlib
import hmac
import ipaddress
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
_ALLOWED_LOOPBACK_HOSTS: frozenset[str] = frozenset({"127.0.0.1", "::1", "localhost"})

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
DEFAULT_MAX_CONCURRENT_CONNECTIONS: int = 16
REPLAY_NONCE_TTL_MS: int = cc.MAX_CAMPAIGN_LEASE_TTL_MS + cc.MAX_FUTURE_SKEW_MS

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


def _normalize_revoked_spkis(revoked_spkis: set[str] | frozenset[str] | list[str] | tuple[str, ...] | None) -> frozenset[str]:
    if not revoked_spkis:
        return frozenset()
    out: set[str] = set()
    for item in revoked_spkis:
        clean = str(item or "").strip().lower()
        if not _is_hex64(clean):
            raise VrCopilotBridgeError("SPKI_PIN_INVALID", f"Invalid revoked SPKI digest: {item!r}")
        out.add(clean)
    return frozenset(out)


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


def _assert_socket_peer_loopback(sock: socket.socket) -> None:
    try:
        peer_addr = sock.getpeername()
        ip_str = str(peer_addr[0]).split("%", 1)[0]
        ip_obj = ipaddress.ip_address(ip_str)
    except Exception as exc:
        raise VrCopilotBridgeError("LOOPBACK_BIND_REQUIRED", f"Unable to verify loopback peer IP: {exc}") from exc
    if not ip_obj.is_loopback:
        raise VrCopilotBridgeError("LOOPBACK_BIND_REQUIRED", f"Non-loopback peer IP rejected: {ip_str!r}")


# ---------------------------------------------------------------------------
# Non-Evicting TTL Replay Guard (compatible with chaos_crypto._check_replay_generic)
# ---------------------------------------------------------------------------

class NonEvictingCopilotReplayCache(cc.BoundedReplayCache):
    """
    Thread-safe fail-closed replay cache for Dad Co-Pilot envelopes.
    Purges ONLY expired nonces (never FIFO-evicts unexpired nonces) and enforces
    monotonic per-session sequence watermarks.
    """

    def __init__(self, max_entries: int = 4096, nonce_ttl_ms: int = REPLAY_NONCE_TTL_MS) -> None:
        super().__init__(max_entries=max_entries)
        self.nonce_ttl_ms = int(nonce_ttl_ms)
        self._nonce_expiry: dict[str, int] = {}
        self._session_expiry: dict[str, int] = {}

    def _purge_expired_unlocked(self, now_ms: int) -> None:
        expired_nonces = [k for k, exp in self._nonce_expiry.items() if exp <= now_ms]
        for k in expired_nonces:
            del self._nonce_expiry[k]
            self._nonce_set.discard(k)
        expired_sessions = [sid for sid, exp in self._session_expiry.items() if exp <= now_ms]
        for sid in expired_sessions:
            del self._session_expiry[sid]
            self._session_seq.pop(sid, None)

    def _assert_capacity_unlocked(self, session_id: str) -> None:
        if len(self._nonce_expiry) >= self.max_entries:
            raise cc.ChaosSecurityError(
                "ERR_COPILOT_REPLAY_CACHE_FULL",
                "Co-Pilot replay cache full; unexpired nonces cannot be evicted",
            )
        if session_id not in self._session_seq and len(self._session_seq) >= self.max_entries:
            raise cc.ChaosSecurityError(
                "ERR_COPILOT_REPLAY_CACHE_FULL",
                "Co-Pilot session watermark table full; cannot evict active session state",
            )

    def check(self, nonce_b64: str, session_id: str, seq: int) -> None:
        now_ms = int(round(time.time() * 1000))
        with self._lock:
            self._purge_expired_unlocked(now_ms)
            self._check_unlocked(nonce_b64, session_id, seq)
            self._assert_capacity_unlocked(session_id)

    def commit(self, nonce_b64: str, session_id: str, seq: int) -> None:
        now_ms = int(round(time.time() * 1000))
        with self._lock:
            self._purge_expired_unlocked(now_ms)
            self._check_unlocked(nonce_b64, session_id, seq)
            self._assert_capacity_unlocked(session_id)
            expiry = now_ms + self.nonce_ttl_ms
            self._nonce_expiry[nonce_b64] = expiry
            self._nonce_set.add(nonce_b64)
            self._session_seq[session_id] = seq
            self._session_seq.move_to_end(session_id)
            self._session_expiry[session_id] = expiry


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


def _parse_der_time(tag: int, val: bytes) -> datetime.datetime:
    try:
        text = val.decode("ascii")
        if tag == 0x17 and len(text) == 13 and text.endswith("Z") and text[:-1].isdigit() and text[:-1].isascii():
            yy = int(text[0:2])
            year = 2000 + yy if yy < 50 else 1900 + yy
            return datetime.datetime(
                year,
                int(text[2:4]),
                int(text[4:6]),
                int(text[6:8]),
                int(text[8:10]),
                int(text[10:12]),
                tzinfo=datetime.timezone.utc,
            )
        if tag == 0x18 and len(text) == 15 and text.endswith("Z") and text[:-1].isdigit() and text[:-1].isascii():
            return datetime.datetime(
                int(text[0:4]),
                int(text[4:6]),
                int(text[6:8]),
                int(text[8:10]),
                int(text[10:12]),
                int(text[12:14]),
                tzinfo=datetime.timezone.utc,
            )
    except Exception as exc:
        raise VrCopilotBridgeError("CERT_DER_INVALID", f"Invalid X.509 validity timestamp: {exc}") from exc
    raise VrCopilotBridgeError("CERT_DER_INVALID", f"Unsupported X.509 time tag 0x{tag:02x}")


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
    has_bc: bool
    basic_constraints_critical: bool
    is_ca: bool
    has_key_cert_sign: bool
    has_digital_signature: bool
    is_self_issued: bool
    not_before: datetime.datetime
    not_after: datetime.datetime


def build_self_signed_p256_leaf_cert(
    priv_pem: str,
    spki_der: bytes,
    *,
    common_name: str,
    is_ca: bool = False,
    validity_days: int = 1,
    not_before_utc: datetime.datetime | None = None,
    not_after_utc: datetime.datetime | None = None,
    backend: str | None = None,
) -> tuple[str, bytes, str]:
    """Build a pure-stdlib X.509 v3 self-signed ECDSA-P256 leaf certificate (CA:FALSE by default)."""
    cn = _validate_ascii_token(common_name, "common_name", max_len=MAX_PEER_ID_LEN)
    if type(is_ca) is not bool:
        raise VrCopilotBridgeError("INVALID_COPILOT_PAYLOAD", "is_ca must be a bool")
    if type(validity_days) is not int or validity_days < 1 or validity_days > 365:
        raise VrCopilotBridgeError("INVALID_COPILOT_PAYLOAD", "validity_days out of [1, 365]")

    cc._stdlib_decode_spki_der(spki_der)

    version_ext = _der_tlv(0xA0, _der_int(2))  # v3
    serial_bytes = bytearray(secrets.token_bytes(16))
    serial_bytes[0] = (serial_bytes[0] & 0x7F) | 0x01
    serial_num = _der_int(int.from_bytes(serial_bytes, "big"))
    sig_alg = _der_seq(_OID_ECDSA_WITH_SHA256)
    name_dn = _der_seq(_der_set(_der_seq(_OID_COMMON_NAME, _der_utf8(cn))))

    now = datetime.datetime.now(datetime.timezone.utc)
    nb = not_before_utc if not_before_utc is not None else (now - datetime.timedelta(minutes=5))
    na = not_after_utc if not_after_utc is not None else (now + datetime.timedelta(days=validity_days))
    validity = _der_seq(_der_utc_time(nb), _der_utc_time(na))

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
    not_before_utc: datetime.datetime | None = None,
    not_after_utc: datetime.datetime | None = None,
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
        not_before_utc=not_before_utc,
        not_after_utc=not_after_utc,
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


def parse_x509_leaf_der(
    cert_der: bytes,
    *,
    now_utc: datetime.datetime | None = None,
    verify_self_signature: bool = True,
) -> ParsedLeafCert:
    """Strictly parse & validate an X.509 v3 ECDSA-P256 self-signed leaf certificate."""
    if not isinstance(cert_der, (bytes, bytearray)) or not cert_der:
        raise VrCopilotBridgeError("CERT_DER_INVALID", "Peer certificate DER is empty")
    raw = bytes(cert_der)
    tag, cert_seq, _, end = _der_read_tlv(raw, 0)
    if tag != 0x30 or end != len(raw):
        raise VrCopilotBridgeError("CERT_DER_INVALID", "Malformed outer X.509 Certificate SEQUENCE")

    tbs_tag, tbs, tbs_start, pos = _der_read_tlv(cert_seq, 0)
    if tbs_tag != 0x30:
        raise VrCopilotBridgeError("CERT_DER_INVALID", "Missing tbsCertificate SEQUENCE")
    tbs_full_tlv = cert_seq[tbs_start:pos]

    sig_alg_tag, outer_sig_alg_body, _, pos = _der_read_tlv(cert_seq, pos)
    if sig_alg_tag != 0x30 or outer_sig_alg_body != _OID_ECDSA_WITH_SHA256:
        raise VrCopilotBridgeError("CERT_SIG_ALG_INVALID", "Outer signatureAlgorithm must be ecdsa-with-SHA256")

    sig_val_tag, sig_bits, _, pos = _der_read_tlv(cert_seq, pos)
    if sig_val_tag != 0x03 or pos != len(cert_seq) or len(sig_bits) < 2 or sig_bits[0] != 0x00:
        raise VrCopilotBridgeError("CERT_DER_INVALID", "Malformed Certificate signatureValue BIT STRING")
    sig_der = sig_bits[1:]

    tpos = 0
    first_tag, first_val, _, next_tpos = _der_read_tlv(tbs, tpos)
    if first_tag == 0xA0:
        vtag, vval, _, vend = _der_read_tlv(first_val, 0)
        if vtag != 0x02 or vend != len(first_val) or len(vval) != 1:
            raise VrCopilotBridgeError("CERT_DER_INVALID", "Invalid X.509 version tag")
        version = vval[0]
        tpos = next_tpos
    else:
        version = 0

    if version != 2:
        raise VrCopilotBridgeError("CERT_VERSION_INVALID", f"Expected X.509 v3 certificate, got version={version}")

    # serialNumber (INTEGER)
    ftag, _, _, tpos = _der_read_tlv(tbs, tpos)
    if ftag != 0x02:
        raise VrCopilotBridgeError("CERT_DER_INVALID", "Missing serialNumber INTEGER")
    # signature AlgorithmIdentifier (must match outer ecdsa-with-SHA256)
    ftag, tbs_sig_alg_body, _, tpos = _der_read_tlv(tbs, tpos)
    if ftag != 0x30 or tbs_sig_alg_body != _OID_ECDSA_WITH_SHA256:
        raise VrCopilotBridgeError("CERT_SIG_ALG_INVALID", "TBS signatureAlgorithm must match ecdsa-with-SHA256")
    # issuer (SEQUENCE)
    ftag, issuer_body, _, tpos = _der_read_tlv(tbs, tpos)
    if ftag != 0x30:
        raise VrCopilotBridgeError("CERT_DER_INVALID", "Missing issuer SEQUENCE")
    # validity (SEQUENCE { notBefore, notAfter })
    ftag, val_body, _, tpos = _der_read_tlv(tbs, tpos)
    if ftag != 0x30:
        raise VrCopilotBridgeError("CERT_DER_INVALID", "Missing validity SEQUENCE")
    nb_tag, nb_bytes, _, vpos = _der_read_tlv(val_body, 0)
    na_tag, na_bytes, _, vpos2 = _der_read_tlv(val_body, vpos)
    if vpos2 != len(val_body):
        raise VrCopilotBridgeError("CERT_DER_INVALID", "Trailing bytes in X.509 validity")
    not_before = _parse_der_time(nb_tag, nb_bytes)
    not_after = _parse_der_time(na_tag, na_bytes)
    check_now = now_utc if now_utc is not None else datetime.datetime.now(datetime.timezone.utc)
    if check_now < not_before or check_now > not_after:
        raise VrCopilotBridgeError("CERT_EXPIRED_OR_NOT_YET_VALID", "Peer certificate outside validity window")
    # subject (SEQUENCE)
    ftag, subject_body, _, tpos = _der_read_tlv(tbs, tpos)
    if ftag != 0x30:
        raise VrCopilotBridgeError("CERT_DER_INVALID", "Missing subject SEQUENCE")
    is_self_issued = issuer_body == subject_body

    spki_tag, _, spki_start, spki_end = _der_read_tlv(tbs, tpos)
    if spki_tag != 0x30:
        raise VrCopilotBridgeError("CERT_DER_INVALID", "Missing SubjectPublicKeyInfo SEQUENCE")
    spki_der = tbs[spki_start:spki_end]
    try:
        cc._stdlib_decode_spki_der(spki_der)
    except Exception as exc:
        raise VrCopilotBridgeError("SPKI_INVALID", f"Invalid peer SPKI: {exc}") from exc
    spki_hex = hashlib.sha256(spki_der).hexdigest()
    tpos = spki_end

    if verify_self_signature:
        if not is_self_issued:
            raise VrCopilotBridgeError("CERT_CHAIN_LEN_INVALID", "Pairwise leaf cert must be self-issued (chain_len == 1)")
        if not cc.ecdsa_p256_verify(spki_der, tbs_full_tlv, sig_der):
            raise VrCopilotBridgeError("CERT_SIGNATURE_INVALID", "Invalid ECDSA-P256 leaf certificate self-signature")

    has_bc = False
    bc_critical = False
    is_ca = False
    has_key_cert_sign = False
    has_digital_signature = False
    seen_oids: set[bytes] = set()
    known_ext_oids = frozenset({
        _OID_BASIC_CONSTRAINTS,
        _OID_KEY_USAGE,
        _OID_EXT_KEY_USAGE,
        _OID_SUBJECT_ALT_NAME,
    })

    while tpos < len(tbs):
        etag, eval_bytes, _, tpos = _der_read_tlv(tbs, tpos)
        if etag in (0x81, 0x82):
            continue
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
                if oid_tlv in seen_oids:
                    raise VrCopilotBridgeError("CERT_DER_INVALID", "Duplicate X.509 extension OID")
                seen_oids.add(oid_tlv)

                ext_critical = False
                ntag, nval, _, xpos = _der_read_tlv(xbody, xpos)
                if ntag == 0x01:
                    if len(nval) != 1 or nval[0] != 0xFF:
                        raise VrCopilotBridgeError("CERT_DER_INVALID", "Non-canonical Extension critical BOOLEAN")
                    ext_critical = True
                    ntag, nval, _, xpos = _der_read_tlv(xbody, xpos)
                if ntag != 0x04 or xpos != len(xbody):
                    raise VrCopilotBridgeError("CERT_DER_INVALID", "Extension missing extnValue OCTET STRING")

                if oid_tlv == _OID_BASIC_CONSTRAINTS:
                    has_bc = True
                    bc_critical = ext_critical
                    bc_tag, bc_body, _, bc_end = _der_read_tlv(nval, 0)
                    if bc_tag != 0x30 or bc_end != len(nval):
                        raise VrCopilotBridgeError("CERT_DER_INVALID", "Malformed BasicConstraints SEQUENCE")
                    if bc_body:
                        btag, bval, _, bc_pos = _der_read_tlv(bc_body, 0)
                        if btag != 0x01 or len(bval) != 1 or bval[0] != 0xFF:
                            raise VrCopilotBridgeError(
                                "CERT_DER_INVALID",
                                "Non-canonical BasicConstraints (cA=FALSE must be omitted; pathLen forbidden when not CA)",
                            )
                        is_ca = True
                        if bc_pos < len(bc_body):
                            ptag, _, _, bc_pos2 = _der_read_tlv(bc_body, bc_pos)
                            if ptag != 0x02 or bc_pos2 != len(bc_body):
                                raise VrCopilotBridgeError("CERT_DER_INVALID", "Invalid BasicConstraints pathLenConstraint")
                elif oid_tlv == _OID_KEY_USAGE:
                    ku_tag, ku_val, _, ku_end = _der_read_tlv(nval, 0)
                    if ku_tag != 0x03 or ku_end != len(nval) or len(ku_val) < 2 or ku_val[0] > 7:
                        raise VrCopilotBridgeError("CERT_DER_INVALID", "Malformed KeyUsage BIT STRING")
                    unused_bits = ku_val[0]
                    if unused_bits > 0 and (ku_val[-1] & ((1 << unused_bits) - 1)) != 0:
                        raise VrCopilotBridgeError("CERT_DER_INVALID", "Non-zero unused trailing bits in KeyUsage")
                    # Bit 0 (MSB-first in byte 0) is digitalSignature (0x80); Bit 5 is keyCertSign (0x04).
                    if ku_val[1] & 0x80:
                        has_digital_signature = True
                    if ku_val[1] & 0x04:
                        has_key_cert_sign = True
                elif ext_critical and oid_tlv not in known_ext_oids:
                    raise VrCopilotBridgeError(
                        "CERT_CRITICAL_EXT_UNSUPPORTED",
                        "Unrecognized critical X.509 extension rejected fail-closed",
                    )
            if tpos != len(tbs):
                raise VrCopilotBridgeError("CERT_DER_INVALID", "Trailing bytes after X.509 extensions")
            break
        raise VrCopilotBridgeError("CERT_DER_INVALID", f"Unexpected TBS field tag 0x{etag:02x}")

    return ParsedLeafCert(
        version=version,
        spki_der=spki_der,
        spki_sha256_hex=spki_hex,
        has_bc=has_bc,
        basic_constraints_critical=bc_critical,
        is_ca=is_ca,
        has_key_cert_sign=has_key_cert_sign,
        has_digital_signature=has_digital_signature,
        is_self_issued=is_self_issued,
        not_before=not_before,
        not_after=not_after,
    )


class DualPinSpkiVerifier:
    """
    Pairwise Dual-Pin leaf-SPKI verifier (ADR-007).
    Enforces chain_length == 1, BasicConstraints critical CA:FALSE, zero keyCertSign,
    validity window, revocation denylist, and constant-time {current_pin_sha256, next_pin_sha256}
    match with zero public CA fallback.
    """

    def __init__(
        self,
        current_pin_sha256: str,
        next_pin_sha256: str | None = None,
        *,
        revoked_spkis: set[str] | frozenset[str] | list[str] | tuple[str, ...] | None = None,
    ) -> None:
        cur = str(current_pin_sha256 or "").strip().lower()
        nxt = str(next_pin_sha256 if next_pin_sha256 is not None else cur).strip().lower()
        if not _is_hex64(cur) or not _is_hex64(nxt):
            raise VrCopilotBridgeError("SPKI_PIN_INVALID", "SPKI SHA-256 pins must be 64-char lowercase hex")
        self.current_pin_sha256 = cur
        self.next_pin_sha256 = nxt
        self.revoked_spkis = _normalize_revoked_spkis(revoked_spkis)

    def verify_peer_cert_der(
        self,
        cert_der: bytes,
        *,
        chain_length: int = 1,
        now_utc: datetime.datetime | None = None,
    ) -> ParsedLeafCert:
        if type(chain_length) is not int or chain_length != 1:
            raise VrCopilotBridgeError(
                "CERT_CHAIN_LEN_INVALID",
                f"FAIL-CLOSED: expected peer chain_length == 1, got {chain_length!r}",
            )
        parsed = parse_x509_leaf_der(cert_der, now_utc=now_utc, verify_self_signature=True)
        if not parsed.has_bc or not parsed.basic_constraints_critical or parsed.is_ca or parsed.has_key_cert_sign or not parsed.has_digital_signature:
            raise VrCopilotBridgeError(
                "CA_CERT_FORBIDDEN",
                "FAIL-CLOSED: peer certificate must assert critical BasicConstraints CA:FALSE and digitalSignature without keyCertSign",
            )
        for revoked in self.revoked_spkis:
            if hmac.compare_digest(parsed.spki_sha256_hex, revoked):
                raise VrCopilotBridgeError(
                    "DEVICE_SPKI_REVOKED",
                    "FAIL-CLOSED: peer leaf SPKI SHA-256 is revoked",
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


def _require_finite_float(
    val: Any,
    name: str,
    *,
    min_val: float,
    max_val: float,
    err_code: str = "INVALID_COPILOT_PAYLOAD",
) -> float:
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
    if not allowed_sub_actions:
        raise VrCopilotBridgeError("CAMPAIGN_LEASE_INVALID", "allowed_sub_actions must be non-empty for Dad Co-Pilot")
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
        target_slot="mobile",  # ChaosEnvelope v3 slot taxonomy binds mobile VR headsets to "mobile"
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
        if campaign_lease is not None:
            raise VrCopilotBridgeError(
                "CAMPAIGN_LEASE_INVALID",
                "Phase 0 read-only vr.copilot.status must not carry a CampaignApprovalLease",
            )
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
    budget_guard: cc.ApprovalBudgetGuard | None = None,
    budget_lock: threading.Lock | None = None,
    revoked_spkis: set[str] | frozenset[str] | None = None,
    now_ms: int | None = None,
    backend: str | None = None,
) -> tuple[str, dict[str, Any], int]:
    """
    Fail-closed ChaosEnvelope v3 verification & ADR-003 lease/budget enforcement.
    Returns (cmd, normalized_params, approvals_consumed).
    """
    if not isinstance(envelope_dict, dict):
        raise VrCopilotBridgeError("UNSIGNED_ENVELOPE_FORBIDDEN", "Envelope must be a signed ChaosEnvelope v3 object")
    if (
        type(envelope_dict.get("v")) is not int
        or envelope_dict.get("v") != 3
        or not isinstance(envelope_dict.get("sig_b64"), str)
        or not envelope_dict["sig_b64"].strip()
    ):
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
    if clean_phase == "INVESTIGATE" and raw_lease is not None:
        raise VrCopilotBridgeError(
            "CAMPAIGN_LEASE_INVALID",
            "Phase 0 INVESTIGATE envelopes must not carry a CampaignApprovalLease",
        )
    if clean_phase == "EXECUTE_SILENTLY" and not isinstance(raw_lease, dict):
        raise VrCopilotBridgeError(
            "UNLEASED_MUTATION_FORBIDDEN",
            "EXECUTE_SILENTLY Dad Co-Pilot command requires a signed CampaignApprovalLease",
        )

    lease_obj: cc.CampaignApprovalLease | None = None
    if isinstance(raw_lease, dict):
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
        if not lease_obj.allowed_sub_actions:
            raise VrCopilotBridgeError(
                "LEASE_SCOPE_VIOLATION",
                "Dad Co-Pilot CampaignApprovalLease must declare explicit allowed_sub_actions",
            )
        if budget_guard is not None:
            if budget_lock is not None:
                with budget_lock:
                    existing = budget_guard._campaigns.get(lease_obj.campaign_id)
                    if existing is not None and existing.get("plan_digest_sha256") != lease_obj.plan_digest_sha256:
                        raise VrCopilotBridgeError(
                            "APPROVAL_BUDGET_EXCEEDED",
                            f"Campaign '{lease_obj.campaign_id}' plan_digest_sha256 mismatch against locked upfront approval",
                        )
            else:
                existing = budget_guard._campaigns.get(lease_obj.campaign_id)
                if existing is not None and existing.get("plan_digest_sha256") != lease_obj.plan_digest_sha256:
                    raise VrCopilotBridgeError(
                        "APPROVAL_BUDGET_EXCEEDED",
                        f"Campaign '{lease_obj.campaign_id}' plan_digest_sha256 mismatch against locked upfront approval",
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
        if lease_obj is not None or clean_phase != "INVESTIGATE":
            raise VrCopilotBridgeError(
                "CAMPAIGN_LEASE_INVALID",
                "Read-only vr.copilot.status must run under Phase 0 INVESTIGATE without a CampaignApprovalLease",
            )
        return cmd, normalized, 0

    if clean_phase != "EXECUTE_SILENTLY" or lease_obj is None:
        raise VrCopilotBridgeError(
            "UNLEASED_MUTATION_FORBIDDEN",
            f"Mutating command {cmd!r} requires EXECUTE_SILENTLY + CampaignApprovalLease",
        )
    if cmd not in lease_obj.allowed_sub_actions:
        raise VrCopilotBridgeError(
            "LEASE_SCOPE_VIOLATION",
            f"Command {cmd!r} outside CampaignApprovalLease allowed_sub_actions",
        )
    if budget_guard is not None:
        try:
            if budget_lock is not None:
                with budget_lock:
                    budget_guard.lock_from_lease(lease_obj)
            else:
                budget_guard.lock_from_lease(lease_obj)
        except cc.ChaosSecurityError as exc:
            raise VrCopilotBridgeError(exc.code, str(exc)) from exc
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

    def apply_command(self, cmd: str, params: Mapping[str, Any] | None = None) -> dict[str, Any]:
        validated = validate_copilot_command_payload(cmd, params)
        with self._lock:
            if cmd == "vr.copilot.pause":
                target_paused = bool(validated["paused"])
                if not target_paused and self.rest_mode == "SESSION_CAP_REACHED":
                    raise VrCopilotBridgeError(
                        "SESSION_CAP_RESUME_FORBIDDEN",
                        "Cannot resume VR session after hard session cap has been reached",
                    )
                self.paused = target_paused
                if not self.paused and self.rest_mode == "REST_BREAK_20S":
                    self.rest_mode = "ACTIVE"
                    self.rest_remaining_s = 0
                if "reason" in validated:
                    self.last_reason = str(validated["reason"])
            elif cmd == "vr.copilot.rest_sanctuary":
                if self.rest_mode == "SESSION_CAP_REACHED":
                    raise VrCopilotBridgeError(
                        "SESSION_CAP_RESUME_FORBIDDEN",
                        "Cannot override hard session cap with rest sanctuary",
                    )
                self.rest_mode = "REST_BREAK_20S"
                self.rest_remaining_s = int(validated["duration_s"])
                self.sanctuary_world = str(validated["sanctuary_world"])
                self.active_world = self.sanctuary_world
                self.paused = True
                if "reason" in validated:
                    self.last_reason = str(validated["reason"])
            elif cmd != "vr.copilot.status":
                raise VrCopilotBridgeError("UNKNOWN_COPILOT_COMMAND", f"Unsupported command: {cmd!r}")
        return self.snapshot()


def _recv_exact(sock: socket.socket, count: int, *, deadline: float) -> bytes:
    chunks: list[bytes] = []
    remaining = count
    while remaining > 0:
        time_left = deadline - time.monotonic()
        if time_left <= 0.0:
            raise VrCopilotBridgeError("WIRE_TIMEOUT", "Frame read deadline exceeded")
        sock.settimeout(time_left)
        try:
            data = sock.recv(remaining)
        except socket.timeout as exc:
            raise VrCopilotBridgeError("WIRE_TIMEOUT", "Frame read timed out") from exc
        if not data:
            raise VrCopilotBridgeError("WIRE_EOF", "Connection closed before frame completed")
        chunks.append(data)
        remaining -= len(data)
    return b"".join(chunks)


def _recv_json_frame(sock: socket.socket, *, timeout_s: float = 5.0) -> Any:
    deadline = time.monotonic() + max(0.1, float(timeout_s))
    header = _recv_exact(sock, 4, deadline=deadline)
    (length,) = struct.unpack("!I", header)
    if length == 0 or length > MAX_WIRE_MESSAGE_BYTES:
        raise VrCopilotBridgeError("WIRE_FRAME_SIZE_INVALID", f"Frame length {length} outside (0, {MAX_WIRE_MESSAGE_BYTES}]")
    payload = _recv_exact(sock, length, deadline=deadline)
    try:
        return json.loads(payload.decode("utf-8"))
    except Exception as exc:
        raise VrCopilotBridgeError("WIRE_JSON_INVALID", f"Invalid UTF-8 JSON frame: {exc}") from exc


def _send_json_frame(sock: socket.socket, obj: Mapping[str, Any]) -> None:
    raw = json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    if len(raw) > MAX_WIRE_MESSAGE_BYTES:
        raise VrCopilotBridgeError("WIRE_FRAME_SIZE_INVALID", "Outgoing frame exceeds MAX_WIRE_MESSAGE_BYTES")
    sock.sendall(struct.pack("!I", len(raw)) + raw)


def _write_all_exclusive(path: Path, data: bytes, mode: int) -> None:
    flags = (
        os.O_WRONLY
        | os.O_CREAT
        | os.O_EXCL
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_BINARY", 0)
    )
    fd = os.open(str(path), flags, mode)
    try:
        if os.name == "posix":
            os.fchmod(fd, mode)
        view = memoryview(data)
        written = 0
        while written < len(view):
            n = os.write(fd, view[written:])
            if n <= 0:
                raise OSError("short write creating temporary PEM file")
            written += n
        os.fsync(fd)
    finally:
        os.close(fd)


def _cleanup_tmp_dir(tmp_dir: Path) -> None:
    try:
        for item in tmp_dir.iterdir():
            try:
                if item.is_file() and not item.is_symlink() and item.suffix == ".key":
                    size = item.stat().st_size
                    if size > 0:
                        fd = os.open(str(item), os.O_WRONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0))
                        try:
                            os.write(fd, b"\x00" * size)
                            os.fsync(fd)
                        finally:
                            os.close(fd)
                item.unlink()
            except OSError:
                pass
        tmp_dir.rmdir()
    except OSError:
        pass


def _load_ephemeral_cert_chain(ctx: ssl.SSLContext, prefix: str, cert_pem: str, priv_pem: str) -> None:
    """Load cert+key into OpenSSL memory and immediately scrub temporary files from disk."""
    tmp_dir = Path(tempfile.mkdtemp(prefix=f"cc_vr_{prefix}_"))
    if os.name == "posix":
        os.chmod(tmp_dir, 0o700)
    try:
        cert_path = tmp_dir / f"{prefix}.crt"
        key_path = tmp_dir / f"{prefix}.key"
        _write_all_exclusive(cert_path, cert_pem.encode("utf-8"), 0o600)
        _write_all_exclusive(key_path, priv_pem.encode("utf-8"), 0o600)
        ctx.load_cert_chain(str(cert_path), str(key_path))
    finally:
        _cleanup_tmp_dir(tmp_dir)


def _verify_tls_peer_socket(tls_sock: ssl.SSLSocket, verifier: DualPinSpkiVerifier) -> ParsedLeafCert:
    _assert_socket_peer_loopback(tls_sock)
    proto = tls_sock.version()
    if proto != VR_COPILOT_REQUIRED_TLS_PROTOCOL:
        raise VrCopilotBridgeError(
            "TLS_PROTOCOL_INVALID",
            f"FAIL-CLOSED: required {VR_COPILOT_REQUIRED_TLS_PROTOCOL}, got {proto!r}",
        )
    peer_der = tls_sock.getpeercert(binary_form=True)
    if not peer_der:
        raise VrCopilotBridgeError("CERT_DER_INVALID", "Peer failed to present mTLS leaf certificate")
    # On Python 3.13+, inspect the exact verified chain length. On Python 3.11/3.12, OpenSSL's
    # VERIFY_X509_STRICT trust store contains ONLY pinned self-signed CA:FALSE leaf certs AND
    # parse_x509_leaf_der enforces self-issued + valid ECDSA self-signature + CA:FALSE, so any
    # multi-cert CA chain cannot verify.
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
    zero public CAs, revocation check) AND `ChaosEnvelope v3` + ADR-003 `CampaignApprovalLease`
    + `ApprovalBudgetGuard` admission.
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
        max_concurrent_connections: int = DEFAULT_MAX_CONCURRENT_CONNECTIONS,
    ) -> None:
        self._bind_host = _validate_loopback_host(host, bind_mode=True)
        self._requested_port = _require_strict_int(port, "port", min_val=0, max_val=65_535)
        self._server_identity = server_identity
        self._revoked_spkis = _normalize_revoked_spkis(revoked_spkis)
        merged_revoked = client_spki_verifier.revoked_spkis | self._revoked_spkis
        self._client_verifier = DualPinSpkiVerifier(
            client_spki_verifier.current_pin_sha256,
            client_spki_verifier.next_pin_sha256,
            revoked_spkis=merged_revoked,
        )
        # Eager validation of owner & cryptographic credentials.
        cc._decode_and_check_owner_spki(owner_pub_spki_b64)
        cc._coerce_e2ee_key(e2ee_key)
        clean_owner_hash = str(expected_owner_hash or "").strip().lower()
        if not _is_hex64(clean_owner_hash):
            raise VrCopilotBridgeError("OWNER_HASH_MISMATCH", "expected_owner_hash must be 64-char lowercase hex")
        clean_nick = _validate_ascii_token(target_nickname, "target_nickname", max_len=MAX_PEER_ID_LEN).lower()

        self._owner_pub_spki_b64 = owner_pub_spki_b64
        self._e2ee_key = e2ee_key
        self._expected_owner_hash = clean_owner_hash
        self._target_nickname = clean_nick
        self._socket_timeout_s = float(socket_timeout_s)
        self.state = state if state is not None else VrCopilotSessionState(peer_id=server_identity.peer_id)
        self.replay_cache = NonEvictingCopilotReplayCache(max_entries=4096)
        self.budget_guard = cc.ApprovalBudgetGuard()
        self._budget_lock = threading.Lock()
        self._stats_lock = threading.Lock()
        self.rejected_handshakes: int = 0

        self._conn_sem = threading.BoundedSemaphore(
            _require_strict_int(max_concurrent_connections, "max_concurrent_connections", min_val=1, max_val=128)
        )
        self._active_sockets: set[socket.socket] = set()
        self._sockets_lock = threading.Lock()

        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        ctx.maximum_version = ssl.TLSVersion.TLSv1_3
        _load_ephemeral_cert_chain(ctx, "srv", server_identity.cert_pem, server_identity.priv_pem)
        cadata = "\n".join(c.strip() for c in pinned_client_certs_pem if c and c.strip())
        if not cadata:
            raise VrCopilotBridgeError("SPKI_PIN_INVALID", "At least one pinned client leaf cert PEM is required")
        ctx.load_verify_locations(cadata=cadata)
        ctx.verify_mode = ssl.CERT_REQUIRED
        ctx.verify_flags |= ssl.VERIFY_X509_STRICT
        self._ssl_ctx = ctx

        self._listen_sock: socket.socket | None = None
        self._stop_event = threading.Event()
        self._accept_thread: threading.Thread | None = None
        self._worker_threads: list[threading.Thread] = []
        self._worker_lock = threading.Lock()
        self.port: int = 0

    def _inc_rejected_handshake(self) -> None:
        with self._stats_lock:
            self.rejected_handshakes += 1

    def start(self) -> tuple[str, int]:
        if self._listen_sock is not None:
            return self._bind_host, self.port
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            if os.name == "nt":
                excl = getattr(socket, "SO_EXCLUSIVEADDRUSE", None)
                if excl is not None:
                    sock.setsockopt(socket.SOL_SOCKET, excl, 1)
            else:
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind((self._bind_host, self._requested_port))
            sock.listen(16)
            sock.settimeout(0.25)
        except BaseException:
            sock.close()
            raise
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
            if not self._conn_sem.acquire(blocking=False):
                self._inc_rejected_handshake()
                try:
                    raw_conn.close()
                except OSError:
                    pass
                continue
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
        with self._sockets_lock:
            self._active_sockets.add(raw_conn)
        raw_conn.settimeout(self._socket_timeout_s)
        try:
            with self._ssl_ctx.wrap_socket(raw_conn, server_side=True) as tls_sock:
                try:
                    _verify_tls_peer_socket(tls_sock, self._client_verifier)
                except VrCopilotBridgeError:
                    # Drop unauthenticated/revoked/invalid-cert mTLS peers silently (zero app-layer leak).
                    self._inc_rejected_handshake()
                    return

                try:
                    envelope = _recv_json_frame(tls_sock, timeout_s=self._socket_timeout_s)
                    cmd, params, approvals_used = open_and_authorize_copilot_command(
                        envelope,
                        owner_pub_spki_b64=self._owner_pub_spki_b64,
                        e2ee_key=self._e2ee_key,
                        expected_owner_hash=self._expected_owner_hash,
                        expected_target_nickname=self._target_nickname,
                        expected_device_spki_sha256=self._server_identity.spki_sha256_hex,
                        replay_cache=self.replay_cache,
                        budget_guard=self.budget_guard,
                        budget_lock=self._budget_lock,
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
            self._inc_rejected_handshake()
        finally:
            with self._sockets_lock:
                self._active_sockets.discard(raw_conn)
            try:
                raw_conn.close()
            except OSError:
                pass
            self._conn_sem.release()

    def close(self) -> None:
        self._stop_event.set()
        if self._listen_sock is not None:
            try:
                self._listen_sock.close()
            except OSError:
                pass
            self._listen_sock = None
        with self._sockets_lock:
            active = list(self._active_sockets)
        for sock in active:
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            try:
                sock.close()
            except OSError:
                pass
        if self._accept_thread is not None:
            self._accept_thread.join(timeout=2.0)
            self._accept_thread = None
        with self._worker_lock:
            workers = list(self._worker_threads)
            self._worker_threads.clear()
        deadline = time.monotonic() + 2.0
        for w in workers:
            rem = max(0.05, deadline - time.monotonic())
            w.join(timeout=rem)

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
    Supports seamless dual-pin rotation by binding envelopes to the verified live peer SPKI.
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
        self._target_nickname = _validate_ascii_token(target_nickname, "target_nickname", max_len=MAX_PEER_ID_LEN).lower()
        clean_spki = str(target_device_spki_sha256 or "").strip().lower()
        if not _is_hex64(clean_spki):
            raise VrCopilotBridgeError("SPKI_PIN_INVALID", "target_device_spki_sha256 must be 64-char lowercase hex")
        self._target_device_spki_sha256 = clean_spki
        self._session_id = _validate_ascii_token(session_id, "session_id", max_len=64)
        self._timeout_s = float(timeout_s)
        self._seq_lock = threading.Lock()
        self._seq = 0

        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        ctx.maximum_version = ssl.TLSVersion.TLSv1_3
        ctx.check_hostname = False
        _load_ephemeral_cert_chain(ctx, "cli", client_identity.cert_pem, client_identity.priv_pem)
        cadata = "\n".join(c.strip() for c in pinned_server_certs_pem if c and c.strip())
        if not cadata:
            raise VrCopilotBridgeError("SPKI_PIN_INVALID", "At least one pinned server leaf cert PEM is required")
        ctx.load_verify_locations(cadata=cadata)
        ctx.verify_mode = ssl.CERT_REQUIRED
        ctx.verify_flags |= ssl.VERIFY_X509_STRICT
        self._ssl_ctx = ctx

    def close(self) -> None:
        return None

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
            _assert_socket_peer_loopback(raw)
            with self._ssl_ctx.wrap_socket(raw, server_hostname=self._host) as tls_sock:
                _verify_tls_peer_socket(tls_sock, self._server_verifier)
                _send_json_frame(tls_sock, envelope)
                resp = _recv_json_frame(tls_sock, timeout_s=self._timeout_s)
                if not isinstance(resp, dict):
                    raise VrCopilotBridgeError("WIRE_JSON_INVALID", "Server response must be a JSON object")
                if resp.get("ok") is True and isinstance(resp.get("telemetry"), dict):
                    resp["telemetry"] = validate_vr_telemetry(resp["telemetry"])
                return resp

    def send_signed_command(
        self,
        cmd: str,
        params: Mapping[str, Any] | None = None,
        *,
        campaign_lease: cc.CampaignApprovalLease | dict[str, Any] | None = None,
        seq: int | None = None,
    ) -> dict[str, Any]:
        """
        Establish TLSv1.3 dual-pin mTLS, extract the verified live server leaf SPKI (enabling
        seamless current -> next pin rotation), seal the ChaosEnvelope v3 bound to that verified
        SPKI, and execute the command over the same authenticated socket.
        """
        validate_copilot_command_payload(cmd, params)
        if cmd in VR_COPILOT_MUTATING_OPS and campaign_lease is None:
            raise VrCopilotBridgeError(
                "UNLEASED_MUTATION_FORBIDDEN",
                f"Mutating Dad Co-Pilot command {cmd!r} requires an active CampaignApprovalLease",
            )
        if cmd in VR_COPILOT_READONLY_OPS and campaign_lease is not None:
            raise VrCopilotBridgeError(
                "CAMPAIGN_LEASE_INVALID",
                "Phase 0 read-only vr.copilot.status must not carry a CampaignApprovalLease",
            )

        if seq is not None and (type(seq) is not int or seq < 0):
            raise VrCopilotBridgeError("INVALID_COPILOT_PAYLOAD", "seq must be a non-negative int")

        with socket.create_connection((self._host, self._port), timeout=self._timeout_s) as raw:
            _assert_socket_peer_loopback(raw)
            with self._ssl_ctx.wrap_socket(raw, server_hostname=self._host) as tls_sock:
                verified_peer = _verify_tls_peer_socket(tls_sock, self._server_verifier)
                if (
                    isinstance(campaign_lease, cc.CampaignApprovalLease)
                    and campaign_lease.target_device_spki_sha256
                    and not hmac.compare_digest(
                        campaign_lease.target_device_spki_sha256,
                        verified_peer.spki_sha256_hex,
                    )
                ):
                    raise VrCopilotBridgeError(
                        "TARGET_DEVICE_MISMATCH",
                        "CampaignApprovalLease target_device_spki_sha256 does not match verified TLS peer SPKI",
                    )
                used_seq = self._next_seq() if seq is None else seq
                env = seal_copilot_command(
                    cmd,
                    params,
                    self._vault,
                    target_nickname=self._target_nickname,
                    target_device_spki_sha256=verified_peer.spki_sha256_hex,
                    session_id=self._session_id,
                    seq=used_seq,
                    campaign_lease=campaign_lease,
                )
                _send_json_frame(tls_sock, env)
                resp = _recv_json_frame(tls_sock, timeout_s=self._timeout_s)
                if not isinstance(resp, dict):
                    raise VrCopilotBridgeError("WIRE_JSON_INVALID", "Server response must be a JSON object")
                if resp.get("ok") is True and isinstance(resp.get("telemetry"), dict):
                    resp["telemetry"] = validate_vr_telemetry(resp["telemetry"])
                return resp

    def get_status(self, *, peer_id: str | None = None, include_audio_headroom: bool = True) -> dict[str, Any]:
        params: dict[str, Any] = {"include_audio_headroom": include_audio_headroom}
        if peer_id is not None:
            params["peer_id"] = peer_id
        return self.send_signed_command("vr.copilot.status", params)

    def set_pause(
        self,
        *,
        paused: bool = True,
        reason: str = "parent_remote_pause",
        campaign_lease: cc.CampaignApprovalLease | dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        params: dict[str, Any] = {"paused": paused, "reason": reason}
        return self.send_signed_command("vr.copilot.pause", params, campaign_lease=campaign_lease)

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
        return self.send_signed_command("vr.copilot.rest_sanctuary", params, campaign_lease=campaign_lease)
