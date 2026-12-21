"""RFC 9449 DPoP proofs (ES256, IEEE P1363 R||S, low-S) -- pure stdlib (CC-W1).

Every proof carries a fresh CSPRNG ``jti`` (``secrets.token_urlsafe(16)``); it is
never derived from inputs (guards against the deterministic-jti defect class).
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import json
import secrets
import threading
import time
from collections import OrderedDict
from typing import Any, Callable, Mapping
from urllib.parse import urlsplit

from security.chaos_crypto import (
    _P256_N,
    _P256_SPKI_PREFIX,
    ChaosSecurityError,
    _decode_ecdsa_der_sig,
    _encode_ecdsa_der_sig,
    _stdlib_decode_spki_der,
    ecdsa_p256_sign,
    ecdsa_p256_verify,
)

__all__ = [
    "DPoPError",
    "ReplayCache",
    "DPoPClient",
    "mint_proof",
    "verify_proof",
    "der_to_p1363",
    "p1363_to_der",
    "jwk_thumbprint",
    "canonical_htu",
    "access_token_hash",
]

DPOP_TYP = "dpop+jwt"
DPOP_ALG = "ES256"
MAX_PROOF_BYTES = 8192
_HALF_N = _P256_N // 2
_DEFAULT_PORTS = {"http": 80, "https": 443}


class DPoPError(Exception):
    """Typed DPoP failure; ``code`` is machine-readable, ``status`` is HTTP (401)."""

    def __init__(self, code: str, message: str = "", status: int = 401) -> None:
        super().__init__(f"{code}: {message}" if message else code)
        self.code = code
        self.status = status


def _b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64u_dec(text: str) -> bytes:
    if not isinstance(text, str) or "=" in text or not text.isascii():
        raise DPoPError("DPOP_INVALID", "bad base64url")
    try:
        raw = base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    except (binascii.Error, ValueError) as exc:
        raise DPoPError("DPOP_INVALID", "bad base64url") from exc
    if _b64u(raw) != text:
        raise DPoPError("DPOP_INVALID", "non-canonical base64url")
    return raw


def _json_obj(raw: bytes) -> dict[str, Any]:
    def _no_dupes(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for k, v in pairs:
            if k in out:
                raise DPoPError("DPOP_INVALID", "duplicate JSON member")
            out[k] = v
        return out

    try:
        obj = json.loads(raw.decode("utf-8"), object_pairs_hook=_no_dupes)
    except (UnicodeDecodeError, ValueError) as exc:
        raise DPoPError("DPOP_INVALID", "bad JSON") from exc
    if not isinstance(obj, dict):
        raise DPoPError("DPOP_INVALID", "JSON object required")
    return obj


def _compact_json(obj: Mapping[str, Any]) -> bytes:
    return json.dumps(obj, separators=(",", ":"), sort_keys=True, ensure_ascii=True).encode("ascii")


# --- signature encodings ---------------------------------------------------

def der_to_p1363(der: bytes) -> bytes:
    """ASN.1 DER ECDSA signature -> raw 64-byte R||S with low-S normalisation."""
    try:
        r, s = _decode_ecdsa_der_sig(bytes(der))
    except ChaosSecurityError as exc:
        raise DPoPError("DPOP_INVALID", "bad DER signature") from exc
    if not (0 < r < _P256_N and 0 < s < _P256_N):
        raise DPoPError("DPOP_INVALID", "signature scalar out of range")
    if s > _HALF_N:
        s = _P256_N - s
    return r.to_bytes(32, "big") + s.to_bytes(32, "big")


def p1363_to_der(sig: bytes) -> bytes:
    if not isinstance(sig, (bytes, bytearray)) or len(sig) != 64:
        raise DPoPError("DPOP_INVALID", "P1363 signature must be 64 bytes")
    r = int.from_bytes(sig[:32], "big")
    s = int.from_bytes(sig[32:], "big")
    if not (0 < r < _P256_N and 0 < s < _P256_N):
        raise DPoPError("DPOP_INVALID", "signature scalar out of range")
    return _encode_ecdsa_der_sig(r, s)


# --- JWK / htu helpers -----------------------------------------------------

def _jwk_from_spki(pub_spki_der: bytes) -> dict[str, str]:
    try:
        x, y = _stdlib_decode_spki_der(bytes(pub_spki_der))
    except ChaosSecurityError as exc:
        raise DPoPError("DPOP_INVALID", "bad P-256 SPKI") from exc
    return {"kty": "EC", "crv": "P-256", "x": _b64u(x.to_bytes(32, "big")), "y": _b64u(y.to_bytes(32, "big"))}


def _spki_from_jwk(jwk: Any) -> bytes:
    if not isinstance(jwk, dict) or set(jwk) != {"kty", "crv", "x", "y"}:
        raise DPoPError("DPOP_INVALID", "jwk must hold exactly kty/crv/x/y")
    if jwk.get("kty") != "EC" or jwk.get("crv") != "P-256":
        raise DPoPError("DPOP_INVALID", "jwk must be EC P-256")
    x = _b64u_dec(jwk["x"])
    y = _b64u_dec(jwk["y"])
    if len(x) != 32 or len(y) != 32:
        raise DPoPError("DPOP_INVALID", "jwk coordinate length")
    spki = _P256_SPKI_PREFIX + b"\x04" + x + y
    try:
        _stdlib_decode_spki_der(spki)
    except ChaosSecurityError as exc:
        raise DPoPError("DPOP_INVALID", "jwk point not on curve") from exc
    return spki


def jwk_thumbprint(jwk: Mapping[str, str]) -> str:
    """RFC 7638 SHA-256 thumbprint (base64url, no padding) of an EC jwk."""
    req = {k: jwk[k] for k in ("crv", "kty", "x", "y")}
    return _b64u(hashlib.sha256(_compact_json(req)).digest())


def canonical_htu(url: str) -> str:
    """scheme://host[:port]/path; lowercase scheme/host; default port, query, fragment dropped."""
    if not isinstance(url, str) or not url or any(ord(c) < 0x21 for c in url):
        raise DPoPError("DPOP_HTU_MISMATCH", "htu must be an absolute URL")
    parts = urlsplit(url)
    scheme = parts.scheme.lower()
    host = (parts.hostname or "").lower()
    if scheme not in _DEFAULT_PORTS or not host or parts.username is not None or parts.password is not None:
        raise DPoPError("DPOP_HTU_MISMATCH", "htu must be http(s) with a host")
    try:
        port = parts.port
    except ValueError as exc:
        raise DPoPError("DPOP_HTU_MISMATCH", "bad port") from exc
    if ":" in host:
        host = f"[{host}]"
    netloc = host if port is None or port == _DEFAULT_PORTS[scheme] else f"{host}:{port}"
    return f"{scheme}://{netloc}{parts.path or '/'}"


def access_token_hash(access_token: str) -> str:
    return _b64u(hashlib.sha256(access_token.encode("ascii")).digest())


# --- mint ------------------------------------------------------------------

def mint_proof(
    priv_pem: str,
    pub_spki_der: bytes,
    htm: str,
    htu: str,
    access_token: str | None = None,
    nonce: str | None = None,
    *,
    now: float | None = None,
) -> str:
    """Return a compact DPoP JWS. A new CSPRNG jti is drawn on every call."""
    if not isinstance(htm, str) or not htm.isalpha():
        raise DPoPError("DPOP_INVALID", "htm must be an HTTP method")
    header = {"typ": DPOP_TYP, "alg": DPOP_ALG, "jwk": _jwk_from_spki(pub_spki_der)}
    payload: dict[str, Any] = {
        "jti": secrets.token_urlsafe(16),
        "htm": htm.upper(),
        "htu": canonical_htu(htu),
        "iat": int(time.time() if now is None else now),
    }
    if access_token is not None:
        payload["ath"] = access_token_hash(access_token)
    if nonce is not None:
        payload["nonce"] = nonce
    signing_input = _b64u(_compact_json(header)) + "." + _b64u(_compact_json(payload))
    sig = der_to_p1363(ecdsa_p256_sign(priv_pem, signing_input.encode("ascii")))
    return signing_input + "." + _b64u(sig)


# --- replay cache ----------------------------------------------------------

class ReplayCache:
    """Bounded LRU + TTL set of (jkt, jti); O(1) amortised check-and-insert."""

    def __init__(self, max_entries: int = 8192, ttl_s: float = 300.0) -> None:
        if max_entries < 1 or ttl_s <= 0:
            raise ValueError("invalid replay cache bounds")
        self.max_entries = int(max_entries)
        self.ttl_s = float(ttl_s)
        self._items: OrderedDict[tuple[str, str], float] = OrderedDict()
        self._lock = threading.Lock()

    def __len__(self) -> int:
        return len(self._items)

    def check_and_add(self, jkt: str, jti: str, now: float | None = None) -> None:
        ts = time.time() if now is None else float(now)
        key = (jkt, jti)
        with self._lock:
            while self._items:
                oldest_key, exp = next(iter(self._items.items()))
                if exp > ts:
                    break
                del self._items[oldest_key]
            if key in self._items:
                raise DPoPError("DPOP_REPLAY_DETECTED", "jti already seen")
            self._items[key] = ts + self.ttl_s
            while len(self._items) > self.max_entries:
                self._items.popitem(last=False)


# --- verify ----------------------------------------------------------------

def verify_proof(
    proof: str,
    htm: str,
    htu: str,
    access_token: str | None = None,
    expected_nonce: str | None = None,
    *,
    replay_cache: ReplayCache,
    now: float | None = None,
    max_skew_s: int = 60,
) -> str:
    """Verify a DPoP proof; return the RFC 7638 jkt or raise DPoPError."""
    if replay_cache is None:
        raise DPoPError("DPOP_INVALID", "replay cache required")
    if not isinstance(proof, str) or not proof or len(proof) > MAX_PROOF_BYTES:
        raise DPoPError("DPOP_INVALID", "missing or oversized proof")
    parts = proof.split(".")
    if len(parts) != 3:
        raise DPoPError("DPOP_INVALID", "compact JWS required")
    header = _json_obj(_b64u_dec(parts[0]))
    payload = _json_obj(_b64u_dec(parts[1]))
    sig = _b64u_dec(parts[2])
    if header.get("typ") != DPOP_TYP or header.get("alg") != DPOP_ALG:
        raise DPoPError("DPOP_INVALID", "typ/alg")
    if set(header) - {"typ", "alg", "jwk"}:
        raise DPoPError("DPOP_INVALID", "unexpected header member")
    spki = _spki_from_jwk(header.get("jwk"))
    if len(sig) != 64 or int.from_bytes(sig[32:], "big") > _HALF_N:
        raise DPoPError("DPOP_INVALID", "signature must be 64-byte low-S P1363")
    signing_input = (parts[0] + "." + parts[1]).encode("ascii")
    if not ecdsa_p256_verify(spki, signing_input, p1363_to_der(sig)):
        raise DPoPError("DPOP_INVALID", "signature")
    jti = payload.get("jti")
    if not isinstance(jti, str) or not (16 <= len(jti) <= 256):
        raise DPoPError("DPOP_INVALID", "jti")
    if not isinstance(htm, str) or payload.get("htm") != htm.upper():
        raise DPoPError("DPOP_INVALID", "htm mismatch")
    if not isinstance(payload.get("htu"), str) or canonical_htu(payload["htu"]) != canonical_htu(htu):
        raise DPoPError("DPOP_HTU_MISMATCH", "htu mismatch")
    iat = payload.get("iat")
    ts = time.time() if now is None else float(now)
    if isinstance(iat, bool) or not isinstance(iat, int) or abs(ts - iat) > max_skew_s:
        raise DPoPError("DPOP_IAT_SKEW", "iat outside window")
    if access_token is not None:
        ath = payload.get("ath")
        if not isinstance(ath, str) or not secrets.compare_digest(ath, access_token_hash(access_token)):
            raise DPoPError("DPOP_ATH_MISMATCH", "ath mismatch")
    elif "ath" in payload:
        raise DPoPError("DPOP_ATH_MISMATCH", "unexpected ath")
    if expected_nonce is not None:
        got = payload.get("nonce")
        if not isinstance(got, str) or not secrets.compare_digest(got, expected_nonce):
            raise DPoPError("DPOP_USE_NONCE", "use_dpop_nonce")
    jkt = jwk_thumbprint(header["jwk"])
    replay_cache.check_and_add(jkt, jti, now=ts)
    return jkt


# --- client ----------------------------------------------------------------

SendFn = Callable[[dict[str, str]], tuple[int, Mapping[str, str], Any]]


def _header(headers: Mapping[str, str], name: str) -> str:
    for k, v in dict(headers or {}).items():
        if str(k).lower() == name.lower():
            return str(v)
    return ""


class DPoPClient:
    """Attach DPoP proofs; retry exactly once on 401 use_dpop_nonce with a fresh jti."""

    def __init__(self, priv_pem: str, pub_spki_der: bytes) -> None:
        self._priv = priv_pem
        self._pub = pub_spki_der
        self.nonce: str | None = None

    def request(self, send: SendFn, htm: str, htu: str, access_token: str | None = None) -> tuple[int, Mapping[str, str], Any]:
        status, headers, body = self._send(send, htm, htu, access_token)
        if status == 401 and "use_dpop_nonce" in _header(headers, "WWW-Authenticate"):
            fresh = _header(headers, "DPoP-Nonce")
            if fresh:
                self.nonce = fresh
                status, headers, body = self._send(send, htm, htu, access_token)
        return status, headers, body

    def _send(self, send: SendFn, htm: str, htu: str, access_token: str | None) -> tuple[int, Mapping[str, str], Any]:
        hdrs = {"DPoP": mint_proof(self._priv, self._pub, htm, htu, access_token, self.nonce)}
        if access_token is not None:
            hdrs["Authorization"] = f"DPoP {access_token}"
        status, headers, body = send(hdrs)
        nxt = _header(headers, "DPoP-Nonce")
        if nxt and status != 401:
            self.nonce = nxt
        return status, headers, body
