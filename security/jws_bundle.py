"""Detached ES256 JWS helpers for chaos-service-bundle-manifest."""

from __future__ import annotations

import base64
import hashlib
import json
import re
from typing import Any

from security import chaos_crypto as cc

_B64URL_RE = re.compile(r"^[A-Za-z0-9_-]*$")


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(text: str) -> bytes:
    if not isinstance(text, str) or len(text) % 4 == 1 or _B64URL_RE.fullmatch(text) is None:
        raise ValueError("invalid base64url encoding")
    pad = "=" * ((4 - len(text) % 4) % 4)
    raw = base64.urlsafe_b64decode(text + pad)
    if _b64url(raw) != text:
        raise ValueError("non-canonical base64url encoding")
    return raw


def _der_to_raw(sig_der: bytes) -> bytes:
    r, s = cc._decode_ecdsa_der_sig(sig_der)
    return r.to_bytes(32, "big") + s.to_bytes(32, "big")


def _raw_to_der(raw: bytes) -> bytes:
    if len(raw) != 64:
        raise ValueError("ES256 JWS signature must be 64 bytes")
    r = int.from_bytes(raw[:32], "big")
    s = int.from_bytes(raw[32:], "big")
    return cc._encode_ecdsa_der_sig(r, s)


def spki_kid(spki_der: bytes) -> str:
    return "sha256:" + hashlib.sha256(spki_der).hexdigest()


def sign_bundle_manifest(payload: dict[str, Any], *, priv_pem: str, spki_der: bytes) -> str:
    header = {"alg": "ES256", "typ": "chaos-service-bundle-manifest+jws", "kid": spki_kid(spki_der)}
    header_b64 = _b64url(json.dumps(header, separators=(",", ":"), sort_keys=True).encode("utf-8"))
    payload_b64 = _b64url(json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8"))
    signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
    der = cc.ecdsa_p256_sign(priv_pem, signing_input)
    return f"{header_b64}.{payload_b64}.{_b64url(_der_to_raw(der))}"


def verify_bundle_manifest(token: str, *, spki_der: bytes) -> dict[str, Any]:
    parts = token.split(".")
    if len(parts) != 3:
        raise ValueError("detached JWS must have 3 parts")
    header = json.loads(_b64url_decode(parts[0]).decode("utf-8"))
    if header.get("alg") != "ES256" or header.get("typ") != "chaos-service-bundle-manifest+jws":
        raise ValueError("unexpected JWS header")
    if header.get("kid") != spki_kid(spki_der):
        raise ValueError("kid mismatch")
    signing_input = f"{parts[0]}.{parts[1]}".encode("ascii")
    der = _raw_to_der(_b64url_decode(parts[2]))
    if not cc.ecdsa_p256_verify(spki_der, signing_input, der):
        raise ValueError("JWS signature invalid")
    payload = json.loads(_b64url_decode(parts[1]).decode("utf-8"))
    if not isinstance(payload, dict):
        raise ValueError("JWS payload must be an object")
    return payload
