#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Multi-transport LAN / Cloudflare-Tunnel / CCB1 Rendezvous Beacon failover (Epic #358).

Provides:
  - Encrypted CCB1 rendezvous beacon encode/decode (byte-for-byte Java parity).
  - MultiTransportFailoverController with redacted banners & per-transport cooldowns.
  - Authenticated direct LAN listener (LanDirectRelayEndpoint) guarded by CWE-1327 bind preflight.
  - Opt-in CloudflareTunnelSpec reading TUNNEL_TOKEN strictly from environment (zero argv / hardcoded URLs).
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import http.server
import json
import os
import re
import secrets
import ssl
import threading
import time
import urllib.parse
from dataclasses import dataclass
from typing import Any, Callable

from core.bind_guard import preflight_bind
from security import chaos_crypto as cc

CCB1_PREFIX = "CCB1."
CCB1_VERSION = 1
CCB1_MAX_TOKEN_LEN = 8192
CCB1_MIN_TTL_MS = 1000
CCB1_MAX_TTL_MS = 86_400_000
CCB1_MAX_FUTURE_SKEW_MS = 60_000
CCB1_KDF_SALT = b"ChaosControl-CCB1-Beacon-v1"
CCB1_KEY_INFO_PREFIX = b"CCB1|key|"
CCB1_AAD_PREFIX = "CCB1|"

VALID_TRANSPORT_KINDS: tuple[str, ...] = ("relay", "tunnel", "lan")
_KIND_LABELS: dict[str, str] = {
    "relay": "Relay",
    "tunnel": "Tunnel",
    "lan": "LAN",
}
_DEFAULT_KIND_PRIORITY: dict[str, int] = {
    "relay": 0,
    "tunnel": 1,
    "lan": 2,
}
_LOOPBACK_HOSTS: frozenset[str] = frozenset({"127.0.0.1", "localhost"})
_HEX64_LOWER_RE = re.compile(r"^[0-9a-f]{64}$")
_CCB1_TOKEN_RE = re.compile(r"CCB1\.[A-Za-z0-9_-]+")
_URL_RE = re.compile(r"(?:wss?|https?|chaoscontrol)://[^\s'\"<>]+", re.IGNORECASE)
_BEARER_RE = re.compile(r"(?i)bearer\s+[^\s'\"<>]+")
_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?\b")
_IPV6_RE = re.compile(
    r"\[[0-9a-fA-F:%]+\](?::\d+)?"
    r"|(?<![0-9a-fA-F:])(?:[0-9a-fA-F]{1,4}:){2,7}[0-9a-fA-F]{0,4}(?:%[A-Za-z0-9_.-]+)?"
    r"|(?<![0-9a-fA-F:])(?:fe80::[0-9a-fA-F:%]+|::1)\b",
    re.IGNORECASE,
)
_LONG_HEX_RE = re.compile(r"\b[0-9a-fA-F]{16,}\b")
_QS_RE = re.compile(r"\?[^\s'\"<>]+")

MAX_LAN_BODY_BYTES = 2 * 1024 * 1024
MIN_RELAY_SECRET_LEN = 16


def _b64url_nopad_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _b64url_nopad_decode(text: str) -> bytes:
    if not text or not re.fullmatch(r"[A-Za-z0-9_-]+", text):
        raise cc.ChaosSecurityError("CCB1_FORMAT_INVALID", "Invalid base64url beacon payload")
    pad_len = (-len(text)) % 4
    if pad_len == 3:
        raise cc.ChaosSecurityError("CCB1_FORMAT_INVALID", "Invalid base64url beacon length")
    try:
        raw = base64.b64decode(text + ("=" * pad_len), altchars=b"-_", validate=True)
    except (ValueError, TypeError) as exc:
        raise cc.ChaosSecurityError("CCB1_FORMAT_INVALID", "Malformed base64url beacon payload") from exc
    if _b64url_nopad_encode(raw) != text:
        raise cc.ChaosSecurityError("CCB1_FORMAT_INVALID", "Non-canonical base64url beacon payload")
    return raw


def _derive_ccb1_key_and_aad(e2ee_master_key: bytes, owner_hash: str) -> tuple[bytes, bytes]:
    if not isinstance(e2ee_master_key, (bytes, bytearray)) or len(e2ee_master_key) != 32:
        raise cc.ChaosSecurityError("CCB1_KEY_INVALID", "CCB1 requires a 32-byte E2EE master key")
    if not isinstance(owner_hash, str):
        raise cc.ChaosSecurityError("CCB1_OWNER_INVALID", "CCB1 requires owner_hash string")
    owner_lower = owner_hash.strip().lower()
    if not owner_lower or len(owner_lower) > 128 or any(ord(ch) < 0x21 or ord(ch) > 0x7E for ch in owner_lower):
        raise cc.ChaosSecurityError("CCB1_OWNER_INVALID", "CCB1 owner_hash format invalid")
    prk = hmac.new(CCB1_KDF_SALT, bytes(e2ee_master_key), hashlib.sha256).digest()
    info = CCB1_KEY_INFO_PREFIX + owner_lower.encode("utf-8")
    aes_key = hmac.new(prk, info + b"\x01", hashlib.sha256).digest()
    aad = (CCB1_AAD_PREFIX + owner_lower).encode("utf-8")
    return aes_key, aad


def _validate_transport_url(raw_url: str, *, allowed_secure: str, allowed_loopback: str, field_name: str) -> str:
    if not isinstance(raw_url, str):
        raise cc.ChaosSecurityError("CCB1_URL_INVALID", f"{field_name} must be a string")
    clean = raw_url.strip()
    if not clean:
        return ""
    if len(clean) > 2048 or any(ord(ch) < 0x21 or ord(ch) > 0x7E for ch in clean):
        raise cc.ChaosSecurityError("CCB1_URL_INVALID", f"{field_name} contains invalid characters or length")
    parsed = urllib.parse.urlsplit(clean)
    scheme = parsed.scheme.lower()
    if parsed.username is not None or parsed.password is not None:
        raise cc.ChaosSecurityError("CCB1_URL_INVALID", f"{field_name} must not contain userinfo")
    if parsed.fragment:
        raise cc.ChaosSecurityError("CCB1_URL_INVALID", f"{field_name} must not contain fragment")
    host = (parsed.hostname or "").strip().lower()
    if not host:
        raise cc.ChaosSecurityError("CCB1_URL_INVALID", f"{field_name} missing hostname")
    try:
        port = parsed.port
    except ValueError as exc:
        raise cc.ChaosSecurityError("CCB1_URL_INVALID", f"{field_name} has invalid port") from exc
    if port is not None and not (1 <= port <= 65535):
        raise cc.ChaosSecurityError("CCB1_URL_INVALID", f"{field_name} port out of range")
    if scheme == allowed_secure:
        return clean
    if scheme == allowed_loopback and host in _LOOPBACK_HOSTS:
        return clean
    raise cc.ChaosSecurityError(
        "CCB1_URL_INSECURE",
        f"{field_name} requires {allowed_secure}:// (or {allowed_loopback}:// for loopback only)",
    )


def _normalize_http_url_opt(raw_url: str) -> str:
    clean = (raw_url or "").strip()
    if not clean:
        return ""
    return _validate_transport_url(
        clean,
        allowed_secure="https",
        allowed_loopback="http",
        field_name="http_url",
    ).rstrip("/")


def _normalize_ws_url_opt(raw_url: str) -> str:
    clean = (raw_url or "").strip()
    if not clean:
        return ""
    parsed = urllib.parse.urlsplit(clean)
    scheme = parsed.scheme.lower()
    if scheme == "https":
        clean = urllib.parse.urlunsplit(("wss", parsed.netloc, parsed.path, parsed.query, parsed.fragment))
    elif scheme == "http":
        clean = urllib.parse.urlunsplit(("ws", parsed.netloc, parsed.path, parsed.query, parsed.fragment))
    validated = _validate_transport_url(
        clean,
        allowed_secure="wss",
        allowed_loopback="ws",
        field_name="ws_url",
    )
    vp = urllib.parse.urlsplit(validated)
    path = (vp.path or "").rstrip("/")
    if not path.endswith("/ws"):
        path = f"{path}/ws"
    return urllib.parse.urlunsplit((vp.scheme.lower(), vp.netloc, path, vp.query, ""))


def _derive_http_from_ws(ws_url: str) -> str:
    if not ws_url:
        return ""
    parsed = urllib.parse.urlsplit(ws_url)
    scheme = "https" if parsed.scheme.lower() == "wss" else "http"
    path = parsed.path or ""
    if path.endswith("/ws"):
        path = path[:-3]
    return urllib.parse.urlunsplit((scheme, parsed.netloc, path.rstrip("/"), "", "")).rstrip("/")


def _derive_ws_from_http(http_url: str) -> str:
    if not http_url:
        return ""
    parsed = urllib.parse.urlsplit(http_url)
    scheme = "wss" if parsed.scheme.lower() == "https" else "ws"
    path = (parsed.path or "").rstrip("/")
    if not path.endswith("/ws"):
        path = f"{path}/ws"
    return urllib.parse.urlunsplit((scheme, parsed.netloc, path, "", ""))


@dataclass(frozen=True)
class TransportCandidate:
    """Validated transport candidate ordered by priority."""

    kind: str
    ws_url: str = ""
    http_url: str = ""
    spki_pin_sha256: str = ""
    priority: int = 0

    def __post_init__(self) -> None:
        if self.kind not in VALID_TRANSPORT_KINDS:
            raise cc.ChaosSecurityError("CCB1_KIND_INVALID", f"Unsupported transport kind: {self.kind!r}")
        if self.ws_url:
            _validate_transport_url(
                self.ws_url,
                allowed_secure="wss",
                allowed_loopback="ws",
                field_name="ws_url",
            )
        if self.http_url:
            _validate_transport_url(
                self.http_url,
                allowed_secure="https",
                allowed_loopback="http",
                field_name="http_url",
            )
        if not self.ws_url and not self.http_url:
            raise cc.ChaosSecurityError("CCB1_TRANSPORT_EMPTY", "Transport candidate requires ws_url or http_url")
        if self.spki_pin_sha256 and not _HEX64_LOWER_RE.fullmatch(self.spki_pin_sha256):
            raise cc.ChaosSecurityError("CCB1_PIN_INVALID", "spki_pin_sha256 must be empty or 64 lowercase hex chars")
        if isinstance(self.priority, bool) or not isinstance(self.priority, int):
            raise cc.ChaosSecurityError("CCB1_PRIORITY_INVALID", "priority must be an integer")

    def to_beacon_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "ws_url": self.ws_url,
            "http_url": self.http_url,
            "spki_pin_sha256": self.spki_pin_sha256,
            "priority": int(self.priority),
        }

    def effective_http_url(self) -> str:
        return self.http_url.rstrip("/") if self.http_url else _derive_http_from_ws(self.ws_url)

    def effective_ws_url(self) -> str:
        return self.ws_url if self.ws_url else _derive_ws_from_http(self.http_url)


@dataclass(frozen=True)
class Ccb1BeaconPayload:
    """Decrypted and validated CCB1 rendezvous beacon payload."""

    v: int
    ts_ms: int
    ttl_ms: int
    device_nickname: str
    transports: tuple[TransportCandidate, ...]


def encode_ccb1_beacon(
    *,
    e2ee_master_key: bytes,
    owner_hash: str,
    device_nickname: str,
    transports: list[TransportCandidate] | tuple[TransportCandidate, ...],
    ts_ms: int | None = None,
    ttl_ms: int = 300_000,
    nonce: bytes | None = None,
) -> str:
    """Encrypt a validated CCB1 rendezvous beacon matching the Java wire format byte-for-byte."""
    if isinstance(ttl_ms, bool) or not isinstance(ttl_ms, int) or not (CCB1_MIN_TTL_MS <= ttl_ms <= CCB1_MAX_TTL_MS):
        raise cc.ChaosSecurityError("CCB1_TTL_INVALID", "Beacon ttl_ms must be between 1000 and 86400000")
    now_ms = int(time.time() * 1000) if ts_ms is None else ts_ms
    if isinstance(now_ms, bool) or not isinstance(now_ms, int) or now_ms <= 0:
        raise cc.ChaosSecurityError("CCB1_TS_INVALID", "Beacon ts_ms must be a positive integer")
    if not isinstance(device_nickname, str) or len(device_nickname) > 128:
        raise cc.ChaosSecurityError("CCB1_NICKNAME_INVALID", "Beacon device_nickname invalid")
    if not transports:
        raise cc.ChaosSecurityError("CCB1_TRANSPORTS_EMPTY", "Beacon requires at least one transport candidate")

    validated_list: list[dict[str, Any]] = []
    for cand in transports:
        if not isinstance(cand, TransportCandidate):
            raise cc.ChaosSecurityError("CCB1_TRANSPORT_INVALID", "Expected TransportCandidate instance")
        if not cand.ws_url:
            raise cc.ChaosSecurityError("CCB1_URL_INVALID", "Beacon transport entry requires ws_url")
        validated_list.append(cand.to_beacon_dict())

    aes_key, aad = _derive_ccb1_key_and_aad(e2ee_master_key, owner_hash)
    iv = secrets.token_bytes(12) if nonce is None else bytes(nonce)
    if len(iv) != 12:
        raise cc.ChaosSecurityError("CCB1_NONCE_INVALID", "CCB1 nonce must be 12 bytes")

    doc = {
        "v": CCB1_VERSION,
        "ts_ms": now_ms,
        "ttl_ms": ttl_ms,
        "device_nickname": device_nickname.strip(),
        "transports": validated_list,
    }
    plaintext = json.dumps(doc, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    ct, tag = cc.aes256_gcm_encrypt(aes_key, iv, plaintext, aad)
    token = CCB1_PREFIX + _b64url_nopad_encode(iv + ct + tag)
    if len(token) > CCB1_MAX_TOKEN_LEN:
        raise cc.ChaosSecurityError("CCB1_TOKEN_TOO_LARGE", "Encoded CCB1 beacon exceeds 8192 characters")
    return token


def decode_ccb1_beacon(
    token: str,
    *,
    e2ee_master_key: bytes,
    owner_hash: str,
    now_ms: int | None = None,
) -> Ccb1BeaconPayload:
    """Decrypt and fail-closed validate a CCB1 rendezvous beacon."""
    if not isinstance(token, str):
        raise cc.ChaosSecurityError("CCB1_FORMAT_INVALID", "Beacon token must be a string")
    clean = token.strip()
    if len(clean) > CCB1_MAX_TOKEN_LEN or not clean.startswith(CCB1_PREFIX):
        raise cc.ChaosSecurityError("CCB1_FORMAT_INVALID", "Beacon token prefix or length invalid")
    raw = _b64url_nopad_decode(clean[len(CCB1_PREFIX) :])
    if len(raw) < 12 + 16 + 2:
        raise cc.ChaosSecurityError("CCB1_FORMAT_INVALID", "Beacon payload truncated")

    aes_key, aad = _derive_ccb1_key_and_aad(e2ee_master_key, owner_hash)
    iv = raw[:12]
    ct = raw[12:-16]
    tag = raw[-16:]
    try:
        plaintext = cc.aes256_gcm_decrypt(aes_key, iv, ct, tag, aad)
    except cc.ChaosSecurityError:
        raise cc.ChaosSecurityError("CCB1_AUTH_FAILED", "CCB1 beacon authentication failed") from None

    try:
        doc = json.loads(plaintext.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise cc.ChaosSecurityError("CCB1_PAYLOAD_INVALID", "CCB1 beacon JSON invalid") from None

    if not isinstance(doc, dict):
        raise cc.ChaosSecurityError("CCB1_PAYLOAD_INVALID", "CCB1 beacon payload must be an object")
    v = doc.get("v")
    if isinstance(v, bool) or v != CCB1_VERSION:
        raise cc.ChaosSecurityError("CCB1_VERSION_INVALID", "Unsupported CCB1 beacon version")

    ts_ms = doc.get("ts_ms")
    ttl_ms = doc.get("ttl_ms")
    if isinstance(ts_ms, bool) or not isinstance(ts_ms, int) or ts_ms <= 0:
        raise cc.ChaosSecurityError("CCB1_TS_INVALID", "Invalid CCB1 beacon timestamp")
    if (
        isinstance(ttl_ms, bool)
        or not isinstance(ttl_ms, int)
        or not (CCB1_MIN_TTL_MS <= ttl_ms <= CCB1_MAX_TTL_MS)
    ):
        raise cc.ChaosSecurityError("CCB1_TTL_INVALID", "Invalid CCB1 beacon TTL")

    ref_now_ms = int(time.time() * 1000) if now_ms is None else int(now_ms)
    if ref_now_ms - ts_ms > ttl_ms:
        raise cc.ChaosSecurityError("CCB1_EXPIRED", "CCB1 beacon expired")
    if ts_ms - ref_now_ms > CCB1_MAX_FUTURE_SKEW_MS:
        raise cc.ChaosSecurityError("CCB1_FUTURE_SKEW", "CCB1 beacon timestamp too far in the future")

    nick = doc.get("device_nickname", "")
    if not isinstance(nick, str) or len(nick) > 128:
        raise cc.ChaosSecurityError("CCB1_NICKNAME_INVALID", "Invalid CCB1 device_nickname")

    raw_transports = doc.get("transports")
    if not isinstance(raw_transports, list) or not raw_transports:
        raise cc.ChaosSecurityError("CCB1_TRANSPORTS_EMPTY", "CCB1 beacon has no transport candidates")

    candidates: list[TransportCandidate] = []
    for entry in raw_transports:
        if not isinstance(entry, dict):
            raise cc.ChaosSecurityError("CCB1_TRANSPORT_INVALID", "CCB1 transport entry must be an object")
        kind = entry.get("kind")
        ws_url = entry.get("ws_url", "")
        http_url = entry.get("http_url", "")
        pin = entry.get("spki_pin_sha256", "")
        prio = entry.get("priority", _DEFAULT_KIND_PRIORITY.get(str(kind), 10))
        if not isinstance(ws_url, str) or not ws_url.strip():
            raise cc.ChaosSecurityError("CCB1_URL_INVALID", "CCB1 transport entry requires ws_url")
        if http_url is None:
            http_url = ""
        elif not isinstance(http_url, str):
            raise cc.ChaosSecurityError("CCB1_URL_INVALID", "CCB1 http_url must be a string")
        if pin is None:
            pin = ""
        elif not isinstance(pin, str):
            raise cc.ChaosSecurityError("CCB1_PIN_INVALID", "CCB1 spki_pin_sha256 must be a string")
        candidates.append(
            TransportCandidate(
                kind=str(kind),
                ws_url=ws_url.strip(),
                http_url=http_url.strip(),
                spki_pin_sha256=pin.strip(),
                priority=prio,
            )
        )

    ordered = tuple(sorted(candidates, key=lambda c: (c.priority, _DEFAULT_KIND_PRIORITY.get(c.kind, 99))))
    return Ccb1BeaconPayload(
        v=CCB1_VERSION,
        ts_ms=ts_ms,
        ttl_ms=ttl_ms,
        device_nickname=nick,
        transports=ordered,
    )


def scrub_transport_detail(text: str) -> str:
    """Scrub URLs, IPs, query strings, bearer tokens, and hex secrets from transport messages."""
    if not text:
        return ""
    out = str(text)
    out = _BEARER_RE.sub("Bearer [redacted]", out)
    out = _CCB1_TOKEN_RE.sub("[redacted-beacon]", out)
    out = _URL_RE.sub("[url]", out)
    out = _QS_RE.sub("", out)
    out = _IPV6_RE.sub("[ip]", out)
    out = _IPV4_RE.sub("[ip]", out)
    out = _LONG_HEX_RE.sub("[hex]", out)
    out = " ".join(out.split())
    return out[:120]


def classify_transport_error(error_or_msg: BaseException | str | None) -> str:
    """Map an exception or error message to a concise, zero-PII transport error label."""
    if error_or_msg is None:
        return "network error"
    if isinstance(error_or_msg, BaseException):
        if isinstance(error_or_msg, (TimeoutError,)) or type(error_or_msg).__name__ in (
            "TimeoutError",
            "socket.timeout",
        ):
            return "TCP timeout"
        if isinstance(error_or_msg, ConnectionRefusedError):
            return "connection refused"
        if isinstance(error_or_msg, ssl.SSLError):
            return "TLS error"
        if isinstance(error_or_msg, cc.ChaosSecurityError):
            if "PIN" in error_or_msg.code:
                return "pin mismatch"
            if "AUTH" in error_or_msg.code:
                return "auth rejected"
            return "security error"
        msg = f"{type(error_or_msg).__name__} {error_or_msg}"
    else:
        msg = str(error_or_msg)
    low = msg.lower()
    if "pin" in low and ("mismatch" in low or "spki" in low):
        return "pin mismatch"
    if any(tok in low for tok in ("timed out", "timeout", "tcp timeout")):
        return "TCP timeout"
    if any(tok in low for tok in ("refused", "econnrefused", "connection refused")):
        return "connection refused"
    if any(tok in low for tok in ("ssl", "tls", "certificate", "handshake failure")):
        return "TLS error"
    if any(tok in low for tok in ("getaddrinfo", "name or service not known", "dns", "nodename nor servname")):
        return "DNS error"
    if any(tok in low for tok in ("401", "403", "unauthorized", "rejected ws auth")):
        return "auth rejected"
    if "upgrade rejected" in low or "sec-websocket" in low:
        return "WS upgrade error"
    if re.search(r"\b5\d\d\b", low):
        return "HTTP 5xx"
    if re.search(r"\b4\d\d\b", low):
        return "HTTP 4xx"
    if "network is unreachable" in low or "no route to host" in low:
        return "offline"
    return "network error"


def format_transport_banner(
    *,
    active_kind: str = "",
    connected: bool = False,
    failed_kind: str = "",
    error_kind: str = "",
    next_kind: str = "",
) -> str:
    """Produce a concise, redacted user-facing transport banner."""
    if connected and active_kind in _KIND_LABELS:
        return f"Connected · {_KIND_LABELS[active_kind]}"
    if failed_kind in _KIND_LABELS and next_kind in _KIND_LABELS:
        err = scrub_transport_detail(error_kind) or "network error"
        return f"{_KIND_LABELS[failed_kind]} {err} · trying {_KIND_LABELS[next_kind]}"
    if failed_kind in _KIND_LABELS:
        err = scrub_transport_detail(error_kind) or "network error"
        return f"Offline · {_KIND_LABELS[failed_kind]} {err}"
    if active_kind in _KIND_LABELS:
        return f"Connecting · {_KIND_LABELS[active_kind]}"
    return "Offline"


class MultiTransportFailoverController:
    """Thread-safe controller cycling relay -> tunnel -> lan with cooldowns and CCB1 hot-reload."""

    def __init__(
        self,
        candidates: list[TransportCandidate] | tuple[TransportCandidate, ...] = (),
        *,
        cooldown_s: float = 5.0,
        max_cooldown_s: float = 60.0,
    ) -> None:
        self._lock = threading.RLock()
        self._cooldown_s = max(0.05, float(cooldown_s))
        self._max_cooldown_s = max(self._cooldown_s, float(max_cooldown_s))
        self._candidates: list[TransportCandidate] = []
        self._failures: dict[str, int] = {}
        self._cooldown_until: dict[str, float] = {}
        self._active_kind: str = ""
        self._connected: bool = False
        self._last_error: str = ""
        self._banner: str = "Offline"
        self._last_index: int = -1
        self.set_candidates(candidates)

    def set_candidates(self, candidates: list[TransportCandidate] | tuple[TransportCandidate, ...]) -> None:
        ordered = sorted(
            candidates,
            key=lambda c: (c.priority, _DEFAULT_KIND_PRIORITY.get(c.kind, 99)),
        )
        with self._lock:
            self._candidates = list(ordered)
            if not self._candidates:
                self._active_kind = ""
                self._connected = False
                self._banner = "Offline"
            elif not self._active_kind or not any(c.kind == self._active_kind for c in self._candidates):
                self._active_kind = self._candidates[0].kind
                if not self._connected:
                    self._banner = format_transport_banner(active_kind=self._active_kind)

    def load_ccb1_beacon(
        self,
        token: str,
        *,
        e2ee_master_key: bytes,
        owner_hash: str,
        now_ms: int | None = None,
    ) -> Ccb1BeaconPayload:
        payload = decode_ccb1_beacon(
            token,
            e2ee_master_key=e2ee_master_key,
            owner_hash=owner_hash,
            now_ms=now_ms,
        )
        with self._lock:
            merged: dict[str, TransportCandidate] = {c.kind: c for c in self._candidates}
            for cand in payload.transports:
                existing = merged.get(cand.kind)
                if existing is not None and existing.spki_pin_sha256 and not cand.spki_pin_sha256:
                    cand = TransportCandidate(
                        kind=cand.kind,
                        ws_url=cand.ws_url,
                        http_url=cand.http_url,
                        spki_pin_sha256=existing.spki_pin_sha256,
                        priority=cand.priority,
                    )
                merged[cand.kind] = cand
            self._candidates = sorted(
                merged.values(),
                key=lambda c: (c.priority, _DEFAULT_KIND_PRIORITY.get(c.kind, 99)),
            )
            self._last_index = -1
        return payload

    def candidates(self) -> tuple[TransportCandidate, ...]:
        with self._lock:
            return tuple(self._candidates)

    @property
    def active_transport(self) -> str:
        with self._lock:
            return self._active_kind

    @property
    def transport_banner(self) -> str:
        with self._lock:
            return self._banner

    @property
    def last_transport_error(self) -> str:
        with self._lock:
            return self._last_error

    def _eligible(self, c: TransportCandidate, *, require_http: bool, require_ws: bool) -> bool:
        if require_http and not c.effective_http_url():
            return False
        if require_ws and not c.effective_ws_url():
            return False
        return True

    def select_next_candidate(
        self,
        *,
        require_http: bool = False,
        require_ws: bool = False,
        now_mono: float | None = None,
    ) -> TransportCandidate | None:
        now = time.monotonic() if now_mono is None else float(now_mono)
        with self._lock:
            pool = [c for c in self._candidates if self._eligible(c, require_http=require_http, require_ws=require_ws)]
            if not pool:
                return None
            ready = [c for c in pool if self._cooldown_until.get(c.kind, 0.0) <= now]
            if ready:
                chosen = ready[0]
            else:
                chosen = min(pool, key=lambda c: (self._cooldown_until.get(c.kind, 0.0), c.priority))
            self._active_kind = chosen.kind
            return chosen

    def ordered_attempt_candidates(
        self,
        *,
        require_http: bool = False,
        require_ws: bool = False,
        now_mono: float | None = None,
    ) -> tuple[TransportCandidate, ...]:
        now = time.monotonic() if now_mono is None else float(now_mono)
        with self._lock:
            pool = [c for c in self._candidates if self._eligible(c, require_http=require_http, require_ws=require_ws)]
            if not pool:
                return ()
            ready = [c for c in pool if self._cooldown_until.get(c.kind, 0.0) <= now]
            cooling = sorted(
                (c for c in pool if self._cooldown_until.get(c.kind, 0.0) > now),
                key=lambda c: (self._cooldown_until.get(c.kind, 0.0), c.priority),
            )
            return tuple(ready + cooling)

    def record_failure(
        self,
        kind: str,
        error_or_msg: BaseException | str | None,
        *,
        cooldown_s: float | None = None,
        now_mono: float | None = None,
    ) -> str:
        now = time.monotonic() if now_mono is None else float(now_mono)
        err_label = classify_transport_error(error_or_msg)
        with self._lock:
            prev_fails = self._failures.get(kind, 0) + 1
            self._failures[kind] = prev_fails
            base_cd = self._cooldown_s if cooldown_s is None else max(0.05, float(cooldown_s))
            eff_cd = min(self._max_cooldown_s, base_cd * (2 ** min(prev_fails - 1, 4)))
            self._cooldown_until[kind] = now + eff_cd
            self._connected = False
            self._last_error = scrub_transport_detail(f"{_KIND_LABELS.get(kind, kind)} {err_label}")

            next_cand = next(
                (c for c in self._candidates if c.kind != kind and self._cooldown_until.get(c.kind, 0.0) <= now),
                None,
            )
            if next_cand is not None:
                self._banner = format_transport_banner(
                    failed_kind=kind,
                    error_kind=err_label,
                    next_kind=next_cand.kind,
                )
            else:
                self._banner = format_transport_banner(failed_kind=kind, error_kind=err_label)
            return self._banner

    def record_connected(self, kind: str) -> str:
        with self._lock:
            self._failures[kind] = 0
            self._cooldown_until.pop(kind, None)
            self._active_kind = kind
            self._connected = True
            self._last_error = ""
            self._banner = format_transport_banner(active_kind=kind, connected=True)
            return self._banner

    def reset_on_network_change(self) -> None:
        with self._lock:
            self._failures.clear()
            self._cooldown_until.clear()
            self._connected = False
            if self._candidates:
                self._active_kind = self._candidates[0].kind
                self._banner = format_transport_banner(active_kind=self._active_kind)
            else:
                self._active_kind = ""
                self._banner = "Offline"

    def status_snapshot(self) -> dict[str, Any]:
        with self._lock:
            return {
                "transport_mode": self._active_kind or "offline",
                "transport_banner": self._banner,
                "last_transport_error": self._last_error,
                "connected": self._connected,
                "failover_candidates_count": len(self._candidates),
                "candidate_kinds": [c.kind for c in self._candidates],
            }


def build_transport_candidates_from_urls(
    *,
    relay_http_url: str = "",
    relay_ws_url: str = "",
    relay_spki_pin: str = "",
    tunnel_http_url: str = "",
    tunnel_ws_url: str = "",
    tunnel_spki_pin: str = "",
    lan_http_url: str = "",
    lan_ws_url: str = "",
    lan_spki_pin: str = "",
) -> tuple[TransportCandidate, ...]:
    """Construct validated ordered TransportCandidates from optional URL sets."""
    out: list[TransportCandidate] = []
    specs = (
        ("relay", relay_http_url, relay_ws_url, relay_spki_pin, 0),
        ("tunnel", tunnel_http_url, tunnel_ws_url, tunnel_spki_pin, 1),
        ("lan", lan_http_url, lan_ws_url, lan_spki_pin, 2),
    )
    for kind, raw_http, raw_ws, raw_pin, prio in specs:
        norm_http = _normalize_http_url_opt(raw_http)
        norm_ws = _normalize_ws_url_opt(raw_ws)
        if not norm_ws and norm_http:
            norm_ws = _derive_ws_from_http(norm_http)
        if not norm_http and norm_ws:
            norm_http = _derive_http_from_ws(norm_ws)
        if norm_ws or norm_http:
            clean_pin = (raw_pin or "").strip().lower()
            out.append(
                TransportCandidate(
                    kind=kind,
                    ws_url=norm_ws,
                    http_url=norm_http,
                    spki_pin_sha256=clean_pin,
                    priority=prio,
                )
            )
    return tuple(out)


@dataclass(frozen=True)
class CloudflareTunnelSpec:
    """Opt-in named Cloudflare Tunnel configuration reading token strictly from environment."""

    enabled: bool = False
    named_tunnel_http_url: str = ""
    named_tunnel_ws_url: str = ""
    tunnel_token_env: str = "TUNNEL_TOKEN"
    publish_beacon: bool = False

    def resolve_token(self) -> str:
        env_name = (self.tunnel_token_env or "TUNNEL_TOKEN").strip()
        if not re.fullmatch(r"[A-Z][A-Z0-9_]{1,63}", env_name):
            raise cc.ChaosSecurityError("TUNNEL_ENV_INVALID", "Invalid tunnel_token_env name")
        return os.environ.get(env_name, "").strip()

    def to_candidate(self, *, spki_pin_sha256: str = "", priority: int = 1) -> TransportCandidate | None:
        if not self.enabled:
            return None
        norm_http = _normalize_http_url_opt(self.named_tunnel_http_url)
        norm_ws = _normalize_ws_url_opt(self.named_tunnel_ws_url)
        if not norm_ws and norm_http:
            norm_ws = _derive_ws_from_http(norm_http)
        if not norm_http and norm_ws:
            norm_http = _derive_http_from_ws(norm_ws)
        if not norm_ws and not norm_http:
            return None
        return TransportCandidate(
            kind="tunnel",
            ws_url=norm_ws,
            http_url=norm_http,
            spki_pin_sha256=(spki_pin_sha256 or "").strip().lower(),
            priority=priority,
        )


class _LanDirectHTTPServer(http.server.ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True


class LanDirectRelayEndpoint:
    """Authenticated direct LAN HTTP relay fallback endpoint guarded by CWE-1327 bind preflight."""

    def __init__(
        self,
        *,
        host: str = "127.0.0.1",
        port: int = 0,
        relay_secret: str,
        ssl_context: ssl.SSLContext | None = None,
        rpc_handler: Callable[[dict[str, Any]], dict[str, Any]] | None = None,
        nickname_provider: Callable[[], str] | None = None,
    ) -> None:
        if not isinstance(relay_secret, str) or len(relay_secret) < MIN_RELAY_SECRET_LEN:
            raise cc.ChaosSecurityError(
                "LAN_SECRET_INVALID",
                f"LanDirectRelayEndpoint requires relay_secret >= {MIN_RELAY_SECRET_LEN} chars",
            )
        # CWE-1327: every route on this listener enforces constant-time Bearer auth.
        self.host = preflight_bind(host, authenticated=True)
        if isinstance(port, bool) or not isinstance(port, int) or not (0 <= port <= 65535):
            raise ValueError("LAN listener port out of range")
        self._requested_port = port
        self._relay_secret_bytes = relay_secret.encode("utf-8")
        self._ssl_context = ssl_context
        self._rpc_handler = rpc_handler
        self._nickname_provider = nickname_provider
        self._httpd: _LanDirectHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self.port = 0

    @property
    def scheme(self) -> str:
        return "https" if self._ssl_context is not None else "http"

    @property
    def base_url(self) -> str:
        disp_host = f"[{self.host}]" if ":" in self.host and not self.host.startswith("[") else self.host
        return f"{self.scheme}://{disp_host}:{self.port}"

    def _is_authorized(self, auth_header: str | None) -> bool:
        if not auth_header or not auth_header.startswith("Bearer "):
            return False
        presented = auth_header[7:].strip().encode("utf-8")
        return hmac.compare_digest(presented, self._relay_secret_bytes)

    def _make_handler(self) -> type[http.server.BaseHTTPRequestHandler]:
        endpoint = self

        class _Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def _send_json(self, status: int, body: dict[str, Any]) -> None:
                raw = json.dumps(body, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(raw)))
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                self.wfile.write(raw)

            def _check_auth(self) -> bool:
                if not endpoint._is_authorized(self.headers.get("Authorization")):
                    self._send_json(401, {"ok": False, "error_code": "UNAUTHORIZED"})
                    return False
                return True

            def _read_json(self) -> tuple[bool, dict[str, Any]]:
                try:
                    length = int(self.headers.get("Content-Length", "0"))
                except ValueError:
                    self._send_json(400, {"ok": False, "error_code": "BAD_CONTENT_LENGTH"})
                    return False, {}
                if length < 0 or length > MAX_LAN_BODY_BYTES:
                    self._send_json(413, {"ok": False, "error_code": "BODY_TOO_LARGE"})
                    return False, {}
                raw = self.rfile.read(length) if length > 0 else b"{}"
                try:
                    doc = json.loads(raw.decode("utf-8"))
                except (UnicodeDecodeError, json.JSONDecodeError):
                    self._send_json(400, {"ok": False, "error_code": "JSON_INVALID"})
                    return False, {}
                if not isinstance(doc, dict):
                    self._send_json(400, {"ok": False, "error_code": "JSON_OBJECT_REQUIRED"})
                    return False, {}
                return True, doc

            def do_GET(self) -> None:  # noqa: N802
                if not self._check_auth():
                    return
                path = urllib.parse.urlsplit(self.path).path
                if path in ("/healthz", "/health"):
                    self._send_json(
                        200,
                        {"ok": True, "transport": "lan", "relay_version": "lan-direct-1.0"},
                    )
                    return
                self._send_json(404, {"ok": False, "error_code": "NOT_FOUND"})

            def do_POST(self) -> None:  # noqa: N802
                if not self._check_auth():
                    return
                path = urllib.parse.urlsplit(self.path).path
                ok, payload = self._read_json()
                if not ok:
                    return
                if path == "/devices/heartbeat":
                    nick = str(payload.get("nickname") or "").strip()
                    if not nick and callable(endpoint._nickname_provider):
                        nick = str(endpoint._nickname_provider() or "").strip()
                    self._send_json(
                        200,
                        {
                            "ok": True,
                            "transport": "lan",
                            "nickname": nick,
                            "disconnected_by_user": False,
                        },
                    )
                    return
                if path == "/rpc":
                    if callable(endpoint._rpc_handler):
                        res = endpoint._rpc_handler(payload)
                        self._send_json(200, res if isinstance(res, dict) else {"ok": True, "result": res})
                    else:
                        self._send_json(200, {"ok": True, "transport": "lan", "echo": False})
                    return
                self._send_json(404, {"ok": False, "error_code": "NOT_FOUND"})

        return _Handler

    def start(self) -> int:
        if self._httpd is not None:
            return self.port
        httpd = _LanDirectHTTPServer((self.host, self._requested_port), self._make_handler())
        if self._ssl_context is not None:
            httpd.socket = self._ssl_context.wrap_socket(httpd.socket, server_side=True)
        self._httpd = httpd
        self.port = int(httpd.server_address[1])
        self._thread = threading.Thread(
            target=httpd.serve_forever,
            kwargs={"poll_interval": 0.1},
            name="chaos-lan-direct-relay",
            daemon=True,
        )
        self._thread.start()
        return self.port

    def stop(self) -> None:
        httpd = self._httpd
        self._httpd = None
        if httpd is not None:
            httpd.shutdown()
            httpd.server_close()
        thr = self._thread
        self._thread = None
        if thr is not None:
            thr.join(timeout=2.0)

    def __enter__(self) -> "LanDirectRelayEndpoint":
        self.start()
        return self

    def __exit__(self, *_exc: Any) -> None:
        self.stop()
