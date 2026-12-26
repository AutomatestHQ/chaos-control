#!/usr/bin/env python3
"""Raw-capture pre-AGC detector, MAX_APPROVALS=1 audio post-prod lease, and HMAC webhook ingress guard."""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import hmac
import ipaddress
import math
import re
from typing import Any, Mapping
from urllib.parse import urlsplit

MAX_APPROVALS = 1
MID_RUN_APPROVALS_ALLOWED = 0
POST_RUN_APPROVALS_ALLOWED = 0
SHARED_WORKSTATION_VRAM_CAP_MIB = 4_740
MAX_GPU_TEMP_C = 83.0
_DEFAULT_MAX_SKEW_S = 300
_MAX_ALLOWED_SKEW_S = 3_600
_DEFAULT_MAX_WEBHOOK_BODY_BYTES = 1 * 1024 * 1024
_SIG_HEX_RE = re.compile(r"^[0-9a-f]{64}\Z")
_NONCE_RE = re.compile(r"^[A-Za-z0-9_-]{16,128}\Z")
_TS_RE = re.compile(r"^(?:0|[1-9][0-9]{0,19})\Z")
_CTL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")
_NUMERIC_LABEL_RE = re.compile(r"^(?:0x[0-9a-f]+|0[0-7]+|[0-9]+)\Z", re.IGNORECASE)
_BLOCKED_NETS: tuple[ipaddress._BaseNetwork, ...] = (
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("100.64.0.0/10"),
    ipaddress.ip_network("168.63.129.16/32"),
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("::/96"),
    ipaddress.ip_network("64:ff9b::/96"),
    ipaddress.ip_network("64:ff9b:1::/48"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
)
_DENIED_EXACT_HOSTS = frozenset({
    "onorca.dev",
    "localhost",
    "localhost.localdomain",
    "metadata",
    "metadata.google.internal",
    "host.docker.internal",
    "gateway.docker.internal",
    "host.containers.internal",
})
_DENIED_SUFFIXES = (".onorca.dev", ".localhost", ".local", ".internal", ".arpa")


def _as_finite_float(val: Any) -> float | None:
    if type(val) not in (int, float):
        return None
    try:
        fval = float(val)
    except OverflowError:
        return None
    return fval if math.isfinite(fval) else None


def _is_blocked_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(ip_obj, ipaddress.IPv6Address):
        if ip_obj.ipv4_mapped is not None and _is_blocked_ip(ip_obj.ipv4_mapped):
            return True
        if ip_obj.sixtofour is not None and _is_blocked_ip(ip_obj.sixtofour):
            return True
        if ip_obj.teredo is not None:
            server_ip, client_ip = ip_obj.teredo
            if _is_blocked_ip(server_ip) or _is_blocked_ip(client_ip):
                return True
    if any(ip_obj in net for net in _BLOCKED_NETS if ip_obj.version == net.version):
        return True
    return (
        ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_unspecified
        or not ip_obj.is_global
    )


def _is_safe_https_callback_url(raw_url: str) -> bool:
    """Validate HTTPS webhook URL without SSRF/smuggling; network callers must still pin resolved IPs."""
    if not isinstance(raw_url, str) or not raw_url or not raw_url.isascii():
        return False
    if _CTL_CHARS_RE.search(raw_url) or any(ch.isspace() for ch in raw_url) or "\\" in raw_url:
        return False
    try:
        parsed = urlsplit(raw_url)
        port = parsed.port
    except ValueError:
        return False
    if parsed.scheme.lower() != "https" or not parsed.netloc:
        return False
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc or "%" in parsed.netloc:
        return False
    if port is not None and not (1 <= port <= 65535):
        return False
    raw_host = (parsed.hostname or "").lower()
    if not raw_host or raw_host.startswith(".") or ".." in raw_host:
        return False
    host = raw_host[:-1] if raw_host.endswith(".") else raw_host
    if not host or "%" in host or host in _DENIED_EXACT_HOSTS or any(host.endswith(s) for s in _DENIED_SUFFIXES):
        return False
    if ":" not in host:
        labels = host.split(".")
        if labels and all(_NUMERIC_LABEL_RE.fullmatch(lbl) for lbl in labels):
            try:
                if str(ipaddress.IPv4Address(host)) != host:
                    return False
            except ValueError:
                return False
    try:
        ip_obj = ipaddress.ip_address(host)
    except ValueError:
        return True
    return not _is_blocked_ip(ip_obj)


@dataclass(frozen=True, slots=True)
class AudioPostprodLease:
    lease_id: str
    approvals_consumed: int
    estimated_vram_mib: int
    gpu_temp_c: float
    local_only: bool = True

    def validate(self) -> dict[str, Any]:
        if not isinstance(self.lease_id, str) or not self.lease_id.strip() or _CTL_CHARS_RE.search(self.lease_id):
            return {"ok": False, "error_code": "LEASE_ID_REQUIRED"}
        if type(self.approvals_consumed) is not int or self.approvals_consumed != MAX_APPROVALS:
            return {"ok": False, "error_code": "APPROVAL_BUDGET_EXCEEDED"}
        if self.local_only is not True:
            return {"ok": False, "error_code": "CLOUD_AUDIO_EGRESS_FORBIDDEN"}
        if type(self.estimated_vram_mib) is not int or self.estimated_vram_mib < 0:
            return {"ok": False, "error_code": "VRAM_BUDGET_INVALID"}
        if self.estimated_vram_mib > SHARED_WORKSTATION_VRAM_CAP_MIB:
            return {"ok": False, "error_code": "VRAM_BUDGET_EXCEEDED"}
        temp_val = _as_finite_float(self.gpu_temp_c)
        if temp_val is None or temp_val < 0.0:
            return {"ok": False, "error_code": "THERMAL_READING_INVALID"}
        if temp_val > MAX_GPU_TEMP_C:
            return {"ok": False, "error_code": "THERMAL_THROTTLE_HOLD"}
        return {"ok": True, "lease_id": self.lease_id.strip()}


def inspect_raw_capture_pre_agc(
    *,
    hardware_agc_enabled: bool,
    hardware_noise_gate_enabled: bool,
    quiet_floor_variance_db: float,
) -> dict[str, Any]:
    """Reject pre-leveled or hard-gated mic streams that corrupt noise-print & STFT dereverb estimation."""
    if type(hardware_agc_enabled) is not bool or type(hardware_noise_gate_enabled) is not bool:
        raise ValueError("hardware_agc_enabled and hardware_noise_gate_enabled must be booleans")
    qfv = _as_finite_float(quiet_floor_variance_db)
    if qfv is None or qfv < 0.0:
        raise ValueError("quiet_floor_variance_db must be a finite non-negative number")
    warnings: list[str] = []
    if hardware_agc_enabled or qfv > 7.5:
        warnings.append("PRE_DENOISE_AGC_PUMPING_DETECTED")
    if hardware_noise_gate_enabled:
        warnings.append("PRE_DENOISE_NOISE_GATE_DETECTED")
    return {
        "ok": not warnings,
        "recommend_raw_unprocessed_source": bool(warnings),
        "warnings": warnings,
    }


def verify_signed_media_webhook(
    *,
    callback_url: str,
    content_type: str,
    raw_body: bytes,
    headers: Mapping[str, str],
    secret: bytes,
    now_epoch_s: int,
    seen_nonces: set[str],
    max_skew_s: int = _DEFAULT_MAX_SKEW_S,
    max_body_bytes: int = _DEFAULT_MAX_WEBHOOK_BODY_BYTES,
) -> dict[str, Any]:
    """Neutralize cleartext HTTP, SSRF, duplicate-header collisions, and unsigned multipart/form-data retries."""
    if type(max_skew_s) is not int or not (0 <= max_skew_s <= _MAX_ALLOWED_SKEW_S):
        raise ValueError(f"max_skew_s must be an integer in [0, {_MAX_ALLOWED_SKEW_S}]")
    if type(now_epoch_s) is not int or now_epoch_s < 0:
        raise ValueError("now_epoch_s must be a non-negative integer")
    if type(max_body_bytes) is not int or max_body_bytes <= 0:
        raise ValueError("max_body_bytes must be a positive integer")
    if not isinstance(seen_nonces, set):
        raise ValueError("seen_nonces must be a set")
    if not isinstance(raw_body, (bytes, bytearray)) or len(raw_body) > max_body_bytes:
        return {"ok": False, "error_code": "WEBHOOK_BODY_INVALID"}
    if not isinstance(secret, (bytes, bytearray)) or not secret:
        return {"ok": False, "error_code": "WEBHOOK_SECRET_MISSING"}
    if not _is_safe_https_callback_url(callback_url):
        return {"ok": False, "error_code": "WEBHOOK_HTTPS_REQUIRED"}
    if not isinstance(content_type, str) or _CTL_CHARS_RE.search(content_type):
        return {"ok": False, "error_code": "WEBHOOK_CONTENT_TYPE_REJECTED"}
    ct = content_type.split(";", 1)[0].strip().lower()
    if ct != "application/json":
        return {"ok": False, "error_code": "WEBHOOK_CONTENT_TYPE_REJECTED"}
    if not isinstance(headers, Mapping):
        return {"ok": False, "error_code": "WEBHOOK_AUTH_HEADERS_MISSING"}

    norm_headers: dict[str, Any] = {}
    for k, v in headers.items():
        if not isinstance(k, str) or not k.isascii():
            return {"ok": False, "error_code": "WEBHOOK_AUTH_HEADERS_MISSING"}
        lk = k.lower()
        if lk in norm_headers:
            return {"ok": False, "error_code": "WEBHOOK_DUPLICATE_HEADER"}
        norm_headers[lk] = v

    raw_sig = norm_headers.get("x-chaos-signature-256")
    raw_ts = norm_headers.get("x-chaos-timestamp")
    raw_nonce = norm_headers.get("x-chaos-nonce")
    if not isinstance(raw_sig, str) or not isinstance(raw_ts, str) or not isinstance(raw_nonce, str):
        return {"ok": False, "error_code": "WEBHOOK_AUTH_HEADERS_MISSING"}

    sig_hex = raw_sig.lower()
    if not _SIG_HEX_RE.fullmatch(sig_hex) or not _TS_RE.fullmatch(raw_ts) or not _NONCE_RE.fullmatch(raw_nonce):
        return {"ok": False, "error_code": "WEBHOOK_AUTH_HEADERS_MISSING"}
    ts_val = int(raw_ts)
    if abs(now_epoch_s - ts_val) > max_skew_s:
        return {"ok": False, "error_code": "WEBHOOK_TIMESTAMP_SKEW"}

    signing_input = f"{ts_val}.{raw_nonce}.".encode("utf-8") + bytes(raw_body)
    expected = hmac.new(bytes(secret), signing_input, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, sig_hex):
        return {"ok": False, "error_code": "WEBHOOK_SIGNATURE_INVALID"}
    if raw_nonce in seen_nonces:
        return {"ok": False, "error_code": "WEBHOOK_REPLAY_DETECTED"}
    seen_nonces.add(raw_nonce)
    return {"ok": True, "nonce": raw_nonce}
