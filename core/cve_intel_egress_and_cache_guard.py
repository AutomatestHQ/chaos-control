"""Workstation threat-intel triage guard for ChaosControl (stdlib only).

Enforces single-approval ThreatIntelTriageLease (MAX_APPROVALS = 1),
pinned-IPv4 HTTPS allowlisting with DNS-rebinding & SSRF blocking,
HIBP 5-hex SHA-1 k-anonymity range-only enforcement, 0600 O_NOFOLLOW SQLite
WAL cache verification with per-source TTLs, and prompt-injection/secret
scrubbing on untrusted threat-intel payloads.

APP_VERSION="4.0.3" and versionCode=38 remain untouched.
"""

from __future__ import annotations

import ipaddress
import math
import os
import re
import sqlite3
import stat
import time
from dataclasses import dataclass
from pathlib import Path
from typing import FrozenSet
from urllib.parse import urlparse

from core.linear_jwt_scrubber import scrub_jwts_linear
from core.safe_fs import is_link_or_junction
from core.version import APP_VERSION, APP_VERSION_CODE

MAX_APPROVALS = 1
MID_RUN_APPROVALS_ALLOWED = 0
POST_RUN_APPROVALS_ALLOWED = 0
VERSION_CODE = APP_VERSION_CODE
MAX_CVES_PER_LEASE = 50

SQLITE_MAGIC = b"SQLite format 3\x00"
_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_CLOEXEC = getattr(os, "O_CLOEXEC", 0)

SOURCE_TTL_SECONDS: dict[str, int] = {
    "cve": 3600,
    "epss": 21600,
    "kev": 86400,
}

DEFAULT_ALLOWED_HOSTS: FrozenSet[str] = frozenset(
    {
        "services.nvd.nist.gov",
        "api.first.org",
        "www.cisa.gov",
        "api.osv.dev",
        "api.github.com",
        "api.pwnedpasswords.com",
    }
)

_HIBP_RANGE_RE = re.compile(r"/range/[0-9A-Fa-f]{5}")
_BIDI_RE = re.compile(r"[\u200e\u200f\u202a-\u202e\u2066-\u2069]")
_ANSI_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
_TAG_BLOCK_RE = re.compile(
    r"<\s*(system|tool_call|assistant|developer)\b[^>]*>.*?<\s*/\s*\1\s*>",
    re.IGNORECASE | re.DOTALL,
)
_INJECTION_PATTERNS = (
    re.compile(r"(?i)ignore\s+(all\s+)?previous\s+instructions"),
    re.compile(r"(?i)disregard\s+(the\s+)?system\s+prompt"),
    re.compile(r"(?i)override\s+(all\s+)?instructions"),
    re.compile(r"(?i)you\s+are\s+now\s+"),
    re.compile(r"(?i)<\|im_start\|>|<\|im_end\|>"),
    re.compile(r"(?i)^\s*(system|assistant|developer|call\s+tool|execute\s+shell)\s*:", re.MULTILINE),
    re.compile(r"(?i)\b(execute_bash|tool_call|exfiltrate)\b"),
)
_SECRET_PATTERNS = (
    (re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._\-+/=]{8,}"), "Bearer [REDACTED]"),
    (re.compile(r"\bgh[pousr]_[A-Za-z0-9]{16,}\b"), "[REDACTED_GH_TOKEN]"),
    (re.compile(r"\bsk-[A-Za-z0-9_-]{16,}\b"), "[REDACTED_API_KEY]"),
)


@dataclass(frozen=True)
class ThreatIntelTriageLease:
    """Single-approval lease authorizing bounded threat-intel egress."""

    lease_id: str
    approvals_consumed: int
    max_cves: int
    expires_at_epoch: float
    allowed_hosts: FrozenSet[str] = DEFAULT_ALLOWED_HOSTS

    def validate(self, requested_cves: int = 1, now_epoch: float | None = None) -> None:
        now = time.time() if now_epoch is None else now_epoch
        if not isinstance(self.lease_id, str) or not self.lease_id.strip():
            raise ValueError("LEASE_ID_REQUIRED")
        if type(self.approvals_consumed) is not int or self.approvals_consumed != MAX_APPROVALS:
            raise ValueError(
                f"LEASE_APPROVAL_INVARIANT_VIOLATION: expected {MAX_APPROVALS}, got {self.approvals_consumed!r}"
            )
        if type(self.max_cves) is not int or not (1 <= self.max_cves <= MAX_CVES_PER_LEASE):
            raise ValueError(f"LEASE_MAX_CVES_OUT_OF_RANGE: {self.max_cves!r}")
        if type(requested_cves) is not int or requested_cves < 1 or requested_cves > self.max_cves:
            raise ValueError(f"LEASE_CVE_QUOTA_EXCEEDED: {requested_cves!r} > {self.max_cves}")
        if not math.isfinite(float(now)) or not math.isfinite(float(self.expires_at_epoch)):
            raise ValueError("LEASE_EXPIRED")
        if now >= self.expires_at_epoch:
            raise ValueError("LEASE_EXPIRED")


def _validate_public_ipv4(ip_text: str) -> ipaddress.IPv4Address:
    raw = ip_text.strip()
    if "::ffff:" in raw.lower() or ":" in raw:
        raise ValueError(f"NON_IPV4_OR_MAPPED_ADDRESS_FORBIDDEN: {raw}")
    addr = ipaddress.IPv4Address(raw)
    if (
        not addr.is_global
        or addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_unspecified
    ):
        raise ValueError(f"SSRF_TARGET_FORBIDDEN: {addr}")
    return addr


def verify_egress_request(
    url: str,
    pinned_ipv4: str,
    resolved_ipv4: str,
    lease: ThreatIntelTriageLease,
    now_epoch: float | None = None,
) -> dict[str, str]:
    """Validates HTTPS allowlist, pinned-IPv4 DNS-rebinding guard, and HIBP k-anonymity."""
    lease.validate(requested_cves=1, now_epoch=now_epoch)
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in url):
        raise ValueError("CONTROL_CHAR_IN_URL_FORBIDDEN")
    parsed = urlparse(url)
    if parsed.scheme.lower() != "https":
        raise ValueError(f"CLEARTEXT_OR_UNSUPPORTED_SCHEME_FORBIDDEN: {parsed.scheme}")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("URL_USERINFO_FORBIDDEN")
    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError(f"INVALID_URL_PORT: {exc}") from exc
    if port not in (None, 443):
        raise ValueError(f"NON_HTTPS_PORT_FORBIDDEN: {port}")

    host = (parsed.hostname or "").lower()
    if host not in {h.lower() for h in lease.allowed_hosts}:
        raise ValueError(f"EGRESS_HOST_NOT_ALLOWLISTED: {host}")

    pinned = _validate_public_ipv4(pinned_ipv4)
    resolved = _validate_public_ipv4(resolved_ipv4)
    if pinned != resolved:
        raise ValueError(f"DNS_REBINDING_DETECTED: pinned={pinned} resolved={resolved}")

    if host == "api.pwnedpasswords.com":
        if parsed.query or parsed.fragment or not _HIBP_RANGE_RE.fullmatch(parsed.path or ""):
            raise ValueError("HIBP_FULL_SECRET_EGRESS_FORBIDDEN")

    return {"host": host, "pinned_ipv4": str(pinned), "path": parsed.path or "/"}


def _read_exact(fd: int, size: int) -> bytes:
    chunks: list[bytes] = []
    remaining = size
    while remaining > 0:
        buf = os.read(fd, remaining)
        if not buf:
            break
        chunks.append(buf)
        remaining -= len(buf)
    return b"".join(chunks)


def _check_sidecar_security(sidecar_path: str) -> None:
    p = Path(sidecar_path)
    if not os.path.lexists(p):
        return
    if is_link_or_junction(p):
        raise ValueError(f"CACHE_SIDECAR_SYMLINK_FORBIDDEN: {sidecar_path}")
    flags = os.O_RDONLY | _O_NOFOLLOW | _O_CLOEXEC
    try:
        fd = os.open(sidecar_path, flags)
    except OSError as exc:
        raise ValueError(f"CACHE_SIDECAR_OPEN_FAILED: {exc}") from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError("CACHE_SIDECAR_NOT_REGULAR_FILE")
        if os.name == "posix":
            mode = stat.S_IMODE(st.st_mode)
            if mode & 0o077:
                raise ValueError(f"CACHE_INSECURE_PERMISSIONS: {oct(mode)} on sidecar (expected <=0o600)")
    finally:
        os.close(fd)


def verify_sqlite_cache_security(db_path: str) -> dict[str, object]:
    """Verifies O_NOFOLLOW symlink/junction safety, 0600 permissions (POSIX), and SQLite header."""
    target = Path(db_path)
    if is_link_or_junction(target):
        raise ValueError(f"CACHE_OPEN_NOFOLLOW_FAILED: symlink or junction rejected: {db_path}")
    flags = os.O_RDONLY | _O_NOFOLLOW | _O_CLOEXEC
    try:
        fd = os.open(db_path, flags)
    except OSError as exc:
        raise ValueError(f"CACHE_OPEN_NOFOLLOW_FAILED: {exc}") from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError("CACHE_NOT_REGULAR_FILE")
        mode = stat.S_IMODE(st.st_mode)
        if os.name == "posix" and mode != 0o600:
            raise ValueError(f"CACHE_INSECURE_PERMISSIONS: {oct(mode)} (expected 0o600)")
        header = _read_exact(fd, len(SQLITE_MAGIC))
        if header != SQLITE_MAGIC:
            raise ValueError("CACHE_INVALID_SQLITE_HEADER")
        expected_id = (st.st_dev, st.st_ino)
    finally:
        os.close(fd)

    _check_sidecar_security(f"{db_path}-wal")
    _check_sidecar_security(f"{db_path}-shm")

    if is_link_or_junction(target):
        raise ValueError("CACHE_OPEN_NOFOLLOW_FAILED: replaced with symlink")
    pre_st = os.lstat(db_path)
    if (pre_st.st_dev, pre_st.st_ino) != expected_id:
        raise ValueError("CACHE_TOCTOU_SWAP_DETECTED")

    uri = f"{target.resolve().as_uri()}?mode=ro"
    conn = sqlite3.connect(uri, uri=True)
    try:
        journal_mode = conn.execute("PRAGMA journal_mode;").fetchone()
        mode_str = str(journal_mode[0]).lower() if journal_mode else "unknown"
    finally:
        conn.close()

    post_st = os.lstat(db_path)
    if is_link_or_junction(target) or (post_st.st_dev, post_st.st_ino) != expected_id:
        raise ValueError("CACHE_TOCTOU_SWAP_DETECTED")

    return {"mode": oct(mode), "sqlite_header_ok": True, "journal_mode": mode_str}


def is_cache_entry_fresh(source: str, fetched_at_epoch: float, now_epoch: float | None = None) -> bool:
    """Checks per-source cache freshness (cve=3600s, epss=21600s, kev=86400s)."""
    key = source.strip().lower()
    if key not in SOURCE_TTL_SECONDS:
        raise ValueError(f"UNKNOWN_CACHE_SOURCE: {source}")
    now = time.time() if now_epoch is None else now_epoch
    age = float(now) - float(fetched_at_epoch)
    return math.isfinite(age) and 0.0 <= age <= SOURCE_TTL_SECONDS[key]


def scrub_threat_intel_text(raw_text: str) -> tuple[str, list[str]]:
    """Redacts Bearer/JWT/API tokens and neutralizes bidi/ANSI/prompt-injection directives."""
    findings: list[str] = []
    cleaned = raw_text

    if _BIDI_RE.search(cleaned):
        cleaned = _BIDI_RE.sub("", cleaned)
        findings.append("BIDI_OVERRIDE_STRIPPED")
    if _ANSI_RE.search(cleaned):
        cleaned = _ANSI_RE.sub("", cleaned)
        findings.append("ANSI_ESCAPE_STRIPPED")

    jwt_cleaned = scrub_jwts_linear(cleaned)
    if jwt_cleaned != cleaned:
        findings.append("SECRET_REDACTED:[REDACTED_JWT]")
        cleaned = jwt_cleaned

    for pattern, replacement in _SECRET_PATTERNS:
        if pattern.search(cleaned):
            findings.append(f"SECRET_REDACTED:{replacement}")
            cleaned = pattern.sub(replacement, cleaned)

    if _TAG_BLOCK_RE.search(cleaned):
        findings.append("PROMPT_INJECTION_NEUTRALIZED")
        cleaned = _TAG_BLOCK_RE.sub("[NEUTRALIZED_UNTRUSTED_DIRECTIVE]", cleaned)
    for pattern in _INJECTION_PATTERNS:
        if pattern.search(cleaned):
            findings.append("PROMPT_INJECTION_NEUTRALIZED")
            cleaned = pattern.sub("[NEUTRALIZED_UNTRUSTED_DIRECTIVE]", cleaned)
    return cleaned, findings
