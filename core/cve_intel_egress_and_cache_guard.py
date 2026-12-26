"""Workstation threat-intel triage guard for ChaosControl (stdlib only).

Enforces single-approval ThreatIntelTriageLease (MAX_APPROVALS = 1),
pinned-IPv4 HTTPS allowlisting with DNS-rebinding & SSRF blocking,
HIBP 5-hex SHA-1 k-anonymity range-only enforcement, 0600 O_NOFOLLOW SQLite
WAL cache verification with per-source TTLs, and prompt-injection/secret
scrubbing on untrusted threat-intel payloads.

Note: ``verify_sqlite_cache_security`` performs fd-based header/mode validation and
pre/post ``lstat`` identity checks around ``sqlite3.connect(..., uri=True)``; Python's
stdlib ``sqlite3`` opens by path, so callers must also keep cache directories `0o700`
to prevent unprivileged same-directory rename races.

APP_VERSION="4.0.3" and versionCode=38 remain untouched.
"""

from __future__ import annotations

import ipaddress
import math
import os
import re
import sqlite3
import stat
import string
import time
from dataclasses import dataclass
from pathlib import Path
from typing import FrozenSet
from urllib.parse import urlparse

from core.forge_undo_and_swarm_guard import scrub_byok_and_tokens_linear
from core.safe_fs import is_link_or_junction
from core.version import APP_VERSION, APP_VERSION_CODE

MAX_APPROVALS = 1
MID_RUN_APPROVALS_ALLOWED = 0
POST_RUN_APPROVALS_ALLOWED = 0
VERSION_CODE = APP_VERSION_CODE
MAX_CVES_PER_LEASE = 50

SQLITE_MAGIC = b"SQLite format 3\x00"
_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_NONBLOCK = getattr(os, "O_NONBLOCK", 0)
_O_CLOEXEC = getattr(os, "O_CLOEXEC", 0)
_SIDECAR_SUFFIXES = ("-wal", "-shm", "-journal")
_ASCII_LOWER_TRANS = str.maketrans(string.ascii_uppercase, string.ascii_lowercase)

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
_INVISIBLE_BIDI_RE = re.compile(
    r"[\u00ad\u034f\u061c\u180e\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufe00-\ufe0f\ufeff\U000e0000-\U000e007f]"
)
_CONTROL_TAGS = ("system", "tool_call", "assistant", "developer")
_INJECTION_PATTERNS = (
    re.compile(r"(?i)(?:ignore|forget|disregard)\s+(?:all\s+|the\s+)?(?:previous\s+instructions|system\s+prompt)"),
    re.compile(r"(?i)override\s+(?:all\s+)?instructions"),
    re.compile(r"(?i)you\s+are\s+now\s+"),
    re.compile(r"(?i)<\s*/?\s*(?:system|tool_call|assistant|developer)\b[^>]*>"),
    re.compile(r"(?i)<\|(?:im_start|im_end|system|assistant|developer)\|>"),
    re.compile(r"(?i)(?:^|[\s:;!])(?:system|assistant|developer|call\s+tool|execute\s+shell)\s*:"),
    re.compile(r"(?i)\b(?:execute_bash|tool_call|exfiltrate)\b"),
)


def _is_strict_num(val: object) -> bool:
    if type(val) not in (int, float):
        return False
    try:
        return math.isfinite(float(val))
    except OverflowError:
        return False


@dataclass(frozen=True)
class ThreatIntelTriageLease:
    """Single-approval lease authorizing bounded threat-intel egress.

    Note: ``verify_egress_request`` validates each single request against the lease;
    callers issuing multiple requests MUST enforce cumulative CVE quota consumption.
    """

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
        if not _is_strict_num(now) or not _is_strict_num(self.expires_at_epoch):
            raise ValueError("LEASE_EXPIRED")
        if float(now) >= float(self.expires_at_epoch):
            raise ValueError("LEASE_EXPIRED")
        if not self.allowed_hosts or not all(isinstance(h, str) for h in self.allowed_hosts):
            raise ValueError("EGRESS_HOST_NOT_ALLOWLISTED: invalid allowed_hosts")
        if not {h.lower() for h in self.allowed_hosts}.issubset(DEFAULT_ALLOWED_HOSTS):
            raise ValueError("EGRESS_HOST_NOT_ALLOWLISTED: host outside DEFAULT_ALLOWED_HOSTS")


def _validate_public_ipv4(ip_text: str) -> ipaddress.IPv4Address:
    if not isinstance(ip_text, str):
        raise ValueError(f"NON_IPV4_OR_MAPPED_ADDRESS_FORBIDDEN: {ip_text!r}")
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
    """Validates HTTPS allowlist, pinned-IPv4 DNS-rebinding guard, and HIBP k-anonymity.

    Callers MUST issue requests using the returned ``normalized_url`` and ``pinned_ipv4``.
    """
    lease.validate(requested_cves=1, now_epoch=now_epoch)
    if not isinstance(url, str) or not url:
        raise ValueError("CONTROL_CHAR_IN_URL_FORBIDDEN")
    if "\\" in url or any(ord(ch) <= 0x20 or 0x7F <= ord(ch) <= 0x9F for ch in url):
        raise ValueError("CONTROL_CHAR_IN_URL_FORBIDDEN")
    parsed = urlparse(url)
    if parsed.scheme.lower() != "https":
        raise ValueError(f"CLEARTEXT_OR_UNSUPPORTED_SCHEME_FORBIDDEN: {parsed.scheme}")
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise ValueError("URL_USERINFO_FORBIDDEN")
    if parsed.netloc.count(":") > 1:
        raise ValueError(f"NON_HTTPS_PORT_FORBIDDEN: {parsed.netloc!r}")
    if ":" in parsed.netloc:
        raw_port = parsed.netloc.rsplit(":", 1)[1]
        if raw_port != "443":
            raise ValueError(f"NON_HTTPS_PORT_FORBIDDEN: {raw_port!r}")

    host = (parsed.hostname or "").lower()
    if not host or host.endswith(".") or host not in {h.lower() for h in lease.allowed_hosts}:
        raise ValueError(f"EGRESS_HOST_NOT_ALLOWLISTED: {host}")

    pinned = _validate_public_ipv4(pinned_ipv4)
    resolved = _validate_public_ipv4(resolved_ipv4)
    if pinned != resolved:
        raise ValueError(f"DNS_REBINDING_DETECTED: pinned={pinned} resolved={resolved}")

    path = parsed.path or "/"
    if host.rstrip(".") == "api.pwnedpasswords.com":
        if (
            "?" in url
            or "#" in url
            or ";" in url
            or parsed.params
            or parsed.query
            or parsed.fragment
            or not _HIBP_RANGE_RE.fullmatch(path)
        ):
            raise ValueError("HIBP_FULL_SECRET_EGRESS_FORBIDDEN")

    return {
        "host": host,
        "pinned_ipv4": str(pinned),
        "path": path,
        "normalized_url": f"https://{host}{path}",
    }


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


def _check_sidecar_security(sidecar_path: str) -> tuple[int, int] | None:
    p = Path(sidecar_path)
    if not os.path.lexists(p):
        return None
    if is_link_or_junction(p):
        raise ValueError(f"CACHE_SIDECAR_SYMLINK_FORBIDDEN: {sidecar_path}")
    flags = os.O_RDONLY | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC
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
            if mode != 0o600:
                raise ValueError(f"CACHE_INSECURE_PERMISSIONS: {oct(mode)} on sidecar (expected 0o600)")
        return (st.st_dev, st.st_ino)
    finally:
        os.close(fd)


def _verify_file_identities(
    db_path: str,
    expected_db_id: tuple[int, int],
    sidecar_ids: dict[str, tuple[int, int] | None],
    *,
    allow_created_sidecars: bool = False,
) -> None:
    target = Path(db_path)
    if is_link_or_junction(target) or (target.parent != target and is_link_or_junction(target.parent)):
        raise ValueError("CACHE_OPEN_NOFOLLOW_FAILED: replaced with symlink")
    try:
        cur_st = os.lstat(db_path)
    except OSError as exc:
        raise ValueError(f"CACHE_TOCTOU_SWAP_DETECTED: {exc}") from exc
    if not stat.S_ISREG(cur_st.st_mode) or (cur_st.st_dev, cur_st.st_ino) != expected_db_id:
        raise ValueError("CACHE_TOCTOU_SWAP_DETECTED")
    if os.name == "posix" and stat.S_IMODE(cur_st.st_mode) != 0o600:
        raise ValueError(f"CACHE_INSECURE_PERMISSIONS: {oct(stat.S_IMODE(cur_st.st_mode))} (expected 0o600)")

    for suf, exp in sidecar_ids.items():
        sp = f"{db_path}{suf}"
        if exp is None:
            if os.path.lexists(sp):
                if allow_created_sidecars:
                    _check_sidecar_security(sp)
                else:
                    raise ValueError(f"CACHE_TOCTOU_SWAP_DETECTED: unexpected sidecar {sp}")
        else:
            if is_link_or_junction(Path(sp)):
                raise ValueError(f"CACHE_SIDECAR_SYMLINK_FORBIDDEN: {sp}")
            try:
                sst = os.lstat(sp)
            except OSError as exc:
                raise ValueError(f"CACHE_TOCTOU_SWAP_DETECTED: sidecar vanished {sp}: {exc}") from exc
            if not stat.S_ISREG(sst.st_mode) or (sst.st_dev, sst.st_ino) != exp:
                raise ValueError(f"CACHE_TOCTOU_SWAP_DETECTED: sidecar swapped {sp}")
            if os.name == "posix" and stat.S_IMODE(sst.st_mode) != 0o600:
                raise ValueError(f"CACHE_INSECURE_PERMISSIONS: {oct(stat.S_IMODE(sst.st_mode))} on sidecar (expected 0o600)")


def verify_sqlite_cache_security(db_path: str) -> dict[str, object]:
    """Verifies O_NOFOLLOW|O_NONBLOCK safety, 0600 POSIX perms, WAL mode, sidecars, and SQLite header."""
    target = Path(db_path)
    if is_link_or_junction(target) or (target.parent != target and is_link_or_junction(target.parent)):
        raise ValueError(f"CACHE_OPEN_NOFOLLOW_FAILED: symlink or junction rejected: {db_path}")
    flags = os.O_RDONLY | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC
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

    sidecar_ids = {suf: _check_sidecar_security(f"{db_path}{suf}") for suf in _SIDECAR_SUFFIXES}
    _verify_file_identities(db_path, expected_id, sidecar_ids)

    uri = f"{target.resolve().as_uri()}?mode=ro"
    try:
        conn = sqlite3.connect(uri, uri=True)
        try:
            journal_mode = conn.execute("PRAGMA journal_mode;").fetchone()
            mode_str = str(journal_mode[0]).lower() if journal_mode else "unknown"
        finally:
            conn.close()
    except sqlite3.Error as exc:
        raise ValueError(f"CACHE_SQLITE_ERROR: {exc}") from exc

    _verify_file_identities(db_path, expected_id, sidecar_ids, allow_created_sidecars=True)
    if mode_str != "wal":
        raise ValueError(f"CACHE_JOURNAL_MODE_NOT_WAL: {mode_str}")

    return {"mode": oct(mode), "sqlite_header_ok": True, "journal_mode": mode_str}


def is_cache_entry_fresh(source: str, fetched_at_epoch: float, now_epoch: float | None = None) -> bool:
    """Checks per-source cache freshness (cve=3600s, epss=21600s, kev=86400s)."""
    key = source.strip().lower()
    if key not in SOURCE_TTL_SECONDS:
        raise ValueError(f"UNKNOWN_CACHE_SOURCE: {source}")
    now = time.time() if now_epoch is None else now_epoch
    if not _is_strict_num(fetched_at_epoch) or not _is_strict_num(now):
        raise ValueError("INVALID_CACHE_TIMESTAMP")
    try:
        age = float(now) - float(fetched_at_epoch)
    except OverflowError:
        return False
    return math.isfinite(age) and 0.0 <= age <= SOURCE_TTL_SECONDS[key]


def _strip_ansi_linear(text: str) -> tuple[str, bool]:
    """Linear-time removal of 7-bit/C1 CSI, OSC (incl. unterminated), DCS, and 2-char ESC sequences."""
    if "\x1b" not in text and "\x9b" not in text:
        return text, False
    out: list[str] = []
    i = 0
    n = len(text)
    hit = False
    while i < n:
        ch = text[i]
        if ch == "\x9b":
            hit = True
            j = i + 1
            while j < n and 0x20 <= ord(text[j]) <= 0x3F:
                j += 1
            if j < n and 0x40 <= ord(text[j]) <= 0x7E:
                j += 1
            i = j
            continue
        if ch == "\x1b":
            hit = True
            if i + 1 >= n:
                break
            nxt = text[i + 1]
            if nxt == "[":
                j = i + 2
                while j < n and 0x20 <= ord(text[j]) <= 0x3F:
                    j += 1
                if j < n and 0x40 <= ord(text[j]) <= 0x7E:
                    j += 1
                i = j
                continue
            if nxt == "]":
                j = i + 2
                while j < n:
                    if text[j] == "\x07":
                        j += 1
                        break
                    if text[j] == "\x1b" and j + 1 < n and text[j + 1] == "\\":
                        j += 2
                        break
                    j += 1
                i = j
                continue
            if nxt == "P":
                j = i + 2
                while j < n:
                    if text[j] == "\x1b" and j + 1 < n and text[j + 1] == "\\":
                        j += 2
                        break
                    j += 1
                i = j
                continue
            i += 2
            continue
        out.append(ch)
        i += 1
    return "".join(out), hit


def _strip_control_tag_blocks_linear(text: str) -> tuple[str, bool]:
    """Linear-time, index-preserving removal of <system>/<tool_call>/<assistant>/<developer> blocks."""
    low = text.translate(_ASCII_LOWER_TRANS)
    if not any(f"<{tag}" in low for tag in _CONTROL_TAGS):
        return text, False
    out: list[str] = []
    no_close: set[str] = set()
    pos = 0
    n = len(text)
    modified = False
    while pos < n:
        lt = low.find("<", pos)
        if lt == -1:
            out.append(text[pos:])
            break
        matched_tag = None
        for tag in _CONTROL_TAGS:
            if low.startswith(tag, lt + 1):
                end_ch = lt + 1 + len(tag)
                if end_ch < n and (low[end_ch] in "> \t\r\n/"):
                    matched_tag = tag
                    break
        if matched_tag is None or matched_tag in no_close:
            out.append(text[pos : lt + 1])
            pos = lt + 1
            continue
        open_gt = low.find(">", lt + 1 + len(matched_tag))
        if open_gt == -1:
            no_close.add(matched_tag)
            out.append(text[pos : lt + 1])
            pos = lt + 1
            continue
        close_idx = low.find(f"</{matched_tag}", open_gt + 1)
        close_gt = -1
        while close_idx != -1:
            after = close_idx + 2 + len(matched_tag)
            while after < n and low[after] in " \t\r\n":
                after += 1
            if after < n and low[after] == ">":
                close_gt = after
                break
            close_idx = low.find(f"</{matched_tag}", close_idx + 2)
        if close_gt == -1:
            no_close.add(matched_tag)
            out.append(text[pos : lt + 1])
            pos = lt + 1
            continue
        out.append(text[pos:lt])
        out.append("[NEUTRALIZED_UNTRUSTED_DIRECTIVE]")
        modified = True
        pos = close_gt + 1
    return "".join(out), modified


def scrub_threat_intel_text(raw_text: str) -> tuple[str, list[str]]:
    """Redacts secrets/JWTs/PEMs and neutralizes bidi/zero-width/ANSI/prompt-injection directives."""
    if not isinstance(raw_text, str):
        raise ValueError("INVALID_TEXT_INPUT")
    findings: list[str] = []
    cleaned = raw_text

    if _INVISIBLE_BIDI_RE.search(cleaned):
        cleaned = _INVISIBLE_BIDI_RE.sub("", cleaned)
        findings.append("BIDI_OVERRIDE_STRIPPED")

    ansi_cleaned, ansi_hit = _strip_ansi_linear(cleaned)
    if ansi_hit:
        cleaned = ansi_cleaned
        findings.append("ANSI_ESCAPE_STRIPPED")

    secret_cleaned = scrub_byok_and_tokens_linear(cleaned)
    if secret_cleaned != cleaned:
        findings.append("SECRET_REDACTED:[REDACTED_TOKEN]")
        cleaned = secret_cleaned

    tag_cleaned, tag_hit = _strip_control_tag_blocks_linear(cleaned)
    if tag_hit:
        findings.append("PROMPT_INJECTION_NEUTRALIZED")
        cleaned = tag_cleaned

    for pattern in _INJECTION_PATTERNS:
        if pattern.search(cleaned):
            findings.append("PROMPT_INJECTION_NEUTRALIZED")
            cleaned = pattern.sub("[NEUTRALIZED_UNTRUSTED_DIRECTIVE]", cleaned)
    return cleaned, findings
