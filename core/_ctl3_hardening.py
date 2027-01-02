# SPDX-License-Identifier: MIT
"""Shared stdlib security hardening helpers for CTL-3 UI/HUD/Approval guards.

Provides:
  - Strict URL parsing and SSRF host/IP validation (whitespace/control/userinfo/zone-id rejection,
    C-style octal/hex/decimal/shorthand IPv4 literal blocking, IPv6 NAT64/IPv4-compat/IPv4-mapped/
    SIIT IPv4-translated ``::ffff:0:0:0/96``/6to4/Teredo/ULA/link-local blocking, CGNAT & IMDS).
  - Raw ``..`` path traversal rejection before ``os.path.abspath()`` and POSIX step-by-step
    ``dir_fd`` ``O_DIRECTORY | O_NOFOLLOW`` regular-file confinement with Windows-safe fallback.
  - Bounded integer (``bit_length()``) and finite-float validators rejecting ``bool`` masquerading.
  - Unicode ``Cf``/bidi stripping and iterative fixed-point escape decoding for injection/secret scans.
  - Common secret/PII scrubbing primitives.
"""

from __future__ import annotations

import html
import ipaddress
import math
import os
import posixpath
import re
import stat
import sys
import unicodedata
from pathlib import Path
from typing import Any
from urllib.parse import SplitResult, unquote, urlsplit

from core.linear_jwt_scrubber import REDACTION as _JWT_REDACTION
from core.linear_jwt_scrubber import scrub_jwts_linear

MAX_SAFE_INT_BITS = 63
MAX_DECODE_CHARS = 65_536
MAX_DECODE_ROUNDS = 6

_NUMERIC_IP_LABEL_RE = re.compile(r"^(?:0[xX][0-9a-fA-F]+|0[0-7]+|[0-9]+)$")
_PATH_SPLIT_RE = re.compile(r"[/\\]+")
_UNICODE_ESCAPE_RE = re.compile(r"\\u([0-9a-fA-F]{4})|\\x([0-9a-fA-F]{2})")
_EMPTY_PORT_RE = re.compile(r"(?:\]|[^:\]]):$")

_METADATA_HOSTNAMES: frozenset[str] = frozenset({
    "metadata.google.internal",
    "metadata.goog",
    "metadata",
    "instance-data",
    "169.254.169.254",
    "168.63.129.16",
    "fd00:ec2::254",
})

_LOOPBACK_HOSTNAMES: frozenset[str] = frozenset({
    "localhost",
    "localhost.localdomain",
    "ip6-localhost",
    "ip6-loopback",
})

_LOCAL_SUFFIXES: tuple[str, ...] = (
    ".localhost",
    ".localdomain",
    ".local",
    ".internal",
    ".home.arpa",
)

_BLOCKED_EXACT_IPS: frozenset[str] = frozenset({
    "168.63.129.16",
    "169.254.169.254",
    "fd00:ec2::254",
})

_CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")
_IPV4_6TO4_ANYCAST_NET = ipaddress.ip_network("192.88.99.0/24")
_IPV6_LINK_LOCAL_NET = ipaddress.ip_network("fe80::/10")
_IPV6_SITE_LOCAL_NET = ipaddress.ip_network("fec0::/10")
_IPV6_TRANSLATION_NETS: tuple[ipaddress.IPv6Network, ...] = (
    ipaddress.ip_network("64:ff9b::/96"),       # RFC 6052 Well-Known NAT64
    ipaddress.ip_network("64:ff9b:1::/48"),     # RFC 8215 Local-Use NAT64
    ipaddress.ip_network("::ffff:0:0:0/96"),    # RFC 2765 SIIT IPv4-translated (NOT ::ffff:0:0/96)
    ipaddress.ip_network("::/96"),              # Deprecated IPv4-compatible IPv6
    ipaddress.ip_network("2002::/16"),          # RFC 3056 6to4
    ipaddress.ip_network("2001::/32"),          # RFC 4380 Teredo
)

BIDI_CONTROL_CHARS: frozenset[str] = frozenset(
    {
        "\u061c",
        "\u200e",
        "\u200f",
        *(chr(c) for c in range(0x202A, 0x202F)),
        *(chr(c) for c in range(0x2066, 0x206A)),
    }
)

_O_DIRECTORY = getattr(os, "O_DIRECTORY", 0)
_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_NONBLOCK = getattr(os, "O_NONBLOCK", 0)
_DARWIN_SYSTEM_SYMLINKS: frozenset[str] = frozenset({"/var", "/tmp", "/etc"})

_GH_TOKEN_RE = re.compile(
    r"\b(?:gh[pousr]_[A-Za-z0-9]{20,255}|github_pat_[A-Za-z0-9_]{20,255}|AIza[0-9A-Za-z_-]{35})\b"
)
_BEARER_RE = re.compile(r"(?i)\bBearer\s+(?!\[REDACTED(?:_|\]))[A-Za-z0-9._~+/=-]{4,}")
_AUTH_MULTI_PARAM_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_])(authorization)(\s*[:=]\s*)(?:Digest|AWS4-HMAC-SHA256|OAuth|Signature|MAC)\s+(?!\[REDACTED(?:_|\]))[^\r\n}]+"
)
_AUTH_SCHEME_CRED_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_])(authorization)(\s*[:=]\s*)(?!Bearer\s+\[REDACTED(?:_|\])|\[REDACTED(?:_|\]))[A-Za-z][A-Za-z0-9._-]{0,31}\s+(?!\[REDACTED(?:_|\]))[A-Za-z0-9._~+/=:-]+"
)
_SHORT_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{5,12}\.[A-Za-z0-9_-]{8,12}\.[A-Za-z0-9_-]{8,12}\b")
_EMAIL_RE = re.compile(r"(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}(?![A-Za-z0-9-])")
_COOKIE_HEADER_RE = re.compile(r"(?i)\b(?:cookie|set-cookie)\s*:\s*[^\r\n]+")
_OAUTH_PARAM_RE = re.compile(
    r"(?i)([?&#](?:code|state|access_token|id_token|refresh_token|client_secret)=)(?!\[REDACTED(?:_|\]))[^&#\s]+"
)
_INLINE_KV_SECRET_RE = re.compile(
    r"""(?i)(?<![A-Za-z0-9_])(["']?)(password|passwd|pwd|token|secret|api[_-]?key|apikey|client_secret|authorization|access_token|refresh_token|id_token)\1(\s*[:=]\s*)(?!Bearer\s+\[REDACTED(?:_|\])|\[REDACTED(?:_|\]))(?:"(?:\\.|[^"\\\r\n])*"|'(?:\\.|[^'\\\r\n])*'|[^\s,;\"'<>}\]]+)"""
)
_PHONE_RE = re.compile(
    r"(?<![A-Za-z0-9])(?:\+\d{1,3}[\s.-]?)?(?:\(\d{2,4}\)[\s.-]?|\d{2,4}[\s.-])\d{3,4}[\s.-]\d{3,4}(?![A-Za-z0-9])"
    r"|(?<![A-Za-z0-9])\+\d{7,15}(?![A-Za-z0-9])"
)


def strict_int(
    value: Any,
    *,
    name: str,
    min_value: int | None = None,
    max_value: int | None = None,
    max_bits: int = MAX_SAFE_INT_BITS,
) -> int:
    """Validate an exact bounded integer, rejecting ``bool``, floats, and unbounded ints."""
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{name} must be an integer")
    if value.bit_length() > max_bits:
        raise ValueError(f"{name} exceeds {max_bits}-bit bound")
    if min_value is not None and value < min_value:
        raise ValueError(f"{name} must be >= {min_value}")
    if max_value is not None and value > max_value:
        raise ValueError(f"{name} must be <= {max_value}")
    return value


def strict_float(
    value: Any,
    *,
    name: str,
    min_value: float | None = None,
    max_value: float | None = None,
) -> float:
    """Validate a finite real number, rejecting ``bool``, ``NaN``, and ``+/-inf``."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{name} must be a finite number")
    if isinstance(value, int) and value.bit_length() > MAX_SAFE_INT_BITS:
        raise ValueError(f"{name} exceeds integer bit bound")
    num = float(value)
    if not math.isfinite(num):
        raise ValueError(f"{name} must be finite")
    if min_value is not None and num < min_value:
        raise ValueError(f"{name} must be >= {min_value}")
    if max_value is not None and num > max_value:
        raise ValueError(f"{name} must be <= {max_value}")
    return num


def strict_bool(value: Any, *, name: str) -> bool:
    """Validate an exact boolean value."""
    if not isinstance(value, bool):
        raise ValueError(f"{name} must be a boolean")
    return value


def has_cf_or_control_char(text: str) -> bool:
    """Return True if ``text`` contains any ASCII control, Unicode Cf/Cc/Cs, or bidi control character."""
    for ch in text:
        if ord(ch) < 0x20 or ord(ch) == 0x7F or ch in BIDI_CONTROL_CHARS:
            return True
        if unicodedata.category(ch) in ("Cf", "Cc", "Cs"):
            return True
    return False


def strip_cf_and_bidi(text: str) -> tuple[str, int, int]:
    """Strip Unicode Cf format characters and bidi controls.

    Returns ``(cleaned_text, bidi_removed, total_cf_removed)``.
    """
    if not isinstance(text, str):
        raise ValueError("text must be a string")
    out_chars: list[str] = []
    bidi_removed = 0
    cf_removed = 0
    for ch in text:
        is_bidi = ch in BIDI_CONTROL_CHARS
        is_cf = unicodedata.category(ch) == "Cf"
        if is_bidi:
            bidi_removed += 1
            if is_cf:
                cf_removed += 1
            continue
        if is_cf:
            cf_removed += 1
            continue
        out_chars.append(ch)
    return "".join(out_chars), bidi_removed, cf_removed


def _decode_backslash_escapes(text: str) -> str:
    def _repl(match: re.Match[str]) -> str:
        hex_val = match.group(1) or match.group(2)
        if not hex_val:
            return match.group(0)
        codepoint = int(hex_val, 16)
        if codepoint == 0 or 0xD800 <= codepoint <= 0xDFFF:
            return ""
        return chr(codepoint)

    return _UNICODE_ESCAPE_RE.sub(_repl, text)


def decode_fixed_point(text: str, *, max_rounds: int = MAX_DECODE_ROUNDS) -> str:
    """Iteratively decode HTML entities, percent-encoding, and ``\\u``/``\\x`` escapes + NFKC + Cf-strip.

    Fails closed (raises ``ValueError``) if input or expanded output exceeds ``MAX_DECODE_CHARS``
    so oversized padding can never hide a trailing payload.
    """
    if not isinstance(text, str):
        raise ValueError("text must be a string")
    if len(text) > MAX_DECODE_CHARS:
        raise ValueError(f"text exceeds MAX_DECODE_CHARS ({MAX_DECODE_CHARS})")
    cur = text
    for _ in range(max(1, min(max_rounds, MAX_DECODE_ROUNDS))):
        nxt = html.unescape(cur)
        nxt = unquote(nxt)
        nxt = _decode_backslash_escapes(nxt)
        nxt = nxt.replace("\x00", "")
        nxt = unicodedata.normalize("NFKC", nxt)
        nxt, _, _ = strip_cf_and_bidi(nxt)
        if len(nxt) > MAX_DECODE_CHARS:
            raise ValueError(f"decoded text exceeds MAX_DECODE_CHARS ({MAX_DECODE_CHARS})")
        if nxt == cur:
            break
        cur = nxt
    return cur


def is_noncanonical_ip_literal(host: str) -> bool:
    """Detect decimal, C-style octal, hex, and shorthand IPv4 literals.

    Catches e.g. ``0251.0376.0251.0376``, ``0177.0.0.1``, ``017700000001``,
    ``2852039166``, ``0x7f000001``, and ``127.1``.
    """
    if not host or len(host) > 253:
        return False
    labels = host.split(".")
    if not labels or len(labels) > 4:
        return False
    return all(bool(_NUMERIC_IP_LABEL_RE.fullmatch(lbl)) for lbl in labels)


def is_blocked_ssrf_ip(
    ip: ipaddress.IPv4Address | ipaddress.IPv6Address,
    *,
    allow_loopback: bool = False,
) -> bool:
    """Return True if ``ip`` is a non-public, cloud-metadata, CGNAT, or IPv6-translated SSRF target."""
    if isinstance(ip, ipaddress.IPv6Address):
        if allow_loopback and ip.is_loopback:
            return False
        if ip.ipv4_mapped is not None:
            ip = ip.ipv4_mapped
        else:
            if str(ip).lower() in _BLOCKED_EXACT_IPS:
                return True
            if ip in _IPV6_LINK_LOCAL_NET or ip in _IPV6_SITE_LOCAL_NET or ip.is_site_local:
                return True
            if any(ip in net for net in _IPV6_TRANSLATION_NETS):
                return True
            return (
                ip.is_loopback
                or ip.is_private
                or ip.is_link_local
                or ip.is_site_local
                or ip.is_multicast
                or ip.is_reserved
                or ip.is_unspecified
                or not ip.is_global
            )
    if allow_loopback and ip.is_loopback:
        return False
    if str(ip) in _BLOCKED_EXACT_IPS or ip in _CGNAT_NET or ip in _IPV4_6TO4_ANYCAST_NET:
        return True
    return (
        ip.is_loopback
        or ip.is_private
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
        or not ip.is_global
    )


def _check_ascii_ssrf_host(host: str, *, allow_loopback: bool) -> bool:
    if not host or "%" in host or "@" in host or "\\" in host or ".." in host:
        return True
    if host in _LOOPBACK_HOSTNAMES or host.endswith(".localhost"):
        return not allow_loopback
    if host in _METADATA_HOSTNAMES or any(host.endswith(suf) for suf in _LOCAL_SUFFIXES):
        return True
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        if is_noncanonical_ip_literal(host):
            return True
        return False
    return is_blocked_ssrf_ip(ip, allow_loopback=allow_loopback)


def is_blocked_ssrf_hostname(hostname: str, *, allow_loopback: bool = False) -> bool:
    """Return True if ``hostname`` targets loopback, private/metadata/local space, or obfuscated/IDNA IPs."""
    if not isinstance(hostname, str) or not hostname:
        return True
    if any(ch.isspace() for ch in hostname) or has_cf_or_control_char(hostname):
        return True
    raw = hostname.lower()
    if raw.startswith("[") and raw.endswith("]"):
        raw = raw[1:-1]
    host = raw.rstrip(".")
    if not host:
        return True

    candidates: list[str] = [host]
    nfkc = unicodedata.normalize("NFKC", host).lower().rstrip(".")
    if nfkc != host:
        candidates.append(nfkc)
    if not host.isascii():
        try:
            idna_host = host.encode("idna").decode("ascii").lower().rstrip(".")
        except UnicodeError:
            return True
        candidates.append(idna_host)
    if not nfkc.isascii():
        try:
            idna_nfkc = nfkc.encode("idna").decode("ascii").lower().rstrip(".")
        except UnicodeError:
            return True
        candidates.append(idna_nfkc)

    for cand in candidates:
        if _check_ascii_ssrf_host(cand, allow_loopback=allow_loopback):
            return True
    return False


def safe_split_http_url(
    url: str,
    *,
    allowed_schemes: frozenset[str] = frozenset({"https"}),
) -> tuple[SplitResult | None, str | None, str | None]:
    """Parse an HTTP(S) URL rejecting whitespace, control/Cf/NUL, backslashes, userinfo, zone IDs, and port 0."""
    if not isinstance(url, str) or not url or len(url) > MAX_DECODE_CHARS:
        return None, None, "malformed_url_rejected"
    if any(ch.isspace() or ch == "\\" for ch in url) or has_cf_or_control_char(url):
        return None, None, "malformed_url_rejected"
    if "%00" in url.lower():
        return None, None, "malformed_url_rejected"
    try:
        parsed = urlsplit(url)
        port = parsed.port
        host_raw = parsed.hostname
    except ValueError:
        return None, None, "malformed_url_rejected"
    scheme = (parsed.scheme or "").lower()
    if scheme not in allowed_schemes:
        return None, None, "invalid_scheme"
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        return None, None, "userinfo_in_url_forbidden"
    if any(ch.isspace() for ch in parsed.netloc) or _EMPTY_PORT_RE.search(parsed.netloc):
        return None, None, "malformed_url_rejected"
    if port is not None and not (1 <= port <= 65535):
        return None, None, "invalid_port"
    host = (host_raw or "").lower().rstrip(".")
    if not host or "%" in host or any(ch.isspace() for ch in host) or has_cf_or_control_char(host):
        return None, None, "missing_or_invalid_host"
    if not host.isascii():
        try:
            host = host.encode("idna").decode("ascii").lower().rstrip(".")
        except UnicodeError:
            return None, None, "missing_or_invalid_host"
    return parsed, host, None


def has_raw_traversal_segment(raw_path: str) -> bool:
    """Return True if ``raw_path`` contains NUL, control chars, oversized input, or a raw ``..`` segment."""
    if not isinstance(raw_path, str) or not raw_path or len(raw_path) > MAX_DECODE_CHARS:
        return True
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw_path):
        return True
    cleaned, _, _ = strip_cf_and_bidi(raw_path)
    parts = _PATH_SPLIT_RE.split(cleaned)
    if any(seg == ".." for seg in parts):
        return True
    try:
        decoded = decode_fixed_point(cleaned)
    except ValueError:
        return True
    if any(seg == ".." for seg in _PATH_SPLIT_RE.split(decoded)):
        return True
    return False


def normalize_posix_path_no_traversal(raw_path: str) -> str | None:
    """Normalize slash separators rejecting raw ``..`` segments before collapse."""
    if has_raw_traversal_segment(raw_path):
        return None
    cleaned, _, _ = strip_cf_and_bidi(raw_path)
    norm = cleaned.replace("\\", "/").strip()
    if not norm:
        return None
    collapsed = posixpath.normpath(norm)
    if collapsed == ".." or collapsed.startswith("../"):
        return None
    return collapsed


def assert_confined_regular_file(root: str | Path, target: str | Path) -> Path:
    """Verify ``target`` is a regular file confined under ``root`` without raw ``..`` or symlinks.

    Rejects raw ``..`` segments BEFORE ``os.path.abspath()`` and walks POSIX directories step-by-step
    with ``dir_fd`` ``O_DIRECTORY | O_NOFOLLOW``.
    """
    raw_target = os.fspath(target)
    if has_raw_traversal_segment(raw_target):
        raise ValueError("path traversal segment '..' rejected")

    raw_root = os.fspath(root)
    if has_raw_traversal_segment(raw_root):
        raise ValueError("root path traversal segment '..' rejected")

    real_root = Path(os.path.realpath(os.path.abspath(raw_root)))
    candidate = Path(raw_target)
    abs_target = Path(
        os.path.abspath(raw_target if candidate.is_absolute() else os.path.join(os.fspath(real_root), raw_target))
    )

    cur = Path(abs_target.anchor) if abs_target.anchor else Path(".")
    for seg in abs_target.parts[1 if abs_target.anchor else 0 :]:
        cur = cur / seg
        if sys.platform == "darwin" and os.fspath(cur) in _DARWIN_SYSTEM_SYMLINKS:
            continue
        if cur.is_symlink():
            raise ValueError(f"symlink rejected in confined path: {cur}")

    real_target = Path(os.path.realpath(abs_target))
    try:
        rel_target = real_target.relative_to(real_root)
    except ValueError as exc:
        raise ValueError("target escapes confined root") from exc

    if rel_target.parts and rel_target.parts[0].lower() == "runner":
        raise ValueError("runner/ subtree access rejected")

    if os.name == "posix" and _O_NOFOLLOW and os.open in os.supports_dir_fd:
        dir_fd: int | None = None
        leaf_fd: int | None = None
        try:
            dir_fd = os.open(os.fspath(real_root), os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW)
            rel_parts = rel_target.parts
            if not rel_parts:
                raise ValueError("target must be a regular file, not root directory")
            for seg in rel_parts[:-1]:
                next_fd = os.open(seg, os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW, dir_fd=dir_fd)
                os.close(dir_fd)
                dir_fd = next_fd
            leaf_fd = os.open(rel_parts[-1], os.O_RDONLY | _O_NOFOLLOW | _O_NONBLOCK, dir_fd=dir_fd)
            st = os.fstat(leaf_fd)
            if not stat.S_ISREG(st.st_mode):
                raise ValueError("target must be a regular file")
        finally:
            if leaf_fd is not None:
                os.close(leaf_fd)
            if dir_fd is not None:
                os.close(dir_fd)
    else:
        st = os.lstat(real_target)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError("target must be a regular file")

    return real_target


def scrub_jwts_with_placeholder(text: str, placeholder: str = "[REDACTED_SECRET]") -> str:
    """Delegate JWT redaction to ``core.linear_jwt_scrubber.scrub_jwts_linear`` preserving exact placeholder."""
    if not isinstance(text, str) or "eyJ" not in text:
        return text
    if placeholder == _JWT_REDACTION:
        out = scrub_jwts_linear(text)
    else:
        parts = text.split(_JWT_REDACTION)
        out = _JWT_REDACTION.join(scrub_jwts_linear(p).replace(_JWT_REDACTION, placeholder) for p in parts)
    return _SHORT_JWT_RE.sub(placeholder, out)


def scrub_common_secrets_and_pii(
    text: str,
    *,
    redact_emails: bool = True,
    redact_phones: bool = False,
    redact_cookies: bool = True,
    redact_oauth_params: bool = True,
    redact_kv_secrets: bool = False,
    secret_placeholder: str = "[REDACTED_SECRET]",
    email_placeholder: str = "[REDACTED_EMAIL]",
) -> str:
    """Scrub common secrets and PII after stripping Unicode Cf/bidi obfuscation."""
    cleaned, _, _ = strip_cf_and_bidi(str(text or ""))
    if redact_oauth_params:
        cleaned = _OAUTH_PARAM_RE.sub(rf"\1{secret_placeholder}", cleaned)
    if redact_cookies:
        cleaned = _COOKIE_HEADER_RE.sub("[REDACTED_COOKIE]", cleaned)
    cleaned = scrub_jwts_with_placeholder(cleaned, secret_placeholder)
    cleaned = _BEARER_RE.sub(f"Bearer {secret_placeholder}", cleaned)
    cleaned = _AUTH_MULTI_PARAM_RE.sub(lambda m: f"{m.group(1)}{m.group(2)}{secret_placeholder}", cleaned)
    cleaned = _AUTH_SCHEME_CRED_RE.sub(lambda m: f"{m.group(1)}{m.group(2)}{secret_placeholder}", cleaned)
    cleaned = _GH_TOKEN_RE.sub(secret_placeholder, cleaned)
    if redact_kv_secrets:
        cleaned = _INLINE_KV_SECRET_RE.sub(
            lambda m: f"{m.group(1)}{m.group(2)}{m.group(1)}{m.group(3)}{secret_placeholder}",
            cleaned,
        )
    if redact_emails:
        cleaned = _EMAIL_RE.sub(email_placeholder, cleaned)
    if redact_phones:
        cleaned = _PHONE_RE.sub("[REDACTED_PHONE]", cleaned)
    return cleaned
