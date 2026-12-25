"""ReadKnit clean-room knowledge-book crawl guard for ChaosControl (ADR-003).

Enforces single-upfront-approval crawling leases (MAX_APPROVALS = 1,
MID_RUN_APPROVALS_ALLOWED = 0, POST_RUN_APPROVALS_ALLOWED = 0), strict RFC-3986
canonical origin and path-prefix checks, linear-time secret/cookie/JS scrubbing
on captured Markdown, TDM/courtesy circuit breaking, MCP bridge frame bounds,
and symlink-safe 0600/0700 dir_fd atomic writes reusing `core.safe_fs`.
"""

from __future__ import annotations

import errno
import hmac
import ipaddress
import json
import math
import os
import posixpath
import re
import secrets
import stat
import time
import unicodedata
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from pathlib import Path
from typing import Any
from urllib.parse import quote, unquote, urlsplit

from core.linear_jwt_scrubber import MIN_SEGMENT as _JWT_MIN_SEGMENT
from core.safe_fs import (
    UnsafeFilenameError,
    fsync_parent_dir,
    open_regular_write,
    validate_safe_filename,
)

MAX_APPROVALS = 1
MID_RUN_APPROVALS_ALLOWED = 0
POST_RUN_APPROVALS_ALLOWED = 0
MAX_BOOK_PAGES = 500
MAX_BOOK_CHAPTER_BYTES = 4 * 1024 * 1024

BOOK_ORIGIN_FORBIDDEN = "BOOK_ORIGIN_FORBIDDEN"
VAULT_SECRET_REDACTED = "VAULT_SECRET_REDACTED"
COOKIE_STORAGE_EXFIL_FORBIDDEN = "COOKIE_STORAGE_EXFIL_FORBIDDEN"
EXECUTABLE_JS_PLUGIN_FORBIDDEN = "EXECUTABLE_JS_PLUGIN_FORBIDDEN"
BOOK_PATH_FORBIDDEN = "BOOK_PATH_FORBIDDEN"
BOOK_LEASE_INVALID = "BOOK_LEASE_INVALID"
AI_TDM_RESERVED = "AI_TDM_RESERVED"
ORIGIN_COURTESY_TRIPPED = "ORIGIN_COURTESY_TRIPPED"
MCP_BRIDGE_PROTOCOL_ERROR = "MCP_BRIDGE_PROTOCOL_ERROR"

MAX_MCP_QUERY_BYTES = 512 * 1024
MAX_MCP_RESPONSE_BYTES = 64 * 1024 * 1024

_MAX_INT64 = (1 << 63) - 1
_MAX_TDM_INPUT_BYTES = 4 * 1024 * 1024
_MAX_TRACKED_ORIGINS = 4096
_MAX_TRIPPED_ORIGINS = 4096
_MAX_MCP_JSON_DEPTH = 64
_MAX_PATH_DECODE_PASSES = 8

_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_NONBLOCK = getattr(os, "O_NONBLOCK", 0)
_O_DIRECTORY = getattr(os, "O_DIRECTORY", 0)
_O_CLOEXEC = getattr(os, "O_CLOEXEC", 0)

_SYSTEM_ROOT_SYMLINK_ALLOWLIST = frozenset({"/var", "/tmp", "/etc"})

_DENIED_EXACT_HOSTS = frozenset(
    {
        "localhost",
        "local",
        "internal",
        "arpa",
        "metadata",
        "metadata.google.internal",
        "host.docker.internal",
        "gateway.docker.internal",
        "host.containers.internal",
        "broadcasthost",
        "ip6-localhost",
        "ip6-loopback",
    }
)
_DENIED_HOST_SUFFIXES = (
    ".localhost",
    ".local",
    ".internal",
    ".arpa",
)
_NAT64_WELL_KNOWN = ipaddress.ip_network("64:ff9b::/96")
_NAT64_LOCAL_USE = ipaddress.ip_network("64:ff9b:1::/48")
_IPV4_TRANSLATED = ipaddress.ip_network("::ffff:0:0:0/96")
_IPV4_COMPATIBLE = ipaddress.ip_network("::/96")

_BLOCKED_NETWORKS: tuple[ipaddress._BaseNetwork, ...] = (
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("100.64.0.0/10"),      # RFC 6598 CGNAT
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("168.63.129.16/32"),   # Azure WireServer
    ipaddress.ip_network("169.254.0.0/16"),     # RFC 3927 link-local / cloud IMDS
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.88.99.0/24"),     # RFC 3068 / 7526 6to4 relay anycast
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("::1/128"),
    _IPV4_COMPATIBLE,                           # Deprecated IPv4-compatible IPv6
    ipaddress.ip_network("::ffff:0:0/96"),      # IPv4-mapped IPv6
    _IPV4_TRANSLATED,                           # RFC 2765 IPv4-translated IPv6
    _NAT64_WELL_KNOWN,                          # RFC 6052 NAT64 well-known
    _NAT64_LOCAL_USE,                           # RFC 8215 NAT64 local-use
    ipaddress.ip_network("2001::/32"),          # RFC 4380 Teredo
    ipaddress.ip_network("2002::/16"),          # RFC 3056 6to4
    ipaddress.ip_network("fc00::/7"),           # IPv6 ULA
    ipaddress.ip_network("fe80::/10"),          # IPv6 link-local
)

_NUMERIC_LABEL_RE = re.compile(r"^(?:0x[0-9a-f]+|[0-9]+)$", re.IGNORECASE)
_HOST_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_ASCII_PORT_RE = re.compile(r"^[1-9][0-9]{0,4}$")
_ASCII_DIGITS_RE = re.compile(r"^[0-9]+$")
_UNICODE_DOTS = frozenset({"\u3002", "\uff0e", "\uff61", "\u2024", "\ufe52"})
_ENCODED_TRAVERSAL_TOKENS = ("%2e", "%2f", "%5c", "%00")
_FORBIDDEN_SEGMENT_SUBSTRINGS = (";..", "..;", ".;", ";.")

# Linear-time secret scrubbing patterns (zero nested quantifiers, no `_` `\b` leaks).
_HEADER_SECRET_NAMES = (
    r"authorization|proxy-authorization|cookie|set-cookie|"
    r"x-csrf-token|x-xsrf-token|x-api-key|x-auth-token|x-session-token|x-access-token"
)
_HEADER_START_RE = re.compile(rf"(?i)^((?:{_HEADER_SECRET_NAMES})[ \t]*:[ \t]*)([^\r\n]+)$")
_INLINE_HEADER_SECRET_RE = re.compile(
    rf"(?i)((?<![A-Za-z0-9-])(?:{_HEADER_SECRET_NAMES})[ \t]*:[ \t]*)"
    rf"(?!\[{VAULT_SECRET_REDACTED}\])"
    rf"(?:\"(?:[^\"\\\r\n]|\\[^\r\n])+\"|'(?:[^'\\\r\n]|\\[^\r\n])+'|`[^`\r\n]+`|[^\s\"'`<>][^\r\n\"'`<>]*)"
)
_HEADER_TRIGGER_STEMS = (
    "authorization",
    "cookie",
    "x-csrf-token",
    "x-xsrf-token",
    "x-api-key",
    "x-auth-token",
    "x-session-token",
    "x-access-token",
)
_CSRF_TRIGGER_STEMS = ("csrf", "xsrf", "token", "secret", "api")
_JS_TRIGGER_STEMS = (
    "<script",
    "module.exports",
    "export",
    "require",
    "import",
    "function",
    "eval",
    "plugin",
    "javascript:",
)
_PROVIDER_TRIGGER_STEMS = ("AKIA", "ASIA", "gh", "github_pat_", "sk-", "xox")
_JSON_SECRET_KEYS = (
    r"authorization|proxy-authorization|cookie|set-cookie|x-csrf-token|x-xsrf-token|"
    r"csrf_token|xsrf_token|csrftoken|access_token|id_token|refresh_token|"
    r"client_secret|oauth_token|api_key|apikey|x-api-key|x-auth-token|"
    r"x-session-token|x-access-token"
)
# LL(1) disjoint alternations: strictly O(n), zero backtracking.
_JSON_PLAIN_SECRET_RE = re.compile(
    rf'(?i)("(?:{_JSON_SECRET_KEYS})"[ \t]*:[ \t]*")((?:[^"\\\r\n]|\\[^\r\n])+)(")'
)
_JSON_ESCAPED_SECRET_RE = re.compile(
    rf'(?i)(\\"(?:{_JSON_SECRET_KEYS})\\"[ \t]*:[ \t]*\\")((?:[^"\\\r\n]|\\\\[^\r\n]|\\(?![\\"\r\n]))+)(\\")'
)
_AUTH_BASIC_KV_RE = re.compile(
    r"(?i)((?<![A-Za-z0-9])(?:proxy-)?authorization[ \t]*[:=][ \t]*basic[ \t]+)([A-Za-z0-9+/=_-]{4,})"
)
_BEARER_RE = re.compile(r"(?i)(?<![A-Za-z0-9])(Bearer[ \t]+)([A-Za-z0-9._~+/=-]{6,})")
_BASIC_STANDALONE_RE = re.compile(r"(?i)(?<![A-Za-z0-9])(Basic[ \t]+)([A-Za-z0-9+/=_-]{4,})")
_QUERY_TOKEN_RE = re.compile(
    r"(?i)([?&](?:access_token|id_token|refresh_token|client_secret|oauth_token|"
    r"csrf_token|xsrf_token|csrftoken|api_key|apikey|token|code)=)([^&#\s)\"'<>]+)"
)
_CSRF_KV_RE = re.compile(
    r'(?i)((?<![A-Za-z0-9])(?:csrf_token|xsrf_token|csrftoken|x-csrf-token|x-xsrf-token|'
    r'x-access-token|access_token|refresh_token|id_token|client_secret|oauth_token|api_key|apikey)'
    r'[ \t]*[=:][ \t]*["\']?)([A-Za-z0-9._~+/=-]{6,})'
)
_PROVIDER_TOKEN_RE = re.compile(
    r"(?<![A-Za-z0-9])(?:"
    r"(?:AKIA|ASIA)[0-9A-Z]{16}(?![A-Za-z0-9])"
    r"|gh[pousr]_[A-Za-z0-9]{20,}"
    r"|github_pat_[A-Za-z0-9_]{20,}"
    r"|sk-(?:proj|ant)-[A-Za-z0-9_-]{16,}"
    r"|xox[baprs]-[A-Za-z0-9-]{10,}"
    r")"
)
_VAULT_PLACEHOLDER_RE = re.compile(
    r"(?i)(?:%vault:[^%\s\"'<>]+%"
    r"|\\u0025vault(?::|\\u003a)(?:[^\\\s\"'<>]|\\(?!u0025))+\\u0025"
    r"|%25vault(?::|%3a)[^%\s\"'<>]+%25"
    r"|[\uff05%]vault(?::|\uff1a)[^\uff05%\s\"'<>]+[\uff05%])"
)

# Built via concatenation so check_zero_pii.py never self-matches this source file.
_PEM_BEGIN_PREFIX = "-----BEGIN "
_PEM_END_PREFIX = "-----END "
_PEM_PRIVATE_SUFFIX = "PRIVATE KEY-----"
_PEM_LABEL_RE = re.compile(r"^[A-Z0-9 ]{0,32}$")
_PEM_BODY_LINE_RE = re.compile(r"^[A-Za-z0-9+/=]{16,}$")

# Linear-time cookie/storageState & JS plugin detectors (no unbounded cross-text wildcards).
_STORAGE_STATE_RE = re.compile(r'(?i)(?:\\?")storageState(?:\\?")\s*:')
_COOKIES_ARR_RE = re.compile(r'(?i)(?:\\?")cookies(?:\\?")\s*:\s*\[')
_ORIGINS_ARR_RE = re.compile(r'(?i)(?:\\?")origins(?:\\?")\s*:\s*\[')
_COOKIE_VALUE_KEY_RE = re.compile(r'(?i)(?:\\?")value(?:\\?")\s*:')
_LOCAL_STORAGE_KEY_RE = re.compile(r'(?i)(?:\\?")(?:localStorage|sessionStorage)(?:\\?")\s*:')
_NETSCAPE_COOKIE_RE = re.compile(
    r"(?im)^[ \t]*(?:#[ \t]*)?(?:Netscape[ \t]+)?HTTP[ \t]+Cookie[ \t]+File\b"
)
_NETSCAPE_COOKIE_ROW_RE = re.compile(
    r"(?im)^[ \t]*(?:#HttpOnly_)?(?:\.[a-z0-9]|[a-z0-9])[a-z0-9.-]*\t(?:TRUE|FALSE)\t/\S*\t(?:TRUE|FALSE)\t[0-9]+\t[^\t\r\n]+\t[^\t\r\n]+"
)

_JS_PLUGIN_RE = re.compile(
    r"(?i)(?:<script(?:\s|>|/)"
    r"|(?<![A-Za-z0-9])module\.exports\s*="
    r"|(?<![A-Za-z0-9])export[ \t]+(?:default[ \t]+)?(?:async[ \t]+)?function(?![A-Za-z0-9])"
    r"|(?<![A-Za-z0-9])export[ \t]+default[ \t]*(?:\([^)\r\n]{0,128}\)[ \t]*=>|[A-Za-z_$][A-Za-z0-9_$]*[ \t]*=>|\{)"
    r"|(?<![A-Za-z0-9])require[ \t]*\([ \t]*['\"`](?:node:)?(?:fs|child_process|http|https|net|vm)['\"`][ \t]*\)"
    r"|(?<![A-Za-z0-9])import[ \t]+[^\r\n;]{1,120}[ \t]+from[ \t]+['\"](?:node:)?(?:fs|child_process|http|https|net|vm)['\"]"
    r"|(?<![A-Za-z0-9])new[ \t]+Function[ \t]*\("
    r"|(?<![A-Za-z0-9_.])eval[ \t]*\("
    r"|(?:```|~~~)(?:js|javascript|mjs|cjs)[ \t]+plugin(?![A-Za-z0-9])"
    r"|\]\([ \t]*javascript:)"
)

_JWT_B64URL = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-")
_JWT_RUN = _JWT_B64URL | {"."}


class BookGuardError(ValueError):
    """Fail-closed exception carrying a machine-readable guard error code."""

    def __init__(self, code: str, detail: str) -> None:
        super().__init__(f"{code}: {detail}")
        self.code = code
        self.detail = detail


def _current_euid() -> int | None:
    if hasattr(os, "geteuid"):
        return os.geteuid()
    if hasattr(os, "getuid"):
        return os.getuid()
    return None


def _require_strict_int(value: Any, name: str, *, min_val: int, max_val: int, code: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise BookGuardError(code, f"{name} must be a non-bool integer")
    if value < min_val or value > max_val:
        raise BookGuardError(code, f"{name} must be in [{min_val}, {max_val}]")
    return value


def _require_strict_finite_float(
    value: Any, name: str, *, min_val: float, max_val: float, strict_min: bool = False, code: str
) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise BookGuardError(code, f"{name} must be a finite number")
    num = float(value)
    if not math.isfinite(num):
        raise BookGuardError(code, f"{name} must be finite")
    if (num <= min_val if strict_min else num < min_val) or num > max_val:
        raise BookGuardError(code, f"{name} out of allowed bounds")
    return num


def _is_non_canonical_numeric_ipv4(host: str) -> bool:
    """Detect decimal-int, hex, octal, leading-zero, or shorthand IPv4 literals."""
    if ":" in host or not host:
        return False
    labels = host.split(".")
    if not labels or not all(_NUMERIC_LABEL_RE.fullmatch(lbl) for lbl in labels):
        return False
    if len(labels) != 4:
        return True
    for lbl in labels:
        low = lbl.lower()
        if low.startswith("0x") or (len(lbl) > 1 and lbl.startswith("0")):
            return True
    try:
        canon = str(ipaddress.IPv4Address(host))
    except ValueError:
        return True
    return canon != host


def _validate_ip_address(
    ip: ipaddress.IPv4Address | ipaddress.IPv6Address,
    raw_host: str,
    *,
    allow_loopback_test: bool,
) -> bool:
    """Validate an IP address object; returns True iff it is an allowed loopback address."""
    if isinstance(ip, ipaddress.IPv6Address):
        if ip.ipv4_mapped is not None or "::ffff:" in raw_host.lower():
            raise BookGuardError(BOOK_ORIGIN_FORBIDDEN, "IPv4-mapped IPv6 literal forbidden")
        if ip.sixtofour is not None:
            raise BookGuardError(BOOK_ORIGIN_FORBIDDEN, "6to4 IPv6 literal forbidden")
        if ip.teredo is not None:
            raise BookGuardError(BOOK_ORIGIN_FORBIDDEN, "Teredo IPv6 literal forbidden")
        if ip in _NAT64_WELL_KNOWN or ip in _NAT64_LOCAL_USE:
            raise BookGuardError(BOOK_ORIGIN_FORBIDDEN, "NAT64 IPv6 literal forbidden")
        if ip in _IPV4_TRANSLATED:
            raise BookGuardError(BOOK_ORIGIN_FORBIDDEN, "IPv4-translated IPv6 literal forbidden")
        if ip.is_loopback:
            if not allow_loopback_test:
                raise BookGuardError(BOOK_ORIGIN_FORBIDDEN, "loopback IP forbidden")
            return True
        if ip in _IPV4_COMPATIBLE:
            raise BookGuardError(BOOK_ORIGIN_FORBIDDEN, "deprecated IPv4-compatible IPv6 literal forbidden")
    else:
        if ip.is_loopback:
            if not allow_loopback_test:
                raise BookGuardError(BOOK_ORIGIN_FORBIDDEN, "loopback IP forbidden")
            return True

    if any(ip in net for net in _BLOCKED_NETWORKS):
        raise BookGuardError(BOOK_ORIGIN_FORBIDDEN, "non-public or reserved IP address forbidden")
    if (
        ip.is_private
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
        or not ip.is_global
    ):
        raise BookGuardError(BOOK_ORIGIN_FORBIDDEN, "non-global IP address forbidden")
    return False


def _reject_traversal_segments(candidate: str, *, error_code: str) -> None:
    for seg in candidate.split("/"):
        if seg in (".", "..") or any(tok in seg for tok in _FORBIDDEN_SEGMENT_SUBSTRINGS):
            raise BookGuardError(error_code, f"dot path segment forbidden: {seg!r}")
        if ";" in seg and any(part in (".", "..") for part in seg.split(";")):
            raise BookGuardError(error_code, f"matrix-parameter dot traversal forbidden: {seg!r}")


def _validate_and_normalize_path(raw_path: str, *, error_code: str) -> str:
    path = raw_path or "/"
    if not path.startswith("/"):
        raise BookGuardError(error_code, f"path must start with '/': {raw_path!r}")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F or ch.isspace() for ch in path):
        raise BookGuardError(error_code, "control or whitespace character in URL path")
    if "\\" in path:
        raise BookGuardError(error_code, "backslash in URL path")

    probe = path
    converged = False
    for _ in range(_MAX_PATH_DECODE_PASSES):
        if any(ch in _UNICODE_DOTS for ch in probe):
            raise BookGuardError(error_code, "Unicode dot forbidden in URL path")
        nfkc = unicodedata.normalize("NFKC", probe)
        if "\\" in nfkc or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in nfkc):
            raise BookGuardError(error_code, "NFKC backslash or control char in URL path")
        low = nfkc.lower()
        if any(tok in low for tok in _ENCODED_TRAVERSAL_TOKENS):
            raise BookGuardError(error_code, "encoded path traversal or control sequence forbidden")
        _reject_traversal_segments(nfkc, error_code=error_code)

        decoded = unquote(nfkc)
        if any(ch in _UNICODE_DOTS for ch in decoded):
            raise BookGuardError(error_code, "decoded Unicode dot forbidden in URL path")
        nfkc_decoded = unicodedata.normalize("NFKC", decoded)
        if "\\" in nfkc_decoded or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in nfkc_decoded):
            raise BookGuardError(error_code, "decoded backslash or control char in URL path")
        low_dec = nfkc_decoded.lower()
        if any(tok in low_dec for tok in _ENCODED_TRAVERSAL_TOKENS):
            raise BookGuardError(error_code, "encoded path traversal or control sequence forbidden")
        _reject_traversal_segments(nfkc_decoded, error_code=error_code)

        if nfkc_decoded == nfkc:
            converged = True
            break
        probe = nfkc_decoded

    if not converged:
        raise BookGuardError(error_code, "excessive percent-encoding depth in URL path")

    norm_path = posixpath.normpath(path)
    while norm_path.startswith("//"):
        norm_path = norm_path[1:]
    if not norm_path.startswith("/"):
        norm_path = "/" + norm_path
    if path.endswith("/") and not norm_path.endswith("/"):
        norm_path += "/"
    return norm_path


def _parse_authority_host_port(netloc: str) -> tuple[str, int | None, bool]:
    """Strictly parse RFC-3986 ASCII host[:port] without userinfo, zones, or malformed ports."""
    if not netloc:
        raise BookGuardError(BOOK_ORIGIN_FORBIDDEN, "missing authority")
    if not netloc.isascii():
        raise BookGuardError(BOOK_ORIGIN_FORBIDDEN, "non-ASCII authority forbidden")
    if "@" in netloc:
        raise BookGuardError(BOOK_ORIGIN_FORBIDDEN, "userinfo is forbidden in book URLs")
    if "%" in netloc:
        raise BookGuardError(BOOK_ORIGIN_FORBIDDEN, "percent-encoded or zoned authority forbidden")

    is_bracketed_v6 = False
    port_str: str | None = None
    if netloc.startswith("["):
        end_idx = netloc.find("]")
        if end_idx <= 1:
            raise BookGuardError(BOOK_ORIGIN_FORBIDDEN, "malformed bracketed IPv6 authority")
        host_raw = netloc[1:end_idx]
        rest = netloc[end_idx + 1 :]
        if rest:
            if not rest.startswith(":"):
                raise BookGuardError(BOOK_ORIGIN_FORBIDDEN, "unexpected characters after IPv6 bracket")
            port_str = rest[1:]
        is_bracketed_v6 = True
    else:
        if "[" in netloc or "]" in netloc:
            raise BookGuardError(BOOK_ORIGIN_FORBIDDEN, "stray bracket in authority")
        if netloc.count(":") > 1:
            raise BookGuardError(BOOK_ORIGIN_FORBIDDEN, "unbracketed IPv6 or multiple colons in authority")
        if ":" in netloc:
            host_raw, port_str = netloc.split(":", 1)
        else:
            host_raw = netloc

    port: int | None = None
    if port_str is not None:
        if not _ASCII_PORT_RE.fullmatch(port_str):
            raise BookGuardError(BOOK_ORIGIN_FORBIDDEN, f"invalid port: {port_str!r}")
        port = int(port_str)
        if port < 1 or port > 65535:
            raise BookGuardError(BOOK_ORIGIN_FORBIDDEN, f"port out of range: {port}")

    return host_raw.lower(), port, is_bracketed_v6


def _canonical_origin_detail(
    url: str,
    *,
    allow_loopback_test: bool = False,
    require_origin_only: bool = False,
    error_code: str = BOOK_ORIGIN_FORBIDDEN,
) -> tuple[str, str, int | None, str, bool]:
    if not isinstance(url, str):
        raise BookGuardError(error_code, "URL must be a string")
    if not url:
        raise BookGuardError(error_code, "empty URL")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F or ch.isspace() or ch == "\u00a0" for ch in url):
        raise BookGuardError(error_code, "control or whitespace character in URL")
    if "\\" in url:
        raise BookGuardError(error_code, "backslash forbidden in URL")
    if "://" not in url:
        raise BookGuardError(error_code, "URL must include explicit scheme://authority")

    scheme_part, rest = url.split("://", 1)
    auth_probe = rest.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
    if any(ch in _UNICODE_DOTS for ch in auth_probe):
        raise BookGuardError(error_code, "Unicode dot forbidden in authority")
    nfkc_auth = unicodedata.normalize("NFKC", auth_probe)
    if nfkc_auth != auth_probe or not auth_probe.isascii():
        raise BookGuardError(error_code, "non-ASCII or NFKC-altered authority forbidden")
    if unicodedata.normalize("NFKC", scheme_part) != scheme_part:
        raise BookGuardError(error_code, "NFKC-altered scheme forbidden")

    parts = urlsplit(url)
    scheme = (parts.scheme or "").lower()
    if parts.username is not None or parts.password is not None:
        raise BookGuardError(error_code, "userinfo is forbidden in book URLs")
    if require_origin_only and (parts.query or parts.fragment or "?" in url or "#" in url):
        raise BookGuardError(error_code, "allowed_origin must not include query or fragment")

    try:
        raw_host, port, is_bracketed_v6 = _parse_authority_host_port(parts.netloc)
    except BookGuardError as exc:
        raise BookGuardError(error_code, exc.detail) from exc

    if not raw_host:
        raise BookGuardError(error_code, "missing hostname")
    if raw_host.startswith(".") or raw_host.endswith(".") or ".." in raw_host:
        raise BookGuardError(error_code, f"malformed or trailing dot in hostname: {raw_host!r}")

    hostname = raw_host
    if is_bracketed_v6:
        try:
            ip = ipaddress.IPv6Address(hostname)
        except ValueError as exc:
            raise BookGuardError(error_code, f"invalid IPv6 literal: {hostname!r}") from exc
        is_loopback = _validate_ip_address(ip, hostname, allow_loopback_test=allow_loopback_test)
        canon_host = str(ip)
    else:
        if _is_non_canonical_numeric_ipv4(hostname):
            raise BookGuardError(error_code, f"non-canonical numeric IPv4 literal forbidden: {hostname!r}")
        try:
            ip = ipaddress.IPv4Address(hostname)
        except ValueError:
            ip = None

        if ip is not None:
            is_loopback = _validate_ip_address(ip, hostname, allow_loopback_test=allow_loopback_test)
            canon_host = str(ip)
        else:
            if len(hostname) > 253:
                raise BookGuardError(error_code, "hostname exceeds 253 characters")
            labels = hostname.split(".")
            if any(not _HOST_LABEL_RE.fullmatch(lbl) for lbl in labels):
                raise BookGuardError(error_code, f"invalid RFC-1035 hostname label: {hostname!r}")

            if hostname == "localhost":
                if not allow_loopback_test:
                    raise BookGuardError(error_code, "loopback hostname forbidden")
                is_loopback = True
            else:
                if hostname in _DENIED_EXACT_HOSTS or any(hostname.endswith(suf) for suf in _DENIED_HOST_SUFFIXES):
                    raise BookGuardError(error_code, f"internal or reserved hostname forbidden: {hostname!r}")
                if len(labels) < 2:
                    raise BookGuardError(error_code, f"single-label internal hostname forbidden: {hostname!r}")
                is_loopback = False
            canon_host = hostname

    if scheme == "https":
        default_port = 443
    elif scheme == "http" and allow_loopback_test and is_loopback:
        default_port = 80
    else:
        raise BookGuardError(error_code, f"disallowed scheme: {scheme!r}")

    norm_port = None if port in (None, default_port) else port
    host_fmt = f"[{canon_host}]" if ":" in canon_host else canon_host
    origin = f"{scheme}://{host_fmt}" + (f":{norm_port}" if norm_port is not None else "")
    norm_path = _validate_and_normalize_path(parts.path or "/", error_code=error_code)
    return origin, scheme, norm_port, norm_path, is_loopback


def _canonical_origin(
    url: str,
    *,
    allow_loopback_test: bool = False,
    require_origin_only: bool = False,
    error_code: str = BOOK_ORIGIN_FORBIDDEN,
) -> tuple[str, str, int | None, str]:
    origin, scheme, norm_port, norm_path, _is_loopback = _canonical_origin_detail(
        url,
        allow_loopback_test=allow_loopback_test,
        require_origin_only=require_origin_only,
        error_code=error_code,
    )
    return origin, scheme, norm_port, norm_path


@dataclass(frozen=True)
class BookCrawlLease:
    """Single-upfront-approval lease scoping one ReadKnit documentation crawl."""

    allowed_origin: str
    allowed_path_prefix: str = "/"
    max_pages: int = 100
    approvals_consumed: int = MAX_APPROVALS
    mid_run_approval_policy: str = "FORBIDDEN"
    allow_loopback_test: bool = False
    post_run_approval_policy: str = "FORBIDDEN"
    _is_loopback_origin: bool = field(default=False, init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        if not isinstance(self.allow_loopback_test, bool):
            raise BookGuardError(BOOK_LEASE_INVALID, "allow_loopback_test must be a bool")
        _require_strict_int(
            self.max_pages,
            "max_pages",
            min_val=1,
            max_val=MAX_BOOK_PAGES,
            code=BOOK_LEASE_INVALID,
        )
        _require_strict_int(
            self.approvals_consumed,
            "approvals_consumed",
            min_val=MAX_APPROVALS,
            max_val=MAX_APPROVALS,
            code=BOOK_LEASE_INVALID,
        )
        if not isinstance(self.mid_run_approval_policy, str) or self.mid_run_approval_policy != "FORBIDDEN":
            raise BookGuardError(BOOK_LEASE_INVALID, "mid_run_approval_policy must be 'FORBIDDEN'")
        if not isinstance(self.post_run_approval_policy, str) or self.post_run_approval_policy != "FORBIDDEN":
            raise BookGuardError(BOOK_LEASE_INVALID, "post_run_approval_policy must be 'FORBIDDEN'")

        canon_origin, _scheme, _port, origin_path, is_loopback = _canonical_origin_detail(
            self.allowed_origin,
            allow_loopback_test=self.allow_loopback_test,
            require_origin_only=True,
            error_code=BOOK_LEASE_INVALID,
        )
        if origin_path != "/":
            raise BookGuardError(BOOK_LEASE_INVALID, "allowed_origin must not include a path")

        if not isinstance(self.allowed_path_prefix, str) or not self.allowed_path_prefix:
            raise BookGuardError(BOOK_LEASE_INVALID, "allowed_path_prefix must be a non-empty string")
        if "?" in self.allowed_path_prefix or "#" in self.allowed_path_prefix or "//" in self.allowed_path_prefix:
            raise BookGuardError(BOOK_LEASE_INVALID, f"invalid allowed_path_prefix: {self.allowed_path_prefix!r}")
        norm_prefix = _validate_and_normalize_path(self.allowed_path_prefix, error_code=BOOK_LEASE_INVALID)

        object.__setattr__(self, "allowed_origin", canon_origin)
        object.__setattr__(self, "allowed_path_prefix", norm_prefix)
        object.__setattr__(self, "_is_loopback_origin", is_loopback)


def _path_matches_prefix(path: str, prefix: str) -> bool:
    if prefix == "/":
        return path.startswith("/")
    clean_prefix = prefix.rstrip("/")
    return path == clean_prefix or path.startswith(clean_prefix + "/")


def authorize_book_page_url(
    url: str,
    lease: BookCrawlLease,
    *,
    redirect_from: str | None = None,
    redirect_chain: Sequence[str] | None = None,
    resolved_ips: Sequence[str] | None = None,
) -> dict[str, Any]:
    """Validate a crawl URL (and optional redirect hops / resolved IPs) against ``lease``.

    Raises ``BookGuardError(BOOK_ORIGIN_FORBIDDEN, ...)`` on any violation.
    """
    if not isinstance(lease, BookCrawlLease):
        raise BookGuardError(BOOK_LEASE_INVALID, "lease must be a BookCrawlLease instance")

    allow_loopback_for_lease = lease.allow_loopback_test and lease._is_loopback_origin

    if redirect_from is not None:
        src_origin, _s, _p, _path = _canonical_origin(
            redirect_from, allow_loopback_test=allow_loopback_for_lease
        )
        if src_origin != lease.allowed_origin:
            raise BookGuardError(BOOK_ORIGIN_FORBIDDEN, "cross-origin redirect source")

    if redirect_chain is not None:
        if not isinstance(redirect_chain, Sequence) or isinstance(redirect_chain, (str, bytes, bytearray)):
            raise BookGuardError(BOOK_ORIGIN_FORBIDDEN, "redirect_chain must be a sequence of URL strings")
        for hop in redirect_chain:
            hop_origin, _hs, _hp, _hpath = _canonical_origin(
                hop, allow_loopback_test=allow_loopback_for_lease
            )
            if hop_origin != lease.allowed_origin:
                raise BookGuardError(BOOK_ORIGIN_FORBIDDEN, "cross-origin redirect hop forbidden")

    if resolved_ips is not None:
        if not isinstance(resolved_ips, Sequence) or isinstance(resolved_ips, (str, bytes, bytearray)):
            raise BookGuardError(BOOK_ORIGIN_FORBIDDEN, "resolved_ips must be a sequence of IP strings")
        if not resolved_ips:
            raise BookGuardError(BOOK_ORIGIN_FORBIDDEN, "resolved_ips cannot be empty")
        for raw_ip in resolved_ips:
            if not isinstance(raw_ip, str) or not raw_ip or "%" in raw_ip:
                raise BookGuardError(BOOK_ORIGIN_FORBIDDEN, f"invalid resolved IP: {raw_ip!r}")
            try:
                ip_obj = ipaddress.ip_address(raw_ip)
            except ValueError as exc:
                raise BookGuardError(BOOK_ORIGIN_FORBIDDEN, f"malformed resolved IP: {raw_ip!r}") from exc
            _validate_ip_address(ip_obj, raw_ip, allow_loopback_test=allow_loopback_for_lease)

    origin, scheme, port, norm_path = _canonical_origin(
        url, allow_loopback_test=allow_loopback_for_lease
    )
    if origin != lease.allowed_origin:
        raise BookGuardError(
            BOOK_ORIGIN_FORBIDDEN,
            f"origin {origin!r} does not match leased {lease.allowed_origin!r}",
        )
    if not _path_matches_prefix(norm_path, lease.allowed_path_prefix):
        raise BookGuardError(
            BOOK_ORIGIN_FORBIDDEN,
            f"path {norm_path!r} outside leased prefix {lease.allowed_path_prefix!r}",
        )
    return {
        "ok": True,
        "origin": origin,
        "scheme": scheme,
        "port": port,
        "path": norm_path,
        "url": url,
    }


def _find_array_slice_end(text: str, start: int, *, escaped_json: bool = False) -> int:
    """Find matching ']' for a '[' ending at ``start`` across the full array in O(end - start)."""
    depth = 1
    in_str = False
    i = start
    n = len(text)
    if escaped_json:
        while i < n and depth > 0:
            ch = text[i]
            if ch == "\\":
                j = i
                while j < n and text[j] == "\\":
                    j += 1
                k = j - i
                if j < n and text[j] == '"':
                    if k % 4 == 1:
                        in_str = not in_str
                    i = j + 1
                else:
                    i = j
                continue
            if not in_str:
                if ch == "[":
                    depth += 1
                elif ch == "]":
                    depth -= 1
            i += 1
        return i

    escape = False
    while i < n and depth > 0:
        ch = text[i]
        if in_str:
            if escape:
                escape = False
            elif ch == "\\":
                escape = True
            elif ch == '"':
                in_str = False
            i += 1
            continue
        if ch == '"':
            in_str = True
        elif ch == "[":
            depth += 1
        elif ch == "]":
            depth -= 1
        i += 1
    return i


def _has_cookie_or_storage_exfil(text: str, *, low_text: str | None = None) -> bool:
    """Linear-time O(n) detector for storageState/cookie-jar exfiltration payloads."""
    low = text.lower() if low_text is None else low_text
    if "storagestate" in low and _STORAGE_STATE_RE.search(text):
        return True
    if "cookie" in low and "http" in low and _NETSCAPE_COOKIE_RE.search(text):
        return True
    if "\t" in text and _NETSCAPE_COOKIE_ROW_RE.search(text):
        return True

    n = len(text)
    for needle, arr_re, key_re in (
        ("cookies", _COOKIES_ARR_RE, _COOKIE_VALUE_KEY_RE),
        ("origins", _ORIGINS_ARR_RE, _LOCAL_STORAGE_KEY_RE),
    ):
        if needle not in low:
            continue
        pos = 0
        while pos < n:
            m = arr_re.search(text, pos)
            if not m:
                break
            start = m.end()
            escaped_json = m.group(0).startswith('\\"')
            end = _find_array_slice_end(text, start, escaped_json=escaped_json)
            if key_re.search(text, start, end):
                return True
            pos = max(end, start + 1)
    return False


def _looks_like_basic_credential(token: str) -> bool:
    """Linear O(len(token)) heuristic distinguishing base64 Basic credentials from English prose."""
    if len(token) < 4:
        return False
    if token.endswith("="):
        return True
    has_digit_or_sym = False
    has_lower_to_upper = False
    upper_run_then_lower = False
    prev_lower = False
    upper_run = 0
    for ch in token:
        if ch.isdigit() or ch in "+/_-":
            has_digit_or_sym = True
            prev_lower = False
            upper_run = 0
        elif "A" <= ch <= "Z":
            if prev_lower:
                has_lower_to_upper = True
            upper_run += 1
            prev_lower = False
        elif "a" <= ch <= "z":
            if upper_run >= 2:
                upper_run_then_lower = True
            prev_lower = True
            upper_run = 0
        else:
            prev_lower = False
            upper_run = 0
    return has_digit_or_sym or has_lower_to_upper or upper_run_then_lower


def _scrub_pem_blocks_linear(text: str, marker: str) -> str:
    """Linear-time O(len(text)) PEM private-key block redactor without regex backtracking."""
    if _PEM_BEGIN_PREFIX not in text:
        return text
    out: list[str] = []
    pos = 0
    n = len(text)
    begin_len = len(_PEM_BEGIN_PREFIX)
    end_len = len(_PEM_END_PREFIX)
    suf_len = len(_PEM_PRIVATE_SUFFIX)

    # Pre-scan all valid END markers once in O(N) so the main loop advances monotonically.
    end_spans: list[tuple[int, int]] = []
    scan = 0
    while scan < n:
        eidx = text.find(_PEM_END_PREFIX, scan)
        if eidx == -1:
            break
        e_line_end = text.find("\n", eidx)
        if e_line_end == -1:
            e_line_end = n
        e_suf = text.find(_PEM_PRIVATE_SUFFIX, eidx + end_len, min(e_line_end, eidx + end_len + 48))
        if e_suf != -1 and _PEM_LABEL_RE.fullmatch(text[eidx + end_len : e_suf]):
            end_spans.append((eidx, e_suf + suf_len))
            scan = e_suf + suf_len
        else:
            scan = eidx + end_len

    end_ptr = 0
    num_ends = len(end_spans)

    while pos < n:
        idx = text.find(_PEM_BEGIN_PREFIX, pos)
        if idx == -1:
            out.append(text[pos:])
            break
        line_end = text.find("\n", idx)
        if line_end == -1:
            line_end = n
        header_end = text.find(_PEM_PRIVATE_SUFFIX, idx + begin_len, min(line_end, idx + begin_len + 48))
        if header_end == -1:
            out.append(text[pos : idx + begin_len])
            pos = idx + begin_len
            continue
        label = text[idx + begin_len : header_end]
        if not _PEM_LABEL_RE.fullmatch(label):
            out.append(text[pos : idx + begin_len])
            pos = idx + begin_len
            continue

        out.append(text[pos:idx])
        body_start = header_end + suf_len
        while end_ptr < num_ends and end_spans[end_ptr][0] < body_start:
            end_ptr += 1

        out.append(marker)
        if end_ptr < num_ends:
            pos = end_spans[end_ptr][1]
            end_ptr += 1
        else:
            # Unclosed PEM block: consume contiguous base64 body lines in O(remaining).
            cur = line_end + 1 if line_end < n else n
            while cur < n:
                nxt_nl = text.find("\n", cur)
                if nxt_nl == -1:
                    nxt_nl = n
                stripped = text[cur:nxt_nl].strip()
                if stripped and _PEM_BODY_LINE_RE.fullmatch(stripped):
                    cur = nxt_nl + 1 if nxt_nl < n else n
                else:
                    break
            pos = cur
    return "".join(out)


def _scrub_jwts_with_marker(text: str, marker: str) -> str:
    """Linear-time O(len(text)) JWT redaction replacing JWT tokens with ``marker``."""
    if "eyJ" not in text:
        return text
    parts: list[str] = []
    i = 0
    n = len(text)
    while i < n:
        if text[i] in _JWT_RUN:
            j = i
            while j < n and text[j] in _JWT_RUN:
                j += 1
            run = text[i:j]
            if "eyJ" in run:
                segs = run.split(".")
                out: list[str] = []
                k = 0
                m = len(segs)
                while k < m:
                    seg = segs[k]
                    pos = seg.find("eyJ")
                    if (
                        pos != -1
                        and len(seg) - pos - 3 >= _JWT_MIN_SEGMENT
                        and k + 2 < m
                        and len(segs[k + 1]) >= _JWT_MIN_SEGMENT
                        and len(segs[k + 2]) >= _JWT_MIN_SEGMENT
                    ):
                        out.append(seg[:pos] + marker)
                        k += 3
                        continue
                    out.append(seg)
                    k += 1
                parts.append(".".join(out))
            else:
                parts.append(run)
            i = j
        else:
            j = i
            while j < n and text[j] not in _JWT_RUN:
                j += 1
            parts.append(text[i:j])
            i = j
    return "".join(parts)


def _scrub_header_lines_linear(text: str, marker: str) -> str:
    """Scrub full-line and inline HTTP auth/cookie/token headers in O(len(text)) with zero backtracking."""
    out_lines: list[str] = []
    for raw_line in text.splitlines(keepends=True):
        if ":" not in raw_line:
            out_lines.append(raw_line)
            continue
        if raw_line.endswith("\r\n"):
            body, eol = raw_line[:-2], "\r\n"
        elif raw_line.endswith("\n") or raw_line.endswith("\r"):
            body, eol = raw_line[:-1], raw_line[-1]
        else:
            body, eol = raw_line, ""

        stripped = body.lstrip(" \t>*-")
        lead_len = len(body) - len(stripped)
        lead = body[:lead_len]
        m = _HEADER_START_RE.match(stripped)
        if m:
            out_lines.append(f"{lead}{m.group(1)}{marker}{eol}")
            continue

        low_stripped = stripped.lower()
        if any(stem in low_stripped for stem in _HEADER_TRIGGER_STEMS):
            stripped = _INLINE_HEADER_SECRET_RE.sub(rf"\1{marker}", stripped)
        out_lines.append(f"{lead}{stripped}{eol}")
    return "".join(out_lines)


def scrub_captured_markdown(
    markdown_text: str,
    vault_secrets: Iterable[str] = (),
) -> str:
    """Scrub auth headers, Bearer/Basic/JWT/provider/PEM/CSRF/OAuth tokens, and vault secrets in O(n).

    Refuses raw or JSON-escaped cookie/storage-state payloads and executable JS plugin code.
    """
    if not isinstance(markdown_text, str):
        raise BookGuardError(BOOK_LEASE_INVALID, "markdown_text must be a string")
    if isinstance(vault_secrets, (str, bytes, bytearray)):
        raise BookGuardError(BOOK_LEASE_INVALID, "vault_secrets must be an iterable of strings, not str/bytes")

    validated_secrets: list[str] = []
    for item in vault_secrets:
        if not isinstance(item, str):
            raise BookGuardError(BOOK_LEASE_INVALID, "each vault_secrets entry must be a string")
        if item:
            validated_secrets.append(item)

    low_text = markdown_text.lower()
    if _has_cookie_or_storage_exfil(markdown_text, low_text=low_text):
        raise BookGuardError(
            COOKIE_STORAGE_EXFIL_FORBIDDEN,
            "raw cookie or storage-state payload is forbidden in captured Markdown",
        )
    if any(tok in low_text for tok in _JS_TRIGGER_STEMS) and _JS_PLUGIN_RE.search(markdown_text):
        raise BookGuardError(
            EXECUTABLE_JS_PLUGIN_FORBIDDEN,
            "executable JS plugin code is forbidden in captured Markdown",
        )

    marker = f"[{VAULT_SECRET_REDACTED}]"
    scrubbed = _scrub_pem_blocks_linear(markdown_text, marker)
    has_colon = ":" in scrubbed
    has_eq = "=" in scrubbed
    if has_colon and '"' in scrubbed:
        scrubbed = _JSON_PLAIN_SECRET_RE.sub(rf"\1{marker}\3", scrubbed)
        if '\\"' in scrubbed:
            scrubbed = _JSON_ESCAPED_SECRET_RE.sub(rf"\1{marker}\3", scrubbed)
    if has_colon and any(stem in low_text for stem in _HEADER_TRIGGER_STEMS):
        scrubbed = _scrub_header_lines_linear(scrubbed, marker)
    if "basic" in low_text:
        if has_colon or has_eq:
            scrubbed = _AUTH_BASIC_KV_RE.sub(rf"\1{marker}", scrubbed)
        scrubbed = _BASIC_STANDALONE_RE.sub(
            lambda m: f"{m.group(1)}{marker}" if _looks_like_basic_credential(m.group(2)) else m.group(0),
            scrubbed,
        )
    if "bearer" in low_text:
        scrubbed = _BEARER_RE.sub(rf"\1{marker}", scrubbed)
    if has_eq and ("?" in scrubbed or "&" in scrubbed):
        scrubbed = _QUERY_TOKEN_RE.sub(rf"\1{marker}", scrubbed)
    if (has_colon or has_eq) and any(stem in low_text for stem in _CSRF_TRIGGER_STEMS):
        scrubbed = _CSRF_KV_RE.sub(rf"\1{marker}", scrubbed)
    if any(tok in scrubbed for tok in _PROVIDER_TRIGGER_STEMS):
        scrubbed = _PROVIDER_TOKEN_RE.sub(marker, scrubbed)
    if "vault" in low_text:
        scrubbed = _VAULT_PLACEHOLDER_RE.sub(marker, scrubbed)
    scrubbed = _scrub_jwts_with_marker(scrubbed, marker)

    expanded_secrets: set[str] = set()
    for secret in validated_secrets:
        expanded_secrets.add(secret)
        json_esc = json.dumps(secret)[1:-1]
        if json_esc:
            expanded_secrets.add(json_esc)
        url_esc = quote(secret, safe="")
        if url_esc:
            expanded_secrets.add(url_esc)

    for variant in sorted(expanded_secrets, key=len, reverse=True):
        scrubbed = scrubbed.replace(variant, marker)
    return scrubbed


def _validate_output_inside_relpath(rel_path: str | Path) -> list[str]:
    if not isinstance(rel_path, (str, Path)):
        raise BookGuardError(BOOK_PATH_FORBIDDEN, "rel_path must be str or Path")
    raw = str(rel_path)
    if not raw or "\x00" in raw or "\\" in raw or raw.startswith("/"):
        raise BookGuardError(BOOK_PATH_FORBIDDEN, f"unsafe relative path: {raw!r}")
    low = raw.lower()
    if any(tok in low for tok in _ENCODED_TRAVERSAL_TOKENS):
        raise BookGuardError(BOOK_PATH_FORBIDDEN, f"encoded path traversal forbidden: {raw!r}")
    if any(ch in _UNICODE_DOTS for ch in raw):
        raise BookGuardError(BOOK_PATH_FORBIDDEN, f"Unicode dot forbidden in relative path: {raw!r}")
    nfkc_raw = unicodedata.normalize("NFKC", raw)
    if "\\" in nfkc_raw or nfkc_raw.startswith("/"):
        raise BookGuardError(BOOK_PATH_FORBIDDEN, f"NFKC path separator spoofing forbidden: {raw!r}")

    parts = raw.split("/")
    if any(p in ("", ".", "..") for p in parts):
        raise BookGuardError(BOOK_PATH_FORBIDDEN, f"invalid path segment in {raw!r}")
    for seg in parts:
        nfkc_seg = unicodedata.normalize("NFKC", seg)
        if nfkc_seg in ("", ".", "..") or "/" in nfkc_seg or "\\" in nfkc_seg:
            raise BookGuardError(BOOK_PATH_FORBIDDEN, f"NFKC traversal segment forbidden: {seg!r}")
        try:
            validate_safe_filename(seg)
        except UnsafeFilenameError as exc:
            raise BookGuardError(BOOK_PATH_FORBIDDEN, str(exc)) from exc
    return parts


def _assert_no_root_ancestor_symlinks(raw_root: Path) -> None:
    """Reject symlinks in raw_root and its user-controlled ancestor chain."""
    abs_root = raw_root if raw_root.is_absolute() else (Path.cwd() / raw_root)
    for anc in reversed(abs_root.parents):
        if str(anc) in _SYSTEM_ROOT_SYMLINK_ALLOWLIST:
            continue
        if anc.is_symlink():
            raise BookGuardError(BOOK_PATH_FORBIDDEN, f"symlink ancestor refused: {anc.name!r}")
    if os.path.lexists(abs_root) and stat.S_ISLNK(os.lstat(abs_root).st_mode):
        raise BookGuardError(BOOK_PATH_FORBIDDEN, "root_dir cannot be a symlink")


def _verify_dir_fd_strict(dfd: int, label: str, uid: int | None) -> None:
    st = os.fstat(dfd)
    if not stat.S_ISDIR(st.st_mode):
        raise BookGuardError(BOOK_PATH_FORBIDDEN, f"not a directory: {label!r}")
    if uid is not None and st.st_uid != uid:
        raise BookGuardError(BOOK_PATH_FORBIDDEN, f"directory owner UID mismatch: {label!r}")
    if os.name == "posix" and stat.S_IMODE(st.st_mode) != 0o700:
        raise BookGuardError(
            BOOK_PATH_FORBIDDEN,
            f"directory mode must be 0700 for {label!r}: {oct(stat.S_IMODE(st.st_mode))}",
        )


def _verify_existing_leaf_strict(leaf_name: str, dfd: int, uid: int | None) -> None:
    try:
        st = os.stat(leaf_name, dir_fd=dfd, follow_symlinks=False)
    except FileNotFoundError:
        return
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise BookGuardError(BOOK_PATH_FORBIDDEN, f"refusing non-regular target: {leaf_name!r}")
    if uid is not None and st.st_uid != uid:
        raise BookGuardError(BOOK_PATH_FORBIDDEN, f"target owner UID mismatch: {leaf_name!r}")
    if os.name == "posix" and stat.S_IMODE(st.st_mode) != 0o600:
        raise BookGuardError(
            BOOK_PATH_FORBIDDEN,
            f"existing target mode must be 0600: {oct(stat.S_IMODE(st.st_mode))}",
        )


def _supports_posix_dirfd() -> bool:
    return (
        os.name == "posix"
        and os.open in os.supports_dir_fd
        and os.rename in os.supports_dir_fd
        and os.unlink in os.supports_dir_fd
        and os.stat in os.supports_dir_fd
        and os.stat in os.supports_follow_symlinks
        and os.mkdir in os.supports_dir_fd
    )


def _open_or_create_root_dirfd(raw_root: Path, uid: int | None) -> int:
    """Walk component-by-component from `/` via O_DIRECTORY|O_NOFOLLOW dir_fd with strict 0700 checks."""
    abs_root = raw_root if raw_root.is_absolute() else (Path.cwd() / raw_root)
    if ".." in abs_root.parts:
        raise BookGuardError(BOOK_PATH_FORBIDDEN, "parent traversal '..' forbidden in root_dir")
    parts = abs_root.parts
    if not parts or parts[0] != "/":
        raise BookGuardError(BOOK_PATH_FORBIDDEN, f"root_dir must resolve under '/': {raw_root!r}")

    dir_flags_nofollow = os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC
    dir_flags_sys = os.O_RDONLY | _O_DIRECTORY | _O_NONBLOCK | _O_CLOEXEC

    try:
        cur_fd = os.open("/", dir_flags_sys)
    except OSError as exc:
        raise BookGuardError(BOOK_PATH_FORBIDDEN, f"cannot open filesystem root: {exc}") from exc

    segs = parts[1:]
    try:
        if not segs:
            _verify_dir_fd_strict(cur_fd, "/", uid)
            return cur_fd

        cur_label = "/"
        missing_start: int | None = None
        for idx, seg in enumerate(segs):
            if seg in ("", ".", ".."):
                raise BookGuardError(BOOK_PATH_FORBIDDEN, f"invalid root_dir segment: {seg!r}")
            open_flags = (
                dir_flags_sys
                if idx == 0 and f"/{seg}" in _SYSTEM_ROOT_SYMLINK_ALLOWLIST
                else dir_flags_nofollow
            )
            try:
                next_fd = os.open(seg, open_flags, dir_fd=cur_fd)
            except FileNotFoundError:
                missing_start = idx
                break
            except OSError as exc:
                raise BookGuardError(BOOK_PATH_FORBIDDEN, f"unsafe root ancestor {seg!r}: {exc}") from exc
            os.close(cur_fd)
            cur_fd = next_fd
            cur_label = seg

        # Enforce strict 0700 + owner UID on deepest existing ancestor (either root_dir itself or parent of new dirs).
        _verify_dir_fd_strict(cur_fd, cur_label, uid)

        if missing_start is not None:
            for seg in segs[missing_start:]:
                created = False
                try:
                    os.mkdir(seg, 0o700, dir_fd=cur_fd)
                    created = True
                except FileExistsError:
                    pass
                except OSError as exc:
                    raise BookGuardError(BOOK_PATH_FORBIDDEN, f"cannot create directory {seg!r}: {exc}") from exc
                try:
                    next_fd = os.open(seg, dir_flags_nofollow, dir_fd=cur_fd)
                except OSError as exc:
                    raise BookGuardError(BOOK_PATH_FORBIDDEN, f"unsafe directory segment {seg!r}: {exc}") from exc
                try:
                    if created:
                        os.fchmod(next_fd, 0o700)
                    _verify_dir_fd_strict(next_fd, seg, uid)
                except BaseException:
                    os.close(next_fd)
                    raise
                os.close(cur_fd)
                cur_fd = next_fd

        return cur_fd
    except BaseException:
        os.close(cur_fd)
        raise


def _fsync_dir_fd(dfd: int) -> None:
    try:
        os.fsync(dfd)
    except OSError as exc:
        if exc.errno not in (errno.EINVAL, errno.EBADF, errno.EROFS):
            raise


def write_book_chapter_safe(
    root_dir: str | Path,
    rel_path: str | Path,
    content: str,
    *,
    max_bytes: int = MAX_BOOK_CHAPTER_BYTES,
) -> Path:
    """Safely write a book chapter inside ``root_dir`` with strict 0600/0700 O_NOFOLLOW dir_fd replace."""
    if not isinstance(root_dir, (str, Path)):
        raise BookGuardError(BOOK_PATH_FORBIDDEN, "root_dir must be str or Path")
    if not isinstance(content, str):
        raise BookGuardError(BOOK_PATH_FORBIDDEN, "content must be a string")
    cap_bytes = _require_strict_int(
        max_bytes,
        "max_bytes",
        min_val=1,
        max_val=MAX_BOOK_CHAPTER_BYTES,
        code=BOOK_PATH_FORBIDDEN,
    )
    raw_root_str = str(root_dir)
    if not raw_root_str or "\x00" in raw_root_str:
        raise BookGuardError(BOOK_PATH_FORBIDDEN, "invalid root_dir")
    raw_root = Path(raw_root_str)
    if ".." in raw_root.parts:
        raise BookGuardError(BOOK_PATH_FORBIDDEN, "parent traversal '..' forbidden in root_dir")

    parts = _validate_output_inside_relpath(rel_path)
    try:
        data = content.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise BookGuardError(BOOK_PATH_FORBIDDEN, f"content contains invalid UTF-8/surrogates: {exc}") from exc
    if len(data) > cap_bytes:
        raise BookGuardError(
            BOOK_PATH_FORBIDDEN,
            f"chapter payload {len(data)} B exceeds cap {cap_bytes} B",
        )

    uid = _current_euid()

    if _supports_posix_dirfd():
        dir_flags = os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC
        cur_fd = _open_or_create_root_dirfd(raw_root, uid)
        try:
            for seg in parts[:-1]:
                created = False
                try:
                    os.mkdir(seg, 0o700, dir_fd=cur_fd)
                    created = True
                except FileExistsError:
                    pass
                except OSError as exc:
                    raise BookGuardError(BOOK_PATH_FORBIDDEN, f"cannot create subdir {seg!r}: {exc}") from exc
                try:
                    next_fd = os.open(seg, dir_flags, dir_fd=cur_fd)
                except OSError as exc:
                    raise BookGuardError(BOOK_PATH_FORBIDDEN, f"unsafe subdir component {seg!r}: {exc}") from exc
                try:
                    if created:
                        os.fchmod(next_fd, 0o700)
                    _verify_dir_fd_strict(next_fd, seg, uid)
                except BaseException:
                    os.close(next_fd)
                    raise
                os.close(cur_fd)
                cur_fd = next_fd

            leaf_name = parts[-1]
            _verify_existing_leaf_strict(leaf_name, cur_fd, uid)

            tmp_name: str | None = None
            wfd = -1
            for _ in range(16):
                cand = f".tmp-book-{secrets.token_hex(12)}"
                try:
                    wfd = os.open(
                        cand,
                        os.O_WRONLY | os.O_CREAT | os.O_EXCL | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC,
                        0o600,
                        dir_fd=cur_fd,
                    )
                    tmp_name = cand
                    break
                except FileExistsError:
                    continue
            if wfd < 0 or tmp_name is None:
                raise BookGuardError(BOOK_PATH_FORBIDDEN, "failed to allocate unique temp file")

            try:
                try:
                    wst = os.fstat(wfd)
                    if not stat.S_ISREG(wst.st_mode):
                        raise BookGuardError(BOOK_PATH_FORBIDDEN, "temp file is not regular")
                    if uid is not None and wst.st_uid != uid:
                        raise BookGuardError(BOOK_PATH_FORBIDDEN, "temp file UID mismatch")
                    os.fchmod(wfd, 0o600)
                    view = memoryview(data)
                    written = 0
                    while written < len(view):
                        n = os.write(wfd, view[written:])
                        if n <= 0:
                            raise OSError(errno.EIO, "short write")
                        written += n
                    os.fsync(wfd)
                finally:
                    os.close(wfd)

                _verify_existing_leaf_strict(leaf_name, cur_fd, uid)
                os.replace(tmp_name, leaf_name, src_dir_fd=cur_fd, dst_dir_fd=cur_fd)
                tmp_name = None
                _fsync_dir_fd(cur_fd)
            except BaseException:
                if tmp_name is not None:
                    try:
                        os.unlink(tmp_name, dir_fd=cur_fd)
                    except OSError:
                        pass
                raise
        finally:
            os.close(cur_fd)

        resolved_root = raw_root.resolve(strict=True)
        return resolved_root.joinpath(*parts)

    # Non-POSIX fallback (e.g. Windows without dir_fd support).
    _assert_no_root_ancestor_symlinks(raw_root)
    raw_root.mkdir(parents=True, mode=0o700, exist_ok=True)
    resolved_root = raw_root.resolve(strict=True)
    cur = resolved_root
    for seg in parts[:-1]:
        cur = cur / seg
        if os.path.lexists(cur):
            st = os.lstat(cur)
            if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
                raise BookGuardError(BOOK_PATH_FORBIDDEN, f"invalid parent segment: {seg!r}")
        else:
            cur.mkdir(mode=0o700, exist_ok=False)

    target = resolved_root.joinpath(*parts)
    if os.path.lexists(target):
        tst = os.lstat(target)
        if stat.S_ISLNK(tst.st_mode) or not stat.S_ISREG(tst.st_mode):
            raise BookGuardError(BOOK_PATH_FORBIDDEN, f"invalid leaf target: {target.name!r}")

    resolved_parent = target.parent.resolve(strict=True)
    if resolved_root != resolved_parent and resolved_root not in resolved_parent.parents:
        raise BookGuardError(BOOK_PATH_FORBIDDEN, "resolved parent escapes root_dir")

    tmp_path = target.with_name(f".tmp-book-{secrets.token_hex(12)}")
    fd = open_regular_write(tmp_path, mode=0o600, flags=os.O_EXCL | os.O_TRUNC)
    try:
        try:
            view = memoryview(data)
            written = 0
            while written < len(view):
                n = os.write(fd, view[written:])
                if n <= 0:
                    raise OSError(errno.EIO, "short write")
                written += n
            os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(tmp_path, target)
        fsync_parent_dir(target)
    except BaseException:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise
    return target


def evaluate_ai_reservation(robots_txt: str = "", tdmrep_json: str = "") -> dict[str, Any]:
    """Check robots.txt Content-Signal and W3C /.well-known/tdmrep.json AI reservations."""
    if not isinstance(robots_txt, str):
        raise BookGuardError(BOOK_LEASE_INVALID, "robots_txt must be a string")
    if not isinstance(tdmrep_json, str):
        raise BookGuardError(BOOK_LEASE_INVALID, "tdmrep_json must be a string")
    if len(robots_txt) > _MAX_TDM_INPUT_BYTES or len(tdmrep_json) > _MAX_TDM_INPUT_BYTES:
        raise BookGuardError(BOOK_LEASE_INVALID, "TDM metadata exceeds size cap")

    clean_robots = robots_txt.lstrip("\ufeff")
    for raw_line in clean_robots.splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if ":" not in line:
            continue
        key, val = line.split(":", 1)
        if key.strip().lower() == "content-signal":
            signals = {re.sub(r"\s+", "", s).lower() for s in re.split(r"[,;]", val)}
            if "ai-train=no" in signals or "ai-input=no" in signals:
                return {"reserved": True, "source": "robots.txt", "code": AI_TDM_RESERVED}

    stripped_tdm = tdmrep_json.lstrip("\ufeff").strip()
    if stripped_tdm:
        try:
            parsed = json.loads(stripped_tdm)
        except json.JSONDecodeError:
            return {"reserved": True, "source": "tdmrep.json", "code": AI_TDM_RESERVED}
        if isinstance(parsed, dict):
            entries: list[Any] = [parsed]
        elif isinstance(parsed, list):
            entries = parsed
        else:
            return {"reserved": True, "source": "tdmrep.json", "code": AI_TDM_RESERVED}
        for entry in entries:
            if not isinstance(entry, dict):
                return {"reserved": True, "source": "tdmrep.json", "code": AI_TDM_RESERVED}
            val = entry.get("tdm-reservation")
            is_int_one = not isinstance(val, bool) and isinstance(val, int) and val == 1
            is_str_one = isinstance(val, str) and val.strip() == "1"
            if is_int_one or is_str_one:
                return {"reserved": True, "source": "tdmrep.json", "code": AI_TDM_RESERVED}

    return {"reserved": False, "source": None, "code": None}


class OriginCourtesyBreaker:
    """Per-origin circuit breaker enforcing Retry-After <= 60s, cooldowns, and consecutive-refusal caps."""

    def __init__(
        self,
        *,
        max_refusals: int = 5,
        max_retry_after_sec: float = 60.0,
        max_tripped_origins: int = _MAX_TRIPPED_ORIGINS,
        clock: Callable[[], float] = time.monotonic,
        wall_clock: Callable[[], datetime] | None = None,
    ) -> None:
        self.max_refusals = _require_strict_int(
            max_refusals,
            "max_refusals",
            min_val=1,
            max_val=_MAX_INT64,
            code=BOOK_LEASE_INVALID,
        )
        self.max_retry_after_sec = _require_strict_finite_float(
            max_retry_after_sec,
            "max_retry_after_sec",
            min_val=0.0,
            max_val=float(_MAX_INT64),
            strict_min=True,
            code=BOOK_LEASE_INVALID,
        )
        self.max_tripped_origins = _require_strict_int(
            max_tripped_origins,
            "max_tripped_origins",
            min_val=1,
            max_val=_MAX_TRIPPED_ORIGINS,
            code=BOOK_LEASE_INVALID,
        )
        self._clock = clock
        self._wall_clock = wall_clock or (lambda: datetime.now(timezone.utc))
        self._refusals: dict[str, int] = {}
        self._tripped: dict[str, str] = {}
        self._cooldown_until: dict[str, float] = {}

    @staticmethod
    def _canonical_key(origin: str) -> str:
        canon, _scheme, _port, _path = _canonical_origin(
            origin,
            allow_loopback_test=True,
            require_origin_only=True,
            error_code=BOOK_ORIGIN_FORBIDDEN,
        )
        return canon

    def _bound_tracking(self, key: str) -> None:
        if key not in self._refusals and len(self._refusals) >= _MAX_TRACKED_ORIGINS:
            for existing in list(self._refusals):
                if existing not in self._tripped:
                    self._refusals.pop(existing, None)
                    self._cooldown_until.pop(existing, None)
                    break

    def _trip(self, key: str, reason: str) -> None:
        if key not in self._tripped and len(self._tripped) >= self.max_tripped_origins:
            raise BookGuardError(ORIGIN_COURTESY_TRIPPED, "tripped origin capacity exhausted")
        self._tripped[key] = reason

    def _parse_retry_after_delta(self, raw_value: float | int | str) -> float:
        """Parse numeric seconds or RFC 9110 Retry-After (delay-seconds or HTTP-date) -> delta seconds."""
        if isinstance(raw_value, bool):
            raise BookGuardError(BOOK_LEASE_INVALID, "retry_after_sec cannot be a bool")
        if isinstance(raw_value, (int, float)):
            num = float(raw_value)
            if math.isnan(num) or num < 0.0:
                raise BookGuardError(BOOK_LEASE_INVALID, f"invalid retry_after_sec: {raw_value!r}")
            return num  # +inf or large finite values trip the breaker in caller
        if isinstance(raw_value, str):
            text = raw_value.strip()
            if not text:
                raise BookGuardError(BOOK_LEASE_INVALID, "empty Retry-After value")
            if _ASCII_DIGITS_RE.fullmatch(text):
                stripped = text.lstrip("0") or "0"
                if len(stripped) > 19:
                    return float("inf")
                return float(int(stripped))
            try:
                dt = parsedate_to_datetime(text)
            except (TypeError, ValueError, OverflowError) as exc:
                raise BookGuardError(BOOK_LEASE_INVALID, f"invalid Retry-After HTTP-date: {raw_value!r}") from exc
            if dt is None:
                raise BookGuardError(BOOK_LEASE_INVALID, f"invalid Retry-After HTTP-date: {raw_value!r}")
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            else:
                dt = dt.astimezone(timezone.utc)
            now_utc = self._wall_clock()
            if now_utc.tzinfo is None:
                now_utc = now_utc.replace(tzinfo=timezone.utc)
            else:
                now_utc = now_utc.astimezone(timezone.utc)
            return max(0.0, (dt - now_utc).total_seconds())
        raise BookGuardError(BOOK_LEASE_INVALID, "retry_after_sec must be a number or RFC 9110 string")

    def check_before_fetch(self, origin: str) -> None:
        key = self._canonical_key(origin)
        if reason := self._tripped.get(key):
            raise BookGuardError(ORIGIN_COURTESY_TRIPPED, reason)
        if len(self._tripped) >= self.max_tripped_origins:
            raise BookGuardError(ORIGIN_COURTESY_TRIPPED, "tripped origin capacity exhausted")
        if (until := self._cooldown_until.get(key)) is not None:
            now = self._clock()
            if now < until:
                raise BookGuardError(
                    ORIGIN_COURTESY_TRIPPED,
                    f"{key} in Retry-After cooldown ({until - now:.2f}s remaining)",
                )
            self._cooldown_until.pop(key, None)

    def record_outcome(
        self,
        origin: str,
        *,
        refused: bool = False,
        retry_after_sec: float | int | str | None = None,
    ) -> None:
        key = self._canonical_key(origin)
        if not isinstance(refused, bool):
            raise BookGuardError(BOOK_LEASE_INVALID, "refused must be a bool")

        if reason := self._tripped.get(key):
            raise BookGuardError(ORIGIN_COURTESY_TRIPPED, reason)
        if len(self._tripped) >= self.max_tripped_origins:
            raise BookGuardError(ORIGIN_COURTESY_TRIPPED, "tripped origin capacity exhausted")

        if retry_after_sec is not None:
            retry_val = self._parse_retry_after_delta(retry_after_sec)
            if math.isinf(retry_val) or retry_val > self.max_retry_after_sec or retry_val > float(_MAX_INT64):
                reason = f"{key} requested Retry-After={retry_val}s > {self.max_retry_after_sec}s"
                self._trip(key, reason)
                raise BookGuardError(ORIGIN_COURTESY_TRIPPED, reason)
            if retry_val > 0.0:
                deadline = self._clock() + retry_val
                prev_deadline = self._cooldown_until.get(key, 0.0)
                self._cooldown_until[key] = max(prev_deadline, deadline)

        self._bound_tracking(key)
        if refused:
            count = self._refusals.get(key, 0) + 1
            self._refusals[key] = count
            if count >= self.max_refusals:
                reason = f"{key} refused {count} consecutive requests"
                self._trip(key, reason)
                raise BookGuardError(ORIGIN_COURTESY_TRIPPED, reason)
        else:
            self._refusals[key] = 0


def _validate_collection_name(name: str | None, field_name: str) -> str | None:
    if name is None:
        return None
    if not isinstance(name, str):
        raise BookGuardError(MCP_BRIDGE_PROTOCOL_ERROR, f"{field_name} must be a string or None")
    if not name or name != name.strip() or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in name):
        raise BookGuardError(MCP_BRIDGE_PROTOCOL_ERROR, f"invalid {field_name}: {name!r}")
    try:
        name.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise BookGuardError(MCP_BRIDGE_PROTOCOL_ERROR, f"invalid UTF-8/surrogate in {field_name}") from exc
    return name


def _assert_json_depth_within(text: str, max_depth: int = _MAX_MCP_JSON_DEPTH) -> None:
    depth = 0
    in_str = False
    escape = False
    for ch in text:
        if in_str:
            if escape:
                escape = False
            elif ch == "\\":
                escape = True
            elif ch == '"':
                in_str = False
            continue
        if ch == '"':
            in_str = True
        elif ch in "{[":
            depth += 1
            if depth > max_depth:
                raise BookGuardError(
                    MCP_BRIDGE_PROTOCOL_ERROR,
                    f"MCP frame JSON nesting depth exceeds {max_depth}",
                )
        elif ch in "}]":
            depth -= 1
            if depth < 0:
                raise BookGuardError(MCP_BRIDGE_PROTOCOL_ERROR, "malformed JSON nesting in MCP frame")


def _check_embedded_collection(
    container: dict[str, Any],
    *,
    expected_collection: str | None,
    label: str,
) -> None:
    if "collection" not in container:
        return
    embedded = _validate_collection_name(container["collection"], label)
    if embedded is None or expected_collection is None:
        raise BookGuardError(MCP_BRIDGE_PROTOCOL_ERROR, f"{label} mismatch against expected collection scope")
    if not hmac.compare_digest(expected_collection.encode("utf-8"), embedded.encode("utf-8")):
        raise BookGuardError(MCP_BRIDGE_PROTOCOL_ERROR, f"{label} mismatch against expected collection scope")


def validate_mcp_bridge_frame(
    payload_bytes: bytes | bytearray | memoryview,
    *,
    is_query: bool = True,
    expected_collection: str | None = None,
    echoed_collection: str | None = None,
) -> dict[str, Any]:
    """Enforce rknit Native-Messaging MCP frame caps (512 KiB / 64 MiB), JSON depth, and collection echo."""
    if not isinstance(is_query, bool):
        raise BookGuardError(MCP_BRIDGE_PROTOCOL_ERROR, "is_query must be a bool")

    limit = MAX_MCP_QUERY_BYTES if is_query else MAX_MCP_RESPONSE_BYTES
    if isinstance(payload_bytes, memoryview):
        try:
            if not payload_bytes.c_contiguous:
                raise BookGuardError(MCP_BRIDGE_PROTOCOL_ERROR, "non-contiguous memoryview payload forbidden")
            byte_len = payload_bytes.nbytes
            if byte_len == 0:
                raise BookGuardError(MCP_BRIDGE_PROTOCOL_ERROR, "MCP frame payload cannot be empty")
            if byte_len > limit:
                raise BookGuardError(MCP_BRIDGE_PROTOCOL_ERROR, f"MCP frame {byte_len} B exceeds {limit} B")
            raw = payload_bytes.tobytes()
        except BookGuardError:
            raise
        except ValueError as exc:
            raise BookGuardError(MCP_BRIDGE_PROTOCOL_ERROR, f"invalid or released memoryview payload: {exc}") from exc
    elif isinstance(payload_bytes, (bytes, bytearray)):
        byte_len = len(payload_bytes)
        if byte_len == 0:
            raise BookGuardError(MCP_BRIDGE_PROTOCOL_ERROR, "MCP frame payload cannot be empty")
        if byte_len > limit:
            raise BookGuardError(MCP_BRIDGE_PROTOCOL_ERROR, f"MCP frame {byte_len} B exceeds {limit} B")
        raw = bytes(payload_bytes)
    else:
        raise BookGuardError(MCP_BRIDGE_PROTOCOL_ERROR, "payload_bytes must be a bytes-like object")

    exp = _validate_collection_name(expected_collection, "expected_collection")
    echo = _validate_collection_name(echoed_collection, "echoed_collection")
    if (exp is None) != (echo is None):
        raise BookGuardError(MCP_BRIDGE_PROTOCOL_ERROR, "collection scope mismatch on MCP bridge reply")
    if exp is not None and echo is not None:
        if not hmac.compare_digest(exp.encode("utf-8"), echo.encode("utf-8")):
            raise BookGuardError(MCP_BRIDGE_PROTOCOL_ERROR, "collection scope mismatch on MCP bridge reply")

    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise BookGuardError(MCP_BRIDGE_PROTOCOL_ERROR, f"MCP frame is not valid UTF-8: {exc}") from exc

    _assert_json_depth_within(text, max_depth=_MAX_MCP_JSON_DEPTH)
    try:
        obj = json.loads(text)
    except (json.JSONDecodeError, ValueError) as exc:
        raise BookGuardError(MCP_BRIDGE_PROTOCOL_ERROR, f"MCP frame is not valid JSON: {exc}") from exc
    if not isinstance(obj, dict):
        raise BookGuardError(MCP_BRIDGE_PROTOCOL_ERROR, "MCP frame JSON root must be an object")

    _check_embedded_collection(obj, expected_collection=exp, label="payload.collection")
    params = obj.get("params")
    if isinstance(params, dict):
        _check_embedded_collection(params, expected_collection=exp, label="payload.params.collection")
    result = obj.get("result")
    if isinstance(result, dict):
        _check_embedded_collection(result, expected_collection=exp, label="payload.result.collection")

    return {"ok": True, "bytes": byte_len, "collection": echo}
