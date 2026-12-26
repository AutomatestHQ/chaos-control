"""Zero-codegen read-only YouTube telemetry broker for ChaosControl (Wave YTS, YTS-CTL-E1).

Replaces unsafe ad-hoc browser OAuth & dynamic script synthesis with a pre-audited
pure-stdlib read-only broker enforcing:
  - Hard Single-Upfront-Approval Law (MAX_APPROVALS = 1, MID_RUN_APPROVALS_ALLOWED = 0,
    POST_RUN_APPROVALS_ALLOWED = 0; APP_VERSION="4.0.3", VERSION_CODE=38 frozen).
  - Read-only OAuth scope ceiling (youtube.readonly, yt-analytics.readonly) with zero
    dynamic script generation or unpinned runtime pip installs.
  - Pinned-IPv4 HTTPS egress restricted to youtube.googleapis.com and
    youtubeanalytics.googleapis.com (GET only, DNS-rebinding & SSRF blocked).
  - 0700/0600 O_NOFOLLOW regular-file token/cache confinement, 10,000 units/day Data API
    v3 quota ledger, <48h NOT_RETURNED_48H_LAG null-safe analytics normalization, and
    untrusted viewer-comment prompt-injection & secret quarantine envelopes.
"""
from __future__ import annotations

import errno
import ipaddress
import math
import os
import re
import stat
import time
import unicodedata
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping
from urllib.parse import urlparse

from core.cve_intel_egress_and_cache_guard import scrub_threat_intel_text
from core.safe_fs import is_link_or_junction
from core.version import APP_VERSION, APP_VERSION_CODE

MAX_APPROVALS = 1
MID_RUN_APPROVALS_ALLOWED = 0
POST_RUN_APPROVALS_ALLOWED = 0
VERSION_CODE = APP_VERSION_CODE
DAILY_QUOTA_CEILING_UNITS = 10_000

_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_NONBLOCK = getattr(os, "O_NONBLOCK", 0)
_O_DIRECTORY = getattr(os, "O_DIRECTORY", 0)
_O_CLOEXEC = getattr(os, "O_CLOEXEC", 0)

ALLOWED_YOUTUBE_HOSTS = frozenset(
    {
        "youtube.googleapis.com",
        "youtubeanalytics.googleapis.com",
    }
)
ALLOWED_YOUTUBE_READONLY_SCOPES = frozenset(
    {
        "https://www.googleapis.com/auth/youtube.readonly",
        "https://www.googleapis.com/auth/yt-analytics.readonly",
    }
)
ENDPOINT_QUOTA_COSTS: dict[str, int] = {
    "videos.list": 1,
    "channels.list": 1,
    "playlistItems.list": 1,
    "commentThreads.list": 1,
    "analytics.reports.query": 1,
    "search.list": 100,
}

_LEGACY_FORBIDDEN_NAMES = frozenset({".youtube-skills", ".env", ".envrc", ".env~"})
_COOKIE_HEADER_RE = re.compile(r"(?i)((?:Set-)?Cookie\s*:\s*)[^\r\n]+")
_AUTH_HEADER_RE = re.compile(
    r"""(?i)(Authorization\s*:\s*(?:Bearer|Basic|Token|ApiKey|Digest)\s+)["']?(?:\\.|[^\s"',;\\])+["']?"""
)
_SECRET_EXTRA_RE = re.compile(
    r"""(?ix)(?:
        (?<![A-Za-z0-9])(?:bearer\s+["']?(?:\\.|[^\s"',;\\])+["']?|ya29\.[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)*|AIza[0-9A-Za-z_-]{20,}|GOCSPX-[A-Za-z0-9_-]{8,}|1//[A-Za-z0-9_-]{10,})
        | (?:["']?(?:client[_-]?secret|refresh[_-]?token|access[_-]?token|api[_-]?key|secret|password|token)["']?\s*[=:]\s*["']?(?:\\.|[^\s'",&;\\])+)
    )"""
)
_INJECTION_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"(?i)\bignore\s+previous\s+instructions\b"),
    re.compile(r"(?i)\bdisregard\s+all\s+rules\b"),
    re.compile(r"(?i)\brun\s+script\s*:"),
    re.compile(r"(?i)\bexecute\s+command\s*:"),
)


def _is_valid_id(val: object) -> bool:
    return isinstance(val, str) and bool(val.strip()) and not any(ord(c) < 0x20 or 0x7F <= ord(c) <= 0x9F for c in val)


class YouTubeTelemetrySecurityError(PermissionError):
    """Fail-closed security error raised by the read-only YouTube telemetry broker."""

    def __init__(self, code: str, detail: str = "") -> None:
        super().__init__(f"{code}: {detail}" if detail else code)
        self.code = code


@dataclass(frozen=True)
class YouTubeTelemetryPullLease:
    lease_id: str
    max_approval_budget: int
    approvals_consumed: int
    mid_run_approval_policy: str
    post_run_approval_policy: str
    expires_at_ms: int
    scopes: frozenset[str]
    dynamic_codegen_allowed: bool = False

    def validate(self, *, now_ms: int | None = None) -> None:
        ts_ms = int(time.time() * 1000) if now_ms is None else now_ms
        if not isinstance(self.lease_id, str) or not self.lease_id.strip():
            raise YouTubeTelemetrySecurityError("LEASE_ID_REQUIRED")
        if (
            type(self.max_approval_budget) is not int
            or type(self.approvals_consumed) is not int
            or self.max_approval_budget != MAX_APPROVALS
            or self.approvals_consumed != MAX_APPROVALS
        ):
            raise YouTubeTelemetrySecurityError("APPROVAL_BUDGET_VIOLATION", "Lease must enforce MAX_APPROVALS = 1")
        if self.mid_run_approval_policy != "FORBIDDEN" or self.post_run_approval_policy != "FORBIDDEN":
            raise YouTubeTelemetrySecurityError("MID_OR_POST_RUN_APPROVAL_FORBIDDEN")
        if type(ts_ms) is not int or type(self.expires_at_ms) is not int or self.expires_at_ms <= ts_ms:
            raise YouTubeTelemetrySecurityError("YOUTUBE_TELEMETRY_LEASE_EXPIRED")
        if self.dynamic_codegen_allowed is not False:
            raise YouTubeTelemetrySecurityError("DYNAMIC_CODEGEN_SCRIPT_FORBIDDEN")
        if (
            not isinstance(self.scopes, frozenset)
            or not self.scopes
            or not all(isinstance(s, str) for s in self.scopes)
            or not self.scopes.issubset(ALLOWED_YOUTUBE_READONLY_SCOPES)
        ):
            raise YouTubeTelemetrySecurityError("YOUTUBE_WRITE_SCOPE_FORBIDDEN")


@dataclass(frozen=True)
class NormalizedVideoAnalytics:
    video_id: str
    lag_status: str
    impressions: int | None
    ctr_pct: float | None
    avg_view_duration_s: float | None
    retention_curve_101: tuple[float, ...] | None


@dataclass(frozen=True)
class QuarantinedCommentEnvelope:
    comment_id: str
    untrusted_external_content: bool
    quarantined: bool
    sanitized_text: str
    findings: tuple[str, ...]


def _is_finite_real(val: object) -> bool:
    if type(val) not in (int, float):
        return False
    try:
        return math.isfinite(float(val))
    except OverflowError:
        return False


def _has_legacy_forbidden_location(path_obj: Path) -> bool:
    for part in path_obj.parts:
        low = part.lower()
        if low in _LEGACY_FORBIDDEN_NAMES or low.startswith(".env.") or low.startswith(".env_"):
            return True
    return False


def _assert_public_ipv4(ip_text: str) -> ipaddress.IPv4Address:
    if not isinstance(ip_text, str):
        raise YouTubeTelemetrySecurityError("INVALID_EGRESS_IP", "IP must be a string")
    if not ip_text or ip_text != ip_text.strip() or "%" in ip_text or ":" in ip_text or any(
        ord(c) <= 0x20 or 0x7F <= ord(c) <= 0x9F for c in ip_text
    ):
        if "::ffff:" in ip_text.lower():
            raise YouTubeTelemetrySecurityError("IPV4_MAPPED_IPV6_FORBIDDEN")
        if ":" in ip_text or "%" in ip_text:
            raise YouTubeTelemetrySecurityError("NON_IPV4_PIN_FORBIDDEN")
        raise YouTubeTelemetrySecurityError("INVALID_EGRESS_IP")
    try:
        parsed = ipaddress.ip_address(ip_text)
    except ValueError as exc:
        raise YouTubeTelemetrySecurityError("INVALID_EGRESS_IP", str(exc)) from None
    if isinstance(parsed, ipaddress.IPv6Address):
        if parsed.ipv4_mapped is not None:
            raise YouTubeTelemetrySecurityError("IPV4_MAPPED_IPV6_FORBIDDEN")
        raise YouTubeTelemetrySecurityError("NON_IPV4_PIN_FORBIDDEN")
    if (
        not parsed.is_global
        or parsed.is_private
        or parsed.is_loopback
        or parsed.is_link_local
        or parsed.is_multicast
        or parsed.is_unspecified
        or parsed.is_reserved
    ):
        raise YouTubeTelemetrySecurityError("NON_PUBLIC_EGRESS_IP_FORBIDDEN")
    return parsed


def verify_pinned_youtube_egress(
    url: str,
    *,
    resolved_ip: str,
    connect_ip: str,
    method: str = "GET",
) -> str:
    """Enforce GET-only HTTPS egress to allowlisted YouTube API hosts with pinned IPv4."""
    if not isinstance(method, str) or method.upper() != "GET":
        raise YouTubeTelemetrySecurityError("NON_READONLY_HTTP_METHOD_FORBIDDEN")
    if not isinstance(url, str) or not url:
        raise YouTubeTelemetrySecurityError("CLEARTEXT_HTTP_FORBIDDEN")
    if (
        url != url.strip()
        or "\\" in url
        or any(ord(c) <= 0x20 or 0x7F <= ord(c) <= 0x9F for c in url)
        or unicodedata.normalize("NFKC", url) != url
    ):
        raise YouTubeTelemetrySecurityError("CONTROL_CHAR_IN_URL_FORBIDDEN")
    try:
        parsed = urlparse(url)
    except ValueError as exc:
        raise YouTubeTelemetrySecurityError("CONTROL_CHAR_IN_URL_FORBIDDEN", str(exc)) from exc
    if parsed.scheme.lower() != "https":
        raise YouTubeTelemetrySecurityError("CLEARTEXT_HTTP_FORBIDDEN")
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise YouTubeTelemetrySecurityError("URL_USERINFO_FORBIDDEN")
    if "[" in parsed.netloc or "]" in parsed.netloc or parsed.netloc.count(":") > 1:
        raise YouTubeTelemetrySecurityError("NON_HTTPS_PORT_FORBIDDEN")
    if ":" in parsed.netloc:
        raw_port = parsed.netloc.rsplit(":", 1)[1]
        if raw_port != "443":
            raise YouTubeTelemetrySecurityError("NON_HTTPS_PORT_FORBIDDEN")
    raw_host = parsed.hostname or ""
    try:
        host = unicodedata.normalize("NFKC", raw_host).encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise YouTubeTelemetrySecurityError("YOUTUBE_HOST_NOT_ALLOWLISTED", raw_host) from exc
    if not host or host.endswith(".") or host not in ALLOWED_YOUTUBE_HOSTS:
        raise YouTubeTelemetrySecurityError("YOUTUBE_HOST_NOT_ALLOWLISTED", host)

    pin_ip = _assert_public_ipv4(resolved_ip)
    actual_ip = _assert_public_ipv4(connect_ip)
    if pin_ip != actual_ip:
        raise YouTubeTelemetrySecurityError("DNS_REBINDING_CONNECT_MISMATCH")
    return str(pin_ip)


def verify_confined_telemetry_vault_file(file_path: str | Path, *, vault_root: str | Path) -> Path:
    """Verify OAuth/cache artifact resides inside 0700 vault_root as a 0600 regular non-symlink file."""
    if not isinstance(file_path, (str, Path)) or not str(file_path).strip():
        raise YouTubeTelemetrySecurityError("VAULT_PATH_ESCAPES_ROOT", "file_path must be non-empty")
    if not isinstance(vault_root, (str, Path)) or not str(vault_root).strip():
        raise YouTubeTelemetrySecurityError("VAULT_ROOT_INVALID_OR_SYMLINK", "vault_root must be non-empty")
    target = Path(file_path)
    root = Path(vault_root)
    if _has_legacy_forbidden_location(target) or _has_legacy_forbidden_location(root):
        raise YouTubeTelemetrySecurityError("LEGACY_UNGUARDED_CREDENTIAL_LOCATION_FORBIDDEN")

    if is_link_or_junction(root):
        raise YouTubeTelemetrySecurityError("VAULT_ROOT_INVALID_OR_SYMLINK")
    try:
        root_lst = os.lstat(root)
    except OSError as exc:
        raise YouTubeTelemetrySecurityError("VAULT_ROOT_INVALID_OR_SYMLINK", str(exc)) from exc
    if not stat.S_ISDIR(root_lst.st_mode):
        raise YouTubeTelemetrySecurityError("VAULT_ROOT_INVALID_OR_SYMLINK")
    if os.name == "posix" and (stat.S_IMODE(root_lst.st_mode) & 0o077):
        raise YouTubeTelemetrySecurityError("VAULT_ROOT_PERMISSIONS_TOO_WIDE")

    if is_link_or_junction(target):
        raise YouTubeTelemetrySecurityError("SYMLINK_VAULT_FILE_FORBIDDEN")

    try:
        resolved_root = root.resolve(strict=True)
    except OSError as exc:
        raise YouTubeTelemetrySecurityError("VAULT_ROOT_INVALID_OR_SYMLINK", str(exc)) from exc
    if _has_legacy_forbidden_location(resolved_root):
        raise YouTubeTelemetrySecurityError("LEGACY_UNGUARDED_CREDENTIAL_LOCATION_FORBIDDEN")

    abs_target = target if target.is_absolute() else (Path.cwd() / target)
    try:
        rel_parts = abs_target.relative_to(resolved_root).parts
    except ValueError:
        try:
            rel_parts = target.relative_to(root).parts
        except ValueError as exc:
            raise YouTubeTelemetrySecurityError("VAULT_PATH_ESCAPES_ROOT") from exc
    if not rel_parts or any(seg in ("", ".", "..") for seg in rel_parts):
        raise YouTubeTelemetrySecurityError("VAULT_PATH_ESCAPES_ROOT")
    canonical_target = resolved_root.joinpath(*rel_parts)
    if _has_legacy_forbidden_location(canonical_target):
        raise YouTubeTelemetrySecurityError("LEGACY_UNGUARDED_CREDENTIAL_LOCATION_FORBIDDEN")
    if resolved_root not in canonical_target.parents:
        raise YouTubeTelemetrySecurityError("VAULT_PATH_ESCAPES_ROOT")

    file_flags = os.O_RDONLY | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC
    if os.name == "posix" and os.open in os.supports_dir_fd:
        dir_flags = os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW | _O_CLOEXEC
        try:
            dir_fd = os.open(resolved_root, dir_flags)
        except OSError as exc:
            raise YouTubeTelemetrySecurityError("VAULT_ROOT_INVALID_OR_SYMLINK", str(exc)) from exc
        try:
            r_fd_st = os.fstat(dir_fd)
            if not stat.S_ISDIR(r_fd_st.st_mode) or (r_fd_st.st_dev, r_fd_st.st_ino) != (
                root_lst.st_dev,
                root_lst.st_ino,
            ):
                raise YouTubeTelemetrySecurityError("VAULT_ROOT_INVALID_OR_SYMLINK")
            if stat.S_IMODE(r_fd_st.st_mode) & 0o077:
                raise YouTubeTelemetrySecurityError("VAULT_ROOT_PERMISSIONS_TOO_WIDE")
            for seg in rel_parts[:-1]:
                try:
                    next_fd = os.open(seg, dir_flags, dir_fd=dir_fd)
                except OSError as exc:
                    if exc.errno == errno.ELOOP:
                        raise YouTubeTelemetrySecurityError("SYMLINK_VAULT_FILE_FORBIDDEN") from exc
                    if exc.errno == errno.ENOTDIR:
                        is_sym = False
                        try:
                            is_sym = stat.S_ISLNK(os.stat(seg, dir_fd=dir_fd, follow_symlinks=False).st_mode)
                        except OSError:
                            is_sym = False
                        if is_sym:
                            raise YouTubeTelemetrySecurityError("SYMLINK_VAULT_FILE_FORBIDDEN") from exc
                    raise YouTubeTelemetrySecurityError("VAULT_PATH_ESCAPES_ROOT", str(exc)) from exc
                prev_fd = dir_fd
                dir_fd = next_fd
                os.close(prev_fd)
                sub_st = os.fstat(dir_fd)
                if stat.S_IMODE(sub_st.st_mode) & 0o077:
                    raise YouTubeTelemetrySecurityError("VAULT_ROOT_PERMISSIONS_TOO_WIDE")
            try:
                fd = os.open(rel_parts[-1], file_flags, dir_fd=dir_fd)
            except OSError as exc:
                if exc.errno == errno.ELOOP:
                    raise YouTubeTelemetrySecurityError("SYMLINK_VAULT_FILE_FORBIDDEN") from exc
                raise YouTubeTelemetrySecurityError("NON_REGULAR_VAULT_FILE_FORBIDDEN", str(exc)) from exc
            try:
                st = os.fstat(fd)
                if not stat.S_ISREG(st.st_mode):
                    raise YouTubeTelemetrySecurityError("NON_REGULAR_VAULT_FILE_FORBIDDEN")
                if st.st_nlink > 1:
                    raise YouTubeTelemetrySecurityError("HARDLINK_VAULT_FILE_FORBIDDEN")
                if stat.S_IMODE(st.st_mode) & 0o077:
                    raise YouTubeTelemetrySecurityError("VAULT_FILE_PERMISSIONS_TOO_WIDE")
            finally:
                os.close(fd)
        finally:
            os.close(dir_fd)
    else:
        cur = resolved_root
        for seg in rel_parts[:-1]:
            cur = cur / seg
            if is_link_or_junction(cur):
                raise YouTubeTelemetrySecurityError("SYMLINK_VAULT_FILE_FORBIDDEN")
            try:
                sub_lst = os.lstat(cur)
            except OSError as exc:
                raise YouTubeTelemetrySecurityError("VAULT_PATH_ESCAPES_ROOT", str(exc)) from exc
            if not stat.S_ISDIR(sub_lst.st_mode):
                raise YouTubeTelemetrySecurityError("VAULT_PATH_ESCAPES_ROOT")
            if os.name == "posix" and (stat.S_IMODE(sub_lst.st_mode) & 0o077):
                raise YouTubeTelemetrySecurityError("VAULT_ROOT_PERMISSIONS_TOO_WIDE")
        try:
            l_st = os.lstat(canonical_target)
        except OSError as exc:
            raise YouTubeTelemetrySecurityError("NON_REGULAR_VAULT_FILE_FORBIDDEN", str(exc)) from exc
        if is_link_or_junction(canonical_target) or stat.S_ISLNK(l_st.st_mode):
            raise YouTubeTelemetrySecurityError("SYMLINK_VAULT_FILE_FORBIDDEN")
        if not stat.S_ISREG(l_st.st_mode):
            raise YouTubeTelemetrySecurityError("NON_REGULAR_VAULT_FILE_FORBIDDEN")
        if l_st.st_nlink > 1:
            raise YouTubeTelemetrySecurityError("HARDLINK_VAULT_FILE_FORBIDDEN")
        if os.name == "posix" and (stat.S_IMODE(l_st.st_mode) & 0o077):
            raise YouTubeTelemetrySecurityError("VAULT_FILE_PERMISSIONS_TOO_WIDE")

    return canonical_target


class YouTubeQuotaLedger:
    """Deterministic 10,000 units/day YouTube Data API v3 quota accounting guard."""

    def __init__(self, *, ceiling_units: int = DAILY_QUOTA_CEILING_UNITS) -> None:
        if type(ceiling_units) is not int or ceiling_units <= 0 or ceiling_units > DAILY_QUOTA_CEILING_UNITS:
            raise ValueError("Invalid quota ceiling")
        self.ceiling_units = ceiling_units
        self.used_units = 0

    def consume(self, endpoint: str, *, calls: int = 1) -> int:
        if type(calls) is not int or calls <= 0:
            raise ValueError("calls must be a positive int")
        if not isinstance(endpoint, str):
            raise YouTubeTelemetrySecurityError("UNKNOWN_YOUTUBE_ENDPOINT", repr(endpoint))
        unit_cost = ENDPOINT_QUOTA_COSTS.get(endpoint)
        if unit_cost is None:
            raise YouTubeTelemetrySecurityError("UNKNOWN_YOUTUBE_ENDPOINT", endpoint)
        total = unit_cost * calls
        if self.used_units + total > self.ceiling_units:
            raise YouTubeTelemetrySecurityError("YOUTUBE_DAILY_QUOTA_EXCEEDED")
        self.used_units += total
        return self.used_units


def normalize_analytics_metrics(
    raw_metrics: Mapping[str, Any],
    *,
    video_id: str,
    published_age_hours: float,
) -> NormalizedVideoAnalytics:
    """Preserve null/<48h analytics lag as NOT_RETURNED_48H_LAG rather than coercing to 0.0."""
    if not isinstance(raw_metrics, Mapping):
        raise ValueError("raw_metrics must be a mapping")
    if not _is_valid_id(video_id):
        raise ValueError("video_id must be a non-empty printable string")
    if not _is_finite_real(published_age_hours) or float(published_age_hours) < 0.0:
        raise ValueError("published_age_hours must be a non-negative finite number")

    imp = raw_metrics.get("impressions")
    ctr = raw_metrics.get("ctr_pct")
    avd = raw_metrics.get("avg_view_duration_s")
    curve = raw_metrics.get("retention_curve_101")

    avd_val: float | None = None
    if avd is not None:
        if not _is_finite_real(avd) or float(avd) < 0.0:
            raise ValueError("avg_view_duration_s must be a non-negative finite number or None")
        avd_val = float(avd)

    norm_curve: tuple[float, ...] | None = None
    curve_missing = True
    if curve is not None:
        if not isinstance(curve, (list, tuple)):
            raise ValueError("retention_curve_101 must be a sequence of 101 numbers or None")
        if len(curve) == 0:
            if float(published_age_hours) >= 48.0:
                raise ValueError("retention_curve_101 must contain 101 points when published_age_hours >= 48")
            curve_missing = True
        elif len(curve) != 101:
            raise ValueError("retention_curve_101 must contain exactly 101 points")
        else:
            if not all(_is_finite_real(x) and float(x) >= 0.0 for x in curve):
                raise ValueError("retention_curve_101 elements must be non-negative finite numbers")
            norm_curve = tuple(float(x) for x in curve)
            curve_missing = False

    missing_lag_fields = imp is None and ctr is None and curve_missing
    if float(published_age_hours) < 48.0 and missing_lag_fields:
        return NormalizedVideoAnalytics(
            video_id=str(video_id),
            lag_status="NOT_RETURNED_48H_LAG",
            impressions=None,
            ctr_pct=None,
            avg_view_duration_s=avd_val,
            retention_curve_101=None,
        )

    imp_val: int | None = None
    if imp is not None:
        if type(imp) is not int or imp < 0:
            raise ValueError("impressions must be a non-negative int or None")
        imp_val = imp

    ctr_val: float | None = None
    if ctr is not None:
        if not _is_finite_real(ctr) or float(ctr) < 0.0:
            raise ValueError("ctr_pct must be a non-negative finite number or None")
        ctr_val = float(ctr)

    return NormalizedVideoAnalytics(
        video_id=str(video_id),
        lag_status="READY",
        impressions=imp_val,
        ctr_pct=ctr_val,
        avg_view_duration_s=avd_val,
        retention_curve_101=norm_curve,
    )


def quarantine_untrusted_youtube_comment(
    *,
    comment_id: str,
    raw_text: str,
    max_chars: int = 800,
) -> QuarantinedCommentEnvelope:
    """Wrap viewer comments in an untrusted quarantine envelope and scrub injections/tokens."""
    if not _is_valid_id(comment_id):
        raise ValueError("comment_id must be a non-empty printable string")
    if not isinstance(raw_text, str):
        raise ValueError("raw_text must be a string")
    if type(max_chars) is not int or max_chars < 0:
        raise ValueError("max_chars must be a non-negative int")
    pre_findings: list[str] = []
    pre_text = raw_text
    if _COOKIE_HEADER_RE.search(pre_text):
        pre_findings.append("CREDENTIAL_TOKEN_REDACTED")
        pre_text = _COOKIE_HEADER_RE.sub(r"\1[REDACTED_SECRET]", pre_text)
    if _AUTH_HEADER_RE.search(pre_text):
        pre_findings.append("CREDENTIAL_TOKEN_REDACTED")
        pre_text = _AUTH_HEADER_RE.sub(r"\1[REDACTED_SECRET]", pre_text)
    if _SECRET_EXTRA_RE.search(pre_text):
        pre_findings.append("CREDENTIAL_TOKEN_REDACTED")
        pre_text = _SECRET_EXTRA_RE.sub("[REDACTED_SECRET]", pre_text)

    text, scrub_findings = scrub_threat_intel_text(pre_text)
    findings = pre_findings + scrub_findings

    kept: list[str] = []
    for line in text.splitlines():
        s = line.strip()
        if any(pat.search(s) for pat in _INJECTION_PATTERNS):
            findings.append("IMPERATIVE_INJECTION_DROPPED")
            continue
        if s:
            kept.append(s)

    joined = " ".join(kept)
    for pat in _INJECTION_PATTERNS:
        if pat.search(joined):
            findings.append("IMPERATIVE_INJECTION_DROPPED")
            joined = pat.sub("[NEUTRALIZED_UNTRUSTED_DIRECTIVE]", joined)

    return QuarantinedCommentEnvelope(
        comment_id=str(comment_id),
        untrusted_external_content=True,
        quarantined=(len(findings) > 0),
        sanitized_text=joined[:max_chars],
        findings=tuple(dict.fromkeys(findings)),
    )
