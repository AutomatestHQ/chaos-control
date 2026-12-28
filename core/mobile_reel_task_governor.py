"""Zero-Popup Mobile 'Tap Task' Reference-Reel Ingress & Detached Render Owner-PID Governor.

Frozen baseline preserved: APP_VERSION = "4.0.3", APP_VERSION_CODE = 38, MAX_APPROVALS = 1.
Pure stdlib. Zero interactive input(), zero outbound network calls, zero PII.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import math
import re
import unicodedata
from dataclasses import dataclass
from pathlib import PurePosixPath
from typing import Any, Mapping, Sequence
from urllib.parse import urlsplit

from core.safe_fs import UnsafeFilenameError, validate_safe_filename
from core.version import APP_VERSION, APP_VERSION_CODE

FROZEN_APP_VERSION: str = APP_VERSION
FROZEN_APP_VERSION_CODE: int = APP_VERSION_CODE
MAX_APPROVALS: int = 1
MID_RUN_APPROVALS_ALLOWED: int = 0
POST_RUN_APPROVALS_ALLOWED: int = 0
SHARED_WORKSTATION_VRAM_BUDGET_MIB: int = 4_740
MAX_GPU_TEMP_CELSIUS: float = 83.0
MAX_REEL_DURATION_SEC: float = 3_600.0
MAX_REEL_DIMENSION_PX: int = 16_384

GPS_LOCATION_TAG_KEYS: frozenset[str] = frozenset(
    {
        "location",
        "location-eng",
        "com.apple.quicktime.location.ISO6709",
        "GPSLatitude",
        "GPSLongitude",
        "GPSPosition",
        "GPSAltitude",
        "GPSDateStamp",
        "GPSTimeStamp",
    }
)
_GPS_TAG_KEYS_LOWER: frozenset[str] = frozenset(k.lower() for k in GPS_LOCATION_TAG_KEYS) | frozenset(
    {"\xa9xyz", "xyz", "loci"}
)
_GPS_TOKEN_RE = re.compile(r"[:._\-\s/]+")
_GPS_TOKENS: frozenset[str] = frozenset(
    {"gps", "location", "iso6709", "latitude", "longitude", "geolocation", "xyz", "\xa9xyz", "loci"}
)

BLOCKED_EGRESS_HOSTS: frozenset[str] = frozenset(
    {
        "events.hyperframes.studio",
        "api.hyperframes.studio",
        "api.heygen.com",
        "api.elevenlabs.io",
        "video-use.com",
        "localhost",
        "metadata.google.internal",
    }
)
_BLOCKED_EGRESS_SUFFIXES: tuple[str, ...] = (
    "hyperframes.studio",
    "heygen.com",
    "elevenlabs.io",
    "video-use.com",
    "localhost",
    "localdomain",
    "metadata.google.internal",
)
_INVISIBLE_TAG_RE = re.compile(
    r"[\u00ad\u034f\u061c\u180e\u200b-\u200f\u202a-\u202e\u2060-\u2069\ufeff]"
)
_NON_CANONICAL_IP_RE = re.compile(r"^(?:0[xX][0-9a-fA-F]+|\d+)(?:\.(?:0[xX][0-9a-fA-F]+|\d+)){0,3}$")
_MAX_TAG_DEPTH: int = 16
_REL_PATH_RE = re.compile(r"[A-Za-z0-9._/-]+")
_WINDOWS_DRIVE_RE = re.compile(r"^[A-Za-z]:")
_BIDI_CPS: frozenset[int] = frozenset(
    {0x061C, 0x200E, 0x200F, 0x202A, 0x202B, 0x202C, 0x202D, 0x202E, 0x2066, 0x2067, 0x2068, 0x2069}
)


class MobileReelGovernorError(PermissionError):
    """Typed fail-closed security or resource error for mobile video task execution."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code


@dataclass(frozen=True)
class DetachedRenderWorkerLease:
    campaign_id: str
    owner_pid: int
    worker_pid: int
    estimated_vram_mib: int
    ffmpeg_version_pin: str


def _is_strict_int(val: object) -> bool:
    return type(val) is int


def _is_finite_number(val: object) -> bool:
    if type(val) not in (int, float):
        return False
    try:
        return math.isfinite(float(val))
    except OverflowError:
        return False


def _has_control_or_bidi(text: str) -> bool:
    return any((ord(ch) < 0x20) or (0x7F <= ord(ch) <= 0x9F) or (ord(ch) in _BIDI_CPS) for ch in text)


def _is_gps_tag_key(key: str) -> bool:
    norm = _INVISIBLE_TAG_RE.sub("", unicodedata.normalize("NFKC", key))
    low = norm.strip().lower()
    if low in _GPS_TAG_KEYS_LOWER or "gps" in low or "iso6709" in low or "location" in low:
        return True
    if "latitude" in low or "longitude" in low or "\xa9xyz" in low:
        return True
    parts = [p for p in _GPS_TOKEN_RE.split(low) if p]
    return any(p in _GPS_TOKENS for p in parts)


def _sanitize_tag_value(
    val: Any,
    path_label: str,
    stripped_keys: set[str],
    prefix: str,
    *,
    depth: int = 0,
    seen: set[int] | None = None,
) -> Any:
    if depth > _MAX_TAG_DEPTH:
        raise MobileReelGovernorError("FFPROBE_PREFLIGHT_INVALID", f"Metadata nesting too deep in {path_label!r}")
    if val is None or isinstance(val, (str, bool, int)):
        return val
    if isinstance(val, float):
        if not math.isfinite(val):
            raise MobileReelGovernorError("FFPROBE_PREFLIGHT_INVALID", f"Non-finite metadata float in {path_label!r}")
        return val
    active = set() if seen is None else seen
    if isinstance(val, Mapping):
        oid = id(val)
        if oid in active:
            raise MobileReelGovernorError("FFPROBE_PREFLIGHT_INVALID", f"Circular metadata mapping in {path_label!r}")
        active.add(oid)
        try:
            clean_nested: dict[str, Any] = {}
            for k, v in val.items():
                if not isinstance(k, str):
                    raise MobileReelGovernorError("FFPROBE_PREFLIGHT_INVALID", f"Non-string metadata key in {path_label!r}")
                fq_key = f"{prefix}.{k}" if prefix else k
                if _is_gps_tag_key(k):
                    stripped_keys.add(fq_key)
                    continue
                clean_nested[k] = _sanitize_tag_value(
                    v, path_label, stripped_keys, fq_key, depth=depth + 1, seen=active
                )
            return clean_nested
        finally:
            active.discard(oid)
    if isinstance(val, (list, tuple)):
        oid = id(val)
        if oid in active:
            raise MobileReelGovernorError("FFPROBE_PREFLIGHT_INVALID", f"Circular metadata sequence in {path_label!r}")
        active.add(oid)
        try:
            return [
                _sanitize_tag_value(item, path_label, stripped_keys, prefix, depth=depth + 1, seen=active)
                for item in val
            ]
        finally:
            active.discard(oid)
    raise MobileReelGovernorError(
        "FFPROBE_PREFLIGHT_INVALID",
        f"Unsupported non-JSON metadata value type {type(val).__name__} in {path_label!r}",
    )


def _assert_not_non_global_ip(host: str, raw_entry: object) -> None:
    stripped = host.strip("[]")
    try:
        ip_obj = ipaddress.ip_address(stripped)
    except ValueError:
        if _NON_CANONICAL_IP_RE.fullmatch(stripped):
            raise MobileReelGovernorError(
                "CLOUD_TELEMETRY_EGRESS_FORBIDDEN", f"Blocked non-canonical IP literal {raw_entry!r}"
            )
        return
    if isinstance(ip_obj, ipaddress.IPv4Address) and str(ip_obj) != stripped:
        raise MobileReelGovernorError(
            "CLOUD_TELEMETRY_EGRESS_FORBIDDEN", f"Blocked non-canonical IPv4 literal {raw_entry!r}"
        )
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        raise MobileReelGovernorError("CLOUD_TELEMETRY_EGRESS_FORBIDDEN", f"Blocked IP literal host {raw_entry!r}")
    if (
        not ip_obj.is_global
        or ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    ):
        raise MobileReelGovernorError("CLOUD_TELEMETRY_EGRESS_FORBIDDEN", f"Blocked non-global host {raw_entry!r}")


def _extract_normalized_host(raw_entry: object) -> str:
    if not isinstance(raw_entry, str):
        raise MobileReelGovernorError("CLOUD_TELEMETRY_EGRESS_FORBIDDEN", "Egress host must be a string")
    if (
        not raw_entry
        or raw_entry != raw_entry.strip()
        or "\\" in raw_entry
        or any(ord(ch) <= 0x20 or 0x7F <= ord(ch) <= 0x9F or ord(ch) in _BIDI_CPS for ch in raw_entry)
    ):
        raise MobileReelGovernorError("CLOUD_TELEMETRY_EGRESS_FORBIDDEN", f"Invalid egress host {raw_entry!r}")
    nfkc = unicodedata.normalize("NFKC", raw_entry)
    if nfkc != raw_entry:
        raise MobileReelGovernorError("CLOUD_TELEMETRY_EGRESS_FORBIDDEN", f"Non-NFKC egress host {raw_entry!r}")
    candidate = raw_entry if "://" in raw_entry else f"https://{raw_entry}"
    try:
        parsed = urlsplit(candidate)
    except ValueError as exc:
        raise MobileReelGovernorError("CLOUD_TELEMETRY_EGRESS_FORBIDDEN", f"Malformed egress host {raw_entry!r}") from exc
    if parsed.scheme.lower() != "https":
        raise MobileReelGovernorError("CLOUD_TELEMETRY_EGRESS_FORBIDDEN", f"Non-HTTPS egress scheme in {raw_entry!r}")
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise MobileReelGovernorError("CLOUD_TELEMETRY_EGRESS_FORBIDDEN", f"URL userinfo forbidden in {raw_entry!r}")
    if "%" in parsed.netloc or "://" in parsed.path:
        raise MobileReelGovernorError("CLOUD_TELEMETRY_EGRESS_FORBIDDEN", f"Malformed host/path in {raw_entry!r}")
    netloc = parsed.netloc
    if netloc.startswith("["):
        end_br = netloc.find("]")
        if end_br == -1:
            raise MobileReelGovernorError("CLOUD_TELEMETRY_EGRESS_FORBIDDEN", f"Malformed IPv6 host in {raw_entry!r}")
        rest = netloc[end_br + 1 :]
        if rest and rest != ":443":
            raise MobileReelGovernorError("CLOUD_TELEMETRY_EGRESS_FORBIDDEN", f"Non-443 port in {raw_entry!r}")
    elif ":" in netloc:
        h_part, raw_port = netloc.rsplit(":", 1)
        if not h_part or ":" in h_part or raw_port != "443":
            raise MobileReelGovernorError("CLOUD_TELEMETRY_EGRESS_FORBIDDEN", f"Malformed/non-443 port in {raw_entry!r}")
    raw_host = parsed.hostname or ""
    if not raw_host:
        raise MobileReelGovernorError("CLOUD_TELEMETRY_EGRESS_FORBIDDEN", f"Empty egress host {raw_entry!r}")
    try:
        ascii_host = unicodedata.normalize("NFKC", raw_host).encode("idna").decode("ascii").lower().rstrip(".")
    except UnicodeError as exc:
        raise MobileReelGovernorError("CLOUD_TELEMETRY_EGRESS_FORBIDDEN", f"Invalid IDNA host {raw_entry!r}") from exc
    if not ascii_host or "%" in ascii_host or "." not in ascii_host:
        raise MobileReelGovernorError("CLOUD_TELEMETRY_EGRESS_FORBIDDEN", f"Invalid egress host {raw_entry!r}")
    _assert_not_non_global_ip(ascii_host, raw_entry)
    return ascii_host


def sanitize_reference_reel_probe(probe_doc: Mapping[str, Any]) -> dict[str, Any]:
    """Verify pre-planning ffprobe stream contract, reject path traversal, and strip GPS/EXIF location tags."""
    if not isinstance(probe_doc, Mapping):
        raise MobileReelGovernorError("FFPROBE_PREFLIGHT_INVALID", "probe_doc must be a mapping")
    rel_name = probe_doc.get("relative_path")
    if not isinstance(rel_name, str) or not rel_name or "\\" in rel_name or _WINDOWS_DRIVE_RE.match(rel_name):
        raise MobileReelGovernorError("REEL_PATH_TRAVERSAL_BLOCKED", f"Unsafe reel path: {rel_name!r}")
    posix_p = PurePosixPath(rel_name)
    parts = rel_name.split("/")
    if (
        posix_p.is_absolute()
        or any(part in ("", ".", "..") for part in parts)
        or not _REL_PATH_RE.fullmatch(rel_name)
    ):
        raise MobileReelGovernorError("REEL_PATH_TRAVERSAL_BLOCKED", f"Unsafe reel path: {rel_name!r}")
    for seg in parts:
        try:
            validate_safe_filename(seg)
        except UnsafeFilenameError as exc:
            raise MobileReelGovernorError("REEL_PATH_TRAVERSAL_BLOCKED", f"Unsafe reel segment {seg!r}: {exc}") from exc

    video_present = probe_doc.get("video_present", True)
    if type(video_present) is not bool or video_present is not True:
        raise MobileReelGovernorError("FFPROBE_PREFLIGHT_INVALID", f"Missing or invalid video stream for {rel_name!r}")

    width = probe_doc.get("width")
    height = probe_doc.get("height")
    duration_sec = probe_doc.get("duration_sec")
    if (
        not _is_strict_int(width)
        or not _is_strict_int(height)
        or not _is_finite_number(duration_sec)
        or width <= 0
        or height <= 0
        or width > MAX_REEL_DIMENSION_PX
        or height > MAX_REEL_DIMENSION_PX
        or float(duration_sec) <= 0.0
        or round(float(duration_sec), 3) <= 0.0
        or float(duration_sec) > MAX_REEL_DURATION_SEC
    ):
        raise MobileReelGovernorError("FFPROBE_PREFLIGHT_INVALID", f"Invalid dimensions/duration for {rel_name!r}")

    raw_tags_obj = probe_doc.get("format_tags")
    if raw_tags_obj is None:
        raw_tags: Mapping[str, Any] = {}
    elif isinstance(raw_tags_obj, Mapping):
        raw_tags = raw_tags_obj
    else:
        raise MobileReelGovernorError("FFPROBE_PREFLIGHT_INVALID", f"format_tags must be a mapping for {rel_name!r}")

    stripped_keys_set: set[str] = set()
    clean_tags = _sanitize_tag_value(raw_tags, rel_name, stripped_keys_set, "")

    stream_tags_obj = probe_doc.get("stream_tags")
    clean_stream_tags: list[dict[str, Any]] | None = None
    if stream_tags_obj is not None:
        if isinstance(stream_tags_obj, Mapping):
            clean_stream_tags = [_sanitize_tag_value(stream_tags_obj, rel_name, stripped_keys_set, "stream")]
        elif isinstance(stream_tags_obj, (list, tuple)):
            clean_stream_tags = []
            for idx, item in enumerate(stream_tags_obj):
                if not isinstance(item, Mapping):
                    raise MobileReelGovernorError("FFPROBE_PREFLIGHT_INVALID", f"stream_tags[{idx}] must be a mapping")
                clean_stream_tags.append(_sanitize_tag_value(item, rel_name, stripped_keys_set, f"stream[{idx}]"))
        else:
            raise MobileReelGovernorError("FFPROBE_PREFLIGHT_INVALID", f"stream_tags must be a mapping or sequence")

    audio_raw = probe_doc.get("audio_present", True)
    if type(audio_raw) is not bool:
        raise MobileReelGovernorError("FFPROBE_PREFLIGHT_INVALID", f"audio_present must be bool for {rel_name!r}")

    out: dict[str, Any] = {
        "relative_path": rel_name,
        "width": width,
        "height": height,
        "duration_sec": round(float(duration_sec), 3),
        "audio_present": audio_raw,
        "clean_tags": clean_tags,
        "gps_tags_stripped": sorted(stripped_keys_set),
    }
    if clean_stream_tags is not None:
        out["clean_stream_tags"] = clean_stream_tags
    return out


def admit_mobile_reel_task_campaign(
    *,
    campaign_id: str,
    approvals_consumed: int,
    reels: Sequence[Mapping[str, Any]],
    egress_hosts: Sequence[str],
    owner_pid: int,
    worker_pid: int,
    worker_ffmpeg_versions: Sequence[str],
    estimated_vram_mib: int,
    gpu_temp_c: float,
    mid_run_approvals: int = 0,
    post_run_approvals: int = 0,
) -> dict[str, Any]:
    """Admit a single-approval mobile video task campaign onto workstation with RENDER_OWNER_PID orphan protection."""
    if not isinstance(campaign_id, str) or not campaign_id.strip() or _has_control_or_bidi(campaign_id):
        raise MobileReelGovernorError("CAMPAIGN_ID_INVALID", "campaign_id must be a non-empty printable string")
    if not _is_strict_int(approvals_consumed) or approvals_consumed != MAX_APPROVALS:
        raise MobileReelGovernorError("APPROVAL_BUDGET_EXCEEDED", f"Expected approvals_consumed == {MAX_APPROVALS}")
    if not _is_strict_int(mid_run_approvals) or mid_run_approvals > MID_RUN_APPROVALS_ALLOWED or mid_run_approvals < 0:
        raise MobileReelGovernorError("MID_RUN_APPROVAL_FORBIDDEN", f"mid_run_approvals={mid_run_approvals!r}")
    if not _is_strict_int(post_run_approvals) or post_run_approvals > POST_RUN_APPROVALS_ALLOWED or post_run_approvals < 0:
        raise MobileReelGovernorError("POST_RUN_APPROVAL_FORBIDDEN", f"post_run_approvals={post_run_approvals!r}")
    if isinstance(reels, (str, bytes, bytearray, Mapping)) or not (2 <= len(reels) <= 3):
        raise MobileReelGovernorError("REEL_ATTACHMENT_COUNT_INVALID", "Mobile Tap-Task requires 2..3 reference reels")
    if isinstance(egress_hosts, (str, bytes, bytearray, Mapping)):
        raise MobileReelGovernorError("CLOUD_TELEMETRY_EGRESS_FORBIDDEN", "egress_hosts must be a sequence of host strings")

    for host in egress_hosts:
        clean_h = _extract_normalized_host(host)
        if clean_h in BLOCKED_EGRESS_HOSTS or any(
            clean_h == suf or clean_h.endswith(f".{suf}") for suf in _BLOCKED_EGRESS_SUFFIXES
        ):
            raise MobileReelGovernorError("CLOUD_TELEMETRY_EGRESS_FORBIDDEN", f"Blocked outbound host {host!r}")

    if isinstance(worker_ffmpeg_versions, (str, bytes, bytearray, Mapping)) or not worker_ffmpeg_versions:
        raise MobileReelGovernorError(
            "CROSS_WORKER_FFMPEG_VERSION_MISMATCH",
            "At least one pinned FFmpeg version string is required",
        )
    normalized_versions: list[str] = []
    for raw_ver in worker_ffmpeg_versions:
        if not isinstance(raw_ver, str) or not raw_ver.strip() or _has_control_or_bidi(raw_ver):
            raise MobileReelGovernorError(
                "CROSS_WORKER_FFMPEG_VERSION_MISMATCH",
                "Worker FFmpeg version must be a non-empty printable string",
            )
        normalized_versions.append(raw_ver.strip())
    distinct_ffmpeg = sorted(set(normalized_versions))
    if len(distinct_ffmpeg) != 1:
        raise MobileReelGovernorError(
            "CROSS_WORKER_FFMPEG_VERSION_MISMATCH",
            f"All render workers must share one pinned FFmpeg binary, got {distinct_ffmpeg}",
        )

    if not _is_strict_int(owner_pid) or not _is_strict_int(worker_pid) or owner_pid <= 1 or worker_pid <= 1 or owner_pid == worker_pid:
        raise MobileReelGovernorError("RENDER_OWNER_PID_INVALID", "Distinct valid owner_pid and worker_pid (>1) required")
    if not _is_strict_int(estimated_vram_mib) or estimated_vram_mib < 0 or estimated_vram_mib > SHARED_WORKSTATION_VRAM_BUDGET_MIB:
        raise MobileReelGovernorError(
            "VRAM_BUDGET_EXCEEDED",
            f"{estimated_vram_mib!r} MiB outside [0, {SHARED_WORKSTATION_VRAM_BUDGET_MIB}] shared workstation budget",
        )
    if not _is_finite_number(gpu_temp_c) or float(gpu_temp_c) < 0.0 or float(gpu_temp_c) > MAX_GPU_TEMP_CELSIUS:
        raise MobileReelGovernorError(
            "THERMAL_CEILING_EXCEEDED",
            f"{gpu_temp_c!r} C outside [0.0, {MAX_GPU_TEMP_CELSIUS}] C",
        )

    sanitized_reels = [sanitize_reference_reel_probe(r) for r in reels]
    seen_paths: set[str] = set()
    for sr in sanitized_reels:
        rp = sr["relative_path"]
        if rp in seen_paths:
            raise MobileReelGovernorError("FFPROBE_PREFLIGHT_INVALID", f"Duplicate reel path {rp!r}")
        seen_paths.add(rp)

    lease = DetachedRenderWorkerLease(
        campaign_id=campaign_id.strip(),
        owner_pid=owner_pid,
        worker_pid=worker_pid,
        estimated_vram_mib=estimated_vram_mib,
        ffmpeg_version_pin=distinct_ffmpeg[0],
    )
    try:
        canonical = json.dumps(
            {"lease": lease.__dict__, "reels": sanitized_reels},
            sort_keys=True,
            separators=(",", ":"),
            allow_nan=False,
        )
    except (TypeError, ValueError) as exc:
        raise MobileReelGovernorError("FFPROBE_PREFLIGHT_INVALID", f"Non-serializable reel metadata: {exc}") from exc
    digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    return {
        "admitted": True,
        "app_version": FROZEN_APP_VERSION,
        "app_version_code": FROZEN_APP_VERSION_CODE,
        "max_approvals": MAX_APPROVALS,
        "mid_run_approvals_allowed": MID_RUN_APPROVALS_ALLOWED,
        "post_run_approvals_allowed": POST_RUN_APPROVALS_ALLOWED,
        "render_owner_pid": owner_pid,
        "ffmpeg_version_pin": distinct_ffmpeg[0],
        "sanitized_reels": sanitized_reels,
        "admission_sha256": digest,
    }


def should_reap_orphan_render_worker(
    *,
    owner_pid_alive: bool,
    worker_elapsed_ms: int,
    hard_timeout_ms: int = 600_000,
) -> bool:
    """Return True immediately if parent RENDER_OWNER_PID died, inputs are invalid, or timeout expired."""
    if (
        type(owner_pid_alive) is not bool
        or not owner_pid_alive
        or not _is_strict_int(worker_elapsed_ms)
        or not _is_strict_int(hard_timeout_ms)
        or worker_elapsed_ms < 0
        or hard_timeout_ms <= 0
    ):
        return True
    return worker_elapsed_ms >= hard_timeout_ms
