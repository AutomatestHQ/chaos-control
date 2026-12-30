#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""ChaosControl v4.1 Android ACTION_VIEW media-intent & PCVR GPU offload guard."""

from __future__ import annotations

import math
import urllib.parse

MAX_PEAK_VRAM_MIB = 4_740
MAX_APPROVALS = 1
SUPPORTED_VIDEO_EXTS: frozenset[str] = frozenset({
    ".mkv", ".mp4", ".webm", ".avi", ".mov", ".m4v", ".ts",
})
ALLOWED_URI_SCHEMES: frozenset[str] = frozenset({"content", "file", "http", "https"})


def validate_android_media_open_intent(
    uri: str,
    mime_type: str,
    *,
    file_size_bytes: int,
    grant_read_uri_permission: bool,
    approvals_requested: int = 1,
) -> dict[str, object]:
    """Validates zero-copy SAF / file ACTION_VIEW launch for Chaos VR without cache copying."""
    errors: list[str] = []
    if isinstance(approvals_requested, bool) or not isinstance(approvals_requested, int) or approvals_requested < 0 or approvals_requested > MAX_APPROVALS:
        errors.append("APPROVAL_BUDGET_EXCEEDED")
    parsed = urllib.parse.urlparse(uri.strip())
    scheme = parsed.scheme.casefold()
    if scheme not in ALLOWED_URI_SCHEMES:
        errors.append(f"unsupported_uri_scheme:{scheme or 'empty'}")
    path_lower = urllib.parse.unquote(parsed.path or "").casefold()
    ext_ok = any(path_lower.endswith(ext) for ext in SUPPORTED_VIDEO_EXTS)
    mime_lower = mime_type.strip().casefold()
    mime_ok = mime_lower.startswith("video/") or mime_lower in {
        "application/x-matroska",
        "application/octet-stream",
    }
    if not mime_ok:
        errors.append(f"unsupported_mime:{mime_lower}")
    if mime_lower == "application/octet-stream" and not ext_ok:
        errors.append("octet_stream_requires_supported_video_suffix")
    if scheme == "content" and grant_read_uri_permission is not True:
        errors.append("missing_flag_grant_read_uri_permission")
    valid_size = isinstance(file_size_bytes, int) and not isinstance(file_size_bytes, bool) and file_size_bytes > 0
    if not valid_size:
        errors.append("invalid_file_size")
    requires_64bit_fd = bool(valid_size and file_size_bytes >= (1 << 32))
    return {
        "ok": not errors,
        "errors": errors,
        "zero_copy_fd": scheme in {"content", "file"},
        "requires_64bit_lseek": requires_64bit_fd,
        "direct_cinema_mode": True,
    }


def evaluate_workstation_cinema_offload_budget(
    *,
    resident_vram_mib: int,
    depth_trt_fp16_mib: int = 310,
    ou_dibr_vsr_scratch_mib: int = 190,
    gpu_temp_c: float = 72.0,
    prefer_gpusched: bool = False,
) -> dict[str, object]:
    """Checks whether paired GPU workstation can stream 90Hz DA-V2-Small + FSR1 OU-3D safely."""
    errors: list[str] = []
    if (
        isinstance(resident_vram_mib, bool)
        or not isinstance(resident_vram_mib, int)
        or isinstance(depth_trt_fp16_mib, bool)
        or not isinstance(depth_trt_fp16_mib, int)
        or isinstance(ou_dibr_vsr_scratch_mib, bool)
        or not isinstance(ou_dibr_vsr_scratch_mib, int)
        or resident_vram_mib < 0
        or depth_trt_fp16_mib < 0
        or ou_dibr_vsr_scratch_mib < 0
    ):
        errors.append("invalid_vram_value")
        projected = -1
    else:
        projected = resident_vram_mib + depth_trt_fp16_mib + ou_dibr_vsr_scratch_mib
        if projected > MAX_PEAK_VRAM_MIB:
            errors.append(f"vram_ceiling_exceeded:{projected}>{MAX_PEAK_VRAM_MIB}")
    if prefer_gpusched:
        errors.append("prefer_gpusched_forbidden")
    if isinstance(gpu_temp_c, bool) or not math.isfinite(float(gpu_temp_c)) or float(gpu_temp_c) < 0.0:
        errors.append("invalid_thermal_value")
    elif float(gpu_temp_c) >= 90.0:
        errors.append(f"thermal_ceiling_exceeded:{float(gpu_temp_c):.1f}C")
    return {
        "ok": not errors,
        "errors": errors,
        "projected_vram_mib": projected,
        "execution_target": "workstation_pcvr_90hz" if not errors else "mobile_local_60hz_fallback",
    }
