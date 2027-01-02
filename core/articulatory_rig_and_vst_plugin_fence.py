#!/usr/bin/env python3
"""Clean-room ChaosControl v4.0.3 fence for articulatory rigs, VST plugins & telemetry IPC."""

from __future__ import annotations

import errno
import ipaddress
import math
import os
import re
import stat
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

try:
    from core.version import APP_VERSION, APP_VERSION_CODE
except ImportError:
    APP_VERSION = "4.0.3"
    APP_VERSION_CODE = 38

MAX_APPROVALS = 1
MAX_TELE_BYTES = 16 * 1024 * 1024
MAX_VRAM_MIB = 4740
MAX_GPU_TEMP_C = 90.0
MAX_CPU_TEMP_C = 95.0

_PIPE_TO_SHELL_RE = re.compile(
    r"(?:"
    r"\b(?:curl|wget)\b[^|;\n]*\|\s*(?:sudo\s+|env\s+|/usr/bin/env\s+)?(?:/[^\s]+/)?(?:ba|z|da|k)?sh\b"
    r"|\b(?:ba|z|da|k)?sh\b[^;\n]*(?:<\(\s*(?:curl|wget)\b|-c\s+[\"']?\$\(\s*(?:curl|wget)\b)"
    r"|\b(?:irm|iwr|invoke-restmethod|invoke-webrequest)\b[^|;\n]*\|\s*(?:iex|invoke-expression)\b"
    r"|\b(?:iex|invoke-expression)\s*\(\s*(?:irm|iwr|invoke-restmethod|invoke-webrequest)\b"
    r")",
    re.IGNORECASE,
)
_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_NONBLOCK = getattr(os, "O_NONBLOCK", 0)
_FILE_ATTRIBUTE_REPARSE_POINT = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)


def check_plugin_and_installer_fence(
    *,
    command_line: str = "",
    uses_vst3_sys_gpl3: bool = False,
    poll_url: str = "http://127.0.0.1:8787/poll",
    voice_p_cloud_egress: bool = False,
    approvals_requested: int = 1,
    vram_mib: int = 3800,
    gpu_temp_c: float = 72.0,
    cpu_temp_c: float = 76.0,
) -> dict[str, Any]:
    reasons: list[str] = []
    if _PIPE_TO_SHELL_RE.search(str(command_line or "")):
        reasons.append("pipe_to_shell_installer_blocked")
    if uses_vst3_sys_gpl3:
        reasons.append("vst3_sys_gpl3_blocked")
    if not _is_loopback_url(poll_url):
        reasons.append(f"non_loopback_poll_url:{poll_url}")
    if voice_p_cloud_egress:
        reasons.append("voice_p_cloud_egress_blocked")
    if (
        isinstance(approvals_requested, bool)
        or not isinstance(approvals_requested, int)
        or approvals_requested < 1
        or approvals_requested > MAX_APPROVALS
    ):
        reasons.append(f"max_approvals_exceeded:{approvals_requested}>{MAX_APPROVALS}")
    if (
        isinstance(vram_mib, bool)
        or not isinstance(vram_mib, (int, float))
        or not math.isfinite(vram_mib)
        or vram_mib < 0
        or vram_mib > MAX_VRAM_MIB
    ):
        reasons.append(f"vram_ceiling_exceeded:{vram_mib}>{MAX_VRAM_MIB}")
    if (
        isinstance(gpu_temp_c, bool)
        or not isinstance(gpu_temp_c, (int, float))
        or not math.isfinite(gpu_temp_c)
        or gpu_temp_c < 0
        or gpu_temp_c > MAX_GPU_TEMP_C
    ):
        reasons.append(f"gpu_thermal_ceiling_exceeded:{gpu_temp_c}")
    if (
        isinstance(cpu_temp_c, bool)
        or not isinstance(cpu_temp_c, (int, float))
        or not math.isfinite(cpu_temp_c)
        or cpu_temp_c < 0
        or cpu_temp_c > MAX_CPU_TEMP_C
    ):
        reasons.append(f"cpu_thermal_ceiling_exceeded:{cpu_temp_c}")
    return {
        "app_version": APP_VERSION,
        "app_version_code": APP_VERSION_CODE,
        "allowed": not reasons,
        "reasons": reasons,
    }


def _is_loopback_url(url: str) -> bool:
    if not isinstance(url, str):
        return False
    parsed = urlparse(url.strip())
    if parsed.scheme.lower() not in ("http", "https", "ws", "wss"):
        return False
    host = (parsed.hostname or "").lower()
    if not host:
        return False
    if host == "localhost":
        return True
    try:
        ip = ipaddress.ip_address(host)
        ip = getattr(ip, "ipv4_mapped", None) or ip
        return ip.is_loopback
    except ValueError:
        return False


def validate_tele_track_file(path: str | Path) -> dict[str, Any]:
    """Validate O_NOFOLLOW regular-file --tele track <= 16 MiB (POSIX + Windows reparse-safe)."""
    p = Path(path)
    if os.name == "posix" and _O_NOFOLLOW:
        flags = os.O_RDONLY | _O_NOFOLLOW | _O_NONBLOCK
        fd = os.open(os.fspath(p), flags)
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise ValueError("tele track must be a regular file")
            if st.st_size < 0 or st.st_size > MAX_TELE_BYTES:
                raise ValueError(f"tele track exceeds {MAX_TELE_BYTES} bytes")
            return {"ok": True, "size_bytes": st.st_size}
        finally:
            os.close(fd)

    st = os.lstat(p)
    is_reparse = bool(getattr(st, "st_file_attributes", 0) & _FILE_ATTRIBUTE_REPARSE_POINT)
    if stat.S_ISLNK(st.st_mode) or is_reparse:
        raise OSError(errno.ELOOP, "tele track symlink rejected", os.fspath(p))
    if not stat.S_ISREG(st.st_mode):
        raise ValueError("tele track must be a regular file")
    if st.st_size < 0 or st.st_size > MAX_TELE_BYTES:
        raise ValueError(f"tele track exceeds {MAX_TELE_BYTES} bytes")
    return {"ok": True, "size_bytes": st.st_size}
