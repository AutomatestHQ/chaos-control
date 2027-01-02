#!/usr/bin/env python3
"""Clean-room ChaosControl v4.0.3 fence for articulatory rigs, VST plugins & telemetry IPC."""

from __future__ import annotations

import errno
import ipaddress
import math
import os
import re
import stat
import sys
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
_O_DIRECTORY = getattr(os, "O_DIRECTORY", 0)
_FILE_ATTRIBUTE_REPARSE_POINT = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
_DARWIN_SYSTEM_SYMLINKS = frozenset({"/var", "/tmp", "/etc"})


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
    raw = url.strip()
    if not raw or any(ch.isspace() or ch in ("\x00", "\\") for ch in raw):
        return False
    try:
        parsed = urlparse(raw)
        host_raw = parsed.hostname
        _ = parsed.port
    except ValueError:
        return False
    if parsed.scheme.lower() not in ("http", "https", "ws", "wss"):
        return False
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        return False
    host = (host_raw or "").lower()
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


def _is_symlink_or_reparse_stat(st: os.stat_result) -> bool:
    is_reparse = bool(getattr(st, "st_file_attributes", 0) & _FILE_ATTRIBUTE_REPARSE_POINT)
    return stat.S_ISLNK(st.st_mode) or is_reparse


def _assert_no_intermediate_symlinks(abs_path: Path) -> None:
    parts = abs_path.parts
    if len(parts) <= 1:
        return
    cur = Path(parts[0])
    for seg in parts[1:]:
        cur = cur / seg
        if sys.platform == "darwin" and os.fspath(cur) in _DARWIN_SYSTEM_SYMLINKS:
            continue
        st = os.lstat(cur)
        if _is_symlink_or_reparse_stat(st):
            raise OSError(errno.ELOOP, "tele track symlink or junction rejected", os.fspath(cur))


def validate_tele_track_file(path: str | Path) -> dict[str, Any]:
    """Validate O_NOFOLLOW regular-file --tele track <= 16 MiB rejecting raw '..' and intermediate symlinks."""
    raw_path = os.fspath(path)
    if not raw_path or "\x00" in raw_path or ".." in re.split(r"[/\\]+", raw_path):
        raise ValueError("tele track path traversal segment '..' rejected")

    abs_p = Path(os.path.abspath(raw_path))
    _assert_no_intermediate_symlinks(abs_p)

    if os.name == "posix" and _O_NOFOLLOW and os.open in os.supports_dir_fd:
        parts = abs_p.parts
        if len(parts) < 2:
            raise ValueError("tele track must be a regular file")
        dir_fd: int | None = None
        leaf_fd: int | None = None
        try:
            dir_fd = os.open(parts[0], os.O_RDONLY | _O_DIRECTORY)
            cur = Path(parts[0])
            for seg in parts[1:-1]:
                cur = cur / seg
                seg_flags = os.O_RDONLY | _O_DIRECTORY
                if not (sys.platform == "darwin" and os.fspath(cur) in _DARWIN_SYSTEM_SYMLINKS):
                    seg_flags |= _O_NOFOLLOW
                next_fd = os.open(seg, seg_flags, dir_fd=dir_fd)
                os.close(dir_fd)
                dir_fd = next_fd
            leaf_fd = os.open(parts[-1], os.O_RDONLY | _O_NOFOLLOW | _O_NONBLOCK, dir_fd=dir_fd)
            st = os.fstat(leaf_fd)
            if not stat.S_ISREG(st.st_mode):
                raise ValueError("tele track must be a regular file")
            if st.st_size < 0 or st.st_size > MAX_TELE_BYTES:
                raise ValueError(f"tele track exceeds {MAX_TELE_BYTES} bytes")
            return {"ok": True, "size_bytes": st.st_size}
        finally:
            if leaf_fd is not None:
                os.close(leaf_fd)
            if dir_fd is not None:
                os.close(dir_fd)

    st = os.lstat(abs_p)
    if _is_symlink_or_reparse_stat(st):
        raise OSError(errno.ELOOP, "tele track symlink rejected", os.fspath(abs_p))
    if not stat.S_ISREG(st.st_mode):
        raise ValueError("tele track must be a regular file")
    if st.st_size < 0 or st.st_size > MAX_TELE_BYTES:
        raise ValueError(f"tele track exceeds {MAX_TELE_BYTES} bytes")
    return {"ok": True, "size_bytes": st.st_size}
