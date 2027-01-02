#!/usr/bin/env python3
"""ChaosControl Ed25519 SPKI Binary Fence, Hybrid Vulkan dGPU Router & MAX_APPROVALS=1 Guard."""

from __future__ import annotations

import ctypes
import errno
import hashlib
import hmac
import os
import pathlib
import re
import stat
from typing import Mapping

PINNED_ANOMALY_ED25519_SPKI_B64 = "MCowBQYDK2VwAyEADoTMBoPWXhP5a4iUct2A9AMmT5CtHwMiD+sE/iui2Wg="
MAX_BINARY_BYTES = 512 * 1024 * 1024
MAX_LOCAL_DGPU_VRAM_MIB = 4740
MAX_APPROVALS = 1

_PIPE_TO_SH_RE = re.compile(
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
_CHUNK_BYTES = 1024 * 1024


def _effective_uid() -> int:
    if hasattr(os, "geteuid"):
        return int(os.geteuid())
    if os.name == "nt":
        try:
            is_admin = bool(ctypes.windll.shell32.IsUserAnAdmin())  # type: ignore[attr-defined]
            return 0 if is_admin else 1000
        except Exception:
            return 0
    return 0


def assert_no_tofu_shell_pipe(command_text: str) -> None:
    if _PIPE_TO_SH_RE.search(command_text):
        raise PermissionError("TOFU_REMOTE_SHELL_PIPE_FORBIDDEN")


def _hash_regular_file_nofollow(artifact_path: pathlib.Path) -> tuple[int, str]:
    """Read and SHA-256 hash a regular file without TOCTOU symlink traversal."""
    hasher = hashlib.sha256()
    if os.name == "posix" and _O_NOFOLLOW:
        flags = os.O_RDONLY | _O_NOFOLLOW | _O_NONBLOCK
        try:
            fd = os.open(os.fspath(artifact_path), flags)
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                raise PermissionError("NON_REGULAR_OR_SYMLINK_ARTIFACT_FORBIDDEN") from exc
            raise
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise PermissionError("NON_REGULAR_OR_SYMLINK_ARTIFACT_FORBIDDEN")
            if st.st_mode & 0o002:
                raise PermissionError("WORLD_WRITABLE_ARTIFACT_FORBIDDEN")
            if st.st_size <= 0 or st.st_size > MAX_BINARY_BYTES:
                raise ValueError("ARTIFACT_BYTE_CAP_EXCEEDED")
            total = 0
            while True:
                chunk = os.read(fd, _CHUNK_BYTES)
                if not chunk:
                    break
                total += len(chunk)
                if total > MAX_BINARY_BYTES:
                    raise ValueError("ARTIFACT_BYTE_CAP_EXCEEDED")
                hasher.update(chunk)
            if total <= 0:
                raise ValueError("ARTIFACT_BYTE_CAP_EXCEEDED")
            return total, hasher.hexdigest()
        finally:
            os.close(fd)

    st = os.lstat(artifact_path)
    is_reparse = bool(getattr(st, "st_file_attributes", 0) & _FILE_ATTRIBUTE_REPARSE_POINT)
    if stat.S_ISLNK(st.st_mode) or is_reparse or not stat.S_ISREG(st.st_mode):
        raise PermissionError("NON_REGULAR_OR_SYMLINK_ARTIFACT_FORBIDDEN")
    if os.name == "posix" and (st.st_mode & 0o002):
        raise PermissionError("WORLD_WRITABLE_ARTIFACT_FORBIDDEN")
    if st.st_size <= 0 or st.st_size > MAX_BINARY_BYTES:
        raise ValueError("ARTIFACT_BYTE_CAP_EXCEEDED")
    total = 0
    with artifact_path.open("rb") as fh:
        while True:
            chunk = fh.read(_CHUNK_BYTES)
            if not chunk:
                break
            total += len(chunk)
            if total > MAX_BINARY_BYTES:
                raise ValueError("ARTIFACT_BYTE_CAP_EXCEEDED")
            hasher.update(chunk)
    if total <= 0:
        raise ValueError("ARTIFACT_BYTE_CAP_EXCEEDED")
    return total, hasher.hexdigest()


def verify_pinned_cli_artifact(
    artifact_path: pathlib.Path,
    *,
    expected_sha256: str,
    provided_spki_b64: str,
    euid: int | None = None,
) -> dict[str, object]:
    uid = _effective_uid() if euid is None else euid
    if uid == 0:
        raise PermissionError("ROOT_INSTALL_FORBIDDEN")
    if not hmac.compare_digest(
        provided_spki_b64.strip().encode("utf-8"),
        PINNED_ANOMALY_ED25519_SPKI_B64.encode("utf-8"),
    ):
        raise PermissionError("SPKI_PIN_MISMATCH")

    total_bytes, digest = _hash_regular_file_nofollow(pathlib.Path(artifact_path))
    expected_norm = expected_sha256.strip().lower()
    if not expected_norm or not hmac.compare_digest(digest.encode("utf-8"), expected_norm.encode("utf-8")):
        raise PermissionError("ARTIFACT_SHA256_MISMATCH")
    return {"ok": True, "bytes": total_bytes, "sha256": digest}


def select_safe_trace_environment(
    *,
    has_nvidia_dgpu: bool,
    has_integrated_igpu: bool,
    moving_instances: bool,
    video_frame_count: int,
    denoise_mode: str,
    projected_vram_mib: int,
    approvals_requested: int = 1,
) -> Mapping[str, str]:
    if (
        isinstance(approvals_requested, bool)
        or not isinstance(approvals_requested, int)
        or approvals_requested < 1
        or approvals_requested > MAX_APPROVALS
    ):
        raise PermissionError("APPROVAL_BUDGET_EXCEEDED")
    if (
        isinstance(projected_vram_mib, bool)
        or not isinstance(projected_vram_mib, int)
        or projected_vram_mib < 0
    ):
        raise ValueError("VRAM_ESTIMATE_INVALID")
    if (
        isinstance(video_frame_count, bool)
        or not isinstance(video_frame_count, int)
        or video_frame_count < 0
    ):
        raise ValueError("VIDEO_FRAME_COUNT_INVALID")
    if projected_vram_mib > MAX_LOCAL_DGPU_VRAM_MIB:
        raise MemoryError("VRAM_CAP_EXCEEDED")
    if denoise_mode.lower() == "oidn" and video_frame_count > 1:
        raise MemoryError("OIDN_MULTI_FRAME_LEAK_GUARD_1342")
    env: dict[str, str] = {"BLOODSHOT_DENOISE": "off" if video_frame_count > 1 else denoise_mode.lower()}
    if moving_instances or not has_nvidia_dgpu:
        env["BLOODSHOT_TRACE"] = "cpu"
    else:
        env["BLOODSHOT_TRACE"] = "vulkan"
        if has_integrated_igpu:
            env["VK_LOADER_DRIVERS_SELECT"] = "*nvidia*"
    return env
