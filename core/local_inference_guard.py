"""Local-inference Seqlock advisory channel & launch guards (#NSP-CTL-E1).

Provides a non-blocking 0600 O_NOFOLLOW seqlock snapshot channel (<= 5 reads)
for workstation GPU VRAM (<= 4740 MiB), thermal (90C/95C), native MTP, warm
prefix-slot SHA-256, and compositor mode with zero HITL prompts, plus four
fail-closed launch/IPC guards reusing core.safe_fs and core.bind_guard.
"""
from __future__ import annotations

import errno
import json
import os
import stat
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

from core.bind_guard import is_wildcard_or_public
from core.safe_fs import atomic_write_regular_file

MAX_VRAM_MIB = 4740
THERMAL_WARN_C = 90
THERMAL_CRIT_C = 95
DEFAULT_MAX_SEQLOCK_LOADS = 5
_MAX_SNAPSHOT_BYTES = 16384
_FORBIDDEN_UNAUTH_DOOR_PORTS = frozenset({18092})
_NATIVE_MTP_FLAGS = ("--mtp", "--draft-mtp")
_EXTERNAL_DRAFT_FLAGS = ("--model-draft", "--draft-model", "--draft", "--spec-type")
_GPU_LAYER_FLAGS = ("--n-gpu-layers", "-ngl")
_VALID_MODES = frozenset({"native", "reflex", "managed"})

UNAUTHENTICATED_INFERENCE_DOOR_FORBIDDEN = "UNAUTHENTICATED_INFERENCE_DOOR_FORBIDDEN"
MISSING_GPU_OFFLOAD_CAP_FORBIDDEN = "MISSING_GPU_OFFLOAD_CAP_FORBIDDEN"
DOUBLE_SPECULATION_MTP_FORBIDDEN = "DOUBLE_SPECULATION_MTP_FORBIDDEN"
UNSAFE_SHM_CHANNEL_FORBIDDEN = "UNSAFE_SHM_CHANNEL_FORBIDDEN"

CompositorMode = Literal["native", "reflex", "managed"]


class LocalInferenceGuardError(PermissionError):
    """Fail-closed policy rejection with a stable machine-readable code."""

    def __init__(self, code: str, detail: str) -> None:
        super().__init__(f"{code}: {detail}")
        self.code = code
        self.detail = detail


@dataclass(frozen=True)
class CompositorSnapshot:
    seq: int
    vram_used_mib: int
    temp_c: int
    native_mtp: bool
    prefix_slot_sha256: str
    mode: CompositorMode

    def to_payload(self) -> dict[str, Any]:
        return {
            "seq": self.seq,
            "vram_used_mib": self.vram_used_mib,
            "temp_c": self.temp_c,
            "native_mtp": self.native_mtp,
            "prefix_slot_sha256": self.prefix_slot_sha256,
            "mode": self.mode,
        }


def check_shm_channel_safe(path: str | Path) -> Path:
    """Reject symlinks, non-owner UIDs, or permissions looser than 0600/0700."""
    target = Path(path)
    try:
        st = os.lstat(target)
    except FileNotFoundError:
        return target
    if stat.S_ISLNK(st.st_mode):
        raise LocalInferenceGuardError(UNSAFE_SHM_CHANNEL_FORBIDDEN, f"symlink rejected: {target.name}")
    if not (stat.S_ISREG(st.st_mode) or stat.S_ISDIR(st.st_mode)):
        raise LocalInferenceGuardError(UNSAFE_SHM_CHANNEL_FORBIDDEN, f"non-regular IPC node: {target.name}")
    if hasattr(os, "getuid") and st.st_uid != os.getuid():
        raise LocalInferenceGuardError(UNSAFE_SHM_CHANNEL_FORBIDDEN, f"owner UID mismatch: {target.name}")
    if os.name == "posix" and (stat.S_IMODE(st.st_mode) & 0o077):
        raise LocalInferenceGuardError(UNSAFE_SHM_CHANNEL_FORBIDDEN, f"mode looser than 0600/0700: {oct(st.st_mode)}")
    return target


def write_seqlock_snapshot(path: str | Path, snap: CompositorSnapshot) -> None:
    """Atomically publish an even-sequence advisory snapshot (0600 O_NOFOLLOW via core.safe_fs)."""
    if isinstance(snap.seq, bool) or not isinstance(snap.seq, int) or snap.seq < 0 or snap.seq % 2 != 0:
        raise ValueError("snapshot seq must be a non-negative even integer")
    if (
        isinstance(snap.vram_used_mib, bool)
        or not isinstance(snap.vram_used_mib, int)
        or snap.vram_used_mib < 0
        or snap.vram_used_mib > MAX_VRAM_MIB
    ):
        raise LocalInferenceGuardError(
            MISSING_GPU_OFFLOAD_CAP_FORBIDDEN,
            f"vram {snap.vram_used_mib!r} outside [0, {MAX_VRAM_MIB}]",
        )
    if isinstance(snap.temp_c, bool) or not isinstance(snap.temp_c, int):
        raise ValueError("snapshot temp_c must be an int")
    if snap.mode not in _VALID_MODES:
        raise ValueError(f"invalid compositor mode: {snap.mode!r}")
    target = check_shm_channel_safe(path)
    try:
        st = os.lstat(target)
    except FileNotFoundError:
        st = None
    if st is not None and stat.S_ISDIR(st.st_mode):
        raise LocalInferenceGuardError(UNSAFE_SHM_CHANNEL_FORBIDDEN, f"directory snapshot target: {target.name}")
    raw = json.dumps(snap.to_payload(), sort_keys=True, separators=(",", ":")).encode("utf-8")
    atomic_write_regular_file(target, raw, mode=0o600, parent_mode=0o700)


def _read_bounded_fd(fd: int, limit: int) -> bytes:
    chunks: list[bytes] = []
    total = 0
    while total <= limit:
        chunk = os.read(fd, min(4096, limit + 1 - total))
        if not chunk:
            break
        chunks.append(chunk)
        total += len(chunk)
    if total > limit:
        raise LocalInferenceGuardError(UNSAFE_SHM_CHANNEL_FORBIDDEN, "snapshot exceeds size cap")
    return b"".join(chunks)


def read_seqlock_snapshot(path: str | Path, *, max_loads: int = DEFAULT_MAX_SEQLOCK_LOADS) -> CompositorSnapshot | None:
    """Non-blocking seqlock reader capped at <= 5 loads (Seqlock.lean contract)."""
    if isinstance(max_loads, bool) or not isinstance(max_loads, int) or max_loads < 1:
        raise ValueError("max_loads must be a positive integer")
    target = check_shm_channel_safe(path)
    if not os.path.lexists(target):
        return None
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0)
    for _ in range(min(max_loads, DEFAULT_MAX_SEQLOCK_LOADS)):
        try:
            fd = os.open(target, flags)
        except FileNotFoundError:
            return None
        except OSError as exc:
            if exc.errno in (errno.ELOOP, getattr(errno, "EMLINK", -1), errno.EISDIR, errno.ENXIO):
                raise LocalInferenceGuardError(UNSAFE_SHM_CHANNEL_FORBIDDEN, f"unsafe open: {target.name}") from exc
            raise
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode) or st.st_size > _MAX_SNAPSHOT_BYTES:
                raise LocalInferenceGuardError(UNSAFE_SHM_CHANNEL_FORBIDDEN, "invalid snapshot file")
            if hasattr(os, "getuid") and st.st_uid != os.getuid():
                raise LocalInferenceGuardError(UNSAFE_SHM_CHANNEL_FORBIDDEN, "snapshot owner mismatch")
            if os.name == "posix" and (stat.S_IMODE(st.st_mode) & 0o077):
                raise LocalInferenceGuardError(UNSAFE_SHM_CHANNEL_FORBIDDEN, "snapshot mode too loose")
            data = _read_bounded_fd(fd, _MAX_SNAPSHOT_BYTES)
        finally:
            os.close(fd)
        try:
            obj = json.loads(data.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            continue
        if not isinstance(obj, dict):
            continue
        seq = obj.get("seq", -1)
        if isinstance(seq, bool) or not isinstance(seq, int):
            continue
        if seq >= 0 and seq % 2 == 0:
            vram = obj.get("vram_used_mib")
            temp = obj.get("temp_c")
            native_mtp = obj.get("native_mtp")
            prefix_sha = obj.get("prefix_slot_sha256")
            mode = obj.get("mode")
            if (
                isinstance(vram, bool)
                or not isinstance(vram, int)
                or vram < 0
                or vram > MAX_VRAM_MIB
                or isinstance(temp, bool)
                or not isinstance(temp, int)
                or not isinstance(native_mtp, bool)
                or not isinstance(prefix_sha, str)
                or mode not in _VALID_MODES
            ):
                continue
            return CompositorSnapshot(
                seq=seq,
                vram_used_mib=vram,
                temp_c=temp,
                native_mtp=native_mtp,
                prefix_slot_sha256=prefix_sha,
                mode=mode,
            )
    return None


def _has_positive_gpu_offload(argv: list[str]) -> bool:
    for idx, arg in enumerate(argv):
        if "=" in arg:
            flag, val = arg.split("=", 1)
            if flag in _GPU_LAYER_FLAGS:
                val = val.strip()
                if val.lower() == "all":
                    return True
                try:
                    return int(val) > 0
                except ValueError:
                    return False
        elif arg in _GPU_LAYER_FLAGS:
            if idx + 1 >= len(argv):
                return False
            val = argv[idx + 1].strip()
            if val.lower() == "all":
                return True
            try:
                return int(val) > 0
            except ValueError:
                return False
    return False


def validate_inference_launch(
    argv: list[str],
    *,
    bind_host: str = "127.0.0.1",
    port: int = 18080,
    has_bearer_or_mtls_pin: bool = False,
    vram_estimate_mib: int = 0,
    temp_c: int = 60,
    ipc_path: str | Path | None = None,
) -> CompositorMode:
    """Enforce all 4 fail-closed guards and return target compositor mode."""
    if isinstance(port, bool) or not isinstance(port, int) or port <= 0 or port > 65535:
        raise LocalInferenceGuardError(UNAUTHENTICATED_INFERENCE_DOOR_FORBIDDEN, f"invalid port: {port!r}")
    if isinstance(temp_c, bool) or not isinstance(temp_c, int):
        raise ValueError(f"invalid temp_c: {temp_c!r}")
    if ipc_path is not None:
        check_shm_channel_safe(ipc_path)
    authenticated = has_bearer_or_mtls_pin is True
    if (port in _FORBIDDEN_UNAUTH_DOOR_PORTS or is_wildcard_or_public(bind_host)) and not authenticated:
        raise LocalInferenceGuardError(
            UNAUTHENTICATED_INFERENCE_DOOR_FORBIDDEN,
            f"unauthenticated bind {bind_host}:{port}",
        )
    has_ngl = _has_positive_gpu_offload(argv)
    if (
        not has_ngl
        or isinstance(vram_estimate_mib, bool)
        or not isinstance(vram_estimate_mib, int)
        or vram_estimate_mib > MAX_VRAM_MIB
        or vram_estimate_mib < 0
    ):
        raise LocalInferenceGuardError(
            MISSING_GPU_OFFLOAD_CAP_FORBIDDEN,
            f"has_ngl={has_ngl} vram_estimate_mib={vram_estimate_mib!r} cap={MAX_VRAM_MIB}",
        )
    tokens = [a.split("=", 1)[0] for a in argv]
    has_mtp = any(t in _NATIVE_MTP_FLAGS for t in tokens)
    if has_mtp and any(t in _EXTERNAL_DRAFT_FLAGS for t in tokens):
        raise LocalInferenceGuardError(
            DOUBLE_SPECULATION_MTP_FORBIDDEN,
            "external speculative drafter combined with native --mtp/--draft-mtp",
        )
    if temp_c >= THERMAL_CRIT_C:
        return "reflex"
    if has_mtp or temp_c >= THERMAL_WARN_C:
        return "native"
    return "managed"
