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
import re
import stat
import unicodedata
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal, Sequence

from core.bind_guard import is_wildcard_or_public
from core.safe_fs import atomic_write_regular_file

MAX_VRAM_MIB = 4740
THERMAL_WARN_C = 90
THERMAL_CRIT_C = 95
DEFAULT_MAX_SEQLOCK_LOADS = 5
_MAX_SNAPSHOT_BYTES = 16384
_FORBIDDEN_UNAUTH_DOOR_PORTS = frozenset({18092})
_NATIVE_MTP_FLAGS = frozenset({"--mtp", "--draft-mtp"})
_EXTERNAL_DRAFT_FLAGS = frozenset(
    {
        "--model-draft",
        "--draft-model",
        "--draft",
        "--spec-type",
        "-md",
        "--draft-max",
        "--draft-min",
        "--draft-p-min",
        "--n-gpu-layers-draft",
        "-ngld",
    }
)
_GPU_LAYER_FLAGS = frozenset({"--n-gpu-layers", "--gpu-layers", "-ngl"})
_MULTI_LETTER_SHORT_FLAGS = frozenset({"-ngl", "-md", "-ngld"})
_VALID_MODES = frozenset({"native", "reflex", "managed"})
_ASCII_INT_RE = re.compile(r"^[+-]?\d+$")
_PORT_INT_RE = re.compile(r"^\d+$")
_PORT_LIKE_PREFIX_RE = re.compile(r"^[+-]?\d")

UNAUTHENTICATED_INFERENCE_DOOR_FORBIDDEN = "UNAUTHENTICATED_INFERENCE_DOOR_FORBIDDEN"
MISSING_GPU_OFFLOAD_CAP_FORBIDDEN = "MISSING_GPU_OFFLOAD_CAP_FORBIDDEN"
DOUBLE_SPECULATION_MTP_FORBIDDEN = "DOUBLE_SPECULATION_MTP_FORBIDDEN"
UNSAFE_SHM_CHANNEL_FORBIDDEN = "UNSAFE_SHM_CHANNEL_FORBIDDEN"

CompositorMode = Literal["native", "reflex", "managed"]


def _current_euid() -> int | None:
    if hasattr(os, "geteuid"):
        return os.geteuid()
    if hasattr(os, "getuid"):
        return os.getuid()
    return None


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


def _check_existing_parent_ancestor(target: Path, uid: int | None) -> None:
    """Inspect deepest existing ancestor of target.parent: reject symlink, non-dir, wrong UID, mode != 0700."""
    cur = target.parent
    while not os.path.lexists(cur) and cur.parent != cur:
        cur = cur.parent
    try:
        pst = os.lstat(cur)
    except FileNotFoundError:
        return
    if stat.S_ISLNK(pst.st_mode):
        raise LocalInferenceGuardError(UNSAFE_SHM_CHANNEL_FORBIDDEN, f"symlink parent rejected: {cur.name}")
    if not stat.S_ISDIR(pst.st_mode):
        raise LocalInferenceGuardError(UNSAFE_SHM_CHANNEL_FORBIDDEN, f"non-directory parent: {cur.name}")
    if uid is not None and pst.st_uid != uid:
        raise LocalInferenceGuardError(UNSAFE_SHM_CHANNEL_FORBIDDEN, f"parent owner UID mismatch: {cur.name}")
    if os.name == "posix" and stat.S_IMODE(pst.st_mode) != 0o700:
        raise LocalInferenceGuardError(
            UNSAFE_SHM_CHANNEL_FORBIDDEN,
            f"parent mode must be 0700: {oct(stat.S_IMODE(pst.st_mode))}",
        )


def check_shm_channel_safe(path: str | Path) -> Path:
    """Reject symlinks, non-owner UIDs, or permissions other than strict 0600 (file) / 0700 (dir)."""
    target = Path(path)
    uid = _current_euid()
    try:
        st = os.lstat(target)
    except FileNotFoundError:
        _check_existing_parent_ancestor(target, uid)
        return target

    if stat.S_ISLNK(st.st_mode):
        raise LocalInferenceGuardError(UNSAFE_SHM_CHANNEL_FORBIDDEN, f"symlink rejected: {target.name}")
    if stat.S_ISREG(st.st_mode):
        _check_existing_parent_ancestor(target, uid)
        if uid is not None and st.st_uid != uid:
            raise LocalInferenceGuardError(UNSAFE_SHM_CHANNEL_FORBIDDEN, f"owner UID mismatch: {target.name}")
        if os.name == "posix" and stat.S_IMODE(st.st_mode) != 0o600:
            raise LocalInferenceGuardError(
                UNSAFE_SHM_CHANNEL_FORBIDDEN,
                f"regular file mode must be 0600: {oct(stat.S_IMODE(st.st_mode))}",
            )
        return target
    if stat.S_ISDIR(st.st_mode):
        if uid is not None and st.st_uid != uid:
            raise LocalInferenceGuardError(UNSAFE_SHM_CHANNEL_FORBIDDEN, f"owner UID mismatch: {target.name}")
        if os.name == "posix" and stat.S_IMODE(st.st_mode) != 0o700:
            raise LocalInferenceGuardError(
                UNSAFE_SHM_CHANNEL_FORBIDDEN,
                f"directory mode must be 0700: {oct(stat.S_IMODE(st.st_mode))}",
            )
        return target
    raise LocalInferenceGuardError(UNSAFE_SHM_CHANNEL_FORBIDDEN, f"non-regular IPC node: {target.name}")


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
    if not isinstance(snap.native_mtp, bool):
        raise ValueError("snapshot native_mtp must be a bool")
    if not isinstance(snap.prefix_slot_sha256, str):
        raise ValueError("snapshot prefix_slot_sha256 must be a str")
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
    if len(raw) > _MAX_SNAPSHOT_BYTES:
        raise ValueError(f"snapshot payload exceeds {_MAX_SNAPSHOT_BYTES} bytes")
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


def _parse_snapshot_bytes(data: bytes) -> CompositorSnapshot | None:
    try:
        obj = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None
    if not isinstance(obj, dict):
        return None
    seq = obj.get("seq", -1)
    if isinstance(seq, bool) or not isinstance(seq, int) or seq < 0 or seq % 2 != 0:
        return None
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
        return None
    return CompositorSnapshot(
        seq=seq,
        vram_used_mib=vram,
        temp_c=temp,
        native_mtp=native_mtp,
        prefix_slot_sha256=prefix_sha,
        mode=mode,
    )


def read_seqlock_snapshot(path: str | Path, *, max_loads: int = DEFAULT_MAX_SEQLOCK_LOADS) -> CompositorSnapshot | None:
    """Non-blocking seqlock reader capped at <= 5 loads with inode/mtime + seq1 == seq2 verification."""
    if isinstance(max_loads, bool) or not isinstance(max_loads, int) or max_loads < 1:
        raise ValueError("max_loads must be a positive integer")
    target = check_shm_channel_safe(path)
    if not os.path.lexists(target):
        return None
    uid = _current_euid()
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0)
    budget = min(max_loads, DEFAULT_MAX_SEQLOCK_LOADS)
    prev: tuple[tuple[int, int, int, int], CompositorSnapshot] | None = None
    for _ in range(budget):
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
            if uid is not None and st.st_uid != uid:
                raise LocalInferenceGuardError(UNSAFE_SHM_CHANNEL_FORBIDDEN, "snapshot owner mismatch")
            if os.name == "posix" and stat.S_IMODE(st.st_mode) != 0o600:
                raise LocalInferenceGuardError(UNSAFE_SHM_CHANNEL_FORBIDDEN, "snapshot mode must be 0600")
            meta = (st.st_dev, st.st_ino, st.st_mtime_ns, st.st_size)
            data = _read_bounded_fd(fd, _MAX_SNAPSHOT_BYTES)
        finally:
            os.close(fd)
        snap = _parse_snapshot_bytes(data)
        if snap is None:
            prev = None
            continue
        if prev is not None:
            prev_meta, prev_snap = prev
            if prev_meta == meta and prev_snap.seq == snap.seq and prev_snap == snap:
                return snap
        prev = (meta, snap)
    return None


def _nfkc_flag(token: str) -> str:
    return unicodedata.normalize("NFKC", token)


def _iter_pre_dd_tokens(argv: Sequence[str]) -> list[str]:
    if isinstance(argv, (str, bytes)):
        raise ValueError("argv must be a sequence of strings")
    out: list[str] = []
    for raw in argv:
        tok = str(raw)
        if _nfkc_flag(tok) == "--":
            break
        out.append(tok)
    return out


def _eval_ngl_value(val: str) -> bool | None:
    stripped = val.strip()
    if not stripped:
        return None
    if stripped.lower() == "all":
        return True
    if _ASCII_INT_RE.fullmatch(stripped):
        return int(stripped) > 0
    return None


def _has_positive_gpu_offload(argv: Sequence[str]) -> bool:
    tokens = _iter_pre_dd_tokens(argv)
    effective_ok: bool | None = None
    idx = 0
    while idx < len(tokens):
        raw = tokens[idx]
        norm = _nfkc_flag(raw)
        if "=" in norm:
            flag, val = norm.split("=", 1)
            if flag in _GPU_LAYER_FLAGS:
                parsed = _eval_ngl_value(val)
                if parsed is None:
                    return False
                effective_ok = parsed
            idx += 1
            continue
        if norm in _GPU_LAYER_FLAGS:
            if idx + 1 >= len(tokens):
                return False
            parsed = _eval_ngl_value(_nfkc_flag(tokens[idx + 1]))
            if parsed is None:
                return False
            effective_ok = parsed
            idx += 2
            continue
        if norm.startswith("-ngl") and len(norm) > 4 and norm != "-ngld":
            parsed = _eval_ngl_value(norm[4:])
            if parsed is None:
                return False
            effective_ok = parsed
            idx += 1
            continue
        idx += 1
    return effective_ok is True


def _parse_port_str(raw: str) -> int:
    val = _nfkc_flag(raw).strip()
    if not _PORT_INT_RE.fullmatch(val):
        raise LocalInferenceGuardError(UNAUTHENTICATED_INFERENCE_DOOR_FORBIDDEN, f"invalid argv port: {raw!r}")
    parsed = int(val)
    if parsed <= 0 or parsed > 65535:
        raise LocalInferenceGuardError(UNAUTHENTICATED_INFERENCE_DOOR_FORBIDDEN, f"out-of-range argv port: {raw!r}")
    return parsed


def _is_port_like(val: str) -> bool:
    stripped = val.strip()
    return not stripped or bool(_PORT_LIKE_PREFIX_RE.match(stripped))


def _extract_argv_hosts_and_ports(tokens: Sequence[str]) -> tuple[list[str], list[int]]:
    hosts: list[str] = []
    ports: list[int] = []
    idx = 0
    while idx < len(tokens):
        norm = _nfkc_flag(tokens[idx])
        if "=" in norm:
            flag, val = norm.split("=", 1)
            if flag == "--host":
                if not val.strip():
                    raise LocalInferenceGuardError(UNAUTHENTICATED_INFERENCE_DOOR_FORBIDDEN, "empty --host value")
                hosts.append(val.strip())
            elif flag == "--port":
                ports.append(_parse_port_str(val))
            elif flag == "-p":
                if _is_port_like(val):
                    ports.append(_parse_port_str(val))
            idx += 1
            continue
        if norm == "--host":
            if idx + 1 >= len(tokens) or not _nfkc_flag(tokens[idx + 1]).strip():
                raise LocalInferenceGuardError(UNAUTHENTICATED_INFERENCE_DOOR_FORBIDDEN, "missing --host value")
            hosts.append(_nfkc_flag(tokens[idx + 1]).strip())
            idx += 2
            continue
        if norm == "--port":
            if idx + 1 >= len(tokens):
                raise LocalInferenceGuardError(UNAUTHENTICATED_INFERENCE_DOOR_FORBIDDEN, "missing --port value")
            ports.append(_parse_port_str(tokens[idx + 1]))
            idx += 2
            continue
        if norm == "-p":
            if idx + 1 >= len(tokens):
                raise LocalInferenceGuardError(UNAUTHENTICATED_INFERENCE_DOOR_FORBIDDEN, "missing -p value")
            nxt = _nfkc_flag(tokens[idx + 1]).strip()
            if _is_port_like(nxt):
                ports.append(_parse_port_str(nxt))
            idx += 2
            continue
        if norm.startswith("-p") and len(norm) > 2:
            rem_val = norm[2:]
            if _is_port_like(rem_val):
                ports.append(_parse_port_str(rem_val))
            idx += 1
            continue
        if (
            norm.startswith("-")
            and not norm.startswith("--")
            and len(norm) > 2
            and norm not in _MULTI_LETTER_SHORT_FLAGS
            and not norm.startswith("-ngl")
            and "p" in norm[1:]
        ):
            p_pos = norm.index("p", 1)
            rem_val = norm[p_pos + 1 :]
            if rem_val:
                if _is_port_like(rem_val):
                    ports.append(_parse_port_str(rem_val))
                idx += 1
            else:
                if idx + 1 >= len(tokens):
                    raise LocalInferenceGuardError(UNAUTHENTICATED_INFERENCE_DOOR_FORBIDDEN, "missing -p value")
                nxt = _nfkc_flag(tokens[idx + 1]).strip()
                if _is_port_like(nxt):
                    ports.append(_parse_port_str(nxt))
                idx += 2
            continue
        idx += 1
    return hosts, ports


def _is_external_draft_flag(flag: str) -> bool:
    if flag in _EXTERNAL_DRAFT_FLAGS:
        return True
    return flag.startswith("--draft-") and flag not in _NATIVE_MTP_FLAGS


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

    tokens = _iter_pre_dd_tokens(argv)
    argv_hosts, argv_ports = _extract_argv_hosts_and_ports(tokens)
    authenticated = has_bearer_or_mtls_pin is True

    all_hosts = [bind_host, *argv_hosts]
    all_ports = [port, *argv_ports]
    if not authenticated:
        for h in all_hosts:
            if is_wildcard_or_public(h):
                raise LocalInferenceGuardError(
                    UNAUTHENTICATED_INFERENCE_DOOR_FORBIDDEN,
                    f"unauthenticated bind host {h!r}",
                )
        for p in all_ports:
            if p in _FORBIDDEN_UNAUTH_DOOR_PORTS:
                raise LocalInferenceGuardError(
                    UNAUTHENTICATED_INFERENCE_DOOR_FORBIDDEN,
                    f"unauthenticated bind port {p}",
                )

    has_ngl = _has_positive_gpu_offload(tokens)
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

    flags = [_nfkc_flag(a).split("=", 1)[0] for a in tokens]
    has_mtp = any(t in _NATIVE_MTP_FLAGS for t in flags)
    if has_mtp and any(_is_external_draft_flag(t) for t in flags):
        raise LocalInferenceGuardError(
            DOUBLE_SPECULATION_MTP_FORBIDDEN,
            "external speculative drafter combined with native --mtp/--draft-mtp",
        )
    if temp_c >= THERMAL_CRIT_C:
        return "reflex"
    if has_mtp or temp_c >= THERMAL_WARN_C:
        return "native"
    return "managed"
