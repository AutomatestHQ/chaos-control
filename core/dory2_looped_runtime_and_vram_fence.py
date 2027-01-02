# SPDX-License-Identifier: MIT
"""Workstation GPU/VRAM, sibling binary confinement, OpenMDW-1.1 provenance & FLA_TILELANG=0 fence."""
from __future__ import annotations

import errno
import math
import os
import re
import stat
from pathlib import Path
from typing import Any, Mapping, Sequence

try:
    from core.version import APP_VERSION, APP_VERSION_CODE
except ImportError:
    APP_VERSION = "4.0.3"
    APP_VERSION_CODE = 38

MAX_APPROVALS = 1
MAX_LOCAL_DGPU_VRAM_MIB = 4740
VRAM_BUDGET_MIB = MAX_LOCAL_DGPU_VRAM_MIB
THERMAL_PAUSE_C = 90
THERMAL_ABORT_C = 95
LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
ALLOWED_KV_MODES = frozenset({"last_loop", "per_loop"})
OPENMDW_LICENSE_ID = "OpenMDW-1.1"
QUARANTINED_DATASETS = frozenset({"nvidia/nemotron-post-training-v3"})

_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_NONBLOCK = getattr(os, "O_NONBLOCK", 0)
_O_DIRECTORY = getattr(os, "O_DIRECTORY", 0)
_FILE_ATTRIBUTE_REPARSE_POINT = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)


def _is_symlink_or_reparse(path: Path) -> bool:
    try:
        st = os.lstat(path)
    except OSError:
        return False
    is_reparse = bool(getattr(st, "st_file_attributes", 0) & _FILE_ATTRIBUTE_REPARSE_POINT)
    return stat.S_ISLNK(st.st_mode) or is_reparse


def _verify_regular_binary_nofollow(matched_base: Path, rel_parts: tuple[str, ...]) -> None:
    cur = matched_base
    for part in rel_parts:
        cur = cur / part
        if _is_symlink_or_reparse(cur):
            raise ValueError("Symlinked runtime binary or parent directory rejected")

    if os.name == "posix" and _O_NOFOLLOW and os.open in os.supports_dir_fd:
        dir_fd: int | None = None
        leaf_fd: int | None = None
        try:
            dir_fd = os.open(os.fspath(Path(os.path.realpath(matched_base))), os.O_RDONLY | _O_DIRECTORY)
            for seg in rel_parts[:-1]:
                next_fd = os.open(seg, os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW, dir_fd=dir_fd)
                os.close(dir_fd)
                dir_fd = next_fd
            leaf_fd = os.open(rel_parts[-1], os.O_RDONLY | _O_NOFOLLOW | _O_NONBLOCK, dir_fd=dir_fd)
            st = os.fstat(leaf_fd)
            if not stat.S_ISREG(st.st_mode):
                raise ValueError("Runtime binary must be a regular file")
        except OSError as exc:
            if exc.errno in (errno.ELOOP, errno.ENOTDIR):
                raise ValueError("Symlinked runtime binary or parent directory rejected") from exc
            raise ValueError(f"Runtime binary unreadable or missing: {cur}") from exc
        finally:
            if leaf_fd is not None:
                os.close(leaf_fd)
            if dir_fd is not None:
                os.close(dir_fd)
        return

    try:
        st = os.lstat(cur)
    except OSError as exc:
        raise ValueError(f"Runtime binary unreadable or missing: {cur}") from exc
    is_reparse = bool(getattr(st, "st_file_attributes", 0) & _FILE_ATTRIBUTE_REPARSE_POINT)
    if stat.S_ISLNK(st.st_mode) or is_reparse:
        raise ValueError("Symlinked runtime binary rejected")
    if not stat.S_ISREG(st.st_mode):
        raise ValueError("Runtime binary must be a regular file")


def _require_nonneg_finite(name: str, val: Any) -> float:
    if isinstance(val, bool) or not isinstance(val, (int, float)) or not math.isfinite(val) or val < 0:
        raise ValueError(f"{name} must be a finite non-negative number")
    return float(val)


def verify_openmdw_provenance(
    *,
    license_id: str,
    sha256_hex: str,
    dataset_refs: Sequence[str] = (),
) -> dict[str, Any]:
    """Fail-closed OpenMDW-1.1 weight provenance verifier blocking quarantined gated datasets."""
    reasons: list[str] = []
    clean_lic = str(license_id or "").strip()
    if clean_lic != OPENMDW_LICENSE_ID:
        reasons.append(f"UNSUPPORTED_MODEL_LICENSE:{clean_lic}")
    clean_sha = str(sha256_hex or "").strip().lower()
    if not _HEX64_RE.fullmatch(clean_sha):
        reasons.append("INVALID_SHA256_DIGEST")
    if isinstance(dataset_refs, (str, bytes)) or not isinstance(dataset_refs, Sequence):
        reasons.append("INVALID_DATASET_REFS")
    else:
        for ds in dataset_refs:
            norm = str(ds or "").strip().lower()
            if norm in QUARANTINED_DATASETS:
                reasons.append(f"QUARANTINED_GATED_DATASET:{norm}")
    return {
        "ok": len(reasons) == 0,
        "license_id": clean_lic,
        "sha256_hex": clean_sha,
        "reasons": reasons,
    }


def validate_looped_runtime_launch(
    *,
    binary_path: str,
    allowed_runtime_roots: Sequence[str],
    bind_host: str,
    weights_mib: float,
    kv_mib: float,
    gdp_state_mib: float,
    gpu_temp_c: int | float,
    loops: int,
    conditioning_max_loops: int,
    kv_mode: str,
    gpu_arch: str = "ada",
    triton_version: tuple[int, int, int] = (3, 6, 0),
    env: Mapping[str, str] | None = None,
    cuda_scratch_mib: float = 380.0,
) -> dict[str, Any]:
    """Fail-closed ChaosControl desktop admission gate for Dory2.0 looped local servers."""
    clean_host = str(bind_host or "").strip().lower()
    if clean_host not in LOOPBACK_HOSTS:
        raise ValueError(f"Looped runtime must bind strictly to loopback, got {bind_host!r}")
    if isinstance(allowed_runtime_roots, (str, bytes)) or not isinstance(allowed_runtime_roots, Sequence) or not allowed_runtime_roots:
        raise ValueError("allowed_runtime_roots must be a non-empty sequence of directory paths")

    raw_bin = os.fspath(binary_path)
    if not raw_bin or "\x00" in raw_bin or ".." in re.split(r"[/\\]+", raw_bin):
        raise ValueError("Path traversal segment '..' rejected in binary_path")
    for root in allowed_runtime_roots:
        raw_root = os.fspath(root)
        if not raw_root or "\x00" in raw_root or ".." in re.split(r"[/\\]+", raw_root):
            raise ValueError("Path traversal segment '..' rejected in allowed_runtime_roots")

    cand_abs = Path(os.path.abspath(raw_bin))
    if _is_symlink_or_reparse(cand_abs):
        raise ValueError("Symlinked runtime binary rejected")
    real_bin = Path(os.path.realpath(binary_path))
    matched_base: Path | None = None
    matched_rel_parts: tuple[str, ...] = ()
    for root in allowed_runtime_roots:
        root_abs = Path(os.path.abspath(root))
        real_root = Path(os.path.realpath(root))
        if real_bin == real_root:
            continue
        try:
            real_bin.relative_to(real_root)
        except ValueError:
            continue
        # Require lexical containment under root_abs or real_root so external symlink dirs cannot traverse in.
        for base in (root_abs, real_root):
            try:
                rel = cand_abs.relative_to(base)
                if rel.parts:
                    matched_base = base
                    matched_rel_parts = rel.parts
                    break
            except ValueError:
                continue
        if matched_base is not None:
            break
    if matched_base is None or not matched_rel_parts:
        raise ValueError("Sibling runtime binary outside confined runtime roots")
    _verify_regular_binary_nofollow(matched_base, matched_rel_parts)

    if (
        isinstance(loops, bool)
        or not isinstance(loops, int)
        or loops not in (1, 2, 3, 4)
        or isinstance(conditioning_max_loops, bool)
        or not isinstance(conditioning_max_loops, int)
        or conditioning_max_loops != 4
    ):
        raise ValueError("Invalid loop bounds or conditioning_max_loops != 4")

    clean_kv_mode = str(kv_mode or "").strip()
    if clean_kv_mode not in ALLOWED_KV_MODES:
        raise ValueError(f"Unsupported kv_mode: {kv_mode!r}")
    if clean_kv_mode != "last_loop" and loops > 1:
        raise ValueError("Shared workstation requires last_loop KV mode for K > 1")

    temp_f = _require_nonneg_finite("gpu_temp_c", gpu_temp_c)
    if temp_f >= THERMAL_ABORT_C:
        raise ValueError(f"THERMAL_ABORT:{gpu_temp_c}C")
    thermal_action = "pause" if temp_f >= THERMAL_PAUSE_C else "run"

    w_f = _require_nonneg_finite("weights_mib", weights_mib)
    kv_f = _require_nonneg_finite("kv_mib", kv_mib)
    gdp_f = _require_nonneg_finite("gdp_state_mib", gdp_state_mib)
    scratch_f = _require_nonneg_finite("cuda_scratch_mib", cuda_scratch_mib)
    total_mib = round(w_f + kv_f + gdp_f + scratch_f, 2)
    if total_mib > VRAM_BUDGET_MIB:
        raise ValueError(f"VRAM_BUDGET_EXCEEDED:{total_mib}>{VRAM_BUDGET_MIB}")

    if (
        not isinstance(triton_version, tuple)
        or len(triton_version) != 3
        or any(isinstance(v, bool) or not isinstance(v, int) or v < 0 for v in triton_version)
    ):
        raise ValueError("triton_version must be a 3-tuple of non-negative ints")

    safe_env = dict(env or {})
    if str(gpu_arch or "").strip().lower() == "hopper" and triton_version >= (3, 7, 1):
        if safe_env.get("FLA_TILELANG", "0") != "0":
            raise ValueError("Hopper with Triton >= 3.7.1 requires FLA_TILELANG=0 to prevent backward hang")
        safe_env["FLA_TILELANG"] = "0"

    override_kv = f"dory2.num_loops=int:{loops},dory2.recurrent_kv_cache_mode=str:{clean_kv_mode}"
    return {
        "ok": True,
        "app_version": APP_VERSION,
        "app_version_code": APP_VERSION_CODE,
        "max_approvals": MAX_APPROVALS,
        "thermal_action": thermal_action,
        "total_vram_mib": total_mib,
        "override_kv": override_kv,
        "FLA_TILELANG": safe_env.get("FLA_TILELANG"),
    }
