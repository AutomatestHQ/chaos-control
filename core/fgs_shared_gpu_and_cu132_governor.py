# SPDX-License-Identifier: MIT
"""Wave FGS-CTL-E1: Shared workstation VRAM & CUDA 13.2/12.x ABI admission governor (ADR-FGS-004).

Enforces:
  - Resident llama-server 5,094 MiB reservation awareness and <= 0.08 / 491 MiB torch cap
    under shared 6 GiB workstation VRAM pressure.
  - CPU ONNX A2F v2.3.1 (0 MiB VRAM) fallback whenever free VRAM < 1,024 MiB or when
    PyTorch CUDA major version diverges from host nvcc major version (ABI mismatch).
  - MAX_APPROVALS = 1 single-upfront approval law and frozen APP_VERSION metadata.
"""

from __future__ import annotations

import re
from typing import Any

from core._ctl3_hardening import (
    has_cf_or_control_char,
    strict_float,
    strict_int,
)
from core.version import APP_VERSION, APP_VERSION_CODE

LLAMA_MIB: int = 5094
MAX_APPROVALS: int = 1
MIN_FREE_VRAM_FOR_V3_MIB: float = 1024.0
TORCH_VRAM_CAP_FRACTION: float = 0.08
TORCH_VRAM_CAP_MIB: float = 491.0
A2F_CPU_BACKEND: str = "cpu_onnx_v2.3.1"
A2F_GPU_BACKEND: str = "gpu_v3.0"

_CUDA_VER_RE = re.compile(r"^([0-9]{1,3})\.([0-9]{1,3})(?:\.([0-9]{1,3}))?$")


def parse_cuda_version(version_str: str, *, name: str = "cuda_version") -> tuple[int, int, int]:
    """Strictly parse a CUDA version string (major.minor[.patch])."""
    if not isinstance(version_str, str) or has_cf_or_control_char(version_str):
        raise ValueError(f"{name} must be a clean CUDA version string")
    clean = version_str.strip()
    match = _CUDA_VER_RE.fullmatch(clean)
    if not match:
        raise ValueError(f"Invalid {name} format: {version_str!r}")
    major = strict_int(int(match.group(1)), name=f"{name}.major", min_value=1, max_value=999)
    minor = strict_int(int(match.group(2)), name=f"{name}.minor", min_value=0, max_value=999)
    patch = strict_int(int(match.group(3) or 0), name=f"{name}.patch", min_value=0, max_value=999)
    return (major, minor, patch)


def plan(
    free: float | int,
    total: float | int = 6144,
    tc: str = "13.2",
    nc: str = "12.8",
    *,
    approvals_requested: int = 0,
) -> dict[str, Any]:
    """Plan A2F/3DGS backend admission under shared workstation VRAM and CUDA ABI constraints."""
    free_mib = strict_float(free, name="free", min_value=0.0)
    total_mib = strict_float(total, name="total", min_value=1.0)
    if free_mib > total_mib:
        raise ValueError(f"free ({free_mib}) cannot exceed total ({total_mib})")
    strict_int(approvals_requested, name="approvals_requested", min_value=0, max_value=MAX_APPROVALS)

    torch_ver = parse_cuda_version(tc, name="tc")
    nvcc_ver = parse_cuda_version(nc, name="nc")
    abi_mismatch = torch_ver[0] != nvcc_ver[0]
    low_vram = free_mib < MIN_FREE_VRAM_FOR_V3_MIB

    if low_vram or abi_mismatch:
        cap = round(min(TORCH_VRAM_CAP_FRACTION, TORCH_VRAM_CAP_MIB / total_mib), 4)
        if low_vram and abi_mismatch:
            reason = "vram_below_floor_and_cuda_abi_mismatch"
        elif low_vram:
            reason = "vram_below_floor"
        else:
            reason = "cuda_abi_mismatch"
        return {
            "backend": A2F_CPU_BACKEND,
            "block_v3": True,
            "cap": cap,
            "abi": abi_mismatch,
            "reason": reason,
            "llama_mib": LLAMA_MIB,
            "app_version": APP_VERSION,
            "version_code": APP_VERSION_CODE,
            "max_approvals": MAX_APPROVALS,
        }

    return {
        "backend": A2F_GPU_BACKEND,
        "block_v3": False,
        "cap": 0.5,
        "abi": False,
        "reason": "gpu_ready",
        "llama_mib": LLAMA_MIB,
        "app_version": APP_VERSION,
        "version_code": APP_VERSION_CODE,
        "max_approvals": MAX_APPROVALS,
    }
