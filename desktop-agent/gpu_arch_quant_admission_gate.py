"""Fail-closed GPU architecture, VRAM, thermal, and quantization admission gate."""
from __future__ import annotations

import math
import re
from dataclasses import dataclass
from typing import Mapping

MAX_APPROVALS = 1
DEFAULT_SM = "sm_86"
MAX_LOCAL_DGPU_VRAM_MIB = 4740
DEFAULT_VRAM_LIMIT_MIB = MAX_LOCAL_DGPU_VRAM_MIB
DEFAULT_TEMP_LIMIT_C = 90
CLOUD_VM_VRAM_MIB = 0

_SM_RE = re.compile(r"^sm_(\d+)[af]?$")
_SAFE_QUANT_BACKENDS = frozenset({
    "none",
    "fp16",
    "bf16",
    "int8",
    "int4",
    "nf4",
    "q4_k_m",
    "q4_k_s",
    "q5_k_m",
    "q6_k",
    "q8_0",
})
_FP8_QUANT_BACKENDS = frozenset({
    "torchao_fp8",
    "fp8",
    "fp8_e4m3",
    "fp8_e4m3fn",
    "fp8_e5m2",
    "transformer_engine_fp8",
})
_NVFP4_QUANT_BACKENDS = frozenset({
    "nvfp4",
    "fouroversix",
    "nvfp4_fouroversix",
    "mxfp4",
    "fp4",
})


@dataclass(frozen=True)
class AdmissionDecision:
    admitted: bool
    route: str
    reasons: tuple[str, ...]
    max_approvals: int = MAX_APPROVALS


def _parse_sm_number(sm: str) -> int | None:
    m = _SM_RE.fullmatch(sm)
    return int(m.group(1)) if m else None


def _parse_nonneg_int(val: object) -> int | None:
    if isinstance(val, bool) or not isinstance(val, int) or val < 0:
        return None
    return val


def _parse_nonneg_float(val: object) -> float | None:
    if isinstance(val, bool) or not isinstance(val, (int, float)) or not math.isfinite(val) or val < 0.0:
        return None
    return float(val)


def evaluate_gpu_workload_admission(spec: Mapping[str, object]) -> AdmissionDecision:
    reasons: list[str] = []
    mode = str(spec.get("execution_mode", "local_gpu")).strip().lower()
    sm = str(spec.get("gpu_sm", DEFAULT_SM)).strip().lower()
    quant = str(spec.get("quant_backend", "none")).strip().lower()
    vae_device = str(spec.get("vae_device", "cuda:0")).strip().lower()

    checkpoint_mib = _parse_nonneg_int(spec.get("checkpoint_mib", 0))
    if checkpoint_mib is None:
        reasons.append("INVALID_CHECKPOINT_MIB")

    temp_c = _parse_nonneg_float(spec.get("gpu_temp_c", 0.0))
    if temp_c is None:
        reasons.append("INVALID_GPU_TEMP_C")

    prefer_gpusched = bool(spec.get("prefer_gpusched", False))
    approvals_requested = _parse_nonneg_int(spec.get("approvals_requested", 1))
    if approvals_requested is None or approvals_requested < 1 or approvals_requested > MAX_APPROVALS:
        reasons.append("EXCEEDS_MAX_APPROVALS_1")
    if prefer_gpusched:
        reasons.append("PREFER_GPUSCHED_MUST_BE_FALSE")

    if mode == "cloud_cpu_failover":
        requires_cuda = bool(spec.get("requires_cuda", False))
        if requires_cuda or (checkpoint_mib is not None and checkpoint_mib > CLOUD_VM_VRAM_MIB):
            reasons.append("CLOUD_VM_ZERO_VRAM_FORBIDS_CUDA")
        return AdmissionDecision(
            admitted=len(reasons) == 0,
            route="cloud_cpu_failover" if not reasons else "rejected_fail_closed",
            reasons=tuple(reasons),
        )

    if mode != "local_gpu":
        reasons.append(f"UNKNOWN_EXECUTION_MODE:{mode}")
        return AdmissionDecision(
            admitted=False,
            route="rejected_fail_closed",
            reasons=tuple(reasons),
        )

    # Local discrete GPU shared-workstation admission checks
    if vae_device != "cuda:0":
        reasons.append(f"MULTI_GPU_DEVICE_BLOCKED:{vae_device}")

    sm_num = _parse_sm_number(sm)
    if sm_num is None:
        reasons.append(f"UNSUPPORTED_GPU_SM:{sm}")
    if quant in _NVFP4_QUANT_BACKENDS:
        if sm_num is None or sm_num < 100:
            reasons.append(f"NVFP4_REQUIRES_SM100_PLUS:{sm}")
    elif quant in _FP8_QUANT_BACKENDS:
        if sm_num is None or sm_num < 90:
            reasons.append(f"FP8_REQUIRES_SM90_PLUS:{sm}")
    elif quant not in _SAFE_QUANT_BACKENDS:
        reasons.append(f"UNSUPPORTED_QUANT_BACKEND:{quant}")
    if checkpoint_mib is not None and checkpoint_mib >= DEFAULT_VRAM_LIMIT_MIB:
        reasons.append(f"CHECKPOINT_EXCEEDS_SHARED_VRAM:{checkpoint_mib}>={DEFAULT_VRAM_LIMIT_MIB}")
    if temp_c is not None and temp_c >= DEFAULT_TEMP_LIMIT_C:
        reasons.append(f"THERMAL_THROTTLE_LIMIT:{temp_c}>={DEFAULT_TEMP_LIMIT_C}")

    return AdmissionDecision(
        admitted=len(reasons) == 0,
        route="local_gpu" if not reasons else "rejected_fail_closed",
        reasons=tuple(reasons),
    )
