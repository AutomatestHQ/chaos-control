"""Clean-room #12278 GPU canary, split-GGUF validator, and :18080<->:18083 failover guard."""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import PurePosixPath, PureWindowsPath

WORKSTATION_VRAM_CAP_MIB = 4740
MIN_FREE_VRAM_MIB = 256
MAX_APPROVALS = 1
FROZEN_APK_VERSION = "4.0.3"
FROZEN_VERSION_CODE = 38


@dataclass(frozen=True)
class CanaryState:
    status: str  # "HEALTHY", "ROLLBACK", "FAILOVER_OP13"
    active_endpoint: str
    approvals_required: int
    reasons: tuple[str, ...]


def evaluate_startup_canary(
    *,
    canary_passed: bool,
    cuda_no_sysmem_fallback: bool,
    used_vram_mib: int,
    free_vram_mib: int,
    op13_healthy: bool,
    prior_consecutive_failures: int = 0,
) -> CanaryState:
    reasons: list[str] = []
    if cuda_no_sysmem_fallback is not True:
        reasons.append("cuda_sysmem_fallback_enabled")
    if isinstance(used_vram_mib, bool) or not isinstance(used_vram_mib, int) or used_vram_mib < 0:
        reasons.append("invalid_used_vram_mib")
    elif used_vram_mib > WORKSTATION_VRAM_CAP_MIB:
        reasons.append("vram_cap_exceeded_4740_mib")
    if isinstance(free_vram_mib, bool) or not isinstance(free_vram_mib, int) or free_vram_mib < 0:
        reasons.append("invalid_free_vram_mib")
    elif free_vram_mib < MIN_FREE_VRAM_MIB:
        reasons.append("low_free_vram_under_256_mib")
    if canary_passed is not True:
        reasons.append("hazard_12278_canary_failed")
    if isinstance(prior_consecutive_failures, bool) or not isinstance(prior_consecutive_failures, int) or prior_consecutive_failures < 0:
        reasons.append("invalid_prior_consecutive_failures")
        eff_failures = 1
    else:
        eff_failures = prior_consecutive_failures

    if not reasons:
        return CanaryState(
            status="HEALTHY",
            active_endpoint="http://127.0.0.1:18080",
            approvals_required=0,
            reasons=(),
        )

    if op13_healthy is True and (canary_passed is not True or eff_failures >= 1):
        return CanaryState(
            status="FAILOVER_OP13",
            active_endpoint="http://127.0.0.1:18083",
            approvals_required=min(1, MAX_APPROVALS),
            reasons=tuple(reasons),
        )

    return CanaryState(
        status="ROLLBACK",
        active_endpoint="http://127.0.0.1:18082",
        approvals_required=min(1, MAX_APPROVALS),
        reasons=tuple(reasons),
    )


def validate_split_gguf_manifest(
    *,
    split_paths: list[str],
    declared_tensor_count: int,
    observed_tensor_count: int,
    has_symlink_escape: bool = False,
) -> tuple[bool, tuple[str, ...]]:
    """Rejects #12271/#6013 split-GGUF header mismatches and symlink traversal."""
    reasons: list[str] = []
    if has_symlink_escape:
        reasons.append("symlink_path_traversal_rejected")
    for raw in split_paths:
        if not isinstance(raw, str) or not raw.strip() or "\x00" in raw:
            reasons.append("invalid_split_path")
            break
        norm_posix = raw.replace("\\", "/")
        p_posix = PurePosixPath(norm_posix)
        p_win = PureWindowsPath(raw)
        if p_posix.is_absolute() or p_win.is_absolute() or bool(p_win.drive):
            reasons.append("absolute_path_rejected")
            break
        if ".." in p_posix.parts:
            reasons.append("parent_traversal_rejected")
            break
    if (
        isinstance(declared_tensor_count, bool)
        or not isinstance(declared_tensor_count, int)
        or isinstance(observed_tensor_count, bool)
        or not isinstance(observed_tensor_count, int)
        or declared_tensor_count <= 0
        or declared_tensor_count != observed_tensor_count
    ):
        reasons.append("split_tensors_count_mismatch")
    if not split_paths:
        reasons.append("empty_split_manifest")
    return (len(reasons) == 0, tuple(reasons))
