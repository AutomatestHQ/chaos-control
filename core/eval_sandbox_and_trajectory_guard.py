"""Fail-closed eval sandbox guard (#1131 RCE/fallback firewall), loopback bind,
and active-second lease metering.

Preserves APP_VERSION="4.0.3", versionCode=38, MAX_APPROVALS = 1.
"""
from __future__ import annotations

import math
from dataclasses import dataclass
from typing import Dict, List, Sequence, Tuple

LOOPBACK_HOSTS = frozenset(("127.0.0.1", "localhost", "::1"))
ALLOWED_SANDBOX_DRIVERS = frozenset(("bwrap", "nsjail"))
MAX_APPROVALS = 1


@dataclass(frozen=True)
class SandboxConfig:
    driver: str
    driver_available: bool
    privileged: bool = False
    network_enabled: bool = False
    bind_host: str = "127.0.0.1"
    allow_plain_subprocess_fallback: bool = False
    hide_inputs: bool = True
    hide_outputs: bool = True
    pii_redaction: bool = True


def validate_eval_sandbox(cfg: SandboxConfig) -> Tuple[bool, List[str]]:
    """Fail-closed firewall closing #1131 RCE fallback & non-loopback bind."""
    violations: List[str] = []
    if cfg.privileged is not False:
        violations.append("sandbox_privileged_forbidden")
    if cfg.network_enabled is not False:
        violations.append("sandbox_network_forbidden")
    if cfg.bind_host not in LOOPBACK_HOSTS:
        violations.append(f"non_loopback_bind_rejected:{cfg.bind_host}")
    if cfg.allow_plain_subprocess_fallback is not False:
        violations.append("plain_subprocess_fallback_forbidden")
    if cfg.driver not in ALLOWED_SANDBOX_DRIVERS:
        violations.append(f"unsupported_sandbox_driver:{cfg.driver}")
    if cfg.driver_available is not True:
        violations.append(f"sandbox_driver_unavailable_fail_closed:{cfg.driver}")
    if cfg.hide_inputs is not True:
        violations.append("privacy_default_violation:hide_inputs_must_be_true")
    if cfg.hide_outputs is not True:
        violations.append("privacy_default_violation:hide_outputs_must_be_true")
    if cfg.pii_redaction is not True:
        violations.append("privacy_default_violation:pii_redaction_must_be_true")
    return (len(violations) == 0, violations)


def compute_active_second_lease(
    spans_ms: Sequence[Tuple[str, int]],
    rate_usd_per_active_hour: float = 0.0,
) -> Dict[str, object]:
    """Compute Omega-style active-second lease metering.

    Gate-1/Gate-2 approval wait spans ("paused_approval") accrue $0 idle burn.
    """
    if isinstance(rate_usd_per_active_hour, bool) or not isinstance(rate_usd_per_active_hour, (int, float)):
        raise ValueError(f"Invalid hourly rate: {rate_usd_per_active_hour!r}")
    rate_val = float(rate_usd_per_active_hour)
    if not math.isfinite(rate_val) or rate_val < 0.0:
        raise ValueError(f"Invalid hourly rate: {rate_usd_per_active_hour!r}")
    active_ms = 0
    paused_ms = 0
    for kind, dur_ms in spans_ms:
        if isinstance(dur_ms, bool) or not isinstance(dur_ms, int) or dur_ms < 0:
            raise ValueError(f"Invalid span duration: {dur_ms!r}")
        if kind == "paused_approval":
            paused_ms += dur_ms
        elif kind == "active":
            active_ms += dur_ms
        else:
            raise ValueError(f"Unknown lease span kind: {kind!r}")

    total_ms = active_ms + paused_ms
    active_ratio = (active_ms / total_ms) if total_ms else 0.0
    active_seconds = active_ms / 1000.0
    estimated_cost = (
        round((active_seconds / 3600.0) * rate_val, 6)
        if rate_val > 0.0
        else None
    )
    return {
        "max_approvals": MAX_APPROVALS,
        "active_ms": active_ms,
        "paused_approval_ms": paused_ms,
        "active_seconds": round(active_seconds, 3),
        "active_ratio": round(active_ratio, 4),
        "cost_kind": "known" if estimated_cost is not None else "unknown",
        "estimated_cost_usd": estimated_cost,
    }
