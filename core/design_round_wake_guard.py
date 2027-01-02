# SPDX-License-Identifier: MIT
"""5-minute blind A/B design-round wake timeout & host-sleep fallback guard under MAX_APPROVALS = 1."""

from __future__ import annotations

from typing import Any, Mapping

from core._ctl3_hardening import strict_bool, strict_int

DEFAULT_CARD_WAKE_TIMEOUT_MS = 300_000
HOST_SLEEP_DRIFT_THRESHOLD_MS = 15_000
MAX_APPROVAL_BUDGET = 1
MAX_APPROVALS = 1


def evaluate_design_round_wake_state(state: Mapping[str, Any]) -> dict[str, Any]:
    """Detect stale/unanswered blind-review cards and OS suspend/sleep clock drift without extra popups."""
    if not isinstance(state, Mapping):
        raise ValueError("state must be a mapping")
    max_approvals = strict_int(
        state.get("max_approval_budget", MAX_APPROVAL_BUDGET),
        name="max_approval_budget",
        min_value=1,
    )
    if max_approvals > MAX_APPROVAL_BUDGET:
        raise ValueError("ADR-005 violation: max_approval_budget must never exceed 1")

    mono_elapsed_ms = strict_int(
        state.get("monotonic_elapsed_ms", 0),
        name="monotonic_elapsed_ms",
        min_value=0,
    )
    wall_elapsed_ms = strict_int(
        state.get("wall_elapsed_ms", mono_elapsed_ms),
        name="wall_elapsed_ms",
        min_value=0,
    )
    timeout_ms = strict_int(
        state.get("wake_timeout_ms", DEFAULT_CARD_WAKE_TIMEOUT_MS),
        name="wake_timeout_ms",
        min_value=1,
    )
    card_acknowledged = strict_bool(
        state.get("card_acknowledged", False),
        name="card_acknowledged",
    )

    sleep_drift_ms = max(0, wall_elapsed_ms - mono_elapsed_ms)
    host_slept = sleep_drift_ms >= HOST_SLEEP_DRIFT_THRESHOLD_MS
    timed_out = (not card_acknowledged) and (wall_elapsed_ms >= timeout_ms or mono_elapsed_ms >= timeout_ms)
    if card_acknowledged:
        action = "PROCEED_ACKNOWLEDGED"
    elif timed_out or host_slept:
        action = "FALLBACK_ASYNC_QUEUE_RECEIPT"
    else:
        action = "WAIT_WITHIN_BUDGET"

    return {
        "action": action,
        "timed_out": timed_out,
        "host_sleep_detected": host_slept,
        "sleep_drift_ms": sleep_drift_ms,
        "extra_approval_prompts": 0,
        "max_approvals": MAX_APPROVALS,
    }
