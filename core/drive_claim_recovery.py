"""Pure-stdlib Drive claim recovery & keepalive policy (ADR-MOB-ARCH-007)."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
from typing import Any

SHUTDOWN_ERROR_CODE = "RELAY_SHUTDOWN_INTERRUPTED"
UNKNOWN_OUTCOME_CODE = "UNKNOWN_NO_RETRY"


class ClaimDispatchStage(str, Enum):
    CLAIMED_PRE_DOWNLOAD = "CLAIMED_PRE_DOWNLOAD"
    DOWNLOADED_PRE_DISPATCH = "DOWNLOADED_PRE_DISPATCH"
    DISPATCHED_IN_FLIGHT = "DISPATCHED_IN_FLIGHT"
    COMPLETED = "COMPLETED"


_PRE = frozenset({ClaimDispatchStage.CLAIMED_PRE_DOWNLOAD, ClaimDispatchStage.DOWNLOADED_PRE_DISPATCH})


def build_shutdown_interrupted_receipt(
    task_id: str,
    file_name: str,
    stage: ClaimDispatchStage,
    *,
    steps_executed: int = 0,
    completed_at: str | None = None,
) -> dict[str, Any]:
    if isinstance(steps_executed, bool) or not isinstance(steps_executed, int) or steps_executed < 0:
        raise ValueError("steps_executed must be non-negative")
    ts = completed_at or datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
    safe = stage in _PRE and steps_executed == 0
    return {
        "task_id": str(task_id),
        "file_name": str(file_name),
        "ok": False,
        "status": "interrupted",
        "error_code": SHUTDOWN_ERROR_CODE,
        "dispatch_stage": stage.value,
        "steps_executed": int(steps_executed),
        "safe_to_retry": safe,
        "unknown_outcome_no_retry": not safe,
        "outcome_class": "SAFE_PRE_DISPATCH_RETRY" if safe else UNKNOWN_OUTCOME_CODE,
        "completed_at": ts,
    }


@dataclass(frozen=True)
class ActiveClaimKeepaliveGovernor:
    max_hold_idle_s: float = 90.0

    def should_hold_container_awake(self, active_claims: int, elapsed_idle_s: float) -> bool:
        if isinstance(active_claims, bool) or not isinstance(active_claims, int):
            return False
        return active_claims > 0 and 0.0 <= elapsed_idle_s < self.max_hold_idle_s
