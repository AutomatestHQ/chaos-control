"""AG-UI 1.0 interrupt-to-lease bridge with zero-PII STATE_DELTA scrubbing."""

from __future__ import annotations

from typing import Any

from core.learning_engine import scrub_sensitive_telemetry
from security import chaos_crypto as cc

ALLOWED_DECISIONS = ("this_action", "this_campaign", "this_node", "none", "handled")
REACH_BY_DECISION = {
    "allow_once": "this_action",
    "this_action": "this_action",
    "allow_campaign": "this_campaign",
    "this_campaign": "this_campaign",
    "this_node": "this_node",
    "deny": "none",
    "none": "none",
    "handled": "handled",
}


class ApprovalHeldError(BaseException):
    """Pending approval hold. Inherits BaseException so tool wrappers cannot swallow it."""

    def __init__(self, interrupt_id: str, reach: str = "this_campaign") -> None:
        super().__init__(f"APPROVAL_HELD:{interrupt_id}")
        self.interrupt_id = interrupt_id
        self.reach = reach


class AguiInterruptBridge:
    def __init__(self, epoch_guard: cc.GenerationEpochGuard | None = None) -> None:
        self.epoch_guard = epoch_guard or cc.GenerationEpochGuard()
        self._consumed_campaigns: set[str] = set()
        self._interrupts: dict[str, dict[str, Any]] = {}

    def emit_state_delta(
        self,
        *,
        subagent_run_id: str,
        scene_revision: int,
        payload: dict[str, Any],
    ) -> dict[str, Any]:
        event = {
            "type": "STATE_DELTA",
            "subagentRunId": subagent_run_id,
            "scene_revision": int(scene_revision),
            "payload": payload,
        }
        return scrub_sensitive_telemetry(event)

    def map_interrupt(
        self,
        *,
        campaign_id: str,
        interrupt_id: str,
        lease: dict[str, Any],
        reason: str = "REVIEWING",
    ) -> dict[str, Any]:
        budget = int(lease.get("max_approval_budget", 0))
        consumed = int(lease.get("approvals_consumed", 0))
        if budget != cc.MAX_APPROVALS or consumed > cc.MAX_APPROVALS:
            return {"ok": False, "error_code": "APPROVAL_BUDGET_EXCEEDED"}
        if campaign_id in self._consumed_campaigns:
            return {
                "ok": False,
                "error_code": "APPROVAL_BUDGET_EXCEEDED",
                "error": "second unleased interrupt rejected by MAX_APPROVALS=1",
            }
        self._consumed_campaigns.add(campaign_id)
        rec = {
            "interrupt_id": interrupt_id,
            "campaign_id": campaign_id,
            "generation_epoch": self.epoch_guard.current(),
            "reason": reason,
            "allowedDecisions": list(ALLOWED_DECISIONS),
            "reach": "this_campaign",
        }
        self._interrupts[interrupt_id] = rec
        return {
            "ok": True,
            "type": "RUN_FINISHED",
            "outcome": "interrupt",
            "interrupt": rec,
        }

    def apply_decision(self, interrupt_id: str, decision: str) -> dict[str, Any]:
        rec = self._interrupts.get(interrupt_id)
        if rec is None:
            return {"ok": False, "error_code": "INTERRUPT_UNKNOWN"}
        reach = REACH_BY_DECISION.get(str(decision))
        if reach is None:
            return {"ok": False, "error_code": "DECISION_UNKNOWN"}
        rec["reach"] = reach
        rec["decision"] = decision
        if reach == "none":
            return {"ok": False, "error_code": "DENIED", "reach": reach}
        return {"ok": True, "reach": reach, "decision": decision}

    def resume(self, interrupt_id: str, *, generation_epoch: int) -> dict[str, Any]:
        rec = self._interrupts.get(interrupt_id)
        if rec is None:
            return {"ok": False, "error_code": "INTERRUPT_UNKNOWN"}
        if not self.epoch_guard.is_current(generation_epoch) or rec["generation_epoch"] != generation_epoch:
            return {"ok": False, "type": "RUN_ERROR", "code": "EPOCH_SUPERSEDED"}
        return {"ok": True, "resumed": interrupt_id}

    def bump_takeover(self) -> int:
        return self.epoch_guard.bump_takeover()
