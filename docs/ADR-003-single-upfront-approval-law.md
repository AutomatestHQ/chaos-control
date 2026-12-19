# ADR-003: Hard Single-Upfront-Approval Law (`MAX_APPROVALS = 1`) & Deferred Unexpected Findings (`ChaosEnvelope v3.2`)

- **Status**: Accepted (amended by [ADR-005: Two-Gate Approval UX & 6-Provider BYOK Planner Layer](ADR-005-two-gate-approval-and-byok-providers.md))
- **Date**: 2026-12-18
- **Extends**: [ADR-002: Multi-Device Zero-Popup Architecture & BatchApprovalLease](ADR-002-v3-multidevice-zero-popup-self-learning.md)
- **Amended By**: [ADR-005](ADR-005-two-gate-approval-and-byok-providers.md) (`MAX_APPROVALS = 1` remains strictly enforced on every execution-gate `CampaignApprovalLease`; `ADR-005` adds Gate 1 discovery cap `MAX_DISCOVERY_GATE_APPROVALS = 1`, `MAX_EXECUTION_GATE_APPROVALS = 1`, `TOTAL_CAMPAIGN_APPROVALS_MAX = 2`, and `MID_RUN_APPROVALS_ALLOWED = 0` / `POST_RUN_APPROVALS_ALLOWED = 0`).

## Permanent Product Law

> **ChaosControl MUST ALWAYS investigate the needed actions silently first and ask AT MOST ONE TIME upfront for approval. Any unexpected findings MUST be skipped safely and reported at the very end after all approved actions finish.**

Three cryptographic and runtime invariants hold for every campaign $C$:
1. `approvals_before_execution(C) <= 1` (0 for read-only queries; 1 upfront after Phase 0 investigation).
2. `approvals_during_execution(C) == 0` (zero mid-run confirmation prompts, `input()`, or unleased mutating `/rpc` calls).
3. `approvals_after_execution(C) == 0` (unexpected UI drift skips only the affected `item_id` with `action="SKIPPED_LEFT_UNTOUCHED"`, continues remaining approved items, runs `finally: stop_bg()`, and emits `unexpected_findings[]` in `CampaignExecutionReport`).

## 4-Phase Architecture

1. **Phase 0 (`INVESTIGATE`)**: Strict read-only opcode firewall (`PHASE0_READONLY_OPS` parity-enforced in `security/chaos_crypto.py` and `ChaosEnvelopeVerifier.java`), requiring scroll swipes to satisfy `hypot(dx, dy) >= 120px` and `duration_ms >= 180ms`. Zero approvals consumed.
2. **Phase 1 (`APPROVE_ONCE`)**: `ApprovalBudgetGuard.consume_single_upfront_approval` locks `MAX_APPROVALS = 1` and mints one `CampaignApprovalLease` (`schema_version = "3.2"`) binding `campaign_id`, `plan_digest_sha256`, `steps_sha256`, `wave_index` (`0 <= wave_index < max_waves`), and `expires_at_ms`.
3. **Phase 2 (`EXECUTE_SILENTLY`)**: Single-process multi-wave `CampaignRunner` + `item_groups[]` precondition evaluator (`SKIP_AND_DEFER_TO_END_REPORT`), relay `CampaignLeaseLedger` (`409 APPROVAL_BUDGET_EXCEEDED`, `403 UNLEASED_MUTATION_FORBIDDEN`), and Android/Desktop adapter parity.
4. **Phase 3 (`REPORT_ALL`)**: Guaranteed `finally: stop_bg()` teardown and unified `CampaignExecutionReport` containing `executed_actions[]` and `unexpected_findings[]`.
