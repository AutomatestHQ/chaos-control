# ADR-006: ChaosControl <-> ChaosTerminal Session Handoff Boundary

- **Status**: Accepted
- **Date**: 2026-12-20
- **Related**: [ADR-003](ADR-003-single-upfront-approval-law.md), [ADR-005](ADR-005-two-gate-approval-and-byok-providers.md)

## Context

Pairing **ChaosControl** (Plane 2: zero-trust E2EE multi-device transport, `ChaosEnvelope v3`, and Two-Gate leases) with **ChaosTerminal** (interactive owner terminal / shell session host) introduces a handoff boundary between automated UI/tool execution and direct human control. Without an explicit contract, detaching or transferring focus risks killing background `systemd` daemons or letting stale automation batches race against live user input.

## Decision

1. **Strict Plane Separation:**
   - **ChaosControl (`Plane 2`)** owns E2EE sealing/admission, relay routing, slot isolation (`mobile` / `desktop`), `CampaignApprovalLease` budgets (`MAX_APPROVALS = 1`), and `VirtualDisplay` lifecycle cleanup (`finally: stop_bg()`).
   - **ChaosTerminal** owns interactive PTY/session attachment, local operator inspection, and user-initiated shell commands. It never receives raw relay secrets, signing private keys, or ambient `campaign_lease` tokens over unauthenticated IPC.
2. **`systemd` Service Preservation:**
   - Switching to or closing ChaosTerminal **must not** terminate, mask, or restart ChaosControl's supervised `systemd` user/system services (for example, desktop relay listener daemons or Wayland portal bridges).
   - Service lifecycle changes remain explicit operator actions outside session attach/detach paths.
3. **Non-Destructive Detach:**
   - Handoff from ChaosControl to ChaosTerminal detaches active interactive views and guide overlays cleanly without wiping queued Drive envelopes, `0600` device registries, or scrubbed local playbooks.
   - Off-screen `VirtualDisplay` sessions still run bounded teardown on batch completion (`stop_bg_on_complete`).
4. **Takeover Revocation (`USER_TAKEOVER_EPOCH_REVOKED`):**
   - When the operator takes control via ChaosTerminal handoff or the **Stop Guide** pill, `generation_epoch` advances monotonically.
   - Any in-flight or queued automation step carrying a superseded epoch halts immediately with `USER_TAKEOVER_EPOCH_REVOKED`, logs any skipped items in `unexpected_findings[]`, and refuses to resume until the operator starts a fresh epoch.
   - Re-entry into automated execution requires explicit operator intent and valid lease admission (`UNLEASED_MUTATION_FORBIDDEN` on unleased mutations).
5. **Zero-PII Diagnostics:**
   - Handoff logs and UI launch cues expose only non-sensitive metadata (slot, epoch integer, boolean readiness/detach state) — never raw tokens, clipboard text, shell command histories, or user paths.

## Consequences

- Operators can jump between automated ChaosControl runs and interactive ChaosTerminal sessions without losing daemon availability or risking concurrent input collisions.
- Failed or revoked handoffs fail closed (`USER_TAKEOVER_EPOCH_REVOKED`) rather than silently replaying side effects.
