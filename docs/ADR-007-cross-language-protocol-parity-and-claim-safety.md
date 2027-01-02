# ADR-007: Cross-Language Protocol Parity & Claim Recovery Safety

- **Status**: Accepted (`Wave MOB-INS`, `MOB-INS-ARCH-CC-E2`)
- **Date**: 2027-01-01
- **Related**: [ADR-003](ADR-003-single-upfront-approval-law.md), [ADR-004](ADR-004-v3-2-full-autonomy-cleanroom-parity.md), [ADR-006](ADR-006-chaos-terminal-handoff.md)
- **Note**: Complements `ADR-007-hardware-origin-interactive-confirm.md` (untouched).

## Context

1. **`ADR-MOB-ARCH-006`**: Commands and selector aliases (`desc`/`content_desc`, `ref`/`node_ref`) can drift between Python schemas and Android Java dispatch without a static CI gate.
2. **`ADR-MOB-ARCH-007`**: Treating pre-dispatch and in-flight relay shutdowns identically either stalls recoverable tasks or risks replaying device mutations.

## Decision

1. **`scripts/ci/check_android_protocol_parity.py`**: Verifies all `48` `SHARED_V3_COMMANDS` against `TOOLS_BY_NAME` and Android Java (with dispatch aliases). Extracts `req.opt*`/`get*`/`has`/`resolveAliasedStrictSelector` keys; `--strict-selector-aliases` enforces `desc`<->`content_desc` and `ref`<->`node_ref`.
2. **`core/drive_claim_recovery.py`**: Emits `RELAY_SHUTDOWN_INTERRUPTED` with `dispatch_stage`. `safe_to_retry=True` only for `CLAIMED_PRE_DOWNLOAD`/`DOWNLOADED_PRE_DISPATCH` with `steps_executed == 0`; else `unknown_outcome_no_retry=True` (`UNKNOWN_NO_RETRY`). `ActiveClaimKeepaliveGovernor` returns `False` when `active_claims == 0`.

## Consequences

- `48/48` shared command parity is CI-verified with zero device dependency.
- Pre-dispatch interruptions retry cleanly; in-flight mutations preserve `ADR-004`.
