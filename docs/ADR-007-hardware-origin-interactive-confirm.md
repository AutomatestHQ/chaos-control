# ADR-007: Hardware-Origin Interactive Confirm Gate

- **Status**: Accepted
- **Date**: 2026-12-21
- **Reconciles**: [ADR-003](ADR-003-single-upfront-approval-law.md) and [ADR-005](ADR-005-two-gate-approval-and-byok-providers.md)

## Scope

`execution_mode = "campaign_batch"` keeps ADR-003/ADR-005 unchanged:

- `MAX_APPROVALS = 1`
- `MID_RUN_APPROVALS_ALLOWED = 0`
- `POST_RUN_APPROVALS_ALLOWED = 0`
- unexpected findings use `SKIP_AND_DEFER_TO_END_REPORT`

`execution_mode = "live_interactive"` or `"confirm_all"` is a separate local confirm path for unleased destructive actions (`send`, `delete`, `pay`, `format`, vault/credential access, destructive chords). Those actions enter `SessionControlState.REVIEWING` with a `review_id` and a 30s timeout discard.

## Non-Synthesizable Confirm

`ReviewApproval` mints only from verified physical origin:

- `PHYSICAL_HUD`
- `PHYSICAL_SHORTCUT`
- `PAIRED_MOBILE_PHYSICAL`

Rejected fail-closed with `403 INTERACTIVE_CONFIRM_UNAVAILABLE`:

- MCP `session.resume` / `desktop.act`
- synthetic clicks
- `--headless`
- unprivileged Wayland confirms

`overlay.annotate` is blocked while `REVIEWING` so a live overlay cannot spoof the Confirm sheet.

## Blast-Radius Badge

The single upfront campaign card and the ADR-007 Reviewing sheet may show a compact blast-radius badge. Showing the badge does not consume an extra approval and does not change `MAX_APPROVALS = 1`.
