# ADR-004: ChaosControl v3.2.0 Full Desktop + Android Background & Foreground Autonomy

- **Status**: Accepted & Implemented (`v3.2.0`, Android `versionCode=34`)
- **Program Tracking**: `AutomatestHQ/chaos-control#12` (Waves `#6`, `#9`, `#10`, `#11`)

## Context
ChaosControl v3.1.1 delivered zero-popup multi-device orchestration across 1 mobile slot and 1 desktop slot.
ChaosControl v3.2.0 upgrades both runtimes and the signed `ChaosEnvelope v3` protocol to full background,
foreground, and click-through guide autonomy with clean-room MIT architectural parity.

## Clean-Room MIT Provenance & Licensing Firewall
- **Audited MIT architectural references**: `colonelpanic8/freefall` (`MIT`), `walidboulanouar/freefall` (`MIT`), `vicfei/Skydive` (`MIT`), `Anil-matcha/open-skydive` (`MIT`).
- **Strictly Excluded**: Zero `AGPL-3.0` (`droidrun/mobilerun-portal`), zero `NonCommercial` (`starixs/SeedDive`), zero proprietary binaries or endpoints.

## Decisions Across 4 Waves
1. **Wave 1 (`#6` — Single-Upfront-Approval Law)**: `MAX_UPFRONT_APPROVALS = 1`, `MID_RUN_APPROVALS_ALLOWED = 0`, `POST_RUN_APPROVALS_ALLOWED = 0`, `CampaignApprovalLease`, `ApprovalBudgetGuard`, `CampaignLeaseLedger`, and `unexpected_findings[]` (`SKIPPED_LEFT_UNTOUCHED`).
2. **Wave 2 (`#9` — Android v3.2, `versionCode=34`)**:
   - Persistent warm Shizuku `IBinder` `UserService` session lease across active batch steps (`90s` idle watchdog + `stop_bg` teardown).
   - Trampoline cold-start recovery (`am force-stop` + `am start -S --display`) on `"Warning: Activity not started, intent has been delivered to currently running top-most instance"` + `forbid_root_back`.
   - `execution_surface: "background" | "foreground" | "guide"` with 2-window Display-0 `ChaosGuideOverlayManager` (`FLAG_NOT_TOUCHABLE | FLAG_NOT_FOCUSABLE` canvas + `<15 ms` Stop pill).
3. **Wave 3 (`#10` — Desktop v3.2)**:
   - Non-focus-stealing desktop Background mode (`desktop.act_background`, `focus_stolen: false`) across Linux `AT-SPI2`, Windows `UIA`, and macOS `AXUIElement`, plus `desktop.guide_annotate` and `cli.exec_scoped` (`shell=False`).
   - Wayland Portal `0600` `restore_token` store (`WaylandPortalTokenStore`) + `libei`/D-Bus fallback probe.
   - Secret-free `readiness` surfaced in `desktop.readiness`, `POST /devices/heartbeat`, `GET /devices`, and `./chaos-control devices --json`.
4. **Wave 4 (`#11` — Protocol v3.2)**:
   - Synced Python + pure-JDK-17 Java allowlists for `ui.assert_header`, `ui.scroll_until_visible`, `ui.if_present_tap`, `ui.wait_tree_settle`, `ui.observe_state`, `guide.annotate`, `guide.clear`, `desktop.act_background`, `desktop.guide_annotate`, `desktop.readiness`.
   - Per-step `preconditions`, monotonic `generation_epoch` takeover invalidation, `idempotent: false` -> `UNKNOWN_NO_RETRY`, `on_fail: "skip_and_record"` -> `unexpected_findings[]`.
   - 3-layer Gemini observation (`device_state` + 6-clock `clocks_ms`, `@n1..@nK` + `changed_nodes` diff, `exclude_packages` masked SoM).
