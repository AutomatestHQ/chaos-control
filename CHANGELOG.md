# Changelog

All notable changes to **ChaosControl** (`AutomatestHQ/chaos-control`) are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [4.0.2] - 2026-12-25

Monotonic patch release (`APP_VERSION = "4.0.2"`, Android `versionCode = 37`) rolling out the **Caliber Design System v2.0** (`caliber-v1`, `#199`) across Android icons, brand registry, and documentation while preserving `org.automatest.chaoscontrol` `applicationId`, RSA-4096 signing continuity, and `MAX_APPROVALS = 1`.

### Changed

- **Caliber Design System v2.0 Android Adaptive, Monochrome & Status Icons (`#199`):** Replaced legacy `#06080D` Quantum Mandate + `CONTROL` sub-badge launcher assets with pure-symbol `caliber-v1` Anodized Titanium (`#526378`) + Deep Navy (`#00335C`) clasps interlocking around a Cyber Garnet (`#C4162A`) diamond lock on `#FFFFFF` Calm Canvas (`0%` Sapphire `#005596`), `#000000` Android 13–16 Material You monochrome silhouette, and `24x24dp` transparent `#FFFFFF` notification/Quick Settings glyph.
- **Brand Registry & Animated Bridge Diagram (`docs/brand/`, `README.md`):** Added `docs/brand/{BRAND.md,brand-manifest.json,symbol-primary.svg,lockup-light.svg,lockup-dark.svg,favicon.svg,play-store-512.png,bridge-architecture.svg}` synced byte-for-byte with `AutomatestHQ/chaos-engine#1270`, full-bleed `512x512` opaque `#FFFFFF` Play Store icon, and reduced-motion-safe E2EE Relay / Drive Queue Bus diagram.

## [4.0.0] - 2026-12-21

Published as signed tag `v4.0.0` at commit `1c48df7` with GitHub Release assets and `SHA256SUMS.txt` (`#44`). Android `versionCode` bumps from `34` to `35`. The owner closed physical-check issues `#47` and `#48`, and umbrella `#31`, as completed on 2026-12-21, then instructed publish. Public-launch epic `#46` is closed. Legacy `MohabMohie/chaos-control` stays private and is archived permanently.

### Breaking Changes

- **Zero hardcoded personal defaults (PR `#56`, closing `#41`):** Personal hosted relay URLs and personal device nicknames were removed from code defaults; `--relay-url` / `CHAOS_RELAY_URL` must now be supplied explicitly.
- **Canonical unified monorepo (PR `#56`, closing `#14`, `#42`):** Android (`android-app/`), Desktop (`desktop-agent/`), Blind E2EE Relay (`relay-server/`), and shared Core/Security (`core/`, `security/`) converge under one repository; `relay-server/render.yaml` declares `rootDir: relay-server`.
- **Two-Gate Approval UX & relay `/goal` gate (PR `#69`, closing `#29`, `#43`):** Adopts [ADR-005](docs/ADR-005-two-gate-approval-and-byok-providers.md) (`MAX_APPROVALS = 1` preserved on execution leases; `TOTAL_CAMPAIGN_APPROVALS_MAX = 2`, `0` mid-run/post-run prompts). Plaintext `/goal` and Drive `goal` tasks fail closed with `HTTP 403 LEGACY_GOAL_DISABLED` unless explicitly opted in with `CHAOS_ALLOW_LEGACY_GOAL=1` and `CHAOS_REQUIRE_E2EE_V2` unset.

### Added

- **v4.2 zero-trust, sandbox, and capture waves (mega PR `#136`; owner closed `#31`/`#47`/`#48` on 2026-12-21; `v4.0.0` published; `#46` closed):**
  - RFC 9449 DPoP proofs, derived node HMAC tokens, PAM Entitlement/Grant split, Cedar forbid>permit, WORM hash-chained audit, MCP Host DNS-rebinding `403`, AIMD/redirect guards (`#128`).
  - Cross-OS sandbox runner, ACP stdio multiplexer, permission-subset invariant, session resurrection, PTY/ConPTY backpressure (`#126`).
  - HUD-excluded capture backends with fail-closed non-local OS grabs, mobile streaming TTL, playbook actCache, Android spatial selectors and canonical window-root order (`#79`).
  - Live-path follow-up: 64-bit MIT-SHM capture, WebSocket DPoP, entitlement permits on seal/run, fail-closed action policy, persistent session locks, WORM chain reload, sandboxed `cli.exec_scoped`, and daemon wave/session wiring.
  - Sandbox preflight probes bwrap when AppArmor userns restriction is on, and CI enables bubblewrap so scoped CLI tests run inside the sandbox.
  - Remaining-wave follow-up: relay HTTP `401` denials append WORM `PERIMETER_TRANSPORT` audit records (`#128`); the desktop daemon starts the ACP worker mux runtime (`#126`); Win32 HUD capture applies `WDA_EXCLUDEFROMCAPTURE` and macOS/Wayland grabs stay fail-closed without verified exclusion (`#79`); upfront 3D SPDX/VRAM lease admission and MCP raw-exec socket policy (`#139`).
  - Review follow-up: default relay audit writes into a private nested directory; 3D/MCP gates run before `seal_lease` and on live `item_groups`; bare `9876` argv is denied; symbolic Win32 HUD ids resolve to window handles; ACP `cli.exec_scoped` turns open a mux worker.
  - Review 2 follow-up: nested `item_groups` TRELLIS/MCP plans are denied before seal; MCP `argv` and `env.PORT=9876` are denied; relay audit write failures are no longer silent; live ACP `cli.exec_scoped` starts a session and writes `mux.jsonl`.
  - Open-issue follow-up: render-worker `-pgid` teardown, loopback bind, and telemetry defaults (`#140`); Cedar MCP `arg_*` flattening, fail-risky hint cache, host-gateway deny, and LSP heap/lock lifecycle (`#141`); ephemeral token broker and lease-exit billing stop (`#143`); RFC-3986 browser domain guard, vault secret typing, and pipe-EOF watchdog (`#144`); realpath ignore guard, exact patch applier, CSWSH Origin gate, and MCP schema pin (`#145`). `#79` remains referenced for live Win32/macOS/Wayland HUD capture that this X11 host cannot prove.
  - Terminal overlay publishers: live `--status-json` and `terminal-hud.json` emit secret-free `diff_state`, `memfs`, and `otel`, plus `subordinate` when a child or shadow snapshot exists. Desktop handlers `subordinate.cancel`, `workspace.shadow_restore`, `memfs.recompile`, and `otel.loop_halt` stay fail-closed without the mTLS 1.3 pin.
  - Overlay review follow-up: ACP cancel uses the live worker pid, overlay-directory symlinks fail closed, HUD previews redact passwords and personal paths, and live status captures a shadow snapshot for restore.
  - Overlay review 2 follow-up: overlay-directory symlink restore and halt fail closed, cancel waits until the child is actually stopped, HUD redacts password words and `/root`/`~/` paths, live `--status-json` snapshots the current workspace, and MCP headless matching uses whole tokens so ordinary `cli.exec_scoped` paths are not denied.
  - Review follow-up: public relay `/ws` accepts a DNS Host header and still denies a mismatched browser Origin; vault secret typing requires scheme, host, and port to match.
  - Live-path follow-up: MCP `tools/call` now runs Cedar `arg_*` checks and schema pins; local MCP HTTP uses the CSWSH secret gate; browser secret typing, CLI ignore/cwd, sandbox process groups, and lease-exit token teardown call the same helpers.
  - Remaining live-path follow-up: nested Cedar args flatten as `arg_*_present`; token mint sends `x-goog-api-key`; redirects are re-authorized; vault typing requires an explicit origin; six secret encodings are redacted; sandbox spawn uses the process-group supervisor; ACP workers take the LSP workspace lock.
- **v4.1 live desktop, graph, supply-chain, and NLE guardrails (mega PR; owner closed `#31`/`#47`/`#48` on 2026-12-21; `v4.0.0` published; `#46` closed):**
  - Dual-slot QR pairing helpers, `--status-json`, and `--simulate-mobile-peer` (`#77`).
  - AG-UI interrupt-to-lease bridge and relay `require_user_confirmation` mapping (`#78`).
  - HUD-excluded capture, scene_revision fencing, physical takeover, ADR-007 confirm gate (`#81`–`#84`).
  - Voice duplex quota guard, OsPredicate/VRAM worker gate, 6-tool live MCP, bench/doctor JSON (`#85`–`#88`).
  - Vault slots, known-defect checkpoints, bounded L6 healing, and `block_hosts` (`#90`, `#91`).
  - Visual preflight, RFC 8785 idempotency, timeout fingerprint reconcile, JWS bundle manifests (`#108`–`#110`).
  - Workstation `codegraph.explore`, blast-radius digest sealing, graph/scene co-fencing (`#112`–`#114`).
  - Per-resource JWS drift checks, archive ceilings, GPU readiness sizer, LP/homoglyph shield (`#116`–`#118`).
  - Loopback OBS capture and root-confined NLE batch runner (`#121`, `#122`).
- **Unified Tool Gateway & 6-Provider BYOK (PR `#69`, closing `#29`, `#43`):**
  - `core/tool_registry.py`: pure-stdlib single source of truth exporting deterministic Gemini, OpenAPI 3.1, MCP, and OpenAI schemas with 1:1 `security/chaos_crypto.py` parity verification.
  - `mcp_server.py`: fail-closed MCP gateway (`stdio` default, optional loopback `127.0.0.1` HTTP with constant-time bearer auth, device/revocation/replay bindings, `30s` skew alignment).
  - `core/planner_adapter.py`: stdlib-only client-side BYOK layer supporting `gemini`, `openai`, `anthropic`, `openrouter`, `xai`, and `local_openai_compat` with header-only auth, redirect blocking, secret redaction, and `norm1000` coordinate validation.
  - [ADR-005](docs/ADR-005-two-gate-approval-and-byok-providers.md) and runtime introspection (`device.capabilities`, `device.guide`).
- **Desktop Control, Pairing Lock & Doctor Taxonomy (PR `#67`, closing `#28`, `#30`):**
  - Closed AT-SPI2 / Windows UIA / macOS AX action and redaction gaps, `blocked_apps.json` enforcement, `focus_stolen` checks, `ui.drag`, and `shaft-cli` browser actions.
  - Layered `doctor` diagnostics taxonomy, secret scrubbing, and `ZeroPcPairingManager` single-instance lock hardened against TOCTOU.
- **Android Control Fallback, Policy & Display State (PR `#63`, closing `#27`, `#49`):**
  - Hybrid `AccessibilityService` fallback, `ui.paste_text` with clipboard overwrite gating, pure-JDK control helpers, `OwnerPolicy.java` wiring (`blocked_packages`, pause state), deeplink filtering, and honest `display_state_known` reporting.
- **Build, Relay Container & `safe_fs` Hardening (PR `#61`, closing `#58`, `#59`):**
  - Added `relay-server/Dockerfile`, `.dockerignore`, Shizuku SHA-256 pinning (`android-app/shizuku-13.1.5.sha256`), `build-apk.sh --verify-only`, bundle parity alignment in `verify_desktop_bundle.py`, service manifest hardening, and `core/safe_fs.py` IO hardening across CLI/client paths.
- **Public Governance, Strategy Matrix & Reproducible Release Prep (Round 5, `#60`, `#45`, `#44` prep):**
  - Added `SECURITY.md`, `CONTRIBUTING.md`, `CHANGELOG.md`, `CODE_OF_CONDUCT.md`.
  - Added [docs/COMPETITOR_MATRIX.md](docs/COMPETITOR_MATRIX.md) distilled from `#45` against live shipped state.
  - Added [docs/RELEASE_NOTES_v4.0.0.md](docs/RELEASE_NOTES_v4.0.0.md) (release notes, Option A/B bootstrap, `#31`/`#46` owner checklists).
  - Added `scripts/release/build_v4_release_assets.py` generating deterministic reproducible tarballs (desktop, relay, unsealed android source, tool schemas) and `SHA256SUMS.txt` without network calls, tags, or secrets.
  - Added `tests/test_r5_docs_and_release_prep.py` verifying docs, relative links, frozen literal comment, version alignment, and byte-identical release tarballs.

### Changed

- Bumped `core/version.py` (`APP_VERSION = "4.0.0"`, `APP_VERSION_CODE = 35`) and `android-app/src/main/AndroidManifest.xml` (`versionName="4.0.0"`, `versionCode="35"`).
- Refreshed stale `v3.1.0`/`v3.1.1` module docstrings in `core/device_registry.py`, `scripts/chaos_control.py`, `desktop-agent/chaos_desktop_daemon.py`, and `desktop-agent/install_service.py` (`#60`).
- Documented the frozen `"ChaosControl-SealedDefaults-v3.1.1|"` migration-safety invariant in `android-app/src/main/java/org/automatest/chaoscontrol/ChaosConfigStore.java` (literal unchanged).
- Updated `README.md` and `skills/chaos-control/SKILL.md` to `v4.0.0` (`versionCode=35`), cross-linking governance docs, `ADR-001`..`ADR-005`, `COMPETITOR_MATRIX.md`, and `RELEASE_NOTES_v4.0.0.md`.

### Security

- Closed Round 1–4 adversarial review findings across `PR #61`, `PR #63`, `PR #67`, and `PR #69`.
- Follow-up non-blocking hardening for `#62`, `#64`, `#68`, and `#70` landed in PR `#73` and those issues are closed.

## [3.2.0] - 2026-12-19

Full Desktop + Android autonomy program (`ADR-004`, Android `versionCode=34`) plus pre-public convergence (`PRs #35`–`#56`).

### Added

- **Pre-public monorepo convergence (PR `#56`, closing `#14`, `#41`, `#42`):** Full relay superset sync with `check_relay_parity.py --include-private`, hardened `check_zero_pii.py`, removed personal defaults/endpoints, and added `rootDir: relay-server` to `relay-server/render.yaml`.
- **Safety wiring & real desktop errors (PR `#55`):** Removed fake-success `ok: True` desktop no-ops, added `core/task_file.py`, wired `core/risk_gate.py` + `core/audit_log.py` into `core/campaign_runner.py`, and taint-wrapped desktop `tree`/`browser.dom` reads.
- **Cycle 1 fixes & relay parity (PR `#54`, closing `#50`–`#53`):** Fixed Python 3.11 `asyncTearDown` CI race, added Luhn PAN redaction, `desktop.readiness` lookup improvements, flat `steps[]` `on_fail=skip_and_record` + scrub-before-truncate, and landed core code for `#47` (`display_group: 0`) and `#48` (trampoline recovery). The owner later closed those physical-check issues as completed on 2026-12-21.
- **Crypto strictness & Python 3.11 CI matrix (PR `#35`, PR `#40`, closing `#25`):** Strict DER/SPKI/OID checks, `campaign_lease` header bounds, TTL parity, and ECDH/Phase-0 parity hardening.
- **Desktop outbound WS & browser engine (PR `#39`, closing `#34`):** Outbound `/ws?slot=desktop`, real Playwright/`shaft-cli` `BrowserSessionManager`, `export-vault-bundle`, and Drive slot parity.
- **Safety primitives (PR `#38`):** Stdlib `core/risk_gate.py`, `0600` `core/audit_log.py`, taint envelope, and `OwnerPolicy.java`.
- **Pure-JDK Android helpers (PR `#37`, closing `#26`, `#33`):** `SwipeValidator.java` and `RelayReconnectStateMachine.java`.
- **Relay parity hardening (PR `#36`):** Converged `relay-server/` with standalone relay hardening and AST parity gate.
- **Earlier v3.2.0 waves (PRs `#13`, `#18`, `#21`–`#24`, `#32`):** Warm Shizuku `UserService` lease (`90s` watchdog), trampoline recovery, `ChaosGuideOverlayManager` HUD, Wayland Portal `0600` `restore_token`, 6-clock `clocks_ms` + masked SoM observation, portable `skills/chaos-control/` package, `core/safe_fs.py`, `cloudflare-worker/` deprecation (`HTTP 410`).

## [3.1.1] - 2026-12-18

Android `versionCode=33`, Relay `v1.3.0` ops hardening (`PR #7`, `PR #8`).

### Added

- Hard Single-Upfront-Approval Law (`MAX_APPROVALS = 1`, `ADR-003`, PR `#8`).
- In-place APK upgrade E2EE & device SPKI auto-sync (`ChaosConfigStore.java`, frozen `"ChaosControl-SealedDefaults-v3.1.1|"` prefix) preserving custom nickname, theme, and display preferences.
- Pre-heartbeat disconnect race fix, `0o700` bus alignment, and v3.1.1 ops updates (PR `#7`).

## [3.1.0] - 2026-12-18

Multi-device presence, sealed desktop upgrader, and node diagnostics (`PR #2`).

### Added

- Signed 2-slot `DeviceRegistry` (`core/device_registry.py`), live multi-device presence (`GET /devices`, `POST /devices/heartbeat`, `POST /devices/rename`, `POST /devices/disconnect`).
- Sealed desktop upgrader (`upgrade-desktop.sh`, `scripts/ci/verify_desktop_bundle.py`), legacy relay migration, and `doctor` diagnostics (PR `#2`).
- Android 15/16 edge-to-edge `WindowInsets`, conditional `Open ChaosTerminal` launcher integration, and adaptive `CONTROL` sub-badge icons.
