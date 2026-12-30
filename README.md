<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/brand/chaos-control-lockup-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="assets/brand/chaos-control-lockup-light.svg">
    <img alt="Chaos Control Caliber Design System v2.0 wide-header lockup" src="assets/brand/chaos-control-lockup-light.svg" width="720" height="160">
  </picture>
</p>

# Chaos Control v4.0.3 (by Automatest)

Zero-trust, multi-device, zero-popup background automation monorepo (`AutomatestHQ/chaos-control`) for **Android 12–17+ (`VirtualDisplay` via Shizuku `uid 2000` + hybrid `AccessibilityService` fallback)** and **Standalone Linux / Windows / macOS Desktops (`AT-SPI2` / `UIA` / `AX` + `shaft-cli`)**, protected by owner-locked `ChaosEnvelope v3` (`ECDSA-P256 + HKDF-SHA256 + AES-256-GCM`), **Two-Gate Approval UX ([ADR-005](docs/ADR-005-two-gate-approval-and-byok-providers.md))**, a unified multi-assistant tool gateway (`core/tool_registry.py`, `mcp_server.py`), and client-side 6-provider BYOK planning (`core/planner_adapter.py`).

> **Release status:** Current codebase baseline is **`v4.0.3`** (Android `versionCode=38`), adopting the **Caliber Design System v2.0** (`caliber-v1` pure-symbol interlocking clasp + diamond lock mark; see [docs/brand/BRAND.md](docs/brand/BRAND.md)) while preserving `org.automatest.chaoscontrol` `applicationId`, RSA-4096 signing continuity, and `MAX_APPROVALS = 1`. Signed release [`v4.0.0`](https://github.com/AutomatestHQ/chaos-control/releases/tag/v4.0.0) (`versionCode=35`, commit `1c48df7`) remains published with GitHub Release assets and `SHA256SUMS.txt`. `#57` Render cutover is closed (archived `MohabMohie/chaos-control-relay` kept intact per owner decision 2026-12-20). The `main-protection` ruleset is active. Legacy `MohabMohie/chaos-control` stays private and is archived permanently. See [docs/RELEASE_NOTES_v4.0.0.md](docs/RELEASE_NOTES_v4.0.0.md) for the `#31` hardening review summary, reproducible asset checksums, and checklists.

## Live Mobile Demos (Caliber Design System v2.1)

| Android (OnePlus 13) | iOS (iPhone Simulator · xtool) |
| :---: | :---: |
| ![Chaos Control Android demo on OnePlus 13](docs/media/android-demo.gif)<br>[Preview PNG](docs/media/android-preview.png) | ![Chaos Control iOS demo on iPhone Simulator](docs/media/ios-demo.gif)<br>[Preview PNG](docs/media/ios-preview.png) |
| Real OnePlus 13 (`1080×2376`): Shizuku VirtualDisplay engine, live `CONNECTED · Tunnel` relay toggles & dual-mode Obsidian/Light Caliber v2.1 theme switching. | Real iPhone 16 Simulator (`.github/workflows/ios-simulator-demo.yml`, zero Apple secrets): native SwiftUI `ios-app` staging `wss://relay.example.com/ws` → `Ready · Relay` & Single-Upfront Approval Gate (`MAX_APPROVALS = 1`). |

## Architecture Overview (`v4.0.3` + `Relay v1.3.0`)

<p align="center">
  <img src="docs/brand/bridge-architecture.svg" alt="Chaos Control v4.0.3 Zero-Trust Multi-Device E2EE Relay and Drive Queue Bus Architecture" width="920">
</p>

```text
+----------------------------------------+   Signed & Encrypted ChaosEnvelope v3    +----------------------------------------+
|  Owner Vault, CLI & Unified Gateway    |  (target_nickname + target_slot +        |  Blind E2EE Cloud Relay v1.3.0 / Bus   |
|  - ./chaos-control init-and-seal       |   device_spki_sha256 + steps_sha256)     |  - Edge ECDSA Verify (Zero AES Key!)   |
|  - ./chaos-control enroll-desktop      | ---------------------------------------> |  - GET /devices, POST /devices/rename  |
|  - core/tool_registry.py + mcp_server  |   ADR-005 Two-Gate (MAX_APPROVALS = 1)   |  - POST /devices/heartbeat (45s TTL)   |
|  - core/planner_adapter.py (6 BYOK)    |   (Zero Mid-Run / Post-Run Popups!)      |  - POST /devices/disconnect            |
+----------------------------------------+                                          +--------+----------------------+--------+
                                                                                             |                      |
                                                                      +----------------------+                      +----------------------+
                                                                      v                                                                    v
                                            +--------------------------------------------------+  +--------------------------------------------------+
                                            |  Slot 1: Sealed Android APK (v4.0.3, code 38)    |  |  Slot 2: Standalone Desktop Node (v4.0.3)        |
                                            |  org.automatest.chaoscontrol (Caliber v2.0 icon) |  |  Linux (AT-SPI2/Wayland) | Win (UIA) | macOS (AX)|
                                            |  - Hybrid a11y fallback + ui.paste_text          |  |  - Non-focus-stealing act_background + ui.drag   |
                                            |  - OwnerPolicy + blocked_packages + honest state |  |  - blocked_apps.json + 15s heartbeat + doctor    |
                                            |  - In-Place Upgrade E2EE & Device SPKI Auto-Sync |  |  - ScopedCliRunner (argv list, shell=False)      |
                                            +--------------------------------------------------+  +--------------------------------------------------+
```

## Key Capabilities in `v4.0.0`

- **Two-Gate Approval UX & Execution Lease (`ADR-003` + `ADR-005`):** Preserves `MAX_APPROVALS = 1` on every execution-gate `CampaignApprovalLease` (`BatchApprovalLease`), adds optional Gate 1 discovery scope approval (`MAX_DISCOVERY_GATE_APPROVALS = 1`, `TOTAL_CAMPAIGN_APPROVALS_MAX = 2`), enforces `0` mid-run/post-run prompts, and defers unexpected UI drift in `unexpected_findings[]`.
- **Unified Multi-Assistant Tool Gateway (`core/protocol_manifest.json`, `core/tool_registry.py`, `mcp_server.py`):** Single-source `core/protocol_manifest.json` (`57` tool specs / `53` desktop-allowed v3 commands, enforced by `scripts/codegen/sync_protocol_manifest.py --check`) exporting deterministic Gemini, OpenAPI 3.1, MCP, and OpenAI schemas verified 1:1 against `security/chaos_crypto.py`, `desktop-agent/shaft_mcp_client.py` (`ShaftMcpClient`), fail-closed `stdio` / loopback `127.0.0.1` MCP hosting, and runtime introspection (`device.capabilities`, `device.guide`).
- **Client-Side 6-Provider BYOK (`core/planner_adapter.py`):** Zero mandatory vendor SDKs (`urllib.request` stdlib only) for `gemini`, `openai`, `anthropic`, `openrouter`, `xai`, and `local_openai_compat` — header-only auth, redirect blocking, secret redaction, and `norm1000` coordinate validation. Zero LLM keys are required on the blind relay (`/goal` fails closed with `HTTP 403 LEGACY_GOAL_DISABLED` unless explicitly opted in).
- **Android `v4.0.0` (`versionCode=35`):** Warm Shizuku `UserService` lease (`90s` watchdog), hybrid `AccessibilityService` fallback, `ui.paste_text` with clipboard overwrite gating, `OwnerPolicy.java` (`blocked_packages`, Quick Settings pause epoch revocation), deeplink filtering, Display-0 click-through `ChaosGuideOverlayManager` HUD + foreground attach, honest `-1` / `display_state_known: false` state reporting (`#47`), post-recovery window verification (`#48`), edge-to-edge `WindowInsets`, conditional `Open ChaosTerminal` ([ADR-006](docs/ADR-006-chaos-terminal-handoff.md)), and frozen `"ChaosControl-SealedDefaults-v3.1.1|"` in-place upgrade auto-sync.
- **Multi-Device, Desktop & Offline Sealing (`v4.0.0` / Skill `v4.1`):** Non-focus-stealing `desktop.act_background` (`AT-SPI2` / `UIA` / `AXUIElement`), Wayland Portal `0600` `restore_token` + `libei` fallback, `blocked_apps.json`, `ui.drag`, `desktop-agent/guide_hud.py`, `desktop-agent/ios_companion.py`, `shaft-cli` browser ops, `300s` heartbeated leases, 3-tier playbooks, `agent-client/offline_drive_sealer.py` + Drive Queue Bus docs, layered `doctor` taxonomy, secret scrubbing, and `ZeroPcPairingManager` single-instance lock.
- **Zero-Trust Supply Chain & Reproducible Release Prep:** `relay-server/Dockerfile`, pinned `android-app/shizuku-13.1.5.sha256`, `build-apk.sh --verify-only`, `core/safe_fs.py` (`O_NOFOLLOW | O_NONBLOCK`, `0600` atomic writes), 40-char SHA GitHub Action pinning, and deterministic `scripts/release/build_v4_release_assets.py`.

## Quick Start — Interactive Setup & Signing (Linux / macOS / Windows)

Run one command to interactively install the **Chaos Control** companion server, build/sign your personal Android APK, or sideload the verified CalVer iOS `.ipa` via **`xtool`** (`xtool auth && xtool install <ipa>` — **zero Apple `Xcode.xip` required**!):

**Linux / macOS / WSL2 (single-line deterministic command):**

```bash
git clone https://github.com/AutomatestHQ/chaos-control.git && cd chaos-control && python3 scripts/install_and_sign.py
```

**Windows PowerShell (single-line deterministic command):**

```powershell
git clone https://github.com/AutomatestHQ/chaos-control.git; Set-Location chaos-control; py -3 scripts/install_and_sign.py
```

> Already inside a cloned repo? Run `python3 scripts/install_and_sign.py` (or `./scripts/install_companion_and_mobile.sh` / `.\scripts\install_companion_and_mobile.ps1`). Supports `[1] Companion Server`, `[2] Signed Android APK`, `[3] Signed iOS IPA`, `[4] Companion + APK`, `[5] All`, plus `--non-interactive` and `--dry-run`.

**Single-line baby-steps agentic prompt (paste into any AI coding agent):**

```text
Clone https://github.com/AutomatestHQ/chaos-control (or use my current checkout), run `python3 scripts/install_and_sign.py --dry-run --json` first to inspect my OS and missing prerequisites, then guide me step-by-step in plain baby steps—asking ONLY for the minimum missing values (kept strictly in local env vars, never committed)—to install the Chaos Control companion server and build/sign my Android APK or install the SHA-256-verified iOS .ipa via xtool without needing Xcode.xip.
```

### Advanced Zero-Default Manual CLI Bootstrap

Hardcoded personal relay URLs and device nicknames are removed. Supply your own values explicitly:

```bash
export CHAOS_RELAY_URL="https://your-relay.example.com"
export CHAOS_RELAY_WS_URL="wss://your-relay.example.com/ws"
export CHAOS_KS_PASS="<your-keystore-password>"
export CHAOS_RELAY_SECRET="<your-64-hex-relay-hmac-secret>"

./chaos-control init-and-seal \
  --owner-email you@example.com \
  --existing-p12 ~/.chaos-control/secrets/android_release_keystore.p12 \
  --keystore-alias chaoscontrol_owner \
  --relay-url "$CHAOS_RELAY_URL" \
  --relay-ws-url "$CHAOS_RELAY_WS_URL" \
  --relay-secret-env CHAOS_RELAY_SECRET \
  --device-nickname phone \
  --output dist/chaos-control-v4.0.0.apk
```

### Multi-Device Enrollment, Reconnect & Pre-Authorized Dispatch

```bash
# Enroll a Linux, Windows, or macOS workstation with live relay presence
./chaos-control enroll-desktop --nickname desktop --platform linux --relay-url "$CHAOS_RELAY_URL" --aliases pc,workstation --install-service

# Re-enable a desktop after disconnecting it from the Chaos Control mobile app
./chaos-control reconnect-desktop --relay-url "$CHAOS_RELAY_URL"

# Inspect active slots & diagnostics
./chaos-control devices
./chaos-control doctor --json

# Dispatch a pre-authorized multi-step batch (single execution lease, zero runtime popups)
./chaos-control dispatch \
  --target desktop \
  --task-json '{"steps":[{"cmd":"browser.open","headless":true},{"cmd":"browser.navigate","url":"https://docs.automatest.org"},{"cmd":"browser.close"}]}' \
  --output /tmp/task-desktop-01.json
```

See [docs/RELEASE_NOTES_v4.0.0.md](docs/RELEASE_NOTES_v4.0.0.md) for Option A (coding agent prompt) and Option B (one-line shell bootstrap).

## Repository Layout

| Directory / File | Component | Description |
| :--- | :--- | :--- |
| `chaos-control` & `scripts/chaos_control.py` | Multi-Device Sealer & Router CLI | `init-and-seal`, `pair-phone`, `enroll-desktop`, `reconnect-desktop`, `devices`, `dispatch`, `revoke`, `learn-digest`, `seal-task`, `self-test`, `bundle-desktop`, `doctor`. |
| `core/` | Shared Core & Gateway | `version.py`, `safe_fs.py`, `protocol_manifest.json` (`57`/`53` specs), `device_registry.py`, `nickname_router.py`, `risk_gate.py`, `audit_log.py`, `campaign_runner.py`, `task_file.py`, `tool_registry.py`, `planner_adapter.py`, `learning_engine.py`. |
| `security/chaos_crypto.py` | Zero-Trust Crypto Engine (`v2` + `v3`) | `ChaosEnvelope v2/v3`, `BatchApprovalLease`, `CampaignApprovalLease`, slot-aware allowlists, taint wrapping, Zero-PC pairing crypto. |
| `mcp_server.py` | MCP Gateway | Fail-closed `stdio` (default) or loopback `127.0.0.1` HTTP server exposing Phase 0 read-only tools and signed campaign execution. |
| `android-app/` | Android Shizuku Agent (`v4.0.3`) | `org.automatest.chaoscontrol` (`versionCode=38`), Caliber v2.0 adaptive/monochrome/status icons, hybrid a11y fallback, Display-0 foreground attach, `OwnerPolicy` + Quick Settings pause epoch revocation, `build-apk.sh --verify-only`, `shizuku-13.1.5.sha256`, unsealed templates. |
| `ios-app/` | Native `xtool` + SwiftPM iOS App | `org.automatest.chaoscontrol` (`Package.swift`, `xtool.yml`, zero-macro `Support/Info.xtool.plist` with `DTPlatformName=iphoneos`), Caliber v2.1 obsidian-first SwiftUI Tier-1 client (`MAX_APPROVALS = 1`), zero-secret `macos-15` `.ipa` CI builds & `xtool install` sideloading. |
| `scripts/install_and_sign.py` | Cross-OS Interactive Setup & Signer | Stdlib-only (`+0` deps) Linux/macOS/Windows interactive menu (`[1]..[5]`, `--non-interactive`, `--dry-run`) + `scripts/install_companion_and_mobile.{sh,ps1}` wrappers. |
| `assets/brand/` & `assets/fonts/caliber-duo/` | Caliber Duo v1.0.0 Assets (`#233`) | Verified `chaos-control-lockup-{light,dark}.svg` (`1077.8x240`, `caliber-v1`), full Caliber Duo v1.0.0 suite (4/4 `.woff2`, 4/4 `.ttf`, `caliber-duo.css` weights `400/500/600/700`, `caliber-duo-font-manifest.json`), and Android `android-app/src/main/res/font/caliber_*.ttf`. |
| `docs/brand/` | Caliber v2.0 Brand Registry (`caliber-v1`) | Canonical `symbol-primary.svg`, `lockup-light.svg`, `lockup-dark.svg`, `favicon.svg`, `play-store-512.png`, animated `bridge-architecture.svg`, `BRAND.md`, and SHA-256 `brand-manifest.json`. |
| `desktop-agent/` | Standalone Desktop & iOS Companion (`v4.0.0`) | `chaos_desktop_daemon.py`, `shaft_mcp_client.py` (`ShaftMcpClient`), `shaft_mcp_bridge.py`, `guide_hud.py`, `ios_companion.py`, `install_service.py` (least-privilege Linux/Windows/macOS manifests). |
| `agent-client/` | Offline Drive Sealer | `offline_drive_sealer.py` and Drive Queue Bus client helpers. |
| `relay-server/` | Blind E2EE Cloud Relay (`v1.3.0`) | Standalone pure-stdlib `asyncio` WSS/HTTPS relay (`300s` heartbeated leases), `Dockerfile`, `render.yaml` (`rootDir: relay-server`). |
| `scripts/codegen/` | Protocol Manifest Parity | `sync_protocol_manifest.py --check` validating `core/protocol_manifest.json` drift. |
| `scripts/release/build_v4_release_assets.py` | Deterministic Release Builder | Reproducible tarballs (desktop, relay, unsealed android source, tool schemas) + `SHA256SUMS.txt` (zero secrets/APKs/network/tags). |
| `scripts/ci/` | CI Security & Parity Gates | `check_zero_pii.py`, `check_single_approval_law.py`, `check_relay_parity.py`, `verify_desktop_bundle.py`. |
| `skills/chaos-control/` | Portable Skill Package (`v4.1`) | Portable `SKILL.md` and protocol reference enforcing `MAX_APPROVALS = 1`. |

## Self-Hosted Blind E2EE Relay

Deploy `relay-server/` directly from this monorepo using `relay-server/render.yaml` (Blueprint Path `relay-server/render.yaml`, `rootDir: relay-server`, health check `/healthz`, all secrets `sync: false`) or `relay-server/Dockerfile`. Render cutover (`#57`) is closed; the archived `MohabMohie/chaos-control-relay` repository is kept intact (owner decision 2026-12-20).

> **Deprecated (`cloudflare-worker/`):** The legacy single-phone Cloudflare Worker relay is disabled (`HTTP 410 Gone`, `DEPRECATED_RELAY`). Deploy `relay-server/chaos_control_relay.py` instead.

## Documentation & Governance

- **Governance:** [SECURITY.md](SECURITY.md) | [CONTRIBUTING.md](CONTRIBUTING.md) | [CHANGELOG.md](CHANGELOG.md) | [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) | [LICENSE](LICENSE)
- **Architecture Decision Records:**
  - [ADR-001: Zero-Trust Sealed Pairing (`ChaosEnvelope v2`)](docs/ADR-001-zero-trust-sealed-pairing.md)
  - [ADR-002: Multi-Device Zero-Popup & Self-Learning](docs/ADR-002-v3-multidevice-zero-popup-self-learning.md)
  - [ADR-003: Hard Single-Upfront-Approval Law (`MAX_APPROVALS = 1`)](docs/ADR-003-single-upfront-approval-law.md)
  - [ADR-004: Full Desktop + Android Autonomy](docs/ADR-004-v3-2-full-autonomy-cleanroom-parity.md)
  - [ADR-005: Two-Gate Approval UX & 6-Provider BYOK](docs/ADR-005-two-gate-approval-and-byok-providers.md)
  - [ADR-006: Chaos Control <-> Chaos Terminal Session Handoff](docs/ADR-006-chaos-terminal-handoff.md)
- **Brand Identity:** [docs/brand/BRAND.md](docs/brand/BRAND.md) | [docs/brand/brand-manifest.json](docs/brand/brand-manifest.json)
- **Strategy & Release:** [COMPETITOR_MATRIX.md](docs/COMPETITOR_MATRIX.md) | [RELEASE_NOTES_v4.0.0.md](docs/RELEASE_NOTES_v4.0.0.md)

## Verification & Test Suite

```bash
python3 scripts/ci/check_zero_pii.py
python3 scripts/ci/check_single_approval_law.py
bash -n upgrade-desktop.sh android-app/build-apk.sh
python3 scripts/codegen/sync_protocol_manifest.py --check
python3 scripts/ci/check_relay_parity.py --relay relay-server/chaos_control_relay.py
python3 scripts/ci/verify_desktop_bundle.py --verify-temp
PYTHONPATH=.:relay-server python3 -W error::SyntaxWarning -m unittest discover -s relay-server/tests -v
PYTHONPATH=.:relay-server python3 -W error::SyntaxWarning -m unittest discover -s tests -v
```

## License

MIT License — Copyright (c) 2026 Automatest. See [LICENSE](LICENSE).

- **[ChaosCut](https://github.com/AutomatestHQ/chaos-cut)** — Brand-clean agentic video, motion-graphics, studio voice de-echo, and 9:16 Shorts / 16:9 course studio.
