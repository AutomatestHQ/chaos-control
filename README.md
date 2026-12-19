# ChaosControl v3.2.0 (by Automatest)

Zero-Trust, multi-device, zero-popup background automation engine (`AutomatestHQ/chaos-control`) for **Android 12–17+ (`VirtualDisplay` via Shizuku `uid 2000`)** and **Standalone Linux / Windows / macOS Desktops (`shaft-cli` & `shaft-mcp`)**, protected by owner-locked `ChaosEnvelope v3` (`ECDSA-P256 + HKDF-SHA256 + AES-256-GCM`) end-to-end encryption, Single-Approval `BatchApprovalLease`, live multi-device presence management (`ChaosControl Relay v1.3.0`), and zero-PII continuous self-learning playbooks.

## Architecture Overview (`v3.2.0` + `Relay v1.3.0`)

```text
+----------------------------------------+   Signed & Encrypted ChaosEnvelope v3    +----------------------------------------+
|      Owner Vault & CLI Router          |  (target_nickname + target_slot +        |  Blind E2EE Cloud Relay v1.3.0 / Bus   |
|  - ./chaos-control init-and-seal       |   device_spki_sha256 + steps_sha256)     |  - Edge ECDSA Verify (Zero AES Key!)   |
|  - ./chaos-control enroll-desktop      | ---------------------------------------> |  - GET /devices, POST /devices/rename  |
|  - ./chaos-control reconnect-desktop   |   Approve Once -> BatchApprovalLease     |  - POST /devices/heartbeat (45s TTL)   |
|  - ./chaos-control dispatch            |   (Zero Per-Step Runtime Popups!)        |  - POST /devices/disconnect            |
+----------------------------------------+                                          +--------+----------------------+--------+
                                                                                             |                      |
                                                                      +----------------------+                      +----------------------+
                                                                      v                                                                    v
                                            +--------------------------------------------------+  +--------------------------------------------------+
                                            |  Slot 1: Sealed Android APK (v3.2.0, code 34)    |  |  Slot 2: Standalone Desktop Node (v3.2.0)        |
                                            |  org.automatest.chaoscontrol + CONTROL Sub-Badge |  |  Linux (AT-SPI2/Xvfb) | Win (UIA) | macOS (AX)   |
                                            |  - In-Place Upgrade E2EE & Device SPKI Auto-Sync |  |  - 15s Relay Heartbeat + Auto-Rename Sync        |
                                            |  - Android 15/16 Edge-to-Edge WindowInsets       |  |  - Remote Disconnect Pause + reconnect-desktop   |
                                            |  - Conditional Open ChaosTerminal + Devices Card |  |  - ScopedCliRunner (argv list, shell=False)      |
                                            +--------------------------------------------------+  +--------------------------------------------------+
```

## Key Capabilities in `v3.2.0`
- **Single-Upfront-Approval Law (`#6`)**: `MAX_UPFRONT_APPROVALS=1` before execution, `0` mid-run/post-run prompts, `CampaignApprovalLease`, and `unexpected_findings[]` deferral.
- **Android v3.2 Autonomy (`#9`, `versionCode=34`)**: Persistent warm Shizuku `UserService` lease (`90s` watchdog), trampoline cold-start recovery (`am start -S --display`), `forbid_root_back`, and Display-0 click-through `ChaosGuideOverlayManager` HUD.
- **Desktop v3.2 Background & Wayland Resilience (`#10`)**: Non-focus-stealing `desktop.act_background` (AT-SPI2/UIA/AX), Wayland Portal `0600` `restore_token` + `libei`/D-Bus fallback, and secret-free `readiness` in `GET /devices` & `./chaos-control devices --json`.
- **Protocol v3.2 Macro DSL & 3-Layer Telemetry (`#11`)**: Synced Python + pure-JDK-17 Java allowlists, `generation_epoch` takeover invalidation, `idempotent: false` -> `UNKNOWN_NO_RETRY`, and 6-clock `clocks_ms` + `changed_nodes` + masked SoM observation.

### Carried Forward from `v3.1.1`

- **In-Place APK Upgrade E2EE & SPKI Auto-Sync (`v3.1.1`, `versionCode=33`)**: `ChaosConfigStore` tracks `sealed_owner_spki_b64` and compiled pairing defaults in `SharedPreferences`, automatically syncing `e2ee_key_hex` and `device_spki_sha256` from `SealedPairingDefaults` across in-place APK upgrades (`v3.0.1` / `v3.1.0` -> `v3.1.1`) without clearing app data while preserving custom `device_nickname`, theme preference, and `allow_main_display`.
- **Live Multi-Device Manager & `Relay v1.3.0`**: Real-time `mobile` + `desktop` presence (`GET /devices`, `POST /devices/heartbeat` with `45s` staleness expiry), validated live device renaming (`POST /devices/rename`, `^[a-z0-9][a-z0-9_-]{1,23}$`) pushed over WebSocket (`device_renamed`) and desktop heartbeats, and 1-tap remote disconnect/reconnect (`POST /devices/disconnect`).
- **Android 15/16 Edge-to-Edge `WindowInsets` & `Open ChaosTerminal` Integration**: `MainActivity.java` applies `WindowInsets.Type.systemBars() | WindowInsets.Type.displayCutout()` padding with `WindowInsetsController` Light/Dark status-bar appearance and exposes a conditional Electric Cyan **`Open ChaosTerminal`** launcher button via Android 11+ `<queries>` (`io.shafthq.chaosterm.android` / `org.automatest.chaosterminal`).
- **2-Slot Signed Multi-Device Registry (`core/device_registry.py`)**: Enforces at most **1 active `mobile` (`android`)** and **1 active `desktop` (`linux` | `windows` | `macos`)** slot per owner vault, with bilingual English/Arabic aliases (`phone`/`موبايلي`, `pc`/`workstation`/`جهازي`), `ECDSA P-256`-signed `registry.json`, live `rename_device`, explicit `rotate=True` key rotation, and `revoked_spkis` tombstoning.
- **Single-Upfront-Approval Law (`MAX_APPROVALS=1`, `ChaosEnvelope v3.2`)**: Enforces the 4-phase lifecycle (`INVESTIGATE -> APPROVE_ONCE -> EXECUTE_SILENTLY -> REPORT_ALL`) across Python CLI, Gemini client, Relay `CampaignLeaseLedger`, Android `ChaosEnvelopeVerifier`/`ShaftMcpMobileAdapter`, and Desktop Daemon. Phase 0 runs silently with 0 approvals and blocks every mutating opcode; Phase 1 mints at most one `CampaignApprovalLease` (`409 APPROVAL_BUDGET_EXCEEDED` on duplicate prompt, `403 UNLEASED_MUTATION_FORBIDDEN` on unleased mutating `/rpc`); Phase 2 evaluates item `preconditions` and defers unexpected UI drift via `SKIP_AND_DEFER_TO_END_REPORT` (`unexpected_findings[]`) without halting healthy items; Phase 3 guarantees `finally: stop_bg()` teardown. See [ADR-003](docs/ADR-003-single-upfront-approval-law.md).
- **Single-Approval `BatchApprovalLease` (`ChaosEnvelope v3`)**: Binds `steps_sha256` and target device SPKI inside canonical AAD and owner `ECDSA P-256` signature so pre-authorized multi-step batches run end-to-end with **zero per-step `require_user_confirmation` popups** while blocking tampered steps (`STEPS_DIGEST_MISMATCH`) and cross-device replay (`TARGET_DEVICE_MISMATCH`).

## Quick Start — Build & Seal a Real Owner-Locked Release APK

```bash
export CHAOS_KS_PASS="<your-keystore-password>"
export CHAOS_RELAY_SECRET="<your-64-hex-relay-hmac-secret>"

./chaos-control init-and-seal \
  --owner-email you@example.com \
  --existing-p12 ~/.chaos-control/secrets/android_release_keystore.p12 \
  --keystore-alias chaoscontrol_owner \
  --relay-ws-url wss://your-relay.example.com/ws \
  --relay-secret-env CHAOS_RELAY_SECRET \
  --device-nickname phone \
  --output dist/chaos-control-v3.2.0.apk
```

### Multi-Device Enrollment, Reconnect & Pre-Authorized Dispatch

```bash
# Enroll a Linux, Windows, or macOS workstation with live relay presence
./chaos-control enroll-desktop --nickname desktop --platform linux --relay-url https://your-relay.example.com --aliases pc,workstation --install-service

# Re-enable a desktop after disconnecting it from the ChaosControl mobile app
./chaos-control reconnect-desktop --relay-url https://your-relay.example.com

# Inspect active slots
./chaos-control devices

# Dispatch a pre-authorized multi-step batch (single approval, zero runtime popups)
./chaos-control dispatch \
  --target desktop \
  --task-json '{"steps":[{"cmd":"browser.open","headless":true},{"cmd":"browser.navigate","url":"https://docs.automatest.org"},{"cmd":"browser.close"}]}' \
  --output /tmp/task-desktop-01.json
```

## Repository Layout

| Directory / File | Component | Description |
| :--- | :--- | :--- |
| `chaos-control` & `scripts/chaos_control.py` | Multi-Device Sealer & Router CLI | `init-and-seal` (real binary `.apk` builder), `pair-phone`, `enroll-desktop`, `reconnect-desktop`, `devices`, `dispatch`, `revoke`, `learn-digest`, `seal-task`, `self-test`, `bundle-desktop`, `doctor`. |
| `core/` | Multi-Device & Learning Core | `device_registry.py` (signed 2-slot `registry.json`), `nickname_router.py` (3-tier router), `learning_engine.py` (zero-PII playbooks). |
| `security/chaos_crypto.py` | Zero-Trust Crypto Engine (`v2` + `v3`) | `ChaosEnvelope v2` & `v3`, `BatchApprovalLease` (`steps_sha256`), slot-aware `shaft-mcp` allowlists, Zero-PC pairing handshake crypto. |
| `android-app/` | Android Shizuku Agent (`v3.2.0`) | `org.automatest.chaoscontrol` (`versionCode=34`), in-place upgrade E2EE/SPKI sync, edge-to-edge `WindowInsets`, `Open ChaosTerminal`, `Connected Devices` manager, `CONTROL` sub-badge icons. |
| `desktop-agent/` | Standalone Desktop Node (`v3.2.0`) | `chaos_desktop_daemon.py` (15s relay heartbeats, auto-rename sync, remote disconnect pause), `shaft_mcp_bridge.py`, `install_service.py`. |
| `relay-server/` | Blind E2EE Cloud Relay (`v1.3.0`) | Pure-stdlib `asyncio` WSS/HTTPS relay with live multi-device presence (`/devices`, `/devices/heartbeat`, `/devices/rename`, `/devices/disconnect`). |
| `scripts/ci/check_zero_pii.py` | CWE-798 & SHA-Pin Gate | Blocks tracked secrets/keystores/APKs/registries, non-example emails, hardcoded Drive IDs, hosted relay/tunnel URLs, personal device IDs/paths, `SEALED_MODE = true` in templates, and unpinned GitHub Actions. |
| `scripts/ci/check_relay_parity.py` | Relay AST Parity Gate | Read-only AST validator checking standalone symbols, routes, imports, and `--include-private` normalized symbol/constant drift. |

## Monorepo Architecture & Self-Hosted Relay

`AutomatestHQ/chaos-control` is the canonical single monorepo unifying four subproject boundaries:

- **Android agent (`android-app/`):** Sealed Shizuku APK (`org.automatest.chaoscontrol`), pure-JDK-17 crypto verification, edge-to-edge UI, and zero committed owner defaults.
- **Desktop agent (`desktop-agent/`):** Standalone Linux/Windows/macOS daemon (`chaos_desktop_daemon.py`), persistent outbound `/ws?slot=desktop` tunnel, `15s` heartbeats, and scoped CLI execution.
- **Cloud relay (`relay-server/`):** Canonical pure-stdlib `asyncio` blind E2EE relay (`chaos_control_relay.py`), verified standalone without `security.chaos_crypto` in CI.
- **Core, crypto & CLI (`core/`, `security/`, `scripts/`):** Signed 2-slot registry, `ChaosEnvelope v2/v3`, `CampaignApprovalLease`, sealer CLI, and CI security gates.

Deploy `relay-server/` on Render directly from this monorepo using `relay-server/render.yaml` (set Blueprint Path to `relay-server/render.yaml` in the Render Dashboard; `rootDir: relay-server`, health check `/healthz`, all secret env vars `sync: false`). `GEMINI_API_KEY` is declared as an optional opt-in env var (required only for plaintext `/goal` LLM planning; blind E2EE `/rpc`, `/batch`, `/ws`, and Google Drive queue execution run without it).

> **Deprecated (`cloudflare-worker/`):** The legacy pre-ADR-003 single-phone Cloudflare Worker relay is disabled (`HTTP 410 Gone`, `DEPRECATED_RELAY`) because it lacks E2EE v2/v3, multi-device presence, and ADR-003 `MAX_APPROVALS=1` enforcement. Deploy `relay-server/chaos_control_relay.py` (`v1.3.0+`) via `relay-server/render.yaml` or `relay-server/install-rog-relay.sh` instead.

## Verification & Test Suite

```bash
python3 scripts/ci/check_zero_pii.py
python3 scripts/ci/check_single_approval_law.py
python3 scripts/ci/check_relay_parity.py --relay relay-server/chaos_control_relay.py
python3 scripts/ci/check_relay_parity.py --relay relay-server/chaos_control_relay.py --upstream /path/to/other/chaos_control_relay.py --include-private
PYTHONPATH=.:relay-server python3 -m unittest discover -s relay-server/tests -v
PYTHONPATH=.:relay-server python3 -m unittest discover -s tests -v
```

## License

MIT License — Copyright (c) 2026 Automatest. See [LICENSE](LICENSE).
