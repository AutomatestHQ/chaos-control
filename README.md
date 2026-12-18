# ChaosControl v3.0.1 (by Automatest)

Zero-Trust, multi-device, zero-popup background automation engine (`AutomatestHQ/chaos-control`) for **Android 12–17+ (`VirtualDisplay` via Shizuku `uid 2000`)** and **Standalone Linux / Windows / macOS Desktops (`shaft-cli` & `shaft-mcp`)**, protected by owner-locked `ChaosEnvelope v3` (`ECDSA-P256 + HKDF-SHA256 + AES-256-GCM`) end-to-end encryption, Single-Approval `BatchApprovalLease`, and zero-PII continuous self-learning playbooks.

## Architecture Overview (`v3.0.1`)

```text
+----------------------------------------+   Signed & Encrypted ChaosEnvelope v3    +----------------------------------------+
|      Owner Vault & CLI Router          |  (target_nickname + target_slot +        |   Blind E2EE Cloud Relay / Drive Bus   |
|  - ./chaos-control init-and-seal       |   device_spki_sha256 + steps_sha256)     |  - Edge ECDSA Verify (Zero AES Key!)   |
|  - ./chaos-control enroll-desktop      | ---------------------------------------> |  - queue/<nickname> -> results/<nick>  |
|  - ./chaos-control pair-phone          |   Approve Once -> BatchApprovalLease     |  - Single-Owner Drive Firewall         |
|  - ./chaos-control dispatch            |   (Zero Per-Step Runtime Popups!)        +--------+----------------------+--------+
+----------------------------------------+                                                   |                      |
                                                                      +----------------------+                      +----------------------+
                                                                      v                                                                    v
                                            +--------------------------------------------------+  +--------------------------------------------------+
                                            |  Slot 1: Sealed Android APK (v3.0.1, code 31)    |  |  Slot 2: Standalone Desktop Node (v3.0.1)        |
                                            |  org.automatest.chaoscontrol + CONTROL Sub-Badge |  |  Linux (AT-SPI2/Xvfb) | Win (UIA) | macOS (AX)   |
                                            |  - SealedConfig + ChaosEnvelopeVerifier (v2/v3)  |  |  - desktop-agent/shaft_mcp_bridge.py             |
                                            |  - ZeroPcPairingManager (OAuth PKCE S256)        |  |  - Headless/Attached BiDi Browser + shaft-cli    |
                                            |  - ShaftMcpMobileAdapter (ui.replace_text)       |  |  - ScopedCliRunner (argv list, shell=False)      |
                                            +--------------------------------------------------+  +--------------------------------------------------+
```

## Key Capabilities in `v3.0.1`

- **2-Slot Signed Multi-Device Registry (`core/device_registry.py`)**: Enforces at most **1 active `mobile` (`android`)** and **1 active `desktop` (`linux` | `windows` | `macos`)** slot per owner vault (phone-only, desktop-only, or both), with bilingual English/Arabic aliases (`phone`/`موبايلي`, `pc`/`workstation`/`جهازي`), `ECDSA P-256`-signed `registry.json`, explicit `rotate=True` key rotation, and `revoked_spkis` tombstoning.
- **3-Tier Deterministic `NicknameRouter` (`core/nickname_router.py`)**: Resolves targets via (1) explicit nickname/alias + heartbeat TTL, (2) capability & `com.*` package vs. `browser.*`/`desktop.*`/`cli.exec_scoped` inference, and (3) learned `preferred_device_by_app`.
- **Single-Approval `BatchApprovalLease` (`ChaosEnvelope v3`)**: Binds `steps_sha256` and target device SPKI inside canonical AAD and owner `ECDSA P-256` signature so pre-authorized multi-step batches run end-to-end with **zero per-step `require_user_confirmation` popups** while blocking tampered steps (`STEPS_DIGEST_MISMATCH`) and cross-device replay (`TARGET_DEVICE_MISMATCH`).
- **PC-Free Android Onboarding & Atomic `ui.replace_text`**: `ZeroPcPairingManager.java` implements RFC 7636 OAuth 2.0 PKCE (`S256`) locked to `drive.file` and loopback Wireless Debugging guards; `ShaftMcpMobileAdapter.java` & `ChaosBgUserService.java` eliminate `EditText` draft splicing and strip `password=true` accessibility node values.
- **Unified Chaos `CONTROL` Sub-Badge Launcher Icon**: Pure-vector `108dp` adaptive + Android 13+ `<monochrome>` launcher icon (`versionCode=31`, `versionName="3.0.1"`) with Quantum Mandate `#06080D` background and Cybernetic Amber `#F59E0B` `CONTROL` sub-badge inside the `66dp` safe zone.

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
  --output dist/chaos-control-v3.0.1.apk
```

### Multi-Device Enrollment & Pre-Authorized Dispatch

```bash
# Enroll a standalone Linux, Windows, or macOS workstation (no phone required)
./chaos-control enroll-desktop --nickname rog --platform linux --aliases pc,workstation --install-service

# Inspect active slots
./chaos-control devices

# Dispatch a pre-authorized multi-step batch (single approval, zero runtime popups)
./chaos-control dispatch \
  --target rog \
  --task-json '{"steps":[{"cmd":"browser.open","headless":true},{"cmd":"browser.navigate","url":"https://docs.automatest.org"},{"cmd":"browser.close"}]}' \
  --output /tmp/task-rog-01.json

# View zero-PII self-learning playbook & routing digest
./chaos-control learn-digest
```

## Repository Layout

| Directory / File | Component | Description |
| :--- | :--- | :--- |
| `chaos-control` & `scripts/chaos_control.py` | Multi-Device Sealer & Router CLI | `init-and-seal` (real binary `.apk` builder), `pair-phone`, `enroll-desktop`, `devices`, `dispatch`, `revoke`, `learn-digest`, `seal-task`, `self-test`. |
| `core/` | Multi-Device & Learning Core | `device_registry.py` (signed 2-slot `registry.json`), `nickname_router.py` (3-tier router), `learning_engine.py` (zero-PII playbooks). |
| `security/chaos_crypto.py` | Zero-Trust Crypto Engine (`v2` + `v3`) | `ChaosEnvelope v2` & `v3`, `BatchApprovalLease` (`steps_sha256`), slot-aware `shaft-mcp` allowlists, Zero-PC pairing handshake crypto. |
| `android-app/` | Android Shizuku Agent (`v3.0.1`) | `org.automatest.chaoscontrol` (`versionCode=31`), `CONTROL` sub-badge adaptive/monochrome icons, `ChaosEnvelopeVerifier`, `ZeroPcPairingManager`, `ShaftMcpMobileAdapter`. |
| `desktop-agent/` | Standalone Desktop Node | `shaft_mcp_bridge.py` (Linux `AT-SPI2`, Windows `UIAutomation`, macOS `AXUIElement`, BiDi browser, `ScopedCliRunner`), `chaos_desktop_daemon.py`, `install_service.py`. |
| `relay-server/` | Blind E2EE Cloud Relay | Pure-stdlib `asyncio` WSS/HTTPS relay supporting blind edge `ECDSA P-256` pre-admission for `ChaosEnvelope v2` and `v3`. |
| `scripts/ci/check_zero_pii.py` | CWE-798 & SHA-Pin Gate | Blocks tracked secrets/keystores/APKs/registries, non-example emails, hardcoded Drive IDs, `SEALED_MODE = true` in templates, and unpinned GitHub Actions. |
| `docs/` | Architecture Decision Records | `ADR-001-zero-trust-sealed-pairing.md` & `ADR-002-v3-multidevice-zero-popup-self-learning.md`. |

## Verification & Test Suite

```bash
python3 scripts/ci/check_zero_pii.py
PYTHONPATH=.:relay-server python3 -m unittest discover -s relay-server/tests -v
PYTHONPATH=.:relay-server python3 -m unittest discover -s tests -v
```

## License

MIT License — Copyright (c) 2026 Automatest. See [LICENSE](LICENSE).
