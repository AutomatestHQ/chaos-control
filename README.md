<div align="center">

<p align="center">
  <a href="https://github.com/AutomatestHQ/chaos-control#gh-light-mode-only"><img src="assets/brand/chaos-control-lockup-light.svg#gh-light-mode-only" alt="Chaos Control" width="323" height="72"></a><a href="https://github.com/AutomatestHQ/chaos-control#gh-dark-mode-only"><img src="assets/brand/chaos-control-lockup-dark.svg#gh-dark-mode-only" alt="Chaos Control" width="323" height="72"></a>
  <br>
  <sub>by <a href="https://www.automatest.org/"><strong>Automatest</strong></a></sub>
</p>

<p align="center">
  <strong>Zero-trust, zero-popup multi-device automation.</strong><br>
  Signed <code>ChaosEnvelope v3</code> execution across Android 12–17+, Linux, Windows, and macOS with a blind E2EE relay, unified MCP gateway, and 6-provider BYOK planning.
</p>

<p align="center">
  <a href="https://github.com/AutomatestHQ/chaos-control/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/AutomatestHQ/chaos-control/ci.yml?branch=main&style=flat-square&labelColor=0F172A&label=ci" alt="CI"></a>
  <a href="https://github.com/AutomatestHQ/chaos-control/releases"><img src="https://img.shields.io/badge/release-v4.0.3-C4162A?style=flat-square&labelColor=0F172A" alt="Release v4.0.3"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-526378?style=flat-square&labelColor=0F172A" alt="License MIT"></a>
  <a href="https://www.automatest.org/"><img src="https://img.shields.io/badge/ecosystem-Automatest-00335C?style=flat-square&labelColor=0F172A" alt="Automatest Ecosystem"></a>
</p>

<p align="center">
  <a href="https://raw.githubusercontent.com/AutomatestHQ/.github/81038a2463cdfbf7af0df011f43d6778f7169019/profile/assets/heroes/chaos-control/hero-light.gif#gh-light-mode-only"><img src="https://raw.githubusercontent.com/AutomatestHQ/.github/81038a2463cdfbf7af0df011f43d6778f7169019/profile/assets/heroes/chaos-control/hero-light.gif#gh-light-mode-only" alt="Chaos Control live workflow demo" width="820" height="461"></a><a href="https://raw.githubusercontent.com/AutomatestHQ/.github/81038a2463cdfbf7af0df011f43d6778f7169019/profile/assets/heroes/chaos-control/hero-dark.gif#gh-dark-mode-only"><img src="https://raw.githubusercontent.com/AutomatestHQ/.github/81038a2463cdfbf7af0df011f43d6778f7169019/profile/assets/heroes/chaos-control/hero-dark.gif#gh-dark-mode-only" alt="Chaos Control live workflow demo" width="820" height="461"></a>
</p>

</div>

**For AI Agents:** [llms.txt](llms.txt) · [AGENTS.md](AGENTS.md) · [Signing & Release](docs/SIGNING_AND_RELEASE.md) · [Automatest Docs Portal](https://docs.automatest.org/llms.txt)

## Quickstart

### Deterministic (1-liner)

```bash
git clone https://github.com/AutomatestHQ/chaos-control.git && cd chaos-control && python3 scripts/install_and_sign.py
```

<details>
<summary>Windows PowerShell</summary>

```powershell
git clone https://github.com/AutomatestHQ/chaos-control.git; Set-Location chaos-control; py -3 scripts/install_and_sign.py
```

</details>

Already cloned? Use `python3 scripts/install_and_sign.py`, `./scripts/install_companion_and_mobile.sh`, or `.\scripts\install_companion_and_mobile.ps1` (supports `[1] Companion Server`, `[2] Signed Android APK`, `[3] Signed iOS IPA` via `xtool` with zero `Xcode.xip`, `[4] Companion + APK`, `[5] All`, plus `--non-interactive` and `--dry-run`).

### Agentic (1-liner)

Single-line baby-steps agentic prompt:

```text
Clone https://github.com/AutomatestHQ/chaos-control (or use my current checkout), run `python3 scripts/install_and_sign.py --dry-run --json` first to inspect my OS and missing prerequisites, then guide me step-by-step in plain baby steps—asking ONLY for the minimum missing values (kept strictly in local env vars, never committed)—to install the Chaos Control companion server and build/sign my Android APK or install the SHA-256-verified iOS .ipa via xtool without needing Xcode.xip.
```

## Architecture

```mermaid
flowchart LR
  subgraph Owner["Owner Vault, CLI & Unified Gateway"]
    CLI["chaos-control CLI\ninit-and-seal · enroll-desktop"]
    GW["core/tool_registry.py\nmcp_server.py (57 tools / 53 v3)"]
    BYOK["core/planner_adapter.py\n6 BYOK providers (stdlib)"]
  end

  subgraph Relay["Blind E2EE Relay v1.3.0 / Drive Queue Bus"]
    R["Edge ECDSA Verify (zero AES key)\n/devices · /heartbeat (45s TTL) · /disconnect"]
  end

  subgraph Devices["Target Execution Slots (MAX_APPROVALS = 1)"]
    AND["Slot 1: Android APK v4.0.3 (code 38)\nShizuku VirtualDisplay + hybrid a11y\nOwnerPolicy · blocked_packages"]
    DESK["Slot 2: Desktop Node v4.0.3\nAT-SPI2 (Linux) · UIA (Win) · AX (macOS)\nact_background · blocked_apps.json"]
  end

  CLI -->|"ChaosEnvelope v3\nECDSA-P256 + HKDF + AES-256-GCM"| R
  GW --> R
  BYOK --> GW
  R --> AND
  R --> DESK
```

## Capabilities

| Pillar | What you get | Key path |
| :--- | :--- | :--- |
| **Two-Gate Approval UX** | `MAX_APPROVALS = 1` execution lease (`ADR-003` + `ADR-005`), optional Gate 1 discovery scope (`TOTAL_CAMPAIGN_APPROVALS_MAX = 2`), zero mid-run/post-run popups. | `core/campaign_runner.py`, `security/chaos_crypto.py` |
| **Unified Tool Gateway** | Single-source `57` tool specs / `53` desktop-allowed v3 commands exporting deterministic Gemini, OpenAPI 3.1, MCP, and OpenAI schemas via fail-closed `stdio` / loopback `127.0.0.1`. | `core/protocol_manifest.json`, `mcp_server.py` |
| **6-Provider BYOK** | Stdlib-only `urllib.request` client for `gemini`, `openai`, `anthropic`, `openrouter`, `xai`, and `local_openai_compat`; zero LLM keys on the blind relay. | `core/planner_adapter.py` |
| **Android `v4.0.3` (code 38)** | Warm Shizuku `UserService` (`90s` watchdog), hybrid `AccessibilityService` fallback, `OwnerPolicy`, Display-0 click-through guide HUD, conditional `ChaosTerminal` handoff ([ADR-006](docs/ADR-006-chaos-terminal-handoff.md)). | `android-app/` |
| **iOS (`xtool` + SwiftPM)** | Native SwiftUI Tier-1 client (`org.automatest.chaoscontrol`), zero-secret `macos-15` `.ipa` CI builds, `xtool install` sideloading without `Xcode.xip`. | `ios-app/` |
| **Standalone Desktop** | Non-focus-stealing `desktop.act_background` (`AT-SPI2` / `UIA` / `AXUIElement`), Wayland Portal `0600` `restore_token`, `shaft-cli` browser ops, `300s` leases. | `desktop-agent/` |
| **Supply Chain** | Pinned `shizuku-13.1.5.sha256`, `build-apk.sh --verify-only`, `O_NOFOLLOW` `0600` atomic writes, 40-char SHA GitHub Actions, deterministic release tarballs. | `core/safe_fs.py`, `scripts/release/` |

### Manual Zero-Default CLI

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
  --output dist/chaos-control-v4.0.3.apk

./chaos-control enroll-desktop --nickname desktop --platform linux --relay-url "$CHAOS_RELAY_URL" --aliases pc,workstation --install-service
./chaos-control devices && ./chaos-control doctor --json
```

## Repository Layout

| Path | Component | Role |
| :--- | :--- | :--- |
| `chaos-control`, `scripts/chaos_control.py` | CLI & Router | `init-and-seal`, `pair-phone`, `enroll-desktop`, `reconnect-desktop`, `devices`, `dispatch`, `revoke`, `doctor`. |
| `core/` | Shared Core | `version.py`, `safe_fs.py`, `protocol_manifest.json`, `device_registry.py`, `risk_gate.py`, `tool_registry.py`, `planner_adapter.py`. |
| `security/chaos_crypto.py` | Crypto Engine | `ChaosEnvelope v2/v3`, `CampaignApprovalLease`, slot-aware allowlists, taint wrapping. |
| `mcp_server.py` | MCP Gateway | Fail-closed `stdio` / loopback `127.0.0.1` HTTP MCP server. |
| `android-app/`, `ios-app/` | Mobile Clients | Shizuku Android agent (`v4.0.3`, code `38`) & native `xtool` SwiftUI iOS client. |
| `desktop-agent/` | Desktop Node | `chaos_desktop_daemon.py`, `shaft_mcp_client.py`, `guide_hud.py`, `ios_companion.py`. |
| `relay-server/` | Blind E2EE Relay | Pure-stdlib `asyncio` WSS/HTTPS relay (`v1.3.0`), `Dockerfile`, `render.yaml`. |
| `agent-client/` | Offline Sealer | `offline_drive_sealer.py` and Drive Queue Bus client helpers. |
| `assets/brand/`, `assets/fonts/caliber-duo/` | Brand Assets | Verified `caliber-v1` lockups (`1077.8x240`) and Caliber Duo v1.0.0 font suite. |
| `docs/brand/` | Brand Registry | Canonical SVGs, `BRAND.md`, and SHA-256 `brand-manifest.json`. |
| `scripts/ci/`, `scripts/codegen/`, `scripts/release/` | Gates & Build | Zero-PII, approval law, manifest parity, relay parity, deterministic release builder. |
| `skills/chaos-control/` | Skill Package | Portable `SKILL.md` (`v4.1`) enforcing `MAX_APPROVALS = 1`. |

## Self-Hosted Blind E2EE Relay

Deploy `relay-server/` directly via `relay-server/render.yaml` (`rootDir: relay-server`, health check `/healthz`, secrets `sync: false`) or `relay-server/Dockerfile`. Signed baseline release [`v4.0.0`](https://github.com/AutomatestHQ/chaos-control/releases/tag/v4.0.0) (`versionCode=35`, commit `1c48df7`) remains published with `SHA256SUMS.txt`.

> **Deprecated (`cloudflare-worker/`):** The legacy single-phone Cloudflare Worker relay is disabled (`HTTP 410 Gone`, `DEPRECATED_RELAY`). Deploy `relay-server/chaos_control_relay.py` instead.

## Verification

```bash
python3 scripts/ci/check_zero_pii.py
python3 scripts/ci/check_single_approval_law.py
python3 scripts/codegen/sync_protocol_manifest.py --check
python3 scripts/ci/check_relay_parity.py --relay relay-server/chaos_control_relay.py
python3 scripts/ci/verify_desktop_bundle.py --verify-temp
PYTHONPATH=.:relay-server python3 -W error::SyntaxWarning -m unittest discover -s relay-server/tests -v
PYTHONPATH=.:relay-server python3 -W error::SyntaxWarning -m unittest discover -s tests -v
```

## Documentation & Ecosystem

- **Governance:** [SECURITY.md](SECURITY.md) · [CONTRIBUTING.md](CONTRIBUTING.md) · [CHANGELOG.md](CHANGELOG.md) · [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) · [LICENSE](LICENSE) (MIT, Copyright (c) 2026 Automatest)
- **ADRs:** [ADR-001](docs/ADR-001-zero-trust-sealed-pairing.md) · [ADR-002](docs/ADR-002-v3-multidevice-zero-popup-self-learning.md) · [ADR-003](docs/ADR-003-single-upfront-approval-law.md) · [ADR-004](docs/ADR-004-v3-2-full-autonomy-cleanroom-parity.md) · [ADR-005](docs/ADR-005-two-gate-approval-and-byok-providers.md) · [ADR-006](docs/ADR-006-chaos-terminal-handoff.md)
- **Brand & Strategy:** [BRAND.md](docs/brand/BRAND.md) · [brand-manifest.json](docs/brand/brand-manifest.json) · [COMPETITOR_MATRIX.md](docs/COMPETITOR_MATRIX.md) · [RELEASE_NOTES_v4.0.0.md](docs/RELEASE_NOTES_v4.0.0.md)
- **Ecosystem:** [AutomatestHQ](https://github.com/AutomatestHQ) · [automatest.org](https://www.automatest.org/) · [ChaosCut](https://github.com/AutomatestHQ/chaos-cut) · [Docs](https://docs.automatest.org/)
