# AI Device-Control Competitor Matrix & Roadmap Alignment

Distilled from tracking issue `#45` (research baseline `2026-12-19`) and updated to reflect the live shipped state on `main` after PR `#136` and the published `v4.0.0` tag.

## Live Capability Matrix

| Solution | Platforms | Execution Isolation | E2EE / Blind Relay / Owner-Lock | Approval UX | BYOK / Local Models | MCP / OpenAPI | Pricing / License |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **ChaosControl (`v4.0.0`)** | Android, Linux, Windows, macOS, Web | **Background Shizuku `VirtualDisplay`** + hybrid `AccessibilityService` fallback + AT-SPI2/UIA/AX (non-focus-stealing) + Display-0 Guide HUD | **Yes** (`ChaosEnvelope v3`, `ECDSA-P256` + `AES-256-GCM`, blind relay, owner-sealed APK, dual SPKI pin) | **Two-Gate** ([ADR-005](ADR-005-two-gate-approval-and-byok-providers.md): Gate 1 discovery `<= 1`; Gate 2 `BatchApprovalLease` `<= 1`; `0` mid/post popups) | **Yes** (6 stdlib client-side profiles: Gemini, OpenAI, Anthropic, OpenRouter, xAI, `local_openai_compat`) | **Yes** (`core/tool_registry.py`, `mcp_server.py`, OpenAPI 3.1, Gemini, OpenAI) | Free / Self-host (**MIT**) |
| Anthropic Computer Use | Desktop / Linux / Web | Docker/VM sandbox | No blind E2EE relay | Developer-implemented | Anthropic / Bedrock / Vertex only | Companion MCP | Token API; proprietary |
| OpenAI Operator / CUA | Web + cloud VM | Cloud sandbox / Xvfb / Docker | No blind E2EE relay | Managed guardrails | OpenAI only | Responses API / wrappers | Subscription or token API; proprietary |
| Google Gemini Computer Use | Browser, Desktop, Android | Cloud Agent Runtime sandbox | No owner-locked blind relay | Configurable safety policies | Gemini API only | Native FC + Android `AppFunctions` (API 36+) | Token API + vCPU-hr; proprietary |
| UI-TARS / Agent TARS | Desktop, Web, Mobile | Local/host screen capture | No blind E2EE relay | Local/config dependent | Yes (open Qwen-VL / custom VLM) | Growing integrations | Free / **Apache-2.0** |
| DroidRun / Mobilerun | Android, iOS | Portal/a11y or cloud virtual display | No blind E2EE relay | Conversational approval cards | Yes (BYOK + local) | Yes (cloud MCP / CLI) | Open core **MIT**; cloud paid |
| Mobile-Agent | Android | Foreground ADB | No | Minimal | Yes (BYOK VLM) | No standard gateway | Free / **MIT** |
| AppAgent | Android | Foreground ADB | No | Minimal | Yes (BYOK VLM) | No standard gateway | Free / **MIT** |
| Browser-Use | Web only | Headless/cloud browser | No | App-level | Yes (Cloud BYOK adds fee) | Yes (hosted MCP) | Core **MIT**; cloud paid |
| Stagehand | Web only | Local/Browserbase browser | No | App-level | Yes | Custom | SDK **MIT**; cloud paid |
| Skyvern | Web only | Local/cloud browser | No | App-level | Managed/self-host | Core + MCP | Core **AGPL-3.0**; cloud paid |
| Open Interpreter | Linux, macOS, Windows | Host shell/OS | No | Per-step prompt / auto flag | Yes | Partial | **Apache-2.0** |
| OS-Copilot | Desktop OS | Host OS control | No | Research prototype | Yes | No | **MIT** |
| MuseDive (4 repos, `#31` study) | Android, iOS, Win relay, Desktop | A11y + desktop CUA | Proprietary Meta/Muse stack rejected | Per-run / `confirm_risky` rejected | OpenAI-compat planner | Custom tools | `Apache-2.0` / `MIT` (clean-room study only) |
| Claude Cowork | Cloud + dispatch | Anthropic cloud sandbox | No blind E2EE relay | Per-high-impact prompt | Anthropic only | MCP ecosystem | Paid tiers; proprietary |
| Manus | Cloud sandbox + triggers | Cloud VM sandbox | No blind E2EE relay | Managed checkpoints | Flex BYOK | Connectors / triggers | Credit tiers; proprietary |
| scrcpy-mcp | Android (ADB + scrcpy) | Mirroring/display control | Local/Tailscale only | Host dependent | Host LLM | Yes (`scrcpy-mcp`) | Open-source |
| RustDesk / RustDeskMCP | Cross-OS + Mobile | Full remote desktop (focus stealing) | **Yes** (NaCl E2EE + `hbbs`/`hbbr`) | Host/client consent | Host LLM (fork MCP) | Community fork | **AGPL-3.0**; Pro paid |

## Five Differentiators to Defend

1. **Zero-trust blind relay + owner-sealed APK:** `security/chaos_crypto.py` and pure-JDK-17 Android verification ensure relays carry ciphertext only.
2. **True non-focus-stealing background execution:** Android Shizuku `VirtualDisplay` + `AccessibilityService` fallback (`ChaosBgUserService.java`) and Desktop AT-SPI2 / UIA / AX (`desktop-agent/shaft_mcp_bridge.py`).
3. **Predictable Two-Gate approval UX:** [ADR-003](ADR-003-single-upfront-approval-law.md) + [ADR-005](ADR-005-two-gate-approval-and-byok-providers.md) eliminate mid-run popup fatigue and reject `confirm_risky` bypasses.
4. **Permissive MIT license + zero SaaS tax + client-side BYOK:** Pure stdlib `relay-server/` and `core/planner_adapter.py` keep API keys strictly client-side.
5. **Single-source multi-assistant tool registry:** `core/tool_registry.py` exports deterministic Gemini, OpenAPI 3.1, MCP, and OpenAI schemas verified 1:1 against `security/chaos_crypto.py`.

## Delivery Status Against Live `main` (after PR `#136`)

| Priority | Capability | Issues | Status |
| :--- | :--- | :--- | :--- |
| P0 | Hybrid Android `AccessibilityService` fallback, `ui.paste_text`, pure-JDK control helpers, honest display state | `#27`, `#49` | **Delivered** (PR `#63`) |
| P0 | Live AT-SPI2/UIA/AX mutations, `blocked_apps.json`, `ui.drag`, `shaft-cli` browser ops | `#28` | **Delivered** (PR `#67`; earlier stub removal in PR `#55`) |
| P0 | `OwnerPolicy.java` wiring, `blocked_packages`, `doctor` taxonomy, `ZeroPcPairingManager` lock | `#30` | **Delivered** (PR `#67`; earlier wiring in PRs `#38`, `#55`) |
| P0 | Single-source tool registry, `mcp_server.py`, `device.capabilities`/`device.guide`, `/goal` fail-closed gate | `#29` | **Delivered** (PR `#69`) |
| P1 | `ADR-005` Two-Gate UX + 6-provider stdlib BYOK (`core/planner_adapter.py`) + API 36+ `AppFunctions` evaluation note | `#43` | **Delivered** (PR `#69`) |
| P1 | Installer/upgrader/`safe_fs`/fail-closed client hardening | `#58` | **Delivered** (PR `#61`) |
| P1 | `build-apk.sh --verify-only`, Shizuku SHA-256 pinning, `relay-server/Dockerfile`, bundle parity | `#59` | **Delivered** (PR `#61`) |
| P2 | OSS governance (`SECURITY.md`, `CONTRIBUTING.md`, `CHANGELOG.md`, `CODE_OF_CONDUCT.md`), docstring refresh, competitor matrix | `#60`, `#45` | **Delivered** (Round 5 prep) |
| Gate | Physical One UI / Android 16 `display_group: 0` & Chrome `Theme.NoDisplay` checks | `#47`, `#48` | **Closed** (owner completed 2026-12-21; code landed in PRs `#54`/`#55`/`#63`) |
| Gate | Render dashboard cutover to `AutomatestHQ/chaos-control` (`rootDir: relay-server`) | `#57` | **Closed** (2026-12-20) |
| Gate | Tag, owner sign-off, and publish `v4.0.0` GitHub Release | `#44`, `#46` | **Published** (signed tag `v4.0.0` and GitHub Release assets on 2026-12-21; `#46` closed; legacy `MohabMohie/chaos-control` archived private) |
| Epic | Clean-room MuseDive capability umbrella | `#31` | **Closed** (owner completed 2026-12-21) |
| Polish | Non-blocking Round 1–4 review follow-ups (NFKC task keys, `rawItems` buffer, UIA filter, planner/MCP caps) | `#62`, `#64`, `#68`, `#70` | **Closed** (PR `#73`) |

Earlier closed prerequisites: `#14`, `#41`, `#42` (PR `#56`), `#50`–`#53` (PR `#54`), `#25` (PRs `#35`, `#40`), `#26`, `#33` (PR `#37`), `#34` (PR `#39`).

## Post-`v4.0.0` Roadmap Candidates

- Optional redacted local session replay timeline.
- Event/schedule triggers feeding silent Phase 0 read-only eval into the Gate 2 queue (never auto-mutating).
- Optional VLM grounding fallback (`norm1000` via local OpenAI-compat endpoint).
- Optional low-latency `VirtualDisplay` live preview stream.
- Additive Android API 36+ `androidx.appfunctions` evaluation alongside Shizuku/a11y core.

## Explicit Non-Goals

- No mandatory SaaS proxy or hosted cloud relay dependency.
- No `AGPL-3.0`, `GPL`, `NonCommercial`, or proprietary code dependencies.
- No mandatory LLM API keys stored on the blind relay.
- No `confirm_risky` silent bypasses, unauthenticated loopback bridges, or mid-run/post-run prompts.
- No exported Android command receivers or hardware ESP32 dongle requirements.
