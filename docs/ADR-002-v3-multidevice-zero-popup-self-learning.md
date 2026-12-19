# ADR-002: ChaosControl v3.0.1 — Multi-Device Zero-Popup Architecture, Single-Approval Batch Lease & Continuous Self-Learning

- **Status**: Accepted
- **Date**: 2026-12-18
- **Supersedes / Extends**: [ADR-001: Zero-Trust Sealed Pairing & ChaosEnvelope v2](ADR-001-zero-trust-sealed-pairing.md)

## Context & Problem Statement

`ChaosControl v2.0.0` established owner-locked `ECDSA-P256 + HKDF-SHA256 + AES-256-GCM` task envelopes (`ChaosEnvelope v2`) for a single Android phone over Shizuku (`uid 2000`). Real-world agentic workflows across personal and engineering devices exposed five next-generation requirements:

1. **Multi-Device Topology (Phone + Workstation, Independent Enrollment)**: An owner needs to pair at most **1 active `mobile` (`android`) slot** and **1 active `desktop` (`linux` | `windows` | `macos`) slot** under a single cryptographic vault—supporting phone-only, desktop-only, or dual-device setups with bilingual English/Arabic nicknames (`phone` / `موبايلي`, `desktop` / `workstation` / `جهازي`).
2. **Approve-Once Zero-Popup Batch Execution (`BatchApprovalLease`)**: Per-step interactive approval prompts destroy flow during multi-step runs. Once the owner signs a pre-authorized action batch (`batch_preauthorized: true`), the target node must verify the canonical `steps_sha256` digest and execute the entire batch end-to-end with **zero per-step `require_user_confirmation` popups**.
3. **PC-Free Android Onboarding**: Users must be able to bootstrap an Android 11–17+ device without a USB cable via RFC 7636 OAuth 2.0 PKCE (`S256`) scoped strictly to `https://www.googleapis.com/auth/drive.file`, single-owner Drive folder validation, and on-device loopback Wireless Debugging (`127.0.0.1`).
4. **Standalone `shaft-cli` & `shaft-mcp` Desktop Engine**: Desktop automation must operate independently of any phone, driving headless/attached browsers (WebDriver BiDi / Playwright), native OS UI trees (`AT-SPI2` on Linux, user-token `.NET UIAutomation` on Windows with zero UAC prompts, `AXUIElement` on macOS), and workspace-scoped `cli.exec_scoped` (`shell=False`) commands.
5. **Zero-PII Continuous Self-Learning (`Observe -> Verify -> Codify -> Reuse`)**: Recovery discoveries (such as replacing `EditText` cursor splicing with atomic `ui.replace_text`) should be scrubbed of all credentials/PII client-side, verified before codification, and promoted automatically into per-device playbooks.

## Architectural Decisions

### 1. Owner-Signed 2-Slot `DeviceRegistry` (`registry.json`, `version: "3.0"`)
- `core/device_registry.py` enforces **at most 1 active `mobile` (`android`) slot and 1 active `desktop` (`linux` | `windows` | `macos`) slot**.
- Canonical `registry.json` is signed with the owner's `ECDSA P-256` key (`ChaosDeviceRegistry-v3-SIG\x00`).
- Slot replacement requires explicit `rotate=True` and atomically tombstones the retired `spki_sha256` in `revoked_spkis`, permanently blocking replay or re-enrollment of retired hardware keys.

### 2. 3-Tier Deterministic `NicknameRouter` (`core/nickname_router.py`)
`resolve_target_device` routes tasks without guesswork:
1. **Tier 1 (Explicit Nickname / Bilingual Alias / Slot)**: Matches `nickname`, `slot`, or English/Arabic `aliases` and verifies heartbeat freshness (`DEVICE_OFFLINE` on stale TTL).
2. **Tier 2 (Capability & Reverse-DNS Package Inference)**: Routes `com.*` / `org.*` Android packages and `VirtualDisplay` actions to `mobile`, and `browser.*` / `desktop.*` / `cli.exec_scoped` actions to `desktop`.
3. **Tier 3 (Learned `preferred_device_by_app`)**: Consults verified device affinity from `LearningEngine`, raising `AmbiguousDeviceTargetError([mobile.nickname, desktop.nickname])` only when both slots qualify and no preference is learned.

### 3. `ChaosEnvelope v3` Cross-Device Isolation & `BatchApprovalLease`
- Binds `target_nickname`, `target_slot`, `target_device_spki_sha256`, `batch_preauthorized`, and `steps_sha256` inside canonical sorted JSON AAD, per-device HKDF info (`ChaosEnvelope-v3-AES256GCM|<target_nickname>|<task_id>`), and detached `ECDSA P-256` signature (`ChaosEnvelope-v3-SIG\x00`).
- Cross-device isolation rejects any envelope addressed to a different nickname, slot, or hardware SPKI (`TARGET_DEVICE_MISMATCH`).
- When `batch_preauthorized == true` and `SHA-256(canonical(steps))` equals `steps_sha256`, `BatchApprovalLease` authorizes all steps in the batch with **zero runtime HITL halts** (`STEPS_DIGEST_MISMATCH` on any tampering).
- Slot-aware allowlist enforces `SLOT_CMD_FORBIDDEN` if desktop-only commands (`browser.*`, `desktop.*`, `cli.exec_scoped`) are sent to Android, and enforces `argv` array + `shell=False` + shell-metacharacter rejection (`CWE-78`) on desktop.

### 4. Unified Chaos `CONTROL` Sub-Badge Adaptive Icon (`v3.0.1`, `versionCode=31`)
- Ships vector-only Android 12–17+ adaptive + Android 13+ `<monochrome>` launcher icons (`108x108dp` viewport, Quantum Mandate `#06080D` void background, `quantum-mandate-v4` symbol + Cybernetic Amber `#F59E0B` `CONTROL` sub-badge inside the `66dp` safe zone, zero legacy raster PNG overrides).

## Consequences
- Full backward compatibility preserved for `Relay v1.1.2` (`11/11` tests) and `ChaosEnvelope v2.0.0` (`9/9` tests).
- Untainted subagents and owner workstations execute complete user-approved batches in a single atomic pass with zero intermediate popups.
