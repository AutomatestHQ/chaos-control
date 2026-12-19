# Security Policy

## Supported Versions

| Version | Status | Notes |
| :--- | :--- | :--- |
| `4.0.x` | Supported (active) | Prepared release branch (`v4.0.0`, Android `versionCode=35`). Receives all security and bug fixes. |
| `3.2.x` | Security fixes only | Supported with critical security fixes until owners migrate to `v4.0.0`. |
| `< 3.2` | End of life | No longer receives updates. Legacy `cloudflare-worker/` relay returns `HTTP 410 Gone` (`DEPRECATED_RELAY`). |

## Reporting a Vulnerability

**Do not report security vulnerabilities in public GitHub issues, discussions, or pull requests.**

Report vulnerabilities privately using **GitHub Security Advisories** on `AutomatestHQ/chaos-control` (**Security -> Advisories -> Report a vulnerability**). No personal email addresses are published for security intake.

Please include:

- Affected component (`android-app/`, `desktop-agent/`, `relay-server/`, `core/`, `security/`, `mcp_server.py`, or `scripts/`).
- Exact commit SHA or version (`core/version.py`).
- Reproduction steps, proof of concept, and impact summary.
- Whether the report involves a secret exposure, approval-law bypass, crypto downgrade, or privilege escalation.

Coordinated disclosure expectations:

- Initial acknowledgment target: within 72 hours.
- Triage and remediation plan follow once reproducible.
- Please wait for a patched release or mitigation guidance before public disclosure.

## Cryptographic & Trust-Boundary Threat Model

ChaosControl treats cloud relays, external task queues, and untrusted UI content as adversarial or untrusted by default.

### 1. Zero-Trust End-to-End Encryption (`ChaosEnvelope v2` / `v3`)

- Owner commands are signed with `ECDSA P-256` and encrypted with `HKDF-SHA256 + AES-256-GCM` in `security/chaos_crypto.py` and verified by pure-JDK-17 code in `android-app/`.
- `ChaosEnvelope v3` binds `target_nickname`, `target_slot`, `target_device_spki_sha256`, `batch_preauthorized`, and canonical `steps_sha256` inside authenticated AAD and the owner signature, preventing cross-device replay and step tampering (`STEPS_DIGEST_MISMATCH`, `TARGET_DEVICE_MISMATCH`).
- Replay protection enforces monotonic sequences, bounded TTL windows, and timestamp skew checks.

### 2. Blind E2EE Relay (`relay-server/`)

- `relay-server/chaos_control_relay.py` is pure-stdlib Python 3.11+ with zero decryption keys and optional edge `ECDSA P-256` signature/TTL pre-admission (`OWNER_ECDSA_SPKI_B64`).
- Compromising the relay host must not yield command plaintext, device UI trees, or signing keys.
- **Zero mandatory LLM keys on the relay:** legacy plaintext `/goal` and Drive `goal` tasks fail closed with `HTTP 403 LEGACY_GOAL_DISABLED` unless `CHAOS_ALLOW_LEGACY_GOAL=1` and `CHAOS_REQUIRE_E2EE_V2` is unset.

### 3. TLS SPKI Pinning & Unsealed Template Guard

- Sealed Android APKs enforce dual-pin TLS SPKI verification (`RELAY_SPKI_PIN_SHA256` / `RELAY_NEXT_SPKI_PIN_SHA256`) for zero-downtime certificate rotation.
- Committed git source remains strictly unsealed (`SEALED_MODE = false`, empty `SealedPairingDefaults.java`, `REPLACE_WITH_*` placeholders in `SealedConfig.java`). Unsealed templates fail closed with `EX_CONFIG (78)`.
- `ChaosConfigStore.java` preserves the frozen `"ChaosControl-SealedDefaults-v3.1.1|"` hash domain prefix so in-place APK upgrades can detect newly compiled pairing defaults without clearing user app data.

### 4. Approval Law (`ADR-003` & `ADR-005`)

- [ADR-003](docs/ADR-003-single-upfront-approval-law.md) enforces `MAX_APPROVALS = 1` on every execution-gate `CampaignApprovalLease` (`BatchApprovalLease`).
- [ADR-005](docs/ADR-005-two-gate-approval-and-byok-providers.md) extends the UX into two explicit upfront gates while preserving zero mid-run and post-run prompts:
  - `MAX_DISCOVERY_GATE_APPROVALS = 1` (optional Gate 1 discovery scope).
  - `MAX_EXECUTION_GATE_APPROVALS = 1` (Gate 2 single execution lease after silent Phase 0 read-only evaluation).
  - `TOTAL_CAMPAIGN_APPROVALS_MAX = 2`, `MID_RUN_APPROVALS_ALLOWED = 0`, `POST_RUN_APPROVALS_ALLOWED = 0`.
- Budget overflows fail with `409 APPROVAL_BUDGET_EXCEEDED`; unleased mutations fail with `403 UNLEASED_MUTATION_FORBIDDEN`.
- `mcp_server.py` defaults to `stdio` and exposes Phase 0 read-only tools plus signed `campaign.execute_approved` only; optional HTTP transport binds loopback (`127.0.0.1`) with constant-time bearer auth and rejects non-loopback hosts fail-closed.

### 5. Owner Supremacy, BYOK & Local Filesystem Safety

- **Owner policy & kill switches:** Android `OwnerPolicy.java` enforces persistent `blocked_packages`, pause state, Quick Settings tile control, and `Stop Guide` `generation_epoch` cancellation (`USER_STOPPED_GUIDE`). Desktop nodes enforce `blocked_apps.json`, non-focus-stealing background execution, and single-instance pairing locks.
- **Client-side BYOK:** All 6 planner profiles (`core/planner_adapter.py`: Gemini, OpenAI, Anthropic, OpenRouter, xAI, and loopback/HTTPS `local_openai_compat`) run client-side over stdlib `urllib.request`, pass API keys strictly via headers (never URL query params or relay config), and block redirects and bypass/lease keys in planner output.
- **Filesystem safety:** Local secrets, registry, learning playbooks, task files, and Wayland portal tokens go through `core/safe_fs.py` (`O_NOFOLLOW | O_NONBLOCK`, `S_ISREG`, bounded reads, `0600` atomic writes, parent-dir `fsync`).
- **Taint & redaction:** Read outputs (`tree`, `browser.dom`) are taint-wrapped; sensitive fields, Luhn PANs, and credentials are scrubbed before logs or learning persistence.
- **Supply-chain gates:** Every pull request runs `scripts/ci/check_zero_pii.py` (blocking secrets, keystores, APKs, personal emails, hosted URLs, Drive IDs, local paths, and unpinned GitHub Actions), `scripts/ci/check_single_approval_law.py`, `scripts/ci/check_relay_parity.py`, and `scripts/ci/verify_desktop_bundle.py --verify-temp`.

## Out of Scope / Non-Goals

- Compromised physical host/device already holding the owner's unlocked signing key or root access.
- Issues in third-party SaaS providers or user-configured BYOK LLM APIs outside ChaosControl's code.
- Legacy `cloudflare-worker/` (deprecated, disabled with `HTTP 410 Gone`).

## Related Documents

- [ADR-001: Zero-Trust Sealed Pairing](docs/ADR-001-zero-trust-sealed-pairing.md)
- [ADR-002: Multi-Device Zero-Popup & Self-Learning](docs/ADR-002-v3-multidevice-zero-popup-self-learning.md)
- [ADR-003: Single-Upfront-Approval Law](docs/ADR-003-single-upfront-approval-law.md)
- [ADR-004: Full Desktop + Android Autonomy](docs/ADR-004-v3-2-full-autonomy-cleanroom-parity.md)
- [ADR-005: Two-Gate Approval UX & BYOK Providers](docs/ADR-005-two-gate-approval-and-byok-providers.md)
- [CONTRIBUTING.md](CONTRIBUTING.md)
