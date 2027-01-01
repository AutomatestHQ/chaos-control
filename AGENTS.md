# AGENTS.md — Chaos Control

Slim L0 contract for AI agents working in `AutomatestHQ/chaos-control`.

**Pointers:** [llms.txt](llms.txt) · [README.md](README.md) · [docs/SIGNING_AND_RELEASE.md](docs/SIGNING_AND_RELEASE.md) · [CONTRIBUTING.md](CONTRIBUTING.md) · [SECURITY.md](SECURITY.md) · [CI (.github/workflows/ci.yml)](.github/workflows/ci.yml) · [Apple CI (.github/workflows/ci-apple.yml)](.github/workflows/ci-apple.yml)

## Architecture Summary

Chaos Control (`v4.0.3`, Android `versionCode=38`, MIT) provides zero-trust, zero-popup multi-device automation across Android 12–17+, iOS (`xtool` + SwiftPM), Linux, Windows, and macOS (part of the Automatest ecosystem alongside Chaos Engine, Chaos Terminal, and Chaos VR).

- `core/` — Shared stdlib core (`version.py`, `safe_fs.py`, `protocol_manifest.json`, `device_registry.py`, `risk_gate.py`, `tool_registry.py`, `planner_adapter.py`, `campaign_runner.py`).
- `security/chaos_crypto.py` — `ChaosEnvelope v2/v3` (`ECDSA P-256` + `HKDF-SHA256` + `AES-256-GCM`), `CampaignApprovalLease`, slot-aware allowlists, taint wrapping.
- `mcp_server.py` — Fail-closed MCP gateway (`stdio` default, optional loopback `127.0.0.1` HTTP with constant-time bearer auth).
- `relay-server/` — Standalone pure-stdlib `asyncio` blind E2EE relay (`v1.3.0`, zero decryption keys, zero mandatory LLM keys). Legacy `cloudflare-worker/` is deprecated (`HTTP 410 Gone`).
- `android-app/`, `ios-app/`, `desktop-agent/` — Mobile and desktop execution nodes.
- `scripts/ci/`, `scripts/codegen/`, `scripts/release/` — Automated verification gates, manifest codegen, and deterministic release builders.

## Security & Design Invariants

- **Zero-PII & CWE-798:** Never commit secrets, keystores, `.apk`/`.aab`, personal emails (only `@example.com`/`@example.org`/`@example.net`), hosted relay URLs, Drive IDs, or personal home paths.
- **Unsealed templates:** Keep `SEALED_MODE = false` and `REPLACE_WITH_*` placeholders in `SealedConfig.java`, and empty strings in `SealedPairingDefaults.java`.
- **Approval law (`ADR-003` + `ADR-005`):** Preserve `MAX_APPROVALS = 1` on execution leases, `MID_RUN_APPROVALS_ALLOWED = 0`, and `POST_RUN_APPROVALS_ALLOWED = 0`. Never add unleased mutation paths.
- **Safe filesystem I/O:** Route secret, registry, playbook, task, and token I/O through `core/safe_fs.py` (`O_NOFOLLOW | O_NONBLOCK`, `S_ISREG`, bounded reads, `0600` atomic writes).
- **Standalone blind relay:** `relay-server/` must stay pure Python stdlib with zero mandatory imports from `core/` or `security/`, and must never import `planner_adapter.py`.
- **Supply-chain pins:** Every `uses:` action in `.github/workflows/*.yml` must be pinned to a full 40-char commit SHA. Preserve `permissions: { contents: read }` and PR-only `cancel-in-progress`.
- **Brand & neutrality:** Follow Caliber Design System v2.1 Color-Partition Law ([docs/brand/BRAND.md](docs/brand/BRAND.md)) and provider/device neutrality (`scripts/ci/check_provider_device_neutrality.py`). Use canonical product names: `Chaos Control`, `Chaos Engine`, `Chaos Terminal`, `Chaos VR`, `Automatest`.
- **Frozen upgrade constant:** Never alter `"ChaosControl-SealedDefaults-v3.1.1|"` in `ChaosConfigStore.java`.

## Local Verification Commands

```bash
python3 scripts/ci/check_zero_pii.py
python3 scripts/ci/check_provider_device_neutrality.py
python3 scripts/ci/check_single_approval_law.py
python3 scripts/ci/check_manifest_lp_parity.py
python3 scripts/ci/check_caliber_ui_theme.py
python3 scripts/codegen/sync_protocol_manifest.py --check
python3 scripts/ci/check_relay_parity.py --relay relay-server/chaos_control_relay.py
python3 scripts/ci/verify_desktop_bundle.py --verify-temp
PYTHONPATH=.:relay-server python3 -W error::SyntaxWarning -m unittest discover -s relay-server/tests -v
PYTHONPATH=.:relay-server python3 -W error::SyntaxWarning -m unittest discover -s tests -v
```

Apple/macOS proofs (`hud-proof-macos`, `ios-simulator-contract`, `ios-xtool-ipa`) live in `.github/workflows/ci-apple.yml` and run on `push`/`pull_request` to `main`, weekly schedule (`0 8 * * 1`), and `workflow_dispatch`.
