# Contributing to ChaosControl

Thank you for contributing to **ChaosControl** (`AutomatestHQ/chaos-control`), an MIT-licensed monorepo for zero-trust, multi-device, zero-popup automation.

Please review [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) and [SECURITY.md](SECURITY.md) before opening an issue or pull request.

## Monorepo Layout

| Path | Role |
| :--- | :--- |
| `android-app/` | Unsealed Android Shizuku agent (`org.automatest.chaoscontrol`, pure-JDK-17 crypto/policy helpers, `build-apk.sh`, pinned `shizuku-13.1.5.sha256`). |
| `desktop-agent/` | Standalone Linux (`AT-SPI2` / Wayland Portal / `libei`), Windows (`UIA`), and macOS (`AXUIElement`) daemon, bridge, and least-privilege service installer. |
| `relay-server/` | Standalone pure-stdlib Python 3.11+ blind E2EE relay (`chaos_control_relay.py`, `Dockerfile`, `render.yaml`, isolated `relay-server/tests/`). |
| `core/` | Shared stdlib modules: `version.py`, `safe_fs.py`, `device_registry.py`, `nickname_router.py`, `risk_gate.py`, `audit_log.py`, `campaign_runner.py`, `task_file.py`, `tool_registry.py`, `planner_adapter.py`, `learning_engine.py`. |
| `security/` | `chaos_crypto.py` (`ChaosEnvelope v2/v3`, `BatchApprovalLease`, `CampaignApprovalLease`, taint helpers, allowlists). |
| `agent-client/` | Client-side CLI runner consuming signed envelopes and single-approval leases. |
| `mcp_server.py` | Fail-closed MCP gateway (`stdio` default, optional loopback `127.0.0.1` HTTP with bearer auth). |
| `scripts/` | Owner CLI (`chaos_control.py`), CI gates (`scripts/ci/`), and deterministic release asset builder (`scripts/release/`). |
| `skills/` | Portable `skills/chaos-control/` skill package (`MAX_APPROVALS = 1` contract). |
| `docs/` | Architecture Decision Records (`ADR-001`..`ADR-005`), competitor matrix, and `v4.0.0` release notes. |
| `tests/` | Cross-component unit, contract, pure-JDK, and release-prep tests. |
| `cloudflare-worker/` | Deprecated legacy relay (`HTTP 410 Gone`); do not add features here. |

## Prerequisites

- Python `3.11+` (relay server stays 100% stdlib-only with zero mandatory third-party packages).
- JDK `17+` for pure-JDK Java unit harnesses (Android SDK API 35 + build-tools optional; tests skip cleanly when absent).
- Bash for `upgrade-desktop.sh` and `android-app/build-apk.sh --verify-only`.

## Local Verification Commands

Run the full gate suite before opening a pull request:

```bash
python3 scripts/ci/check_zero_pii.py
python3 scripts/ci/check_single_approval_law.py
python3 scripts/ci/check_relay_parity.py --relay relay-server/chaos_control_relay.py
python3 scripts/ci/verify_desktop_bundle.py --verify-temp
PYTHONPATH=.:relay-server python3 -W error::SyntaxWarning -m unittest discover -s relay-server/tests -v
PYTHONPATH=.:relay-server python3 -W error::SyntaxWarning -m unittest discover -s tests -v
```

When modifying `core/tool_registry.py`, `docs/`, or release packaging, also test reproducible asset generation into temporary directories:

```bash
python3 scripts/release/build_v4_release_assets.py --output-dir /tmp/cc-r5-a
python3 scripts/release/build_v4_release_assets.py --output-dir /tmp/cc-r5-b
diff -ru /tmp/cc-r5-a /tmp/cc-r5-b
```

When modifying `android-app/build-apk.sh` or Shizuku pins (with local SDK installed):

```bash
./android-app/build-apk.sh --verify-only
```

## Architectural & Security Rules

1. **Standalone blind relay:** `relay-server/` must stay pure Python stdlib with zero mandatory imports from `core/` or `security/` (optional runtime fallback only; CI verifies standalone execution with `security.*` blocked), and must never import `planner_adapter.py`. Zero decryption keys and zero mandatory LLM keys belong on the relay.
2. **Approval law (`ADR-003` / `ADR-005`):** Never weaken `MAX_APPROVALS = 1`, add `confirm_risky` bypasses, introduce mid-run/post-run prompts, or allow unleased mutations.
3. **Safe file I/O:** Route secret, registry, playbook, task, and token reads/writes through `core/safe_fs.py` (`O_NOFOLLOW | O_NONBLOCK`, `S_ISREG`, bounded size, `0600` atomic write).
4. **Frozen upgrade-migration constants:** Never rename `"ChaosControl-SealedDefaults-v3.1.1|"` in `android-app/src/main/java/org/automatest/chaoscontrol/ChaosConfigStore.java`; existing upgraded devices rely on matching stored hashes.
5. **Version alignment:** Keep `core/version.py` (`APP_VERSION`, `APP_VERSION_CODE`) and `android-app/src/main/AndroidManifest.xml` (`versionName`, `versionCode`) strictly aligned.
6. **Zero fake-success stubs:** Return structured error codes (for example `UNSUPPORTED_BACKEND` or `BACKEND_EXEC_FAILED`) when a platform backend is unavailable.

## Clean-Room MIT Licensing Firewall

All contributions are licensed under the [MIT License](LICENSE).

- **No copyleft or incompatible code:** Never copy, vendor, or derive code from `AGPL-3.0`, `GPL`, `LGPL`, `CC-BY-NC`, `NonCommercial`, or proprietary repositories.
- **No verbatim external copies:** Clean-room design studies may inform architecture notes only; do not paste third-party code, prompts, or keyword tables.
- **Document provenance:** When citing external standards or open-source concepts in `docs/`, record repository, SPDX license, and pinned 40-char commit SHA.

## GitHub Actions Supply-Chain Rule

Every `uses:` entry in `.github/workflows/*.yml` must be pinned to a full **40-character hexadecimal commit SHA** (never mutable tags like `@v4` or `@main`). `scripts/ci/check_zero_pii.py` enforces this on every run.

## No-Personal-Data PR Checklist

Before submitting any pull request, confirm:

- [ ] Zero real email addresses (use only `@example.com`, `@example.org`, or `@example.net`).
- [ ] Zero hardcoded cloud relay/tunnel hostnames, personal device IDs, or private cloud Drive folder/file IDs.
- [ ] Zero personal filesystem paths (use `~` or relative repo paths).
- [ ] Zero API keys, OAuth tokens, private key PEM headers, keystores, `.env` files, or compiled `.apk` / `.aab` artifacts.
- [ ] `SealedConfig.java` retains `SEALED_MODE = false` and all `REPLACE_WITH_*` placeholders; `SealedPairingDefaults.java` fields remain empty strings.
- [ ] All GitHub Actions `uses:` lines are pinned to 40-char commit SHAs.
- [ ] All relative Markdown links resolve on disk.
- [ ] Every command claimed in the PR description was run with exact exit codes recorded.
