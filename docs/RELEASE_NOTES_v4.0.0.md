# ChaosControl `v4.0.0` Release Notes

- **Version:** `4.0.0` (Android `versionCode=35`)
- **Status:** Published on 2026-12-21 as signed tag `v4.0.0` at commit `1c48df7fbad68f172010f3c930b36c2b2fdf7cbc`, with GitHub Release assets and `SHA256SUMS.txt`. Public-launch epic `#46` is closed. Legacy `MohabMohie/chaos-control` stays private and is archived permanently.
- **Release:** [https://github.com/AutomatestHQ/chaos-control/releases/tag/v4.0.0](https://github.com/AutomatestHQ/chaos-control/releases/tag/v4.0.0)
- **License:** [MIT License](../LICENSE)
- **Full history:** [CHANGELOG.md](../CHANGELOG.md)

## Highlights

`v4.0.0` consolidates ChaosControl into one public, MIT-licensed monorepo (`AutomatestHQ/chaos-control`) with unified multi-assistant tool schemas, client-side 6-provider BYOK planning, `ADR-005` Two-Gate Approval UX, hardened Android and Desktop background control, and reproducible release packaging:

- **PR `#61` (`#58`, `#59`):** `relay-server/Dockerfile`, Shizuku SHA-256 pin (`android-app/shizuku-13.1.5.sha256`), `build-apk.sh --verify-only`, desktop bundle parity, service manifest hardening, and `core/safe_fs.py` IO hardening.
- **PR `#63` (`#27`, `#49`):** Hybrid Android `AccessibilityService` fallback, `ui.paste_text` with clipboard gating, pure-JDK control helpers, `OwnerPolicy.java` wiring, deeplink filtering, and honest `display_state_known` reporting.
- **PR `#67` (`#28`, `#30`):** Live AT-SPI2 / Windows UIA / macOS AX gap closures, `blocked_apps.json`, `ui.drag`, `shaft-cli` browser ops, layered `doctor` diagnostics taxonomy, secret scrubbing, and `ZeroPcPairingManager` single-instance lock.
- **PR `#69` (`#29`, `#43`):** `core/tool_registry.py` (Function Declarations, OpenAPI 3.1, MCP, OpenAI), fail-closed `mcp_server.py`, 6-provider stdlib `core/planner_adapter.py`, [ADR-005](ADR-005-two-gate-approval-and-byok-providers.md) Two-Gate UX, and relay `/goal` opt-in gate.
- **Round 5 (`#60`, `#45`, `#44` prep):** `SECURITY.md`, `CONTRIBUTING.md`, `CHANGELOG.md`, `CODE_OF_CONDUCT.md`, [COMPETITOR_MATRIX.md](COMPETITOR_MATRIX.md), stale docstring refresh, version bump (`4.0.0` / `versionCode=35`), and deterministic `scripts/release/build_v4_release_assets.py`.
- **PR `#73` (closes `#62`, `#64`, `#65`, `#66`, `#68`, `#70`, `#72`):** Consolidated hardening follow-ups across task keys, lease expiry and bounds, session lock re-acquisition, Windows UIA/cross-OS parity, and MCP/planner guards.
- **PR `#92` (closes `#74`, `#75`):** Single-source `core/protocol_manifest.json` (`57` tool specs / `53` desktop-allowed v3 commands, verified by `scripts/codegen/sync_protocol_manifest.py --check`), `desktop-agent/shaft_mcp_client.py` (`ShaftMcpClient`), `desktop-agent/guide_hud.py`, `300s` heartbeated leases, `#48` post-recovery window verification, Quick Settings pause epoch revocation, and Drive Queue Bus docs.
- **PR `#93` (closes `#76`):** Multi-device registry/router upgrades, `desktop-agent/ios_companion.py`, Android Display-0 foreground attach, 3-tier playbooks, `agent-client/offline_drive_sealer.py`, Skill `v4.1` ([skills/chaos-control/SKILL.md](../skills/chaos-control/SKILL.md)), and [ADR-006](ADR-006-chaos-terminal-handoff.md).

## Breaking Changes & Migration from `v3.2.0`

1. **Zero personal defaults (PR `#56`):** Hardcoded hosted relay URLs and personal nicknames were removed. Supply `--relay-url` / `CHAOS_RELAY_URL` and `--relay-ws-url` explicitly.
2. **Unified monorepo relay source:** Deploy `relay-server/` from `AutomatestHQ/chaos-control` (`relay-server/render.yaml`, `rootDir: relay-server`, or `relay-server/Dockerfile`). Legacy `cloudflare-worker/` remains disabled (`HTTP 410 Gone`).
3. **Relay `/goal` disabled by default:** Plaintext `/goal` and Drive `goal` tasks return `HTTP 403 LEGACY_GOAL_DISABLED` unless `CHAOS_ALLOW_LEGACY_GOAL=1` is set and `CHAOS_REQUIRE_E2EE_V2` is unset. Prefer client-side BYOK (`core/planner_adapter.py`).
4. **In-place Android upgrade safety (`versionCode 34 -> 35`):** `ChaosConfigStore.java` keeps the frozen `"ChaosControl-SealedDefaults-v3.1.1|"` hash domain prefix intact so upgraded devices continue detecting newly compiled pairing defaults without clearing app data.
5. **`ADR-005` Two-Gate UX:** Execution leases remain pinned to `MAX_APPROVALS = 1`. Gate 1 discovery approval is optional (`MAX_DISCOVERY_GATE_APPROVALS = 1`), `TOTAL_CAMPAIGN_APPROVALS_MAX = 2`, and mid-run/post-run prompts remain `0`.

## Security Invariants

- **Blind E2EE Relay:** Zero decryption keys and zero mandatory LLM API keys on `relay-server/`.
- **Dual-pin TLS SPKI:** Sealed Android APKs enforce `RELAY_SPKI_PIN_SHA256` / `RELAY_NEXT_SPKI_PIN_SHA256`.
- **Unsealed git templates:** Committed `SealedConfig.java` stays `SEALED_MODE = false` with `REPLACE_WITH_*` placeholders; `SealedPairingDefaults.java` fields remain empty strings.
- **No pre-sealed APKs or secrets in releases:** Release tarballs exclude `.apk`, `.aab`, `.p12`, `.pfx`, `.jks`, `.keystore`, `.pem`, `.key`, `.env`, and `__pycache__`.
- **Supply-chain gates:** `check_zero_pii.py` enforces 40-char SHA action pinning and zero personal data across every tracked file.

## Reproducible Release Assets (Zero Secrets, Zero Pre-Sealed APKs)

Generate deterministically with:

```bash
python3 scripts/release/build_v4_release_assets.py --output-dir dist/v4.0.0
cd dist/v4.0.0 && sha256sum -c SHA256SUMS.txt
```

| Asset | Contents |
| :--- | :--- |
| `chaos-control-desktop-v4.0.0.tar.gz` | Verified desktop bundle (`chaos-control`, `upgrade-desktop.sh`, `core/`, `security/`, `desktop-agent/`, `relay-server/`, `agent-client/`, `skills/`, `docs/`, `scripts/`, `SHA256SUMS.txt`). |
| `chaos-control-relay-v4.0.0.tar.gz` | Clean standalone blind E2EE relay runtime (`chaos_control_relay.py`, `Dockerfile`, `.dockerignore`, `install-workstation-relay.sh`, `render.yaml`, `requirements.txt`, `scripts/`). |
| `chaos-control-android-source-v4.0.0.tar.gz` | Unsealed Android template (`android-app/`, `core/version.py`, `LICENSE`). Fails closed if `SEALED_MODE = true` or signing artifacts are present. |
| `chaos-control-tool-schemas-v4.0.0.tar.gz` | Deterministic `function-declarations.json`, `openapi-3.1.json`, `mcp.json`, and `openai.json` exported from `core/tool_registry.py`. |
| `SHA256SUMS.txt` | Sorted SHA-256 digests covering all 4 release tarballs. |

Published checksums from a clean clone of tag `v4.0.0` (`SOURCE_DATE_EPOCH=315532800`):

```
af442b2c02bdb4aa229af5f29e1819ec405870bae388d1238e525323f8ff4062  chaos-control-android-source-v4.0.0.tar.gz
39588df1c61974df9e3c341a3f6d918fb236056cec860beb39eedbb75314db52  chaos-control-desktop-v4.0.0.tar.gz
56fd98043160577526f03e0f61ac007b25dcdd11b0a6f15ed774e5ce98cb1a9d  chaos-control-relay-v4.0.0.tar.gz
24c8b5ef1241ac3a95a2a016cebf7bc1c67f289640834a2b3763ae80ee5af8a4  chaos-control-tool-schemas-v4.0.0.tar.gz
```

The release builder records each source file as `0755` when the user-executable bit is set and `0644` otherwise. Rebuild from a POSIX clone of the tag so the published checksums match.

## One-Line Zero-Default Bootstrap

### Option A — Coding Agent Prompt

```text
Clone https://github.com/AutomatestHQ/chaos-control at tag v4.0.0, verify SHA256SUMS.txt and run python3 scripts/ci/check_zero_pii.py, then interactively ask me for MY own values only (owner email, relay HTTPS/WSS URL or deploy target such as Render/Docker/Fly, keystore path/alias, device nicknames, and optional BYOK provider env var name — never print or commit secrets), run ./chaos-control init-and-seal to build and sign my owner-locked Android APK, install/enroll my desktop daemon with ./chaos-control enroll-desktop --install-service, and finish with ./chaos-control doctor --json verifying zero errors.
```

### Option B — Deterministic Shell Bootstrap

*(A fresh clone of tag `v4.0.0` was verified with `check_zero_pii.py`, a rebuild of the published `SHA256SUMS.txt`, and `./chaos-control doctor --skip-systemd --json`. Interactive seal and enroll still require the owner's own secrets.)*

```bash
git clone --depth 1 --branch v4.0.0 https://github.com/AutomatestHQ/chaos-control.git && cd chaos-control && \
export CHAOS_RELAY_URL="https://your-relay.example.com" CHAOS_RELAY_WS_URL="wss://your-relay.example.com/ws" && \
case "$(uname -s)" in Linux) CHAOS_PLATFORM=linux ;; Darwin) CHAOS_PLATFORM=macos ;; MINGW*|MSYS*|CYGWIN*) CHAOS_PLATFORM=windows ;; *) echo "Unsupported OS: $(uname -s)" >&2 && false ;; esac && \
read -rs -p "Keystore pass: " CHAOS_KS_PASS && echo && export CHAOS_KS_PASS && \
read -rs -p "Relay HMAC secret (64 hex): " CHAOS_RELAY_SECRET && echo && export CHAOS_RELAY_SECRET && \
mkdir -p ~/.chaos-control/bus/queue/desktop ~/.chaos-control/bus/results/desktop && \
chmod 0700 ~/.chaos-control/bus ~/.chaos-control/bus/queue ~/.chaos-control/bus/results ~/.chaos-control/bus/queue/desktop ~/.chaos-control/bus/results/desktop && \
./chaos-control init-and-seal --owner-email "you@example.com" --relay-url "$CHAOS_RELAY_URL" --relay-ws-url "$CHAOS_RELAY_WS_URL" --relay-secret-env CHAOS_RELAY_SECRET --device-nickname phone --output dist/chaos-control-owner.apk && \
./chaos-control enroll-desktop --nickname desktop --platform "$CHAOS_PLATFORM" --relay-url "$CHAOS_RELAY_URL" --install-service && \
(if [ "$CHAOS_PLATFORM" = linux ]; then systemctl --user daemon-reload && systemctl --user enable --now chaos-control-desktop.service; fi) && \
mkdir -p ~/.local/bin && ln -sfn "$PWD/chaos-control" ~/.local/bin/chaos-control && \
./chaos-control doctor
```

*Note: On headless Linux runners without a `systemd --user` session, omit the `systemctl` line and run `./chaos-control doctor --skip-systemd`. When installing from the verified desktop release tarball (`chaos-control-desktop-v4.0.0.tar.gz`) instead of a git clone, run `./upgrade-desktop.sh` to verify `SHA256SUMS.txt` and create the `~/.local/bin/chaos-control` wrapper; from a git clone directly, symlink `mkdir -p ~/.local/bin && ln -sfn "$PWD/chaos-control" ~/.local/bin/chaos-control`.*

## Launch & Owner-Gate Checklists (`#44`, `#46`, `#31`)

### Completed Code & Prep Gates

- [x] `#58`, `#59` — build, `relay-server/Dockerfile`, Shizuku SHA-256 pin, bundle parity, `safe_fs` hardening (PR `#61`).
- [x] `#27`, `#49` — Android hybrid `AccessibilityService` fallback, `ui.paste_text`, pure-JDK helpers, honest display state (PR `#63`).
- [x] `#28`, `#30` — Desktop AT-SPI2/UIA/AX actions, `blocked_apps.json`, `OwnerPolicy` / `doctor` taxonomy, pairing lock (PR `#67`).
- [x] `#29`, `#43` — `core/tool_registry.py`, `mcp_server.py`, 6-provider BYOK, `ADR-005` Two-Gate UX, `/goal` gate (PR `#69`).
- [x] `#60`, `#45` — Governance docs, stale docstring refresh, frozen hash literal comment, competitor matrix (Round 5).
- [x] `#44` prep — `core/version.py` & `AndroidManifest.xml` at `4.0.0` / `versionCode=35`, deterministic release builder, release notes.
- [x] `#62`, `#64`, `#65`, `#66`, `#68`, `#70`, `#72` — Consolidated review hardening follow-ups closed (PR `#73`).
- [x] `#74`, `#75` — Single-source `core/protocol_manifest.json` (`57`/`53` specs), `ShaftMcpClient`, `desktop-agent/guide_hud.py`, `300s` heartbeated leases, `#48` post-recovery check, Quick Settings pause epoch revocation, and Drive Queue Bus docs (PR `#92`).
- [x] `#76` — Multi-device registry/router, `desktop-agent/ios_companion.py`, Android Display-0 foreground attach, 3-tier playbooks, `agent-client/offline_drive_sealer.py`, Skill `v4.1`, and [ADR-006](ADR-006-chaos-terminal-handoff.md) (PR `#93`).
- [x] `#57` — Render relay cutover closed; archived `MohabMohie/chaos-control-relay` kept intact (owner decision 2026-12-20).
- [x] `#47` (code) — Already fixed on `main` (returns `-1` / `display_state_known: false` instead of fabricating awake/asleep state).
- [x] `#48` (code) — Post-recovery window verification fixed in PR `#92`.
- [x] `#47`, `#48` — Owner closed the physical Android checks as completed on 2026-12-21.
- [x] `#31` — Owner closed the MuseDive umbrella as completed on 2026-12-21.
- [x] GitHub branch protection / ruleset on `main` — `main-protection` requires both CI jobs before merge.

### `#31` Hardening Review Summary

- **Zero-PII & supply chain:** `check_zero_pii.py` enforces zero secrets/emails/personal paths/Drive IDs and 40-char SHA pinning on all GitHub Actions; CI also checks `sync_protocol_manifest.py --check`, `bash -n android-app/build-apk.sh` (plus optional `shellcheck`), and a temp-dir `build_v4_release_assets.py` + `sha256sum -c SHA256SUMS.txt` smoke test.
- **Approval law invariants:** [ADR-003](ADR-003-single-upfront-approval-law.md) (`MAX_APPROVALS = 1`) and [ADR-005](ADR-005-two-gate-approval-and-byok-providers.md) (`TOTAL_CAMPAIGN_APPROVALS_MAX = 2`, zero mid-run/post-run prompts) verified by `check_single_approval_law.py`.
- **Single-source manifest & standalone relay parity:** `core/protocol_manifest.json` (`57`/`53` specs) stays in sync across Python/gateway layers; `relay-server/chaos_control_relay.py` passes standalone parity tests without `security.chaos_crypto`.
- **Do-Not-Adopt boundaries:** Zero plaintext relay LLM keys, zero unsealed `SEALED_MODE = true` git templates, zero pre-sealed APKs/secrets in release assets, and zero runtime approval-popup regression.

### Owner Actions Remaining Before / After `v4.0.0`

- [x] **`#44` (public `v4.0.0` release tag):** Owner instructed publish. Signed tag `v4.0.0`, GitHub Release assets, `SHA256SUMS.txt`, and a fresh-clone rebuild check landed on 2026-12-21.
- [x] **`#46` (launch epic):** Owner closed the public-launch epic on 2026-12-21. `AutomatestHQ/chaos-control` stays public. Legacy `MohabMohie/chaos-control` stays private, is not deleted, and is archived permanently. `MohabMohie/chaos-control-relay` remains archived and kept intact.

### Previously Tracked Hardening Follow-Ups (Resolved)

- Closed by PR `#73`: `#62`, `#64`, `#65`, `#66`, `#68`, `#70`, `#72`.
