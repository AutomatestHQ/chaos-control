# ADR-005: Two-Gate Approval UX & 6-Provider BYOK Planner Layer

- **Status**: Accepted
- **Date**: 2026-12-19
- **Amends**: [ADR-003: Hard Single-Upfront-Approval Law (`MAX_APPROVALS = 1`)](ADR-003-single-upfront-approval-law.md)
- **Tracking**: `#29`, `#43`

## Context

`ADR-003` established `MAX_APPROVALS = 1` as the hard cap on the execution-gate `CampaignApprovalLease`.
Real-world multi-step tasks benefit from separating **Gate 1 (Discovery scope)** from **Gate 2 (Execution plan)**
without ever introducing mid-run or post-run confirmation prompts, while keeping every execution lease pinned to
`MAX_APPROVALS = 1` for backward cryptographic compatibility.

Simultaneously, the planner layer must move strictly client-side with zero mandatory vendor SDKs and zero
API keys touching the cloud relay.

## Decisions

### 1. Two-Gate Approval Constants (Backward-Compatible with `ADR-003`)

Both `security/chaos_crypto.py` and `ChaosEnvelopeVerifier.java` define:

- `MAX_APPROVALS = 1` (preserved execution-gate `CampaignApprovalLease` / `BatchApprovalLease` cap)
- `MAX_UPFRONT_APPROVALS = 1`
- `MAX_DISCOVERY_GATE_APPROVALS = 1` (Gate 1: optional discovery scope approval before Phase 0)
- `MAX_EXECUTION_GATE_APPROVALS = 1` (Gate 2: single execution lease after silent Phase 0 evaluation)
- `TOTAL_CAMPAIGN_APPROVALS_MAX = 2` (`Gate 1 <= 1` + `Gate 2 <= 1`)
- `MID_RUN_APPROVALS_ALLOWED = 0`
- `POST_RUN_APPROVALS_ALLOWED = 0`

Flow invariants:

1. **Gate 1 — Discovery (`<= 1`)**: Optional scope consent before silent read-only investigation.
2. **Phase 0 — Silent Evaluation (`0` approvals)**: Strict `PHASE0_READONLY_OPS` firewall (incl. `device.capabilities`, `device.guide`).
3. **Gate 2 — Execution (`<= 1`)**: Present deterministic `core/risk_gate.py` dry-run preview; mint one `CampaignApprovalLease` (`MAX_APPROVALS = 1`).
4. **Phase 2 & 3 — Execute & Report (`0` approvals)**:
   - Any attempt to exceed the approval budget fails with `409 APPROVAL_BUDGET_EXCEEDED`.
   - Any unleased mutation fails with `403 UNLEASED_MUTATION_FORBIDDEN`.
   - Unexpected UI drift skips only the affected `item_id` (`SKIPPED_LEFT_UNTOUCHED`), executes `finally: stop_bg()`, and emits `unexpected_findings[]`.

### 2. Unified Tool Gateway & Runtime Introspection (`#29`)

- `core/tool_registry.py` is the pure-stdlib single source of truth for all canonical Shared, Desktop-only, and Campaign tools, exporting deterministic Gemini, OpenAPI 3.1, MCP, and OpenAI schemas.
- `mcp_server.py` exposes Phase 0 read-only tools, `device.capabilities`, `device.guide`, `campaign.plan_dry_run`, `investigate_readonly`, and signed `campaign.execute_approved` ONLY (`stdio` default, optional loopback `127.0.0.1` HTTP with constant-time bearer auth; non-loopback hosts like `0.0.0.0` rejected fail-closed).
- Cloud relay `/goal` and Drive `goal` tasks fail closed with HTTP `403 LEGACY_GOAL_DISABLED` unless `CHAOS_ALLOW_LEGACY_GOAL=1` AND `CHAOS_REQUIRE_E2EE_V2` is unset.

### 3. Android API 31-35 Core & API 36+ `androidx.appfunctions` Note

- Production execution stays anchored on **Android API 31-35** using Shizuku `VirtualDisplay` + redacted `UiAutomation` accessibility trees (`min-api 31`).
- **Android API 36+** `androidx.appfunctions` is tracked as an additive evaluation target only; it does not replace or weaken the Shizuku/a11y core, `OWNER_POLICY`, or `CampaignApprovalLease` verification.

### 4. Client-Side 6-Provider BYOK Profiles (`core/planner_adapter.py`)

Zero mandatory vendor SDKs (`urllib.request` + `json` stdlib only); never imported by `relay-server/`:

| Provider | API Key Env | Auth Header | Notes |
| --- | --- | --- | --- |
| `gemini` | `GEMINI_API_KEY` | `x-goog-api-key` | Never `?key=...` query param |
| `openai` | `OPENAI_API_KEY` | `Authorization: Bearer` | HTTPS only |
| `anthropic` | `ANTHROPIC_API_KEY` | `x-api-key` + `anthropic-version` | HTTPS only |
| `openrouter` | `OPENROUTER_API_KEY` | `Authorization: Bearer` | HTTPS only |
| `xai` | `XAI_API_KEY` | `Authorization: Bearer` | HTTPS only |
| `local_openai_compat` | `CHAOS_PLANNER_API_KEY` (optional) | Optional `Bearer` | `CHAOS_PLANNER_BASE_URL`; non-loopback plaintext `http://` refused |

Hard security invariants: zero API keys in relay, task files, CLI argv, URL query strings, logs, or APK assets; bounded response reads; redacted HTTP errors; `norm1000` bounds validation (`0..1000`, finite, non-bool); planner outputs may never carry `campaign_lease`, `batch_preauthorized`, or bypass flags.
