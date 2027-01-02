#!/usr/bin/env python3
"""
check_single_approval_law.py - Static CI Guardrail for ChaosControl Single-Upfront-Approval Law.

Enforces across Python (`core/`, `security/`, `scripts/`, `relay-server/`, `desktop-agent/`, `agent-client/`)
and Java (`android-app/`):
  1. Zero interactive `input(` calls in runtime execution, batch, adapter, daemon, or verifier paths.
  2. `MAX_APPROVALS == 1` and `mid_run_approval_policy == "FORBIDDEN"` / `post_run_approval_policy == "FORBIDDEN"`.
  3. Zero mutating opcodes in `PHASE0_READONLY_OPS`, plus strict Python <-> Java parity on `PHASE0_READONLY_OPS`.
  4. Campaign execution paths guarantee `finally` `stop_bg` teardown and `unexpected_findings` reporting.
"""

from __future__ import annotations

import argparse
import ast
import json
import re
import sys
from pathlib import Path

RUNTIME_PYTHON_FILES = (
    "core/audit_log.py",
    "core/campaign_runner.py",
    "core/device_registry.py",
    "core/learning_engine.py",
    "core/nickname_router.py",
    "core/planner_adapter.py",
    "core/risk_gate.py",
    "core/safe_fs.py",
    "core/task_file.py",
    "core/tool_registry.py",
    "mcp_server.py",
    "security/chaos_crypto.py",
    "scripts/chaos_control.py",
    "scripts/fleet_doctor.py",
    "relay-server/chaos_control_relay.py",
    "desktop-agent/chaos_desktop_daemon.py",
    "desktop-agent/install_service.py",
    "desktop-agent/shaft_mcp_bridge.py",
    "desktop-agent/shaft_mcp_client.py",
    "desktop-agent/guide_hud.py",
    "desktop-agent/ios_companion.py",
    "desktop-agent/capture_driver.py",
    "desktop-agent/input_takeover.py",
    "desktop-agent/visual_preflight.py",
    "desktop-agent/voice_duplex.py",
    "desktop-agent/gpu_readiness.py",
    "desktop-agent/local_gpu_workers.py",
    "desktop-agent/obs_capture_bridge.py",
    "desktop-agent/nle_batch_runner.py",
    "core/os_predicates.py",
    "core/rfc8785.py",
    "core/state_store.py",
    "core/graph_revision.py",
    "core/codegraph_serve.py",
    "core/live_router.py",
    "core/agui_bridge.py",
    "core/bench_runner.py",
    "core/timeout_reconcile.py",
    "core/surface_leases.py",
    "security/jws_bundle.py",
    "agent-client/chaos_control_client.py",
    "agent-client/offline_drive_sealer.py",
    "core/entitlements.py",
    "core/mobile_streaming.py",
    "core/permission_subset.py",
    "core/playbook_cache.py",
    "core/transport_guards.py",
    "core/recipe_verifier.py",
    "core/session_lock.py",
    "core/three_d_lease.py",
    "core/mcp_exec_guard.py",
    "security/dpop.py",
    "security/node_tokens.py",
    "desktop-agent/acp_worker_mux.py",
    "desktop-agent/browser_bridge.py",
    "desktop-agent/playwright_worker.py",
    "desktop-agent/sandbox_runner.py",
    "desktop-agent/session_resurrection.py",
    "desktop-agent/ipc_socket.py",
    "desktop-agent/pty_backpressure.py",
    "desktop-agent/watcher_tokens.py",
    "desktop-agent/wave_snapshot.py",
    "desktop-agent/pty_win32.py",
    "core/render_worker_supervisor.py",
    "core/cedar_mcp_args.py",
    "core/lsp_worker_lifecycle.py",
    "core/host_gateway_egress.py",
    "core/ephemeral_token_broker.py",
    "core/cswsh_origin_gate.py",
    "desktop-agent/browser_domain_guard.py",
    "desktop-agent/vault_secret_typer.py",
    "desktop-agent/browser_watchdog.py",
    "desktop-agent/ignore_guard.py",
    "desktop-agent/atomic_patch_applier.py",
    "desktop-agent/mcp_manifest_pin.py",
    "core/state_slice_guard.py",
    "desktop-agent/mcp_inspect_guard.py",
    "security/action_permission_matrix.py",
    "security/token_audience_guard.py",
    "security/attachment_handle_quarantine.py",
    "security/opaque_secret_placeholder.py",
    "security/egress_url_classifier.py",
    "core/bind_guard.py",
    "core/linear_jwt_scrubber.py",
    "core/overlay_runtime.py",
    "core/safe_settings_store.py",
    "core/streaming_lease_status.py",
    "core/terminal_hud_status.py",
    "core/tool_cred_isolation.py",
    "desktop-agent/cdp_trace_collector.py",
    "desktop-agent/dpr_bbox_clamp.py",
    "desktop-agent/gpusched_ctc_runner.py",
    "desktop-agent/kernel_sandbox_runner.py",
    "desktop-agent/sandbox_egress_proxy.py",
    "desktop-agent/sandbox_netns_bridge.py",
    "core/observation_delta.py",
    "core/receipt_journal.py",
    "core/channel_registry.py",
    "core/lease_verifier.py",
    "core/mcp_socket_firewall.py",
    "core/plugin_child_confinement.py",
    "core/skill_lock_attestor.py",
    "desktop-agent/browser_guest_bridge.py",
    "desktop-agent/github_broker.py",
    "desktop-agent/github_host_broker.py",
    "desktop-agent/ssh_stdio_worker.py",
    "desktop-agent/update_supervisor.py",
    "desktop-agent/voice_ptt_bridge.py",
    "relay-server/ssrf_and_oauth_guard.py",
    "core/adaptive_cascade.py",
    "core/knowledge_book_guard.py",
    "core/local_inference_guard.py",
    "core/staged_bakeoff_gate.py",
    "core/icm_stage_gate_guard.py",
    "core/exploratory_seed_guard.py",
    "core/nvme_kv_slot_guard.py",
    "core/voice_worker_and_mcp_guard.py",
    "core/codegraph_phase0_guard.py",
    "core/mcpfs_mount_and_wiki_guard.py",
    "core/motion_creator_studio_guard.py",
    "core/seg_runtime_channel_and_dast_guard.py",
    "core/forge_undo_and_swarm_guard.py",
    "core/cve_intel_egress_and_cache_guard.py",
    "core/audio_postprod_ingress_guard.py",
    "core/voice_persona_bundle_and_worker_guard.py",
    "core/mobile_reel_task_governor.py",
    "core/diagram_viewer_isolation_guard.py",
    "core/remotion_registry_and_demo_trace_guard.py",
    "core/youtube_readonly_telemetry_broker.py",
    "core/spatial_3d_sandbox_and_asset_guard.py",
    "core/lottie_dotlottie_and_creator_mcp_guard.py",
    "core/ontology_incident_triage_guard.py",
    "core/ocr_review_lease_and_workspace_firewall.py",
    "core/astryx_cli_mcp_and_init_fence.py",
    "core/continuity_doctor_and_elevated_guard.py",
    "core/fleet_mesh_registry_v4.py",
    "core/android_host_stream_contract.py",
    "desktop-agent/cross_os_media_input_bridge.py",
    "core/kmp_shared_ui_shell_contract.py",
    "core/fleet_sync_clipboard_and_vault_plane.py",
    "core/kid_game_sandbox_and_playtest_guard.py",
    "core/sentinel_egress_and_scheduled_approval_guard.py",
    "core/version_resolver.py",
    "core/apple_tier1_client_contract.py",
    "core/headed_terminal_launcher.py",
    "core/ios_replaykit_and_guide_hud_guard.py",
    "desktop-agent/macos_host_parity_contract.py",
    "desktop-agent/ios_wireless_xpc_and_zeromac_ci_contract.py",
    "core/render_review_feed_and_fsl_guard.py",
    "core/grounded_ui_span_and_key_isolation_guard.py",
    "core/chaos_vr_session_and_byoa_guard.py",
    "core/pbr_shader_and_gpu_lookdev_guard.py",
    "desktop-agent/desktop_stream_backend.py",
    "desktop-agent/desktop_companion_ui.py",
    "core/multi_transport_failover.py",
    "core/byte_cap_media_and_clipboard_guard.py",
    "core/vr_cinema_intent_and_gpu_offload_guard.py",
    "core/mobile_back_gesture_and_diagnostics_contract.py",
    "core/strata_runtime_canary_and_failover_guard.py",
    "core/trace_workshop_sandbox_and_alias_guard.py",
    "core/eval_sandbox_and_trajectory_guard.py",
    "core/agent_done_receipt_and_lease_tamper_guard.py",
    "core/vr_dad_copilot_bridge.py",
    "desktop-agent/vr_copilot_relay_bridge.py",
    "core/file_transfer_contract.py",
    "desktop-agent/file_transfer_backend.py",
    "core/fleet_app_updater.py",
    "core/dashboard_device_farm_telemetry_bridge.py",
    "core/cdp_design_md_extractor_and_ssrf_guard.py",
    "core/mcp_gateway_virtual_toolset_and_ssrf_guard.py",
    "core/skill_evaluator_bundle_guard.py",
    "core/private_bundle_preseal_hook.py",
    "core/release_presign_exposure_and_attestation_guard.py",
    "core/artifact_trap_admission_and_terminal_sanitizer.py",
    "core/centralized_approval_and_codeact_sandbox_fence.py",
    "core/bloodshot_spki_and_vulkan_dgpu_guard.py",
    "core/drive_claim_recovery.py",
    "core/voice_refinement_checkpoint_and_cors_guard.py",
    "core/webshot_studio_security_and_paid_gen_fence.py",
    "core/social_publish_draft_and_dsh_fence_guard.py",
    "core/articulatory_rig_and_vst_plugin_fence.py",
    "core/console_recomp_soak_and_byod_guard.py",
    "core/dory2_looped_runtime_and_vram_fence.py",
    "core/_ctl3_hardening.py",
    "core/ui_registry_mcp_and_approval_surface_guard.py",
    "core/auth_transition_observation_and_overlay_guard.py",
    "core/kinetic_text_approval_and_settle_guard.py",
    "core/design_round_wake_guard.py",
    "core/aib_guide_presence_hud.py",
    "core/ssrf_fenced_dom_unslop_snapshot_guard.py",
    "core/unslop_surface_and_injection_guard.py",
    "core/high_friction_gesture_and_undo_lease_guard.py",
    "core/review_artifact_and_optimistic_lease_guard.py",
    "core/blurhash_som_and_approval_microcopy_guard.py",
    "core/duplex_voice_barge_in_and_egress_guard.py",
    "core/progressive_playbook_and_tool_rag.py",
    "core/cmg_tier0_envelope_and_locator_synthesizer.py",
    "core/fgs_shared_gpu_and_cu132_governor.py",
    "core/lastkv_vllm_overlay_and_vram_admission_guard.py",
    "core/tmux_argv_budget_and_gpu_session_lease_guard.py",
    "security/mcp_ui_and_deploy_fence.py",
    "core/skh_private_4repo_sync_scheduler_and_hook_posture.py",
    "desktop-agent/gpu_arch_quant_admission_gate.py",
    "scripts/release/release_contract.py",
)

PROTOCOL_MANIFEST_REL = "core/protocol_manifest.json"
RISK_GATE_REL = "core/risk_gate.py"

JAVA_VERIFIER_REL = "android-app/src/main/java/org/automatest/chaoscontrol/ChaosEnvelopeVerifier.java"
JAVA_ADAPTER_REL = "android-app/src/main/java/org/automatest/chaoscontrol/ShaftMcpMobileAdapter.java"
JAVA_SERVICE_REL = "android-app/src/main/java/org/automatest/chaoscontrol/ChaosRelayService.java"
SKILL_MD_REL = "skills/chaos-control/SKILL.md"
ADR005_INT_CONSTANTS = (
    ("MAX_APPROVALS", 1),
    ("MAX_DISCOVERY_GATE_APPROVALS", 1),
    ("MAX_EXECUTION_GATE_APPROVALS", 1),
    ("TOTAL_CAMPAIGN_APPROVALS_MAX", 2),
    ("MID_RUN_APPROVALS_ALLOWED", 0),
    ("POST_RUN_APPROVALS_ALLOWED", 0),
)


def _extract_java_string_set(java_src: str, const_name: str) -> set[str]:
    m = re.search(
        rf"(?:public|private)\s+static final Set<String>\s+{re.escape(const_name)}\s*=.*?Arrays\.asList\((.*?)\)\s*\)\s*\);",
        java_src,
        flags=re.DOTALL,
    )
    if not m:
        raise ValueError(f"Could not locate Java constant {const_name}")
    return set(re.findall(r'"([^"]+)"', m.group(1)))


def _extract_python_frozenset(py_src: str, const_name: str) -> set[str]:
    tree = ast.parse(py_src)
    bindings: dict[str, ast.expr] = {}
    for node in tree.body:
        if isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name) and node.value is not None:
            bindings[node.target.id] = node.value
        elif isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            bindings[node.targets[0].id] = node.value

    def _eval(expr: ast.expr, seen: frozenset[str]) -> set[str]:
        if isinstance(expr, ast.Name):
            if expr.id in seen or expr.id not in bindings:
                raise ValueError(f"Unresolvable reference {expr.id} in {const_name}")
            return _eval(bindings[expr.id], seen | {expr.id})
        if isinstance(expr, ast.BinOp) and isinstance(expr.op, ast.BitOr):
            return _eval(expr.left, seen) | _eval(expr.right, seen)
        if (
            isinstance(expr, ast.Call)
            and isinstance(expr.func, ast.Name)
            and expr.func.id in ("frozenset", "set")
            and len(expr.args) == 1
            and not expr.keywords
            and isinstance(expr.args[0], (ast.Set, ast.List, ast.Tuple))
        ):
            vals: set[str] = set()
            for elt in expr.args[0].elts:
                if not (isinstance(elt, ast.Constant) and isinstance(elt.value, str)):
                    raise ValueError(f"Non-string element in {const_name}")
                vals.add(elt.value)
            return vals
        raise ValueError(f"Unsupported frozenset expression in {const_name}")

    if const_name not in bindings:
        raise ValueError(f"Could not locate Python frozenset {const_name}")
    return _eval(bindings[const_name], frozenset({const_name}))


def audit_single_approval_law(repo_root: Path, desktop_only: bool = False) -> list[str]:
    errors: list[str] = []

    # 1. AST scan for interactive input() calls and single-source *EpochGuard in runtime modules
    epoch_guard_defs: list[tuple[str, str, int]] = []
    crypto_parsed = False
    for rel in RUNTIME_PYTHON_FILES:
        fpath = repo_root / rel
        if not fpath.is_file():
            errors.append(f"Missing runtime file: {rel}")
            continue
        tree = ast.parse(fpath.read_text(encoding="utf-8"), filename=rel)
        if rel == "security/chaos_crypto.py":
            crypto_parsed = True
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "input":
                errors.append(f"Interactive input() forbidden in runtime path: {rel}:{node.lineno}")
            elif isinstance(node, ast.ClassDef) and node.name.endswith("EpochGuard"):
                epoch_guard_defs.append((rel, node.name, node.lineno))
                if rel != "security/chaos_crypto.py" or node.name != "GenerationEpochGuard":
                    errors.append(
                        f"EpochGuard class must only be defined as GenerationEpochGuard in "
                        f"security/chaos_crypto.py: {rel}:{node.lineno} defines {node.name}"
                    )
    if crypto_parsed:
        canonical_guards = [
            d for d in epoch_guard_defs if d[0] == "security/chaos_crypto.py" and d[1] == "GenerationEpochGuard"
        ]
        if len(canonical_guards) != 1:
            errors.append(
                f"security/chaos_crypto.py must define class GenerationEpochGuard exactly once "
                f"(found {len(canonical_guards)})"
            )

    def _read_optional(rel_path: str) -> str | None:
        p = repo_root / rel_path
        return p.read_text(encoding="utf-8") if p.is_file() else None

    crypto_src = _read_optional("security/chaos_crypto.py")
    relay_src = _read_optional("relay-server/chaos_control_relay.py")

    java_verifier_src: str | None = None
    java_adapter_src: str | None = None
    java_svc_src: str | None = None
    if not desktop_only:
        java_sources: dict[str, str | None] = {}
        for java_rel in (JAVA_VERIFIER_REL, JAVA_ADAPTER_REL, JAVA_SERVICE_REL):
            jpath = repo_root / java_rel
            if not jpath.is_file():
                errors.append(f"Missing Java target file: {java_rel}")
                java_sources[java_rel] = None
            else:
                java_sources[java_rel] = jpath.read_text(encoding="utf-8")
        java_verifier_src = java_sources[JAVA_VERIFIER_REL]
        java_adapter_src = java_sources[JAVA_ADAPTER_REL]
        java_svc_src = java_sources[JAVA_SERVICE_REL]

    # 2. MAX_APPROVALS == 1 & policy checks in Python (+ Java when not desktop_only)
    skill_md_path = repo_root / SKILL_MD_REL
    skill_md_src = skill_md_path.read_text(encoding="utf-8") if skill_md_path.is_file() else ""
    if not skill_md_src:
        errors.append(f"Missing {SKILL_MD_REL}")

    if crypto_src is not None:
        if not re.search(r"^\s*MAX_APPROVALS(?:\s*:\s*int)?\s*=\s*1\b", crypto_src, flags=re.MULTILINE):
            errors.append("security/chaos_crypto.py must define MAX_APPROVALS = 1")
        if 'mid_run_approval_policy != "FORBIDDEN"' not in crypto_src:
            errors.append("CampaignApprovalLease must enforce mid_run_approval_policy == 'FORBIDDEN'")
        if 'post_run_approval_policy != "FORBIDDEN"' not in crypto_src:
            errors.append("CampaignApprovalLease must enforce post_run_approval_policy == 'FORBIDDEN'")

    if not desktop_only and java_verifier_src is not None:
        if not re.search(r"public static final int MAX_APPROVALS\s*=\s*1\s*;", java_verifier_src):
            errors.append(f"{JAVA_VERIFIER_REL} must define MAX_APPROVALS = 1")

    for const_name, expected_val in ADR005_INT_CONSTANTS:
        if crypto_src is not None and not re.search(
            rf"^\s*{const_name}(?:\s*:\s*int)?\s*=\s*{expected_val}\b", crypto_src, flags=re.MULTILINE
        ):
            errors.append(f"security/chaos_crypto.py must define {const_name} = {expected_val}")
        if not desktop_only and java_verifier_src is not None and not re.search(
            rf"public static final int {const_name}\s*=\s*{expected_val}\s*;", java_verifier_src
        ):
            errors.append(f"{JAVA_VERIFIER_REL} must define {const_name} = {expected_val}")
        if skill_md_src and not re.search(rf"\b{const_name}\s*=\s*{expected_val}\b", skill_md_src):
            errors.append(f"{SKILL_MD_REL} must document {const_name} = {expected_val}")

    # 3. Phase 0 read-only vs mutating disjointness + Python/relay (/Java) parity
    py_sets_ok = False
    py_mobile_ro: set[str] = set()
    py_desktop_extra: set[str] = set()
    py_mutating: set[str] = set()
    py_mobile_v3: set[str] = set()
    py_desktop_v3: set[str] = set()
    if crypto_src is not None:
        try:
            py_mobile_ro = _extract_python_frozenset(crypto_src, "MOBILE_PHASE0_READONLY_OPS")
            py_desktop_extra = _extract_python_frozenset(crypto_src, "DESKTOP_READONLY_EXTRA_OPS")
            py_mutating = _extract_python_frozenset(crypto_src, "MUTATING_OPS")
            py_mobile_v3 = _extract_python_frozenset(crypto_src, "SHARED_V3_COMMANDS")
            py_desktop_v3 = _extract_python_frozenset(crypto_src, "DESKTOP_ONLY_V3_COMMANDS")
            py_sets_ok = True
        except Exception as exc:
            errors.append(f"Opcode set extraction failed: {exc}")

    if py_sets_ok:
        py_all_ro = py_mobile_ro | py_desktop_extra
        if py_all_ro & py_mutating:
            errors.append(f"Python PHASE0_READONLY_OPS overlaps MUTATING_OPS: {sorted(py_all_ro & py_mutating)}")

        if relay_src is not None:
            try:
                relay_fallback_ro = _extract_python_frozenset(relay_src, "_FALLBACK_READONLY_OPS")
                relay_fallback_mut = _extract_python_frozenset(relay_src, "_FALLBACK_MUTATING_OPS")
                relay_fallback_mobile_v3 = _extract_python_frozenset(relay_src, "_FALLBACK_ALLOWED_MOBILE_V3")
                if py_mobile_ro != relay_fallback_ro:
                    errors.append(
                        f"Relay _FALLBACK_READONLY_OPS parity drift: "
                        f"py_only={sorted(py_mobile_ro - relay_fallback_ro)}, relay_only={sorted(relay_fallback_ro - py_mobile_ro)}"
                    )
                if py_mobile_v3 != relay_fallback_mobile_v3:
                    errors.append(
                        f"Relay _FALLBACK_ALLOWED_MOBILE_V3 parity drift: "
                        f"py_only={sorted(py_mobile_v3 - relay_fallback_mobile_v3)}, "
                        f"relay_only={sorted(relay_fallback_mobile_v3 - py_mobile_v3)}"
                    )
                if py_mutating != relay_fallback_mut:
                    errors.append(
                        f"Relay _FALLBACK_MUTATING_OPS parity drift: "
                        f"py_only={sorted(py_mutating - relay_fallback_mut)}, relay_only={sorted(relay_fallback_mut - py_mutating)}"
                    )
            except Exception as exc:
                errors.append(f"Opcode set extraction failed: {exc}")

        if not desktop_only:
            java_ro: set[str] | None = None
            java_mut: set[str] | None = None
            java_mobile_v3: set[str] | None = None
            java_desktop_v3: set[str] | None = None
            if java_verifier_src is not None:
                try:
                    java_ro = _extract_java_string_set(java_verifier_src, "PHASE0_READONLY_OPS")
                    java_mut = _extract_java_string_set(java_verifier_src, "MUTATING_OPS")
                    java_mobile_v3 = _extract_java_string_set(java_verifier_src, "ALLOWED_V3_MOBILE_COMMANDS")
                    java_desktop_v3 = _extract_java_string_set(java_verifier_src, "DESKTOP_ONLY_V3_COMMANDS")
                except Exception as exc:
                    errors.append(f"Opcode set extraction failed: {exc}")

            java_recovery_ro: set[str] | None = None
            java_adapter_mobile_v3: set[str] | None = None
            java_adapter_desktop_v3: set[str] | None = None
            if java_adapter_src is not None:
                try:
                    java_recovery_ro = _extract_java_string_set(java_adapter_src, "READONLY_RECOVERY_OPS")
                    java_adapter_mobile_v3 = _extract_java_string_set(java_adapter_src, "MOBILE_ALLOWED_V3_COMMANDS")
                    java_adapter_desktop_v3 = _extract_java_string_set(java_adapter_src, "DESKTOP_ONLY_COMMANDS")
                except Exception as exc:
                    errors.append(f"Opcode set extraction failed: {exc}")

            if java_ro is not None and java_mut is not None and (java_ro & java_mut):
                errors.append(f"Java PHASE0_READONLY_OPS overlaps MUTATING_OPS: {sorted(java_ro & java_mut)}")
            if java_ro is not None and py_mobile_ro != java_ro:
                errors.append(
                    f"Python/Java PHASE0_READONLY_OPS parity drift: "
                    f"py_only={sorted(py_mobile_ro - java_ro)}, java_only={sorted(java_ro - py_mobile_ro)}"
                )
            if java_ro is not None and java_recovery_ro is not None and java_ro != java_recovery_ro:
                errors.append(
                    f"Java READONLY_RECOVERY_OPS parity drift: "
                    f"verifier_only={sorted(java_ro - java_recovery_ro)}, adapter_only={sorted(java_recovery_ro - java_ro)}"
                )
            if (java_mobile_v3 is not None and py_mobile_v3 != java_mobile_v3) or (
                java_adapter_mobile_v3 is not None and py_mobile_v3 != java_adapter_mobile_v3
            ):
                errors.append(
                    f"v3 mobile allowlist parity drift: py={sorted(py_mobile_v3)}, "
                    f"verifier={sorted(java_mobile_v3) if java_mobile_v3 is not None else None}, "
                    f"adapter={sorted(java_adapter_mobile_v3) if java_adapter_mobile_v3 is not None else None}"
                )
            if (java_desktop_v3 is not None and py_desktop_v3 != java_desktop_v3) or (
                java_adapter_desktop_v3 is not None and py_desktop_v3 != java_adapter_desktop_v3
            ):
                errors.append(
                    f"v3 desktop-only allowlist parity drift: py={sorted(py_desktop_v3)}, "
                    f"verifier={sorted(java_desktop_v3) if java_desktop_v3 is not None else None}, "
                    f"adapter={sorted(java_adapter_desktop_v3) if java_adapter_desktop_v3 is not None else None}"
                )
            if java_mut is not None and py_mutating != java_mut:
                errors.append(
                    f"Python/Java MUTATING_OPS parity drift: "
                    f"py_only={sorted(py_mutating - java_mut)}, java_only={sorted(java_mut - py_mutating)}"
                )

    # 3b. Unified tool_registry.py 1:1 parity against security/chaos_crypto.py
    if str(repo_root) not in sys.path:
        sys.path.insert(0, str(repo_root))
    try:
        from core.tool_registry import verify_registry_parity

        for reg_err in verify_registry_parity():
            errors.append(f"core/tool_registry.py parity drift: {reg_err}")
    except Exception as exc:
        errors.append(f"core/tool_registry.py parity check failed: {exc}")

    # 3c. core/risk_gate.py:_READONLY_CMDS vs core/protocol_manifest.json
    manifest_path = repo_root / PROTOCOL_MANIFEST_REL
    risk_gate_path = repo_root / RISK_GATE_REL
    if not manifest_path.is_file():
        errors.append(f"Missing protocol manifest: {PROTOCOL_MANIFEST_REL}")
    elif not risk_gate_path.is_file():
        errors.append(f"Missing risk gate file: {RISK_GATE_REL}")
    else:
        try:
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            m_sets = manifest.get("sets") or {}
            manifest_ro = set(m_sets.get("PHASE0_READONLY_OPS") or ())
            manifest_mut = set(m_sets.get("MUTATING_OPS") or ())
            manifest_aliases = set(manifest.get("risk_readonly_aliases") or ())
            risk_gate_ro = _extract_python_frozenset(
                risk_gate_path.read_text(encoding="utf-8"), "_READONLY_CMDS"
            )
            allowed_risk_ro = manifest_ro | manifest_aliases
            extra_risk_ro = sorted(risk_gate_ro - allowed_risk_ro)
            if extra_risk_ro:
                errors.append(
                    f"core/risk_gate.py:_READONLY_CMDS outside manifest PHASE0_READONLY_OPS | risk_readonly_aliases: {extra_risk_ro}"
                )
            mut_risk_ro = sorted(risk_gate_ro & manifest_mut)
            if mut_risk_ro:
                errors.append(
                    f"core/risk_gate.py:_READONLY_CMDS overlaps manifest MUTATING_OPS: {mut_risk_ro}"
                )
        except Exception as exc:
            errors.append(f"Protocol manifest / risk_gate check failed: {exc}")

    # 4. Guaranteed finally stop_bg teardown & unexpected_findings reporting
    runner_src = _read_optional("core/campaign_runner.py")
    bridge_src = _read_optional("desktop-agent/shaft_mcp_bridge.py")

    checks: list[tuple[str, str | None, tuple[str, ...]]] = [
        ("core/campaign_runner.py", runner_src, ("finally:", "stop_bg_fn", "unexpected_findings")),
        ("desktop-agent/shaft_mcp_bridge.py", bridge_src, ("finally:", "stop_bg", "unexpected_findings")),
        ("relay-server/chaos_control_relay.py", relay_src, ("finally:", "stop_bg", "unexpected_findings")),
    ]
    if not desktop_only:
        checks.extend([
            (JAVA_ADAPTER_REL, java_adapter_src, ("finally {", "stopBgFn", "unexpected_findings")),
            (JAVA_SERVICE_REL, java_svc_src, ("finally {", "ensureStopBgSafe", "unexpected_findings")),
        ])
    for label, src, tokens in checks:
        if src is None:
            continue
        for tok in tokens:
            if tok not in src:
                errors.append(f"Missing mandatory teardown/report invariant '{tok}' in {label}")

    return errors


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="ChaosControl Single-Upfront-Approval Law static CI gate")
    ap.add_argument(
        "--repo-root",
        default=str(Path(__file__).resolve().parents[2]),
        help="Repository root path",
    )
    ap.add_argument(
        "--desktop-only",
        action="store_true",
        help="Skip Android Java checks while still enforcing all Python invariants",
    )
    args = ap.parse_args(argv)
    root = Path(args.repo_root).resolve()

    errs = audit_single_approval_law(root, desktop_only=bool(args.desktop_only))
    if errs:
        for e in errs:
            print(f"[FAIL] {e}", file=sys.stderr)
        return 1
    scope = "desktop-only (Java skipped)" if args.desktop_only else "full Python+Java"
    print(
        f"[PASS] Single-Upfront-Approval Law ({scope}; MAX_APPROVALS=1, Phase 0 parity, "
        "GenerationEpochGuard single-source, finally stop_bg, unexpected_findings) verified."
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
