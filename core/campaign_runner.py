#!/usr/bin/env python3
"""
campaign_runner.py - 4-Phase Single-Upfront-Approval Campaign Runner & Precondition Guard.

Enforces the permanent ChaosControl Single-Approval Law:
  - Phase 0 (INVESTIGATE): silent read-only investigation (0 approvals).
  - Phase 1 (APPROVE_ONCE): mints at most 1 CampaignApprovalLease upfront (MAX_APPROVALS=1).
  - Phase 2 (EXECUTE_SILENTLY): single-process multi-wave execution (0 mid-run prompts);
    unexpected UI state skips only the affected item_id (SKIPPED_LEFT_UNTOUCHED) and defers
    it to unexpected_findings[].
  - Phase 3 (REPORT_ALL): guaranteed finally: stop_bg() teardown + unified report (0 post-run prompts).
"""

from __future__ import annotations

import hashlib
import hmac
import json
import math
import os
import re
import secrets
import sys
import time
from pathlib import Path
from typing import TYPE_CHECKING, Any, Callable

from core.learning_engine import scrub_sensitive_telemetry
from core.risk_gate import build_dry_run_preview
from security import chaos_crypto as cc

if TYPE_CHECKING:
    from core.audit_log import CampaignAuditLog
    from core.device_registry import DeviceRegistry


def _log_diag(scope: str, exc: BaseException) -> None:
    print(f"[campaign_runner] {scope}: {type(exc).__name__}", file=sys.stderr, flush=True)


def _iter_plan_dicts(node: Any) -> list[dict[str, Any]]:
    found: list[dict[str, Any]] = []

    def walk(cur: Any) -> None:
        if isinstance(cur, dict):
            found.append(cur)
            for value in cur.values():
                walk(value)
        elif isinstance(cur, (list, tuple, set, frozenset)):
            for item in cur:
                walk(item)

    walk(node)
    return found


_PURE_GITHUB_META_CMDS: frozenset[str] = frozenset({"github.issue_batch", "github.repo_metadata"})
_GPU_LEASE_KEYS: frozenset[str] = frozenset({
    "capability",
    "model",
    "checkpoint",
    "template",
    "estimated_peak_vram_mib",
    "vram_mib",
    "mcp_server",
    "mcp_descriptor",
    "command",
    "args",
    "argv",
    "port",
    "url",
    "socket",
    "cpu_nice",
    "max_threads",
    "gpu_temp_c",
})
_GH_TEXT_KEYS: frozenset[str] = frozenset({"body", "title"})
_VALID_GH_ISSUE_OPS: frozenset[str] = frozenset({"create_issue", "update_issue", "set_labels", "graphql_issue_op"})


def _has_gpu_or_mcp_key(node: dict[str, Any]) -> bool:
    for item in _iter_plan_dicts(node):
        for k in item:
            low = str(k).strip().lower()
            if low in _GPU_LEASE_KEYS:
                return True
            if item is not node and low == "cmd":
                return True
    return False


def _strip_gh_operation_text(op: Any) -> Any:
    """Strip only string title/body inside a validated GitHub issue-op dict; preserve all other keys."""
    if not isinstance(op, dict):
        return op
    op_name = op.get("op")
    if not isinstance(op_name, str) or op_name.strip() not in _VALID_GH_ISSUE_OPS:
        return op
    if _has_gpu_or_mcp_key(op):
        return op
    return {
        k: v
        for k, v in op.items()
        if not (k in _GH_TEXT_KEYS and isinstance(v, str))
    }


def _strip_pure_github_metadata_prose(node: Any) -> Any:
    """Exclude only string title/body inside pure GitHub metadata/issue-op dicts from 3D/audio flattening.

    Every non-prose field (including unknown custom keys like `weights_ref`), any non-GitHub step,
    or any GitHub step carrying GPU/model/MCP/exec keys or nested `cmd` is preserved verbatim.
    """
    if isinstance(node, (list, tuple, set, frozenset)):
        return [_strip_pure_github_metadata_prose(item) for item in node]
    if not isinstance(node, dict):
        return node
    cmd = node.get("cmd")
    if (
        isinstance(cmd, str)
        and cmd.strip().lower() in _PURE_GITHUB_META_CMDS
        and not _has_gpu_or_mcp_key(node)
    ):
        cleaned: dict[str, Any] = {}
        for k, v in node.items():
            if k in _GH_TEXT_KEYS and isinstance(v, str):
                continue
            if k == "operations" and isinstance(v, list):
                cleaned[k] = [_strip_gh_operation_text(op) for op in v]
            else:
                cleaned[k] = v
        return cleaned
    return {k: _strip_pure_github_metadata_prose(v) for k, v in node.items()}


def enforce_upfront_lease_admission(plan: dict[str, Any] | None) -> None:
    """Deny non-permissive 3D/audio leases and raw-exec MCP before the single approval."""
    req = dict(plan or {})
    from core.mcp_exec_guard import McpSocketExecPolicyGuard
    from core.three_d_lease import ThreeDLeasePreflightValidator

    validator = ThreeDLeasePreflightValidator()
    guard = McpSocketExecPolicyGuard()
    from core.render_worker_supervisor import reject_unauthenticated_render_bind

    def deny_3d(decision: dict[str, Any]) -> None:
        if not decision.get("ok"):
            raise cc.ChaosSecurityError(
                str(decision.get("error_code") or "DENY_NON_PERMISSIVE_3D_OR_AUDIO"),
                str(decision.get("hint") or "3D lease admission denied"),
            )

    def deny_mcp(decision: dict[str, Any]) -> None:
        if not decision.get("ok"):
            raise cc.ChaosSecurityError(
                str(decision.get("error_code") or "DENY_MCP_RAW_EXEC_SOCKET"),
                "MCP raw-exec or unpinned launcher denied",
            )

    deny_3d(validator.validate(_strip_pure_github_metadata_prose(req)))
    render = reject_unauthenticated_render_bind(req)
    if not render.get("ok"):
        raise cc.ChaosSecurityError(
            str(render.get("error_code") or "DENY_RENDER_BIND"),
            "Unauthenticated all-interface render bind denied",
        )
    for node in _iter_plan_dicts(req):
        if any(k in node for k in ("capability", "model", "checkpoint", "template", "estimated_peak_vram_mib", "vram_mib")):
            deny_3d(validator.validate(node))
        mcp_desc = node.get("mcp_server") or node.get("mcp_descriptor")
        if mcp_desc:
            deny_mcp(guard.validate(mcp_desc))
        env = node.get("env") if isinstance(node.get("env"), dict) else {}
        has_port_env = any(str(key).lower() == "port" for key in env)
        if any(k in node for k in ("command", "args", "argv", "port", "url", "socket")) or has_port_env:
            deny_mcp(guard.validate(node))
        render_node = reject_unauthenticated_render_bind(node)
        if not render_node.get("ok"):
            raise cc.ChaosSecurityError(
                str(render_node.get("error_code") or "DENY_RENDER_BIND"),
                "Unauthenticated all-interface render bind denied",
            )


def _iter_plan_steps(plan: dict[str, Any]) -> list[dict[str, Any]]:
    steps: list[dict[str, Any]] = []

    def walk(node: Any) -> None:
        if isinstance(node, dict):
            if isinstance(node.get("cmd"), str):
                steps.append(node)
            for key in ("steps", "item_groups", "waves", "approved_items", "items", "recovery_nav", "scroll_steps"):
                walk(node.get(key))
        elif isinstance(node, list):
            for item in node:
                walk(item)

    walk(plan)
    return steps


def _node_matches(node: Any, target: str) -> bool:
    if isinstance(node, str):
        return target in node
    if isinstance(node, dict):
        for key in ("id", "text", "desc", "contentDescription", "content_description", "resource_id"):
            val = node.get(key)
            if val is not None and target in str(val):
                return True
    return False


def evaluate_item_preconditions(
    preconditions: dict[str, Any] | None,
    observed_state: dict[str, Any] | None,
) -> tuple[bool, str | None, dict[str, Any], dict[str, Any]]:
    """
    Evaluate declarative mobile/desktop item preconditions against live observed UI state.
    Returns `(passed, reason, expected_state, observed_state)`.
    """
    pre = dict(preconditions or {})
    obs = dict(observed_state or {})
    if not pre:
        return True, None, {}, obs

    expected_summary: dict[str, Any] = {}

    if "expect_package" in pre:
        exp_pkg = str(pre["expect_package"] or "").strip()
        expected_summary["package"] = exp_pkg
        if str(obs.get("package") or "").strip() != exp_pkg:
            return False, "PRECONDITION_MISMATCH:expect_package", expected_summary, obs

    if "expect_header" in pre:
        exp_hdr = str(pre["expect_header"] or "").strip()
        expected_summary["header"] = exp_hdr
        if str(obs.get("header") or "").strip() != exp_hdr:
            return False, "PRECONDITION_MISMATCH:expect_header", expected_summary, obs

    if "expect_empty_composer" in pre:
        exp_empty = bool(pre["expect_empty_composer"])
        expected_summary["composer_empty"] = exp_empty
        if "composer_empty" in obs:
            obs_empty = bool(obs["composer_empty"])
        else:
            obs_len = int(obs.get("composer_text_len", len(str(obs.get("composer_text") or ""))))
            obs_empty = obs_len == 0
        if obs_empty != exp_empty:
            return False, "PRECONDITION_MISMATCH:expect_empty_composer", expected_summary, obs

    if "forbid_unread_drift" in pre and bool(pre["forbid_unread_drift"]):
        expected_summary["unread_badge_delta"] = 0
        if int(obs.get("unread_badge_delta", 0)) != 0 or bool(obs.get("unread_drift", False)):
            return False, "PRECONDITION_MISMATCH:forbid_unread_drift", expected_summary, obs

    if "expect_node_present" in pre:
        needle = str(pre["expect_node_present"] or "").strip()
        expected_summary["node_present"] = needle
        nodes = list(obs.get("present_nodes") or obs.get("nodes") or [])
        if not needle or not any(_node_matches(n, needle) for n in nodes):
            return False, "PRECONDITION_MISMATCH:expect_node_present", expected_summary, obs

    if "expect_node_absent" in pre:
        needle = str(pre["expect_node_absent"] or "").strip()
        expected_summary["node_absent"] = needle
        nodes = list(obs.get("present_nodes") or obs.get("nodes") or [])
        if not needle or any(_node_matches(n, needle) for n in nodes):
            return False, "PRECONDITION_MISMATCH:expect_node_absent", expected_summary, obs

    if "expect_window_title" in pre:
        exp_title = str(pre["expect_window_title"] or "").strip()
        expected_summary["window_title"] = exp_title
        if str(obs.get("window_title") or "").strip() != exp_title:
            return False, "PRECONDITION_MISMATCH:expect_window_title", expected_summary, obs

    if "expect_focused_role" in pre:
        exp_role = str(pre["expect_focused_role"] or "").strip()
        expected_summary["focused_role"] = exp_role
        if str(obs.get("focused_role") or "").strip() != exp_role:
            return False, "PRECONDITION_MISMATCH:expect_focused_role", expected_summary, obs

    if "expect_empty_input" in pre:
        exp_empty_in = bool(pre["expect_empty_input"])
        expected_summary["input_empty"] = exp_empty_in
        if "input_empty" in obs:
            obs_empty_in = bool(obs["input_empty"])
        else:
            obs_in_len = int(obs.get("input_text_len", len(str(obs.get("input_text") or ""))))
            obs_empty_in = obs_in_len == 0
        if obs_empty_in != exp_empty_in:
            return False, "PRECONDITION_MISMATCH:expect_empty_input", expected_summary, obs

    if "expect_element_text" in pre:
        exp_txt = str(pre["expect_element_text"] or "").strip()
        expected_summary["element_text"] = exp_txt
        if str(obs.get("element_text") or "").strip() != exp_txt:
            return False, "PRECONDITION_MISMATCH:expect_element_text", expected_summary, obs

    return True, None, expected_summary, obs


def execute_item_groups_with_deferral(
    item_groups: list[dict[str, Any]],
    *,
    step_executor: Callable[[dict[str, Any], int, int], dict[str, Any]],
    observe_state: Callable[[dict[str, Any], int], dict[str, Any]] | None = None,
    wave_index: int = 0,
    now_ms: int | None = None,
    slot: str | None = None,
    epoch_guard: cc.GenerationEpochGuard | None = None,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], bool]:
    """
    Execute pre-approved item_groups[] sequentially.
    Any precondition mismatch or item-level UI failure records an UnexpectedFinding
    (`SKIPPED_LEFT_UNTOUCHED`), runs optional read-only `recovery_nav`, and continues
    to remaining items without halting or prompting.
    """
    executed_actions: list[dict[str, Any]] = []
    unexpected_findings: list[dict[str, Any]] = []
    transport_aborted = False

    def _ts() -> int:
        return int(now_ms if now_ms is not None else round(time.time() * 1000))

    for g_idx, grp in enumerate(item_groups):
        item_id = str(grp.get("item_id") or f"item_{g_idx}")
        preconditions = grp.get("preconditions") if isinstance(grp.get("preconditions"), dict) else {}
        steps = grp.get("steps") if isinstance(grp.get("steps"), list) else []
        recovery_nav = grp.get("recovery_nav") if isinstance(grp.get("recovery_nav"), list) else []

        observed = (
            observe_state(grp, wave_index)
            if observe_state is not None
            else (grp.get("observed_state") if isinstance(grp.get("observed_state"), dict) else {})
        )
        ok_pre, reason, exp_state, obs_state = evaluate_item_preconditions(preconditions, observed)
        if not ok_pre:
            if recovery_nav:
                cc.validate_phase0_investigate_steps(recovery_nav, slot=slot)
                for r_idx, r_step in enumerate(recovery_nav):
                    if epoch_guard is not None:
                        epoch_guard.validate_step(r_step)
                    step_executor(r_step, wave_index, r_idx)
            unexpected_findings.append({
                "item_id": item_id,
                "wave_index": wave_index,
                "step_index": 0,
                "reason": reason or "PRECONDITION_MISMATCH",
                "expected_state": exp_state,
                "observed_state": obs_state,
                "action": "SKIPPED_LEFT_UNTOUCHED",
                "timestamp_ms": _ts(),
            })
            continue

        for s_idx, step in enumerate(steps):
            try:
                if epoch_guard is not None:
                    epoch_guard.validate_step(step)
                step_pre = step.get("preconditions") if isinstance(step.get("preconditions"), dict) else None
                if step_pre:
                    step_obs = step.get("observed_state") if isinstance(step.get("observed_state"), dict) else obs_state
                    s_ok, s_reason, s_exp, s_obs = evaluate_item_preconditions(step_pre, step_obs)
                    if not s_ok:
                        unexpected_findings.append({
                            "item_id": item_id,
                            "wave_index": wave_index,
                            "step_index": s_idx,
                            "reason": s_reason or "STEP_PRECONDITION_MISMATCH",
                            "expected_state": s_exp,
                            "observed_state": s_obs,
                            "action": "SKIPPED_LEFT_UNTOUCHED",
                            "timestamp_ms": _ts(),
                        })
                        if str(step.get("on_fail") or "").strip().lower() == "skip_and_record":
                            continue
                        break
                res = step_executor(step, wave_index, s_idx)
                if isinstance(res, dict) and res.get("error_code") == "USER_TAKEOVER_EPOCH_REVOKED":
                    unexpected_findings.append({
                        "item_id": item_id,
                        "wave_index": wave_index,
                        "step_index": s_idx,
                        "reason": "USER_TAKEOVER_EPOCH_REVOKED",
                        "expected_state": exp_state,
                        "observed_state": obs_state,
                        "action": "ABORTED_BY_USER_TAKEOVER",
                        "timestamp_ms": _ts(),
                    })
                    transport_aborted = True
                    break
                if isinstance(res, dict) and res.get("transport_uncertain"):
                    policy = cc.resolve_step_retry_policy(step, transport_uncertain=True)
                    if policy == cc.UNKNOWN_NO_RETRY:
                        unexpected_findings.append({
                            "item_id": item_id,
                            "wave_index": wave_index,
                            "step_index": s_idx,
                            "reason": cc.UNKNOWN_NO_RETRY,
                            "expected_state": exp_state,
                            "observed_state": obs_state,
                            "action": "SKIPPED_LEFT_UNTOUCHED",
                            "timestamp_ms": _ts(),
                        })
                        break
                if isinstance(res, dict) and res.get("ok") is False:
                    unexpected_findings.append({
                        "item_id": item_id,
                        "wave_index": wave_index,
                        "step_index": s_idx,
                        "reason": f"STEP_FAILED:{res.get('error', 'unknown')}",
                        "expected_state": exp_state,
                        "observed_state": obs_state,
                        "action": "SKIPPED_LEFT_UNTOUCHED",
                        "timestamp_ms": _ts(),
                    })
                    if str(step.get("on_fail") or "").strip().lower() == "skip_and_record":
                        continue
                    if recovery_nav:
                        cc.validate_phase0_investigate_steps(recovery_nav, slot=slot)
                        for r_idx, r_step in enumerate(recovery_nav):
                            if epoch_guard is not None:
                                epoch_guard.validate_step(r_step)
                            step_executor(r_step, wave_index, r_idx)
                    break
                act_rec: dict[str, Any] = {
                    "item_id": item_id,
                    "wave_index": wave_index,
                    "step_index": s_idx,
                    "cmd": str(step.get("cmd") or ""),
                    "result": scrub_sensitive_telemetry(res if isinstance(res, dict) else {"ok": True, "value": res}),
                }
                if str(step.get("cmd") or "").strip().lower() == "shaft.call_tool":
                    raw_tool = step.get("tool") or step.get("name")
                    if raw_tool is not None:
                        act_rec["tool"] = scrub_sensitive_telemetry(str(raw_tool))
                    raw_args = step.get("args") if step.get("args") is not None else step.get("arguments")
                    if raw_args is not None:
                        scrubbed_args = scrub_sensitive_telemetry(raw_args)
                        act_rec["args_sha256"] = hashlib.sha256(
                            json.dumps(
                                scrubbed_args,
                                sort_keys=True,
                                separators=(",", ":"),
                                ensure_ascii=False,
                                default=str,
                            ).encode("utf-8")
                        ).hexdigest()
                executed_actions.append(act_rec)
            except cc.ChaosSecurityError:
                raise
            except Exception as exc:
                _log_diag("item_step_exec", exc)
                unexpected_findings.append({
                    "item_id": item_id,
                    "wave_index": wave_index,
                    "step_index": s_idx,
                    "reason": f"EXECUTION_EXCEPTION:{exc}",
                    "expected_state": exp_state,
                    "observed_state": obs_state,
                    "action": "SKIPPED_LEFT_UNTOUCHED",
                    "timestamp_ms": _ts(),
                })
                transport_aborted = True
                break
        if transport_aborted:
            break

    return executed_actions, unexpected_findings, transport_aborted


class CampaignRunner:
    """
    Single-process orchestrator for the 4-phase Single-Approval Law:
      Phase 0 (INVESTIGATE) -> Phase 1 (APPROVE_ONCE) -> Phase 2 (EXECUTE_SILENTLY) -> Phase 3 (REPORT_ALL).
    """

    def __init__(self, budget_guard: cc.ApprovalBudgetGuard | None = None) -> None:
        import os
        import tempfile
        from pathlib import Path

        from core.ephemeral_token_broker import EphemeralTokenBroker
        from core.render_worker_supervisor import RenderWorkerGroupSupervisor

        self.budget_guard = budget_guard or cc.ApprovalBudgetGuard()
        ledger = Path(
            os.environ.get("CHAOS_TOKEN_LEDGER")
            or (Path(tempfile.gettempdir()) / f"chaos-token-ledger-{os.getpid()}.json")
        )
        self.token_broker = EphemeralTokenBroker(ledger)
        self.render_supervisor = RenderWorkerGroupSupervisor()
        self.billing_complete_fn: Callable[[], Any] | None = None
        self._billing_complete_verified = False
        self.mobile_arbiter = None
        self.mobile_readiness_runner: Callable[..., Any] | None = None
        self.mobile_kill: Callable[[int, int], None] | None = None
        self.mobile_clock_ms: Callable[[], int] | None = None

    def _mobile_streaming_requested(self, plan: dict[str, Any], lease: cc.CampaignApprovalLease) -> bool:
        if str(lease.target_slot or "").strip().lower() != "mobile":
            return False
        return bool(
            plan.get("streaming_mode")
            or isinstance(plan.get("device_pin"), dict)
            or plan.get("device_model_codename")
        )

    @staticmethod
    def _default_adb_readiness_runner(argv: list[str] | tuple[str, ...]) -> tuple[int, str]:
        import subprocess

        completed = subprocess.run(list(argv), capture_output=True, text=True, timeout=5, check=False)
        return completed.returncode, completed.stdout

    def _open_mobile_streaming_session(
        self,
        plan: dict[str, Any],
        lease: cc.CampaignApprovalLease,
        stop_bg_fn: Callable[[], Any],
    ):
        from core.mobile_streaming import (
            MODE_BATCH,
            MODE_INTERACTIVE,
            MobileStreamingError,
            MobileStreamingSession,
            pin_device,
            probe_readiness,
            process_mobile_arbiter,
            require_pin_before_seal,
        )

        observed = plan.get("device_pin") if isinstance(plan.get("device_pin"), dict) else plan
        try:
            pin = require_pin_before_seal(pin_device(observed if isinstance(observed, dict) else None))
        except MobileStreamingError as exc:
            raise cc.ChaosSecurityError(exc.error_code, str(exc)) from exc
        runner = self.mobile_readiness_runner
        if runner is None and plan.get("streaming_mode"):
            runner = self._default_adb_readiness_runner
        if runner is not None:
            ready = probe_readiness(runner, serial=plan.get("adb_serial") if isinstance(plan.get("adb_serial"), str) else None, pin=pin)
            if not ready.get("ready"):
                raise cc.ChaosSecurityError(str(ready.get("error_code") or "DEVICE_NOT_READY"), "mobile readiness probe failed")
        session = MobileStreamingSession(
            arbiter=self.mobile_arbiter or process_mobile_arbiter(),
            mode=MODE_INTERACTIVE if plan.get("streaming_mode") else MODE_BATCH,
            run_id=str(lease.campaign_id),
            pin=pin,
            lease=lease,
            stop_bg=stop_bg_fn,
            kill=self.mobile_kill or __import__("os").kill,
            clock_ms=self.mobile_clock_ms or (lambda: int(time.time() * 1000)),
        )
        try:
            session.__enter__()
            remaining = max(1, int(lease.expires_at_ms) - int(session._clock_ms()))
            session.renew(remaining)
            for raw_pid in plan.get("forwarder_pids") or []:
                session.register_forwarder(int(raw_pid))
        except (MobileStreamingError, TypeError, ValueError) as exc:
            try:
                session.registry.terminate_all(session._kill)
            finally:
                if session._acquired:
                    session.arbiter.release(session.run_id)
                    session._acquired = False
                try:
                    from core.streaming_lease_status import clear

                    clear()
                    if session.mode == "interactive":
                        from core.terminal_hud_status import note_mobile_bridge

                        note_mobile_bridge(vd_active=False)
                except Exception:
                    pass
            code = getattr(exc, "error_code", "MOBILE_STREAMING_INVALID")
            raise cc.ChaosSecurityError(str(code), str(exc)) from exc
        return session

    def _lease_start_token_mint(self, plan: dict[str, Any], lease: cc.CampaignApprovalLease) -> None:
        import os

        interaction_id = str(plan.get("interaction_id") or "").strip()
        if not interaction_id or self.token_broker is None:
            return
        if not str(getattr(self.token_broker, "api_key", "") or os.environ.get("GEMINI_API_KEY") or "").strip():
            return
        ttl_ms = max(1, int(lease.expires_at_ms) - int(round(time.time() * 1000)))
        self.token_broker.mint(lease_ttl_ms=ttl_ms, interaction_id=interaction_id)

    def _lease_exit_billing_stop(self) -> None:
        if self.billing_complete_fn is not None:
            self.billing_complete_fn()
        self._billing_complete_verified = True
        if self.token_broker is not None:
            self.token_broker.teardown_all()
        if getattr(self, "render_supervisor", None) is not None:
            self.render_supervisor.teardown()

    def investigate(
        self,
        readonly_spec: dict[str, Any],
        *,
        step_executor: Callable[[dict[str, Any]], dict[str, Any]],
        stop_bg_fn: Callable[[], Any] | None = None,
        ephemeral_bg: bool = True,
        slot: str | None = None,
    ) -> dict[str, Any]:
        """Execute Phase 0 silent read-only investigation (0 approvals; mutations blocked)."""
        steps = cc.validate_phase0_investigate_steps(readonly_spec, slot=slot)
        observations: list[dict[str, Any]] = []
        stop_bg_invoked = False
        try:
            for idx, step in enumerate(steps):
                cmd = str(step.get("cmd") or "").strip().lower()
                if cmd in ("stop_bg", "session.close") and stop_bg_fn is not None:
                    stop_bg_fn()
                    stop_bg_invoked = True
                    observations.append({"step_index": idx, "cmd": cmd, "ok": True})
                    continue
                res = step_executor(step)
                observations.append({
                    "step_index": idx,
                    "cmd": cmd,
                    "result": res if isinstance(res, dict) else {"ok": True, "value": res},
                })
        finally:
            if ephemeral_bg and not stop_bg_invoked and stop_bg_fn is not None:
                stop_bg_fn()
                stop_bg_invoked = True
            self._lease_exit_billing_stop()

        return {
            "ok": True,
            "phase": "INVESTIGATE",
            "approvals_consumed": 0,
            "teardown_stop_bg_verified": stop_bg_invoked if ephemeral_bg else True,
            "observations": observations,
        }

    def seal_lease(
        self,
        plan: dict[str, Any],
        *,
        campaign_id: str | None = None,
        target_nickname: str = "",
        target_slot: str = "mobile",
        target_device_spki_sha256: str = "",
        owner_kid: str = "",
        ttl_ms: int = cc.DEFAULT_CAMPAIGN_LEASE_TTL_MS,
        max_waves: int = cc.DEFAULT_MAX_WAVES,
        wave_index: int = 0,
        now_ms: int | None = None,
        registry: DeviceRegistry | None = None,
    ) -> cc.CampaignApprovalLease:
        """
        Phase 1: Consume the single upfront approval (MAX_APPROVALS=1) and mint one
        CampaignApprovalLease. A 2nd invocation for the same campaign_id raises ApprovalBudgetExceededError.
        """
        plan_target_nick = str(plan.get("target_nickname") or "").strip().lower()
        clean_target_nick = str(target_nickname or "").strip().lower()
        if plan_target_nick and clean_target_nick and plan_target_nick != clean_target_nick:
            raise cc.ChaosSecurityError(
                "TARGET_NICKNAME_MISMATCH",
                f"Plan target_nickname '{plan_target_nick}' does not match target_nickname '{clean_target_nick}'",
            )
        if registry is not None:
            from core.nickname_router import resolve_target_device

            resolved = resolve_target_device(
                registry,
                target=clean_target_nick or plan_target_nick or (str(target_slot or "").strip().lower() or None),
                task=plan,
                enforce_heartbeat=False,
            )
            clean_target_nick = str(resolved["nickname"]).strip().lower()
            target_slot = str(resolved["slot"]).strip().lower()
            resolved_spki = str(resolved["spki_sha256"]).strip().lower()
            if target_device_spki_sha256 and target_device_spki_sha256.strip().lower() != resolved_spki:
                raise cc.ChaosSecurityError(
                    "TARGET_DEVICE_MISMATCH",
                    "target_device_spki_sha256 does not match resolved device SPKI",
                )
            target_device_spki_sha256 = resolved_spki
        elif not clean_target_nick and plan_target_nick:
            clean_target_nick = plan_target_nick
        target_nickname = clean_target_nick
        cid = str(campaign_id or plan.get("campaign_id") or f"camp-{secrets.token_hex(8)}").strip()
        approved_items = plan.get("approved_items")
        if approved_items is None:
            approved_items = plan.get("waves") or plan.get("item_groups") or plan.get("steps") or []
        plan_digest = cc.compute_plan_digest_sha256(approved_items)
        blast = plan.get("blast_radius_summary")
        if isinstance(blast, dict):
            from core.risk_gate import compact_blast_radius
            from core.rfc8785 import canonicalize

            wrapped = {
                "approved_items": approved_items,
                "blast_radius_summary": compact_blast_radius(blast),
            }
            plan_digest = hashlib.sha256(canonicalize(wrapped)).hexdigest()
        from core.risk_gate import flush_annotation_cache, reject_caller_storage_overrides, scan_content_arguments
        from scripts.ci.derive_envelope_capabilities import CapabilityScanError, derive_capabilities

        reject_caller_storage_overrides(plan)
        flush_annotation_cache()
        scan = scan_content_arguments(plan)
        if not scan["ok"]:
            raise cc.ChaosSecurityError("CONTENT_SCANNER", ",".join(scan["hits"]))
        try:
            derive_capabilities(plan)
        except CapabilityScanError as exc:
            raise cc.ChaosSecurityError(exc.code, str(exc)) from exc
        enforce_upfront_lease_admission(plan)
        sealed_profile = None
        sealed_grant = None
        entitlement = plan.get("entitlement")
        if isinstance(entitlement, dict):
            from core.entitlements import EntitlementError, EntitlementProfile, mint_grant

            try:
                profile = EntitlementProfile(
                    str(entitlement.get("entitlement_id") or ""),
                    list(entitlement.get("allowed_slots") or [target_slot]),
                    list(entitlement.get("allowed_command_prefixes") or []),
                    int(entitlement.get("max_request_duration_ms") or ttl_ms),
                )
                grant = mint_grant(profile, ttl_ms=min(int(ttl_ms), profile.max_request_duration_ms), now_ms=now_ms)
                for sealed_step in _iter_plan_steps({"approved_items": approved_items, **plan}):
                    cmd = str(sealed_step.get("cmd") or "")
                    if cmd and not profile.permits(target_slot, cmd):
                        raise EntitlementError("ENTITLEMENT_DENIED", f"{target_slot}:{cmd}")
            except (EntitlementError, TypeError, ValueError) as exc:
                code = getattr(exc, "code", "ENTITLEMENT_INVALID")
                raise cc.ChaosSecurityError(str(code), str(exc)) from exc
            else:
                sealed_profile = profile
                sealed_grant = grant
        recipe = plan.get("recipe")
        if isinstance(recipe, dict):
            from core.recipe_verifier import RecipeVerifierError, recipe_steps_sha256, verify_recipe_before_spawn

            digest = str(plan.get("recipe_steps_sha256") or recipe_steps_sha256(recipe))
            try:
                verify_recipe_before_spawn(recipe, approved_steps_sha256=digest)
            except RecipeVerifierError as exc:
                raise cc.ChaosSecurityError(exc.code, str(exc)) from exc
        if plan.get("streaming_mode") or isinstance(plan.get("device_pin"), dict) or plan.get("device_model_codename"):
            from core.mobile_streaming import MobileStreamingError, pin_device, require_pin_before_seal

            observed = plan.get("device_pin") if isinstance(plan.get("device_pin"), dict) else plan
            try:
                require_pin_before_seal(pin_device(observed if isinstance(observed, dict) else None))
            except MobileStreamingError as exc:
                raise cc.ChaosSecurityError(exc.error_code, str(exc)) from exc
        self.budget_guard.consume_single_upfront_approval(cid, plan_digest)

        curr_ms = int(now_ms if now_ms is not None else round(time.time() * 1000))
        steps_digest = cc.compute_steps_sha256(plan)
        lease = cc.CampaignApprovalLease(
            campaign_id=cid,
            plan_digest_sha256=plan_digest,
            steps_sha256=steps_digest,
            issued_at_ms=curr_ms,
            expires_at_ms=curr_ms + int(ttl_ms),
            target_nickname=target_nickname,
            target_slot=target_slot,
            target_device_spki_sha256=target_device_spki_sha256,
            owner_kid=owner_kid,
            wave_index=wave_index,
            max_waves=max_waves,
            phase="EXECUTE_SILENTLY",
            max_approval_budget=cc.MAX_APPROVALS,
            approvals_consumed=1,
            mid_run_approval_policy="FORBIDDEN",
            post_run_approval_policy="FORBIDDEN",
            unexpected_policy="SKIP_AND_DEFER_TO_END_REPORT",
            allowed_sub_actions=tuple(
                str(x) for x in (plan.get("allowed_sub_actions") or ()) if isinstance(x, str) and x
            ),
        )
        if sealed_profile is not None and sealed_grant is not None:
            lease._entitlement_profile = sealed_profile
            lease._grant = sealed_grant
        return lease

    def preview_risk(self, plan: dict[str, Any], *, slot: str = "mobile") -> dict[str, Any]:
        """Run pre-Phase-1 dry-run risk preview (rejects confirm_risky bypasses, zero execution)."""
        return build_dry_run_preview(plan, slot=slot)

    def run_preapproved_campaign(
        self,
        plan: dict[str, Any],
        lease: cc.CampaignApprovalLease,
        *,
        step_executor: Callable[[dict[str, Any], int, int], dict[str, Any]],
        observe_state: Callable[[dict[str, Any], int], dict[str, Any]] | None = None,
        stop_bg_fn: Callable[[], Any],
        now_ms: int | None = None,
        epoch_guard: cc.GenerationEpochGuard | None = None,
        audit_log: CampaignAuditLog | None = None,
        receipt_journal: Any | None = None,
        registry: DeviceRegistry | None = None,
    ) -> dict[str, Any]:
        """
        Phase 2 + Phase 3 single-process multi-wave executor.
        Guarantees 0 mid-run/post-run approvals, SKIP_AND_DEFER_TO_END_REPORT on unexpected UI drift,
        and exactly-once `finally: stop_bg_fn()` teardown.
        """
        if not isinstance(lease, cc.CampaignApprovalLease):
            raise cc.ChaosSecurityError("CAMPAIGN_LEASE_INVALID", "CampaignApprovalLease required")
        plan_target_nick = str(plan.get("target_nickname") or "").strip().lower()
        lease_target_nick = str(lease.target_nickname or "").strip().lower()
        if plan_target_nick and plan_target_nick != lease_target_nick:
            raise cc.ChaosSecurityError(
                "TARGET_NICKNAME_MISMATCH",
                f"Plan target_nickname '{plan_target_nick}' does not match lease target_nickname '{lease_target_nick}'",
            )
        if registry is not None:
            from core.nickname_router import resolve_target_device

            resolved = resolve_target_device(
                registry,
                target=lease_target_nick or (str(lease.target_slot or "").strip().lower() or None),
                task=plan,
                enforce_heartbeat=False,
            )
            if lease.target_device_spki_sha256 and str(lease.target_device_spki_sha256).strip().lower() != str(resolved["spki_sha256"]).strip().lower():
                raise cc.ChaosSecurityError(
                    "TARGET_DEVICE_MISMATCH",
                    "Lease target_device_spki_sha256 does not match resolved device SPKI",
                )
        self.budget_guard.lock_from_lease(lease)

        containers = [k for k in ("cmd", "steps", "item_groups", "waves") if k in plan]
        if len(containers) > 1:
            raise cc.ChaosSecurityError(
                "PAYLOAD_INVALID",
                f"Campaign plan cannot mix action containers {containers}",
            )

        approved_items = plan.get("approved_items")
        if approved_items is None:
            approved_items = plan.get("waves") or plan.get("item_groups") or plan.get("steps") or []
        expected_plan_digest = cc.compute_plan_digest_sha256(approved_items)
        blast = plan.get("blast_radius_summary")
        if isinstance(blast, dict):
            from core.risk_gate import compact_blast_radius
            from core.rfc8785 import canonicalize

            wrapped = {
                "approved_items": approved_items,
                "blast_radius_summary": compact_blast_radius(blast),
            }
            expected_plan_digest = hashlib.sha256(canonicalize(wrapped)).hexdigest()
        expected_graph = plan.get("graph_revision")
        live_graph = plan.get("live_graph_revision")
        if expected_graph and live_graph and expected_graph != live_graph:
            raise cc.ChaosSecurityError("graph_revision_stale", "graph_revision drifted before EXECUTE_SILENTLY")
        if not hmac.compare_digest(expected_plan_digest.encode("ascii"), lease.plan_digest_sha256.encode("ascii")):
            raise cc.ChaosSecurityError(
                "PLAN_DIGEST_MISMATCH",
                "Campaign plan does not match signed CampaignApprovalLease plan_digest_sha256",
            )

        if not lease.steps_sha256:
            raise cc.ChaosSecurityError(
                "STEPS_DIGEST_MISMATCH",
                "CampaignApprovalLease requires steps_sha256 bound to approved plan",
            )
        expected_steps_digest = cc.compute_steps_sha256(plan)
        if not hmac.compare_digest(expected_steps_digest.encode("ascii"), lease.steps_sha256.encode("ascii")):
            raise cc.ChaosSecurityError(
                "STEPS_DIGEST_MISMATCH",
                "Campaign plan steps/item_groups/waves do not match signed lease steps_sha256",
            )

        curr_ms = int(now_ms if now_ms is not None else round(time.time() * 1000))
        if curr_ms > lease.expires_at_ms:
            raise cc.ChaosSecurityError("TTL_EXPIRED", "CampaignApprovalLease has expired")

        enforce_upfront_lease_admission(plan)

        waves = plan.get("waves")
        if not isinstance(waves, list):
            if isinstance(plan.get("item_groups"), list):
                waves = [{"wave_index": lease.wave_index, "item_groups": plan["item_groups"]}]
            elif isinstance(plan.get("steps"), list):
                waves = [{
                    "wave_index": lease.wave_index,
                    "item_groups": [{"item_id": "batch_0", "preconditions": {}, "steps": plan["steps"]}],
                }]
            else:
                waves = []

        def _safe_audit(event: str, fields: dict[str, Any]) -> None:
            if audit_log is None:
                return
            try:
                audit_log.append(event, fields, ts_ms=now_ms)
            except (OSError, ValueError, TypeError) as exc:
                _log_diag("audit_append", exc)

        def _audit_finding_summary(f: dict[str, Any]) -> dict[str, Any]:
            return {
                "item_id": str(f.get("item_id") or "")[:128],
                "wave_index": f.get("wave_index", 0),
                "step_index": f.get("step_index", 0),
                "reason": str(f.get("reason") or "")[:256],
                "action": str(f.get("action") or "")[:64],
                "timestamp_ms": f.get("timestamp_ms", 0),
            }

        target_slot = lease.target_slot or "desktop"
        if isinstance(plan.get("waves"), list):
            if len(plan["waves"]) > lease.max_waves:
                raise cc.ChaosSecurityError(
                    "WAVE_BUDGET_EXCEEDED",
                    f"Wave count ({len(plan['waves'])}) exceeds lease max_waves ({lease.max_waves})",
                )
            seen_wi: int | None = None
            for w_pos, wave in enumerate(plan["waves"]):
                if not isinstance(wave, dict):
                    raise cc.ChaosSecurityError("CAMPAIGN_LEASE_INVALID", f"Wave {w_pos} must be a dict")
                raw_w_idx = wave.get("wave_index", w_pos)
                if isinstance(raw_w_idx, bool) or not isinstance(raw_w_idx, (int, float, str)):
                    raise cc.ChaosSecurityError("CAMPAIGN_LEASE_INVALID", f"Invalid wave_index: {raw_w_idx!r}")
                if isinstance(raw_w_idx, float) and (not math.isfinite(raw_w_idx) or not raw_w_idx.is_integer()):
                    raise cc.ChaosSecurityError("CAMPAIGN_LEASE_INVALID", f"Invalid wave_index: {raw_w_idx!r}")
                if isinstance(raw_w_idx, str) and not re.fullmatch(r"-?[0-9]+", raw_w_idx.strip()):
                    raise cc.ChaosSecurityError("CAMPAIGN_LEASE_INVALID", f"Invalid wave_index: {raw_w_idx!r}")
                try:
                    w_val = int(raw_w_idx)
                except (ValueError, TypeError, OverflowError) as exc:
                    raise cc.ChaosSecurityError("CAMPAIGN_LEASE_INVALID", f"Invalid wave_index: {raw_w_idx!r}") from exc
                if w_val < 0 or w_val >= lease.max_waves:
                    raise cc.ChaosSecurityError("WAVE_BUDGET_EXCEEDED", f"wave_index {w_val} out of bounds")
                if seen_wi is not None and w_val <= seen_wi:
                    if w_val == seen_wi:
                        raise cc.ChaosSecurityError("CAMPAIGN_LEASE_INVALID", f"Duplicate wave_index: {w_val}")
                    raise cc.ChaosSecurityError(
                        "CAMPAIGN_LEASE_INVALID",
                        f"wave_index must be strictly ascending: {w_val} <= {seen_wi}",
                    )
                seen_wi = w_val
        try:
            risk_preview = build_dry_run_preview(plan, slot=target_slot)
        except (ValueError, TypeError) as exc:
            raise cc.ChaosSecurityError("RISK_GATE_REJECTED", str(exc)) from exc
        if isinstance(plan.get("waves"), list):
            cc.validate_task_commands_v3({"waves": plan["waves"]}, target_slot)
        else:
            for wave in waves:
                w_groups = wave.get("item_groups") if isinstance(wave.get("item_groups"), list) else []
                if w_groups:
                    cc.validate_task_commands_v3({"item_groups": w_groups}, target_slot)

        allowed_step_digests = set(getattr(lease, "_step_digests", ()))
        self._campaign_state = dict(plan.get("state") or {}) if isinstance(plan.get("state"), dict) else {}
        self._last_state_view = dict(self._campaign_state)
        _live_stream: list[Any] = []

        def _note_stream_denial(layer: str) -> None:
            if not _live_stream:
                return
            note = getattr(_live_stream[0], "note_denial", None)
            if callable(note):
                note(layer)

        roi_tokens_saved = 0
        roi_ratios: list[float] = []
        roi_tier1_hits = 0
        roi_tier_total = 0

        def _checked_step_executor(step: dict[str, Any], w_idx: int, s_idx: int) -> dict[str, Any]:
            nonlocal roi_tokens_saved, roi_tier1_hits, roi_tier_total
            step_now = int(now_ms if now_ms is not None else round(time.time() * 1000))
            if step_now > lease.expires_at_ms:
                _note_stream_denial("LEASE_POLICY")
                raise cc.ChaosSecurityError("TTL_EXPIRED", "CampaignApprovalLease expired mid-wave")
            if epoch_guard is not None:
                epoch_guard.validate_step(step)
            if allowed_step_digests:
                cand = hashlib.sha256(
                    json.dumps(step, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
                ).hexdigest()
                if cand not in allowed_step_digests:
                    raise cc.ChaosSecurityError("STEPS_DIGEST_MISMATCH", "Step not present in CampaignApprovalLease")
            from core.risk_gate import evaluate_action_policy, scan_content_arguments
            from core.state_slice_guard import declared_reads_writes, project_reads
            from security.action_permission_matrix import enforce_sub_action
            from security.attachment_handle_quarantine import (
                reject_dynamic_tool_source,
                sanitize_multimodal_field,
            )

            try:
                enforce_sub_action(step, getattr(lease, "allowed_sub_actions", ()))
            except (PermissionError, ValueError) as exc:
                _safe_audit(
                    "access",
                    {
                        "decision": "DENY",
                        "denial_layer": "LEASE_POLICY",
                        "campaign_id": lease.campaign_id,
                        "cmd": str(step.get("cmd") or ""),
                    },
                )
                raise cc.ChaosSecurityError("SUB_ACTION_NOT_LEASED", str(exc)) from exc
            try:
                declared_reads_writes(step)
                reject_dynamic_tool_source(step)
                for media_key in ("image", "audio", "file", "attachment", "media", "path", "file_path"):
                    if media_key in step:
                        sanitize_multimodal_field(step.get(media_key), field=f"step.{media_key}")
                from core.safe_fs import read_contained_regular_file
                from security.attachment_handle_quarantine import assert_safe_upload_path

                for art_key in ("trajectory", "trajectory_path", "result_path", "artifact"):
                    raw_art = step.get(art_key)
                    if isinstance(raw_art, str) and raw_art:
                        base = Path(os.environ.get("CHAOS_TRAJECTORY_DIR") or ".").resolve()
                        read_contained_regular_file(raw_art, base)
                upload_items = step.get("input_files")
                if isinstance(step.get("upload_path"), str) and step.get("upload_path"):
                    upload_items = [step.get("upload_path")]
                if isinstance(upload_items, list) and upload_items:
                    staging = os.environ.get("CHAOS_UPLOAD_STAGING", "").strip()
                    if not staging:
                        raise ValueError("UPLOAD_STAGING_REQUIRED:input_files")
                    for item in upload_items:
                        assert_safe_upload_path(str(item), staging_root=staging)
            except ValueError as exc:
                raise cc.ChaosSecurityError(str(exc).split(":", 1)[0], str(exc)) from exc
            reads, _writes = declared_reads_writes(step)
            if reads is not None:
                self._last_state_view = project_reads(step, getattr(self, "_campaign_state", {}) or {})

            scan = scan_content_arguments(step)
            if not scan["ok"]:
                _safe_audit(
                    "access",
                    {
                        "decision": "DENY",
                        "denial_layer": "CONTENT_SCANNER",
                        "campaign_id": lease.campaign_id,
                        "cmd": str(step.get("cmd") or ""),
                    },
                )
                _note_stream_denial("CONTENT_SCANNER")
                raise cc.ChaosSecurityError("CONTENT_SCANNER", ",".join(scan["hits"]))
            profile = getattr(lease, "_entitlement_profile", None)
            grant = getattr(lease, "_grant", None)
            if profile is not None and grant is not None:
                try:
                    grant.authorize(profile, lease.target_slot, str(step.get("cmd") or ""), now_ms=step_now)
                except Exception as exc:
                    _safe_audit(
                        "access",
                        {
                            "decision": "DENY",
                            "denial_layer": "LEASE_POLICY",
                            "campaign_id": lease.campaign_id,
                            "cmd": str(step.get("cmd") or ""),
                        },
                    )
                    _note_stream_denial("LEASE_POLICY")
                    code = getattr(exc, "code", "ENTITLEMENT_DENIED")
                    raise cc.ChaosSecurityError(str(code), str(exc)) from exc
            rules = plan.get("policy_rules")
            if rules is None:
                sealed_cmds = sorted({
                    str(item.get("cmd"))
                    for item in _iter_plan_steps(plan)
                    if isinstance(item.get("cmd"), str) and item.get("cmd")
                })
                rules = [{
                    "effect": "permit",
                    "actions": sealed_cmds or ["__none__"],
                    "principals": ["agent", "*"],
                    "surfaces": ["*"],
                }]
            elif not isinstance(rules, list):
                rules = []
            decision = evaluate_action_policy(
                rules,
                {
                    "tool.name": str(step.get("cmd") or ""),
                    "surface": str(step.get("execution_surface") or "background"),
                    "initiator.kind": "agent",
                },
                step=step,
            )
            if not decision.get("ok"):
                _safe_audit(
                    "access",
                    {
                        "decision": "DENY",
                        "denial_layer": str(decision.get("denial_layer") or "LEASE_POLICY"),
                        "campaign_id": lease.campaign_id,
                        "cmd": str(step.get("cmd") or ""),
                    },
                )
                _note_stream_denial(str(decision.get("denial_layer") or "LEASE_POLICY"))
                raise cc.ChaosSecurityError(str(decision.get("reason") or "LEASE_POLICY"), "action policy denied")
            from core.state_slice_guard import enforce_declared_write

            before = dict(getattr(self, "_campaign_state", {}) or {})
            result = step_executor(step, w_idx, s_idx)
            if isinstance(result, dict):
                raw_saved = result.get("tokens_saved_estimate")
                if isinstance(raw_saved, int) and not isinstance(raw_saved, bool) and raw_saved > 0:
                    roi_tokens_saved += raw_saved
                raw_ratio = result.get("delta_compression_ratio")
                if isinstance(raw_ratio, (int, float)) and not isinstance(raw_ratio, bool) and math.isfinite(float(raw_ratio)) and 0.0 <= float(raw_ratio) <= 10.0:
                    roi_ratios.append(float(raw_ratio))
                raw_tier = result.get("act_cache_tier")
                if raw_tier is not None:
                    roi_tier_total += 1
                    if str(raw_tier) in {"tier1_a11y", "tier1", "1"}:
                        roi_tier1_hits += 1
            if isinstance(result, dict) and isinstance(result.get("state"), dict):
                after = dict(result["state"])
                try:
                    enforce_declared_write(step, before, after)
                except ValueError as exc:
                    raise cc.ChaosSecurityError("UNDECLARED_STATE_WRITE", str(exc)) from exc
                self._campaign_state = after
            return result

        if len(waves) > lease.max_waves:
            raise cc.ChaosSecurityError(
                "WAVE_BUDGET_EXCEEDED",
                f"Wave count ({len(waves)}) exceeds lease max_waves ({lease.max_waves})",
            )

        executed_actions: list[dict[str, Any]] = []
        unexpected_findings: list[dict[str, Any]] = []
        last_wave_index: int | None = None
        stop_bg_calls = 0
        transport_aborted = False
        completed_normally = False
        mobile_session = None
        mobile_teardown: dict[str, Any] | None = None

        from core.receipt_journal import ReceiptJournal, compute_result_digest
        from core.session_lock import SessionLockError, session_lock_id
        from core.state_store import SESSION_LOCKS

        journal = receipt_journal
        if journal is None and isinstance(plan.get("receipt_journal_path"), (str, Path)):
            journal = ReceiptJournal(plan["receipt_journal_path"])
        current_epoch = int(epoch_guard.current_epoch) if epoch_guard is not None else int(getattr(lease, "generation_epoch", 1) or 1)
        lock_id = session_lock_id(lease.target_slot, lease.target_nickname)
        try:
            SESSION_LOCKS.acquire(lock_id, device_id=lease.target_nickname or "")
        except SessionLockError as exc:
            raise cc.ChaosSecurityError(exc.code, str(exc)) from exc

        token_minted = False
        in_flight_recorded = False
        try:
            if journal is not None:
                replay_decision = journal.check_replay(lease.campaign_id, lease.steps_sha256, current_epoch)
                if replay_decision["action"] == "revoked":
                    raise cc.ChaosSecurityError(
                        "USER_TAKEOVER_EPOCH_REVOKED",
                        "Takeover epoch advanced; idempotent receipt replay forbidden",
                    )
                if replay_decision["action"] == "conflict_in_flight":
                    raise cc.ChaosSecurityError(
                        "RECEIPT_IN_FLIGHT_NO_REPLAY",
                        "Identical mutation batch is already in_flight; refusing duplicate replay",
                    )
                if replay_decision["action"] == "replay":
                    rec = replay_decision["receipt"]
                    summary = dict(rec.get("receipt_summary") or {})
                    SESSION_LOCKS.release(lock_id)
                    return {
                        "ok": True,
                        "campaign_id": lease.campaign_id,
                        "phase": "REPORT_ALL",
                        "status": str(summary.get("status") or "COMPLETED"),
                        "idempotent_replay": True,
                        "result_digest": str(rec.get("result_digest") or ""),
                        "approvals_before_execution": lease.approvals_consumed,
                        "approvals_during_execution": 0,
                        "approvals_after_execution": 0,
                        "teardown_stop_bg_verified": bool(summary.get("teardown_stop_bg_verified", True)),
                        "executed_actions": [],
                        "unexpected_findings": list(summary.get("unexpected_findings") or []),
                        "telemetry": dict(summary.get("telemetry") or {}),
                    }
                journal.record_in_flight(
                    campaign_lease_id=lease.campaign_id,
                    task_id=str(plan.get("task_id") or ""),
                    steps_sha256=lease.steps_sha256,
                    plan_digest_sha256=lease.plan_digest_sha256,
                    generation_epoch=current_epoch,
                )
                in_flight_recorded = True
            self._lease_start_token_mint(plan, lease)
            token_minted = True
            if self._mobile_streaming_requested(plan, lease):
                mobile_session = self._open_mobile_streaming_session(plan, lease, stop_bg_fn)
                _live_stream.append(mobile_session)
            _safe_audit(
                "run_start",
                {
                    "campaign_id": lease.campaign_id,
                    "target_slot": target_slot,
                    "target_nickname": lease_target_nick,
                    "wave_count": len(waves),
                },
            )
            _safe_audit(
                "plan_digest",
                {"plan_digest_sha256": lease.plan_digest_sha256, "steps_sha256": lease.steps_sha256},
            )
            _safe_audit(
                "risk_preview",
                {
                    "risk_tier": risk_preview["risk_tier"],
                    "categories": risk_preview["categories"],
                    "step_count": risk_preview["step_count"],
                    "risky_step_count": len(risk_preview["risky_steps"]),
                },
            )
            for w_pos, wave in enumerate(waves):
                raw_w_idx = wave.get("wave_index", w_pos)
                if isinstance(raw_w_idx, bool):
                    raise cc.ChaosSecurityError("CAMPAIGN_LEASE_INVALID", "wave_index cannot be boolean")
                if not isinstance(raw_w_idx, (int, float, str)):
                    raise cc.ChaosSecurityError("CAMPAIGN_LEASE_INVALID", f"Invalid wave_index: {raw_w_idx!r}")
                if isinstance(raw_w_idx, float) and (not math.isfinite(raw_w_idx) or not raw_w_idx.is_integer()):
                    raise cc.ChaosSecurityError("CAMPAIGN_LEASE_INVALID", f"Invalid wave_index: {raw_w_idx!r}")
                if isinstance(raw_w_idx, str) and not re.fullmatch(r"-?[0-9]+", raw_w_idx.strip()):
                    raise cc.ChaosSecurityError("CAMPAIGN_LEASE_INVALID", f"Invalid wave_index: {raw_w_idx!r}")
                try:
                    w_idx = int(raw_w_idx)
                except (ValueError, TypeError, OverflowError) as exc:
                    raise cc.ChaosSecurityError("CAMPAIGN_LEASE_INVALID", f"Invalid wave_index: {raw_w_idx!r}") from exc
                if w_idx < 0 or w_idx >= lease.max_waves:
                    raise cc.ChaosSecurityError("WAVE_BUDGET_EXCEEDED", f"wave_index {w_idx} out of bounds")
                if last_wave_index is not None and w_idx <= last_wave_index:
                    if w_idx == last_wave_index:
                        raise cc.ChaosSecurityError("CAMPAIGN_LEASE_INVALID", f"Duplicate wave_index: {w_idx}")
                    raise cc.ChaosSecurityError(
                        "CAMPAIGN_LEASE_INVALID",
                        f"wave_index must be strictly ascending: {w_idx} <= {last_wave_index}",
                    )
                last_wave_index = w_idx
                scroll_steps = wave.get("scroll_steps") or []
                scroll_failed = False
                if scroll_steps:
                    cc.validate_phase0_investigate_steps(scroll_steps, slot=lease.target_slot or None)
                    for s_idx, sc_step in enumerate(scroll_steps):
                        sc_res = _checked_step_executor(sc_step, w_idx, s_idx)
                        if isinstance(sc_res, dict) and sc_res.get("error_code") == "USER_TAKEOVER_EPOCH_REVOKED":
                            unexpected_findings.append({
                                "item_id": f"wave_{w_idx}_scroll",
                                "wave_index": w_idx,
                                "step_index": s_idx,
                                "reason": "USER_TAKEOVER_EPOCH_REVOKED",
                                "expected_state": {},
                                "observed_state": {},
                                "action": "ABORTED_BY_USER_TAKEOVER",
                                "timestamp_ms": int(now_ms if now_ms is not None else round(time.time() * 1000)),
                            })
                            transport_aborted = True
                            scroll_failed = True
                            break
                        if isinstance(sc_res, dict) and sc_res.get("ok") is False:
                            unexpected_findings.append({
                                "item_id": f"wave_{w_idx}_scroll",
                                "wave_index": w_idx,
                                "step_index": s_idx,
                                "reason": f"STEP_FAILED:{sc_res.get('error', 'unknown')}",
                                "expected_state": {},
                                "observed_state": {},
                                "action": "SKIPPED_LEFT_UNTOUCHED",
                                "timestamp_ms": int(now_ms if now_ms is not None else round(time.time() * 1000)),
                            })
                            scroll_failed = True
                            break
                        _safe_audit(
                            "action",
                            {
                                "campaign_id": lease.campaign_id,
                                "item_id": f"wave_{w_idx}_scroll",
                                "wave_index": w_idx,
                                "step_index": s_idx,
                                "cmd": str(sc_step.get("cmd") or ""),
                                "ok": True,
                            },
                        )
                if scroll_failed:
                    continue

                groups = wave.get("item_groups") if isinstance(wave.get("item_groups"), list) else (
                    [{"item_id": f"wave_{w_idx}", "preconditions": {}, "steps": wave["steps"]}]
                    if isinstance(wave.get("steps"), list)
                    else []
                )
                acts, finds, aborted = execute_item_groups_with_deferral(
                    groups,
                    step_executor=_checked_step_executor,
                    observe_state=observe_state,
                    wave_index=w_idx,
                    now_ms=now_ms,
                    slot=lease.target_slot or None,
                    epoch_guard=epoch_guard,
                )
                executed_actions.extend(acts)
                unexpected_findings.extend(finds)
                if aborted:
                    transport_aborted = True
                    break
            if not transport_aborted:
                completed_normally = True
        except cc.ChaosSecurityError as exc:
            if journal is not None and in_flight_recorded:
                journal.record_aborted(
                    campaign_lease_id=lease.campaign_id,
                    task_id=str(plan.get("task_id") or ""),
                    steps_sha256=lease.steps_sha256,
                    plan_digest_sha256=lease.plan_digest_sha256,
                    generation_epoch=current_epoch,
                    reason=exc.code,
                )
            raise
        except Exception as exc:
            _log_diag("campaign_transport", exc)
            unexpected_findings.append({
                "item_id": "wave_transport",
                "wave_index": 0,
                "step_index": 0,
                "reason": f"TRANSPORT_EXCEPTION:{exc}",
                "expected_state": {},
                "observed_state": {},
                "action": "SKIPPED_LEFT_UNTOUCHED",
                "timestamp_ms": int(now_ms if now_ms is not None else round(time.time() * 1000)),
            })
            transport_aborted = True
        finally:
            if transport_aborted:
                try:
                    from core.terminal_hud_status import note_dead_letter

                    note_dead_letter()
                except Exception:
                    pass
            try:
                if mobile_session is not None:
                    mobile_teardown = mobile_session.close()
                    if mobile_teardown.get("stop_bg_ok"):
                        stop_bg_calls += 1
                else:
                    stop_bg_fn()
                    stop_bg_calls += 1
            finally:
                if token_minted:
                    self._lease_exit_billing_stop()
                SESSION_LOCKS.release(lock_id)
                for act in executed_actions:
                    _safe_audit(
                        "action",
                        {
                            "campaign_id": lease.campaign_id,
                            "item_id": act.get("item_id", ""),
                            "wave_index": act.get("wave_index", 0),
                            "step_index": act.get("step_index", 0),
                            "cmd": act.get("cmd", ""),
                            "ok": not (isinstance(act.get("result"), dict) and act["result"].get("ok") is False),
                        },
                    )
                if unexpected_findings:
                    _safe_audit(
                        "unexpected_findings",
                        {
                            "campaign_id": lease.campaign_id,
                            "count": len(unexpected_findings),
                            "findings": [_audit_finding_summary(f) for f in unexpected_findings[:32]],
                        },
                    )
                fin_status = (
                    "ABORTED"
                    if (not completed_normally and not transport_aborted)
                    else ("COMPLETED_WITH_SKIPS" if (unexpected_findings or transport_aborted) else "COMPLETED")
                )
                _safe_audit(
                    "run_end",
                    {
                        "campaign_id": lease.campaign_id,
                        "target_slot": target_slot,
                        "target_nickname": lease_target_nick,
                        "ok": (completed_normally and not transport_aborted),
                        "status": fin_status,
                        "teardown_stop_bg_verified": stop_bg_calls == 1,
                        "executed_count": len(executed_actions),
                        "finding_count": len(unexpected_findings),
                    },
                )

        status = "COMPLETED_WITH_SKIPS" if (unexpected_findings or transport_aborted) else "COMPLETED"
        telemetry = {
            "tokens_saved_estimate": roi_tokens_saved,
            "delta_compression_ratio": round(sum(roi_ratios) / len(roi_ratios), 4) if roi_ratios else 1.0,
            "tier1_act_cache_hit_rate": round(roi_tier1_hits / roi_tier_total, 4) if roi_tier_total else 0.0,
        }
        report = {
            "ok": not transport_aborted,
            "campaign_id": lease.campaign_id,
            "phase": "REPORT_ALL",
            "status": status,
            "idempotent_replay": False,
            "risk_preview": risk_preview,
            "approvals_before_execution": lease.approvals_consumed,
            "approvals_during_execution": 0,
            "approvals_after_execution": 0,
            "teardown_stop_bg_verified": stop_bg_calls == 1,
            "executed_actions": executed_actions,
            "unexpected_findings": unexpected_findings,
            "mobile_streaming": mobile_teardown,
            "telemetry": telemetry,
        }
        if journal is not None and in_flight_recorded:
            end_epoch = int(epoch_guard.current_epoch) if epoch_guard is not None else current_epoch
            if completed_normally and not transport_aborted and end_epoch == current_epoch:
                scrubbed_findings = scrub_sensitive_telemetry(unexpected_findings[:16])
                journal.record_completed(
                    campaign_lease_id=lease.campaign_id,
                    task_id=str(plan.get("task_id") or ""),
                    steps_sha256=lease.steps_sha256,
                    plan_digest_sha256=lease.plan_digest_sha256,
                    generation_epoch=current_epoch,
                    result_digest=compute_result_digest({"status": status, "executed": len(executed_actions), "findings": len(unexpected_findings)}),
                    receipt_summary={
                        "status": status,
                        "teardown_stop_bg_verified": stop_bg_calls == 1,
                        "unexpected_findings": scrubbed_findings if isinstance(scrubbed_findings, list) else [],
                        "telemetry": telemetry,
                    },
                )
            else:
                journal.record_aborted(
                    campaign_lease_id=lease.campaign_id,
                    task_id=str(plan.get("task_id") or ""),
                    steps_sha256=lease.steps_sha256,
                    plan_digest_sha256=lease.plan_digest_sha256,
                    generation_epoch=current_epoch,
                    reason="USER_TAKEOVER_EPOCH_REVOKED" if end_epoch != current_epoch else status,
                )
        return report
