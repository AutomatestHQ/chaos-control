"""Fail-closed MAX_APPROVALS=1 approval fence and CodeAct/SLM sandbox governor.

ADR-CFC-CTL-003 (AutomatestHQ/chaos-control)
Pure Python 3.11+ stdlib only; zero third-party dependencies.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from datetime import date
import hmac
import ipaddress
import math
import re
from typing import Any

MAX_APPROVALS = 1

ALLOWED_ACTIONS: frozenset[str] = frozenset(
    {
        "read_telemetry",
        "inspect_ui_tree",
        "capture_screenshot",
        "run_isolated_codeact",
        "apply_approved_patch",
        "restart_local_daemon",
    }
)

MUTATING_OR_REMOTE_ACTIONS: frozenset[str] = frozenset(
    {
        "apply_approved_patch",
        "restart_local_daemon",
        "remote_mcp_call",
        "deploy_release",
    }
)

_MIN_MODEL_RETIREMENT_DATE = date(2027, 6, 11)
_FLAGGED_RETIREMENTS: dict[str, str] = {
    "phi-4-hosted": "2027-01-17",
    "github-models": "2026-07-30",
}
_SECRET_ARG_RE = re.compile(r"^--(api[-_]?key|token|secret)(=|$)", re.IGNORECASE)
_IN_PROCESS_EXEC_RE = re.compile(r"\b(exec|eval)\s*\(")
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")


def evaluate_action_approval_fence(
    action: str,
    requester: str,
    approver: str,
    approval_mode: str,
    lease_digest: str | None,
    pending_lease_digests: Sequence[str],
    approvals_used_in_campaign: int,
    max_approvals: int = MAX_APPROVALS,
) -> dict[str, Any]:
    """Enforce fail-closed MAX_APPROVALS=1 action and remote-MCP approval fencing."""
    violations: list[str] = []
    action_norm = action.strip()

    if isinstance(max_approvals, bool) or not isinstance(max_approvals, int) or max_approvals != MAX_APPROVALS:
        violations.append(f"invalid_max_approvals:{max_approvals}")

    if action_norm not in ALLOWED_ACTIONS:
        violations.append(f"unknown_action_blocked:{action_norm or 'empty'}")

    req_norm = requester.strip().lower()
    app_norm = approver.strip().lower()
    if req_norm and req_norm == app_norm:
        violations.append("self_approval_blocked")

    requires_lease = action_norm in MUTATING_OR_REMOTE_ACTIONS or approval_mode == "never_require"
    if approval_mode == "never_require" and (
        action_norm in MUTATING_OR_REMOTE_ACTIONS or action_norm not in ALLOWED_ACTIONS
    ):
        violations.append("never_require_blocked_on_mutating_or_remote_tool")

    if requires_lease:
        if not req_norm or not app_norm:
            violations.append("missing_requester_or_approver")
        norm_digest = (lease_digest or "").strip().lower()
        if not norm_digest or not _HEX64_RE.fullmatch(norm_digest):
            violations.append("missing_or_invalid_lease_digest")
        else:
            pending_matched = False
            norm_digest_b = norm_digest.encode("utf-8")
            for candidate in pending_lease_digests:
                cand_norm = str(candidate or "").strip().lower()
                if cand_norm:
                    pending_matched |= hmac.compare_digest(norm_digest_b, cand_norm.encode("utf-8"))
            if not pending_matched:
                violations.append("lease_digest_not_pending")

    if isinstance(approvals_used_in_campaign, bool) or not isinstance(approvals_used_in_campaign, int) or approvals_used_in_campaign < 0:
        violations.append(f"invalid_approvals_used:{approvals_used_in_campaign}")
    elif requires_lease and isinstance(max_approvals, int) and not isinstance(max_approvals, bool) and approvals_used_in_campaign >= max_approvals:
        violations.append(f"approval_budget_exhausted:{approvals_used_in_campaign}>={max_approvals}")

    return {
        "allowed": len(violations) == 0,
        "action": action_norm,
        "requires_lease": requires_lease,
        "max_approvals": max_approvals,
        "violations": violations,
    }


def _parse_loopback_ephemeral_url(url: str) -> tuple[bool, str]:
    match = re.fullmatch(r"http://(\[[^\]]+\]|[^:/]+):(\d+)(/.*)?", url.strip())
    if not match:
        return False, "invalid_url_format"
    host_raw, port_str = match.group(1), match.group(2)
    host = host_raw[1:-1] if host_raw.startswith("[") and host_raw.endswith("]") else host_raw
    port = int(port_str)
    if port < 1024 or port > 65535:
        return False, f"non_ephemeral_port:{port}"
    try:
        ip = ipaddress.ip_address(host)
        if not ip.is_loopback:
            return False, f"non_loopback_host:{host}"
    except ValueError:
        return False, f"non_ip_loopback_host:{host}"
    return True, "ok"


def audit_codeact_and_slm_preflight(
    code_snippet: str,
    subprocess_argv: Sequence[str],
    subprocess_env: Mapping[str, str],
    timeout_s: float,
    trust_remote_code: bool,
    denylist_only_guard: bool,
    slm_url: str,
    slm_cached: bool,
    model_id: str,
    model_retirement_iso: str,
) -> dict[str, Any]:
    """Audit CodeAct subprocess isolation and local SLM preflight invariants."""
    violations: list[str] = []

    if _IN_PROCESS_EXEC_RE.search(code_snippet):
        violations.append("in_process_exec_or_eval_blocked")
    if trust_remote_code:
        violations.append("trust_remote_code_blocked")
    if denylist_only_guard:
        violations.append("denylist_only_guard_blocked")

    expected_prefix = ["python3", "-I", "-S", "-"]
    if list(subprocess_argv[:4]) != expected_prefix:
        violations.append(f"non_isolated_python_argv:{list(subprocess_argv[:4])}")
    for arg in subprocess_argv:
        if _SECRET_ARG_RE.search(arg):
            violations.append(f"secret_cli_argv_leak:{arg.split('=')[0]}")

    if dict(subprocess_env):
        violations.append("non_empty_subprocess_env")
    if (
        isinstance(timeout_s, bool)
        or not isinstance(timeout_s, (int, float))
        or not math.isfinite(timeout_s)
        or timeout_s <= 0.0
        or timeout_s > 60.0
    ):
        violations.append(f"unbounded_timeout:{timeout_s}")

    url_ok, url_reason = _parse_loopback_ephemeral_url(slm_url)
    if not url_ok:
        violations.append(f"invalid_slm_url:{url_reason}")

    if not slm_cached:
        violations.append("slm_not_cached_locally")

    model_key = model_id.strip().lower()
    if model_key in _FLAGGED_RETIREMENTS:
        violations.append(f"flagged_model_retirement:{model_key}@{_FLAGGED_RETIREMENTS[model_key]}")

    try:
        ret_date = date.fromisoformat(model_retirement_iso.strip())
        if ret_date < _MIN_MODEL_RETIREMENT_DATE:
            violations.append(
                f"model_retirement_too_soon:{ret_date.isoformat()}<{_MIN_MODEL_RETIREMENT_DATE.isoformat()}"
            )
    except ValueError:
        violations.append("invalid_model_retirement_date")

    return {
        "safe": len(violations) == 0,
        "isolated_argv": list(subprocess_argv[:4]) == expected_prefix,
        "empty_env": len(subprocess_env) == 0,
        "slm_loopback_ok": url_ok,
        "slm_cached": slm_cached,
        "violations": violations,
    }
