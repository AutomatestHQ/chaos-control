#!/usr/bin/env python3
"""19-GHSA Gate-2 CampaignApprovalLease verification helpers (CC-3 / Wave RD-W11).

Closes:
  - GHSA-f2g4 / OpenCode #73635: Canonicalized full MCP tool argument digests inside Gate-2 lease.
  - GHSA-5pvv: Reject any `approved: true` bit in imported/persisted session JSON lacking live
    verified ECDSA P-256 CampaignApprovalLease signature (403 UNLEASED_MUTATION_FORBIDDEN).
  - CVE-2026-79403: Evaluate every `shaft.call_tool` inside scripted/code-mode batches individually
    against `tool-index.json` v1.1 + lease scope (zero `allow-everything` batch bypass).
"""

from __future__ import annotations

import hashlib
import hmac
import re
from typing import Any, Callable, Mapping, Sequence

from core.rfc8785 import canonicalize

UNLEASED_MUTATION_FORBIDDEN = "UNLEASED_MUTATION_FORBIDDEN"
MCP_ARG_DIGEST_MISMATCH = "MCP_ARG_DIGEST_MISMATCH"
BLOCKED_APP_FORBIDDEN = "BLOCKED_APP_FORBIDDEN"

_READONLY_SQL_RE = re.compile(r"^\s*(?:SELECT|EXPLAIN|SHOW|DESCRIBE|DESC|PRAGMA)\b", re.IGNORECASE)
_MUTATING_SQL_RE = re.compile(
    r"\b(?:INSERT|UPDATE|DELETE|DROP|ALTER|CREATE|REPLACE|TRUNCATE|ATTACH|DETACH|GRANT|REVOKE|COPY|EXEC)\b",
    re.IGNORECASE,
)


class LeaseVerificationError(PermissionError):
    """Fail-closed lease verification error carrying HTTP-aligned status code (403)."""

    def __init__(self, code: str, detail: str = "", *, status_code: int = 403) -> None:
        super().__init__(f"{code}: {detail}" if detail else code)
        self.code = code
        self.status_code = status_code


def compute_mcp_args_digest(tool_name: str, args: Mapping[str, Any] | None = None) -> str:
    """Compute canonical RFC-8785 SHA-256 digest over MCP tool name and full argument payload."""
    name = str(tool_name or "").strip()
    if not name:
        raise LeaseVerificationError(MCP_ARG_DIGEST_MISMATCH, "Empty tool_name")
    payload = {"tool": name, "args": dict(args or {})}
    return hashlib.sha256(canonicalize(payload)).hexdigest()


def verify_mcp_call_against_lease(
    tool_name: str,
    args: Mapping[str, Any] | None,
    lease: Mapping[str, Any] | None,
) -> dict[str, Any]:
    """Verify full canonicalized MCP tool arguments digest against Gate-2 CampaignApprovalLease."""
    if not isinstance(lease, Mapping):
        raise LeaseVerificationError(UNLEASED_MUTATION_FORBIDDEN, "Missing CampaignApprovalLease")
    if int(lease.get("max_approval_budget", 1)) != 1:
        raise LeaseVerificationError(UNLEASED_MUTATION_FORBIDDEN, "Lease must preserve MAX_APPROVALS = 1")
    digests = lease.get("mcp_arg_digests")
    if not isinstance(digests, (list, tuple)) or not digests:
        raise LeaseVerificationError(
            MCP_ARG_DIGEST_MISMATCH,
            "CampaignApprovalLease missing canonicalized mcp_arg_digests",
        )
    actual = compute_mcp_args_digest(tool_name, args)
    matched = any(
        isinstance(item, str) and len(item) == 64 and hmac.compare_digest(actual, item.lower())
        for item in digests
    )
    if not matched:
        raise LeaseVerificationError(
            MCP_ARG_DIGEST_MISMATCH,
            f"MCP tool arguments digest not covered by CampaignApprovalLease for {tool_name!r}",
        )
    return {"ok": True, "digest": actual, "max_approvals": 1}


def _has_forged_approval_flag(obj: Any, *, _depth: int = 0) -> bool:
    if _depth > 16:
        return True  # Fail closed on excessively deep untrusted session JSON.
    if isinstance(obj, Mapping):
        if (
            obj.get("approved") is True
            or obj.get("batch_preauthorized") is True
            or obj.get("lease_approved") is True
            or obj.get("preapproved") is True
        ):
            return True
        return any(_has_forged_approval_flag(v, _depth=_depth + 1) for k, v in obj.items() if k != "campaign_lease")
    if isinstance(obj, (list, tuple)):
        return any(_has_forged_approval_flag(item, _depth=_depth + 1) for item in obj)
    return False


def reject_forged_imported_approval(
    session_doc: Mapping[str, Any],
    *,
    verify_signature: Callable[[Mapping[str, Any]], bool] | None = None,
) -> dict[str, Any]:
    """Reject persisted/imported session JSON claiming `approved: true` without live ECDSA P-256 lease."""
    if not isinstance(session_doc, Mapping):
        raise LeaseVerificationError(UNLEASED_MUTATION_FORBIDDEN, "Invalid session document")

    claimed_approved = _has_forged_approval_flag(session_doc)

    if not claimed_approved:
        return {"ok": True, "approved": False, "max_approvals": 1}

    lease = session_doc.get("campaign_lease")
    if not isinstance(lease, Mapping):
        raise LeaseVerificationError(
            UNLEASED_MUTATION_FORBIDDEN,
            "Imported session claims approved=true without CampaignApprovalLease",
        )
    sig = str(lease.get("signature_b64") or lease.get("sig") or "").strip()
    if not sig:
        raise LeaseVerificationError(
            UNLEASED_MUTATION_FORBIDDEN,
            "Imported CampaignApprovalLease missing ECDSA P-256 signature",
        )
    if verify_signature is None:
        raise LeaseVerificationError(
            UNLEASED_MUTATION_FORBIDDEN,
            "Live ECDSA P-256 lease signature verifier is required for imported approvals",
        )
    try:
        verified = bool(verify_signature(lease))
    except Exception as exc:
        raise LeaseVerificationError(
            UNLEASED_MUTATION_FORBIDDEN,
            f"CampaignApprovalLease signature verification failed: {exc}",
        ) from exc
    if not verified:
        raise LeaseVerificationError(
            UNLEASED_MUTATION_FORBIDDEN,
            "Forged or invalid CampaignApprovalLease ECDSA P-256 signature",
        )
    return {"ok": True, "approved": True, "max_approvals": 1}


def _is_readonly_sql(query: str) -> bool:
    q = str(query or "").strip()
    if not q or ";" in q.rstrip(";"):
        return False
    return bool(_READONLY_SQL_RE.match(q)) and not bool(_MUTATING_SQL_RE.search(q))


def verify_scripted_shaft_batch(
    calls: Sequence[Mapping[str, Any]],
    *,
    tool_index: Mapping[str, Mapping[str, Any]],
    lease: Mapping[str, Any] | None = None,
    blocked_apps: Sequence[str] = (),
) -> dict[str, Any]:
    """Evaluate every `shaft.call_tool` inside a scripted/code-mode batch individually (CVE-2026-79403).

    Read-only tools confirmed in `tool-index.json` v1.1 (`mutability == "READ_ONLY"`, non-blocked app,
    and read-only SQL for `db_query`) pass Phase-0 without a lease. Any mutating, destructive, or
    unindexed sub-call fails closed with `403 UNLEASED_MUTATION_FORBIDDEN` unless individually pinned
    in `lease.mcp_arg_digests`.
    """
    if not isinstance(calls, Sequence) or isinstance(calls, (str, bytes)):
        raise LeaseVerificationError(UNLEASED_MUTATION_FORBIDDEN, "calls must be a sequence")
    blocked_lower = {str(a).strip().lower() for a in blocked_apps if str(a).strip()}
    evaluated: list[dict[str, Any]] = []

    for idx, call in enumerate(calls):
        if not isinstance(call, Mapping):
            raise LeaseVerificationError(UNLEASED_MUTATION_FORBIDDEN, f"Invalid scripted call at index {idx}")
        tool_name = str(call.get("tool") or call.get("tool_name") or "").strip()
        args = call.get("args") if isinstance(call.get("args"), Mapping) else {}
        if not tool_name:
            raise LeaseVerificationError(UNLEASED_MUTATION_FORBIDDEN, f"Missing tool name at index {idx}")
        app_id = str(call.get("app") or args.get("app") or "").strip().lower()
        if app_id and app_id in blocked_lower:
            raise LeaseVerificationError(BLOCKED_APP_FORBIDDEN, f"Blocked app targeted at index {idx}: {app_id}")

        meta = tool_index.get(tool_name)
        is_ro = (
            isinstance(meta, Mapping)
            and str(meta.get("mutability") or "").upper() == "READ_ONLY"
            and not bool(meta.get("destructiveHint", False))
        )
        if is_ro and tool_name == "db_query":
            sql = str(args.get("sql") or args.get("query") or "")
            if not _is_readonly_sql(sql):
                is_ro = False

        if is_ro:
            evaluated.append({"index": idx, "tool": tool_name, "mode": "phase0_readonly"})
            continue

        if lease is None:
            raise LeaseVerificationError(
                UNLEASED_MUTATION_FORBIDDEN,
                f"Unleased scripted shaft.call_tool at index {idx}: {tool_name!r}",
            )
        verdict = verify_mcp_call_against_lease(tool_name, args, lease)
        evaluated.append({"index": idx, "tool": tool_name, "mode": "leased", "digest": verdict["digest"]})

    return {"ok": True, "evaluated": evaluated, "count": len(evaluated), "max_approvals": 1}
