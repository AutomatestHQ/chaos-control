#!/usr/bin/env python3
"""19-GHSA Gate-2 CampaignApprovalLease verification helpers (CC-3 / Wave RD-W11).

Closes:
  - GHSA-f2g4 / OpenCode #73635: Canonicalized full MCP tool argument digests inside Gate-2 lease,
    with mandatory expiry, non-bool budget/expiry checks, and live ECDSA P-256 signature verification.
  - GHSA-5pvv: Reject any `approved: true` bit in imported/persisted session JSON lacking live
    verified ECDSA P-256 CampaignApprovalLease signature (403 UNLEASED_MUTATION_FORBIDDEN).
  - CVE-2026-79403: Evaluate every `shaft.call_tool` inside scripted/code-mode batches individually
    against `tool-index.json` v1.1 + strict read-only SQL parser + lease scope (zero bypass).
"""

from __future__ import annotations

import hashlib
import hmac
import re
import time
from typing import Any, Callable, Mapping, Sequence

from core.rfc8785 import canonicalize

UNLEASED_MUTATION_FORBIDDEN = "UNLEASED_MUTATION_FORBIDDEN"
MCP_ARG_DIGEST_MISMATCH = "MCP_ARG_DIGEST_MISMATCH"
BLOCKED_APP_FORBIDDEN = "BLOCKED_APP_FORBIDDEN"

_SQL_ALLOWED_LEADING = frozenset({"SELECT", "WITH", "EXPLAIN", "SHOW", "DESCRIBE"})
_SQL_FORBIDDEN_KEYWORDS = frozenset({
    "INSERT",
    "UPDATE",
    "DELETE",
    "DROP",
    "ALTER",
    "TRUNCATE",
    "GRANT",
    "REVOKE",
    "COPY",
    "ATTACH",
    "DETACH",
    "PRAGMA",
    "CREATE",
    "REPLACE",
    "VACUUM",
    "MERGE",
    "CALL",
    "EXEC",
    "EXECUTE",
    "LOAD_EXTENSION",
    "DO",
    "SET",
    "LOCK",
    "COMMENT",
    "PREPARE",
    "DEALLOCATE",
    "ANALYZE",
    "REINDEX",
    "CLUSTER",
    "CHECKPOINT",
    "SET_CONFIG",
    "PG_TERMINATE_BACKEND",
    "PG_CANCEL_BACKEND",
    "LO_EXPORT",
    "LO_IMPORT",
    "QUERY_TO_XML",
    "PG_READ_FILE",
    "PG_WRITE_FILE",
    "PG_EXECUTE_SERVER_PROGRAM",
    "PG_LS_DIR",
    "PG_STAT_FILE",
    "DBLINK_EXEC",
    "DBLINK",
    "LO_UNLINK",
    "LOAD_FILE",
})
_SQL_TOKEN_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_SQL_INTO_RE = re.compile(r"\bINTO\b", re.IGNORECASE)
_SQL_DOLLAR_TAG_RE = re.compile(r"\$[A-Za-z_][A-Za-z0-9_]*\$|\$\$")


class LeaseVerificationError(PermissionError):
    """Fail-closed lease verification error carrying HTTP-aligned status code (403)."""

    def __init__(self, code: str, detail: str = "", *, status_code: int = 403) -> None:
        super().__init__(f"{code}: {detail}" if detail else code)
        self.code = code
        self.status_code = status_code


def _strip_sql_comments_and_literals(sql: str) -> tuple[str, str | None]:
    """Strict SQL comment/literal stripper matching `shaft_mcp_client.is_sql_read_only`."""
    if "\x00" in sql:
        return "", "SQL contains NUL byte"
    out: list[str] = []
    i = 0
    n = len(sql)
    while i < n:
        ch = sql[i]
        nxt = sql[i + 1] if i + 1 < n else ""
        if ch == "#":
            return "", "SQL '#' comment syntax forbidden"
        if ch in ('"', "`", "[", "]"):
            return "", f"Quoted identifier delimiter {ch!r} forbidden in read-only SQL check"
        if ch == "-" and nxt == "-":
            after = sql[i + 2] if i + 2 < n else ""
            if after and not after.isspace():
                return "", "Ambiguous SQL '--' without trailing whitespace forbidden"
            i += 2
            while i < n and sql[i] != "\n":
                i += 1
            out.append(" ")
            continue
        if ch == "/" and nxt == "*":
            if (i + 2 < n and sql[i + 2] == "!") or (
                i + 3 < n and sql[i + 2] in ("M", "m") and sql[i + 3] == "!"
            ):
                return "", "SQL executable comment ('/*!' or '/*M!') forbidden"
            end = sql.find("*/", i + 2)
            if end < 0:
                return "", "Unclosed SQL block comment"
            out.append(" ")
            i = end + 2
            continue
        if ch == "'":
            i += 1
            closed = False
            while i < n:
                c = sql[i]
                if c == "\\":
                    return "", "Backslash escape in SQL string literal forbidden"
                if c == "'":
                    if i + 1 < n and sql[i + 1] == "'":
                        i += 2
                        continue
                    i += 1
                    closed = True
                    break
                i += 1
            if not closed:
                return "", "Unclosed SQL string literal"
            out.append(" ")
            continue
        if ch == "$":
            m = _SQL_DOLLAR_TAG_RE.match(sql, i)
            if m is not None:
                tag = m.group(0)
                end = sql.find(tag, m.end())
                if end < 0:
                    return "", "Unclosed SQL dollar-quoted literal"
                out.append(" ")
                i = end + len(tag)
                continue
        out.append(ch)
        i += 1
    return "".join(out), None


def is_sql_read_only_strict(sql: Any) -> tuple[bool, str]:
    """Strict read-only SQL check matching `shaft_mcp_client.is_sql_read_only`."""
    if not isinstance(sql, str):
        return False, "SQL query must be a string"
    stripped, err = _strip_sql_comments_and_literals(sql)
    if err is not None:
        return False, err
    clean = stripped.strip()
    if not clean:
        return False, "SQL query is empty"
    if clean.endswith(";"):
        clean = clean[:-1].rstrip()
    if ";" in clean:
        return False, "Multiple SQL statements forbidden"
    if _SQL_INTO_RE.search(clean):
        return False, "SQL INTO clause forbidden"
    tokens = [t.upper() for t in _SQL_TOKEN_RE.findall(clean)]
    if not tokens:
        return False, "SQL query contains no statement keyword"
    if tokens[0] not in _SQL_ALLOWED_LEADING:
        return False, f"SQL leading keyword '{tokens[0]}' not allowed in read-only mode"
    for tok in tokens:
        if tok in _SQL_FORBIDDEN_KEYWORDS:
            return False, f"SQL keyword '{tok}' forbidden in read-only mode"
    return True, ""


def compute_mcp_args_digest(tool_name: str, args: Mapping[str, Any] | None = None) -> str:
    """Compute canonical RFC-8785 SHA-256 digest over MCP tool name and full argument payload."""
    name = str(tool_name or "").strip()
    if not name:
        raise LeaseVerificationError(MCP_ARG_DIGEST_MISMATCH, "Empty tool_name")
    if args is not None and not isinstance(args, Mapping):
        raise LeaseVerificationError(MCP_ARG_DIGEST_MISMATCH, "MCP tool arguments must be a mapping")
    payload = {"tool": name, "args": dict(args or {})}
    return hashlib.sha256(canonicalize(payload)).hexdigest()


def verify_mcp_call_against_lease(
    tool_name: str,
    args: Mapping[str, Any] | None,
    lease: Mapping[str, Any] | None,
    *,
    verify_signature: Callable[[Mapping[str, Any]], bool] | None = None,
    now_ms: int | None = None,
) -> dict[str, Any]:
    """Verify full canonicalized MCP tool arguments digest, expiry, and ECDSA P-256 signature."""
    if not isinstance(lease, Mapping):
        raise LeaseVerificationError(UNLEASED_MUTATION_FORBIDDEN, "Missing CampaignApprovalLease")
    if args is not None and not isinstance(args, Mapping):
        raise LeaseVerificationError(UNLEASED_MUTATION_FORBIDDEN, "MCP tool arguments must be a mapping")
    raw_budget = lease.get("max_approval_budget", 1)
    if isinstance(raw_budget, bool) or not isinstance(raw_budget, int) or raw_budget != 1:
        raise LeaseVerificationError(UNLEASED_MUTATION_FORBIDDEN, "Lease must preserve MAX_APPROVALS = 1")
    raw_exp = lease.get("expires_at_ms")
    curr_ms = int(round(time.time() * 1000)) if now_ms is None else int(now_ms)
    if raw_exp is None or isinstance(raw_exp, bool) or not isinstance(raw_exp, int) or raw_exp < curr_ms:
        raise LeaseVerificationError(UNLEASED_MUTATION_FORBIDDEN, "CampaignApprovalLease missing or expired")
    sig = str(lease.get("signature_b64") or lease.get("sig") or "").strip()
    if not sig:
        raise LeaseVerificationError(UNLEASED_MUTATION_FORBIDDEN, "CampaignApprovalLease missing ECDSA P-256 signature")
    if verify_signature is None:
        raise LeaseVerificationError(
            UNLEASED_MUTATION_FORBIDDEN,
            "Live ECDSA P-256 verify_signature callback required for lease verification",
        )
    try:
        sig_ok = bool(verify_signature(lease))
    except Exception as exc:
        raise LeaseVerificationError(UNLEASED_MUTATION_FORBIDDEN, f"Lease signature verifier error: {exc}") from exc
    if not sig_ok:
        raise LeaseVerificationError(UNLEASED_MUTATION_FORBIDDEN, "Invalid CampaignApprovalLease ECDSA P-256 signature")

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


def verify_scripted_shaft_batch(
    calls: Sequence[Mapping[str, Any]],
    *,
    tool_index: Mapping[str, Mapping[str, Any]],
    lease: Mapping[str, Any] | None = None,
    verify_signature: Callable[[Mapping[str, Any]], bool] | None = None,
    blocked_apps: Sequence[str] = (),
    now_ms: int | None = None,
) -> dict[str, Any]:
    """Evaluate every `shaft.call_tool` inside a scripted/code-mode batch individually (CVE-2026-79403).

    Read-only tools confirmed in `tool-index.json` v1.1 (`mutability == "READ_ONLY"`, non-blocked app,
    and strict read-only SQL for `db_query`) pass Phase-0 without a lease. Any mutating, destructive,
    or unindexed sub-call fails closed with `403 UNLEASED_MUTATION_FORBIDDEN` unless individually pinned
    in a live-verified `lease.mcp_arg_digests`.
    """
    if not isinstance(calls, Sequence) or isinstance(calls, (str, bytes)):
        raise LeaseVerificationError(UNLEASED_MUTATION_FORBIDDEN, "calls must be a sequence")
    blocked_lower = {str(a).strip().lower() for a in blocked_apps if str(a).strip()}
    evaluated: list[dict[str, Any]] = []

    for idx, call in enumerate(calls):
        if not isinstance(call, Mapping):
            raise LeaseVerificationError(UNLEASED_MUTATION_FORBIDDEN, f"Invalid scripted call at index {idx}")
        tool_name = str(call.get("tool") or call.get("tool_name") or call.get("name") or "").strip()
        if not tool_name:
            raise LeaseVerificationError(UNLEASED_MUTATION_FORBIDDEN, f"Missing tool name at index {idx}")
        if "arguments" in call and "args" in call:
            raise LeaseVerificationError(UNLEASED_MUTATION_FORBIDDEN, f"Ambiguous args+arguments at index {idx}")
        raw_args = call["arguments"] if "arguments" in call else call.get("args")
        if raw_args is None:
            args: Mapping[str, Any] = {}
        elif isinstance(raw_args, Mapping):
            args = raw_args
        else:
            raise LeaseVerificationError(UNLEASED_MUTATION_FORBIDDEN, f"Scripted call args must be a mapping at index {idx}")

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
            sql = args.get("sql") if "sql" in args else args.get("query")
            sql_ok, _sql_err = is_sql_read_only_strict(sql)
            if not sql_ok:
                is_ro = False

        if is_ro:
            evaluated.append({"index": idx, "tool": tool_name, "mode": "phase0_readonly"})
            continue

        if lease is None:
            raise LeaseVerificationError(
                UNLEASED_MUTATION_FORBIDDEN,
                f"Unleased scripted shaft.call_tool at index {idx}: {tool_name!r}",
            )
        verdict = verify_mcp_call_against_lease(
            tool_name,
            args,
            lease,
            verify_signature=verify_signature,
            now_ms=now_ms,
        )
        evaluated.append({"index": idx, "tool": tool_name, "mode": "leased", "digest": verdict["digest"]})

    return {"ok": True, "evaluated": evaluated, "count": len(evaluated), "max_approvals": 1}
