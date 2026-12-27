#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""System-isolated Sentinel outbound intent verifier, per-connector scope guard,
auto-approve bypass blocker, scheduled approval hold, and ambiguous-reference gate.
Enforces MAX_APPROVALS = 1 invariant for Chaos Control v4.0.3 (versionCode=38).
"""
from __future__ import annotations

from collections.abc import Mapping, Sequence
from datetime import datetime
import re
from typing import Any

MAX_APPROVALS: int = 1
MID_RUN_APPROVALS_ALLOWED: int = 0
POST_RUN_APPROVALS_ALLOWED: int = 0

CONNECTOR_SCOPES: tuple[str, ...] = ("DISABLED", "READ_ONLY", "DRAFT_ONLY", "SEND_OR_MUTATE")
SCOPE_RANK: dict[str, int] = {name: i for i, name in enumerate(CONNECTOR_SCOPES)}

BANNED_AUTO_APPROVE_TOKENS: tuple[str, ...] = (
    "museautoapprove",
    "hm-muse-account-creator",
    "auto_approve_bypass",
    "skip_owner_gate",
)
_OBFUSCATION_RE: re.Pattern[str] = re.compile(r"[\s_\-\u200b\u200c\u200d\ufeff]+")
_BANNED_NORMALIZED: tuple[str, ...] = tuple(_OBFUSCATION_RE.sub("", t) for t in BANNED_AUTO_APPROVE_TOKENS)

DEICTIC_WORDS: frozenset[str] = frozenset({"it", "that", "this", "those", "them", "the same one"})
SECRET_UI_RE: re.Pattern[str] = re.compile(
    r"(?:ghp_[A-Za-z0-9]{20,}"
    r"|github_pat_[A-Za-z0-9_]{20,}"
    r"|\bsk-[A-Za-z0-9_\-]{16,}"
    r"|AIza[0-9A-Za-z_\-]{35}"
    r"|\b(?i:bearer)\s+[A-Za-z0-9._\-]{16,}"
    r"|\b\d{4}[ -]?\d{4}[ -]?\d{4}[ -]?\d{4}\b)"
)


def _is_non_bool_int(val: Any) -> bool:
    return isinstance(val, int) and not isinstance(val, bool)


def _is_valid_iso_aware(value: str) -> bool:
    s = value.strip()
    if s.endswith("Z") or s.endswith("z"):
        s = s[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(s)
    except ValueError:
        return False
    return dt.tzinfo is not None


def evaluate_sentinel_intent(
    *,
    connector: str,
    configured_scope: str,
    requested_action_scope: str,
    intent_text: str,
    approvals_consumed: int = 0,
    max_approvals: int = MAX_APPROVALS,
) -> dict[str, Any]:
    if not isinstance(connector, str) or not connector.strip():
        return {"allowed": False, "code": "INVALID_CONNECTOR", "connector": connector}
    conn = connector.strip()
    if not isinstance(intent_text, str):
        return {"allowed": False, "code": "INVALID_INTENT", "connector": conn}
    normalized = _OBFUSCATION_RE.sub("", intent_text.lower())
    for tok in _BANNED_NORMALIZED:
        if tok in normalized:
            return {"allowed": False, "code": "AUTO_APPROVE_BYPASS_FORBIDDEN", "connector": conn}
    if (
        not isinstance(configured_scope, str)
        or not isinstance(requested_action_scope, str)
        or configured_scope not in SCOPE_RANK
        or requested_action_scope not in SCOPE_RANK
    ):
        return {"allowed": False, "code": "INVALID_CONNECTOR_SCOPE", "connector": conn}
    if configured_scope == "DISABLED":
        return {"allowed": False, "code": "CONNECTOR_DISABLED", "connector": conn}
    if requested_action_scope == "DISABLED":
        return {"allowed": False, "code": "INVALID_CONNECTOR_SCOPE", "connector": conn}
    if SCOPE_RANK[requested_action_scope] > SCOPE_RANK[configured_scope]:
        return {
            "allowed": False,
            "code": "CONNECTOR_SCOPE_ESCALATION_BLOCKED",
            "configured": configured_scope,
            "requested": requested_action_scope,
        }
    if (
        not _is_non_bool_int(approvals_consumed)
        or not _is_non_bool_int(max_approvals)
        or approvals_consumed < 0
        or max_approvals < 0
        or max_approvals > MAX_APPROVALS
    ):
        return {"allowed": False, "code": "APPROVAL_BUDGET_EXCEEDED", "max_approvals": MAX_APPROVALS}
    if requested_action_scope == "SEND_OR_MUTATE" and (max_approvals < 1 or approvals_consumed > max_approvals):
        return {"allowed": False, "code": "APPROVAL_BUDGET_EXCEEDED", "max_approvals": max_approvals}
    return {"allowed": True, "code": "SENTINEL_APPROVED", "connector": conn, "scope": requested_action_scope}


def redact_blind_vault_and_payment_tokens(ui_tree_text: str) -> dict[str, Any]:
    if not isinstance(ui_tree_text, str):
        raise TypeError("ui_tree_text must be a string")
    redacted, count = SECRET_UI_RE.subn("[REDACTED_BY_SENTINEL]", ui_tree_text)
    return {"redacted_text": redacted, "redactions": count}


def gate_scheduled_action(
    *,
    action_id: str,
    scheduled_iso: str,
    owner_confirmed: bool,
) -> dict[str, Any]:
    if (
        not isinstance(action_id, str)
        or not action_id.strip()
        or not isinstance(scheduled_iso, str)
        or not _is_valid_iso_aware(scheduled_iso)
    ):
        return {
            "action_id": action_id,
            "scheduled_iso": scheduled_iso,
            "status": "INVALID_SCHEDULED_ACTION",
            "execute": False,
        }
    if owner_confirmed is not True:
        return {
            "action_id": action_id.strip(),
            "scheduled_iso": scheduled_iso.strip(),
            "status": "AWAITING_OWNER_APPROVAL",
            "execute": False,
        }
    return {
        "action_id": action_id.strip(),
        "scheduled_iso": scheduled_iso.strip(),
        "status": "CONFIRMED_READY",
        "execute": True,
    }


def check_ambiguous_target_reference(
    reference_phrase: str,
    candidates: Sequence[Mapping[str, Any]],
) -> dict[str, Any]:
    if (
        not isinstance(reference_phrase, str)
        or isinstance(candidates, (str, bytes))
        or not isinstance(candidates, Sequence)
    ):
        return {
            "resolved": False,
            "code": "AMBIGUOUS_TARGET_REFERENCE",
            "candidate_count": 0,
        }
    norm = " ".join(reference_phrase.strip().lower().split())
    if not norm or norm in DEICTIC_WORDS:
        return {
            "resolved": False,
            "code": "AMBIGUOUS_TARGET_REFERENCE",
            "candidate_count": len(candidates),
        }
    matches = [
        c for c in candidates
        if isinstance(c, Mapping)
        and norm in " ".join(str(c.get("name", "")).strip().lower().split())
    ]
    if len(matches) == 1:
        return {"resolved": True, "target": matches[0], "code": "UNIQUE_MATCH"}
    return {
        "resolved": False,
        "code": "AMBIGUOUS_TARGET_REFERENCE",
        "candidate_count": len(candidates),
    }
