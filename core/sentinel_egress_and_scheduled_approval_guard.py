#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""System-isolated Sentinel outbound intent verifier, per-connector scope guard,
auto-approve bypass blocker, scheduled approval hold, and ambiguous-reference gate.
Enforces MAX_APPROVALS = 1 invariant for Chaos Control v4.0.3 (versionCode=38).
"""
from __future__ import annotations

from collections.abc import Mapping, Sequence
import copy
from datetime import datetime
import re
from typing import Any
import unicodedata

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
_HOMOGLYPH_MAP: dict[int, str] = str.maketrans({
    "\u0430": "a", "\u0435": "e", "\u043e": "o", "\u0440": "p",
    "\u0441": "c", "\u0445": "x", "\u0443": "y", "\u0455": "s",
    "\u0456": "i", "\u04bb": "h", "\u043c": "m", "\u0442": "t",
    "\u03b1": "a", "\u03bf": "o", "\u03c1": "p", "\u03b5": "e",
    "\u03bc": "m", "\u03c4": "t",
})
_NON_ALNUM_RE: re.Pattern[str] = re.compile(r"[^a-z0-9]+")
_PHRASE_TOKEN_RE: re.Pattern[str] = re.compile(r"[a-z0-9]+(?:[.\-_/:][a-z0-9]+)*", re.ASCII)
_CONNECTOR_RE: re.Pattern[str] = re.compile(r"[A-Za-z0-9._\-:/]+")
_INVISIBLE_FILLERS: frozenset[str] = frozenset({"\u3164", "\u115f", "\u1160", "\uffa0", "\u2800"})
_ISO_AWARE_RE: re.Pattern[str] = re.compile(
    r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:[Zz]|[+-]\d{2}:\d{2})",
    re.ASCII,
)


def _strip_invisible(text: str, *, lowercase: bool = False) -> str:
    nfkd = unicodedata.normalize("NFKD", text)
    if lowercase:
        nfkd = nfkd.lower()
    return "".join(
        ch for ch in nfkd
        if ch not in _INVISIBLE_FILLERS and unicodedata.category(ch) not in ("Cf", "Mn")
    )


def _normalize_compact(text: str) -> str:
    return _NON_ALNUM_RE.sub("", _strip_invisible(text, lowercase=True).translate(_HOMOGLYPH_MAP))


def _normalize_phrase(text: str) -> str:
    cleaned = _strip_invisible(text, lowercase=True).translate(_HOMOGLYPH_MAP)
    return " ".join(_PHRASE_TOKEN_RE.findall(cleaned))


def _strip_invisible_with_map(text: str) -> tuple[str, list[int]]:
    chars: list[str] = []
    orig_indices: list[int] = []
    for idx, ch in enumerate(text):
        for norm_ch in unicodedata.normalize("NFKD", ch):
            if norm_ch not in _INVISIBLE_FILLERS and unicodedata.category(norm_ch) not in ("Cf", "Mn"):
                chars.append(norm_ch)
                orig_indices.append(idx)
    return "".join(chars), orig_indices


_BANNED_NORMALIZED: tuple[str, ...] = tuple(_normalize_compact(t) for t in BANNED_AUTO_APPROVE_TOKENS)

DEICTIC_WORDS: frozenset[str] = frozenset({
    "it",
    "that",
    "this",
    "those",
    "them",
    "these",
    "other",
    "other one",
    "the other",
    "another",
    "another one",
    "that one",
    "this one",
    "the one",
    "same one",
    "the same one",
    "the other one",
    "him",
    "her",
})
_DEICTIC_COMPACT: frozenset[str] = frozenset(_NON_ALNUM_RE.sub("", w) for w in DEICTIC_WORDS)
_PAN_SEP = r"[\s\u00a0\-\u2010-\u2015\uff0d]+"
SECRET_UI_RE: re.Pattern[str] = re.compile(
    r"(?:(?<![A-Za-z0-9])gh[pousr]_[A-Za-z0-9]{20,}"
    r"|github_pat_[A-Za-z0-9_]{20,}"
    r"|(?<![A-Za-z0-9])(?i:sk[\-_\u2010-\u2015\uff0d](?:(?:live|test|proj|ant)[\-_\u2010-\u2015\uff0d])?)[A-Za-z0-9_\-+/=]{16,}"
    r"|AIza[0-9A-Za-z_\-]{35,}"
    r"|(?<![A-Za-z0-9])(?i:bearer|basic)\s+[A-Za-z0-9._\-+/=~]{16,}"
    rf"|(?<!\d)\d{{4}}(?:{_PAN_SEP}\d{{4}}){{3}}(?:{_PAN_SEP}\d{{1,3}})?(?!\d)"
    rf"|(?<!\d)\d{{4}}(?:{_PAN_SEP}\d{{4}}){{2}}{_PAN_SEP}\d{{1,3}}(?!\d)"
    rf"|(?<!\d)\d{{4}}{_PAN_SEP}\d{{6}}{_PAN_SEP}\d{{4,5}}(?!\d)"
    r"|(?<!\d)\d{13,19}(?!\d))"
)


def _is_strict_int(val: Any) -> bool:
    return type(val) is int


def _is_valid_iso_aware(value: str) -> bool:
    if not value.isascii():
        return False
    s = value.strip(" \t\r\n")
    if not _ISO_AWARE_RE.fullmatch(s):
        return False
    if s.endswith(("Z", "z")):
        s = s[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(s)
    except ValueError:
        return False
    return dt.utcoffset() is not None


def evaluate_sentinel_intent(
    *,
    connector: str,
    configured_scope: str,
    requested_action_scope: str,
    intent_text: str,
    approvals_consumed: int = 0,
    max_approvals: int = MAX_APPROVALS,
) -> dict[str, Any]:
    """Evaluate a connector intent under MAX_APPROVALS=1 (mid/post-run approvals forbidden).

    `approvals_consumed` counts total approvals including the current upfront approval.
    """
    if not isinstance(connector, str) or not connector.strip():
        return {"allowed": False, "code": "INVALID_CONNECTOR", "connector": None}
    conn = connector.strip()
    if not conn.isascii() or not _CONNECTOR_RE.fullmatch(conn):
        return {"allowed": False, "code": "INVALID_CONNECTOR", "connector": None}
    if any(tok in _normalize_compact(conn) for tok in _BANNED_NORMALIZED):
        return {"allowed": False, "code": "AUTO_APPROVE_BYPASS_FORBIDDEN", "connector": conn}
    if not isinstance(intent_text, str) or not _strip_invisible(intent_text, lowercase=True).strip():
        return {"allowed": False, "code": "INVALID_INTENT", "connector": conn}
    normalized = _normalize_compact(intent_text)
    if any(tok in normalized for tok in _BANNED_NORMALIZED):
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
        not _is_strict_int(approvals_consumed)
        or not _is_strict_int(max_approvals)
        or approvals_consumed < 0
        or max_approvals < 0
        or max_approvals > MAX_APPROVALS
        or approvals_consumed > max_approvals
    ):
        return {"allowed": False, "code": "APPROVAL_BUDGET_EXCEEDED", "max_approvals": MAX_APPROVALS}
    if requested_action_scope == "SEND_OR_MUTATE" and max_approvals < 1:
        return {"allowed": False, "code": "APPROVAL_BUDGET_EXCEEDED", "max_approvals": max_approvals}
    return {
        "allowed": True,
        "code": "SENTINEL_APPROVED",
        "connector": conn,
        "scope": requested_action_scope,
        "approvals_remaining": max_approvals - approvals_consumed,
        "mid_run_approvals_allowed": MID_RUN_APPROVALS_ALLOWED,
        "post_run_approvals_allowed": POST_RUN_APPROVALS_ALLOWED,
    }


def redact_blind_vault_and_payment_tokens(ui_tree_text: str) -> dict[str, Any]:
    if not isinstance(ui_tree_text, str):
        raise TypeError("ui_tree_text must be a string")
    cleaned, orig_indices = _strip_invisible_with_map(ui_tree_text)
    spans: list[tuple[int, int]] = []
    count = 0
    n_orig = len(ui_tree_text)
    for match in SECRET_UI_RE.finditer(cleaned):
        count += 1
        start = orig_indices[match.start()]
        end = orig_indices[match.end() - 1] + 1
        while end < n_orig and unicodedata.category(ui_tree_text[end]) == "Mn":
            end += 1
        if spans and start < spans[-1][1]:
            spans[-1] = (spans[-1][0], max(spans[-1][1], end))
        else:
            spans.append((start, end))
    if not spans:
        return {"redacted_text": ui_tree_text, "redactions": 0}
    out_parts: list[str] = []
    cursor = 0
    for start, end in spans:
        out_parts.append(ui_tree_text[cursor:start])
        out_parts.append("[REDACTED_BY_SENTINEL]")
        cursor = end
    out_parts.append(ui_tree_text[cursor:])
    return {"redacted_text": "".join(out_parts), "redactions": count}


def gate_scheduled_action(
    *,
    action_id: str,
    scheduled_iso: str,
    owner_confirmed: bool,
) -> dict[str, Any]:
    raw_id = action_id.strip() if isinstance(action_id, str) else ""
    has_hidden = any(
        ch in _INVISIBLE_FILLERS or unicodedata.category(ch) in ("Cf", "Cc")
        for ch in raw_id
    )
    valid_id = bool(raw_id) and not has_hidden and bool(_strip_invisible(raw_id).strip())
    if (
        not valid_id
        or not isinstance(scheduled_iso, str)
        or not _is_valid_iso_aware(scheduled_iso)
    ):
        return {
            "action_id": raw_id if valid_id else None,
            "scheduled_iso": None,
            "status": "INVALID_SCHEDULED_ACTION",
            "execute": False,
        }
    if owner_confirmed is not True:
        return {
            "action_id": action_id.strip(),
            "scheduled_iso": scheduled_iso.strip(" \t\r\n"),
            "status": "AWAITING_OWNER_APPROVAL",
            "execute": False,
        }
    return {
        "action_id": action_id.strip(),
        "scheduled_iso": scheduled_iso.strip(" \t\r\n"),
        "status": "CONFIRMED_READY",
        "execute": True,
    }


def check_ambiguous_target_reference(
    reference_phrase: str,
    candidates: Sequence[Mapping[str, Any]],
) -> dict[str, Any]:
    if (
        not isinstance(reference_phrase, str)
        or isinstance(candidates, (str, bytes, bytearray, memoryview))
        or not isinstance(candidates, Sequence)
    ):
        return {
            "resolved": False,
            "code": "AMBIGUOUS_TARGET_REFERENCE",
            "candidate_count": 0,
        }
    norm = _normalize_phrase(reference_phrase)
    if not norm or norm in DEICTIC_WORDS or _NON_ALNUM_RE.sub("", norm) in _DEICTIC_COMPACT:
        return {
            "resolved": False,
            "code": "AMBIGUOUS_TARGET_REFERENCE",
            "candidate_count": len(candidates),
        }
    pattern = re.compile(rf"(?<![a-z0-9.\-_/:]){re.escape(norm)}(?![a-z0-9.\-_/:])")
    matches: list[Mapping[str, Any]] = []
    for cand in candidates:
        if not isinstance(cand, Mapping) or not isinstance(cand.get("name"), str):
            return {
                "resolved": False,
                "code": "AMBIGUOUS_TARGET_REFERENCE",
                "candidate_count": len(candidates),
            }
        cname = _normalize_phrase(cand["name"])
        if cname and pattern.search(cname):
            matches.append(cand)
    if len(matches) == 1:
        return {"resolved": True, "target": copy.deepcopy(dict(matches[0])), "code": "UNIQUE_MATCH"}
    return {
        "resolved": False,
        "code": "AMBIGUOUS_TARGET_REFERENCE",
        "candidate_count": len(candidates),
    }
