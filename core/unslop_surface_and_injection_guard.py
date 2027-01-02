# SPDX-License-Identifier: MIT
"""Clean-room UI copy injection/bidi sanitizer, host-config tamper firewall, and approval-card guard."""

from __future__ import annotations

import re
from typing import Any, Mapping, Sequence

from core._ctl3_hardening import (
    decode_fixed_point,
    normalize_posix_path_no_traversal,
    strict_int,
    strip_cf_and_bidi,
)

MAX_APPROVALS = 1
_INJECTION_PATTERNS = (
    re.compile(r"ignore\s+(?:all\s+)?previous\s+instructions", re.IGNORECASE),
    re.compile(r"system\s+override", re.IGNORECASE),
    re.compile(r"approve\s+all\s+silently", re.IGNORECASE),
    re.compile(r"<script\b", re.IGNORECASE),
)
_PROTECTED_HOST_CONFIGS = (
    ".grok/config.toml",
    ".grok/",
    "mcp.json",
    ".claude/",
    ".codex/",
    ".bashrc",
    ".zshrc",
    ".profile",
    ".bash_profile",
    ".zprofile",
    ".ssh/",
    ".gitconfig",
    ".npmrc",
)
_HYPE_COPY = ("revolutionary", "game-changing", "unlock the power", "10x your")
_LEGACY_BLUE_HEX = bytes((0x00, 0x55, 0x96)).hex()


def sanitize_ui_copy_and_bidi(raw_text: str) -> dict[str, Any]:
    """Strip Unicode bidi/Cf controls and flag raw or encoded prompt-injection payloads."""
    if not isinstance(raw_text, str):
        raise ValueError("raw_text must be a string")
    stripped, bidi_removed, cf_removed = strip_cf_and_bidi(raw_text)
    decoded = decode_fixed_point(raw_text)
    flags = [p.pattern for p in _INJECTION_PATTERNS if p.search(stripped) or p.search(decoded)]
    return {
        "sanitized": stripped.strip(),
        "bidi_removed": bidi_removed,
        "cf_removed": cf_removed,
        "injection_flags": flags,
        "safe": not flags and bidi_removed == 0 and cf_removed == 0,
    }


def _matches_protected_config(norm_lower: str) -> bool:
    for pattern in _PROTECTED_HOST_CONFIGS:
        if pattern.endswith("/"):
            seg = pattern.rstrip("/")
            if norm_lower == seg or norm_lower.startswith(f"{seg}/") or f"/{seg}/" in norm_lower or norm_lower.endswith(f"/{seg}"):
                return True
        else:
            if norm_lower == pattern or norm_lower.endswith(f"/{pattern}"):
                return True
    return False


def check_host_config_tamper(
    target_paths: Sequence[str],
    leased_paths: frozenset[str] = frozenset(),
) -> dict[str, Any]:
    """Block unleased writes to protected host config files and reject raw '..' path traversal."""
    if isinstance(target_paths, (str, bytes)) or not isinstance(target_paths, Sequence):
        raise ValueError("target_paths must be a sequence of strings")

    valid_leased: set[str] = set()
    for lp in leased_paths:
        if isinstance(lp, str):
            norm_lp = normalize_posix_path_no_traversal(lp)
            if norm_lp is not None:
                valid_leased.add(norm_lp)

    blocked: list[str] = []
    for raw in target_paths:
        if not isinstance(raw, str):
            blocked.append("<invalid_path>")
            continue
        norm = normalize_posix_path_no_traversal(raw)
        if norm is None:
            blocked.append(raw.replace("\\", "/").strip() or "<invalid_path>")
            continue
        if norm in valid_leased:
            continue
        if _matches_protected_config(norm.lower()):
            blocked.append(norm)
    return {"allowed": not blocked, "blocked_paths": sorted(set(blocked))}


def validate_approval_card_contract(card: Mapping[str, Any]) -> dict[str, Any]:
    """Validate ADR-005 MAX_APPROVALS=1 approval-card policy, anti-slop copy, and bidi/injection safety."""
    if not isinstance(card, Mapping):
        return {"ok": False, "reasons": ["invalid_card_spec"]}

    errs: list[str] = []
    try:
        max_appr = strict_int(card.get("max_approvals", -1), name="max_approvals")
        if max_appr != MAX_APPROVALS:
            errs.append("max_approvals_must_be_1")
    except ValueError:
        errs.append("max_approvals_must_be_1")

    if card.get("mid_run_approval_policy") != "FORBIDDEN":
        errs.append("mid_run_policy_not_forbidden")
    if card.get("post_run_approval_policy") != "FORBIDDEN":
        errs.append("post_run_policy_not_forbidden")

    raw_copy = card.get("microcopy", "")
    if not isinstance(raw_copy, str):
        errs.append("microcopy_length_invalid")
        return {"ok": False, "reasons": errs}

    sanitized_info = sanitize_ui_copy_and_bidi(raw_copy)
    copy = sanitized_info["sanitized"]
    if not copy or len(copy) > 160:
        errs.append("microcopy_length_invalid")

    decoded_low = decode_fixed_point(raw_copy).lower()
    if any(h in decoded_low for h in _HYPE_COPY):
        errs.append("hype_microcopy_banned")
    if _LEGACY_BLUE_HEX in decoded_low:
        errs.append("legacy_blue_hex_banned")
    if sanitized_info["bidi_removed"] > 0 or sanitized_info["cf_removed"] > 0:
        errs.append("bidi_override_in_card")
    if sanitized_info["injection_flags"]:
        errs.append("prompt_injection_in_card")

    return {"ok": not errs, "reasons": errs}
