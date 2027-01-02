# SPDX-License-Identifier: MIT
"""Low-bandwidth BlurHash Fleet Thumbnail codec, HiDPI VirtualDisplay/SoM DPR guard & ADR-005 front-loaded approval microcopy validator."""

from __future__ import annotations

import re
from typing import Any

from core._ctl3_hardening import (
    scrub_jwts_with_placeholder,
    strict_float,
    strict_int,
    strip_cf_and_bidi,
)

MAX_APPROVALS = 1
_BASE83_ALPHABET = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz#$%*+,-.:;=?@[]^_{|}~"
BASE83 = frozenset(_BASE83_ALPHABET)
B83_MAP = {c: i for i, c in enumerate(_BASE83_ALPHABET)}
_MAX_BLURHASH_LEN = 4 + 2 * 9 * 9  # 166 chars for max 9x9 DCT grid

BANNED_APPROVAL_PREFIXES = ("are you sure", "please confirm that", "welcome to", "would you like to")
VAGUE_BUTTONS = frozenset({"ok", "yes", "submit", "continue", "confirm", "click here"})
PII_TOKEN_RE = re.compile(
    r"([A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}"
    r"|\bgh[pousr]_[A-Za-z0-9]{20,255}\b"
    r"|\bgithub_pat_[A-Za-z0-9_]{20,255}\b"
    r"|\bAIza[0-9A-Za-z_-]{35}\b"
    r"|\beyJ[A-Za-z0-9_-]{8,512}\.[A-Za-z0-9_-]{8,512}\.[A-Za-z0-9_-]{8,512}\b"
    r"|\bBearer\s+\S+)",
    re.IGNORECASE,
)


def verify_fleet_thumbnail_blurhash(blurhash_str: str, aspect_w: int, aspect_h: int) -> dict[str, Any]:
    """Verify Base83 BlurHash structure and CLS-locked positive integer aspect ratio."""
    if (
        not isinstance(blurhash_str, str)
        or len(blurhash_str) < 6
        or len(blurhash_str) > _MAX_BLURHASH_LEN
        or any(ch not in BASE83 for ch in blurhash_str)
    ):
        return {"ok": False, "reason": "invalid_base83"}

    try:
        aw = strict_int(aspect_w, name="aspect_w")
        ah = strict_int(aspect_h, name="aspect_h")
    except ValueError:
        return {"ok": False, "reason": "dimension_or_length_mismatch"}

    flag = B83_MAP[blurhash_str[0]]
    if flag > 80:
        return {"ok": False, "reason": "dimension_or_length_mismatch"}
    nx, ny = (flag % 9) + 1, (flag // 9) + 1
    expected = 4 + 2 * nx * ny
    if len(blurhash_str) != expected or aw <= 0 or ah <= 0:
        return {"ok": False, "reason": "dimension_or_length_mismatch"}
    return {
        "ok": True,
        "nx": nx,
        "ny": ny,
        "wire_bytes": len(blurhash_str),
        "cls_locked_aspect": f"{aw}/{ah}",
    }


def verify_hidpi_som_capture(
    logical_w: int,
    logical_h: int,
    capture_px_w: int,
    capture_px_h: int,
    backing_dpr: float,
) -> dict[str, Any]:
    """Reject blurry downscaled VirtualDisplay/Set-of-Marks captures below min(2.0, backing_dpr)."""
    try:
        lw = strict_int(logical_w, name="logical_w", min_value=1)
        lh = strict_int(logical_h, name="logical_h", min_value=1)
        cw = strict_int(capture_px_w, name="capture_px_w", min_value=0)
        ch = strict_int(capture_px_h, name="capture_px_h", min_value=0)
        dpr = strict_float(backing_dpr, name="backing_dpr", min_value=1e-6, max_value=16.0)
    except ValueError as exc:
        raise ValueError("Invalid display metrics") from exc

    target_factor = min(2.0, dpr)
    crisp = (cw >= lw * target_factor) and (ch >= lh * target_factor)
    return {
        "ok": crisp,
        "effective_scale_x": round(cw / lw, 3),
        "effective_scale_y": round(ch / lh, 3),
        "required_min_scale": target_factor,
    }


def audit_single_approval_card_microcopy(
    *,
    title: str,
    primary_cta: str,
    cancel_cta: str,
    error_remedy: str,
    approval_budget: int = MAX_APPROVALS,
    hit_target_dp: int = 48,
    play_icon_nudge_dp: float = 2.0,
) -> dict[str, Any]:
    """Validate ADR-005 MAX_APPROVALS=1 single-approval card microcopy, Fitts 48dp target, and optical nudge."""
    issues: list[str] = []

    try:
        budget = strict_int(approval_budget, name="approval_budget")
        if budget != MAX_APPROVALS:
            issues.append("APPROVAL_BUDGET_VIOLATION")
    except ValueError:
        issues.append("APPROVAL_BUDGET_VIOLATION")

    for field_name, val in (
        ("title", title),
        ("primary_cta", primary_cta),
        ("cancel_cta", cancel_cta),
        ("error_remedy", error_remedy),
    ):
        if not isinstance(val, str):
            issues.append(f"INVALID_TEXT_FIELD:{field_name}")

    if any(item.startswith("INVALID_TEXT_FIELD:") for item in issues):
        return {"ok": False, "issues": issues, "max_approvals": MAX_APPROVALS}

    t_clean, t_bidi, t_cf = strip_cf_and_bidi(title)
    p_clean, p_bidi, p_cf = strip_cf_and_bidi(primary_cta)
    c_clean, c_bidi, c_cf = strip_cf_and_bidi(cancel_cta)
    e_clean, e_bidi, e_cf = strip_cf_and_bidi(error_remedy)

    if (t_bidi + p_bidi + c_bidi + e_bidi + t_cf + p_cf + c_cf + e_cf) > 0:
        issues.append("BIDI_OR_CONTROL_IN_CARD_COPY")

    combined_copy = f"{t_clean} {p_clean} {c_clean} {e_clean}"
    if PII_TOKEN_RE.search(combined_copy) or scrub_jwts_with_placeholder(combined_copy) != combined_copy:
        issues.append("PII_OR_SECRET_IN_CARD_COPY")

    t_stripped = t_clean.strip()
    if not t_stripped or any(t_stripped.lower().startswith(p) for p in BANNED_APPROVAL_PREFIXES):
        issues.append("UN_FRONT_LOADED_TITLE")

    p_stripped = p_clean.strip()
    if p_stripped.lower() in VAGUE_BUTTONS or len(p_stripped.split()) < 2:
        issues.append("NON_VERB_OBJECT_PRIMARY_CTA")

    if not c_clean.strip() or len(e_clean.strip().split()) < 4:
        issues.append("MISSING_CANCEL_OR_REMEDY_MICROCOPY")

    try:
        hit_dp = strict_int(hit_target_dp, name="hit_target_dp")
        if hit_dp < 48:
            issues.append("FITTS_ANDROID_48DP_VIOLATION")
    except ValueError:
        issues.append("FITTS_ANDROID_48DP_VIOLATION")

    try:
        nudge = strict_float(play_icon_nudge_dp, name="play_icon_nudge_dp")
        if not (1.5 <= nudge <= 4.5):
            issues.append("OPTICAL_CENTER_ICON_OFFSET_OUT_OF_RANGE")
    except ValueError:
        issues.append("OPTICAL_CENTER_ICON_OFFSET_OUT_OF_RANGE")

    return {"ok": not issues, "issues": issues, "max_approvals": MAX_APPROVALS}
