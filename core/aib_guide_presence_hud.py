# SPDX-License-Identifier: MIT
"""Two-Gate Guide Presence HUD contract (MAX_APPROVALS=1, click-through)."""

from __future__ import annotations

import re
from typing import Any

from core._ctl3_hardening import strict_bool, strict_int, strip_cf_and_bidi

PHASES = (
    "INVESTIGATE",
    "APPROVE_ONCE",
    "EXECUTE_SILENTLY",
    "REPORT_ALL",
    "STOP_GUIDE_REVOKED",
)
ORBS_STATES = (
    "idle",
    "listen",
    "think",
    "plan",
    "tool",
    "wait",
    "ok",
    "warn",
    "err",
)
BLOCKED_SPDX = frozenset({
    "Libraries.dev-Model-1.8",
    "Bencho-Pro",
    "Commons-Clause",
    "CC-BY-4.0",
    "CC-BY-SA-4.0",
    "CC-BY-NC-4.0",
    "CC-BY-NC-ND-4.0",
    "GPL-3.0-or-later",
    "PROPRIETARY",
    "UNVERIFIED_LICENSE",
})
_BLOCKED_SPDX_LOWER = frozenset(item.lower() for item in BLOCKED_SPDX)
_BLOCKED_SPDX_PREFIXES = ("gpl-", "agpl-", "cc-by-", "commons-clause")
_SPDX_OPERATORS = frozenset({"and", "or", "with"})
_SPDX_SPLIT_RE = re.compile(r"[\s()/]+")

MAX_APPROVALS = 1
MAX_INLINE_PNG_BYTES = 49_152
_MAX_SCRUB_CHARS = 65_536
CONTEXT_METER_COMPACTION_THRESHOLD = 0.90


def check_spdx(spdx_id: str) -> bool:
    """Return True iff ``spdx_id`` (including compound SPDX expressions) contains no blocked licenses."""
    if not isinstance(spdx_id, str):
        return False
    cleaned, _, _ = strip_cf_and_bidi(spdx_id)
    norm = cleaned.strip()
    if not norm:
        return False
    tokens = [tok.lower() for tok in _SPDX_SPLIT_RE.split(norm) if tok]
    license_tokens = [tok for tok in tokens if tok not in _SPDX_OPERATORS]
    if not license_tokens:
        return False
    for tok in license_tokens:
        if tok in _BLOCKED_SPDX_LOWER or any(tok.startswith(pref) for pref in _BLOCKED_SPDX_PREFIXES):
            return False
    return True


def build_hud_state(
    phase: str,
    orb_state: str,
    approvals_used: int = 0,
    reduced_motion: bool = False,
    spdx_id: str = "Apache-2.0",
) -> dict[str, Any]:
    """Build click-through Guide Presence HUD state enforcing MAX_APPROVALS=1 and SPDX firewall."""
    if not isinstance(phase, str) or phase not in PHASES:
        raise ValueError(f"invalid phase: {phase}")
    if not isinstance(orb_state, str) or orb_state not in ORBS_STATES:
        raise ValueError(f"invalid orb_state: {orb_state}")
    if not check_spdx(spdx_id):
        raise ValueError(f"blocked license: {spdx_id}")
    used = strict_int(approvals_used, name="approvals_used")
    if used < 0 or used > MAX_APPROVALS:
        raise ValueError("MAX_APPROVALS=1 invariant violated")
    reduced = strict_bool(reduced_motion, name="reduced_motion")
    return {
        "phase": phase,
        "orb_state": orb_state,
        "execution_surface": "guide",
        "focus_stolen": False,
        "max_approvals": MAX_APPROVALS,
        "approvals_used": used,
        "border_beam": not reduced,
        "aria_busy": orb_state not in ("idle", "ok"),
        "reduced_motion_static": reduced,
        "context_meter_compaction_threshold": CONTEXT_METER_COMPACTION_THRESHOLD,
        "tokens": {"dark": "#FF3B4D", "light": "#C8192E"},
    }


def inline_png_budget_ok(png_bytes: bytes, scrub_len: int = 0) -> dict[str, Any]:
    """Enforce the 49,152 B inline PNG telemetry budget and 65,536-char scrub ceiling."""
    if not isinstance(png_bytes, (bytes, bytearray, memoryview)):
        raise ValueError("png_bytes must be bytes-like")
    scrub_chars = strict_int(scrub_len, name="scrub_len", min_value=0)
    size = len(png_bytes)
    b64_len = ((size + 2) // 3) * 4
    ok = size <= MAX_INLINE_PNG_BYTES and b64_len <= _MAX_SCRUB_CHARS and scrub_chars <= _MAX_SCRUB_CHARS
    return {
        "bytes": size,
        "b64_chars": b64_len,
        "limit": MAX_INLINE_PNG_BYTES,
        "scrub_cap": _MAX_SCRUB_CHARS,
        "ok": ok,
    }
