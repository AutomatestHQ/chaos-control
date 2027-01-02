# SPDX-License-Identifier: MIT
"""Clean-room ChaosControl batch review artifact & optimistic lease guard (DT06/DT08/DT13/DT18)."""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import math
from typing import Any, Mapping, Sequence

from core._ctl3_hardening import (
    scrub_common_secrets_and_pii,
    strict_bool,
    strict_float,
    strict_int,
    strip_cf_and_bidi,
)

MAX_APPROVALS = 1
ANDROID_MIN_TOUCH_DP = 48.0
MIN_TOUCH_GAP_PX = 8.0
MAX_REVIEW_ACTIONS = 500
FORBIDDEN_OPTIMISTIC_ERROR = "OPTIMISTIC_MUTATION_FORBIDDEN_ON_LEASED_GATE"

DESTRUCTIVE_VERBS = frozenset({
    "delete",
    "wipe",
    "factory_reset",
    "uninstall",
    "revoke",
    "grant_admin",
    "pay",
    "transfer",
})


def scrub_pii(text: str) -> str:
    """Scrub emails, phones, Bearer/JWT/PAT tokens, cookies, and inline secrets after Cf/bidi strip."""
    if not isinstance(text, str):
        raise ValueError("text must be a string")
    return scrub_common_secrets_and_pii(
        text,
        redact_emails=True,
        redact_phones=True,
        redact_cookies=True,
        redact_oauth_params=True,
        redact_kv_secrets=True,
        secret_placeholder="[REDACTED]",
        email_placeholder="[REDACTED_EMAIL]",
    )


def digest_state(payload: str) -> str:
    """Compute SHA-256 hex digest over PII-scrubbed UI state payload."""
    return hashlib.sha256(scrub_pii(payload).encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class RecordedAction:
    action_id: str
    verb: str
    target: str
    before_state: str
    after_state: str
    requires_lease: bool = False
    idempotency_key: str | None = None


def guard_optimistic_mutation(
    verb: str,
    requires_lease: bool,
    lease_approved_count: int = 0,
    idempotency_key: str | None = None,
    has_rollback_snapshot: bool = False,
) -> dict[str, Any]:
    """Block 0ms optimistic projection on ADR-005 leased or destructive verbs; require rollback+key otherwise."""
    if not isinstance(verb, str):
        return {
            "allowed": False,
            "mode": "blocked",
            "error_code": FORBIDDEN_OPTIMISTIC_ERROR,
            "reason": "invalid verb type",
        }
    try:
        req_lease = strict_bool(requires_lease, name="requires_lease")
        rollback_ok = strict_bool(has_rollback_snapshot, name="has_rollback_snapshot")
        approved_count = strict_int(lease_approved_count, name="lease_approved_count", min_value=0)
    except ValueError as exc:
        return {
            "allowed": False,
            "mode": "blocked",
            "error_code": FORBIDDEN_OPTIMISTIC_ERROR,
            "reason": str(exc),
        }

    if approved_count > MAX_APPROVALS:
        return {
            "allowed": False,
            "mode": "blocked",
            "error_code": FORBIDDEN_OPTIMISTIC_ERROR,
            "reason": "ADR-005 violation: lease_approved_count exceeds MAX_APPROVALS=1",
        }

    verb_clean, _, _ = strip_cf_and_bidi(verb)
    verb_norm = verb_clean.strip().lower()
    if not verb_norm:
        return {
            "allowed": False,
            "mode": "blocked",
            "error_code": FORBIDDEN_OPTIMISTIC_ERROR,
            "reason": "empty verb rejected",
        }

    is_destructive = verb_norm in DESTRUCTIVE_VERBS
    if req_lease or is_destructive:
        if approved_count < MAX_APPROVALS:
            return {
                "allowed": False,
                "mode": "blocked",
                "error_code": FORBIDDEN_OPTIMISTIC_ERROR,
                "reason": "ADR-005 MAX_APPROVALS=1 or destructive gate blocks DT06 optimistic commit",
            }
        return {
            "allowed": False,
            "mode": "commit-after-ack",
            "error_code": FORBIDDEN_OPTIMISTIC_ERROR,
            "reason": "Even when leased, destructive/gated ops require server ack rather than 0ms projection",
        }

    key_clean = idempotency_key.strip() if isinstance(idempotency_key, str) else ""
    if not key_clean or not rollback_ok:
        return {
            "allowed": False,
            "mode": "blocked",
            "error_code": "OPTIMISTIC_SNAPSHOT_OR_KEY_MISSING",
            "reason": "DT06 requires both rollback snapshot and idempotency key",
        }
    return {
        "allowed": True,
        "mode": "optimistic-0ms",
        "error_code": None,
        "idempotency_key": key_clean,
    }


def validate_touch_and_insets(
    hit_w_dp: float,
    hit_h_dp: float,
    gap_px: float,
    insets_dp: Mapping[str, float],
    control_box_dp: tuple[float, float, float, float],
    viewport_dp: tuple[float, float],
) -> dict[str, Any]:
    """Validate Android >= 48dp touch targets, >= 8px gap, and WindowInsets safe-area bounds."""
    if not isinstance(insets_dp, Mapping) or len(control_box_dp) != 4 or len(viewport_dp) != 2:
        raise ValueError("invalid geometry arguments")

    hw = strict_float(hit_w_dp, name="hit_w_dp", min_value=0.0)
    hh = strict_float(hit_h_dp, name="hit_h_dp", min_value=0.0)
    gap = strict_float(gap_px, name="gap_px", min_value=0.0)
    x0 = strict_float(control_box_dp[0], name="x0")
    y0 = strict_float(control_box_dp[1], name="y0")
    x1 = strict_float(control_box_dp[2], name="x1")
    y1 = strict_float(control_box_dp[3], name="y1")
    vw = strict_float(viewport_dp[0], name="viewport_w", min_value=1e-6)
    vh = strict_float(viewport_dp[1], name="viewport_h", min_value=1e-6)

    top = strict_float(insets_dp.get("top", 0.0), name="insets.top", min_value=0.0)
    bottom = strict_float(insets_dp.get("bottom", 0.0), name="insets.bottom", min_value=0.0)
    left = strict_float(insets_dp.get("left", 0.0), name="insets.left", min_value=0.0)
    right = strict_float(insets_dp.get("right", 0.0), name="insets.right", min_value=0.0)

    touch_ok = hw >= ANDROID_MIN_TOUCH_DP and hh >= ANDROID_MIN_TOUCH_DP and gap >= MIN_TOUCH_GAP_PX
    box_valid = x1 > x0 and y1 > y0
    insets_ok = box_valid and x0 >= left and y0 >= top and x1 <= (vw - right) and y1 <= (vh - bottom)
    return {"touch_ok": touch_ok, "insets_ok": insets_ok, "compliant": touch_ok and insets_ok}


def validate_stop_guide_c1_cancel(
    x_pos: float,
    velocity: float,
    cancel_target: float = 0.0,
    k: float = 220.0,
    c: float = 28.0,
    dt: float = 1.0 / 60.0,
) -> dict[str, Any]:
    """Compute one C1 velocity-continuous spring step preserving t0 velocity on Stop-Guide cancel."""
    x = strict_float(x_pos, name="x_pos")
    v = strict_float(velocity, name="velocity")
    target = strict_float(cancel_target, name="cancel_target")
    stiffness = strict_float(k, name="k", min_value=1e-6, max_value=10_000.0)
    damping = strict_float(c, name="c", min_value=0.0, max_value=10_000.0)
    step = strict_float(dt, name="dt", min_value=1e-6, max_value=0.1)

    acc = -stiffness * (x - target) - damping * v
    next_v = v + acc * step
    next_x = x + next_v * step
    if not (math.isfinite(acc) and math.isfinite(next_v) and math.isfinite(next_x)):
        raise ValueError("spring integration overflowed finite bounds")
    return {
        "c1_continuous": True,
        "preserved_t0_velocity": round(v, 6),
        "next_position": round(next_x, 6),
        "next_velocity": round(next_v, 6),
        "abrupt_reset": False,
    }


def compile_review_artifact(batch_id: str, actions: Sequence[RecordedAction]) -> dict[str, Any]:
    """Compile a PII-scrubbed single-page ChaosControl batch Review Artifact manifest."""
    if not isinstance(batch_id, str) or not batch_id.strip():
        raise ValueError("batch_id must be a non-empty string")
    if isinstance(actions, (str, bytes)) or not isinstance(actions, Sequence):
        raise ValueError("actions must be a sequence")
    if len(actions) > MAX_REVIEW_ACTIONS:
        raise ValueError(f"actions exceeds max batch cap {MAX_REVIEW_ACTIONS}")

    entries: list[dict[str, Any]] = []
    for act in actions:
        if not isinstance(act, RecordedAction):
            raise ValueError("actions items must be RecordedAction instances")
        if not all(
            isinstance(field_val, str)
            for field_val in (act.action_id, act.verb, act.target, act.before_state, act.after_state)
        ):
            raise ValueError("RecordedAction text fields must be strings")
        opt_check = guard_optimistic_mutation(
            verb=act.verb,
            requires_lease=act.requires_lease,
            idempotency_key=act.idempotency_key,
            has_rollback_snapshot=bool(act.before_state),
        )
        if opt_check.get("idempotency_key") is not None:
            opt_check["idempotency_key"] = scrub_pii(str(opt_check["idempotency_key"]))
        entries.append(
            {
                "action_id": scrub_pii(act.action_id),
                "verb": scrub_pii(act.verb),
                "target": scrub_pii(act.target),
                "before_digest": digest_state(act.before_state),
                "after_digest": digest_state(act.after_state),
                "optimistic_guard": opt_check,
            }
        )
    return {
        "schema": "chaos-control.review-artifact.v1",
        "batch_id": scrub_pii(batch_id.strip()),
        "max_approvals": MAX_APPROVALS,
        "pii_scrubbed": True,
        "single_page": True,
        "action_count": len(entries),
        "actions": entries,
    }
