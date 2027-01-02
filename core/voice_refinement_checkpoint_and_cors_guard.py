"""Pure-offline checkpoint and CORS/PIN rate-limit guard for voice refinement jobs.

Invariants:
- MAX_APPROVALS = 1 (single upfront campaign approval).
- Zero interactive prompts, zero network calls, zero hardcoded credentials or user data.
- Remediates CORS-outside-auth ordering and ephemeral LAN PIN rate-limit reset.
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import hmac
import math
from typing import Mapping

MAX_APPROVALS = 1
MAX_PIN_ATTEMPTS = 5
PIN_LOCKOUT_SECONDS = 300.0
ALLOWED_LOCAL_ORIGINS = frozenset({"http://127.0.0.1", "http://localhost"})


@dataclass(frozen=True)
class CheckpointEntry:
    piece_id: str
    sha256_hex: str
    completed: bool


@dataclass(frozen=True)
class AuthGateDecision:
    allowed: bool
    status_code: int
    reason: str
    remaining_attempts: int


def evaluate_cors_and_auth_order(
    origin: str,
    *,
    auth_middleware_outer: bool,
    bearer_valid: bool,
) -> dict[str, object]:
    """Ensure auth executes before CORS preflight grants cross-origin access."""
    if not auth_middleware_outer:
        return {"allowed": False, "status_code": 500, "reason": "auth_must_wrap_cors"}
    if not bearer_valid:
        return {"allowed": False, "status_code": 401, "reason": "unauthorized"}
    origin_ok = origin.strip().rstrip("/").lower() in ALLOWED_LOCAL_ORIGINS
    return {
        "allowed": origin_ok,
        "status_code": 200 if origin_ok else 403,
        "reason": "ok" if origin_ok else "origin_rejected",
    }


def evaluate_persistent_pin_attempt(
    state: Mapping[str, float | int],
    *,
    pin_match: bool,
    now_epoch_s: float,
) -> tuple[AuthGateDecision, dict[str, float | int]]:
    """Evaluate a 6-digit LAN PIN attempt with persistent lockout across restarts."""
    failed = max(0, int(state.get("failed_attempts", 0)))
    locked_until = float(state.get("locked_until_s", 0.0))
    if isinstance(now_epoch_s, bool) or not math.isfinite(now_epoch_s) or not math.isfinite(locked_until):
        return (
            AuthGateDecision(False, 400, "invalid_timestamp", 0),
            {"failed_attempts": failed, "locked_until_s": locked_until if math.isfinite(locked_until) else 0.0},
        )
    if now_epoch_s < locked_until:
        return (
            AuthGateDecision(False, 429, "locked_out", 0),
            {"failed_attempts": failed, "locked_until_s": locked_until},
        )
    if pin_match:
        return (
            AuthGateDecision(True, 200, "verified", MAX_PIN_ATTEMPTS),
            {"failed_attempts": 0, "locked_until_s": 0.0},
        )
    failed += 1
    if failed >= MAX_PIN_ATTEMPTS:
        new_lock = now_epoch_s + PIN_LOCKOUT_SECONDS
        return (
            AuthGateDecision(False, 429, "lockout_engaged", 0),
            {"failed_attempts": failed, "locked_until_s": new_lock},
        )
    return (
        AuthGateDecision(False, 403, "invalid_pin", MAX_PIN_ATTEMPTS - failed),
        {"failed_attempts": failed, "locked_until_s": 0.0},
    )


def compute_checkpoint_digest(piece_id: str, payload: bytes) -> CheckpointEntry:
    return CheckpointEntry(
        piece_id=piece_id,
        sha256_hex=hashlib.sha256(payload).hexdigest(),
        completed=True,
    )


def verify_approval_budget(approvals_requested: int) -> bool:
    return (
        not isinstance(approvals_requested, bool)
        and isinstance(approvals_requested, int)
        and approvals_requested == MAX_APPROVALS
    )


def should_resume_piece(entry: CheckpointEntry | None, expected_sha256: str) -> bool:
    """Return True if piece must be executed (missing, incomplete, or digest mismatch)."""
    if entry is None or not entry.completed:
        return True
    actual = entry.sha256_hex.strip().lower()
    expected = (expected_sha256 or "").strip().lower()
    return not (actual and expected and hmac.compare_digest(actual.encode("utf-8"), expected.encode("utf-8")))


def validate_safe_speed_rate(rate: float) -> bool:
    """Reject severe audio speed-up distortion."""
    if isinstance(rate, bool) or not math.isfinite(rate):
        return False
    return 0.8 <= rate <= 1.25
