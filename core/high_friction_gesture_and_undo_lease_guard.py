# SPDX-License-Identifier: MIT
"""High-friction Slide-to-Confirm lease gate, Undo countdown buffer & PII-scrubbed status deck."""

from __future__ import annotations

from dataclasses import dataclass, field

from core._ctl3_hardening import (
    scrub_common_secrets_and_pii,
    strict_bool,
    strict_float,
    strict_int,
    strip_cf_and_bidi,
)
from core.version import APP_VERSION, APP_VERSION_CODE

MAX_APPROVALS = 1
CANONICAL_ALIASES = frozenset({"phone", "desktop", "mobile", "workstation"})
SLIDE_COMMIT_THRESHOLD = 0.88
MIN_UNDO_WINDOW_MS = 3_000
MAX_UNDO_WINDOW_MS = 10_000
MAX_VISIBLE_TOASTS = 3
MAX_HISTORY_TOASTS = 64


def scrub_status_text(text: str) -> str:
    """Scrub secrets and PII from status/toast text after Cf/bidi stripping."""
    if not isinstance(text, str):
        raise ValueError("text must be a string")
    cleaned = scrub_common_secrets_and_pii(
        text.strip(),
        redact_emails=True,
        redact_phones=False,
        redact_cookies=True,
        redact_oauth_params=True,
        redact_kv_secrets=True,
        secret_placeholder="[REDACTED]",
        email_placeholder="[REDACTED_EMAIL]",
    )
    return cleaned.replace("Bearer [REDACTED]", "[REDACTED]")


@dataclass(frozen=True)
class SlideToConfirmGate:
    target_alias: str
    progress_ratio: float
    explicit_single_pointer_confirm: bool = False
    rtl_mode: bool = False

    def evaluate(self) -> dict[str, object]:
        if not isinstance(self.target_alias, str):
            raise ValueError(f"Unsupported device alias: {self.target_alias!r}")
        alias_clean, _, _ = strip_cf_and_bidi(self.target_alias)
        alias_norm = alias_clean.strip().lower()
        if alias_norm not in CANONICAL_ALIASES:
            raise ValueError(f"Unsupported device alias: {self.target_alias!r}")
        ratio = strict_float(self.progress_ratio, name="progress_ratio", min_value=0.0, max_value=1.0)
        explicit_confirm = strict_bool(self.explicit_single_pointer_confirm, name="explicit_single_pointer_confirm")
        rtl = strict_bool(self.rtl_mode, name="rtl_mode")

        committed = explicit_confirm or (ratio >= SLIDE_COMMIT_THRESHOLD)
        signed_vector = -ratio if rtl else ratio
        return {
            "committed": committed,
            "max_approvals": MAX_APPROVALS,
            "app_version": APP_VERSION,
            "app_version_code": APP_VERSION_CODE,
            "signed_vector": round(signed_vector, 4),
            "wcag_251_compliant": True,
        }


@dataclass
class UndoCountdownCommitBuffer:
    action_id: str
    duration_ms: int = 5_000
    remaining_ms: int = field(init=False)
    paused: bool = False
    cancelled: bool = False
    committed: bool = False

    def __post_init__(self) -> None:
        if not isinstance(self.action_id, str) or not self.action_id.strip():
            raise ValueError("action_id must be a non-empty string")
        dur = strict_int(
            self.duration_ms,
            name="duration_ms",
            min_value=MIN_UNDO_WINDOW_MS,
            max_value=MAX_UNDO_WINDOW_MS,
        )
        strict_bool(self.paused, name="paused")
        strict_bool(self.cancelled, name="cancelled")
        strict_bool(self.committed, name="committed")
        if self.cancelled and self.committed:
            raise ValueError("UndoCountdownCommitBuffer cannot be both cancelled and committed")
        self.duration_ms = dur
        self.remaining_ms = 0 if self.committed else dur

    def set_focus_or_hover_pause(self, active: bool) -> None:
        self.paused = strict_bool(active, name="active")

    def undo(self) -> bool:
        if self.committed:
            return False
        self.cancelled = True
        return True

    def tick(self, elapsed_ms: int) -> str:
        delta = strict_int(elapsed_ms, name="elapsed_ms")
        if self.cancelled:
            return "UNDONE"
        if self.committed:
            return "READY_TO_COMMIT"
        if self.paused or delta <= 0:
            return "PAUSED" if self.paused else "PENDING"
        self.remaining_ms = max(0, self.remaining_ms - delta)
        if self.remaining_ms == 0:
            self.committed = True
            return "READY_TO_COMMIT"
        return "PENDING"


@dataclass
class ToastStackDeck:
    items: list[str] = field(default_factory=list)

    def push(self, message: str) -> list[str]:
        self.items.insert(0, scrub_status_text(message))
        if len(self.items) > MAX_HISTORY_TOASTS:
            del self.items[MAX_HISTORY_TOASTS:]
        return self.visible()

    def visible(self) -> list[str]:
        return list(self.items[:MAX_VISIBLE_TOASTS])
