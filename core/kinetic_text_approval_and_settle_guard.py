# SPDX-License-Identifier: MIT
"""Fail-closed ADR-005 approval anti-spoofing guard, kinetic settle waiter & TX17 copy redactor."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Mapping, Sequence

from core._ctl3_hardening import (
    scrub_common_secrets_and_pii,
    strict_bool,
    strict_int,
    strip_cf_and_bidi,
)

FORBIDDEN_ON_APPROVAL = frozenset({
    "TX01",
    "TX04",
    "TX05",
    "TX08",
    "TX13",
    "TX17",
    "TX19",
    "TX24",
    "TX27",
    "TX33",
})
SETTLE_TRACKED = frozenset({"TX02", "TX21", "TX32"})
MAX_APPROVALS = 1
GROUNDING_CASCADE = ("A11y", "OculiX", "Coords")


@dataclass(frozen=True)
class KineticSettleReceipt:
    settled: bool
    waited_ms: int
    grounding_order: tuple[str, ...]
    residual_effects: tuple[str, ...]


def _normalize_effect_id(raw: object) -> str:
    if not isinstance(raw, str):
        raise ValueError("INVALID_EFFECT_ID")
    cleaned, _, _ = strip_cf_and_bidi(raw)
    return cleaned.strip().upper()


def assert_approval_surface_safe(effect_ids: Sequence[str], *, surface: str = "adr005_confirm") -> bool:
    """Fail closed if any deceptive/displacing kinetic text effect targets an ADR-005 approval card."""
    if isinstance(effect_ids, (str, bytes)) or not isinstance(effect_ids, Sequence):
        raise ValueError("INVALID_EFFECT_ID_SEQUENCE")
    surf_clean, _, _ = strip_cf_and_bidi(str(surface or ""))
    if surf_clean.strip().lower() != "adr005_confirm":
        return True
    normalized = {_normalize_effect_id(eid) for eid in effect_ids}
    blocked = sorted(normalized & FORBIDDEN_ON_APPROVAL)
    if blocked:
        raise ValueError(f"KINETIC_TEXT_FORBIDDEN_ON_APPROVAL_SURFACE:{','.join(blocked)}")
    return True


def verify_copied_state_transition(clipboard_resolved: bool, preview_text: str) -> tuple[str, str]:
    """Enforces TX17 promise-verified COPIED transition and CWE-532 secret redaction."""
    resolved = strict_bool(clipboard_resolved, name="clipboard_resolved")
    if not isinstance(preview_text, str):
        raise ValueError("preview_text must be a string")
    safe_preview = scrub_common_secrets_and_pii(
        preview_text,
        redact_emails=False,
        redact_phones=False,
        redact_cookies=False,
        redact_oauth_params=False,
        redact_kv_secrets=False,
        secret_placeholder="[REDACTED_SECRET]",
    )
    # Normalize "Bearer [REDACTED_SECRET]" -> "[REDACTED_SECRET]" to match TX17 compact preview format.
    safe_preview = safe_preview.replace("Bearer [REDACTED_SECRET]", "[REDACTED_SECRET]")
    return ("COPIED" if resolved else "COPY_FAILED", safe_preview)


def wait_kinetic_text_settle(
    frame_samples: Sequence[Mapping[str, object]],
    *,
    stable_frames_required: int = 2,
    poll_interval_ms: int = 100,
    timeout_ms: int = 3000,
) -> KineticSettleReceipt:
    """Wait for consecutive quiet frames free of TX02/TX21/TX32 and aria_busy before grounding."""
    req_frames = strict_int(stable_frames_required, name="stable_frames_required", min_value=1, max_value=1000)
    poll_ms = strict_int(poll_interval_ms, name="poll_interval_ms", min_value=1, max_value=60_000)
    cap_ms = strict_int(timeout_ms, name="timeout_ms", min_value=0, max_value=600_000)

    if isinstance(frame_samples, (str, bytes)) or not isinstance(frame_samples, Sequence):
        raise ValueError("INVALID_FRAME_SAMPLES")

    clean = 0
    elapsed = 0
    last_active: tuple[str, ...] = ()
    for sample in frame_samples:
        if elapsed > cap_ms:
            break
        if not isinstance(sample, Mapping):
            clean = 0
            elapsed += poll_ms
            continue
        raw = sample.get("active_effects", ())
        if isinstance(raw, (list, tuple, set, frozenset)):
            active_set: set[str] = set()
            malformed = False
            for item in raw:
                if isinstance(item, str):
                    cleaned, _, _ = strip_cf_and_bidi(item)
                    active_set.add(cleaned.strip().upper())
                else:
                    malformed = True
        else:
            active_set = set()
            malformed = True

        active = tuple(sorted(active_set & SETTLE_TRACKED))
        last_active = active
        aria_busy_raw = sample.get("aria_busy", False)
        aria_busy = True if not isinstance(aria_busy_raw, bool) else aria_busy_raw
        if not malformed and not active and not aria_busy:
            clean += 1
            if clean >= req_frames:
                return KineticSettleReceipt(True, elapsed, GROUNDING_CASCADE, ())
        else:
            clean = 0
        elapsed += poll_ms
    return KineticSettleReceipt(False, elapsed, GROUNDING_CASCADE, last_active)
