# SPDX-License-Identifier: MIT
"""Phase-0 READ_ONLY auth-to-artifact transition guard and overlay sanitizer.

Stdlib-only ChaosControl guard enforcing:
  - MAX_APPROVALS = 1, Phase-0 READ_ONLY approvals_required = 0.
  - Secret-free telemetry redaction (passwords, OAuth params, Bearer/JWT, emails).
  - Cumulative inlined snapshot memory budget (3 MB per asset, 12 MiB total).
  - HTML-escaped diagnostic overlay chips (prevents DOM XSS).
  - Allowlisted argv-only command validation (shell=False, no shlex.split exec).
  - ADR-005 approval-card anti-spoofing fence.
"""

from __future__ import annotations

from dataclasses import dataclass
import html
from typing import Any, Mapping, Sequence

from core._ctl3_hardening import (
    scrub_common_secrets_and_pii,
    strict_bool,
    strict_float,
    strict_int,
    strip_cf_and_bidi,
)

MAX_APPROVALS = 1
PHASE0_APPROVALS_REQUIRED = 0
OBSERVATION_LADDER: tuple[str, ...] = ("A11y", "OculiX", "Coords")

MAX_PER_ASSET_BYTES = 3_000_000
MAX_TOTAL_SNAPSHOT_BYTES = 12_582_912
MAX_SNAPSHOT_ASSETS = 4096
MAX_REDACT_DEPTH = 32
MOBILE_INPUT_FONT_FLOOR_PX = 16.0

ADR005_SURFACE_ID = "adr005_confirm"
ADR005_VIOLATION_CODE = "AUTH_MORPH_FORBIDDEN_ON_APPROVAL_CARD"

ALLOWED_EVAL_BINARIES: frozenset[str] = frozenset({
    "python3",
    "node",
    "git",
})
ALLOWED_CHIP_SEVERITIES: frozenset[str] = frozenset({
    "info",
    "ok",
    "warn",
    "error",
    "critical",
})

_SECRET_KEY_NAMES: frozenset[str] = frozenset({
    "password",
    "passwd",
    "pwd",
    "secret",
    "access_token",
    "refresh_token",
    "id_token",
    "client_secret",
    "authorization",
    "cookie",
    "set-cookie",
    "api_key",
    "apikey",
})

_FORBIDDEN_EVAL_FLAGS: dict[str, frozenset[str]] = {
    "python3": frozenset({"-c"}),
    "node": frozenset({"-e", "--eval", "-p", "--print"}),
    "git": frozenset({"-c", "--exec-path", "--upload-pack", "--receive-pack"}),
}

_SHELL_METACHARS: tuple[str, ...] = (";", "&&", "||", "|", "`", "$(", "<", ">", "\n", "\r")


@dataclass(frozen=True)
class SnapshotBudgetStatus:
    ok: bool
    total_bytes: int
    rejected_asset_index: int | None = None
    reason: str = "ok"


def redact_auth_transition_text(raw: str) -> str:
    """Redact OAuth params, Bearer tokens, JWTs, GitHub tokens, cookies, and email addresses."""
    return scrub_common_secrets_and_pii(
        str(raw or ""),
        redact_emails=True,
        redact_phones=False,
        redact_cookies=True,
        redact_oauth_params=True,
        redact_kv_secrets=False,
        secret_placeholder="[REDACTED_SECRET]",
        email_placeholder="[REDACTED_EMAIL]",
    )


def redact_auth_observation(observation: Mapping[str, Any]) -> dict[str, Any]:
    """Return a Phase-0 READ_ONLY redacted copy of an auth transition observation."""
    if not isinstance(observation, Mapping):
        raise ValueError("observation must be a mapping")

    def _clean(value: Any, key_name: str = "", depth: int = 0) -> Any:
        key_clean, _, _ = strip_cf_and_bidi(key_name)
        if key_clean.strip().lower() in _SECRET_KEY_NAMES:
            return "[REDACTED_SECRET]"
        if depth >= MAX_REDACT_DEPTH:
            return "[REDACTED_DEPTH_LIMIT]"
        if isinstance(value, Mapping):
            return {str(k): _clean(v, str(k), depth + 1) for k, v in value.items()}
        if isinstance(value, list):
            return [_clean(item, "", depth + 1) for item in value]
        if isinstance(value, tuple):
            return [_clean(item, "", depth + 1) for item in value]
        if isinstance(value, str):
            return redact_auth_transition_text(value)
        return value

    cleaned = _clean(dict(observation), "", 0)
    cleaned["approvals_required"] = PHASE0_APPROVALS_REQUIRED
    cleaned["max_approvals"] = MAX_APPROVALS
    cleaned["observation_ladder"] = list(OBSERVATION_LADDER)
    return cleaned


def check_snapshot_memory_budget(asset_sizes_bytes: Sequence[int]) -> SnapshotBudgetStatus:
    """Enforce per-asset (3 MB) and cumulative (12 MiB) snapshot budgets."""
    if isinstance(asset_sizes_bytes, (str, bytes)) or not isinstance(asset_sizes_bytes, Sequence):
        return SnapshotBudgetStatus(False, 0, None, "invalid_asset_sequence")
    if len(asset_sizes_bytes) > MAX_SNAPSHOT_ASSETS:
        return SnapshotBudgetStatus(False, 0, MAX_SNAPSHOT_ASSETS, "too_many_snapshot_assets")

    total = 0
    for idx, raw_size in enumerate(asset_sizes_bytes):
        try:
            size = strict_int(raw_size, name=f"asset_sizes_bytes[{idx}]")
        except ValueError:
            return SnapshotBudgetStatus(False, total, idx, "invalid_asset_size")
        if size < 0:
            return SnapshotBudgetStatus(False, total, idx, "negative_asset_size")
        if size > MAX_PER_ASSET_BYTES:
            return SnapshotBudgetStatus(
                False,
                total,
                idx,
                f"asset_exceeds_per_asset_cap:{size}>{MAX_PER_ASSET_BYTES}",
            )
        total += size
        if total > MAX_TOTAL_SNAPSHOT_BYTES:
            return SnapshotBudgetStatus(
                False,
                total,
                idx,
                f"snapshot_exceeds_total_cap:{total}>{MAX_TOTAL_SNAPSHOT_BYTES}",
            )
    return SnapshotBudgetStatus(True, total, None, "ok")


def render_safe_diagnostic_chip(label: str, *, metric: str = "", severity: str = "info") -> str:
    """Build an HTML-escaped diagnostic overlay chip safe from DOM XSS."""
    label_clean, _, _ = strip_cf_and_bidi(str(label or ""))
    metric_clean, _, _ = strip_cf_and_bidi(str(metric or ""))
    sev_clean, _, _ = strip_cf_and_bidi(str(severity or "info"))
    sev_norm = sev_clean.strip().lower()
    if sev_norm not in ALLOWED_CHIP_SEVERITIES:
        sev_norm = "info"

    safe_label = html.escape(label_clean, quote=True)
    safe_metric = html.escape(metric_clean, quote=True)
    safe_sev = html.escape(sev_norm, quote=True)
    if safe_metric:
        return (
            f'<span class="wsa-chip" data-severity="{safe_sev}" '
            f'data-label="{safe_label}">{safe_label}: {safe_metric}</span>'
        )
    return f'<span class="wsa-chip" data-severity="{safe_sev}" data-label="{safe_label}">{safe_label}</span>'


def validate_eval_argv(argv: Sequence[str]) -> dict[str, Any]:
    """Validate an allowlisted argv vector for shell=False execution."""
    if isinstance(argv, (str, bytes)) or not isinstance(argv, Sequence) or not argv:
        return {"ok": False, "error": "argv_must_be_nonempty_sequence"}
    clean: list[str] = []
    for item in argv:
        if not isinstance(item, str) or not item:
            return {"ok": False, "error": "argv_items_must_be_clean_strings"}
        if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in item):
            return {"ok": False, "error": "argv_items_must_be_clean_strings"}
        clean.append(item)

    exe = clean[0]
    if "/" in exe or "\\" in exe or exe not in ALLOWED_EVAL_BINARIES:
        return {"ok": False, "error": f"binary_not_allowlisted:{exe}"}

    forbidden_flags = _FORBIDDEN_EVAL_FLAGS.get(exe, frozenset())
    for arg in clean[1:]:
        if any(tok in arg for tok in _SHELL_METACHARS):
            return {"ok": False, "error": "shell_metacharacter_rejected"}
        flag_head = arg.split("=", 1)[0]
        if flag_head in forbidden_flags or (exe == "python3" and arg.startswith("-c")):
            return {"ok": False, "error": f"inline_code_flag_rejected:{flag_head}"}
    return {"ok": True, "argv": clean, "shell": False}


def check_concentric_input_floor(
    *,
    input_font_size_px: float,
    outer_radius_px: float,
    inner_radius_px: float,
    padding_px: float,
) -> dict[str, Any]:
    """Verify 16px mobile input zoom-prevention floor and concentric radius geometry."""
    font_px = strict_float(input_font_size_px, name="input_font_size_px", min_value=0.0)
    outer_r = strict_float(outer_radius_px, name="outer_radius_px", min_value=0.0)
    inner_r = strict_float(inner_radius_px, name="inner_radius_px", min_value=0.0)
    pad = strict_float(padding_px, name="padding_px", min_value=0.0)

    expected_inner = max(0.0, outer_r - pad)
    font_ok = font_px >= MOBILE_INPUT_FONT_FLOOR_PX
    concentric_ok = abs(inner_r - expected_inner) <= 1.0
    return {
        "ok": font_ok and concentric_ok,
        "font_floor_ok": font_ok,
        "concentric_ok": concentric_ok,
        "expected_inner_radius_px": round(expected_inner, 2),
        "max_approvals": MAX_APPROVALS,
    }


def assert_adr005_surface_unoccluded(
    surface_id: str,
    *,
    morph_active: bool = False,
    shade_occlusion: float = 0.0,
) -> dict[str, Any]:
    """Block auth morph or shade occlusion on ADR-005 approval cards."""
    raw_surface, _, _ = strip_cf_and_bidi(str(surface_id or ""))
    norm = raw_surface.strip().lower()
    try:
        morph = strict_bool(morph_active, name="morph_active")
        occlusion = strict_float(shade_occlusion, name="shade_occlusion", min_value=0.0, max_value=1.0)
    except ValueError:
        return {
            "ok": False,
            "error_code": ADR005_VIOLATION_CODE,
            "surface_id": norm or ADR005_SURFACE_ID,
            "max_approvals": MAX_APPROVALS,
        }

    if norm == ADR005_SURFACE_ID and (morph or occlusion > 0.0):
        return {
            "ok": False,
            "error_code": ADR005_VIOLATION_CODE,
            "surface_id": ADR005_SURFACE_ID,
            "max_approvals": MAX_APPROVALS,
        }
    return {
        "ok": True,
        "surface_id": norm or "unknown",
        "max_approvals": MAX_APPROVALS,
    }
