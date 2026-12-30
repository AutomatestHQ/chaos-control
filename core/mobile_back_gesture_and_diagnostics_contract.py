# SPDX-License-Identifier: MIT
"""Clean-room Wave CVX ChaosControl Immersive Edge-Back Macro & ADB-Free Diagnostics Harvest Contract.

Enables Layer-3 VirtualDisplay / Display-0 E2E testing of Android immersive/VR apps (`Chaos VR`,
`ChaosTerminal`, `ChaosControl`) under the Hard Single-Upfront-Approval Law (`MAX_APPROVALS = 1`):
  1. Synthesizes One-UI-safe immersive edge-back swipe sequences (`<= 28 dp` gutter, `>= 180 ms`
     integral duration, `>= 120 px` inward delta) that work reliably across Android 10-16.
  2. Validates and PII-scrubs harvested in-app JSONL ring logs and `ApplicationExitInfo` crash
     forensics bundles before writing `0600` test-evidence receipts.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Any

CONTRACT_SCHEMA = "chaoscontrol-mobile-back-and-diag/v1"
MAX_APPROVALS = 1
MIN_SWIPE_DISTANCE_PX = 120
MIN_SWIPE_DURATION_MS = 180
MAX_HARVEST_BUNDLE_BYTES = 1_048_576

_BEARER_RE = re.compile(
    r"(?i)(?:[\"']?\b(bearer|token|access_token|refresh_token|id_token|apikey|api_key|secret|client_secret|password|pwd|sig|authorization)\b[\"']?)"
    r"((?:\s*[:=]\s*|\s+))"
    r"(?:(?:bearer|basic|digest)\s+)?(?:\"[^\"\\]*(?:\\.[^\"\\]*)*\"|'[^'\\]*(?:\\.[^'\\]*)*'|[^\s\"'&,;}\]]+)"
)
_QUERY_SECRET_RE = re.compile(r"(?i)([?&](?:token|access_token|refresh_token|id_token|key|sig|auth|secret|pwd)=)[^&\s\"']+")
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}(?::\d{1,5})?\b")
_IPV6_RE = re.compile(
    r"(?i)(?<![0-9a-f:])(?:[0-9a-f]{1,4}:){7}[0-9a-f]{1,4}(?:%[A-Za-z0-9_.-]+)?"
    r"|(?<![0-9a-f:])(?:[0-9a-f]{1,4}:){1,7}:(?:(?:[0-9a-f]{1,4}:){0,5}(?:\d{1,3}\.){3}\d{1,3}|[0-9a-f]{1,4}(?::[0-9a-f]{1,4}){0,6})?(?:%[A-Za-z0-9_.-]+)?"
    r"|(?<![0-9a-f:])::(?:(?:[0-9a-f]{1,4}:){0,5}(?:\d{1,3}\.){3}\d{1,3}|[0-9a-f]{1,4}(?::[0-9a-f]{1,4}){0,6})?(?:%[A-Za-z0-9_.-]+)?\b"
)
_USER_PATH_RE = re.compile(r"(?:/storage/emulated/\d+/[^\s\"']+|/home/[A-Za-z0-9_.-]+/[^\s\"']+|/Users/[A-Za-z0-9_.-]+/[^\s\"']+|[A-Za-z]:\\Users\\[^\s\"']+)")
_SENSITIVE_JSON_KEYS = frozenset({
    "token", "access_token", "refresh_token", "id_token", "secret", "client_secret",
    "password", "pwd", "api_key", "apikey", "sig", "auth", "bearer", "authorization",
})


@dataclass(frozen=True)
class EdgeBackSwipeStep:
    x1: int
    y1: int
    x2: int
    y2: int
    duration_ms: int
    edge: str

    def to_step_dict(self) -> dict[str, Any]:
        return {
            "cmd": "ui.swipe",
            "x1": self.x1,
            "y1": self.y1,
            "x2": self.x2,
            "y2": self.y2,
            "duration_ms": self.duration_ms,
        }


def build_immersive_edge_back_swipe(
    viewport_width_px: int,
    viewport_height_px: int,
    *,
    density: float = 2.75,
    edge: str = "left",
    duration_ms: int = 210,
) -> EdgeBackSwipeStep:
    """Builds a Phase-0/Phase-2 compliant inward edge-back swipe inside the <= 28dp gutter."""
    if viewport_width_px < 320 or viewport_height_px < 320 or density <= 0.0:
        raise ValueError("Invalid viewport dimensions or density")
    if isinstance(duration_ms, bool) or not isinstance(duration_ms, int) or duration_ms < MIN_SWIPE_DURATION_MS:
        raise ValueError(f"duration_ms must be int >= {MIN_SWIPE_DURATION_MS}")
    gutter_px = max(8, min(int(round(18.0 * density)), int(round(26.0 * density))))
    travel_px = max(MIN_SWIPE_DISTANCE_PX, min(int(round(viewport_width_px * 0.32)), 360))
    y_mid = viewport_height_px // 2
    clean_edge = edge.strip().lower()
    if clean_edge == "left":
        x1 = gutter_px
        x2 = min(viewport_width_px - 16, x1 + travel_px)
    elif clean_edge == "right":
        x1 = viewport_width_px - gutter_px
        x2 = max(16, x1 - travel_px)
    else:
        raise ValueError(f"Unsupported swipe edge: {edge!r}")
    if abs(x2 - x1) < MIN_SWIPE_DISTANCE_PX:
        raise ValueError("Computed swipe travel below 120px minimum")
    return EdgeBackSwipeStep(x1=x1, y1=y_mid, x2=x2, y2=y_mid, duration_ms=duration_ms, edge=clean_edge)


def scrub_diagnostic_text(raw: str) -> str:
    """Applies Zero-PII redaction across tokens, URLs, emails, IPv4/compressed-IPv6, and user paths."""
    text = _QUERY_SECRET_RE.sub(r"\1[REDACTED]", raw or "")
    text = _BEARER_RE.sub(r"\1\2[REDACTED]", text)
    text = _EMAIL_RE.sub("[REDACTED_EMAIL]", text)
    text = _IPV6_RE.sub("[REDACTED_IPV6]", text)
    text = _IPV4_RE.sub("[REDACTED_IPV4]", text)
    text = _USER_PATH_RE.sub("[REDACTED_PATH]", text)
    return text


def _scrub_json_value(val: Any) -> Any:
    if isinstance(val, str):
        return scrub_diagnostic_text(val)
    if isinstance(val, list):
        return [_scrub_json_value(item) for item in val]
    if isinstance(val, dict):
        out: dict[str, Any] = {}
        for k, v in val.items():
            key_l = str(k).strip().lower()
            if key_l in _SENSITIVE_JSON_KEYS:
                out[k] = "[REDACTED]"
            else:
                out[k] = _scrub_json_value(v)
        return out
    return val


def normalize_harvested_diagnostics_bundle(raw_jsonl: str) -> dict[str, Any]:
    """Parses, size-checks, and PII-scrubs an exported app diagnostics JSONL bundle."""
    encoded = (raw_jsonl or "").encode("utf-8")
    if len(encoded) > MAX_HARVEST_BUNDLE_BYTES:
        raise ValueError("Diagnostic bundle exceeds 1 MiB safety cap")
    records: list[dict[str, Any]] = []
    actionable_exits = 0
    for idx, line in enumerate((raw_jsonl or "").splitlines()):
        stripped = line.strip()
        if not stripped:
            continue
        parsed = json.loads(stripped)
        if not isinstance(parsed, dict):
            raise ValueError(f"Line {idx} is not a JSON object")
        obj = _scrub_json_value(parsed)
        reason = str(obj.get("exit_reason") or "").upper()
        raw_status = obj.get("status")
        status_int: int | None = None
        if isinstance(raw_status, int) and not isinstance(raw_status, bool):
            status_int = raw_status
        elif isinstance(raw_status, str) and raw_status.strip().lstrip("-").isdigit():
            status_int = int(raw_status.strip())
        if reason in ("REASON_CRASH", "REASON_CRASH_NATIVE", "REASON_ANR", "REASON_LOW_MEMORY", "REASON_EXCESSIVE_RESOURCE_USAGE"):
            actionable_exits += 1
        elif reason == "REASON_SIGNALED" and status_int == 9:
            obj["classified_bucket"] = "OOM_OR_SIGKILL_9"
            actionable_exits += 1
        records.append(obj)
    return {
        "schema": CONTRACT_SCHEMA,
        "max_approvals": MAX_APPROVALS,
        "record_count": len(records),
        "actionable_exits": actionable_exits,
        "records": records,
    }
