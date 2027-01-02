#!/usr/bin/env python3
"""
tool_registry.py - Pure-stdlib single source of truth for ChaosControl tools & schemas (#29).

Provides:
  - Canonical `ToolSpec` definitions across Shared (Android + Desktop), Desktop-only, and
    Campaign gateway surfaces (incl. `device.capabilities`, `device.guide`,
    `campaign.plan_dry_run`, `campaign.execute_approved`, and legacy agent aliases
    `investigate_readonly` / `execute_approved_campaign`).
  - Deterministic schema exporters:
      * `export_function_declarations()`
      * `export_openapi_31()`
      * `export_mcp_tools()`
      * `export_openai_tools()`
  - 1:1 parity checker `verify_registry_parity()` against `security/chaos_crypto.py`.
"""

from __future__ import annotations

import copy
import re
from dataclasses import dataclass
from typing import Any

from core.version import APP_VERSION

COORD_SPACES: tuple[str, ...] = ("px", "dp", "norm1000")
VALID_SLOTS: tuple[str, ...] = ("shared", "desktop", "mobile", "campaign")
VALID_RISK_TIERS: tuple[str, ...] = ("none", "low", "high", "critical")
_OPENAI_NAME_RE = re.compile(r"^[a-zA-Z0-9_-]{1,64}$")
_TYPE_UPPER_MAP: dict[str, str] = {
    "object": "OBJECT",
    "string": "STRING",
    "integer": "INTEGER",
    "number": "NUMBER",
    "boolean": "BOOLEAN",
    "array": "ARRAY",
}

_COMMON_COORD_PROPS: dict[str, Any] = {
    "coord_space": {
        "type": "string",
        "enum": list(COORD_SPACES),
        "description": "Coordinate space for geometry fields (px, dp, or normalized 0..1000).",
    },
    "execution_surface": {
        "type": "string",
        "enum": ["background", "foreground", "guide"],
        "description": "Target execution surface (background preferred; display 0 requires foreground).",
    },
    "screen": {
        "type": "string",
        "enum": ["background", "main"],
        "description": "Target display selector.",
    },
}


@dataclass(frozen=True)
class ToolSpec:
    name: str
    description: str
    slot: str
    phase0_readonly: bool
    mutating: bool
    idempotent_default: bool
    risk_tier: str
    timeout_ms: int
    queue_limit_ms: int
    parameters: dict[str, Any]
    coord_spaces: tuple[str, ...] = COORD_SPACES

    def __post_init__(self) -> None:
        if self.slot not in VALID_SLOTS:
            raise ValueError(f"Invalid slot {self.slot!r} for tool {self.name!r}")
        if self.risk_tier not in VALID_RISK_TIERS:
            raise ValueError(f"Invalid risk_tier {self.risk_tier!r} for tool {self.name!r}")
        if self.phase0_readonly and self.mutating:
            raise ValueError(f"Tool {self.name!r} cannot be both phase0_readonly and mutating")
        if self.timeout_ms <= 0 or self.queue_limit_ms <= 0:
            raise ValueError(f"Tool {self.name!r} timeouts must be positive integers")
        if self.coord_spaces != COORD_SPACES:
            raise ValueError(f"Tool {self.name!r} coord_spaces must equal {COORD_SPACES!r}")


def _obj_schema(
    properties: dict[str, Any] | None = None,
    required: tuple[str, ...] = (),
    *,
    additional_properties: bool = False,
) -> dict[str, Any]:
    schema: dict[str, Any] = {
        "type": "object",
        "properties": copy.deepcopy(properties or {}),
        "additionalProperties": additional_properties,
    }
    if required:
        schema["required"] = list(required)
    return schema


def _spec(
    name: str,
    description: str,
    *,
    slot: str,
    phase0_readonly: bool,
    mutating: bool,
    idempotent_default: bool,
    risk_tier: str,
    timeout_ms: int = 10_000,
    queue_limit_ms: int = 30_000,
    properties: dict[str, Any] | None = None,
    required: tuple[str, ...] = (),
    additional_properties: bool = False,
) -> ToolSpec:
    return ToolSpec(
        name=name,
        description=description,
        slot=slot,
        phase0_readonly=phase0_readonly,
        mutating=mutating,
        idempotent_default=idempotent_default,
        risk_tier=risk_tier,
        timeout_ms=timeout_ms,
        queue_limit_ms=queue_limit_ms,
        parameters=_obj_schema(properties, required, additional_properties=additional_properties),
    )


_TAP_PROPS: dict[str, Any] = {
    "x": {"type": "number", "minimum": 0, "description": "Horizontal coordinate."},
    "y": {"type": "number", "minimum": 0, "description": "Vertical coordinate."},
    "bounds": {
        "type": "array",
        "items": {"type": "number"},
        "minItems": 4,
        "maxItems": 4,
        "description": "Optional [left, top, right, bottom] bounds fallback.",
    },
    **_COMMON_COORD_PROPS,
}

_SWIPE_PROPS: dict[str, Any] = {
    "x1": {"type": "number", "minimum": 0, "description": "Start X coordinate."},
    "y1": {"type": "number", "minimum": 0, "description": "Start Y coordinate."},
    "x2": {"type": "number", "minimum": 0, "description": "End X coordinate."},
    "y2": {"type": "number", "minimum": 0, "description": "End Y coordinate."},
    "duration_ms": {
        "type": "integer",
        "minimum": 180,
        "maximum": 5000,
        "description": "Integral gesture duration in milliseconds (Phase 0 requires >= 180ms and distance >= 120px).",
    },
    **_COMMON_COORD_PROPS,
}

_TREE_PROPS: dict[str, Any] = {
    "max_nodes": {"type": "integer", "minimum": 10, "maximum": 250, "description": "Maximum compact nodes to return."},
    "since_tree_sha256": {"type": "string", "description": "Optional prior canonical tree_sha256 for structural delta diffing."},
    "max_inline_bytes": {"type": "integer", "minimum": 256, "maximum": 65536, "description": "Inline payload threshold before spilling to 0600 ring."},
    "window_id": {"type": "string", "description": "Optional active window/activity identifier for cache-miss fallback."},
    "exclude_packages": {
        "type": "array",
        "items": {"type": "string"},
        "description": "Packages masked from returned UI telemetry.",
    },
    **_COMMON_COORD_PROPS,
}

_TEXT_PROPS: dict[str, Any] = {
    "text": {"type": "string", "description": "Text payload to enter."},
    **_COMMON_COORD_PROPS,
}

_RAW_SPECS: tuple[ToolSpec, ...] = (
    # --- Shared (Android + Desktop) Phase 0 read-only tools ---
    _spec(
        "ping",
        "Query node engine status, version, SDK/platform, and active background session info.",
        slot="shared", phase0_readonly=True, mutating=False, idempotent_default=True, risk_tier="none",
        timeout_ms=5_000, queue_limit_ms=10_000,
    ),
    _spec(
        "device.capabilities",
        "Return secret-free JSON describing slot capabilities, coord_spaces, surfaces, and ADR-005 approval limits.",
        slot="shared", phase0_readonly=True, mutating=False, idempotent_default=True, risk_tier="none",
        timeout_ms=5_000, queue_limit_ms=10_000,
    ),
    _spec(
        "device.guide",
        "Return secret-free Markdown operator guide for this node slot, surfaces, coord_spaces, and ADR-005 rules.",
        slot="shared", phase0_readonly=True, mutating=False, idempotent_default=True, risk_tier="none",
        timeout_ms=5_000, queue_limit_ms=10_000,
    ),
    _spec(
        "start_bg",
        "Create or attach to the isolated off-screen background session/VirtualDisplay.",
        slot="shared", phase0_readonly=True, mutating=False, idempotent_default=True, risk_tier="none",
        properties={"screen": _COMMON_COORD_PROPS["screen"]},
    ),
    _spec(
        "session.open",
        "Open or reuse an isolated background automation session.",
        slot="shared", phase0_readonly=True, mutating=False, idempotent_default=True, risk_tier="none",
        properties={"screen": _COMMON_COORD_PROPS["screen"]},
    ),
    _spec(
        "stop_bg",
        "Release background VirtualDisplay/session resources cleanly.",
        slot="shared", phase0_readonly=True, mutating=False, idempotent_default=True, risk_tier="none",
    ),
    _spec(
        "session.close",
        "Close the active background automation session and release resources.",
        slot="shared", phase0_readonly=True, mutating=False, idempotent_default=True, risk_tier="none",
    ),
    _spec(
        "launch",
        "Launch an application onto the target background display.",
        slot="shared", phase0_readonly=True, mutating=False, idempotent_default=True, risk_tier="none",
        properties={
            "package": {"type": "string", "description": "Package or app identifier."},
            "force_move": {"type": "boolean", "description": "Move task onto background display if needed."},
            **_COMMON_COORD_PROPS,
        },
        required=("package",),
    ),
    _spec(
        "app.launch",
        "Canonical v3 app launch onto the target background display.",
        slot="shared", phase0_readonly=True, mutating=False, idempotent_default=True, risk_tier="none",
        properties={
            "package": {"type": "string", "description": "Package identifier."},
            "app_id": {"type": "string", "description": "Cross-platform app identifier."},
            "force_move": {"type": "boolean", "description": "Move existing task if needed."},
            **_COMMON_COORD_PROPS,
        },
    ),
    _spec(
        "wait_ms",
        "Pause passively for a bounded duration in milliseconds.",
        slot="shared", phase0_readonly=True, mutating=False, idempotent_default=True, risk_tier="none",
        properties={"ms": {"type": "integer", "minimum": 0, "maximum": 10_000}},
    ),
    _spec(
        "ui.wait_ms",
        "Canonical v3 bounded passive wait in milliseconds.",
        slot="shared", phase0_readonly=True, mutating=False, idempotent_default=True, risk_tier="none",
        properties={"ms": {"type": "integer", "minimum": 0, "maximum": 10_000}},
    ),
    _spec(
        "ui.wait_idle",
        "Wait for accessibility/UI quiescence within bounded timeout_ms.",
        slot="shared", phase0_readonly=True, mutating=False, idempotent_default=True, risk_tier="none",
        properties={"timeout_ms": {"type": "integer", "minimum": 50, "maximum": 5_000}},
    ),
    _spec(
        "ui.wait_tree_settle",
        "Poll UI tree until consecutive snapshots stabilize.",
        slot="shared", phase0_readonly=True, mutating=False, idempotent_default=True, risk_tier="none",
        properties={
            "timeout_ms": {"type": "integer", "minimum": 100, "maximum": 10_000},
            "max_nodes": {"type": "integer", "minimum": 10, "maximum": 250},
            **_COMMON_COORD_PROPS,
        },
    ),
    _spec(
        "tree",
        "Read compact password-redacted accessibility node tree.",
        slot="shared", phase0_readonly=True, mutating=False, idempotent_default=True, risk_tier="none",
        properties=_TREE_PROPS,
    ),
    _spec(
        "ui.tree",
        "Canonical v3 password-redacted accessibility node tree.",
        slot="shared", phase0_readonly=True, mutating=False, idempotent_default=True, risk_tier="none",
        properties=_TREE_PROPS,
    ),
    _spec(
        "ui.observe_state",
        "Return 3-layer observation: device_state/clocks, redacted UI tree diff, and masked SoM boxes.",
        slot="shared", phase0_readonly=True, mutating=False, idempotent_default=True, risk_tier="none",
        properties={
            **_TREE_PROPS,
            "prev_nodes": {"type": "array", "items": {"type": "object"}},
            "som_nodes": {"type": "array", "items": {"type": "object"}},
        },
    ),
    _spec(
        "ui.rehydrate_observation",
        "Phase 0 read-only lookup of a scrubbed spilled observation slice by 64-hex spill_sha256.",
        slot="shared", phase0_readonly=True, mutating=False, idempotent_default=True, risk_tier="none",
        timeout_ms=5_000, queue_limit_ms=10_000,
        properties={
            "spill_sha256": {"type": "string", "description": "64-char lowercase hex spill identifier."},
            "subtree_root_id": {"type": "string", "description": "Optional node_id to slice subtree."},
            "max_depth": {"type": "integer", "minimum": 0, "maximum": 16, "description": "Subtree traversal depth."},
        },
        required=("spill_sha256",),
    ),
    _spec(
        "ui.assert_header",
        "Verify expected screen header text without mutating UI state.",
        slot="shared", phase0_readonly=True, mutating=False, idempotent_default=True, risk_tier="none",
        properties={
            "header": {"type": "string"},
            "text": {"type": "string"},
            "expected": {"type": "string"},
            "window_title": {"type": "string"},
            "max_nodes": {"type": "integer", "minimum": 10, "maximum": 250},
            **_COMMON_COORD_PROPS,
        },
    ),
    _spec(
        "ui.scroll_until_visible",
        "Scroll conservatively until a target UI element becomes visible (read-only navigation).",
        slot="shared", phase0_readonly=True, mutating=False, idempotent_default=True, risk_tier="none",
        timeout_ms=20_000, queue_limit_ms=45_000,
        properties={
            "text": {"type": "string"},
            "target": {"type": "string"},
            "content_desc": {"type": "string"},
            "desc": {"type": "string"},
            "resource_id": {"type": "string"},
            "node_ref": {"type": "string"},
            "ref": {"type": "string"},
            "max_scrolls": {"type": "integer", "minimum": 1, "maximum": 20},
            "max_nodes": {"type": "integer", "minimum": 10, "maximum": 250},
            "direction": {"type": "string", "enum": ["down", "up", "left", "right"]},
            **_COMMON_COORD_PROPS,
        },
    ),
    _spec(
        "swipe",
        "Scroll/swipe gesture. Phase 0 permits scroll swipes only (distance >= 120px, integral duration_ms >= 180).",
        slot="shared", phase0_readonly=True, mutating=False, idempotent_default=False, risk_tier="none",
        properties=_SWIPE_PROPS,
        required=("x1", "y1", "x2", "y2"),
    ),
    _spec(
        "ui.swipe",
        "Canonical v3 scroll/swipe gesture (Phase 0 requires distance >= 120px, integral duration_ms >= 180).",
        slot="shared", phase0_readonly=True, mutating=False, idempotent_default=False, risk_tier="none",
        properties=_SWIPE_PROPS,
        required=("x1", "y1", "x2", "y2"),
    ),
    _spec(
        "screenshot",
        "Capture a scaled JPEG screenshot of the target display.",
        slot="shared", phase0_readonly=True, mutating=False, idempotent_default=True, risk_tier="none",
        properties=_COMMON_COORD_PROPS,
    ),
    _spec(
        "ui.screenshot",
        "Canonical v3 screenshot capture of the target display.",
        slot="shared", phase0_readonly=True, mutating=False, idempotent_default=True, risk_tier="none",
        properties=_COMMON_COORD_PROPS,
    ),

    # --- Shared (Android + Desktop) mutating v3 tools (campaign-lease required) ---
    _spec(
        "deeplink",
        "Open a VIEW deep link URI (requires signed CampaignApprovalLease).",
        slot="shared", phase0_readonly=False, mutating=True, idempotent_default=False, risk_tier="low",
        properties={"uri": {"type": "string"}, "package": {"type": "string"}, **_COMMON_COORD_PROPS},
        required=("uri",),
    ),
    _spec(
        "app.deeplink",
        "Canonical v3 deep link open (requires signed CampaignApprovalLease).",
        slot="shared", phase0_readonly=False, mutating=True, idempotent_default=False, risk_tier="low",
        properties={"uri": {"type": "string"}, "url": {"type": "string"}, "package": {"type": "string"}, **_COMMON_COORD_PROPS},
    ),
    _spec(
        "tap",
        "Tap coordinates on target display (requires signed CampaignApprovalLease).",
        slot="shared", phase0_readonly=False, mutating=True, idempotent_default=False, risk_tier="low",
        properties=_TAP_PROPS, required=("x", "y"),
    ),
    _spec(
        "ui.tap",
        "Canonical v3 tap by coordinates or bounds (requires signed CampaignApprovalLease).",
        slot="shared", phase0_readonly=False, mutating=True, idempotent_default=False, risk_tier="low",
        properties=_TAP_PROPS,
    ),
    _spec(
        "ui.double_tap",
        "Double-tap coordinates or bounds (requires signed CampaignApprovalLease).",
        slot="shared", phase0_readonly=False, mutating=True, idempotent_default=False, risk_tier="low",
        properties=_TAP_PROPS,
    ),
    _spec(
        "ui.long_press",
        "Long-press coordinates or bounds (requires signed CampaignApprovalLease).",
        slot="shared", phase0_readonly=False, mutating=True, idempotent_default=False, risk_tier="low",
        properties={
            **_TAP_PROPS,
            "long_press_ms": {"type": "integer", "minimum": 100, "maximum": 5_000},
            "duration_ms": {"type": "integer", "minimum": 100, "maximum": 5_000},
        },
    ),
    _spec(
        "ui.drag",
        "Drag between coordinate pairs (requires signed CampaignApprovalLease).",
        slot="shared", phase0_readonly=False, mutating=True, idempotent_default=False, risk_tier="low",
        properties=_SWIPE_PROPS, required=("x1", "y1", "x2", "y2"),
    ),
    _spec(
        "type",
        "Inject Unicode text into focused input (requires signed CampaignApprovalLease).",
        slot="shared", phase0_readonly=False, mutating=True, idempotent_default=False, risk_tier="low",
        properties=_TEXT_PROPS, required=("text",),
    ),
    _spec(
        "ui.type",
        "Canonical v3 text input (requires signed CampaignApprovalLease).",
        slot="shared", phase0_readonly=False, mutating=True, idempotent_default=False, risk_tier="low",
        properties=_TEXT_PROPS, required=("text",),
    ),
    _spec(
        "ui.replace_text",
        "Atomically replace text inside focused field (requires signed CampaignApprovalLease).",
        slot="shared", phase0_readonly=False, mutating=True, idempotent_default=True, risk_tier="low",
        properties=_TEXT_PROPS, required=("text",),
    ),
    _spec(
        "clipboard.set",
        "Set bounded UTF-8 clipboard payload with optional SHA-256 verification and zero payload logging (requires signed CampaignApprovalLease).",
        slot="shared", phase0_readonly=False, mutating=True, idempotent_default=True, risk_tier="low",
        properties={
            "text": {"type": "string"},
            "expected_sha256": {"type": "string"},
            "sensitive": {"type": "boolean"},
            "verify": {"type": "boolean"},
            **_COMMON_COORD_PROPS,
        },
        required=("text",),
    ),
    _spec(
        "ui.paste_text",
        "Paste bounded UTF-8 text into focused input or WebView/CodeMirror editor (requires signed CampaignApprovalLease).",
        slot="shared", phase0_readonly=False, mutating=True, idempotent_default=False, risk_tier="low",
        properties={
            **_TEXT_PROPS,
            "select_all_and_paste": {"type": "boolean"},
            "select_all": {"type": "boolean"},
            "fallback_key_paste": {"type": "boolean"},
            "expected_sha256": {"type": "string"},
        },
        required=("text",),
    ),
    _spec(
        "key",
        "Send key, modifier chord (e.g. Ctrl+A/Ctrl+V), select_all, or bounded key repeat/sequence (requires signed CampaignApprovalLease).",
        slot="shared", phase0_readonly=False, mutating=True, idempotent_default=False, risk_tier="low",
        properties={
            "keycode": {"type": "string"},
            "key": {"type": "string"},
            "modifiers": {"type": "array", "items": {"type": "string"}},
            "meta": {"type": "array", "items": {"type": "string"}},
            "repeat": {"type": "integer", "minimum": 1, "maximum": 64},
            "repeat_delay_ms": {"type": "integer", "minimum": 0, "maximum": 250},
            "select_all": {"type": "boolean"},
            "sequence": {"type": "array", "items": {"type": "object"}},
            **_COMMON_COORD_PROPS,
        },
    ),
    _spec(
        "ui.key",
        "Canonical v3 key, modifier chord, select_all, or bounded key repeat/sequence (requires signed CampaignApprovalLease).",
        slot="shared", phase0_readonly=False, mutating=True, idempotent_default=False, risk_tier="low",
        properties={
            "keycode": {"type": "string"},
            "key": {"type": "string"},
            "modifiers": {"type": "array", "items": {"type": "string"}},
            "meta": {"type": "array", "items": {"type": "string"}},
            "repeat": {"type": "integer", "minimum": 1, "maximum": 64},
            "repeat_delay_ms": {"type": "integer", "minimum": 0, "maximum": 250},
            "select_all": {"type": "boolean"},
            "sequence": {"type": "array", "items": {"type": "object"}},
            **_COMMON_COORD_PROPS,
        },
    ),
    _spec(
        "ui.if_present_tap",
        "Conditionally tap a matching node if currently present (requires signed CampaignApprovalLease).",
        slot="shared", phase0_readonly=False, mutating=True, idempotent_default=False, risk_tier="low",
        properties={
            "text": {"type": "string"},
            "target": {"type": "string"},
            "content_desc": {"type": "string"},
            "desc": {"type": "string"},
            "resource_id": {"type": "string"},
            "node_ref": {"type": "string"},
            "ref": {"type": "string"},
            "exact": {"type": "boolean"},
            "max_nodes": {"type": "integer", "minimum": 10, "maximum": 250},
            **_COMMON_COORD_PROPS,
        },
    ),
    _spec(
        "guide.annotate",
        "Render click-through guide overlay annotations (requires signed CampaignApprovalLease).",
        slot="shared", phase0_readonly=False, mutating=True, idempotent_default=True, risk_tier="low",
        properties={
            "label": {"type": "string"},
            "annotations": {"type": "array", "items": {"type": "object"}},
            **_COMMON_COORD_PROPS,
        },
    ),
    _spec(
        "guide.clear",
        "Clear active click-through guide overlay annotations (requires signed CampaignApprovalLease).",
        slot="shared", phase0_readonly=False, mutating=True, idempotent_default=True, risk_tier="none",
        properties=_COMMON_COORD_PROPS,
    ),

    # --- Desktop-only Phase 0 read-only tools ---
    _spec(
        "desktop.window_list",
        "List non-blocked desktop application windows.",
        slot="desktop", phase0_readonly=True, mutating=False, idempotent_default=True, risk_tier="none",
    ),
    _spec(
        "desktop.readiness",
        "Return secret-free desktop accessibility/portal/backend readiness probe.",
        slot="desktop", phase0_readonly=True, mutating=False, idempotent_default=True, risk_tier="none",
    ),
    _spec(
        "browser.open",
        "Open or attach a browser automation session (isolated, persistent_profile, or live_attach).",
        slot="desktop", phase0_readonly=True, mutating=False, idempotent_default=True, risk_tier="none",
        properties={
            "url": {"type": "string"},
            "headless": {"type": "boolean"},
            "mode": {"type": "string", "enum": ["isolated", "persistent_profile", "live_attach"]},
            "engine": {"type": "string", "enum": ["auto", "playwright", "shaft-mcp", "shaft-cli"]},
            "browser_channel": {"type": "string", "enum": ["auto", "chrome", "chromium", "edge", "brave"]},
            "tab_policy": {"type": "string", "enum": ["new_tab", "active_tab", "foreground"]},
            "profile_name": {"type": "string"},
            "attach_url": {"type": "string"},
            "ws_url": {"type": "string"},
            "session_name": {"type": "string"},
            "allowed_domains": {"type": "array", "items": {"type": "string"}},
            "prohibited_domains": {"type": "array", "items": {"type": "string"}},
            "require_self_healing": {"type": "boolean"},
            "require_visual_oculix": {"type": "boolean"},
        },
    ),
    _spec(
        "browser.tabs",
        "List open browser tabs with OAuth-scrubbed URLs, redacted titles, and agent-ownership flags (omitting blocked_apps).",
        slot="desktop", phase0_readonly=True, mutating=False, idempotent_default=True, risk_tier="none",
    ),
    _spec(
        "browser.dom",
        "Read sanitized modal-prioritized ARIA/DOM snapshot with generation-fenced @eN refs from active browser session.",
        slot="desktop", phase0_readonly=True, mutating=False, idempotent_default=True, risk_tier="none",
        properties={
            "max_nodes": {"type": "integer", "minimum": 10, "maximum": 500},
            "max_elements": {"type": "integer", "minimum": 10, "maximum": 500},
        },
    ),
    _spec(
        "browser.screenshot",
        "Capture viewport screenshot with optional off-DOM SoM bounding-box overlay (Runtime.enable forbidden).",
        slot="desktop", phase0_readonly=True, mutating=False, idempotent_default=True, risk_tier="none",
        properties={
            "som_boxes": {"type": "array", "items": {"type": "object"}},
        },
    ),
    _spec(
        "browser.wait_for",
        "Bounded passive wait (<= 30,000 ms) for selector, ARIA role/name, URL pattern, or network quiescence.",
        slot="desktop", phase0_readonly=True, mutating=False, idempotent_default=True, risk_tier="none",
        timeout_ms=30_000, queue_limit_ms=60_000,
        properties={
            "selector": {"type": "string"},
            "role": {"type": "string"},
            "name": {"type": "string"},
            "url_pattern": {"type": "string"},
            "network_idle": {"type": "boolean"},
            "timeout_ms": {"type": "integer", "minimum": 1, "maximum": 30_000},
        },
    ),
    _spec(
        "browser.close",
        "Close agent-owned tabs and detach CDP in live_attach, or close and reap spawned browser in persistent_profile/isolated.",
        slot="desktop", phase0_readonly=True, mutating=False, idempotent_default=True, risk_tier="none",
    ),

    # --- Desktop-only mutating v3 tools (campaign-lease required) ---
    _spec(
        "browser.navigate",
        "Navigate active browser session to an allowed http(s) URL (requires signed CampaignApprovalLease).",
        slot="desktop", phase0_readonly=False, mutating=True, idempotent_default=False, risk_tier="low",
        properties={"url": {"type": "string"}}, required=("url",),
    ),
    _spec(
        "browser.act",
        "Perform a browser DOM action such as click, fill, replace_text, press, hover, select, check, or scroll (requires signed CampaignApprovalLease).",
        slot="desktop", phase0_readonly=False, mutating=True, idempotent_default=False, risk_tier="low",
        properties={
            "action": {"type": "string", "enum": ["click", "fill", "replace_text", "press", "hover", "select", "check", "scroll"]},
            "selector": {"type": "string"},
            "ref": {"type": "string"},
            "role": {"type": "string"},
            "name": {"type": "string"},
            "value": {"type": "string"},
            "text": {"type": "string"},
            "secret_ref": {"type": "string"},
            "allowed_origin": {"type": "string"},
        },
        required=("action",),
    ),
    _spec(
        "browser.upload_file",
        "Attach workspace-confined regular file(s) via ignore_guard + O_NOFOLLOW + S_ISREG (requires signed CampaignApprovalLease).",
        slot="desktop", phase0_readonly=False, mutating=True, idempotent_default=False, risk_tier="high",
        timeout_ms=30_000, queue_limit_ms=60_000,
        properties={
            "selector": {"type": "string"},
            "ref": {"type": "string"},
            "path": {"type": "string"},
            "paths": {"type": "array", "items": {"type": "string"}, "minItems": 1, "maxItems": 32},
        },
    ),
    _spec(
        "browser.storage_save",
        "Persist 0600 browser storage_state in isolated/persistent_profile mode (hard-denied in live_attach; requires signed CampaignApprovalLease).",
        slot="desktop", phase0_readonly=False, mutating=True, idempotent_default=False, risk_tier="high",
        properties={"path": {"type": "string"}}, required=("path",),
    ),
    _spec(
        "browser.storage_load",
        "Load 0600 browser storage_state in isolated/persistent_profile mode (hard-denied in live_attach; requires signed CampaignApprovalLease).",
        slot="desktop", phase0_readonly=False, mutating=True, idempotent_default=False, risk_tier="high",
        properties={"path": {"type": "string"}}, required=("path",),
    ),
    _spec(
        "browser.trace_start",
        "Start bounded 0700 CDP performance/CWV trace via CdpTraceCollector (requires signed CampaignApprovalLease).",
        slot="desktop", phase0_readonly=False, mutating=True, idempotent_default=False, risk_tier="low",
        properties={"out_dir": {"type": "string"}, "name": {"type": "string"}}, required=("out_dir",),
    ),
    _spec(
        "browser.trace_stop",
        "Stop active CDP trace and reset Debugger.setAsyncCallStackDepth to 0 (requires signed CampaignApprovalLease).",
        slot="desktop", phase0_readonly=False, mutating=True, idempotent_default=True, risk_tier="low",
    ),
    _spec(
        "desktop.focus_window",
        "Focus a desktop window on foreground display (requires signed CampaignApprovalLease).",
        slot="desktop", phase0_readonly=False, mutating=True, idempotent_default=True, risk_tier="high",
        properties={"window_title": {"type": "string"}, "window_id": {"type": "string"}},
    ),
    _spec(
        "desktop.act_background",
        "Execute a non-focus-stealing desktop background UI action (requires signed CampaignApprovalLease).",
        slot="desktop", phase0_readonly=False, mutating=True, idempotent_default=False, risk_tier="low",
        properties={
            "action": {"type": "string"},
            "window_title": {"type": "string"},
            "selector": {"type": "string"},
            "text": {"type": "string"},
            **_COMMON_COORD_PROPS,
        },
    ),
    _spec(
        "desktop.guide_annotate",
        "Render desktop click-through guide overlay annotations (requires signed CampaignApprovalLease).",
        slot="desktop", phase0_readonly=False, mutating=True, idempotent_default=True, risk_tier="low",
        properties={
            "label": {"type": "string"},
            "annotations": {"type": "array", "items": {"type": "object"}},
        },
    ),
    _spec(
        "cli.exec_scoped",
        "Execute scoped argv list with shell=False inside workspace root (requires signed CampaignApprovalLease).",
        slot="desktop", phase0_readonly=False, mutating=True, idempotent_default=False, risk_tier="high",
        timeout_ms=30_000, queue_limit_ms=60_000,
        properties={
            "argv": {"type": "array", "items": {"type": "string"}, "minItems": 1},
            "cwd": {"type": "string"},
        },
        required=("argv",),
    ),
    _spec(
        "subordinate.cancel",
        "Stop only the named subordinate child and keep the parent session.",
        slot="desktop", phase0_readonly=False, mutating=True, idempotent_default=True, risk_tier="high",
        properties={
            "child_id": {"type": "string"},
            "parent_session_id": {"type": "string"},
            "transport": {"type": "string"},
            "parent_stop": {"type": "boolean"},
        },
        required=("child_id",),
    ),
    _spec(
        "workspace.shadow_restore",
        "Restore a named local shadow snapshot and return a readback digest.",
        slot="desktop", phase0_readonly=False, mutating=True, idempotent_default=True, risk_tier="high",
        properties={
            "snapshot_id": {"type": "string"},
            "transport": {"type": "string"},
        },
        required=("snapshot_id",),
    ),
    _spec(
        "memfs.recompile",
        "Recompile the local MemFS projection without uploading a cloud key.",
        slot="desktop", phase0_readonly=False, mutating=True, idempotent_default=True, risk_tier="low",
        properties={"transport": {"type": "string"}, "cloud_key_upload": {"type": "boolean"}},
    ),
    _spec(
        "otel.loop_halt",
        "Trip the local OTel runaway-loop circuit breaker. No remote tunnel.",
        slot="desktop", phase0_readonly=False, mutating=True, idempotent_default=True, risk_tier="high",
        properties={"transport": {"type": "string"}, "remote_tunnel": {"type": "boolean"}},
    ),

    # --- Desktop-only host-brokered GitHub RPC tools (outside #148 bwrap) ---
    _spec(
        "github.repo_metadata",
        "Read-only host-brokered GitHub repo, issues, pulls, labels, and GraphQL issueTypes/blockedBy lookup over IPv4 keep-alive (raw token never enters bwrap).",
        slot="desktop", phase0_readonly=True, mutating=False, idempotent_default=True, risk_tier="none",
        timeout_ms=15_000, queue_limit_ms=30_000,
        properties={
            "owner": {"type": "string", "description": "GitHub repository owner/org slug."},
            "repo": {"type": "string", "description": "GitHub repository name slug."},
            "include": {
                "type": "array",
                "items": {"type": "string", "enum": ["repo", "issues", "pulls", "labels", "issue_types", "blocked_by"]},
                "description": "Read-only metadata sections to fetch.",
            },
            "state": {"type": "string", "enum": ["open", "closed", "all"]},
            "per_page": {"type": "integer", "minimum": 1, "maximum": 100},
            "issue_number": {"type": "integer", "minimum": 1},
        },
        required=("owner", "repo"),
    ),
    _spec(
        "github.issue_batch",
        "Lease-gated host-brokered GitHub issue-tracker batch (requires signed CampaignApprovalLease pinning allowed_repos & operation counts; forbids /git/*, /contents/*, merges, actions, hooks).",
        slot="desktop", phase0_readonly=False, mutating=True, idempotent_default=False, risk_tier="high",
        timeout_ms=30_000, queue_limit_ms=60_000,
        properties={
            "owner": {"type": "string", "description": "GitHub repository owner/org slug."},
            "repo": {"type": "string", "description": "GitHub repository name slug."},
            "operations": {
                "type": "array",
                "items": {"type": "object", "additionalProperties": True},
                "minItems": 1,
                "maxItems": 50,
                "description": "Allowlisted issue-tracker operations only (create_issue, update_issue, set_labels, graphql_issue_op).",
            },
            "dry_run": {"type": "boolean"},
        },
        required=("owner", "repo", "operations"),
    ),

    # --- Desktop-only SHAFT MCP gateway tools ---
    _spec(
        "shaft.list_toolsets",
        "List available SHAFT MCP toolsets from the desktop gateway catalog.",
        slot="desktop", phase0_readonly=True, mutating=False, idempotent_default=True, risk_tier="none",
        timeout_ms=5_000, queue_limit_ms=10_000,
    ),
    _spec(
        "shaft.find_tools",
        "Search SHAFT MCP tools by optional query, toolset filter, and limit.",
        slot="desktop", phase0_readonly=True, mutating=False, idempotent_default=True, risk_tier="none",
        timeout_ms=5_000, queue_limit_ms=10_000,
        properties={
            "query": {"type": "string", "description": "Optional search query matching tool name, summary, or tags."},
            "toolset": {"type": "string", "description": "Optional SHAFT toolset filter."},
            "limit": {"type": "integer", "minimum": 1, "maximum": 100, "description": "Maximum matching tools to return."},
        },
    ),
    _spec(
        "shaft.describe_tool",
        "Return schema and mutability metadata for one named SHAFT MCP tool.",
        slot="desktop", phase0_readonly=True, mutating=False, idempotent_default=True, risk_tier="none",
        timeout_ms=5_000, queue_limit_ms=10_000,
        properties={
            "name": {"type": "string", "description": "Canonical SHAFT tool name to describe."},
        },
        required=("name",),
    ),
    _spec(
        "shaft.call_tool",
        "Invoke a SHAFT MCP tool via the desktop gateway (fail-closed mutating default; requires signed CampaignApprovalLease unless local tool-index.json v1.1 proves READ_ONLY at runtime).",
        slot="desktop", phase0_readonly=False, mutating=True, idempotent_default=False, risk_tier="high",
        timeout_ms=30_000, queue_limit_ms=60_000,
        properties={
            "tool": {"type": "string", "description": "Canonical SHAFT tool name to invoke."},
            "args": {"type": "object", "additionalProperties": True, "description": "Tool-specific JSON arguments bound into steps_sha256."},
        },
        required=("tool",),
    ),

    # --- Campaign gateway orchestration tools ---
    _spec(
        "campaign.plan_dry_run",
        "Run deterministic offline risk classification & digest preview over a candidate plan (0 approvals, 0 mutations).",
        slot="campaign", phase0_readonly=True, mutating=False, idempotent_default=True, risk_tier="none",
        timeout_ms=5_000, queue_limit_ms=15_000,
        properties={
            "plan": {"type": "object", "description": "Candidate campaign plan with steps, item_groups, or waves."},
            "slot": {"type": "string", "enum": ["mobile", "desktop"]},
        },
        required=("plan",),
    ),
    _spec(
        "campaign.execute_approved",
        "Execute one approved campaign under a signed CampaignApprovalLease (MAX_APPROVALS=1 execution gate; 0 mid/post prompts).",
        slot="campaign", phase0_readonly=False, mutating=True, idempotent_default=False, risk_tier="high",
        timeout_ms=60_000, queue_limit_ms=120_000,
        properties={
            "campaign_lease": {"type": "object", "description": "Signed execution-gate CampaignApprovalLease."},
            "item_groups": {"type": "array", "items": {"type": "object"}},
            "steps": {"type": "array", "items": {"type": "object"}},
        },
        required=("campaign_lease",),
    ),
    _spec(
        "investigate_readonly",
        "Phase 0 silent read-only UI/device investigation (0 approvals; mutations forbidden).",
        slot="campaign", phase0_readonly=True, mutating=False, idempotent_default=True, risk_tier="none",
        timeout_ms=30_000, queue_limit_ms=60_000,
        properties={
            "steps": {
                "type": "array",
                "items": {"type": "object"},
                "description": "Read-only inspection steps (ping, start_bg, tree, ui.wait_idle, scroll swipe, screenshot, device.capabilities, device.guide, stop_bg).",
            },
        },
        required=("steps",),
    ),
    _spec(
        "execute_approved_campaign",
        "Phase 2+3 single consolidated execution under 1 upfront CampaignApprovalLease with SKIP_AND_DEFER_TO_END_REPORT and guaranteed stop_bg.",
        slot="campaign", phase0_readonly=False, mutating=True, idempotent_default=False, risk_tier="high",
        timeout_ms=60_000, queue_limit_ms=120_000,
        properties={
            "campaign_lease": {"type": "object", "description": "Signed single-approval CampaignApprovalLease (MAX_APPROVALS=1)."},
            "item_groups": {"type": "array", "items": {"type": "object"}, "description": "Approved item_groups[] with preconditions and steps."},
        },
        required=("campaign_lease", "item_groups"),
    ),
    # --- Desktop live / graph / capture / NLE tools ---
    _spec(
        "codegraph.explore",
        "Phase 0 read-only workstation ChaosGraph explore over the off-repo 0600 registry.",
        slot="desktop", phase0_readonly=True, mutating=False, idempotent_default=True, risk_tier="none",
        timeout_ms=5_000, queue_limit_ms=10_000,
        properties={"query": {"type": "string"}, "repo_id": {"type": "string"}},
    ),
    _spec(
        "desktop.capture_look",
        "Phase 0 zero-shell sandboxed contact-sheet preview (3x2 or 4x3, width <= 1280) cached under .chaos-control/cache/look.",
        slot="desktop", phase0_readonly=True, mutating=False, idempotent_default=True, risk_tier="none",
        timeout_ms=15_000, queue_limit_ms=30_000,
        properties={
            "input_path": {"type": "string", "description": "Regular media clip path inside allowed_roots."},
            "allowed_roots": {"type": "array", "items": {"type": "string"}, "description": "Optional strict-narrowing subset of executor trusted workspace/capture roots."},
            "tiles": {"type": "string", "enum": ["3x2", "4x3"]},
            "width": {"type": "integer", "minimum": 160, "maximum": 1280},
            "no_timecode": {"type": "boolean"},
            "step_timeout_s": {"type": "number", "minimum": 1, "maximum": 60},
        },
        required=("input_path",),
    ),
    _spec(
        "desktop.capture_status",
        "Phase 0 OBS loopback capture readiness: scene, MKV crash-safe container, mute, free space.",
        slot="desktop", phase0_readonly=True, mutating=False, idempotent_default=True, risk_tier="none",
        timeout_ms=5_000, queue_limit_ms=10_000,
    ),
    _spec(
        "desktop.capture_trim",
        "Lease-gated zero-shell sandboxed clip trimmer with output_is_input collision guard and S:M output_identity receipt.",
        slot="desktop", phase0_readonly=False, mutating=True, idempotent_default=False, risk_tier="low",
        timeout_ms=30_000, queue_limit_ms=90_000,
        properties={
            "input_path": {"type": "string"},
            "output_path": {"type": "string"},
            "allowed_roots": {"type": "array", "items": {"type": "string"}, "description": "Optional strict-narrowing subset of executor trusted workspace/capture roots."},
            "start_s": {"type": "number", "minimum": 0},
            "end_s": {"type": "number", "minimum": 0},
            "duration_s": {"type": "number", "minimum": 0},
            "mode": {"type": "string", "enum": ["lossless", "accurate"]},
            "overwrite": {"type": "boolean"},
            "prefer_hw": {"type": "boolean"},
            "pixel_transfer": {"type": "string"},
            "step_timeout_s": {"type": "number", "minimum": 1, "maximum": 60},
        },
        required=("input_path", "output_path", "start_s"),
    ),
    _spec(
        "desktop.gpu_readiness",
        "Phase 0 read-only GPU/VRAM/thermal telemetry and CPU-only local-model sizer. Never wakes GPU compute.",
        slot="desktop", phase0_readonly=True, mutating=False, idempotent_default=True, risk_tier="none",
        timeout_ms=5_000, queue_limit_ms=10_000,
    ),
    _spec(
        "desktop.observe",
        "Low-latency live desktop observation with HUD exclusion and optional scene_revision.",
        slot="desktop", phase0_readonly=True, mutating=False, idempotent_default=True, risk_tier="none",
        timeout_ms=5_000, queue_limit_ms=10_000,
        properties={
            "if_changed": {"type": "boolean"},
            "scene_revision": {"type": "integer"},
            "since_tree_sha256": {"type": "string"},
            "max_inline_bytes": {"type": "integer", "minimum": 256, "maximum": 65536},
            "window_id": {"type": "string"},
        },
    ),
    _spec(
        "desktop.reconcile_fingerprint",
        "Phase 0 post-timeout target-fingerprint probe. Read-only; never retries mutations.",
        slot="desktop", phase0_readonly=True, mutating=False, idempotent_default=True, risk_tier="none",
        timeout_ms=5_000, queue_limit_ms=10_000,
    ),
    _spec(
        "desktop.act",
        "Live desktop motor action. Single-step MCP mutation remains forbidden without CampaignApprovalLease.",
        slot="desktop", phase0_readonly=False, mutating=True, idempotent_default=False, risk_tier="high",
        timeout_ms=10_000, queue_limit_ms=30_000,
        properties={"action": {"type": "string"}, "scene_revision": {"type": "integer"}},
    ),
    _spec(
        "desktop.capture_mark",
        "Append a timestamped EDL marker during a leased OBS capture.",
        slot="desktop", phase0_readonly=False, mutating=True, idempotent_default=False, risk_tier="low",
        properties={"label": {"type": "string"}},
        required=("label",),
    ),
    _spec(
        "desktop.capture_start",
        "Start loopback OBS multi-track MKV capture under CampaignApprovalLease.",
        slot="desktop", phase0_readonly=False, mutating=True, idempotent_default=False, risk_tier="low",
    ),
    _spec(
        "desktop.capture_stop",
        "Stop OBS capture, write edl.json, and verify teardown StopRecord.",
        slot="desktop", phase0_readonly=False, mutating=True, idempotent_default=True, risk_tier="low",
    ),
    _spec(
        "desktop.nle_batch",
        "Root-confined headless NLE/ffmpeg batch with VRAM and thermal gates.",
        slot="desktop", phase0_readonly=False, mutating=True, idempotent_default=False, risk_tier="high",
        timeout_ms=60_000, queue_limit_ms=120_000,
        properties={"binary": {"type": "string"}, "args": {"type": "array", "items": {"type": "string"}}},
        required=("binary",),
    ),
    _spec(
        "vault.fill",
        "Blind origin-bound credential fill from 0600 vault store (runtime derives focused origin; cache_policy=NEVER; logs redacted to [vault]).",
        slot="desktop", phase0_readonly=False, mutating=True, idempotent_default=False, risk_tier="high",
        timeout_ms=10_000, queue_limit_ms=30_000,
        properties={
            "key": {"type": "string", "description": "Vault entry key name only (never raw secret)."},
            "selector": {"type": "string", "description": "Target input selector."},
            "window_title": {"type": "string", "description": "Target window title hint for blocked-app check."},
        },
        required=("key",),
    ),
    _spec(
        "vault.enter_pin",
        "Blind origin-bound numeric PIN entry from 0600 vault store (runtime derives focused origin; cache_policy=NEVER; logs redacted to [vault]).",
        slot="desktop", phase0_readonly=False, mutating=True, idempotent_default=False, risk_tier="high",
        timeout_ms=10_000, queue_limit_ms=30_000,
        properties={
            "key": {"type": "string", "description": "Vault PIN entry key name only (never raw PIN)."},
            "selector": {"type": "string", "description": "Target input selector."},
            "window_title": {"type": "string", "description": "Target window title hint for blocked-app check."},
        },
        required=("key",),
    ),
    _spec(
        "overlay.annotate",
        "Live overlay annotation. Blocked during ADR-007 REVIEWING to prevent Confirm-sheet spoofing.",
        slot="desktop", phase0_readonly=False, mutating=True, idempotent_default=True, risk_tier="low",
        properties={"label": {"type": "string"}},
    ),
    _spec(
        "session.status",
        "Read-only live session status including pause, stop, and REVIEWING.",
        slot="campaign", phase0_readonly=True, mutating=False, idempotent_default=True, risk_tier="none",
        timeout_ms=5_000, queue_limit_ms=10_000,
    ),
    _spec(
        "session.resume",
        "Read-only live session resume probe. Cannot clear pause, stop, or REVIEWING.",
        slot="campaign", phase0_readonly=True, mutating=False, idempotent_default=True, risk_tier="none",
        timeout_ms=5_000, queue_limit_ms=10_000,
    ),
    _spec(
        "session.stop",
        "Out-of-band live session stop. Priority-preempted ahead of in-flight MCP requests.",
        slot="campaign", phase0_readonly=True, mutating=False, idempotent_default=True, risk_tier="none",
        timeout_ms=5_000, queue_limit_ms=10_000,
    ),
    # Live E2EE screen streaming (shared mobile + desktop)
    _spec(
        "stream.start",
        "Start an E2EE live screen stream session with single-writer lock and optional interactive control.",
        slot="shared", phase0_readonly=False, mutating=True, idempotent_default=False, risk_tier="low",
        properties={
            "host_device_id": {"type": "string", "description": "Target host peer device_id."},
            "viewer_device_id": {"type": "string", "description": "Viewer peer device_id."},
            "requested_fps": {"type": "integer", "description": "Target FPS tier (30, 60, 90, 120)."},
            "request_control": {"type": "boolean", "description": "Request single-writer interactive input lock."},
            "projection_token_id": {"type": "string", "description": "Optional Android 14+ single-use MediaProjection consent token ID."},
        },
    ),
    _spec(
        "stream.stop",
        "Stop an active E2EE live screen stream and release any held control writer lock (0 fps idle rest).",
        slot="shared", phase0_readonly=True, mutating=False, idempotent_default=True, risk_tier="none",
        properties={
            "host_device_id": {"type": "string", "description": "Target host peer device_id."},
            "viewer_device_id": {"type": "string", "description": "Viewer peer device_id."},
        },
    ),
    _spec(
        "stream.status",
        "Read-only status of live screen stream state, FPS, transport, writer lock, and generation_epoch.",
        slot="shared", phase0_readonly=True, mutating=False, idempotent_default=True, risk_tier="none",
        properties={
            "host_device_id": {"type": "string", "description": "Target host peer device_id."},
        },
    ),
    _spec(
        "stream.frame",
        "Fetch latest live screen stream frame metadata/payload (honors FLAG_SECURE and 0 fps idle rest).",
        slot="shared", phase0_readonly=True, mutating=False, idempotent_default=True, risk_tier="none",
        properties={
            "host_device_id": {"type": "string", "description": "Target host peer device_id."},
            "viewer_device_id": {"type": "string", "description": "Viewer peer device_id."},
            "max_width": {"type": "integer", "description": "Optional scaled frame width."},
            "quality": {"type": "integer", "description": "Optional JPEG quality (20..95)."},
        },
    ),
    _spec(
        "stream.input",
        "Inject normalized remote input into an active live screen stream (requires writer lock and matching generation_epoch).",
        slot="shared", phase0_readonly=False, mutating=True, idempotent_default=False, risk_tier="high",
        properties={
            "host_device_id": {"type": "string", "description": "Target host peer device_id."},
            "sender_device_id": {"type": "string", "description": "Active writer peer device_id."},
            "action": {"type": "string", "description": "Input action (tap, swipe, move, click, key, text)."},
            "norm_x": {"type": "number", "description": "Normalized X coordinate in [0.0, 1.0]."},
            "norm_y": {"type": "number", "description": "Normalized Y coordinate in [0.0, 1.0]."},
            "generation_epoch": {"type": "integer", "description": "Active generation_epoch for takeover fencing."},
        },
    ),
    # Desktop host live mirror commands (cross_os_media_input_bridge + input_takeover)
    _spec(
        "mirror.start",
        "Start desktop host live screen mirroring via cross_os_media_input_bridge with HUD exclusion.",
        slot="desktop", phase0_readonly=False, mutating=True, idempotent_default=False, risk_tier="low",
        properties={
            "viewer_device_id": {"type": "string", "description": "Viewer peer device_id."},
            "display_id": {"type": "string", "description": "Optional monitor display_id."},
            "requested_fps": {"type": "integer", "description": "Target FPS tier (30, 60, 90, 120)."},
            "request_control": {"type": "boolean", "description": "Request single-writer interactive control lock."},
        },
    ),
    _spec(
        "mirror.stop",
        "Stop desktop host live mirroring and release interactive control lock.",
        slot="desktop", phase0_readonly=True, mutating=False, idempotent_default=True, risk_tier="none",
        properties={
            "viewer_device_id": {"type": "string", "description": "Optional viewer peer device_id."},
        },
    ),
    _spec(
        "mirror.status",
        "Read-only status of desktop host mirror pipeline, encoder, active writer, and generation_epoch.",
        slot="desktop", phase0_readonly=True, mutating=False, idempotent_default=True, risk_tier="none",
    ),
    _spec(
        "mirror.frame",
        "Capture a HUD-excluded live desktop mirror frame.",
        slot="desktop", phase0_readonly=True, mutating=False, idempotent_default=True, risk_tier="none",
        properties={
            "display_id": {"type": "string", "description": "Optional monitor display_id."},
            "viewer_device_id": {"type": "string", "description": "Optional viewer peer device_id."},
        },
    ),
    _spec(
        "mirror.input",
        "Inject CSPRNG-tagged synthetic pointer/key input onto mirrored desktop (fenced by GenerationEpochGuard).",
        slot="desktop", phase0_readonly=False, mutating=True, idempotent_default=False, risk_tier="high",
        properties={
            "display_id": {"type": "string", "description": "Target monitor display_id."},
            "action": {"type": "string", "description": "Input action (click, move, key, type, scroll)."},
            "norm_x": {"type": "number", "description": "Normalized X coordinate in [0.0, 1.0]."},
            "norm_y": {"type": "number", "description": "Normalized Y coordinate in [0.0, 1.0]."},
            "generation_epoch": {"type": "integer", "description": "Active generation_epoch."},
        },
    ),
    # Remote headed ChaosTerminal window launcher (ADR-006, shell=False, systemd-preserving)
    _spec(
        "terminal.launch_headed",
        "Launch a visible headed terminal window (with tmux/PTY backing, shell=False scoped argv, systemd-preserving).",
        slot="desktop", phase0_readonly=False, mutating=True, idempotent_default=False, risk_tier="high",
        properties={
            "session_id": {"type": "string", "description": "Optional logical session identifier."},
            "argv": {"type": "array", "items": {"type": "string"}, "description": "Scoped executable argv (shell=False)."},
            "cwd": {"type": "string", "description": "Working directory inside workspace."},
            "emulator": {"type": "string", "description": "Optional preferred terminal emulator name."},
            "title": {"type": "string", "description": "Optional terminal window title."},
            "ready_marker": {"type": "string", "description": "Optional readiness marker string to detect."},
            "initial_input": {"type": "string", "description": "Optional initial input sent once ready."},
            "generation_epoch": {"type": "integer", "description": "Optional generation_epoch."},
        },
    ),
    _spec(
        "terminal.send",
        "Send input text/keys to a launched headed terminal session (fenced by generation_epoch).",
        slot="desktop", phase0_readonly=False, mutating=True, idempotent_default=False, risk_tier="high",
        properties={
            "session_id": {"type": "string", "description": "Target terminal session_id."},
            "text": {"type": "string", "description": "Input text to deliver to the session."},
            "append_newline": {"type": "boolean", "description": "Append newline after text (default true)."},
            "generation_epoch": {"type": "integer", "description": "Active generation_epoch."},
        },
        required=("session_id", "text"),
    ),
    _spec(
        "terminal.capture",
        "Read-only capture of bounded output lines and ready_marker status from a headed terminal session.",
        slot="desktop", phase0_readonly=True, mutating=False, idempotent_default=True, risk_tier="none",
        properties={
            "session_id": {"type": "string", "description": "Target terminal session_id."},
            "max_lines": {"type": "integer", "description": "Maximum lines to capture (default 120)."},
        },
        required=("session_id",),
    ),
    _spec(
        "terminal.state",
        "Read-only state inspection for a headed terminal session or all active sessions.",
        slot="desktop", phase0_readonly=True, mutating=False, idempotent_default=True, risk_tier="none",
        properties={
            "session_id": {"type": "string", "description": "Optional target terminal session_id."},
        },
    ),
    _spec(
        "terminal.close",
        "Non-destructively close/detach a headed terminal session without disturbing systemd services.",
        slot="desktop", phase0_readonly=False, mutating=True, idempotent_default=True, risk_tier="low",
        properties={
            "session_id": {"type": "string", "description": "Target terminal session_id."},
        },
        required=("session_id",),
    ),

    # --- Shared (Android + Desktop) Chaos VR Dad Co-Pilot mTLS safety controls (ADR-003/ADR-007) ---
    _spec(
        "vr.copilot.status",
        "Phase 0 read-only readback of paired Chaos VR session duration, <= 82 dBA audio headroom, and rest-sanctuary state over mTLS.",
        slot="shared", phase0_readonly=True, mutating=False, idempotent_default=True, risk_tier="none",
        timeout_ms=5_000, queue_limit_ms=10_000,
        properties={
            "peer_id": {"type": "string", "description": "Optional paired Chaos VR peer identifier."},
            "include_audio_headroom": {"type": "boolean", "description": "Include <= 82 dBA audio headroom breakdown."},
        },
    ),
    _spec(
        "vr.copilot.pause",
        "Pause or resume an active Chaos VR session remotely over mTLS (requires signed ChaosEnvelope v3 + ADR-003 CampaignApprovalLease).",
        slot="shared", phase0_readonly=False, mutating=True, idempotent_default=True, risk_tier="low",
        timeout_ms=5_000, queue_limit_ms=15_000,
        properties={
            "paused": {"type": "boolean", "description": "True to pause active VR playback, False to resume."},
            "reason": {"type": "string", "description": "Optional parent-supplied short ASCII audit reason."},
        },
    ),
    _spec(
        "vr.copilot.rest_sanctuary",
        "Trigger the 20-20-20 eye-rest sanctuary break on a paired Chaos VR peer over mTLS (requires signed ChaosEnvelope v3 + ADR-003 CampaignApprovalLease).",
        slot="shared", phase0_readonly=False, mutating=True, idempotent_default=True, risk_tier="low",
        timeout_ms=5_000, queue_limit_ms=15_000,
        properties={
            "duration_s": {"type": "integer", "minimum": 20, "maximum": 60, "description": "Eye-rest countdown duration in seconds (20..60)."},
            "sanctuary_world": {"type": "string", "description": "Optional sanctuary horizon world ID (default 09-zen-lantern-courtyard)."},
            "reason": {"type": "string", "description": "Optional parent-supplied short ASCII audit reason."},
        },
    ),
)

TOOL_SPECS: tuple[ToolSpec, ...] = tuple(sorted(_RAW_SPECS, key=lambda spec: spec.name))
TOOLS_BY_NAME: dict[str, ToolSpec] = {spec.name: spec for spec in TOOL_SPECS}
MCP_SAFE_TOOL_NAMES: frozenset[str] = frozenset(
    spec.name
    for spec in TOOL_SPECS
    if spec.phase0_readonly or spec.name in ("campaign.execute_approved", "execute_approved_campaign")
)


def _canonicalize_schema_for_functions(schema: dict[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key in sorted(schema.keys()):
        if key == "additionalProperties":
            continue
        val = schema[key]
        if key == "type" and isinstance(val, str):
            out["type"] = _TYPE_UPPER_MAP.get(val.lower(), val.upper())
        elif key == "properties" and isinstance(val, dict):
            out["properties"] = {
                pk: _canonicalize_schema_for_functions(val[pk]) for pk in sorted(val.keys())
            }
        elif key == "items" and isinstance(val, dict):
            out["items"] = _canonicalize_schema_for_functions(val)
        else:
            out[key] = copy.deepcopy(val)
    return out


def _openai_safe_name(canonical: str) -> str:
    return canonical.replace(".", "_")


def export_function_declarations() -> list[dict[str, Any]]:
    """Return deterministic provider-neutral `functionDeclarations` list from `TOOL_SPECS`."""
    return [
        {
            "name": spec.name,
            "description": spec.description,
            "parameters": _canonicalize_schema_for_functions(spec.parameters),
        }
        for spec in TOOL_SPECS
    ]


def export_mcp_tools(*, include_unleased_mutations: bool = False) -> list[dict[str, Any]]:
    """
    Return deterministic MCP tool definitions.
    By default exposes ONLY Phase 0 read-only tools (incl. `device.capabilities`, `device.guide`,
    `campaign.plan_dry_run`, `investigate_readonly`) plus signed campaign execution tools.
    """
    selected = TOOL_SPECS if include_unleased_mutations else tuple(
        spec for spec in TOOL_SPECS if spec.name in MCP_SAFE_TOOL_NAMES
    )
    return [
        {
            "name": spec.name,
            "description": spec.description,
            "inputSchema": copy.deepcopy(spec.parameters),
            "annotations": {
                "readOnlyHint": spec.phase0_readonly,
                "idempotentHint": spec.idempotent_default,
                "destructiveHint": spec.risk_tier in ("high", "critical"),
            },
            "x-chaos": {
                "slot": spec.slot,
                "phase0_readonly": spec.phase0_readonly,
                "mutating": spec.mutating,
                "risk_tier": spec.risk_tier,
                "timeout_ms": spec.timeout_ms,
                "queue_limit_ms": spec.queue_limit_ms,
                "coord_spaces": list(spec.coord_spaces),
            },
        }
        for spec in selected
    ]


def export_openai_tools() -> list[dict[str, Any]]:
    """Return deterministic OpenAI Chat/Responses tool declarations with collision-checked names."""
    seen: dict[str, str] = {}
    out: list[dict[str, Any]] = []
    for spec in TOOL_SPECS:
        safe = _openai_safe_name(spec.name)
        if not _OPENAI_NAME_RE.fullmatch(safe):
            raise ValueError(f"OpenAI tool name invalid for {spec.name!r}: {safe!r}")
        if safe in seen:
            raise ValueError(f"OpenAI tool name collision between {seen[safe]!r} and {spec.name!r}")
        seen[safe] = spec.name
        out.append({
            "type": "function",
            "function": {
                "name": safe,
                "description": f"[{spec.name}] {spec.description}" if safe != spec.name else spec.description,
                "parameters": copy.deepcopy(spec.parameters),
                "strict": False,
            },
        })
    return out


def export_openapi_31() -> dict[str, Any]:
    """Return deterministic OpenAPI 3.1.0 specification covering all canonical tools."""
    paths: dict[str, Any] = {}
    for spec in TOOL_SPECS:
        route = f"/tools/{spec.name}"
        paths[route] = {
            "post": {
                "operationId": _openai_safe_name(spec.name),
                "summary": spec.description,
                "x-chaos-slot": spec.slot,
                "x-chaos-phase0-readonly": spec.phase0_readonly,
                "x-chaos-mutating": spec.mutating,
                "x-chaos-risk-tier": spec.risk_tier,
                "x-chaos-timeout-ms": spec.timeout_ms,
                "x-chaos-queue-limit-ms": spec.queue_limit_ms,
                "x-chaos-coord-spaces": list(spec.coord_spaces),
                "requestBody": {
                    "required": True,
                    "content": {
                        "application/json": {
                            "schema": copy.deepcopy(spec.parameters),
                        },
                    },
                },
                "responses": {
                    "200": {"description": "Tool result envelope."},
                    "403": {"description": "Denied by Phase 0 / UNLEASED_MUTATION_FORBIDDEN policy."},
                },
            },
        }
    return {
        "openapi": "3.1.0",
        "info": {
            "title": "ChaosControl Unified Tool Gateway",
            "version": APP_VERSION,
        },
        "paths": paths,
        "components": {
            "securitySchemes": {
                "bearerAuth": {
                    "type": "http",
                    "scheme": "bearer",
                },
            },
            "schemas": {
                "CoordSpace": {
                    "type": "string",
                    "enum": list(COORD_SPACES),
                },
            },
        },
        "security": [{"bearerAuth": []}],
    }


def verify_registry_parity() -> list[str]:
    """Verify 1:1 parity between `TOOL_SPECS` and `security/chaos_crypto.py` allowlists."""
    from security import chaos_crypto as cc

    errors: list[str] = []
    if len(TOOL_SPECS) != len(TOOLS_BY_NAME):
        errors.append("Duplicate tool names detected in TOOL_SPECS")

    v3_specs = {name: spec for name, spec in TOOLS_BY_NAME.items() if spec.slot in ("shared", "desktop")}
    shared_names = {name for name, spec in v3_specs.items() if spec.slot == "shared"}
    desktop_only_names = {name for name, spec in v3_specs.items() if spec.slot == "desktop"}
    mobile_ro = {name for name, spec in v3_specs.items() if spec.slot == "shared" and spec.phase0_readonly}
    all_ro = {name for name, spec in v3_specs.items() if spec.phase0_readonly}
    mut_names = {name for name, spec in v3_specs.items() if spec.mutating}

    expected_mobile_ro = set(cc.MOBILE_PHASE0_READONLY_OPS)
    expected_all_ro = set(cc.PHASE0_READONLY_OPS)
    expected_shared = set(cc.SHARED_V3_COMMANDS)
    expected_desktop_only = set(cc.DESKTOP_ONLY_V3_COMMANDS)
    expected_mobile_allowed = set(cc.MOBILE_ALLOWED_V3_COMMANDS)
    expected_desktop_allowed = set(cc.DESKTOP_ALLOWED_V3_COMMANDS)
    expected_v3_mut = set(cc.MUTATING_OPS) & (expected_shared | expected_desktop_only)

    if shared_names != expected_shared:
        errors.append(
            f"shared v3 mismatch: reg_only={sorted(shared_names - expected_shared)}, "
            f"crypto_only={sorted(expected_shared - shared_names)}"
        )
    if desktop_only_names != expected_desktop_only:
        errors.append(
            f"desktop-only v3 mismatch: reg_only={sorted(desktop_only_names - expected_desktop_only)}, "
            f"crypto_only={sorted(expected_desktop_only - desktop_only_names)}"
        )
    if shared_names != expected_mobile_allowed:
        errors.append(
            f"MOBILE_ALLOWED_V3_COMMANDS mismatch: reg_only={sorted(shared_names - expected_mobile_allowed)}, "
            f"crypto_only={sorted(expected_mobile_allowed - shared_names)}"
        )
    desktop_all_names = shared_names | desktop_only_names
    if desktop_all_names != expected_desktop_allowed:
        errors.append(
            f"DESKTOP_ALLOWED_V3_COMMANDS mismatch: reg_only={sorted(desktop_all_names - expected_desktop_allowed)}, "
            f"crypto_only={sorted(expected_desktop_allowed - desktop_all_names)}"
        )
    if mobile_ro != expected_mobile_ro:
        errors.append(
            f"MOBILE_PHASE0_READONLY_OPS mismatch: reg_only={sorted(mobile_ro - expected_mobile_ro)}, "
            f"crypto_only={sorted(expected_mobile_ro - mobile_ro)}"
        )
    if all_ro != expected_all_ro:
        errors.append(
            f"PHASE0_READONLY_OPS mismatch: reg_only={sorted(all_ro - expected_all_ro)}, "
            f"crypto_only={sorted(expected_all_ro - all_ro)}"
        )
    if mut_names != expected_v3_mut:
        errors.append(
            f"MUTATING_OPS v3 mismatch: reg_only={sorted(mut_names - expected_v3_mut)}, "
            f"crypto_only={sorted(expected_v3_mut - mut_names)}"
        )
    if all_ro & mut_names:
        errors.append(f"Registry readonly/mutating overlap: {sorted(all_ro & mut_names)}")
    return errors


def validate_mcp_tool_schema_name(
    tool_name: str,
    *,
    leased_broker_action: bool = False,
) -> dict[str, Any]:
    """Reject arbitrary code-eval MCP tool names unless wrapped in a leased typed broker action."""
    from core.mcp_socket_firewall import validate_mcp_tool_name

    return validate_mcp_tool_name(tool_name, leased_broker_action=leased_broker_action)
