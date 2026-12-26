# SPDX-License-Identifier: MIT
"""Android Host Live Capture, Per-App VirtualDisplay Streamer & 3-Tier Input Orchestrator.

Clean-room MIT contract & state machine for `[CC-MEDIA-ANDROID-E2]`.
Covers:
- 3-Tier Android Power & Input Capability Negotiation (`standard`, `assist` A11y,
  `elevated` UID-2000 Shizuku / Wireless Debugging TLS) with API 30-36 VirtualDisplay flags
- Single-use Android 14/15+ `MediaProjection` consent token enforcement
- Single-PID UID-2000 helper lock + watchdog reaping
- Upfront-leased viewer & control attachment (`MAX_APPROVALS = 1`)
- Screen-off / hidden-viewer `0 fps` idle link rest (checked before `FLAG_SECURE`)
- Frame backpressure drop guard (`max_in_flight_frames = 2`)
- Honest `FLAG_SECURE` (`SECURE_SURFACE_PROTECTED`) detection with zero root/LSPosed hooks
- N-viewer / non-null single-active-writer control lock, epoch-bumping `handoff_writer`,
  and `USER_TAKEOVER_EPOCH_REVOKED` parity with `ADR-006`.

Pure stdlib. Zero interactive input(), zero outbound network calls, zero PII.
"""
from __future__ import annotations

from dataclasses import dataclass, field
import math
import re
from typing import Any, Mapping

from core.version import APP_VERSION, APP_VERSION_CODE

FROZEN_APP_VERSION: str = APP_VERSION
FROZEN_APP_VERSION_CODE: int = APP_VERSION_CODE
MAX_APPROVALS: int = 1
MID_RUN_APPROVALS_ALLOWED: int = 0
POST_RUN_APPROVALS_ALLOWED: int = 0
SUPPORTED_FPS_TIERS = (0, 30, 60, 90, 120)
SUPPORTED_CODECS = ("H264_LOW_LATENCY", "HEVC_LOW_LATENCY")
MAX_IN_FLIGHT_FRAMES = 2

_HEX64_RE = re.compile(r"[0-9a-f]{64}\Z")
_TOKEN_ID_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}\Z")


class AndroidHostStreamError(RuntimeError):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code


def _is_strict_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_finite_unit_float(value: Any) -> bool:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return False
    try:
        f = float(value)
    except OverflowError:
        return False
    return math.isfinite(f) and 0.0 <= f <= 1.0


@dataclass(frozen=True)
class AndroidHostCapabilities:
    api_level: int
    has_notification_listener: bool
    has_accessibility_service: bool
    has_shizuku_uid2000: bool
    has_wireless_debug_uid2000: bool
    hw_hevc_encoder: bool

    def __post_init__(self) -> None:
        if not _is_strict_int(self.api_level) or not (21 <= self.api_level <= 40):
            raise AndroidHostStreamError("ERR_INVALID_API_LEVEL", f"Invalid Android API level: {self.api_level!r}")
        for name, val in (
            ("has_notification_listener", self.has_notification_listener),
            ("has_accessibility_service", self.has_accessibility_service),
            ("has_shizuku_uid2000", self.has_shizuku_uid2000),
            ("has_wireless_debug_uid2000", self.has_wireless_debug_uid2000),
            ("hw_hevc_encoder", self.hw_hevc_encoder),
        ):
            if not isinstance(val, bool):
                raise AndroidHostStreamError("ERR_INVALID_CAPABILITY_FLAG", f"{name} must be bool")

    @property
    def power_tier(self) -> str:
        if self.has_shizuku_uid2000 or self.has_wireless_debug_uid2000:
            return "elevated"
        if self.has_accessibility_service:
            return "assist"
        return "standard"

    def virtual_display_flags(self) -> list[str]:
        if self.power_tier != "elevated" or self.api_level < 30:
            return []
        flags = ["PUBLIC", "OWN_CONTENT_ONLY", "AUTO_MIRROR_OFF"]
        if self.api_level >= 34:
            flags.extend(["SUPPORTS_TOUCH", "TRUSTED_APP_ONLY"])
        if self.api_level >= 36:
            flags.append("ALWAYS_UNLOCKED_ISOLATED")
        return flags

    def build_capability_matrix(self) -> dict[str, dict[str, Any]]:
        elevated = self.power_tier == "elevated"
        assist_or_up = self.power_tier in {"assist", "elevated"}
        vd_supported = elevated and self.api_level >= 30
        return {
            "mirror.host.display0": {
                "supported": True,
                "requires_consent_token": not elevated,
                "enable_hint": "Ready via UID-2000" if elevated else "Requires single-use MediaProjection consent",
            },
            "mirror.host.per_app_virtual_display": {
                "supported": vd_supported,
                "flags": self.virtual_display_flags(),
                "enable_hint": "Ready" if vd_supported else "Enable Shizuku or Wireless Debugging (Android 11+)",
            },
            "input.inject.multi_touch_and_keys": {
                "supported": assist_or_up,
                "backend": "uid2000_input_manager" if elevated else ("accessibility_gesture" if assist_or_up else "none"),
                "enable_hint": "Ready" if assist_or_up else "Enable Chaos Control Accessibility or Shizuku",
            },
            "codec.hevc_zero_bframe": {
                "supported": self.hw_hevc_encoder,
                "fallback": "H264_LOW_LATENCY",
            },
        }


@dataclass
class MediaProjectionConsentTokenGuard:
    """Enforces Android 14+ (API 34+) single-use MediaProjection token contract."""

    consumed_token_ids: set[str] = field(default_factory=set)

    def consume_once(self, token_id: str, *, api_level: int) -> str:
        if not _is_strict_int(api_level) or not (21 <= api_level <= 40):
            raise AndroidHostStreamError("ERR_INVALID_API_LEVEL", f"Invalid Android API level: {api_level!r}")
        if not isinstance(token_id, str) or not _TOKEN_ID_RE.fullmatch(token_id):
            raise AndroidHostStreamError("ERR_MISSING_PROJECTION_TOKEN", "MediaProjection consent token required or malformed")
        if api_level >= 34 and token_id in self.consumed_token_ids:
            raise AndroidHostStreamError(
                "ERR_SINGLE_USE_PROJECTION_TOKEN_REUSED",
                "Android 14+ forbids reusing a MediaProjection token across virtual displays",
            )
        self.consumed_token_ids.add(token_id)
        return token_id


@dataclass
class SingleInstanceUid2000Supervisor:
    """Prevents UID-2000 `app_process` helper leaks by reaping stale PIDs before spawn."""

    active_pid: int | None = None
    active_token_sha256: str | None = None
    reaped_pids: list[int] = field(default_factory=list)

    def spawn_or_replace(self, new_pid: int, token_sha256: str) -> dict[str, Any]:
        if (
            not _is_strict_int(new_pid)
            or new_pid <= 0
            or not isinstance(token_sha256, str)
            or not _HEX64_RE.fullmatch(token_sha256)
        ):
            raise AndroidHostStreamError("ERR_INVALID_HELPER_SPAWN", "Valid PID and 64-lowercase-hex loopback proof required")
        if self.active_pid is not None and self.active_pid != new_pid:
            self.reaped_pids.append(self.active_pid)
        self.active_pid = new_pid
        self.active_token_sha256 = token_sha256
        return {"active_pid": self.active_pid, "reaped_count": len(self.reaped_pids)}


@dataclass
class AndroidInteractiveStreamSession:
    host_device_id: str
    capabilities: AndroidHostCapabilities
    generation_epoch: int = 1
    viewers: set[str] = field(default_factory=set)
    active_writer_device_id: str | None = None
    physical_screen_awake: bool = True
    virtual_display_app_pkg: str | None = None
    in_flight_frames: int = 0

    def __post_init__(self) -> None:
        if not isinstance(self.host_device_id, str) or not self.host_device_id.strip():
            raise AndroidHostStreamError("ERR_INVALID_HOST_ID", "host_device_id must be a non-empty string")
        if not isinstance(self.capabilities, AndroidHostCapabilities):
            raise AndroidHostStreamError("ERR_INVALID_CAPABILITY_FLAG", "capabilities must be AndroidHostCapabilities")
        if not _is_strict_int(self.generation_epoch) or self.generation_epoch <= 0:
            raise AndroidHostStreamError("USER_TAKEOVER_EPOCH_REVOKED", "generation_epoch must be a positive integer")
        if not isinstance(self.physical_screen_awake, bool):
            raise AndroidHostStreamError("ERR_INVALID_STREAM_FLAGS", "physical_screen_awake must be bool")
        if not _is_strict_int(self.in_flight_frames) or self.in_flight_frames < 0:
            raise AndroidHostStreamError("ERR_INVALID_FRAME_QUEUE", "in_flight_frames must be a non-negative integer")

    def _has_offscreen_vd(self) -> bool:
        return (
            isinstance(self.virtual_display_app_pkg, str)
            and bool(self.virtual_display_app_pkg.strip())
            and self.capabilities.power_tier == "elevated"
            and self.capabilities.api_level >= 30
        )

    def attach_viewer(self, viewer_device_id: str, *, request_control: bool, session_leased: bool) -> dict[str, Any]:
        if not isinstance(viewer_device_id, str) or not viewer_device_id.strip():
            raise AndroidHostStreamError("ERR_INVALID_VIEWER_ID", "viewer_device_id must be non-empty")
        if not isinstance(request_control, bool) or not isinstance(session_leased, bool):
            raise AndroidHostStreamError("ERR_INVALID_CONTROL_FLAGS", "request_control and session_leased must be bool")
        if not session_leased:
            raise AndroidHostStreamError(
                "ERR_UNLEASED_REMOTE_CONTROL",
                "Viewing and interactive control require 1 upfront session lease",
            )
        if request_control:
            if self.capabilities.power_tier == "standard":
                raise AndroidHostStreamError("ERR_INPUT_TIER_INSUFFICIENT", "Enable Assist (A11y) or Elevated (UID-2000) for input")
            if self.active_writer_device_id is not None and self.active_writer_device_id != viewer_device_id:
                raise AndroidHostStreamError(
                    "ERR_CONTROL_LOCK_HELD",
                    f"Control lock currently held by {self.active_writer_device_id}; use handoff_writer",
                )
            self.active_writer_device_id = viewer_device_id
        self.viewers.add(viewer_device_id)
        return {
            "viewers_count": len(self.viewers),
            "active_writer_device_id": self.active_writer_device_id,
            "generation_epoch": self.generation_epoch,
        }

    def handoff_writer(self, new_writer_device_id: str, *, session_leased: bool, expected_epoch: int) -> dict[str, Any]:
        if not isinstance(new_writer_device_id, str) or new_writer_device_id not in self.viewers:
            raise AndroidHostStreamError("ERR_WRITER_NOT_VIEWING", "Device must be an attached viewer before taking control")
        if session_leased is not True:
            raise AndroidHostStreamError("ERR_UNLEASED_WRITER_HANDOFF", "Control handoff requires valid session lease")
        if not _is_strict_int(expected_epoch) or expected_epoch != self.generation_epoch:
            raise AndroidHostStreamError("USER_TAKEOVER_EPOCH_REVOKED", "Handoff epoch does not match active generation_epoch")
        if self.capabilities.power_tier == "standard":
            raise AndroidHostStreamError("ERR_INPUT_TIER_INSUFFICIENT", "Enable Assist (A11y) or Elevated (UID-2000) for input")
        self.generation_epoch += 1
        self.active_writer_device_id = new_writer_device_id
        return {
            "active_writer_device_id": self.active_writer_device_id,
            "generation_epoch": self.generation_epoch,
        }

    def compute_adaptive_stream_profile(
        self,
        *,
        requested_fps: int,
        viewer_tab_visible: bool,
        foreground_window_flag_secure: bool,
    ) -> dict[str, Any]:
        if not _is_strict_int(requested_fps) or requested_fps not in SUPPORTED_FPS_TIERS or requested_fps == 0:
            raise AndroidHostStreamError("ERR_UNSUPPORTED_FPS", f"Requested FPS {requested_fps!r} not in {SUPPORTED_FPS_TIERS[1:]}")
        if not isinstance(viewer_tab_visible, bool) or not isinstance(foreground_window_flag_secure, bool):
            raise AndroidHostStreamError("ERR_INVALID_STREAM_FLAGS", "Visibility and FLAG_SECURE flags must be bool")
        has_offscreen_vd = self._has_offscreen_vd()
        if not self.viewers or not viewer_tab_visible or (not self.physical_screen_awake and not has_offscreen_vd):
            return {
                "state": "IDLE_LINK_REST",
                "target_fps": 0,
                "codec": "NONE",
                "keepalive_interval_sec": 120,
            }
        if foreground_window_flag_secure:
            return {
                "state": "SECURE_SURFACE_PROTECTED",
                "target_fps": 0,
                "codec": "NONE",
                "allow_blind_vault_inject": True,
                "keepalive_interval_sec": 60,
            }
        if not _is_strict_int(self.in_flight_frames) or self.in_flight_frames < 0:
            raise AndroidHostStreamError("ERR_INVALID_FRAME_QUEUE", "in_flight_frames must be a non-negative integer")
        if self.in_flight_frames >= MAX_IN_FLIGHT_FRAMES:
            return {
                "state": "FRAME_BACKPRESSURE_DROP",
                "target_fps": 0,
                "codec": "NONE",
                "max_in_flight_frames": MAX_IN_FLIGHT_FRAMES,
                "keepalive_interval_sec": 15,
            }
        codec = "HEVC_LOW_LATENCY" if self.capabilities.hw_hevc_encoder else "H264_LOW_LATENCY"
        return {
            "state": "STREAMING_ZERO_BFRAME",
            "target_fps": requested_fps,
            "codec": codec,
            "b_frames": 0,
            "max_in_flight_frames": MAX_IN_FLIGHT_FRAMES,
            "surface_mode": "per_app_virtual_display" if has_offscreen_vd else "display0_mirror",
            "keepalive_interval_sec": 15,
        }

    def inject_input_event(
        self,
        sender_device_id: str,
        event: Mapping[str, Any],
        *,
        foreground_window_flag_secure: bool = False,
    ) -> dict[str, Any]:
        if not isinstance(sender_device_id, str) or not sender_device_id.strip():
            raise AndroidHostStreamError("ERR_NOT_ACTIVE_CONTROL_WRITER", "sender_device_id must be a non-empty string")
        if self.active_writer_device_id is None or sender_device_id != self.active_writer_device_id:
            raise AndroidHostStreamError("ERR_NOT_ACTIVE_CONTROL_WRITER", f"{sender_device_id} does not hold control lock")
        if not isinstance(event, Mapping):
            raise AndroidHostStreamError("ERR_INVALID_INPUT_EVENT", "event must be a mapping")
        if not isinstance(foreground_window_flag_secure, bool):
            raise AndroidHostStreamError("ERR_INVALID_STREAM_FLAGS", "foreground_window_flag_secure must be bool")
        if self.capabilities.power_tier == "standard":
            raise AndroidHostStreamError("ERR_INPUT_TIER_INSUFFICIENT", "Enable Assist (A11y) or Elevated (UID-2000) for input")
        ev_epoch = event.get("generation_epoch")
        if not _is_strict_int(ev_epoch) or ev_epoch != self.generation_epoch:
            raise AndroidHostStreamError("USER_TAKEOVER_EPOCH_REVOKED", "Input frame epoch revoked by takeover")
        if foreground_window_flag_secure:
            raise AndroidHostStreamError("ERR_SECURE_SURFACE_INPUT_BLOCKED", "Use blind vault injection on FLAG_SECURE windows")
        if not self.physical_screen_awake and not self._has_offscreen_vd():
            raise AndroidHostStreamError("ERR_SCREEN_OFF_IDLE_REST", "Blind input blocked while screen is off without VirtualDisplay")
        nx = event.get("norm_x")
        ny = event.get("norm_y")
        if not _is_finite_unit_float(nx) or not _is_finite_unit_float(ny):
            raise AndroidHostStreamError("ERR_OUT_OF_BOUNDS_COORDS", "Normalized coordinates must be finite floats in [0.0, 1.0]")
        backend = "uid2000_input_manager" if self.capabilities.power_tier == "elevated" else "accessibility_dispatch_gesture"
        return {"accepted": True, "backend": backend, "generation_epoch": self.generation_epoch}

    def trigger_local_physical_takeover(self) -> int:
        self.generation_epoch += 1
        self.active_writer_device_id = None
        return self.generation_epoch
