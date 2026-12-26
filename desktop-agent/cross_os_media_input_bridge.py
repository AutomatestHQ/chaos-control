# SPDX-License-Identifier: MIT
"""Cross-OS Desktop Host Media Capture, Hardware Codec Selector & Synthetic Input Bridge.

Clean-room MIT orchestrator for `[CC-MEDIA-DESKTOP-E3]` (Linux Wayland/X11, macOS, Windows).
- Selects HUD-excluded zero-copy capture & hardware zero-B-frame encoders (`VA-API`/`NVENC`,
  `VideoToolbox`, `DXGI`+MediaFoundation) with permissive BSD `OpenH264` fallback (blocking
  copyleft encoders including `libx264`/`libx265`/`ffmpeg_gpl`/`rustdesk`/`sunshine`).
- Separates LRU-cached out-of-band cursor shape RGBA + hotspot `(x, y)` hashes so cursor movement
  renders locally at 60-120Hz without video pipeline lag.
- Authenticates synthetic injected input using a CSPRNG `per_boot_marker` + single-use in-flight
  event ID alongside the `CHAOS_SYNTHETIC_INPUT_TAG` label (`DeskDive#182` / `input_takeover.py`
  parity) so the public constant alone never suppresses physical human takeover.

Pure stdlib. Zero interactive input(), zero outbound network calls, zero PII.
"""
from __future__ import annotations

from collections import OrderedDict
from dataclasses import dataclass, field
import hashlib
import hmac
import math
import re
import secrets
from typing import Any, Callable, Mapping, Sequence

CHAOS_SYNTHETIC_INPUT_TAG = 0x4348414F535F494E
MAX_APPROVALS = 1
MAX_CURSOR_RGBA_BYTES = 256 * 256 * 4
MAX_CURSOR_CACHE_ENTRIES = 64
MAX_INFLIGHT_SYNTHETIC_EVENTS = 1024
BANNED_GPL_ENCODERS = frozenset({"libx264", "libx265", "ffmpeg_gpl_static", "rustdesk_scrap", "sunshine_gpl"})
_BANNED_ENCODER_SUBSTRINGS = ("x264", "x265", "ffmpeg_gpl", "rustdesk", "sunshine", "agpl", "gpl")
_VALID_SESSION_TYPES: dict[str, frozenset[str]] = {
    "linux": frozenset({"wayland", "x11"}),
    "macos": frozenset({"aqua"}),
    "windows": frozenset({"win32_user", "winlogon_secure"}),
}
_SAFE_SOURCE_RE = re.compile(r"[A-Za-z0-9._:-]{1,48}\Z")


class DesktopMediaBridgeError(RuntimeError):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code


def _is_strict_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_finite_number(value: Any) -> bool:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return False
    try:
        return math.isfinite(float(value))
    except OverflowError:
        return False


@dataclass(frozen=True)
class MonitorDescriptor:
    display_id: str
    name: str
    origin_x: int
    origin_y: int
    width: int
    height: int
    scale_factor: float = 1.0
    is_primary: bool = False

    def __post_init__(self) -> None:
        if not isinstance(self.display_id, str) or not self.display_id.strip():
            raise DesktopMediaBridgeError("ERR_INVALID_MONITOR", "display_id must be non-empty")
        if not _is_strict_int(self.width) or not _is_strict_int(self.height) or self.width <= 0 or self.height <= 0:
            raise DesktopMediaBridgeError("ERR_INVALID_MONITOR", "Monitor width and height must be positive ints")
        if not _is_strict_int(self.origin_x) or not _is_strict_int(self.origin_y):
            raise DesktopMediaBridgeError("ERR_INVALID_MONITOR", "Monitor origin coordinates must be ints")
        if not _is_finite_number(self.scale_factor) or float(self.scale_factor) <= 0.0:
            raise DesktopMediaBridgeError("ERR_INVALID_MONITOR", "Monitor scale_factor must be finite and > 0")


@dataclass(frozen=True)
class DesktopHostEnvironment:
    os_name: str  # "linux" | "macos" | "windows"
    session_type: str  # "wayland" | "x11" | "aqua" | "win32_user" | "winlogon_secure"
    available_encoders: tuple[str, ...]
    has_screen_permission: bool
    has_input_permission: bool
    wayland_restore_token_sealed: bool = False
    has_winlogon_system_helper: bool = False

    def __post_init__(self) -> None:
        if not isinstance(self.available_encoders, tuple):
            raise DesktopMediaBridgeError("ERR_INVALID_ENCODERS", "available_encoders must be a tuple of strings")
        for name, val in (
            ("has_screen_permission", self.has_screen_permission),
            ("has_input_permission", self.has_input_permission),
            ("wayland_restore_token_sealed", self.wayland_restore_token_sealed),
            ("has_winlogon_system_helper", self.has_winlogon_system_helper),
        ):
            if not isinstance(val, bool):
                raise DesktopMediaBridgeError("ERR_INVALID_ENV_FLAG", f"{name} must be bool")


def _is_banned_encoder(enc: str) -> bool:
    low = enc.strip().lower()
    if low in BANNED_GPL_ENCODERS:
        return True
    return any(tok in low for tok in _BANNED_ENCODER_SUBSTRINGS)


def negotiate_desktop_pipeline(env: DesktopHostEnvironment) -> dict[str, Any]:
    """Select clean-room zero-copy capture, HUD exclusion flag, HW encoder, and input driver."""
    for enc in env.available_encoders:
        if not isinstance(enc, str) or _is_banned_encoder(enc):
            raise DesktopMediaBridgeError("ERR_BANNED_COPYLEFT_ENCODER", f"Copyleft encoder forbidden: {enc!r}")

    if not isinstance(env.os_name, str) or env.os_name not in _VALID_SESSION_TYPES:
        raise DesktopMediaBridgeError("ERR_UNSUPPORTED_DESKTOP_OS", f"Unsupported OS: {env.os_name!r}")
    if not isinstance(env.session_type, str) or env.session_type not in _VALID_SESSION_TYPES[env.os_name]:
        raise DesktopMediaBridgeError(
            "ERR_UNSUPPORTED_SESSION_TYPE",
            f"Session {env.session_type!r} invalid for OS {env.os_name!r}",
        )

    doctor_issues: list[str] = []
    if not env.has_screen_permission:
        doctor_issues.append("GRANT_SCREEN_CAPTURE_PERMISSION")
    if not env.has_input_permission:
        doctor_issues.append("GRANT_INPUT_INJECTION_PERMISSION")

    if env.os_name == "linux":
        if env.session_type == "wayland":
            capture = "xdg_portal_screencast_pipewire_dmabuf"
            input_drv = "xdg_portal_remotedesktop_libei"
            hud_exclusion = "layer_shell_hud_filter"
            if not env.wayland_restore_token_sealed:
                doctor_issues.append("SEAL_WAYLAND_PERSIST_RESTORE_TOKEN")
        else:
            capture = "x11_xcomposite_shm"
            input_drv = "x11_xtest"
            hud_exclusion = "x11_window_id_skip"
        hw_order = ("nvenc_h264_ll", "vaapi_h264_ll", "openh264_bsd_sw")
    elif env.os_name == "macos":
        capture = "screencapturekit_iosurface_nv12"
        input_drv = "cgeventpost_hid"
        hud_exclusion = "sccontentfilter_excluding_guide_hud"
        hw_order = ("videotoolbox_hevc_realtime", "videotoolbox_h264_realtime", "openh264_bsd_sw")
    else:
        if env.session_type == "winlogon_secure" and not env.has_winlogon_system_helper:
            doctor_issues.append("WINLOGON_HELPER_REQUIRED_FOR_UAC_DESKTOP")
        capture = "dxgi_output_duplication_d3d11"
        input_drv = "win32_sendinput_tagged"
        hud_exclusion = "wda_excludefromcapture"
        hw_order = ("nvenc_d3d11_ll", "amf_d3d11_ll", "qsv_d3d11_ll", "mf_h264_ll", "openh264_bsd_sw")

    available_norm = {e.strip().lower() for e in env.available_encoders}
    chosen_encoder = next((e for e in hw_order if e in available_norm), None)
    if chosen_encoder is None:
        raise DesktopMediaBridgeError("ERR_NO_PERMISSIVE_ENCODER", "No HW or BSD OpenH264 encoder available")

    return {
        "ready": len([i for i in doctor_issues if not i.startswith("SEAL_WAYLAND")]) == 0,
        "capture_backend": capture,
        "hud_exclusion_mechanism": hud_exclusion,
        "encoder": chosen_encoder,
        "b_frames": 0,
        "max_in_flight_frames": 2,
        "input_backend": input_drv,
        "doctor_issues": doctor_issues,
    }


def map_normalized_pointer_to_desktop(
    monitors: Sequence[MonitorDescriptor],
    *,
    display_id: str,
    norm_x: float,
    norm_y: float,
) -> tuple[int, int]:
    if not _is_finite_number(norm_x) or not _is_finite_number(norm_y):
        raise DesktopMediaBridgeError("ERR_POINTER_OUT_OF_RANGE", "norm_x/norm_y must be finite numbers in [0.0, 1.0]")
    fx = float(norm_x)
    fy = float(norm_y)
    if not (0.0 <= fx <= 1.0 and 0.0 <= fy <= 1.0):
        raise DesktopMediaBridgeError("ERR_POINTER_OUT_OF_RANGE", "norm_x/norm_y must be in [0.0, 1.0]")
    target = next((m for m in monitors if m.display_id == display_id), None)
    if target is None:
        raise DesktopMediaBridgeError("ERR_UNKNOWN_MONITOR_ID", f"Monitor {display_id!r} not attached")
    px = target.origin_x + int(round(fx * max(0, target.width - 1)))
    py = target.origin_y + int(round(fy * max(0, target.height - 1)))
    return px, py


@dataclass
class OutOfBandCursorCache:
    """LRU SHA-256 cursor RGBA bitmap cache so known cursors transmit coordinates only."""

    _known_shapes: OrderedDict[str, int] = field(default_factory=OrderedDict)

    def encode_cursor_update(
        self,
        *,
        x: int,
        y: int,
        hotspot_x: int,
        hotspot_y: int,
        rgba_bytes: bytes,
        width: int | None = None,
        height: int | None = None,
    ) -> dict[str, Any]:
        if not all(_is_strict_int(v) for v in (x, y, hotspot_x, hotspot_y)):
            raise DesktopMediaBridgeError("ERR_INVALID_CURSOR", "Cursor coordinates and hotspot must be integers")
        if hotspot_x < 0 or hotspot_y < 0:
            raise DesktopMediaBridgeError("ERR_INVALID_CURSOR", "Cursor hotspot must be non-negative")
        if not isinstance(rgba_bytes, (bytes, bytearray)) or len(rgba_bytes) == 0:
            raise DesktopMediaBridgeError("ERR_INVALID_CURSOR", "Cursor RGBA bitmap must be non-empty bytes")
        if len(rgba_bytes) > MAX_CURSOR_RGBA_BYTES:
            raise DesktopMediaBridgeError("ERR_CURSOR_TOO_LARGE", f"Cursor bitmap exceeds {MAX_CURSOR_RGBA_BYTES} bytes")
        if len(rgba_bytes) % 4 != 0:
            raise DesktopMediaBridgeError("ERR_INVALID_CURSOR", "Cursor RGBA length must be a multiple of 4")
        if (width is None) != (height is None):
            raise DesktopMediaBridgeError("ERR_INVALID_CURSOR", "Provide both cursor width and height")
        if width is not None and height is not None:
            if not _is_strict_int(width) or not _is_strict_int(height) or width <= 0 or height <= 0:
                raise DesktopMediaBridgeError("ERR_INVALID_CURSOR", "Cursor dimensions must be positive ints")
            if len(rgba_bytes) != width * height * 4:
                raise DesktopMediaBridgeError("ERR_INVALID_CURSOR", "Cursor RGBA byte length does not match width*height*4")
            if hotspot_x >= width or hotspot_y >= height:
                raise DesktopMediaBridgeError("ERR_INVALID_CURSOR", "Cursor hotspot out of bitmap bounds")
        digest = hashlib.sha256(rgba_bytes).hexdigest()
        include_bitmap = digest not in self._known_shapes
        if not include_bitmap:
            self._known_shapes.move_to_end(digest)
        else:
            self._known_shapes[digest] = len(rgba_bytes)
            if len(self._known_shapes) > MAX_CURSOR_CACHE_ENTRIES:
                self._known_shapes.popitem(last=False)
        frame: dict[str, Any] = {
            "x": x,
            "y": y,
            "hotspot_x": hotspot_x,
            "hotspot_y": hotspot_y,
            "shape_sha256": digest,
            "bitmap_included": include_bitmap,
        }
        if include_bitmap:
            frame["rgba_len"] = len(rgba_bytes)
        return frame


@dataclass
class SyntheticInputTakeoverArbiter:
    """Distinguishes in-flight CSPRNG-marked injected events from local physical operator preemption."""

    generation_epoch: int = 1
    remote_control_active: bool = True
    preempted_reason: str | None = None
    on_takeover: Callable[[int, str], None] | None = None
    per_boot_marker: int = field(default_factory=lambda: secrets.randbits(63) | 1)
    _inflight_event_ids: OrderedDict[str, int] = field(default_factory=OrderedDict)

    def __post_init__(self) -> None:
        if not _is_strict_int(self.generation_epoch) or self.generation_epoch <= 0:
            raise DesktopMediaBridgeError("ERR_INVALID_EPOCH", "generation_epoch must be a positive integer")
        if not isinstance(self.remote_control_active, bool):
            raise DesktopMediaBridgeError("ERR_INVALID_ENV_FLAG", "remote_control_active must be bool")
        if not _is_strict_int(self.per_boot_marker) or not (0 < self.per_boot_marker < (1 << 64)):
            raise DesktopMediaBridgeError("ERR_INVALID_INPUT_MARKER", "per_boot_marker must be a uint64 > 0")

    def build_injected_event(
        self,
        payload: Mapping[str, Any],
        *,
        expected_epoch: int | None = None,
    ) -> dict[str, Any]:
        if not isinstance(payload, Mapping):
            raise DesktopMediaBridgeError("ERR_INVALID_INPUT_PAYLOAD", "Input payload must be a mapping")
        if not self.remote_control_active:
            raise DesktopMediaBridgeError(
                "ERR_REMOTE_SESSION_PREEMPTED",
                "Remote control revoked by local physical input",
            )
        if expected_epoch is not None and (not _is_strict_int(expected_epoch) or expected_epoch != self.generation_epoch):
            raise DesktopMediaBridgeError("USER_TAKEOVER_EPOCH_REVOKED", "Input payload generation_epoch mismatch")
        if "generation_epoch" in payload:
            pe = payload["generation_epoch"]
            if not _is_strict_int(pe) or pe != self.generation_epoch:
                raise DesktopMediaBridgeError("USER_TAKEOVER_EPOCH_REVOKED", "Payload generation_epoch is stale")
        if "per_boot_marker" in payload:
            pm = payload["per_boot_marker"]
            if not _is_strict_int(pm) or pm != self.per_boot_marker:
                raise DesktopMediaBridgeError("ERR_INVALID_INPUT_MARKER", "Payload per_boot_marker mismatch")

        event_id = secrets.token_hex(16)
        self._inflight_event_ids[event_id] = self.generation_epoch
        if len(self._inflight_event_ids) > MAX_INFLIGHT_SYNTHETIC_EVENTS:
            self._inflight_event_ids.popitem(last=False)

        out = dict(payload)
        out["extra_info_tag"] = CHAOS_SYNTHETIC_INPUT_TAG
        out["per_boot_marker"] = self.per_boot_marker
        out["event_id"] = event_id
        out["generation_epoch"] = self.generation_epoch
        return out

    def observe_host_os_input_hook(
        self,
        *,
        extra_info_tag: int,
        per_boot_marker: int | None = None,
        event_id: str | None = None,
        source: str = "host_hid",
    ) -> dict[str, Any]:
        if not _is_strict_int(extra_info_tag) or extra_info_tag < 0:
            raise DesktopMediaBridgeError("ERR_INVALID_INPUT_TAG", "extra_info_tag must be a non-negative integer")
        marker_ok = (
            hmac.compare_digest(
                per_boot_marker.to_bytes(8, "big", signed=False),
                self.per_boot_marker.to_bytes(8, "big", signed=False),
            )
            if _is_strict_int(per_boot_marker) and 0 <= per_boot_marker < (1 << 64)
            else False
        )
        inflight_epoch = self._inflight_event_ids.pop(event_id, None) if isinstance(event_id, str) else None
        if (
            extra_info_tag == CHAOS_SYNTHETIC_INPUT_TAG
            and marker_ok
            and inflight_epoch == self.generation_epoch
        ):
            return {"synthetic": True, "takeover_triggered": False, "generation_epoch": self.generation_epoch}

        self.generation_epoch += 1
        self.remote_control_active = False
        self._inflight_event_ids.clear()
        clean_source = source if isinstance(source, str) and _SAFE_SOURCE_RE.fullmatch(source) else "host_hid"
        self.preempted_reason = f"LOCAL_PHYSICAL_TAKEOVER:{clean_source}"
        if self.on_takeover is not None:
            self.on_takeover(self.generation_epoch, self.preempted_reason)
        return {
            "synthetic": False,
            "takeover_triggered": True,
            "generation_epoch": self.generation_epoch,
            "reason": self.preempted_reason,
        }
