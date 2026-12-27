#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""macOS host daemon parity contract for ChaosControl (ScreenCaptureKit, VideoToolbox, CGEvent, TCC, Seatbelt)."""

from __future__ import annotations

from dataclasses import dataclass
import re
from typing import Sequence

CHAOS_SYNTHETIC_CGEVENT_TAG = 0x4348414F53  # ASCII "CHAOS"
SCK_TCC_DECLINED_CODE = -3801
LAUNCHD_MACOS_LABEL = "org.automatest.chaoscontrol.desktop"
LAUNCHD_UMASK_DECIMAL = 63  # octal 0077

_UUID_RE = re.compile(
    r"^[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}$"
)
_SAFE_TMP_RE = re.compile(r"^/(?:tmp|private/tmp|var/folders)/[A-Za-z0-9._/-]{1,160}$")


@dataclass(frozen=True)
class MacOsCaptureProfile:
    backend: str
    pixel_format: str
    codec: str
    real_time: bool
    allow_frame_reordering: bool
    zero_b_frames: bool
    exclude_hud_window_ids: tuple[int, ...]
    uses_legacy_cgwindowlist: bool
    runtime_virtual_display_enabled: bool


@dataclass(frozen=True)
class MacOsTccDoctorReport:
    platform: str
    healthy: bool
    accessibility_trusted: bool
    screen_capture_granted: bool
    post_event_granted: bool
    sip_ci_fallback_active: bool
    findings: tuple[str, ...]
    remediations: tuple[str, ...]


def build_macos_sck_videotoolbox_profile(
    *,
    hud_window_ids: Sequence[int],
    prefer_hevc: bool = False,
    physical_display_count: int = 1,
    app_store_distribution: bool = False,
) -> MacOsCaptureProfile:
    """Build a zero-B-frame ScreenCaptureKit + VideoToolbox profile excluding ChaosGuide HUD windows."""
    if isinstance(physical_display_count, bool) or physical_display_count < 0:
        raise ValueError("physical_display_count must be non-negative")
    clean_ids = tuple(
        sorted({int(wid) for wid in hud_window_ids if not isinstance(wid, bool) and int(wid) > 0})
    )
    if not clean_ids:
        raise ValueError("At least one ChaosGuide HUD window ID must be excluded from SCContentFilter")
    # Private CGVirtualDisplay runtime lookup is permitted ONLY in non-App-Store builds with 0 physical monitors.
    use_virtual = (physical_display_count == 0) and (not app_store_distribution)
    return MacOsCaptureProfile(
        backend="ScreenCaptureKit.SCStream",
        pixel_format="kCVPixelFormatType_420YpCbCr8BiPlanarVideoRange",
        codec="hevc" if prefer_hevc else "h264",
        real_time=True,
        allow_frame_reordering=False,
        zero_b_frames=True,
        exclude_hud_window_ids=clean_ids,
        uses_legacy_cgwindowlist=False,
        runtime_virtual_display_enabled=use_virtual,
    )


def classify_cgevent_human_takeover(event_user_data: int, current_epoch: int) -> tuple[bool, int, str]:
    """Distinguish synthetic ChaosControl CGEvents from physical Mac input for <5ms human preemption."""
    if type(current_epoch) is not int or current_epoch < 0:
        raise ValueError("current_epoch must be non-negative")
    if type(event_user_data) is int and event_user_data == CHAOS_SYNTHETIC_CGEVENT_TAG:
        return (False, current_epoch, "SYNTHETIC_AGENT_INPUT")
    return (True, current_epoch + 1, "USER_TAKEOVER_EPOCH_REVOKED")


def remap_modifier_for_macos_target(
    modifiers: Sequence[str],
    *,
    source_platform: str,
    swap_ctrl_cmd: bool = True,
) -> tuple[str, ...]:
    """Optionally map Ctrl <-> Cmd when controlling a macOS host from Android, Windows, or Linux."""
    src = (source_platform or "").strip().lower()
    out: list[str] = []
    for mod in modifiers:
        token = str(mod).strip().lower()
        if swap_ctrl_cmd and src in {"android", "linux", "windows"}:
            if token == "ctrl":
                out.append("cmd")
                continue
            if token == "cmd":
                out.append("ctrl")
                continue
        out.append(token)
    return tuple(out)


def validate_ioplatform_uuid_anchor(raw_uuid: str) -> str:
    """Validate macOS IOKit IOPlatformUUID hardware identity anchor replacing Linux /etc/machine-id."""
    cleaned = (raw_uuid or "").strip()
    upper = cleaned.upper()
    if (
        not _UUID_RE.fullmatch(cleaned)
        or upper in ("00000000-0000-0000-0000-000000000000", "FFFFFFFF-FFFF-FFFF-FFFF-FFFFFFFFFFFF")
    ):
        raise ValueError(f"Invalid IOPlatformUUID hardware anchor: {raw_uuid!r}")
    return upper


def compile_macos_seatbelt_scoped_profile(isolated_tmp_dir: str) -> str:
    """Compile a deny-network, deny-home-dotfile Seatbelt profile for cli.exec_scoped on darwin."""
    tmp = (isolated_tmp_dir or "").strip()
    if not _SAFE_TMP_RE.fullmatch(tmp) or "//" in tmp or tmp.endswith("/"):
        raise ValueError(f"Unsafe isolated temp workdir for Seatbelt sandbox: {isolated_tmp_dir!r}")
    segments = tmp.split("/")[1:]
    if any(seg in ("", ".", "..") for seg in segments):
        raise ValueError(f"Unsafe isolated temp workdir for Seatbelt sandbox: {isolated_tmp_dir!r}")
    if segments[0] == "tmp" and len(segments) < 2:
        raise ValueError(f"Unsafe isolated temp workdir for Seatbelt sandbox: {isolated_tmp_dir!r}")
    if segments[:2] == ["private", "tmp"] and len(segments) < 3:
        raise ValueError(f"Unsafe isolated temp workdir for Seatbelt sandbox: {isolated_tmp_dir!r}")
    if segments[:2] == ["var", "folders"] and (len(segments) < 6 or segments[4] != "T"):
        raise ValueError(f"Unsafe isolated temp workdir for Seatbelt sandbox: {isolated_tmp_dir!r}")
    canonical_tmp = f"/private{tmp}" if segments[0] == "tmp" else tmp
    return (
        "(version 1)\n"
        "(deny default)\n"
        "(deny network*)\n"
        "(allow process-exec process-fork sysctl-read)\n"
        '(allow file-read* (subpath "/usr") (subpath "/bin") (subpath "/System") '
        '(subpath "/Library/Frameworks") (subpath "/Library/Apple") (subpath "/opt/homebrew"))\n'
        f'(allow file-read* file-write* (subpath "{canonical_tmp}"))\n'
    )


def evaluate_macos_tcc_doctor(
    *,
    ax_trusted: bool,
    screen_capture_granted: bool,
    post_event_granted: bool,
    last_sck_error_code: int = 0,
    github_hosted_sip_ci: bool = False,
) -> MacOsTccDoctorReport:
    """Evaluate darwin TCC permissions without checking Linux systemd units, handling CI -3801 cleanly."""
    findings: list[str] = []
    remediations: list[str] = []
    if not ax_trusted:
        findings.append("TCC_ACCESSIBILITY_MISSING")
        remediations.append("Grant Accessibility to ChaosControl in System Settings -> Privacy & Security.")
    if not screen_capture_granted or last_sck_error_code == SCK_TCC_DECLINED_CODE:
        findings.append("TCC_SCREEN_CAPTURE_DECLINED_3801")
        remediations.append("Grant Screen & System Audio Recording to ChaosControl and restart daemon.")
    if not post_event_granted:
        findings.append("TCC_POST_EVENT_MISSING")
        remediations.append("Enable input synthesis access for ChaosControl in Privacy & Security.")
    sip_fallback = bool(github_hosted_sip_ci and last_sck_error_code == SCK_TCC_DECLINED_CODE)
    return MacOsTccDoctorReport(
        platform="darwin",
        healthy=(len(findings) == 0),
        accessibility_trusted=bool(ax_trusted),
        screen_capture_granted=bool(screen_capture_granted and last_sck_error_code != SCK_TCC_DECLINED_CODE),
        post_event_granted=bool(post_event_granted),
        sip_ci_fallback_active=sip_fallback,
        findings=tuple(findings),
        remediations=tuple(remediations),
    )
