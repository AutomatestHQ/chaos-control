#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""ChaosControl Tier-1 iOS/iPadOS & macOS client enrollment, physical-touch approval, and WKWebView batch contract."""

from __future__ import annotations

from dataclasses import dataclass
import hmac
import re
from typing import Mapping, Sequence
from urllib.parse import quote as _url_quote

MIN_OIDC_PBKDF2_ROUNDS = 210_000
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_PEER_DEVICE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{1,63}$")
_PEER_NICKNAME_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{1,23}$")
_SAFE_WEB_CMD_PREFIXES = (
    "start_bg",
    "deeplink",
    "wait_ms",
    "ui.tree",
    "ui.observe_state",
    "ui.tap",
    "ui.replace_text",
    "ui.scroll_until_visible",
    "stop_bg",
)


@dataclass(frozen=True)
class AppleFleetNodeEnrollment:
    device_id: str
    platform: str
    form_factor: str
    spki_sha256: str
    attestation_tier: str
    promotion_120hz_enabled: bool
    paste_control_prompt_free: bool


def enroll_apple_fleet_node(
    *,
    platform: str,
    form_factor: str,
    spki_sha256_hex: str,
    owner_sub_pbkdf2_hex: str,
    candidate_sub_pbkdf2_hex: str,
    pbkdf2_iterations: int,
    secure_enclave_backed: bool,
    app_attest_verified: bool,
    is_simulator_test_build: bool = False,
    promotion_info_plist_flag: bool = True,
) -> AppleFleetNodeEnrollment:
    """Validate 4-layer ADR-009 enrollment for iOS, iPadOS, and macOS peers."""
    if not isinstance(platform, str):
        raise ValueError(f"Unsupported Apple platform: {platform!r}")
    plat = platform.strip().lower()
    if plat not in {"ios", "macos"}:
        raise ValueError(f"Unsupported Apple platform: {platform!r}")
    if not isinstance(form_factor, str):
        raise ValueError(f"Unsupported form_factor: {form_factor!r}")
    ff = form_factor.strip().lower()
    if ff not in {"mobile", "tablet", "desktop"}:
        raise ValueError(f"Unsupported form_factor: {form_factor!r}")
    if plat == "macos" and ff != "desktop":
        raise ValueError(f"macOS peer requires form_factor='desktop', got {form_factor!r}")
    if plat == "ios" and ff not in {"mobile", "tablet"}:
        raise ValueError(f"iOS/iPadOS peer requires mobile or tablet form_factor, got {form_factor!r}")
    if not isinstance(spki_sha256_hex, str):
        raise ValueError("spki_sha256_hex must be 64 lowercase hex characters")
    spki = spki_sha256_hex.strip().lower()
    if not _HEX64_RE.fullmatch(spki):
        raise ValueError("spki_sha256_hex must be 64 lowercase hex characters")
    if isinstance(pbkdf2_iterations, bool) or not isinstance(pbkdf2_iterations, int):
        raise PermissionError("OIDC sub digest rounds must be an integer >= 210,000")
    if pbkdf2_iterations < MIN_OIDC_PBKDF2_ROUNDS:
        raise PermissionError("OIDC sub digest rounds below 210,000 minimum")
    if not isinstance(owner_sub_pbkdf2_hex, str) or not isinstance(candidate_sub_pbkdf2_hex, str):
        raise PermissionError("FLEET_ADMISSION_DENIED: Owner OIDC sub mismatch")
    owner_digest = owner_sub_pbkdf2_hex.strip().lower()
    cand_digest = candidate_sub_pbkdf2_hex.strip().lower()
    if (
        not _HEX64_RE.fullmatch(owner_digest)
        or not _HEX64_RE.fullmatch(cand_digest)
        or not hmac.compare_digest(owner_digest, cand_digest)
    ):
        raise PermissionError("FLEET_ADMISSION_DENIED: Owner OIDC sub mismatch")
    if not isinstance(promotion_info_plist_flag, bool):
        raise ValueError("promotion_info_plist_flag must be a boolean")
    if secure_enclave_backed is True and app_attest_verified is True:
        tier = "secure_enclave_app_attest"
    elif secure_enclave_backed is True and plat == "macos":
        tier = "secure_enclave_macos"
    elif is_simulator_test_build is True and plat == "ios":
        tier = "simulator_software_tee"
    else:
        raise PermissionError("Physical Apple devices require Secure Enclave non-exportable P-256 identity")
    if plat == "ios" and not promotion_info_plist_flag:
        raise ValueError("iOS Compose/UIKit shell requires CADisableMinimumFrameDurationOnPhone=true for 120Hz")
    return AppleFleetNodeEnrollment(
        device_id=f"dev-{plat}-{spki[:12]}",
        platform=plat,
        form_factor=ff,
        spki_sha256=spki,
        attestation_tier=tier,
        promotion_120hz_enabled=promotion_info_plist_flag,
        paste_control_prompt_free=True,
    )


def verify_ios_physical_touch_approval(touch_type: str, obscured: bool, approvals_consumed: int) -> bool:
    """Enforce ADR-003/ADR-006/ADR-007 physical hardware direct touch and MAX_APPROVALS = 1 on iOS."""
    if isinstance(approvals_consumed, bool) or not isinstance(approvals_consumed, int) or approvals_consumed < 0:
        raise ValueError("approvals_consumed must be a non-negative integer")
    if approvals_consumed >= 1:
        raise PermissionError("APPROVAL_BUDGET_EXCEEDED: MAX_APPROVALS = 1")
    if obscured is not False or not isinstance(touch_type, str) or touch_type.strip().lower() != "direct":
        raise PermissionError("REVIEW_CONFIRM_BYPASS_DENY: direct non-obscured UITouch required")
    return True


def validate_ios_tier1_wkwebview_batch(steps: Sequence[Mapping[str, object]]) -> dict[str, object]:
    """Validate a Tier-1 sandboxed iOS WKWebView share-link/web batch in WKContentWorld.defaultClient."""
    if isinstance(steps, (str, bytes, Mapping)) or not steps:
        raise ValueError("WKWebView batch requires non-empty steps")
    cmds: list[str] = []
    for step in steps:
        if not isinstance(step, Mapping):
            raise ValueError("Each WKWebView batch step must be a mapping")
        raw_cmd = step.get("cmd")
        cmd = raw_cmd.strip() if isinstance(raw_cmd, str) else ""
        if cmd not in _SAFE_WEB_CMD_PREFIXES:
            raise PermissionError(
                f"Tier-1 sandboxed iOS cannot run native cross-app command {cmd!r} without Tier-2 wireless bridge"
            )
        cmds.append(cmd)
    if cmds[-1] != "stop_bg":
        raise ValueError("Tier-1 WKWebView batch must terminate with stop_bg teardown")
    if "stop_bg" in cmds[:-1]:
        raise ValueError("Tier-1 WKWebView batch may only issue stop_bg as the final teardown step")
    return {
        "content_world": "WKContentWorld.defaultClient",
        "steps_validated": len(cmds),
        "teardown_stop_bg_verified": True,
    }


IOS_LOCAL_TERMINAL_SCHEMA = "chaos-ios-local-terminal/v1"
IOS_CHAOSTERM_BUNDLE_ID = "io.shafthq.chaosterm.ios"
IOS_LOCAL_TERMINAL_URI = "chaosterm://local"


@dataclass(frozen=True)
class IosLocalHostTerminalContract:
    """Symmetric iOS local host terminal contract matching Android `LocalHostTerminalActivity`."""

    schema: str
    preferred_uri: str
    preferred_bundle_id: str
    fallback_mode: str
    remote_connect_uri: str | None
    sandbox_compliant: bool
    allows_arbitrary_host_fork: bool
    preserves_systemd: bool
    max_approvals: int
    generation_epoch: int

    def to_dict(self) -> dict[str, object]:
        return {
            "schema": self.schema,
            "preferred_uri": self.preferred_uri,
            "preferred_bundle_id": self.preferred_bundle_id,
            "fallback_mode": self.fallback_mode,
            "remote_connect_uri": self.remote_connect_uri,
            "sandbox_compliant": self.sandbox_compliant,
            "allows_arbitrary_host_fork": self.allows_arbitrary_host_fork,
            "preserves_systemd": self.preserves_systemd,
            "max_approvals": self.max_approvals,
            "generation_epoch": self.generation_epoch,
        }


def build_ios_local_host_terminal_contract(
    *,
    chaosterm_installed: bool,
    target_peer_device_id: str | None = None,
    target_peer_nickname: str | None = None,
    target_peer_spki_sha256: str | None = None,
    generation_epoch: int = 1,
) -> IosLocalHostTerminalContract:
    """Build and validate the iOS local host terminal launch & fallback contract (#309)."""
    if not isinstance(chaosterm_installed, bool):
        raise ValueError("chaosterm_installed must be a boolean")
    if isinstance(generation_epoch, bool) or not isinstance(generation_epoch, int) or generation_epoch <= 0:
        raise ValueError("generation_epoch must be a positive integer")
    remote_uri: str | None = None
    if target_peer_device_id is not None or target_peer_nickname is not None or target_peer_spki_sha256 is not None:
        if not (isinstance(target_peer_device_id, str) and _PEER_DEVICE_ID_RE.fullmatch(target_peer_device_id.strip())):
            raise ValueError("target_peer_device_id must match ^[A-Za-z0-9][A-Za-z0-9._:-]{1,63}$")
        if not (isinstance(target_peer_nickname, str) and _PEER_NICKNAME_RE.fullmatch(target_peer_nickname.strip())):
            raise ValueError("target_peer_nickname must match ^[a-z0-9][a-z0-9_-]{1,23}$")
        if not (isinstance(target_peer_spki_sha256, str) and _HEX64_RE.fullmatch(target_peer_spki_sha256.strip().lower())):
            raise ValueError("target_peer_spki_sha256 must be 64 lowercase hex chars")
        enc_dev = _url_quote(target_peer_device_id.strip(), safe="")
        enc_nick = _url_quote(target_peer_nickname.strip(), safe="")
        enc_spki = _url_quote(target_peer_spki_sha256.strip().lower(), safe="")
        remote_uri = (
            f"chaosterm://connect?device_id={enc_dev}"
            f"&nick={enc_nick}"
            f"&spki={enc_spki}"
            f"&epoch={generation_epoch}"
        )
    fallback = "chaosterm_app_local" if chaosterm_installed else "in_app_sandbox_shell_or_fleet_ssh"
    return IosLocalHostTerminalContract(
        schema=IOS_LOCAL_TERMINAL_SCHEMA,
        preferred_uri=IOS_LOCAL_TERMINAL_URI,
        preferred_bundle_id=IOS_CHAOSTERM_BUNDLE_ID,
        fallback_mode=fallback,
        remote_connect_uri=remote_uri,
        sandbox_compliant=True,
        allows_arbitrary_host_fork=False,
        preserves_systemd=True,
        max_approvals=1,
        generation_epoch=generation_epoch,
    )
