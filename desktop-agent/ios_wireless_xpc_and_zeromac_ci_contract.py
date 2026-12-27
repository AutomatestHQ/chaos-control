#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Tier-2 Shizuku-free iOS wireless RemoteXPC/WDA bridge & Zero-Mac CI governance contract."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
import re
import sys
from typing import Mapping, Sequence

_REPO_ROOT = Path(__file__).resolve().parents[1]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from core import version_resolver  # noqa: E402

DEFAULT_EXCLUDED_IOS_BUNDLE_IDS: frozenset[str] = frozenset(
    {
        "com.apple.Passwords",
        "com.agilebits.onepassword-ios",
        "com.bitwarden.authenticator",
        "com.google.Authenticator",
    }
)
FIREWALLED_GPL_TOOLS: frozenset[str] = frozenset({"pymobiledevice3", "libimobiledevice", "ideviceinstaller"})
_ALLOWED_DARWIN_TOOLS: frozenset[str] = frozenset({"go-ios", "remoted", "devicectl", "xcrun"})
_SAFE_UDID_RE = re.compile(r"^[0-9A-Fa-f]{8}-[0-9A-Fa-f]{16}$|^[0-9A-Fa-f]{40}$")
_SAFE_BUNDLE_RE = re.compile(
    r"^[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?)+$"
)
_SHA40_RE = re.compile(r"^[0-9a-f]{40}$")
_APPLE_CALVER_RE = re.compile(r"^[1-9]\d*\.\d{8}\.(?:0|[1-9]\d*)$")


@dataclass(frozen=True)
class Tier2WirelessCommandPlan:
    host_platform: str
    tunnel_provider: str
    tunnel_argv: tuple[str, ...]
    wda_loopback_url: str
    fallback_on_roam_drop: str
    port_forward_argv: tuple[str, ...] = ()


def _normalize_tool_token(raw_tool: str) -> str:
    cleaned = raw_tool.strip().lower().replace("\\", "/")
    base = Path(cleaned).name
    if base.endswith(".exe"):
        base = base[:-4]
    return base


def build_tier2_wireless_tunnel_plan(
    *,
    host_platform: str,
    device_udid: str,
    tunnel_tool_name: str = "go-ios",
    wda_runner_bundle_id: str = "org.automatest.wda.runner",
    local_port: int = 8100,
) -> Tier2WirelessCommandPlan:
    """Build a List[str] argv plan for iOS 17/18+ CoreDevice RemoteXPC without GPL dependencies."""
    if not isinstance(tunnel_tool_name, str):
        raise ValueError(f"Invalid tunnel_tool_name: {tunnel_tool_name!r}")
    tool = _normalize_tool_token(tunnel_tool_name)
    if tool in FIREWALLED_GPL_TOOLS:
        raise PermissionError(f"SPDX firewall violation: {tunnel_tool_name!r} is copyleft and forbidden")
    if not isinstance(device_udid, str):
        raise ValueError(f"Invalid iOS UDID: {device_udid!r}")
    udid = device_udid.strip()
    if not _SAFE_UDID_RE.fullmatch(udid):
        raise ValueError(f"Invalid iOS UDID: {device_udid!r}")
    if not isinstance(wda_runner_bundle_id, str):
        raise ValueError(f"Invalid WDA bundle identifier: {wda_runner_bundle_id!r}")
    bundle = wda_runner_bundle_id.strip()
    if not _SAFE_BUNDLE_RE.fullmatch(bundle):
        raise ValueError(f"Invalid WDA bundle identifier: {wda_runner_bundle_id!r}")
    if isinstance(local_port, bool) or not isinstance(local_port, int):
        raise ValueError("WDA loopback port must be an integer within 8100..8199")
    if not (8100 <= local_port <= 8199):
        raise ValueError("WDA loopback port must stay within 8100..8199")
    if not isinstance(host_platform, str):
        raise ValueError(f"Unsupported Tier-2 companion host platform: {host_platform!r}")
    plat = host_platform.strip().lower()
    if plat == "darwin":
        if tool not in _ALLOWED_DARWIN_TOOLS:
            raise ValueError(f"Unsupported darwin Tier-2 tunnel tool: {tunnel_tool_name!r}")
        provider = "macOS.remoted"
        argv = ("xcrun", "devicectl", "device", "info", "details", "--device", udid)
        port_forward_argv: tuple[str, ...] = ()
    elif plat == "linux":
        if tool != "go-ios":
            raise ValueError("Linux Tier-2 wireless tunnel requires MIT-licensed go-ios binary")
        provider = "go-ios.RemoteXPC"
        argv = ("ios", "runwda", f"--udid={udid}", f"--bundleid={bundle}")
        port_forward_argv = ("ios", "forward", str(local_port), "8100", f"--udid={udid}")
    else:
        raise ValueError(f"Unsupported Tier-2 companion host platform: {host_platform!r}")
    return Tier2WirelessCommandPlan(
        host_platform=plat,
        tunnel_provider=provider,
        tunnel_argv=argv,
        wda_loopback_url=f"http://127.0.0.1:{local_port}",
        fallback_on_roam_drop="SKIP_AND_DEFER_TO_END_REPORT",
        port_forward_argv=port_forward_argv,
    )


def filter_tier2_ios_observation(
    active_bundle_id: str,
    raw_nodes: Sequence[Mapping[str, object]],
    *,
    extra_excluded_bundles: Sequence[str] = (),
) -> dict[str, object]:
    """Redact password-manager/authenticator UI trees during Phase-0/Phase-2 Tier-2 iOS runs."""
    if isinstance(extra_excluded_bundles, (str, bytes)):
        raise ValueError("extra_excluded_bundles must be a sequence of bundle ID strings, not str/bytes")
    excluded_lower = {b.lower() for b in DEFAULT_EXCLUDED_IOS_BUNDLE_IDS} | {
        str(b).strip().lower() for b in extra_excluded_bundles if str(b).strip()
    }
    bundle = active_bundle_id.strip() if isinstance(active_bundle_id, str) else ""
    if not bundle:
        return {"bundle_id": bundle, "redacted": True, "reason": "UNKNOWN_BUNDLE_ID", "nodes": []}
    if bundle.lower() in excluded_lower:
        return {"bundle_id": bundle, "redacted": True, "reason": "EXCLUDED_SENSITIVE_BUNDLE", "nodes": []}
    return {"bundle_id": bundle, "redacted": False, "nodes": [dict(n) for n in raw_nodes]}


def validate_zeromac_ci_workflow_contract(
    *,
    action_pins: Mapping[str, str],
    needs_linux_fast_gate: bool,
    macos_timeout_minutes: int,
    calver_marketing: str,
    calver_build_int: int,
    extension_versions: Mapping[str, tuple[str, int]],
) -> bool:
    """Enforce 40-SHA-pinned actions, ubuntu Gate-1 offloading, <=15m macOS budget, and ITMS-90186 parity."""
    if needs_linux_fast_gate is not True:
        raise ValueError("macos-15 E2E job must depend on ubuntu-latest Gate-1 (actions/runner-images#15291)")
    if isinstance(macos_timeout_minutes, bool) or not isinstance(macos_timeout_minutes, int):
        raise ValueError("macos-15 E2E timeout must be an integer <= 15 minutes")
    if macos_timeout_minutes <= 0 or macos_timeout_minutes > 15:
        raise ValueError("macos-15 E2E timeout must be <= 15 minutes")
    if not isinstance(action_pins, Mapping) or not action_pins:
        raise ValueError("action_pins must be non-empty")
    for action_name, sha in action_pins.items():
        if not isinstance(sha, str) or not _SHA40_RE.fullmatch(sha.strip()):
            raise ValueError(f"Unpinned GitHub Action {action_name!r}: 40-hex commit SHA required")
    if not isinstance(calver_marketing, str) or len(calver_marketing) > 18 or not _APPLE_CALVER_RE.fullmatch(calver_marketing):
        raise ValueError("Apple TN2420 bundle version length/value violation")
    if (
        isinstance(calver_build_int, bool)
        or not isinstance(calver_build_int, int)
        or calver_build_int <= 0
        or len(str(calver_build_int)) > 18
    ):
        raise ValueError("Apple TN2420 bundle version length/value violation")
    expected_build = version_resolver.version_to_android_code(calver_marketing)
    if calver_build_int != expected_build:
        raise ValueError(
            f"CalVer bijective build mismatch for {calver_marketing!r}: {calver_build_int} != {expected_build}"
        )
    if not isinstance(extension_versions, Mapping):
        raise ValueError("extension_versions must be a mapping")
    for ext_name, ext_pair in extension_versions.items():
        if not isinstance(ext_pair, tuple) or len(ext_pair) != 2:
            raise ValueError(f"ITMS-90186 extension version mismatch on {ext_name!r}")
        ext_mkt, ext_bld = ext_pair
        if (
            isinstance(ext_bld, bool)
            or not isinstance(ext_bld, int)
            or ext_mkt != calver_marketing
            or ext_bld != calver_build_int
        ):
            raise ValueError(f"ITMS-90186 extension version mismatch on {ext_name!r}")
    return True
