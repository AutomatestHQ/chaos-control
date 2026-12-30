#!/usr/bin/env python3
"""
nickname_router.py - Deterministic 3-Tier Device Nickname & Capability Router for ChaosControl v4.0.0.

Routing tiers:
  1. Explicit nickname, slot, or bilingual English/Arabic alias match (with heartbeat TTL check).
  2. Capability, command, and reverse-DNS Android package inference:
       - `com.*` / `org.*` Android packages, `android-ui`, `start_bg`, `stop_bg` -> `mobile`
       - `browser.*`, `desktop.*`, `cli.exec_scoped`, `desktop-ui` -> `desktop`
  3. Learned `preferred_device_by_app` lookup, raising `AmbiguousDeviceTargetError` with
     `[mobile.nickname, desktop.nickname]` ONLY when both devices qualify and no preference is learned.
"""

from __future__ import annotations

import re
import time
import urllib.parse
from typing import Any

from security import chaos_crypto as cc

from .device_registry import (
    DEFAULT_SLOT_ALIASES,
    DeviceRegistry,
    VALID_DEVICE_PROFILES,
    VALID_SLOTS,
    resolve_device_profile,
)

DEFAULT_HEARTBEAT_TTL_MS = 300_000

_ANDROID_REVERSE_DNS_RE = re.compile(
    r"^(?:com|org|net|io|dev|me|app|moe|rikka|de|uk|fr|jp|cn|edu|gov)\.[A-Za-z0-9_]+(?:\.[A-Za-z0-9_]+)*(?:/[A-Za-z0-9_.$]+)?$"
)

_MOBILE_EXCLUSIVE_COMMANDS: frozenset[str] = frozenset({
    "start_bg",
    "stop_bg",
})
_IOS_CAPABILITIES: frozenset[str] = frozenset({"ios", "ios-ui", "wda", "xcuitest", "mobile-ios"})
_ANDROID_CAPABILITIES: frozenset[str] = frozenset({
    "android",
    "android-ui",
    "virtual-display",
    "shaft-mcp-mobile",
    "mobile-android",
})
_DESKTOP_PROFILE_CAPABILITIES: frozenset[str] = frozenset({
    "desktop-linux",
    "desktop-windows",
    "desktop-macos",
})
_DESKTOP_CAPABILITIES: frozenset[str] = frozenset({
    "desktop-ui",
    "browser",
    "cli-scoped",
    "shaft-cli",
    "shaft-mcp",
}) | _DESKTOP_PROFILE_CAPABILITIES


class DeviceRoutingError(cc.ChaosSecurityError):
    """Base exception for device resolution failures."""


class DeviceNotEnrolledError(DeviceRoutingError):
    def __init__(self, target_desc: str) -> None:
        super().__init__("DEVICE_NOT_ENROLLED", f"Required target device is not enrolled: {target_desc}")


class DeviceOfflineError(DeviceRoutingError):
    def __init__(self, nickname: str, age_ms: int, ttl_ms: int) -> None:
        self.nickname = nickname
        self.age_ms = age_ms
        self.ttl_ms = ttl_ms
        super().__init__(
            "DEVICE_OFFLINE",
            f"Device '{nickname}' heartbeat stale ({age_ms}ms > {ttl_ms}ms TTL)",
        )


class AmbiguousDeviceTargetError(DeviceRoutingError):
    def __init__(self, candidates: list[str], app_or_domain: str = "") -> None:
        self.candidates = list(candidates)
        self.app_or_domain = app_or_domain
        ctx = f" for '{app_or_domain}'" if app_or_domain else ""
        super().__init__(
            "AMBIGUOUS_DEVICE_TARGET",
            f"Ambiguous target device{ctx}; specify one of {self.candidates}",
        )


def _device_profile(device: dict[str, Any]) -> str:
    prof = device.get("device_profile")
    if isinstance(prof, str) and prof in VALID_DEVICE_PROFILES:
        return prof
    try:
        return resolve_device_profile(str(device.get("slot") or ""), str(device.get("platform") or ""))
    except cc.ChaosSecurityError:
        return ""


def _attach_routing_metadata(device: dict[str, Any]) -> dict[str, Any]:
    out = dict(device)
    prof = _device_profile(out)
    if prof:
        out["device_profile"] = prof
    sub_id = out.get("subslot_device_id")
    if isinstance(sub_id, str) and sub_id.strip():
        out["subslot_device_id"] = sub_id.strip()
    return out


def _check_heartbeat(
    device: dict[str, Any],
    *,
    now_ms: int,
    heartbeat_ttl_ms: int,
    enforce_heartbeat: bool,
) -> dict[str, Any]:
    if enforce_heartbeat and heartbeat_ttl_ms > 0:
        hb_ms = int(device.get("heartbeat_at_ms", 0))
        age_ms = max(0, now_ms - hb_ms)
        if age_ms > heartbeat_ttl_ms:
            raise DeviceOfflineError(str(device["nickname"]), age_ms, heartbeat_ttl_ms)
    return _attach_routing_metadata(device)


def _extract_commands(task: dict[str, Any] | None) -> list[str]:
    if not isinstance(task, dict):
        return []
    cmds: list[str] = []
    if isinstance(task.get("cmd"), str) and task["cmd"].strip():
        cmds.append(task["cmd"].strip().lower())
    steps = task.get("steps")
    if isinstance(steps, list):
        for s in steps:
            if isinstance(s, dict) and isinstance(s.get("cmd"), str) and s["cmd"].strip():
                cmds.append(s["cmd"].strip().lower())
    return cmds


def _extract_package_hint(task: dict[str, Any] | None, app_or_domain: str | None) -> str:
    if app_or_domain and _ANDROID_REVERSE_DNS_RE.fullmatch(app_or_domain.strip()):
        return app_or_domain.strip()
    if not isinstance(task, dict):
        return ""
    if isinstance(task.get("package"), str) and task["package"].strip():
        return task["package"].strip()
    steps = task.get("steps")
    if isinstance(steps, list):
        for s in steps:
            if isinstance(s, dict) and isinstance(s.get("package"), str) and s["package"].strip():
                return s["package"].strip()
    return ""


def _normalize_app_key(task: dict[str, Any] | None, app_or_domain: str | None) -> str:
    raw = (app_or_domain or "").strip()
    if not raw and isinstance(task, dict):
        for key in ("app", "domain", "package", "uri", "url"):
            val = task.get(key)
            if isinstance(val, str) and val.strip():
                raw = val.strip()
                break
        if not raw and isinstance(task.get("steps"), list):
            for s in task["steps"]:
                if not isinstance(s, dict):
                    continue
                for key in ("package", "url", "uri"):
                    val = s.get(key)
                    if isinstance(val, str) and val.strip():
                        raw = val.strip()
                        break
                if raw:
                    break
    if not raw:
        return ""
    if "://" in raw:
        parsed = urllib.parse.urlparse(raw)
        if parsed.hostname:
            return parsed.hostname.lower()
    return raw.lower()


def _infer_required_slot_and_profile(
    task: dict[str, Any] | None,
    app_or_domain: str | None,
    capability: str | None,
) -> tuple[str | None, str | None]:
    cap = (capability or "").strip().lower()
    if cap in _IOS_CAPABILITIES:
        return ("mobile", "mobile-ios")
    if cap in _ANDROID_CAPABILITIES:
        return ("mobile", "mobile-android")
    if cap in _DESKTOP_PROFILE_CAPABILITIES:
        return ("desktop", cap)
    if cap in _DESKTOP_CAPABILITIES:
        return ("desktop", None)

    pkg_hint = _extract_package_hint(task, app_or_domain)
    cmds = _extract_commands(task)
    needs_desktop = any(
        c in cc.DESKTOP_ONLY_V3_COMMANDS
        or c.startswith(("browser.", "desktop.", "cli.", "shaft.", "github."))
        for c in cmds
    )
    needs_ios = any(c.startswith(("wda.", "xcuitest.", "ios.")) for c in cmds)
    needs_android_exclusive = any(c in _MOBILE_EXCLUSIVE_COMMANDS for c in cmds)
    needs_mobile = needs_ios or needs_android_exclusive or bool(pkg_hint)

    if needs_desktop and needs_mobile:
        raise DeviceRoutingError(
            "CONFLICTING_SLOT_CAPABILITIES",
            "Task mixes mobile-exclusive VirtualDisplay/iOS/package actions with desktop-only commands",
        )
    if needs_ios and needs_android_exclusive:
        raise DeviceRoutingError(
            "CONFLICTING_SLOT_CAPABILITIES",
            "Task mixes iOS WDA/XCUITest actions with Android VirtualDisplay commands",
        )
    if needs_ios:
        return ("mobile", "mobile-ios")
    if needs_android_exclusive:
        return ("mobile", "mobile-android")
    if pkg_hint and _ANDROID_REVERSE_DNS_RE.fullmatch(pkg_hint):
        return ("mobile", None)
    if needs_desktop:
        return ("desktop", None)
    if needs_mobile:
        return ("mobile", "mobile-android")
    return (None, None)


def _infer_required_slot(
    task: dict[str, Any] | None,
    app_or_domain: str | None,
    capability: str | None,
) -> str | None:
    slot, _ = _infer_required_slot_and_profile(task, app_or_domain, capability)
    return slot


def _norm_target_token(value: str) -> str:
    return " ".join((value or "").strip().lower().split())


def _resolve_explicit_target(
    registry: DeviceRegistry,
    active: list[dict[str, Any]],
    explicit_target: str,
    *,
    app_key: str,
) -> dict[str, Any]:
    clean_target = _norm_target_token(explicit_target)

    # Bare slot names (`mobile`, `desktop`) are ambiguous when 2+ devices occupy that slot.
    if clean_target in VALID_SLOTS:
        slot_devs = registry.list_active_devices_for_slot(clean_target)
        if not slot_devs:
            raise DeviceNotEnrolledError(explicit_target)
        if len(slot_devs) > 1:
            raise AmbiguousDeviceTargetError(
                [str(d["nickname"]) for d in slot_devs],
                app_or_domain=app_key,
            )
        return slot_devs[0]

    # Exact nickname match (case-insensitive) always routes deterministically (e.g. `phone`, `OnePlus13` -> `oneplus13`).
    for dev in active:
        if _norm_target_token(str(dev.get("nickname") or "")) == clean_target:
            return dev

    # Exact subslot_device_id match.
    for dev in active:
        sub_id = str(dev.get("subslot_device_id") or "").strip()
        if sub_id and _norm_target_token(sub_id) == clean_target:
            return dev

    # Default slot aliases (e.g. `android`, `my phone`) fail closed when 2+ devices occupy that slot.
    for slot_name in VALID_SLOTS:
        default_aliases = {_norm_target_token(a) for a in DEFAULT_SLOT_ALIASES[slot_name]}
        if clean_target in default_aliases:
            slot_devs = registry.list_active_devices_for_slot(slot_name)
            if len(slot_devs) > 1:
                raise AmbiguousDeviceTargetError(
                    [str(d["nickname"]) for d in slot_devs],
                    app_or_domain=app_key,
                )
            if len(slot_devs) == 1:
                return slot_devs[0]
            raise DeviceNotEnrolledError(explicit_target)

    # Custom alias match across active devices.
    alias_matches = [
        dev
        for dev in active
        if clean_target in {_norm_target_token(str(a)) for a in (dev.get("aliases") or [])}
    ]
    if len(alias_matches) == 1:
        return alias_matches[0]
    if len(alias_matches) > 1:
        raise AmbiguousDeviceTargetError(
            [str(d["nickname"]) for d in alias_matches],
            app_or_domain=app_key,
        )
    raise DeviceNotEnrolledError(explicit_target)


def resolve_target_device(
    registry: DeviceRegistry,
    *,
    target: str | None = None,
    target_device_id: str | None = None,
    target_spki_sha256: str | None = None,
    task: dict[str, Any] | None = None,
    app_or_domain: str | None = None,
    capability: str | None = None,
    learned_preferences: dict[str, str] | None = None,
    now_ms: int | None = None,
    heartbeat_ttl_ms: int = DEFAULT_HEARTBEAT_TTL_MS,
    enforce_heartbeat: bool = True,
) -> dict[str, Any]:
    """
    Resolve a target device entry from `registry` using the 3-tier resolution order:
      Tier 1: Explicit SPKI / device_id / nickname / alias / slot match (+ heartbeat TTL check).
      Tier 2: Capability, command, or Android reverse-DNS package inference.
      Tier 3: Learned `preferred_device_by_app` lookup (or sole enrolled compatible device),
              raising `AmbiguousDeviceTargetError` when multiple candidates qualify and no
              preference is learned.
    """
    curr_ms = int(now_ms if now_ms is not None else round(time.time() * 1000))
    active = registry.list_active_devices()
    if not active:
        raise DeviceNotEnrolledError(target or target_device_id or target_spki_sha256 or app_or_domain or "no active devices in registry")

    explicit_target = (
        target
        or (str(task.get("target_nickname") or task.get("target") or "") if isinstance(task, dict) else "")
    ).strip()
    eff_spki = (
        target_spki_sha256
        or (str(task.get("target_device_spki_sha256") or "") if isinstance(task, dict) else "")
    ).strip().lower()
    eff_device_id = (
        target_device_id
        or (str(task.get("target_device_id") or "") if isinstance(task, dict) else "")
    ).strip()
    app_key = _normalize_app_key(task, app_or_domain)

    # Optional hardware SPKI / device_id selectors
    id_matched: dict[str, Any] | None = None
    if eff_spki:
        id_matched = registry.find_device_by_spki(eff_spki)
        if id_matched is None:
            raise DeviceNotEnrolledError(f"spki:{eff_spki[:16]}")
    if eff_device_id:
        eff_id_norm = eff_device_id.lower()
        found_by_id: dict[str, Any] | None = None
        for dev in active:
            if str(dev.get("device_id") or "").strip().lower() == eff_id_norm:
                found_by_id = dev
                break
        if found_by_id is None:
            found_by_id = registry.find_device_by_subslot_id(eff_id_norm)
        if found_by_id is None:
            raise DeviceNotEnrolledError(f"device_id:{eff_device_id}")
        if id_matched is not None and str(id_matched.get("spki_sha256") or "") != str(found_by_id.get("spki_sha256") or ""):
            raise cc.ChaosSecurityError(
                "TARGET_DEVICE_MISMATCH",
                "target_spki_sha256 and target_device_id refer to different devices",
            )
        id_matched = found_by_id

    # Tier 1: Explicit nickname / alias / slot match (or SPKI/device_id lookup)
    if explicit_target or id_matched is not None:
        if explicit_target:
            matched = _resolve_explicit_target(registry, active, explicit_target, app_key=app_key)
            if id_matched is not None and str(id_matched.get("spki_sha256") or "") != str(matched.get("spki_sha256") or ""):
                raise cc.ChaosSecurityError(
                    "TARGET_DEVICE_MISMATCH",
                    f"Explicit target '{matched['nickname']}' does not match requested device_id/SPKI",
                )
        else:
            assert id_matched is not None
            matched = id_matched
        req_slot, req_profile = _infer_required_slot_and_profile(task, app_or_domain, capability)
        if req_slot is not None and matched["slot"] != req_slot:
            raise cc.ChaosSecurityError(
                "SLOT_CMD_FORBIDDEN",
                f"Task requires '{req_slot}' capabilities, but explicit target '{matched['nickname']}' is '{matched['slot']}'",
            )
        matched_profile = _device_profile(matched)
        if req_profile is not None and matched_profile and matched_profile != req_profile:
            raise cc.ChaosSecurityError(
                "SLOT_CMD_FORBIDDEN",
                f"Task requires '{req_profile}' profile, but explicit target '{matched['nickname']}' is '{matched_profile}'",
            )
        return _check_heartbeat(
            matched,
            now_ms=curr_ms,
            heartbeat_ttl_ms=heartbeat_ttl_ms,
            enforce_heartbeat=enforce_heartbeat,
        )

    prefs = {str(k).strip().lower(): str(v).strip().lower() for k, v in (learned_preferences or {}).items()}

    # Tier 2: Capability / profile / command / reverse-DNS package inference
    inferred_slot, inferred_profile = _infer_required_slot_and_profile(task, app_or_domain, capability)
    if inferred_slot is not None:
        matches = [
            d
            for d in active
            if d["slot"] == inferred_slot
            and (inferred_profile is None or _device_profile(d) == inferred_profile)
        ]
        if not matches:
            desc = f"profile:{inferred_profile}" if inferred_profile else f"slot:{inferred_slot}"
            raise DeviceNotEnrolledError(desc)
        if len(matches) == 1:
            return _check_heartbeat(
                matches[0],
                now_ms=curr_ms,
                heartbeat_ttl_ms=heartbeat_ttl_ms,
                enforce_heartbeat=enforce_heartbeat,
            )
        if app_key and app_key in prefs:
            pref_dev = registry.get_active_device(prefs[app_key])
            if pref_dev is not None and any(d["nickname"] == pref_dev["nickname"] for d in matches):
                return _check_heartbeat(
                    pref_dev,
                    now_ms=curr_ms,
                    heartbeat_ttl_ms=heartbeat_ttl_ms,
                    enforce_heartbeat=enforce_heartbeat,
                )
        raise AmbiguousDeviceTargetError([str(d["nickname"]) for d in matches], app_or_domain=app_key)

    # Tier 3: Learned `preferred_device_by_app` lookup
    if app_key and app_key in prefs:
        pref_dev = registry.get_active_device(prefs[app_key])
        if pref_dev is not None:
            return _check_heartbeat(
                pref_dev,
                now_ms=curr_ms,
                heartbeat_ttl_ms=heartbeat_ttl_ms,
                enforce_heartbeat=enforce_heartbeat,
            )

    # Sole active device qualifies unambiguously for generic UI/web tasks
    if len(active) == 1:
        return _check_heartbeat(
            active[0],
            now_ms=curr_ms,
            heartbeat_ttl_ms=heartbeat_ttl_ms,
            enforce_heartbeat=enforce_heartbeat,
        )

    # Multiple active devices and neither Tier 1, Tier 2, nor Tier 3 disambiguated
    candidates = [str(d["nickname"]) for d in active]
    raise AmbiguousDeviceTargetError(candidates, app_or_domain=app_key)
