#!/usr/bin/env python3
"""
device_registry.py - Signed 2-Slot Multi-Device Vault Registry for ChaosControl v4.0.0.

Enforces:
  - At most 1 active `mobile` (`android`) slot and 1 active `desktop` (`linux` | `windows` | `macos`)
    slot per owner vault (independent enrollment: phone-only, desktop-only, or both).
  - Detached owner ECDSA P-256 signature over canonical `registry.json` (`version: "3.0"`).
  - Explicit `rotate=True` required to replace an occupied slot, atomically tombstoning the prior
    device's `spki_sha256` inside `revoked_spkis`.
  - Live `rename_device(nickname_or_slot, new_nickname)` preserving hardware SPKI while updating
    canonical nickname and queue/results bus subpaths.
  - Instant `revoke_device(nickname)` revocation tombstoning `spki_sha256`.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import time
from pathlib import Path
from typing import Any

from core.safe_fs import atomic_write_regular_file, read_regular_file
from core.version import APP_VERSION
from security import chaos_crypto as cc

REGISTRY_SCHEMA = "chaos-device-registry/v3"
REGISTRY_VERSION = "3.0"
FLEET_REGISTRY_SCHEMA = "chaos-fleet-registry/v4"
FLEET_REGISTRY_VERSION = "4.0"
REGISTRY_SIG_DOMAIN = b"ChaosDeviceRegistry-v3-SIG\x00"
DEVICE_CAPABILITIES_SCHEMA = "chaos-device-capabilities/v1"
_CAPABILITY_SECRET_SUBSTRS: tuple[str, ...] = (
    "secret",
    "password",
    "passwd",
    "token",
    "apikey",
    "api_key",
    "private",
    "bearer",
    "authorization",
    "cookie",
    "credential",
    "signing",
    "master_key",
)

VALID_SLOTS: tuple[str, ...] = ("mobile", "desktop")
MOBILE_PLATFORMS: tuple[str, ...] = ("android", "ios")
DESKTOP_PLATFORMS: tuple[str, ...] = ("linux", "windows", "macos")
VALID_DEVICE_PROFILES: tuple[str, ...] = (
    "mobile-android",
    "mobile-ios",
    "desktop-linux",
    "desktop-windows",
    "desktop-macos",
)
NICKNAME_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{1,23}$")
SUBSLOT_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")
_RAW_UDID_RE = re.compile(
    r"^(?:[0-9a-fA-F]{40}|[0-9a-fA-F]{8}-[0-9a-fA-F]{16}|[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12})$"
)

DEFAULT_SLOT_ALIASES: dict[str, tuple[str, ...]] = {
    "mobile": ("phone", "android", "my phone", "mobile", "موبايلي", "تليفوني", "هاتفي"),
    "desktop": ("pc", "workstation", "laptop", "desktop", "computer", "جهازي", "كمبيوتري", "لابتوبي"),
}

DEFAULT_SLOT_CAPABILITIES: dict[str, tuple[str, ...]] = {
    "mobile": ("android-ui", "virtual-display", "deeplink", "shaft-mcp-mobile"),
    "desktop": ("desktop-ui", "browser", "cli-scoped", "shaft-cli", "shaft-mcp"),
}

DEFAULT_PROFILE_CAPABILITIES: dict[str, tuple[str, ...]] = {
    "mobile-android": DEFAULT_SLOT_CAPABILITIES["mobile"],
    "mobile-ios": ("ios-ui", "wda", "xcuitest", "deeplink", "mobile-ios"),
    "desktop-linux": DEFAULT_SLOT_CAPABILITIES["desktop"],
    "desktop-windows": DEFAULT_SLOT_CAPABILITIES["desktop"],
    "desktop-macos": DEFAULT_SLOT_CAPABILITIES["desktop"],
}


def resolve_device_profile(slot: str, platform: str = "") -> str:
    """Resolve and validate the typed device profile (`<slot>-<platform>`)."""
    clean_slot = (slot or "").strip().lower()
    if clean_slot not in VALID_SLOTS:
        raise cc.ChaosSecurityError("SLOT_INVALID", f"Invalid device slot {slot!r}")
    clean_platform = (platform or ("android" if clean_slot == "mobile" else "linux")).strip().lower()
    allowed_platforms = MOBILE_PLATFORMS if clean_slot == "mobile" else DESKTOP_PLATFORMS
    if clean_platform not in allowed_platforms:
        raise cc.ChaosSecurityError(
            "PLATFORM_SLOT_MISMATCH",
            f"Platform {platform!r} is not valid for slot '{clean_slot}' (expected {allowed_platforms})",
        )
    return f"{clean_slot}-{clean_platform}"


def validate_subslot_device_id(subslot_device_id: str) -> str:
    """Validate logical subslot ID while rejecting malformed strings and raw UDIDs/UUIDs."""
    clean = (subslot_device_id or "").strip().lower()
    if not clean:
        return ""
    if not SUBSLOT_ID_RE.fullmatch(clean) or _RAW_UDID_RE.fullmatch(clean):
        raise cc.ChaosSecurityError(
            "SUBSLOT_ID_INVALID",
            "Invalid subslot_device_id: must be a logical slug (not a raw UDID/UUID)",
        )
    return clean


def _scrub_secret_fields(obj: Any) -> Any:
    if isinstance(obj, dict):
        cleaned: dict[str, Any] = {}
        for k, v in obj.items():
            kl = str(k).strip().lower()
            if any(sub in kl for sub in _CAPABILITY_SECRET_SUBSTRS):
                continue
            cleaned[str(k)] = _scrub_secret_fields(v)
        return cleaned
    if isinstance(obj, list):
        return [_scrub_secret_fields(item) for item in obj]
    return obj


def build_device_capabilities(
    *,
    slot: str = "desktop",
    platform: str = "",
    version: str = APP_VERSION,
    driver: str = "",
    readiness: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Build secret-free JSON capabilities descriptor for `device.capabilities`."""
    clean_slot = (slot or "desktop").strip().lower()
    if clean_slot not in VALID_SLOTS:
        raise cc.ChaosSecurityError("SLOT_INVALID", f"Invalid device slot {slot!r}")
    clean_platform = (platform or ("android" if clean_slot == "mobile" else "desktop")).strip().lower()
    profile_cand = f"{clean_slot}-{clean_platform}"
    caps_list = list(
        DEFAULT_PROFILE_CAPABILITIES[profile_cand]
        if profile_cand in DEFAULT_PROFILE_CAPABILITIES
        else DEFAULT_SLOT_CAPABILITIES[clean_slot]
    )
    default_driver = (
        "wda-xcuitest"
        if profile_cand == "mobile-ios"
        else ("shizuku-virtual-display" if clean_slot == "mobile" else "shaft-mcp-bridge")
    )
    allowed_cmds = sorted(
        cc.MOBILE_ALLOWED_V3_COMMANDS if clean_slot == "mobile" else cc.DESKTOP_ALLOWED_V3_COMMANDS
    )
    readonly_cmds = sorted(
        cc.MOBILE_PHASE0_READONLY_OPS if clean_slot == "mobile" else cc.PHASE0_READONLY_OPS
    )
    doc: dict[str, Any] = {
        "schema": DEVICE_CAPABILITIES_SCHEMA,
        "slot": clean_slot,
        "platform": clean_platform,
        "version": str(version),
        "driver": str(driver or default_driver),
        "coord_spaces": ["px", "dp", "norm1000"],
        "execution_surfaces": sorted(cc.VALID_EXECUTION_SURFACES),
        "capabilities": caps_list,
        "allowed_commands": allowed_cmds,
        "readonly_commands": readonly_cmds,
        "approval_contract": {
            "adr": "ADR-005",
            "execution_lease_adr": "ADR-003",
            "max_approvals": cc.MAX_APPROVALS,
            "max_discovery_gate_approvals": cc.MAX_DISCOVERY_GATE_APPROVALS,
            "max_execution_gate_approvals": cc.MAX_EXECUTION_GATE_APPROVALS,
            "total_campaign_approvals_max": cc.TOTAL_CAMPAIGN_APPROVALS_MAX,
            "mid_run_approvals_allowed": cc.MID_RUN_APPROVALS_ALLOWED,
            "post_run_approvals_allowed": cc.POST_RUN_APPROVALS_ALLOWED,
            "unexpected_policy": "SKIP_AND_DEFER_TO_END_REPORT",
        },
        "app_functions_note": (
            "API 31-35 uses Shizuku/a11y core; API 36+ androidx.appfunctions is additive evaluation only."
            if clean_slot == "mobile"
            else "Desktop slot uses AT-SPI2/UIA/AXUIElement + Playwright/BiDi + shell=False cli.exec_scoped."
        ),
    }
    if profile_cand == "mobile-android":
        doc["app_functions_contract"] = {
            "contract_version": "appfunctions-contract/v1",
            "min_api_level": 36,
            "mode": "additive_opt_in",
            "default_enabled": False,
            "bypasses_owner_policy": False,
            "bypasses_approval_lease": False,
            "max_approvals": cc.MAX_APPROVALS,
        }
    if readiness is not None:
        doc["readiness"] = _scrub_secret_fields(readiness)
    return doc


def build_device_guide(
    *,
    slot: str = "desktop",
    platform: str = "",
    version: str = APP_VERSION,
    driver: str = "",
    capabilities: dict[str, Any] | None = None,
) -> str:
    """Build secret-free Markdown operator guide for `device.guide`."""
    caps = (
        capabilities
        if capabilities is not None
        else build_device_capabilities(slot=slot, platform=platform, version=version, driver=driver)
    )
    ac = caps["approval_contract"]
    lines = [
        f"# ChaosControl Device Guide (`{caps['slot']}` / `{caps['platform']}`)",
        "",
        f"- **Version:** `{caps['version']}`",
        f"- **Driver:** `{caps['driver']}`",
        f"- **Coord spaces:** `{', '.join(caps['coord_spaces'])}` (`norm1000` bounds: `0..1000`)",
        f"- **Execution surfaces:** `{', '.join(caps['execution_surfaces'])}`",
        "",
        "## ADR-005 Two-Gate Approval Contract",
        "",
        f"- Gate 1 (Discovery): `MAX_DISCOVERY_GATE_APPROVALS = {ac['max_discovery_gate_approvals']}`",
        f"- Gate 2 (Execution): `MAX_EXECUTION_GATE_APPROVALS = {ac['max_execution_gate_approvals']}` (`MAX_APPROVALS = {ac['max_approvals']}` lease cap)",
        f"- Total campaign cap: `TOTAL_CAMPAIGN_APPROVALS_MAX = {ac['total_campaign_approvals_max']}`",
        f"- Mid-run / post-run prompts: `{ac['mid_run_approvals_allowed']}` / `{ac['post_run_approvals_allowed']}`",
        f"- Unexpected drift policy: `{ac['unexpected_policy']}`",
        "",
        "## Safe Read-Only Commands (Phase 0)",
        "",
        ", ".join(f"`{cmd}`" for cmd in caps["readonly_commands"]),
        "",
        "## Notes",
        "",
        f"- {caps['app_functions_note']}",
        "- Mutating commands require a signed `CampaignApprovalLease`; unleased mutations fail closed with `UNLEASED_MUTATION_FORBIDDEN`.",
        "- Never include API keys, bearer tokens, or private keys in task files, URL query strings, or logs.",
        "",
    ]
    return "\n".join(lines)


class SlotOccupiedError(cc.ChaosSecurityError):
    """Raised when attempting to enroll into an active slot without rotate=True."""

    def __init__(self, slot: str, current_nickname: str) -> None:
        self.slot = slot
        self.current_nickname = current_nickname
        super().__init__(
            "SLOT_OCCUPIED",
            f"Slot '{slot}' is already occupied by active device '{current_nickname}'; pass rotate=True to rotate",
        )


def normalize_nickname_with_notice(raw_nickname: str) -> tuple[str, str | None]:
    """Normalize a nickname to lowercase slug matching NICKNAME_RE, returning a notice when changed."""
    raw = str(raw_nickname or "")
    stripped = raw.strip()
    clean = stripped.lower()
    if not NICKNAME_RE.fullmatch(clean):
        raise cc.ChaosSecurityError(
            "NICKNAME_INVALID",
            f"Invalid device nickname {raw_nickname!r}: must match ^[a-z0-9][a-z0-9_-]{{1,23}}$",
        )
    if clean != stripped:
        return clean, f"Normalized device nickname '{stripped}' -> '{clean}'"
    return clean, None


def validate_nickname(nickname: str) -> str:
    clean, _ = normalize_nickname_with_notice(nickname)
    return clean


def _normalize_alias(alias: str) -> str:
    return " ".join((alias or "").strip().lower().split())


_MAX_REGISTRY_BYTES = 1024 * 1024


def _write_0600(path: Path, text: str) -> None:
    atomic_write_regular_file(path, text.encode("utf-8"), mode=0o600)


class DeviceRegistry:
    """Owner-signed persistent `registry.json` managing up to 1 mobile + 1 desktop node."""

    def __init__(
        self,
        vault: dict[str, Any],
        registry_path: str | Path | None = None,
        *,
        backend: str | None = None,
    ) -> None:
        self._vault = vault
        self._backend = backend
        default_dir = Path(str(vault.get("secrets_dir") or ".")).expanduser().resolve()
        self.path = (
            Path(registry_path).expanduser().resolve()
            if registry_path is not None
            else (default_dir / "registry.json")
        )
        self._data: dict[str, Any] = self._load_or_init()

    def _canonical_unsigned_bytes(self, doc: dict[str, Any]) -> bytes:
        unsigned = {k: v for k, v in doc.items() if k != "sig_b64"}
        return json.dumps(unsigned, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")

    def _sign_doc(self, doc: dict[str, Any]) -> dict[str, Any]:
        unsigned_bytes = self._canonical_unsigned_bytes(doc)
        sig_der = cc.ecdsa_p256_sign(
            str(self._vault["signing_priv_pem"]),
            REGISTRY_SIG_DOMAIN + unsigned_bytes,
            backend=self._backend,
        )
        signed = dict(doc)
        signed["sig_b64"] = base64.b64encode(sig_der).decode("ascii")
        return signed

    def _verify_doc(self, doc: dict[str, Any]) -> None:
        if not isinstance(doc, dict):
            raise cc.ChaosSecurityError("REGISTRY_MALFORMED", "registry.json must be a JSON object")
        is_v3 = str(doc.get("version", "")) == REGISTRY_VERSION and doc.get("schema") == REGISTRY_SCHEMA
        is_v4 = str(doc.get("version", "")) == FLEET_REGISTRY_VERSION and doc.get("schema") == FLEET_REGISTRY_SCHEMA
        if not (is_v3 or is_v4):
            raise cc.ChaosSecurityError("REGISTRY_MALFORMED", "Unsupported registry.json schema/version")

        expected_kid = str(self._vault["kid"]).strip().lower()
        got_kid = str(doc.get("owner_kid", "")).strip().lower()
        if not got_kid or not hmac.compare_digest(expected_kid.encode("ascii"), got_kid.encode("ascii")):
            raise cc.ChaosSecurityError("KID_MISMATCH", "registry.json owner_kid mismatch")

        expected_oh = str(self._vault["owner_hash"]).strip().lower()
        got_oh = str(doc.get("owner_hash", "")).strip().lower()
        if not got_oh or not hmac.compare_digest(expected_oh.encode("ascii"), got_oh.encode("ascii")):
            raise cc.ChaosSecurityError("OWNER_HASH_MISMATCH", "registry.json owner_hash mismatch")

        sig_b64 = str(doc.get("sig_b64", "")).strip()
        if not sig_b64:
            raise cc.ChaosSecurityError("REGISTRY_SIGNATURE_INVALID", "Missing sig_b64 in registry.json")

        spki_der = base64.b64decode(str(self._vault["owner_pub_spki_b64"]).strip())
        sig_der = base64.b64decode(sig_b64)
        unsigned_bytes = self._canonical_unsigned_bytes(doc)
        if not cc.ecdsa_p256_verify(
            spki_der,
            REGISTRY_SIG_DOMAIN + unsigned_bytes,
            sig_der,
            backend=self._backend,
        ):
            raise cc.ChaosSecurityError(
                "REGISTRY_SIGNATURE_INVALID",
                "ECDSA P-256 signature verification failed on registry.json",
            )

        slots = doc.get("slots")
        if not isinstance(slots, dict) or any(k not in VALID_SLOTS for k in slots.keys()):
            raise cc.ChaosSecurityError("REGISTRY_MALFORMED", "Invalid slots map in registry.json")
        named = doc.get("named_devices")
        if named is not None:
            if not isinstance(named, dict):
                raise cc.ChaosSecurityError("REGISTRY_MALFORMED", "Invalid named_devices map in registry.json")
            for nkey, nval in named.items():
                if not isinstance(nkey, str) or nkey in VALID_SLOTS or not NICKNAME_RE.fullmatch(nkey) or not isinstance(nval, dict):
                    raise cc.ChaosSecurityError("REGISTRY_MALFORMED", f"Invalid named_devices entry {nkey!r}")
                nslot = nval.get("slot")
                if nslot not in VALID_SLOTS:
                    raise cc.ChaosSecurityError("REGISTRY_MALFORMED", f"Invalid slot in named_devices[{nkey!r}]")
                nplat = nval.get("platform")
                valid_plats = MOBILE_PLATFORMS if nslot == "mobile" else DESKTOP_PLATFORMS
                if not isinstance(nplat, str) or nplat not in valid_plats:
                    raise cc.ChaosSecurityError("REGISTRY_MALFORMED", f"Invalid platform in named_devices[{nkey!r}]")
                prof = nval.get("device_profile")
                expected_prof = f"{nslot}-{nplat}"
                if prof is not None and prof != expected_prof:
                    raise cc.ChaosSecurityError(
                        "REGISTRY_MALFORMED", f"Invalid device_profile in named_devices[{nkey!r}]"
                    )
                if nval.get("status") not in ("active", "revoked"):
                    raise cc.ChaosSecurityError("REGISTRY_MALFORMED", f"Invalid status in named_devices[{nkey!r}]")
                sub_id = nval.get("subslot_device_id")
                if sub_id is not None and (
                    not isinstance(sub_id, str)
                    or not SUBSLOT_ID_RE.fullmatch(sub_id)
                    or _RAW_UDID_RE.fullmatch(sub_id)
                ):
                    raise cc.ChaosSecurityError(
                        "REGISTRY_MALFORMED", f"Invalid subslot_device_id in named_devices[{nkey!r}]"
                    )
                spki_hex = nval.get("spki_sha256")
                spki_b64 = nval.get("device_spki_b64")
                if (
                    nval.get("nickname") != nkey
                    or not isinstance(spki_hex, str)
                    or not re.fullmatch(r"^[0-9a-f]{64}$", spki_hex)
                    or not isinstance(spki_b64, str)
                ):
                    raise cc.ChaosSecurityError("REGISTRY_MALFORMED", f"Malformed named_devices[{nkey!r}] fields")
                try:
                    raw_spki = base64.b64decode(spki_b64.encode("ascii"), validate=True)
                except Exception as exc:
                    raise cc.ChaosSecurityError("REGISTRY_MALFORMED", f"Bad SPKI in named_devices[{nkey!r}]") from exc
                if len(raw_spki) < 65:
                    raise cc.ChaosSecurityError("REGISTRY_MALFORMED", f"SPKI too short in named_devices[{nkey!r}]")
                if hashlib.sha256(raw_spki).hexdigest() != spki_hex:
                    raise cc.ChaosSecurityError("REGISTRY_MALFORMED", f"SPKI digest mismatch in named_devices[{nkey!r}]")
                aliases_val = nval.get("aliases")
                if aliases_val is not None and (
                    not isinstance(aliases_val, list) or not all(isinstance(a, str) for a in aliases_val)
                ):
                    raise cc.ChaosSecurityError("REGISTRY_MALFORMED", f"Invalid aliases in named_devices[{nkey!r}]")

    def _load_or_init(self) -> dict[str, Any]:
        if os.path.lexists(self.path):
            raw = read_regular_file(self.path, limit=_MAX_REGISTRY_BYTES)
            if raw is None:
                raise cc.ChaosSecurityError(
                    "REGISTRY_MALFORMED",
                    "registry.json is non-regular (symlink/FIFO) or exceeds size cap",
                )
            if os.name == "posix":
                os.chmod(self.path, 0o600)
            doc = json.loads(raw.decode("utf-8"))
            self._verify_doc(doc)
            return doc

        now_ms = int(round(time.time() * 1000))
        fresh = {
            "schema": REGISTRY_SCHEMA,
            "version": REGISTRY_VERSION,
            "owner_kid": str(self._vault["kid"]).strip().lower(),
            "owner_hash": str(self._vault["owner_hash"]).strip().lower(),
            "updated_at_ms": now_ms,
            "slots": {
                "mobile": None,
                "desktop": None,
            },
            "revoked_spkis": [],
            "history": [],
        }
        signed = self._sign_doc(fresh)
        _write_0600(self.path, json.dumps(signed, indent=2, sort_keys=True, ensure_ascii=False) + "\n")
        return signed

    def reload(self) -> dict[str, Any]:
        raw = read_regular_file(self.path, limit=_MAX_REGISTRY_BYTES)
        if raw is None:
            raise cc.ChaosSecurityError(
                "REGISTRY_MALFORMED",
                "registry.json is missing, non-regular (symlink/FIFO), or exceeds size cap",
            )
        doc = json.loads(raw.decode("utf-8"))
        self._verify_doc(doc)
        self._data = doc
        return doc

    def _persist(self, now_ms: int | None = None) -> None:
        self._data["updated_at_ms"] = int(now_ms if now_ms is not None else round(time.time() * 1000))
        self._data = self._sign_doc(self._data)
        _write_0600(self.path, json.dumps(self._data, indent=2, sort_keys=True, ensure_ascii=False) + "\n")

    @property
    def revoked_spkis(self) -> set[str]:
        return {str(x).strip().lower() for x in self._data.get("revoked_spkis", []) if str(x).strip()}

    def is_spki_revoked(self, spki_sha256: str) -> bool:
        return (spki_sha256 or "").strip().lower() in self.revoked_spkis

    def _validate_spki_and_sha(self, device_spki_b64: str) -> tuple[str, str]:
        clean_spki_b64 = (device_spki_b64 or "").strip()
        try:
            spki_der = base64.b64decode(clean_spki_b64, validate=True)
        except Exception as exc:
            raise cc.ChaosSecurityError("SPKI_INVALID", "Malformed device_spki_b64") from exc
        if len(spki_der) < 65:
            raise cc.ChaosSecurityError("SPKI_INVALID", "Device SPKI DER too short for NIST P-256")
        spki_sha = hashlib.sha256(spki_der).hexdigest()
        if self.is_spki_revoked(spki_sha):
            raise cc.ChaosSecurityError(
                "DEVICE_SPKI_REVOKED",
                f"Device SPKI {spki_sha[:16]}... is permanently revoked and cannot be re-enrolled",
            )
        return clean_spki_b64, spki_sha

    def _validate_profile_arg(self, slot: str, platform: str, device_profile: str | None) -> str:
        resolved = resolve_device_profile(slot, platform)
        if device_profile is not None:
            clean_prof = device_profile.strip().lower()
            if clean_prof not in VALID_DEVICE_PROFILES or clean_prof != resolved:
                raise cc.ChaosSecurityError(
                    "DEVICE_PROFILE_MISMATCH",
                    f"device_profile {device_profile!r} does not match '{resolved}'",
                )
        return resolved

    def _locate_active_entry(self, nickname_alias_or_slot: str) -> tuple[str, str, dict[str, Any]] | None:
        query = _normalize_alias(nickname_alias_or_slot)
        if not query:
            return None
        for slot_name in VALID_SLOTS:
            entry = self._data["slots"].get(slot_name)
            if not isinstance(entry, dict) or entry.get("status") != "active":
                continue
            if query == slot_name or query == entry.get("nickname") or query in (entry.get("aliases") or []):
                return ("slots", slot_name, entry)
        named = self._data.get("named_devices")
        if isinstance(named, dict):
            for nkey in sorted(named.keys()):
                entry = named[nkey]
                if not isinstance(entry, dict) or entry.get("status") != "active":
                    continue
                sub_id = entry.get("subslot_device_id")
                if (
                    query == nkey
                    or query == entry.get("nickname")
                    or (isinstance(sub_id, str) and sub_id and query == sub_id)
                    or query in (entry.get("aliases") or [])
                ):
                    return ("named_devices", nkey, entry)
        return None

    def _iter_other_active_entries(
        self, *, exclude_bucket: str | None = None, exclude_key: str | None = None
    ) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        for slot_name in VALID_SLOTS:
            if exclude_bucket == "slots" and exclude_key == slot_name:
                continue
            entry = self._data["slots"].get(slot_name)
            if isinstance(entry, dict) and entry.get("status") == "active":
                out.append(entry)
        named = self._data.get("named_devices")
        if isinstance(named, dict):
            for nkey in sorted(named.keys()):
                if exclude_bucket == "named_devices" and exclude_key == nkey:
                    continue
                entry = named[nkey]
                if isinstance(entry, dict) and entry.get("status") == "active":
                    out.append(entry)
        return out

    def enroll_device(
        self,
        *,
        slot: str,
        nickname: str,
        platform: str,
        device_spki_b64: str,
        aliases: list[str] | None = None,
        capabilities: list[str] | None = None,
        rotate: bool = False,
        now_ms: int | None = None,
        subslot_device_id: str | None = None,
        device_profile: str | None = None,
    ) -> dict[str, Any]:
        clean_slot = (slot or "").strip().lower()
        clean_platform = (platform or "").strip().lower()
        resolved_profile = self._validate_profile_arg(clean_slot, clean_platform, device_profile)
        clean_nick = validate_nickname(nickname)
        if clean_nick in VALID_SLOTS and clean_nick != clean_slot:
            raise cc.ChaosSecurityError(
                "NICKNAME_RESERVED",
                f"Nickname '{clean_nick}' is reserved for canonical slot names {VALID_SLOTS}",
            )
        clean_spki_b64, spki_sha = self._validate_spki_and_sha(device_spki_b64)
        clean_subslot = validate_subslot_device_id(subslot_device_id or "")
        if clean_subslot and clean_subslot in VALID_SLOTS and clean_subslot != clean_slot:
            raise cc.ChaosSecurityError(
                "SUBSLOT_ID_RESERVED",
                f"subslot_device_id '{clean_subslot}' is reserved for canonical slot names {VALID_SLOTS}",
            )

        for other_entry in self._iter_other_active_entries(exclude_bucket="slots", exclude_key=clean_slot):
            other_aliases = {_normalize_alias(a) for a in (other_entry.get("aliases") or [])}
            if (
                other_entry.get("nickname") == clean_nick
                or other_entry.get("subslot_device_id") == clean_nick
                or clean_nick in other_aliases
            ):
                raise cc.ChaosSecurityError(
                    "NICKNAME_CONFLICT",
                    f"Nickname '{clean_nick}' is already bound to active '{other_entry.get('slot')}' device",
                )
            if other_entry.get("spki_sha256") == spki_sha:
                raise cc.ChaosSecurityError(
                    "SPKI_CONFLICT",
                    "Enrolled devices cannot share the same hardware SPKI",
                )
            if clean_subslot and (
                other_entry.get("subslot_device_id") == clean_subslot
                or other_entry.get("nickname") == clean_subslot
                or clean_subslot in other_aliases
            ):
                raise cc.ChaosSecurityError(
                    "SUBSLOT_ID_CONFLICT",
                    f"subslot_device_id '{clean_subslot}' is already bound to '{other_entry.get('nickname')}'",
                )

        ts_ms = int(now_ms if now_ms is not None else round(time.time() * 1000))
        existing = self._data["slots"].get(clean_slot)
        if isinstance(existing, dict) and existing.get("status") == "active":
            if not rotate:
                raise SlotOccupiedError(clean_slot, str(existing.get("nickname", clean_slot)))
            old_spki = str(existing.get("spki_sha256", "")).strip().lower()
            if old_spki == spki_sha:
                raise cc.ChaosSecurityError(
                    "DEVICE_SPKI_REVOKED",
                    "Slot rotation requires a fresh device SPKI keypair distinct from the rotated key",
                )
            if old_spki and old_spki not in self._data["revoked_spkis"]:
                self._data["revoked_spkis"].append(old_spki)
            self._data.setdefault("history", []).append({
                "event": "rotated_out",
                "slot": clean_slot,
                "nickname": existing.get("nickname"),
                "spki_sha256": old_spki,
                "at_ms": ts_ms,
            })

        merged_aliases: list[str] = []
        seen_aliases: set[str] = {clean_nick}
        raw_aliases = list(aliases or []) + list(DEFAULT_SLOT_ALIASES[clean_slot])
        other_aliases: set[str] = set()
        for other_entry in self._iter_other_active_entries(exclude_bucket="slots", exclude_key=clean_slot):
            other_aliases.update(_normalize_alias(a) for a in (other_entry.get("aliases") or []))
            if other_entry.get("nickname"):
                other_aliases.add(str(other_entry["nickname"]))
            if other_entry.get("subslot_device_id"):
                other_aliases.add(str(other_entry["subslot_device_id"]))
        for raw_a in raw_aliases:
            norm_a = _normalize_alias(raw_a)
            if norm_a and norm_a not in seen_aliases and norm_a not in other_aliases:
                seen_aliases.add(norm_a)
                merged_aliases.append(norm_a)

        default_caps = DEFAULT_PROFILE_CAPABILITIES.get(resolved_profile, DEFAULT_SLOT_CAPABILITIES[clean_slot])
        caps = sorted({
            str(c).strip().lower()
            for c in (capabilities if capabilities is not None else default_caps)
            if str(c).strip()
        })

        entry: dict[str, Any] = {
            "device_id": f"dev-{clean_slot}-{spki_sha[:12]}",
            "slot": clean_slot,
            "nickname": clean_nick,
            "aliases": merged_aliases,
            "platform": clean_platform,
            "device_profile": resolved_profile,
            "device_spki_b64": clean_spki_b64,
            "spki_sha256": spki_sha,
            "capabilities": caps,
            "queue_subpath": f"queue/{clean_nick}",
            "results_subpath": f"results/{clean_nick}",
            "status": "active",
            "enrolled_at_ms": ts_ms,
            "heartbeat_at_ms": ts_ms,
        }
        if clean_subslot:
            entry["subslot_device_id"] = clean_subslot
        self._data["slots"][clean_slot] = entry
        self._persist(now_ms=ts_ms)
        return dict(entry)

    def register_named_device(
        self,
        *,
        slot: str,
        nickname: str,
        platform: str,
        device_spki_b64: str,
        subslot_device_id: str | None = None,
        device_profile: str | None = None,
        aliases: list[str] | None = None,
        capabilities: list[str] | None = None,
        rotate: bool = False,
        now_ms: int | None = None,
    ) -> dict[str, Any]:
        """Register or rotate a secondary named device under `named_devices` without replacing primary slots."""
        clean_slot = (slot or "").strip().lower()
        clean_platform = (platform or "").strip().lower()
        resolved_profile = self._validate_profile_arg(clean_slot, clean_platform, device_profile)
        clean_nick = validate_nickname(nickname)
        if clean_nick in VALID_SLOTS:
            raise cc.ChaosSecurityError(
                "NICKNAME_RESERVED",
                f"Nickname '{clean_nick}' is reserved for canonical slot names {VALID_SLOTS}",
            )
        clean_spki_b64, spki_sha = self._validate_spki_and_sha(device_spki_b64)
        clean_subslot = validate_subslot_device_id(subslot_device_id or clean_nick)
        if clean_subslot in VALID_SLOTS:
            raise cc.ChaosSecurityError(
                "SUBSLOT_ID_RESERVED",
                f"subslot_device_id '{clean_subslot}' is reserved for canonical slot names {VALID_SLOTS}",
            )

        for other_entry in self._iter_other_active_entries(exclude_bucket="named_devices", exclude_key=clean_nick):
            other_aliases = {_normalize_alias(a) for a in (other_entry.get("aliases") or [])}
            if (
                other_entry.get("nickname") == clean_nick
                or other_entry.get("subslot_device_id") == clean_nick
                or clean_nick in other_aliases
            ):
                raise cc.ChaosSecurityError(
                    "NICKNAME_CONFLICT",
                    f"Nickname '{clean_nick}' is already bound to active '{other_entry.get('slot')}' device",
                )
            if other_entry.get("spki_sha256") == spki_sha:
                raise cc.ChaosSecurityError(
                    "SPKI_CONFLICT",
                    "Enrolled devices cannot share the same hardware SPKI",
                )
            if clean_subslot and (
                other_entry.get("subslot_device_id") == clean_subslot
                or other_entry.get("nickname") == clean_subslot
                or clean_subslot in other_aliases
            ):
                raise cc.ChaosSecurityError(
                    "SUBSLOT_ID_CONFLICT",
                    f"subslot_device_id '{clean_subslot}' is already bound to '{other_entry.get('nickname')}'",
                )

        ts_ms = int(now_ms if now_ms is not None else round(time.time() * 1000))
        named = self._data.setdefault("named_devices", {})
        existing = named.get(clean_nick)
        if isinstance(existing, dict) and existing.get("status") == "active":
            if not rotate:
                raise SlotOccupiedError(clean_slot, clean_nick)
            old_spki = str(existing.get("spki_sha256", "")).strip().lower()
            if old_spki == spki_sha:
                raise cc.ChaosSecurityError(
                    "DEVICE_SPKI_REVOKED",
                    "Device rotation requires a fresh device SPKI keypair distinct from the rotated key",
                )
            if old_spki and old_spki not in self._data["revoked_spkis"]:
                self._data["revoked_spkis"].append(old_spki)
            self._data.setdefault("history", []).append({
                "event": "rotated_out",
                "slot": clean_slot,
                "nickname": clean_nick,
                "subslot_device_id": existing.get("subslot_device_id"),
                "named_device": True,
                "spki_sha256": old_spki,
                "at_ms": ts_ms,
            })

        taken_aliases: set[str] = set(VALID_SLOTS)
        for other_entry in self._iter_other_active_entries(exclude_bucket="named_devices", exclude_key=clean_nick):
            if other_entry.get("nickname"):
                taken_aliases.add(str(other_entry["nickname"]))
            if other_entry.get("subslot_device_id"):
                taken_aliases.add(str(other_entry["subslot_device_id"]))
            taken_aliases.update(_normalize_alias(a) for a in (other_entry.get("aliases") or []))

        merged_aliases: list[str] = []
        seen_aliases: set[str] = {clean_nick}
        for raw_a in list(aliases or []):
            norm_a = _normalize_alias(raw_a)
            if norm_a and norm_a not in seen_aliases and norm_a not in taken_aliases:
                seen_aliases.add(norm_a)
                merged_aliases.append(norm_a)

        default_caps = DEFAULT_PROFILE_CAPABILITIES.get(resolved_profile, DEFAULT_SLOT_CAPABILITIES[clean_slot])
        caps = sorted({
            str(c).strip().lower()
            for c in (capabilities if capabilities is not None else default_caps)
            if str(c).strip()
        })

        entry: dict[str, Any] = {
            "device_id": f"dev-{clean_slot}-{spki_sha[:12]}",
            "slot": clean_slot,
            "nickname": clean_nick,
            "subslot_device_id": clean_subslot,
            "aliases": merged_aliases,
            "platform": clean_platform,
            "device_profile": resolved_profile,
            "device_spki_b64": clean_spki_b64,
            "spki_sha256": spki_sha,
            "capabilities": caps,
            "queue_subpath": f"queue/{clean_nick}",
            "results_subpath": f"results/{clean_nick}",
            "status": "active",
            "enrolled_at_ms": ts_ms,
            "heartbeat_at_ms": ts_ms,
        }
        named[clean_nick] = entry
        self._persist(now_ms=ts_ms)
        return dict(entry)

    def verify_reusable_named_device(
        self,
        *,
        slot: str,
        nickname: str,
        platform: str,
    ) -> dict[str, Any]:
        """Validate an existing active named device for in-place re-sealing with zero registry mutation (#451)."""
        clean_slot = (slot or "").strip().lower()
        clean_platform = (platform or "").strip().lower()
        self._validate_profile_arg(clean_slot, clean_platform, None)
        clean_nick = validate_nickname(nickname)
        if clean_nick in VALID_SLOTS:
            raise cc.ChaosSecurityError(
                "NICKNAME_RESERVED",
                f"Nickname '{clean_nick}' is reserved for canonical slot names {VALID_SLOTS}",
            )
        named = self._data.get("named_devices")
        existing = named.get(clean_nick) if isinstance(named, dict) else None
        if not isinstance(existing, dict):
            raise cc.ChaosSecurityError(
                "DEVICE_NOT_FOUND",
                f"Named device '{clean_nick}' is not enrolled in registry",
            )
        if existing.get("status") != "active":
            raise cc.ChaosSecurityError(
                "DEVICE_NOT_ACTIVE",
                f"Named device '{clean_nick}' is not active (status={existing.get('status')!r})",
            )
        if str(existing.get("slot") or "").strip().lower() != clean_slot:
            raise cc.ChaosSecurityError(
                "SLOT_MISMATCH",
                f"Named device '{clean_nick}' slot {existing.get('slot')!r} does not match expected {clean_slot!r}",
            )
        if str(existing.get("platform") or "").strip().lower() != clean_platform:
            raise cc.ChaosSecurityError(
                "PLATFORM_MISMATCH",
                f"Named device '{clean_nick}' platform {existing.get('platform')!r} does not match expected {clean_platform!r}",
            )
        stored_spki_b64 = str(existing.get("device_spki_b64") or "").strip()
        stored_spki_sha = str(existing.get("spki_sha256") or "").strip().lower()
        _, computed_sha = self._validate_spki_and_sha(stored_spki_b64)
        if not stored_spki_sha or computed_sha != stored_spki_sha:
            raise cc.ChaosSecurityError(
                "SPKI_MISMATCH",
                f"Named device '{clean_nick}' stored SPKI digest does not match device_spki_b64",
            )
        if self.is_spki_revoked(stored_spki_sha):
            raise cc.ChaosSecurityError(
                "DEVICE_SPKI_REVOKED",
                f"Named device '{clean_nick}' SPKI is revoked and cannot be reused",
            )
        return dict(existing)

    def list_named_devices(
        self,
        *,
        slot: str | None = None,
        device_profile: str | None = None,
    ) -> list[dict[str, Any]]:
        clean_slot = slot.strip().lower() if slot else None
        clean_prof = device_profile.strip().lower() if device_profile else None
        named = self._data.get("named_devices")
        if not isinstance(named, dict):
            return []
        out: list[dict[str, Any]] = []
        for nkey in sorted(named.keys()):
            entry = named[nkey]
            if not isinstance(entry, dict) or entry.get("status") != "active":
                continue
            if clean_slot and entry.get("slot") != clean_slot:
                continue
            if clean_prof and entry.get("device_profile") != clean_prof:
                continue
            out.append(dict(entry))
        return out

    def rename_device(
        self,
        nickname_or_slot: str,
        new_nickname: str,
        *,
        now_ms: int | None = None,
    ) -> dict[str, Any]:
        clean_new = validate_nickname(new_nickname)
        located = self._locate_active_entry(nickname_or_slot)
        if located is None:
            raise cc.ChaosSecurityError(
                "DEVICE_NOT_FOUND",
                f"No active enrolled device matched {nickname_or_slot!r}",
            )
        bucket, key, entry = located
        if clean_new in VALID_SLOTS and (bucket != "slots" or clean_new != key):
            raise cc.ChaosSecurityError(
                "NICKNAME_RESERVED",
                f"Nickname '{clean_new}' is reserved for canonical slot names {VALID_SLOTS}",
            )
        slot_name = str(entry["slot"])
        for other_entry in self._iter_other_active_entries(exclude_bucket=bucket, exclude_key=key):
            other_aliases = {_normalize_alias(a) for a in (other_entry.get("aliases") or [])}
            if (
                other_entry.get("nickname") == clean_new
                or other_entry.get("subslot_device_id") == clean_new
                or clean_new in other_aliases
            ):
                raise cc.ChaosSecurityError(
                    "NICKNAME_CONFLICT",
                    f"Nickname '{clean_new}' is already bound to active '{other_entry.get('slot')}' device",
                )

        ts_ms = int(now_ms if now_ms is not None else round(time.time() * 1000))
        old_nick = str(entry.get("nickname", ""))
        entry["nickname"] = clean_new
        entry["queue_subpath"] = f"queue/{clean_new}"
        entry["results_subpath"] = f"results/{clean_new}"
        entry["aliases"] = [a for a in (entry.get("aliases") or []) if _normalize_alias(a) != clean_new]
        if bucket == "named_devices" and key != clean_new:
            named = self._data.setdefault("named_devices", {})
            del named[key]
            named[clean_new] = entry
        if old_nick != clean_new:
            self._data.setdefault("history", []).append({
                "event": "renamed",
                "slot": slot_name,
                "old_nickname": old_nick,
                "new_nickname": clean_new,
                "at_ms": ts_ms,
            })
        self._persist(now_ms=ts_ms)
        return dict(entry)

    def revoke_device(self, nickname_or_slot: str, *, now_ms: int | None = None) -> dict[str, Any]:
        ts_ms = int(now_ms if now_ms is not None else round(time.time() * 1000))
        located = self._locate_active_entry(nickname_or_slot)
        if located is None:
            raise cc.ChaosSecurityError(
                "DEVICE_NOT_FOUND",
                f"No active enrolled device matched {nickname_or_slot!r}",
            )
        bucket, key, entry = located
        slot_name = str(entry["slot"])
        old_spki = str(entry["spki_sha256"]).strip().lower()
        if old_spki not in self._data["revoked_spkis"]:
            self._data["revoked_spkis"].append(old_spki)
        revoked_copy = {**entry, "status": "revoked", "revoked_at_ms": ts_ms}
        if bucket == "slots":
            self._data["slots"][key] = None
        else:
            del self._data["named_devices"][key]
        self._data.setdefault("history", []).append({
            "event": "revoked",
            "slot": slot_name,
            "nickname": entry["nickname"],
            "spki_sha256": old_spki,
            "at_ms": ts_ms,
        })
        self._persist(now_ms=ts_ms)
        return revoked_copy

    def touch_heartbeat(self, nickname_or_slot: str, *, now_ms: int | None = None) -> dict[str, Any]:
        ts_ms = int(now_ms if now_ms is not None else round(time.time() * 1000))
        located = self._locate_active_entry(nickname_or_slot)
        if located is None:
            raise cc.ChaosSecurityError(
                "DEVICE_NOT_FOUND",
                f"No active enrolled device matched {nickname_or_slot!r}",
            )
        _, _, entry = located
        entry["heartbeat_at_ms"] = ts_ms
        self._persist(now_ms=ts_ms)
        return dict(entry)

    def get_active_device(self, nickname_alias_or_slot: str) -> dict[str, Any] | None:
        located = self._locate_active_entry(nickname_alias_or_slot)
        if located is None:
            return None
        return dict(located[2])

    def list_active_devices(self) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        for slot_name in VALID_SLOTS:
            entry = self._data["slots"].get(slot_name)
            if isinstance(entry, dict) and entry.get("status") == "active":
                out.append(dict(entry))
        out.extend(self.list_named_devices())
        return out

    def list_active_devices_for_slot(self, slot: str) -> list[dict[str, Any]]:
        """Return primary `slots[slot]` (if active) plus all active `named_devices` for `slot`."""
        clean_slot = (slot or "").strip().lower()
        if clean_slot not in VALID_SLOTS:
            raise cc.ChaosSecurityError("SLOT_INVALID", f"Invalid device slot {slot!r}")
        out: list[dict[str, Any]] = []
        primary = self._data["slots"].get(clean_slot)
        if isinstance(primary, dict) and primary.get("status") == "active":
            item = dict(primary)
            item["is_primary"] = True
            item["subslot_device_id"] = str(item.get("subslot_device_id") or item.get("nickname") or "").strip().lower()
            item["device_spki_sha256"] = str(item.get("spki_sha256") or "").strip().lower()
            out.append(item)
        for named_entry in self.list_named_devices(slot=clean_slot):
            item = dict(named_entry)
            item["is_primary"] = False
            item["subslot_device_id"] = str(item.get("subslot_device_id") or item.get("nickname") or "").strip().lower()
            item["device_spki_sha256"] = str(item.get("spki_sha256") or "").strip().lower()
            out.append(item)
        return out

    def find_device_by_spki(self, spki_sha256: str) -> dict[str, Any] | None:
        """Find an active primary or named device matching `spki_sha256`."""
        clean = (spki_sha256 or "").strip().lower()
        if not clean:
            return None
        for slot_name in VALID_SLOTS:
            for item in self.list_active_devices_for_slot(slot_name):
                if str(item.get("spki_sha256") or "").strip().lower() == clean:
                    return item
        return None

    def find_device_by_subslot_id(self, subslot_device_id: str) -> dict[str, Any] | None:
        """Find an active primary or named device matching `subslot_device_id`."""
        clean = (subslot_device_id or "").strip().lower()
        if not clean:
            return None
        for slot_name in VALID_SLOTS:
            for item in self.list_active_devices_for_slot(slot_name):
                if str(item.get("subslot_device_id") or "").strip().lower() == clean:
                    return item
        return None

    def list_peers(self) -> list[dict[str, Any]]:
        """Return M:N fleet peers list combining primary slots, named_devices, and v4 peers[]."""
        by_id: dict[str, dict[str, Any]] = {}
        for entry in self.list_active_devices():
            did = str(entry.get("device_id") or "")
            if not did:
                continue
            slot = str(entry.get("slot") or "desktop")
            plat = str(entry.get("platform") or ("android" if slot == "mobile" else "linux"))
            by_id[did] = {
                **dict(entry),
                "form_factor": "desktop" if slot == "desktop" else "mobile",
                "platform": plat,
                "transport": str(entry.get("transport") or "relay_wss_e2ee"),
            }
        raw_peers = self._data.get("peers")
        if isinstance(raw_peers, list):
            for p in raw_peers:
                if isinstance(p, dict) and p.get("status", "active") == "active":
                    did = str(p.get("device_id") or "")
                    if did and did not in by_id:
                        by_id[did] = dict(p)
        return [by_id[k] for k in sorted(by_id.keys())]

    def list_connections(self) -> list[dict[str, Any]]:
        raw = self._data.get("connections")
        if not isinstance(raw, list):
            return []
        return [dict(c) for c in raw if isinstance(c, dict)]

    def record_connection(
        self,
        *,
        src_device_id: str,
        dst_device_id: str,
        kind: str = "control",
        transport: str = "relay_wss_e2ee",
        generation_epoch: int = 1,
        state: str = "active",
        now_ms: int | None = None,
    ) -> dict[str, Any]:
        ts_ms = int(now_ms if now_ms is not None else round(time.time() * 1000))
        _dev_re = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{1,127}$")
        _tok_re = re.compile(r"^[A-Za-z0-9_-]{1,32}$")
        _valid_kinds = frozenset({"control", "mirror", "terminal", "sync"})
        if (
            not isinstance(src_device_id, str)
            or not isinstance(dst_device_id, str)
            or not _dev_re.fullmatch(src_device_id)
            or not _dev_re.fullmatch(dst_device_id)
            or src_device_id == dst_device_id
        ):
            raise cc.ChaosSecurityError(
                "CONNECTION_INVALID",
                "Distinct valid src_device_id and dst_device_id (^[A-Za-z0-9][A-Za-z0-9._:-]{1,127}$) required",
            )
        known_peer_ids = {str(p.get("device_id") or "") for p in self.list_peers() if isinstance(p, dict)}
        if known_peer_ids and (src_device_id not in known_peer_ids or dst_device_id not in known_peer_ids):
            raise cc.ChaosSecurityError(
                "CONNECTION_UNKNOWN_PEER",
                "Both src_device_id and dst_device_id must reference enrolled fleet peers",
            )
        clean_kind = str(kind).strip().lower() if isinstance(kind, str) else ""
        if clean_kind not in _valid_kinds:
            raise cc.ChaosSecurityError("CONNECTION_INVALID_KIND", f"Unsupported connection kind: {kind!r}")
        clean_transport = str(transport).strip() if isinstance(transport, str) else ""
        if not _tok_re.fullmatch(clean_transport):
            raise cc.ChaosSecurityError("CONNECTION_INVALID_TRANSPORT", f"Invalid transport token: {transport!r}")
        clean_state = str(state).strip() if isinstance(state, str) else ""
        if not _tok_re.fullmatch(clean_state):
            raise cc.ChaosSecurityError("CONNECTION_INVALID_STATE", f"Invalid state token: {state!r}")
        if isinstance(generation_epoch, bool) or not isinstance(generation_epoch, int) or generation_epoch < 1:
            raise cc.ChaosSecurityError("CONNECTION_INVALID_EPOCH", "generation_epoch must be a positive integer")
        cid = f"conn:{src_device_id}->{dst_device_id}:{clean_kind}"
        conns = [c for c in self.list_connections() if c.get("connection_id") != cid]
        if len(conns) >= 128:
            raise cc.ChaosSecurityError("CONNECTION_LIMIT_EXCEEDED", "Maximum active fleet connections (128) reached")
        rec = {
            "connection_id": cid,
            "src_device_id": src_device_id,
            "dst_device_id": dst_device_id,
            "kind": clean_kind,
            "transport": clean_transport,
            "state": clean_state,
            "generation_epoch": generation_epoch,
            "updated_at_ms": ts_ms,
        }
        conns.append(rec)
        self._data["connections"] = conns
        self._persist(now_ms=ts_ms)
        return dict(rec)

    def close_connection(self, connection_id: str, *, now_ms: int | None = None) -> bool:
        conns = self.list_connections()
        kept = [c for c in conns if c.get("connection_id") != connection_id]
        if len(kept) == len(conns):
            return False
        self._data["connections"] = kept
        self._persist(now_ms=now_ms)
        return True

    def export_fleet_v4(self) -> dict[str, Any]:
        """Export a lossless `chaos-fleet-registry/v4` snapshot preserving backward-compatible `slots`."""
        return migrate_registry_v3_to_v4(self._data)

    def upgrade_to_v4(self, *, now_ms: int | None = None) -> dict[str, Any]:
        """Losslessly upgrade this signed registry in-place to `chaos-fleet-registry/v4`."""
        ts_ms = int(now_ms if now_ms is not None else round(time.time() * 1000))
        upgraded = migrate_registry_v3_to_v4(self._data)
        self._data = upgraded
        self._persist(now_ms=ts_ms)
        return self.to_dict()

    def to_dict(self) -> dict[str, Any]:
        return json.loads(json.dumps(self._data))


def migrate_registry_v3_to_v4(doc: dict[str, Any]) -> dict[str, Any]:
    """Losslessly convert a v3 2-slot registry dict to `chaos-fleet-registry/v4` with `peers[]` + `connections[]`."""
    if not isinstance(doc, dict):
        raise cc.ChaosSecurityError("REGISTRY_MALFORMED", "Registry document must be a JSON object")
    out = json.loads(json.dumps(doc))
    out["schema"] = FLEET_REGISTRY_SCHEMA
    out["version"] = FLEET_REGISTRY_VERSION
    slots = out.get("slots") if isinstance(out.get("slots"), dict) else {"mobile": None, "desktop": None}
    out["slots"] = {"mobile": slots.get("mobile"), "desktop": slots.get("desktop")}
    peers_by_id: dict[str, dict[str, Any]] = {}
    for slot_name in VALID_SLOTS:
        entry = out["slots"].get(slot_name)
        if isinstance(entry, dict) and entry.get("status") == "active":
            did = str(entry.get("device_id") or f"dev-{slot_name}-{str(entry.get('spki_sha256') or '')[:12]}")
            entry["device_id"] = did
            peers_by_id[did] = {
                **dict(entry),
                "form_factor": "desktop" if slot_name == "desktop" else "mobile",
                "transport": str(entry.get("transport") or "relay_wss_e2ee"),
            }
    named = out.get("named_devices")
    if isinstance(named, dict):
        for nkey in sorted(named.keys()):
            entry = named[nkey]
            if isinstance(entry, dict) and entry.get("status") == "active":
                did = str(entry.get("device_id") or f"dev-{entry.get('slot', 'desktop')}-{str(entry.get('spki_sha256') or '')[:12]}")
                entry["device_id"] = did
                peers_by_id[did] = {
                    **dict(entry),
                    "form_factor": "desktop" if entry.get("slot") == "desktop" else "mobile",
                    "transport": str(entry.get("transport") or "relay_wss_e2ee"),
                }
    existing_peers = out.get("peers")
    if isinstance(existing_peers, list):
        for p in existing_peers:
            if isinstance(p, dict) and p.get("device_id") and p["device_id"] not in peers_by_id:
                peers_by_id[str(p["device_id"])] = dict(p)
    out["peers"] = [peers_by_id[k] for k in sorted(peers_by_id.keys())]
    existing_conns = out.get("connections")
    out["connections"] = [dict(c) for c in existing_conns if isinstance(c, dict)] if isinstance(existing_conns, list) else []
    out.setdefault("revoked_spkis", [])
    out.setdefault("history", [])
    return out


DUAL_SLOT_QR_SCHEMA = "chaos-dual-slot-qr/v4"


def encode_dual_slot_qr_payload(
    *,
    mobile_spki_b64: str,
    workstation_spki_b64: str,
    mobile_nickname: str,
    workstation_nickname: str,
) -> dict[str, Any]:
    mobile_raw = base64.b64decode(mobile_spki_b64.encode("ascii"), validate=True)
    work_raw = base64.b64decode(workstation_spki_b64.encode("ascii"), validate=True)
    if len(mobile_raw) < 65 or len(work_raw) < 32:
        raise cc.ChaosSecurityError("SPKI_INVALID", "dual-slot SPKI too short")
    return {
        "schema": DUAL_SLOT_QR_SCHEMA,
        "mobile_nickname": validate_nickname(mobile_nickname),
        "workstation_nickname": validate_nickname(workstation_nickname),
        "mobile_spki_b64": mobile_spki_b64.strip(),
        "workstation_spki_b64": workstation_spki_b64.strip(),
        "mobile_spki_sha256": hashlib.sha256(mobile_raw).hexdigest(),
        "workstation_spki_sha256": hashlib.sha256(work_raw).hexdigest(),
        "max_approvals": 1,
    }


def validate_dual_slot_qr_payload(payload: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(payload, dict) or payload.get("schema") != DUAL_SLOT_QR_SCHEMA:
        raise cc.ChaosSecurityError("QR_SCHEMA_INVALID", "dual-slot QR schema mismatch")
    encoded = encode_dual_slot_qr_payload(
        mobile_spki_b64=str(payload.get("mobile_spki_b64") or ""),
        workstation_spki_b64=str(payload.get("workstation_spki_b64") or ""),
        mobile_nickname=str(payload.get("mobile_nickname") or ""),
        workstation_nickname=str(payload.get("workstation_nickname") or ""),
    )
    if encoded["mobile_spki_sha256"] != str(payload.get("mobile_spki_sha256") or ""):
        raise cc.ChaosSecurityError("SPKI_INVALID", "mobile SPKI digest mismatch")
    if encoded["workstation_spki_sha256"] != str(payload.get("workstation_spki_sha256") or ""):
        raise cc.ChaosSecurityError("SPKI_INVALID", "workstation SPKI digest mismatch")
    blob = json.dumps(payload)
    if "udid" in blob.lower() or "BEGIN " in blob:
        raise cc.ChaosSecurityError("QR_SECRET_LEAK", "QR payload must not contain raw secrets or UDID")
    return encoded
