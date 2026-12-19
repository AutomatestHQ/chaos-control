#!/usr/bin/env python3
"""
device_registry.py - Signed 2-Slot Multi-Device Vault Registry for ChaosControl v3.1.0.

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
MOBILE_PLATFORMS: tuple[str, ...] = ("android",)
DESKTOP_PLATFORMS: tuple[str, ...] = ("linux", "windows", "macos")
NICKNAME_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{1,23}$")

DEFAULT_SLOT_ALIASES: dict[str, tuple[str, ...]] = {
    "mobile": ("phone", "android", "my phone", "mobile", "موبايلي", "تليفوني", "هاتفي"),
    "desktop": ("pc", "workstation", "laptop", "desktop", "computer", "جهازي", "كمبيوتري", "لابتوبي"),
}

DEFAULT_SLOT_CAPABILITIES: dict[str, tuple[str, ...]] = {
    "mobile": ("android-ui", "virtual-display", "deeplink", "shaft-mcp-mobile"),
    "desktop": ("desktop-ui", "browser", "cli-scoped", "shaft-cli", "shaft-mcp"),
}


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
        "driver": str(driver or ("shizuku-virtual-display" if clean_slot == "mobile" else "shaft-mcp-bridge")),
        "coord_spaces": ["px", "dp", "norm1000"],
        "execution_surfaces": sorted(cc.VALID_EXECUTION_SURFACES),
        "capabilities": list(DEFAULT_SLOT_CAPABILITIES[clean_slot]),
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


def validate_nickname(nickname: str) -> str:
    clean = (nickname or "").strip().lower()
    if not NICKNAME_RE.fullmatch(clean):
        raise cc.ChaosSecurityError(
            "NICKNAME_INVALID",
            f"Invalid device nickname {nickname!r}: must match ^[a-z0-9][a-z0-9_-]{{1,23}}$",
        )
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
        if str(doc.get("version", "")) != REGISTRY_VERSION or doc.get("schema") != REGISTRY_SCHEMA:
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
    ) -> dict[str, Any]:
        clean_slot = (slot or "").strip().lower()
        if clean_slot not in VALID_SLOTS:
            raise cc.ChaosSecurityError("SLOT_INVALID", f"Invalid device slot {slot!r}")

        clean_platform = (platform or "").strip().lower()
        allowed_platforms = MOBILE_PLATFORMS if clean_slot == "mobile" else DESKTOP_PLATFORMS
        if clean_platform not in allowed_platforms:
            raise cc.ChaosSecurityError(
                "PLATFORM_SLOT_MISMATCH",
                f"Platform {platform!r} is not valid for slot '{clean_slot}' (expected {allowed_platforms})",
            )

        clean_nick = validate_nickname(nickname)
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

        other_slot = "desktop" if clean_slot == "mobile" else "mobile"
        other_entry = self._data["slots"].get(other_slot)
        if isinstance(other_entry, dict) and other_entry.get("status") == "active":
            if other_entry.get("nickname") == clean_nick:
                raise cc.ChaosSecurityError(
                    "NICKNAME_CONFLICT",
                    f"Nickname '{clean_nick}' is already bound to active '{other_slot}' device",
                )
            if other_entry.get("spki_sha256") == spki_sha:
                raise cc.ChaosSecurityError(
                    "SPKI_CONFLICT",
                    "Mobile and desktop slots cannot share the same hardware SPKI",
                )

        ts_ms = int(now_ms if now_ms is not None else round(time.time() * 1000))
        existing = self._data["slots"].get(clean_slot)
        if isinstance(existing, dict) and existing.get("status") == "active":
            if not rotate:
                raise SlotOccupiedError(clean_slot, str(existing.get("nickname", clean_slot)))
            old_spki = str(existing.get("spki_sha256", "")).strip().lower()
            if old_spki and old_spki not in self._data["revoked_spkis"]:
                self._data["revoked_spkis"].append(old_spki)
            if old_spki == spki_sha:
                raise cc.ChaosSecurityError(
                    "DEVICE_SPKI_REVOKED",
                    "Slot rotation requires a fresh device SPKI keypair distinct from the rotated key",
                )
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
        other_aliases = (
            {_normalize_alias(a) for a in other_entry.get("aliases", [])}
            | {str(other_entry.get("nickname", ""))}
            if isinstance(other_entry, dict) and other_entry.get("status") == "active"
            else set()
        )
        for raw_a in raw_aliases:
            norm_a = _normalize_alias(raw_a)
            if norm_a and norm_a not in seen_aliases and norm_a not in other_aliases:
                seen_aliases.add(norm_a)
                merged_aliases.append(norm_a)

        caps = sorted({
            str(c).strip().lower()
            for c in (capabilities if capabilities is not None else DEFAULT_SLOT_CAPABILITIES[clean_slot])
            if str(c).strip()
        })

        entry: dict[str, Any] = {
            "device_id": f"dev-{clean_slot}-{spki_sha[:12]}",
            "slot": clean_slot,
            "nickname": clean_nick,
            "aliases": merged_aliases,
            "platform": clean_platform,
            "device_spki_b64": clean_spki_b64,
            "spki_sha256": spki_sha,
            "capabilities": caps,
            "queue_subpath": f"queue/{clean_nick}",
            "results_subpath": f"results/{clean_nick}",
            "status": "active",
            "enrolled_at_ms": ts_ms,
            "heartbeat_at_ms": ts_ms,
        }
        self._data["slots"][clean_slot] = entry
        self._persist(now_ms=ts_ms)
        return dict(entry)

    def rename_device(
        self,
        nickname_or_slot: str,
        new_nickname: str,
        *,
        now_ms: int | None = None,
    ) -> dict[str, Any]:
        clean_new = validate_nickname(new_nickname)
        dev = self.get_active_device(nickname_or_slot)
        if dev is None:
            raise cc.ChaosSecurityError(
                "DEVICE_NOT_FOUND",
                f"No active enrolled device matched {nickname_or_slot!r}",
            )
        slot_name = str(dev["slot"])
        other_slot = "desktop" if slot_name == "mobile" else "mobile"
        other_entry = self._data["slots"].get(other_slot)
        if isinstance(other_entry, dict) and other_entry.get("status") == "active":
            if other_entry.get("nickname") == clean_new:
                raise cc.ChaosSecurityError(
                    "NICKNAME_CONFLICT",
                    f"Nickname '{clean_new}' is already bound to active '{other_slot}' device",
                )

        ts_ms = int(now_ms if now_ms is not None else round(time.time() * 1000))
        entry = self._data["slots"][slot_name]
        old_nick = str(entry.get("nickname", ""))
        entry["nickname"] = clean_new
        entry["queue_subpath"] = f"queue/{clean_new}"
        entry["results_subpath"] = f"results/{clean_new}"
        entry["aliases"] = [a for a in entry.get("aliases", []) if a != clean_new]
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
        query = _normalize_alias(nickname_or_slot)
        ts_ms = int(now_ms if now_ms is not None else round(time.time() * 1000))
        for slot_name in VALID_SLOTS:
            entry = self._data["slots"].get(slot_name)
            if not isinstance(entry, dict) or entry.get("status") != "active":
                continue
            if query in (slot_name, entry.get("nickname")) or query in entry.get("aliases", []):
                old_spki = str(entry["spki_sha256"]).strip().lower()
                if old_spki not in self._data["revoked_spkis"]:
                    self._data["revoked_spkis"].append(old_spki)
                revoked_copy = {**entry, "status": "revoked", "revoked_at_ms": ts_ms}
                self._data["slots"][slot_name] = None
                self._data.setdefault("history", []).append({
                    "event": "revoked",
                    "slot": slot_name,
                    "nickname": entry["nickname"],
                    "spki_sha256": old_spki,
                    "at_ms": ts_ms,
                })
                self._persist(now_ms=ts_ms)
                return revoked_copy

        raise cc.ChaosSecurityError(
            "DEVICE_NOT_FOUND",
            f"No active enrolled device matched {nickname_or_slot!r}",
        )

    def touch_heartbeat(self, nickname_or_slot: str, *, now_ms: int | None = None) -> dict[str, Any]:
        ts_ms = int(now_ms if now_ms is not None else round(time.time() * 1000))
        dev = self.get_active_device(nickname_or_slot)
        if dev is None:
            raise cc.ChaosSecurityError(
                "DEVICE_NOT_FOUND",
                f"No active enrolled device matched {nickname_or_slot!r}",
            )
        slot_name = str(dev["slot"])
        self._data["slots"][slot_name]["heartbeat_at_ms"] = ts_ms
        self._persist(now_ms=ts_ms)
        return dict(self._data["slots"][slot_name])

    def get_active_device(self, nickname_alias_or_slot: str) -> dict[str, Any] | None:
        query = _normalize_alias(nickname_alias_or_slot)
        if not query:
            return None
        for slot_name in VALID_SLOTS:
            entry = self._data["slots"].get(slot_name)
            if not isinstance(entry, dict) or entry.get("status") != "active":
                continue
            if query == slot_name or query == entry.get("nickname") or query in entry.get("aliases", []):
                return dict(entry)
        return None

    def list_active_devices(self) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        for slot_name in VALID_SLOTS:
            entry = self._data["slots"].get(slot_name)
            if isinstance(entry, dict) and entry.get("status") == "active":
                out.append(dict(entry))
        return out

    def to_dict(self) -> dict[str, Any]:
        return json.loads(json.dumps(self._data))
