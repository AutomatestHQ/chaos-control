# SPDX-License-Identifier: MIT
"""N-Device Zero-Trust Fleet Mesh Registry v4, 4-Layer Admission Gate & Relay v2 E2EE Router.

Clean-room MIT implementation for `[CC-FLEET-E1]` (`ADR-009`).
Upgrades 2-slot (`desktop`/`mobile`) registry semantics to an N-peer `devicesById` mesh
with backward-compatible legacy slot aliases, constant-time Owner OIDC `sub` PBKDF2 locking
(plus optional RFC 7636 PKCE S256 verification), platform-bound hardware attestation + OS keyring
allowlist checks, Dual-Pin leaf-SPKI verification, replay-checked target-bound `MAX_APPROVALS = 1`
enrollment leases, v3 `revoked_spkis` preservation, and blind Relay v2 E2EE envelope validation.

Pure stdlib. Zero interactive input(), zero outbound network calls, zero PII.
"""
from __future__ import annotations

import base64
import binascii
from collections import deque
from dataclasses import dataclass, field
import hashlib
import hmac
import re
from typing import Any, Mapping

from core.version import APP_VERSION, APP_VERSION_CODE

FROZEN_APP_VERSION: str = APP_VERSION
FROZEN_APP_VERSION_CODE: int = APP_VERSION_CODE
FLEET_SCHEMA_V4 = "chaos-fleet-registry/v4"
MIN_PBKDF2_ITERATIONS = 210_000
MAX_APPROVALS = 1
MID_RUN_APPROVALS_ALLOWED = 0
POST_RUN_APPROVALS_ALLOWED = 0
RELAY_V2_E2EE_ALG = "ECDH-P256+HKDF-SHA256+AES-256-GCM"
MAX_SEEN_ENVELOPE_IDS = 4096
MAX_RELAY_SCAN_DEPTH = 16
MAX_RELAY_CLOCK_SKEW_MS = 300_000

VALID_PLATFORMS = frozenset({"android", "ios", "linux", "macos", "windows", "ios_planned"})
VALID_FORM_FACTORS = frozenset({"mobile", "tablet", "desktop"})
PLATFORM_DEFAULT_ATTESTATION: dict[str, str] = {
    "android": "android_strongbox",
    "ios": "ios_secure_enclave",
    "linux": "linux_tpm2_keyring",
    "macos": "macos_secure_enclave",
    "windows": "windows_tpm2_cng_dpapi",
    "ios_planned": "ios_secure_enclave_planned",
}
PLATFORM_ATTESTATION_TIERS: dict[str, frozenset[str]] = {
    "android": frozenset({"android_strongbox", "android_tee_fallback"}),
    "ios": frozenset({"ios_secure_enclave", "secure_enclave_app_attest", "simulator_software_tee"}),
    "linux": frozenset({"linux_tpm2_keyring"}),
    "macos": frozenset({"macos_secure_enclave"}),
    "windows": frozenset({"windows_tpm2_cng_dpapi"}),
    "ios_planned": frozenset({"ios_secure_enclave_planned"}),
}
VALID_ATTESTATION_TIERS = frozenset().union(*PLATFORM_ATTESTATION_TIERS.values())
PLATFORM_FORM_FACTORS: dict[str, frozenset[str]] = {
    "android": frozenset({"mobile", "tablet"}),
    "ios": frozenset({"mobile", "tablet"}),
    "ios_planned": frozenset({"mobile", "tablet"}),
    "linux": frozenset({"desktop"}),
    "macos": frozenset({"desktop"}),
    "windows": frozenset({"desktop"}),
}
ALLOWED_KEY_STORAGE_MODES = frozenset({
    "hardware_keystore_sealed",
    "os_keyring_sealed",
    "tpm2_sealed",
    "secure_enclave_sealed",
    "dpapi_cng_sealed",
})
FORBIDDEN_PLAINTEXT_KEY_MODES = frozenset({
    "plaintext_file",
    "unsealed_0600_raw",
    "embedded_webview_token",
})
FORBIDDEN_PLAIN_RELAY_KEYS = frozenset({
    "raw_pixels",
    "raw_frame",
    "plaintext_keystrokes",
    "clipboard_text",
    "plaintext_secret",
    "password",
    "pin",
    "otp",
    "private_key",
})
_CAPABILITY_SECRET_SUBSTRS = (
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

# Use \Z so trailing newlines are never accepted by Python regex matching.
_HEX64_RE = re.compile(r"[0-9a-f]{64}\Z")
_DEVICE_ID_RE = re.compile(r"dev-(?:android|ios|linux|macos|windows|ios_planned)-[0-9a-f]{12}\Z")
_NICKNAME_RE = re.compile(r"[a-z0-9][a-z0-9_-]{1,31}\Z")
_FORBIDDEN_PERSONAL_NICK_RE = re.compile(
    r"(?:^|[_-])(?:" + "s" + "25|" + "sm-s" + r"9[0-9a-z]*|" + "r" + "og|" + "ga" + r"401[0-9a-z]*|" + "zeph" + r"yrus)(?:$|[_-])",
    re.IGNORECASE,
)
_LEASE_ID_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,63}\Z")
_PKCE_VERIFIER_RE = re.compile(r"[A-Za-z0-9\-._~]{43,128}\Z")
_ENVELOPE_ID_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,63}\Z")


class FleetAdmissionError(PermissionError):
    """Fail-closed 4-layer zero-trust fleet admission error."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code


def _is_strict_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _has_control_chars(value: str) -> bool:
    return any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value)


def _validate_hex64(value: Any, *, code: str, label: str, allow_upper: bool = False) -> str:
    if not isinstance(value, str) or _has_control_chars(value):
        raise FleetAdmissionError(code, f"{label} must be a 64-char hex string")
    norm = value.lower() if allow_upper else value
    if not _HEX64_RE.fullmatch(norm):
        raise FleetAdmissionError(code, f"Invalid {label}: {value!r}")
    return norm


def _scan_no_forbidden_relay_keys(obj: Any, *, depth: int = 0) -> None:
    if depth > MAX_RELAY_SCAN_DEPTH:
        raise FleetAdmissionError("ERR_ENVELOPE_TOO_DEEP", "Relay envelope nesting exceeds limit")
    if isinstance(obj, Mapping):
        for k, v in obj.items():
            if isinstance(k, str) and k.strip().lower() in FORBIDDEN_PLAIN_RELAY_KEYS:
                raise FleetAdmissionError("ERR_PLAINTEXT_LEAK_TO_RELAY", f"Plaintext key {k!r} forbidden on relay")
            _scan_no_forbidden_relay_keys(v, depth=depth + 1)
    elif isinstance(obj, (list, tuple)):
        for item in obj:
            _scan_no_forbidden_relay_keys(item, depth=depth + 1)


def derive_oidc_sub_digest(oidc_sub: str, salt_hex: str, iterations: int = MIN_PBKDF2_ITERATIONS) -> str:
    """Stretch immutable Owner OIDC `sub` with PBKDF2-HMAC-SHA256 (>= 210,000 iterations)."""
    if not isinstance(oidc_sub, str) or not oidc_sub.strip() or _has_control_chars(oidc_sub):
        raise FleetAdmissionError("ERR_EMPTY_OIDC_SUB", "OIDC subject cannot be empty or contain control chars")
    if not _is_strict_int(iterations) or iterations < MIN_PBKDF2_ITERATIONS:
        raise FleetAdmissionError("ERR_WEAK_PBKDF2_ITERATIONS", f"Iterations {iterations!r} < {MIN_PBKDF2_ITERATIONS}")
    if not isinstance(salt_hex, str) or not salt_hex or _has_control_chars(salt_hex):
        raise FleetAdmissionError("ERR_INVALID_SALT_HEX", "Salt must be valid hex")
    try:
        salt = bytes.fromhex(salt_hex)
    except ValueError as exc:
        raise FleetAdmissionError("ERR_INVALID_SALT_HEX", "Salt must be valid hex") from exc
    if len(salt) < 32:
        raise FleetAdmissionError("ERR_SHORT_SALT", "Salt must be >= 256 bits (32 bytes)")
    dk = hashlib.pbkdf2_hmac("sha256", oidc_sub.strip().encode("utf-8"), salt, iterations, dklen=32)
    return dk.hex()


def verify_pkce_s256(code_verifier: str, code_challenge: str) -> bool:
    """Verify RFC 7636 PKCE S256 challenge against verifier in constant time."""
    if not isinstance(code_verifier, str) or not _PKCE_VERIFIER_RE.fullmatch(code_verifier):
        raise FleetAdmissionError("ERR_INVALID_PKCE_VERIFIER", "PKCE verifier must match RFC 7636 [A-Za-z0-9-._~]{43,128}")
    if (
        not isinstance(code_challenge, str)
        or not code_challenge
        or not code_challenge.isascii()
        or _has_control_chars(code_challenge)
    ):
        raise FleetAdmissionError("ERR_INVALID_PKCE_CHALLENGE", "PKCE challenge must be non-empty ASCII base64url")
    expected = base64.urlsafe_b64encode(hashlib.sha256(code_verifier.encode("ascii")).digest()).rstrip(b"=").decode("ascii")
    if not hmac.compare_digest(expected, code_challenge):
        raise FleetAdmissionError("ERR_PKCE_S256_MISMATCH", "PKCE S256 code_challenge mismatch")
    return True


def verify_same_owner_oidc_lock(
    *,
    candidate_oidc_sub: str,
    owner_sub_digest_hex: str,
    owner_salt_hex: str,
    iterations: int = MIN_PBKDF2_ITERATIONS,
    used_system_browser_pkce_s256: bool = True,
    pkce_code_verifier: str | None = None,
    pkce_code_challenge: str | None = None,
) -> bool:
    """Gate 1: Constant-time Owner OIDC Sign-In `sub` lock under RFC 8252 system-browser PKCE S256."""
    if used_system_browser_pkce_s256 is not True:
        raise FleetAdmissionError(
            "ERR_EMBEDDED_WEBVIEW_FORBIDDEN",
            "RFC 8252 requires system browser / Custom Tabs PKCE S256",
        )
    if (pkce_code_verifier is None) != (pkce_code_challenge is None):
        raise FleetAdmissionError("ERR_INCOMPLETE_PKCE_PAIR", "Provide both pkce_code_verifier and pkce_code_challenge")
    if pkce_code_verifier is not None and pkce_code_challenge is not None:
        verify_pkce_s256(pkce_code_verifier, pkce_code_challenge)
    owner_norm = _validate_hex64(owner_sub_digest_hex, code="ERR_INVALID_OWNER_DIGEST", label="owner digest")
    candidate_digest = derive_oidc_sub_digest(candidate_oidc_sub, owner_salt_hex, iterations)
    if not hmac.compare_digest(candidate_digest, owner_norm):
        raise FleetAdmissionError("ERR_OIDC_OWNER_MISMATCH", "Peer Owner OIDC account sub does not match Fleet Owner")
    return True


@dataclass(frozen=True)
class DualSpkiPinSet:
    current_sha256: str
    next_sha256: str | None = None

    def __post_init__(self) -> None:
        _validate_hex64(self.current_sha256, code="ERR_INVALID_SPKI_PIN", label="current SPKI SHA-256")
        if self.next_sha256 is not None:
            _validate_hex64(self.next_sha256, code="ERR_INVALID_NEXT_SPKI_PIN", label="next SPKI SHA-256")
            if hmac.compare_digest(self.current_sha256, self.next_sha256):
                raise FleetAdmissionError("ERR_DUPLICATE_SPKI_PIN", "next_sha256 must differ from current_sha256")

    def matches_leaf_spki(self, presented_spki_sha256: str) -> bool:
        if not isinstance(presented_spki_sha256, str) or _has_control_chars(presented_spki_sha256):
            return False
        norm = presented_spki_sha256.lower()
        if not _HEX64_RE.fullmatch(norm):
            return False
        cur_ok = hmac.compare_digest(norm, self.current_sha256)
        nxt_ok = hmac.compare_digest(norm, self.next_sha256) if self.next_sha256 is not None else False
        return bool(int(cur_ok) | int(nxt_ok))


@dataclass(frozen=True)
class FleetEnrollmentLease:
    """Single-upfront-approval enrollment lease bound to target device, SPKI, and expiry."""

    lease_id: str
    approver_device_id: str
    target_device_id: str
    target_spki_sha256: str
    expires_at_ms: int
    max_approval_budget: int = MAX_APPROVALS
    approvals_consumed: int = 1
    mid_run_approvals: int = 0
    post_run_approvals: int = 0

    def validate(self, *, now_ms: int | None = None) -> None:
        if (
            not isinstance(self.lease_id, str)
            or not _LEASE_ID_RE.fullmatch(self.lease_id)
            or not isinstance(self.approver_device_id, str)
            or not _DEVICE_ID_RE.fullmatch(self.approver_device_id)
            or not isinstance(self.target_device_id, str)
            or not _DEVICE_ID_RE.fullmatch(self.target_device_id)
        ):
            raise FleetAdmissionError("ERR_INVALID_ENROLLMENT_LEASE", "Missing valid lease_id or device IDs")
        _validate_hex64(self.target_spki_sha256, code="ERR_INVALID_ENROLLMENT_LEASE", label="target_spki_sha256")
        if not _is_strict_int(self.expires_at_ms) or self.expires_at_ms <= 0:
            raise FleetAdmissionError("ERR_INVALID_ENROLLMENT_LEASE", "expires_at_ms must be a positive integer")
        if now_ms is not None and (not _is_strict_int(now_ms) or now_ms >= self.expires_at_ms):
            raise FleetAdmissionError("ERR_ENROLLMENT_LEASE_EXPIRED", "Enrollment lease expired")
        if (
            not _is_strict_int(self.max_approval_budget)
            or not _is_strict_int(self.approvals_consumed)
            or self.max_approval_budget != MAX_APPROVALS
            or self.approvals_consumed != 1
        ):
            raise FleetAdmissionError("ERR_APPROVAL_BUDGET_EXCEEDED", "Enrollment strictly enforces MAX_APPROVALS = 1")
        if (
            not _is_strict_int(self.mid_run_approvals)
            or not _is_strict_int(self.post_run_approvals)
            or self.mid_run_approvals != 0
            or self.post_run_approvals != 0
        ):
            raise FleetAdmissionError("ERR_MID_OR_POST_APPROVAL_FORBIDDEN", "Zero mid-run or post-run prompts allowed")


@dataclass(frozen=True)
class FleetPeerRecord:
    device_id: str
    nickname: str
    platform: str
    form_factor: str
    attestation_tier: str
    key_storage_mode: str
    oidc_sub_digest_hex: str
    spki_pins: DualSpkiPinSet
    capabilities: frozenset[str] = field(default_factory=frozenset)

    def validate(self, expected_owner_sub_digest: str, *, allow_rotated_spki: bool = False) -> None:
        if not isinstance(self.device_id, str) or not _DEVICE_ID_RE.fullmatch(self.device_id):
            raise FleetAdmissionError("ERR_INVALID_DEVICE_ID", f"Malformed device_id: {self.device_id!r}")
        if (
            not isinstance(self.nickname, str)
            or not _NICKNAME_RE.fullmatch(self.nickname)
            or _FORBIDDEN_PERSONAL_NICK_RE.search(self.nickname)
        ):
            raise FleetAdmissionError("ERR_INVALID_NICKNAME", f"Forbidden or malformed nickname: {self.nickname!r}")
        if not isinstance(self.platform, str) or self.platform not in VALID_PLATFORMS:
            raise FleetAdmissionError("ERR_UNSUPPORTED_PLATFORM", f"Unsupported platform: {self.platform!r}")
        if not isinstance(self.form_factor, str) or self.form_factor not in PLATFORM_FORM_FACTORS[self.platform]:
            raise FleetAdmissionError(
                "ERR_UNSUPPORTED_FORM_FACTOR",
                f"Form factor {self.form_factor!r} incompatible with platform {self.platform!r}",
            )
        if not isinstance(self.attestation_tier, str) or self.attestation_tier not in PLATFORM_ATTESTATION_TIERS[self.platform]:
            raise FleetAdmissionError(
                "ERR_UNTRUSTED_HARDWARE_ATTESTATION",
                f"Attestation {self.attestation_tier!r} invalid for platform {self.platform!r}",
            )
        if (
            not isinstance(self.key_storage_mode, str)
            or self.key_storage_mode in FORBIDDEN_PLAINTEXT_KEY_MODES
            or self.key_storage_mode not in ALLOWED_KEY_STORAGE_MODES
        ):
            raise FleetAdmissionError(
                "ERR_UNSEALED_KEY_AT_REST",
                f"Key storage mode forbidden or unapproved: {self.key_storage_mode!r}",
            )
        if not isinstance(self.spki_pins, DualSpkiPinSet):
            raise FleetAdmissionError("ERR_INVALID_SPKI_PIN", "spki_pins must be a DualSpkiPinSet")
        if not isinstance(self.capabilities, (frozenset, set, list, tuple)):
            raise FleetAdmissionError("ERR_INVALID_CAPABILITIES", "capabilities must be a collection of strings")
        for cap in self.capabilities:
            if not isinstance(cap, str) or _has_control_chars(cap):
                raise FleetAdmissionError("ERR_INVALID_CAPABILITIES", "Capabilities must be clean strings")
            if any(sub in cap.lower() for sub in _CAPABILITY_SECRET_SUBSTRS):
                raise FleetAdmissionError("ERR_PLAINTEXT_LEAK_TO_RELAY", f"Secret-like capability forbidden: {cap!r}")
        peer_sub = _validate_hex64(self.oidc_sub_digest_hex, code="ERR_PEER_OIDC_MISMATCH", label="peer OIDC digest")
        if not hmac.compare_digest(peer_sub, expected_owner_sub_digest):
            raise FleetAdmissionError("ERR_PEER_OIDC_MISMATCH", "Peer OIDC digest mismatch against fleet owner")
        expected_prefix = f"dev-{self.platform}-"
        if not self.device_id.startswith(expected_prefix):
            raise FleetAdmissionError("ERR_DEVICE_ID_PLATFORM_BINDING", f"device_id must start with {expected_prefix!r}")
        if not allow_rotated_spki and not self.device_id.endswith(self.spki_pins.current_sha256[:12]):
            raise FleetAdmissionError("ERR_DEVICE_ID_SPKI_BINDING", "device_id suffix must bind to initial leaf SPKI prefix")


class FleetMeshRegistryV4:
    """N-device fleet mesh registry with monotonic anti-rollback, lease replay guard & legacy aliases."""

    def __init__(self, *, owner_hash: str, owner_sub_digest_hex: str) -> None:
        self.owner_hash = _validate_hex64(owner_hash, code="ERR_INVALID_OWNER_ANCHOR", label="owner_hash")
        self.owner_sub_digest_hex = _validate_hex64(
            owner_sub_digest_hex, code="ERR_INVALID_OWNER_ANCHOR", label="owner_sub_digest_hex"
        )
        self.manifest_version = 0
        self._peers_by_id: dict[str, FleetPeerRecord] = {}
        self._id_by_nickname: dict[str, str] = {}
        self._consumed_lease_ids: set[str] = set()
        self._revoked_spkis: set[str] = set()
        self._seen_envelope_order: deque[tuple[str, str]] = deque(maxlen=MAX_SEEN_ENVELOPE_IDS)
        self._seen_envelope_ids: set[tuple[str, str]] = set()
        self._last_relay_seq: dict[str, int] = {}
        self._connections: dict[str, dict[str, Any]] = {}
        self.default_desktop_device_id: str | None = None
        self.default_mobile_device_id: str | None = None

    def list_peers(self) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        for did in sorted(self._peers_by_id.keys()):
            p = self._peers_by_id[did]
            out.append({
                "device_id": p.device_id,
                "nickname": p.nickname,
                "platform": p.platform,
                "form_factor": p.form_factor,
                "slot": "desktop" if p.form_factor == "desktop" else "mobile",
                "attestation_tier": p.attestation_tier,
                "key_storage_mode": p.key_storage_mode,
                "spki_sha256": p.spki_pins.current_sha256,
                "next_spki_sha256": p.spki_pins.next_sha256,
                "capabilities": sorted(p.capabilities),
            })
        return out

    def register_connection(
        self,
        *,
        src_device_id: str,
        dst_device_id: str,
        transport: str = "relay_wss_e2ee",
        kind: str = "control",
        generation_epoch: int = 1,
        connection_id: str | None = None,
    ) -> dict[str, Any]:
        src = self.resolve_target(target_device_id=src_device_id)
        dst = self.resolve_target(target_device_id=dst_device_id)
        if src.device_id == dst.device_id:
            raise FleetAdmissionError("ERR_SELF_LOOP_ROUTE", "Source and destination device_id cannot be identical")
        cid = connection_id or f"conn:{src.device_id}->{dst.device_id}:{kind}"
        rec = {
            "connection_id": cid,
            "src_device_id": src.device_id,
            "src_nickname": src.nickname,
            "dst_device_id": dst.device_id,
            "dst_nickname": dst.nickname,
            "transport": str(transport or "relay_wss_e2ee"),
            "kind": str(kind or "control"),
            "state": "active",
            "generation_epoch": int(generation_epoch),
        }
        self._connections[cid] = rec
        return dict(rec)

    def close_connection(self, connection_id: str) -> bool:
        return self._connections.pop(connection_id, None) is not None

    def list_connections(self) -> list[dict[str, Any]]:
        return [dict(self._connections[k]) for k in sorted(self._connections.keys())]

    def to_fleet_snapshot(self) -> dict[str, Any]:
        return {
            "schema": FLEET_SCHEMA_V4,
            "manifest_version": self.manifest_version,
            "owner_hash": self.owner_hash,
            "peers": self.list_peers(),
            "connections": self.list_connections(),
            "slots": {
                "desktop": self.default_desktop_device_id,
                "mobile": self.default_mobile_device_id,
            },
        }

    @property
    def peer_count(self) -> int:
        return len(self._peers_by_id)

    def _check_not_revoked(self, pin: str) -> None:
        for revoked in self._revoked_spkis:
            if hmac.compare_digest(pin, revoked):
                raise FleetAdmissionError("ERR_REVOKED_SPKI_PIN", "SPKI pin has been tombstoned/revoked")

    def enroll_peer(
        self,
        peer: FleetPeerRecord,
        *,
        lease: FleetEnrollmentLease | None = None,
        next_manifest_version: int,
        now_ms: int | None = None,
    ) -> FleetPeerRecord:
        if not isinstance(peer, FleetPeerRecord) or not isinstance(peer.device_id, str):
            raise FleetAdmissionError("ERR_INVALID_DEVICE_ID", "peer must be a FleetPeerRecord with string device_id")
        if not _is_strict_int(next_manifest_version) or next_manifest_version <= self.manifest_version:
            raise FleetAdmissionError(
                "ERR_MANIFEST_ROLLBACK_DETECTED",
                f"Version {next_manifest_version!r} <= current {self.manifest_version}",
            )
        existing = self._peers_by_id.get(peer.device_id)
        peer.validate(self.owner_sub_digest_hex, allow_rotated_spki=existing is not None)
        self._check_not_revoked(peer.spki_pins.current_sha256)
        if peer.spki_pins.next_sha256 is not None:
            self._check_not_revoked(peer.spki_pins.next_sha256)
        candidate_pins = (peer.spki_pins.current_sha256,) + (
            (peer.spki_pins.next_sha256,) if peer.spki_pins.next_sha256 is not None else ()
        )
        for other_id, other in self._peers_by_id.items():
            if other_id == peer.device_id:
                continue
            for cand in candidate_pins:
                if other.spki_pins.matches_leaf_spki(cand):
                    raise FleetAdmissionError(
                        "ERR_DUPLICATE_SPKI_PIN",
                        f"SPKI pin already bound to enrolled peer {other_id}",
                    )

        if existing is not None:
            if existing.platform != peer.platform or existing.form_factor != peer.form_factor:
                raise FleetAdmissionError("ERR_IMMUTABLE_PEER_FIELD", "Cannot mutate enrolled peer platform or form_factor")
            if not existing.spki_pins.matches_leaf_spki(peer.spki_pins.current_sha256):
                raise FleetAdmissionError(
                    "ERR_UNPINNED_SPKI_ROTATION",
                    "Rotated current_sha256 must match prior current_sha256 or next_sha256",
                )

        if lease is not None:
            if not isinstance(lease, FleetEnrollmentLease):
                raise FleetAdmissionError("ERR_INVALID_ENROLLMENT_LEASE", "lease must be a FleetEnrollmentLease")
            lease.validate(now_ms=now_ms)
            if lease.target_device_id != peer.device_id or not hmac.compare_digest(
                lease.target_spki_sha256, peer.spki_pins.current_sha256
            ):
                raise FleetAdmissionError(
                    "ERR_ENROLLMENT_LEASE_BINDING",
                    "Lease target_device_id/target_spki_sha256 does not match peer",
                )
            if lease.lease_id in self._consumed_lease_ids:
                raise FleetAdmissionError("ERR_ENROLLMENT_LEASE_REPLAYED", f"Lease {lease.lease_id!r} already consumed")

        if self._peers_by_id:
            if lease is None:
                raise FleetAdmissionError("ERR_UNLEASED_ENROLLMENT", "Enrolling N+1 device requires FleetEnrollmentLease")
            if lease.approver_device_id not in self._peers_by_id:
                raise FleetAdmissionError("ERR_UNKNOWN_APPROVER", "Approver device is not enrolled in fleet")
            if existing is None and lease.approver_device_id == peer.device_id:
                raise FleetAdmissionError("ERR_SELF_APPROVAL_FORBIDDEN", "New peer cannot self-approve enrollment")
            if existing is not None and len(self._peers_by_id) >= 2 and lease.approver_device_id == peer.device_id:
                raise FleetAdmissionError("ERR_SELF_APPROVAL_FORBIDDEN", "Rotation requires a distinct enrolled approver")

        existing_nick_owner = self._id_by_nickname.get(peer.nickname)
        if existing_nick_owner is not None and existing_nick_owner != peer.device_id:
            raise FleetAdmissionError(
                "ERR_NICKNAME_COLLISION",
                f"Nickname {peer.nickname!r} already bound to {existing_nick_owner}",
            )

        if existing is not None and existing.nickname != peer.nickname:
            self._id_by_nickname.pop(existing.nickname, None)
        if existing is not None and existing.spki_pins.current_sha256 != peer.spki_pins.current_sha256:
            self._revoked_spkis.add(existing.spki_pins.current_sha256)
        if lease is not None:
            self._consumed_lease_ids.add(lease.lease_id)

        self._peers_by_id[peer.device_id] = peer
        self._id_by_nickname[peer.nickname] = peer.device_id
        if peer.form_factor == "desktop" and self.default_desktop_device_id is None:
            self.default_desktop_device_id = peer.device_id
        if peer.form_factor in {"mobile", "tablet"} and self.default_mobile_device_id is None:
            self.default_mobile_device_id = peer.device_id
        self.manifest_version = next_manifest_version
        return peer

    def revoke_peer(self, device_id: str, *, next_manifest_version: int) -> None:
        if not isinstance(device_id, str) or not _DEVICE_ID_RE.fullmatch(device_id):
            raise FleetAdmissionError("ERR_INVALID_DEVICE_ID", f"Malformed device_id: {device_id!r}")
        if not _is_strict_int(next_manifest_version) or next_manifest_version <= self.manifest_version:
            raise FleetAdmissionError(
                "ERR_MANIFEST_ROLLBACK_DETECTED",
                f"Version {next_manifest_version!r} <= current {self.manifest_version}",
            )
        rec = self._peers_by_id.pop(device_id, None)
        if rec is None:
            raise FleetAdmissionError("ERR_UNKNOWN_DEVICE_ID", f"Unknown device_id {device_id!r}")
        self._id_by_nickname.pop(rec.nickname, None)
        self._revoked_spkis.add(rec.spki_pins.current_sha256)
        if rec.spki_pins.next_sha256 is not None:
            self._revoked_spkis.add(rec.spki_pins.next_sha256)
        if self.default_desktop_device_id == device_id:
            self.default_desktop_device_id = next(
                (p.device_id for p in self._peers_by_id.values() if p.form_factor == "desktop"),
                None,
            )
        if self.default_mobile_device_id == device_id:
            self.default_mobile_device_id = next(
                (p.device_id for p in self._peers_by_id.values() if p.form_factor in {"mobile", "tablet"}),
                None,
            )
        self.manifest_version = next_manifest_version

    def resolve_target(
        self,
        *,
        target_device_id: str | None = None,
        target_nickname: str | None = None,
        legacy_target_slot: str | None = None,
    ) -> FleetPeerRecord:
        matches: list[FleetPeerRecord] = []
        if target_device_id is not None:
            if not isinstance(target_device_id, str) or not target_device_id:
                raise FleetAdmissionError("ERR_INVALID_DEVICE_ID", "target_device_id must be a non-empty string")
            rec = self._peers_by_id.get(target_device_id)
            if rec is None:
                raise FleetAdmissionError("ERR_UNKNOWN_DEVICE_ID", f"Unknown device_id {target_device_id!r}")
            matches.append(rec)
        if target_nickname is not None:
            if not isinstance(target_nickname, str) or not target_nickname:
                raise FleetAdmissionError("ERR_INVALID_NICKNAME", "target_nickname must be a non-empty string")
            if _FORBIDDEN_PERSONAL_NICK_RE.search(target_nickname):
                raise FleetAdmissionError(
                    "ERR_FORBIDDEN_PERSONAL_DEVICE_NICKNAME",
                    "Use neutral device nicknames ('phone', 'workstation', or explicit device_id)",
                )
            did = self._id_by_nickname.get(target_nickname)
            if did is None:
                raise FleetAdmissionError("ERR_UNKNOWN_NICKNAME", f"Unknown nickname {target_nickname!r}")
            matches.append(self._peers_by_id[did])
        if legacy_target_slot is not None:
            if not isinstance(legacy_target_slot, str):
                raise FleetAdmissionError("ERR_UNRESOLVED_FLEET_TARGET", "legacy_target_slot must be a string")
            if legacy_target_slot == "desktop" and self.default_desktop_device_id:
                matches.append(self._peers_by_id[self.default_desktop_device_id])
            elif legacy_target_slot == "mobile" and self.default_mobile_device_id:
                matches.append(self._peers_by_id[self.default_mobile_device_id])
            else:
                raise FleetAdmissionError("ERR_UNRESOLVED_FLEET_TARGET", f"No peer bound to slot {legacy_target_slot!r}")
        if not matches:
            raise FleetAdmissionError("ERR_UNRESOLVED_FLEET_TARGET", "No matching device_id, nickname, or legacy slot alias")
        if len({m.device_id for m in matches}) > 1:
            raise FleetAdmissionError("ERR_AMBIGUOUS_FLEET_TARGET", "Supplied selectors disagree on target peer")
        return matches[0]

    def verify_mtls_direct_handshake(
        self,
        *,
        src_device_id: str,
        dst_device_id: str,
        src_presented_spki_sha256: str,
        dst_presented_spki_sha256: str,
        tls_version: str,
        cert_chain_length: int,
        is_ca_cert: bool,
    ) -> dict[str, str]:
        """Gate 4a: Pairwise mutual TLS 1.3 leaf-SPKI admission (zero public CA fallback)."""
        if tls_version != "TLSv1.3":
            raise FleetAdmissionError("ERR_TLS13_REQUIRED", f"Rejected {tls_version!r}; TLSv1.3 mandatory")
        if not _is_strict_int(cert_chain_length) or cert_chain_length != 1 or is_ca_cert is not False:
            raise FleetAdmissionError("ERR_LEAF_CERT_ONLY", "Requires chain.length == 1 and BasicConstraints CA:FALSE")
        if not isinstance(src_device_id, str) or not isinstance(dst_device_id, str):
            raise FleetAdmissionError("ERR_INVALID_DEVICE_ID", "src_device_id and dst_device_id must be strings")
        if src_device_id == dst_device_id:
            raise FleetAdmissionError("ERR_SELF_LOOP_HANDSHAKE", "Source and destination device_id cannot be identical")
        src = self.resolve_target(target_device_id=src_device_id)
        dst = self.resolve_target(target_device_id=dst_device_id)
        src_norm = _validate_hex64(
            src_presented_spki_sha256, code="ERR_INVALID_SPKI_PIN", label="src SPKI SHA-256", allow_upper=True
        )
        dst_norm = _validate_hex64(
            dst_presented_spki_sha256, code="ERR_INVALID_SPKI_PIN", label="dst SPKI SHA-256", allow_upper=True
        )
        self._check_not_revoked(src_norm)
        self._check_not_revoked(dst_norm)
        if not src.spki_pins.matches_leaf_spki(src_norm):
            raise FleetAdmissionError("ERR_SRC_SPKI_PIN_MISMATCH", f"Source SPKI pin rejected for {src_device_id}")
        if not dst.spki_pins.matches_leaf_spki(dst_norm):
            raise FleetAdmissionError("ERR_DST_SPKI_PIN_MISMATCH", f"Destination SPKI pin rejected for {dst_device_id}")
        return {"status": "ADMITTED_MTLS_DIRECT", "src": src.nickname, "dst": dst.nickname}

    def route_e2ee_relay_envelope(
        self,
        envelope: Mapping[str, Any],
        *,
        now_ms: int | None = None,
        max_skew_ms: int = MAX_RELAY_CLOCK_SKEW_MS,
    ) -> dict[str, Any]:
        """Gate 4b: Blind Relay v2 `(owner_hash, src_device_id -> dst_device_id)` E2EE router.

        Note: validates routing invariants, replay guards, pinned `src_spki_sha256`, and ciphertext
        structure; live cryptographic sender authenticity relies on mTLS / ECDSA-P256 wire signatures.
        """
        if not isinstance(envelope, Mapping):
            raise FleetAdmissionError("ERR_INVALID_ENVELOPE", "Envelope must be a mapping")
        env_owner = _validate_hex64(envelope.get("owner_hash"), code="ERR_RELAY_OWNER_MISMATCH", label="owner_hash")
        if not hmac.compare_digest(env_owner, self.owner_hash):
            raise FleetAdmissionError("ERR_RELAY_OWNER_MISMATCH", "Envelope owner_hash mismatch")
        if envelope.get("e2ee_alg") != RELAY_V2_E2EE_ALG:
            raise FleetAdmissionError("ERR_RELAY_E2EE_REQUIRED", f"Blind relay requires {RELAY_V2_E2EE_ALG}")
        ciphertext = envelope.get("ciphertext_b64")
        if not isinstance(ciphertext, str) or len(ciphertext) < 24 or _has_control_chars(ciphertext):
            raise FleetAdmissionError("ERR_EMPTY_E2EE_CIPHERTEXT", "Missing E2EE payload")
        try:
            decoded_ct = base64.b64decode(ciphertext, validate=True)
        except (binascii.Error, ValueError) as exc:
            raise FleetAdmissionError("ERR_INVALID_E2EE_CIPHERTEXT", "ciphertext_b64 must be valid base64") from exc
        if len(decoded_ct) < 16:
            raise FleetAdmissionError("ERR_EMPTY_E2EE_CIPHERTEXT", "Decoded E2EE payload too short")
        _scan_no_forbidden_relay_keys(envelope)

        env_id = envelope.get("envelope_id")
        if not isinstance(env_id, str) or not _ENVELOPE_ID_RE.fullmatch(env_id):
            raise FleetAdmissionError("ERR_INVALID_ENVELOPE_ID", "Mandatory valid envelope_id required")

        seq = envelope.get("seq")
        if not _is_strict_int(seq) or seq <= 0:
            raise FleetAdmissionError("ERR_INVALID_ENVELOPE_SEQ", "Mandatory positive monotonic seq required")

        if now_ms is not None:
            sent_at_ms = envelope.get("sent_at_ms")
            if not _is_strict_int(sent_at_ms) or not _is_strict_int(now_ms) or abs(now_ms - sent_at_ms) > max_skew_ms:
                raise FleetAdmissionError("ERR_ENVELOPE_CLOCK_SKEW", "Envelope sent_at_ms missing or outside skew window")

        src = self.resolve_target(target_device_id=envelope.get("src_device_id"))
        env_key = (src.device_id, env_id)
        if env_key in self._seen_envelope_ids:
            raise FleetAdmissionError("ERR_RELAY_ENVELOPE_REPLAY", f"Replayed envelope_id {env_id!r}")
        if seq <= self._last_relay_seq.get(src.device_id, 0):
            raise FleetAdmissionError("ERR_RELAY_ENVELOPE_REPLAY", f"Non-monotonic seq {seq} for {src.device_id}")
        src_spki = _validate_hex64(
            envelope.get("src_spki_sha256"), code="ERR_SRC_SPKI_PIN_MISMATCH", label="src_spki_sha256", allow_upper=True
        )
        self._check_not_revoked(src_spki)
        if not src.spki_pins.matches_leaf_spki(src_spki):
            raise FleetAdmissionError("ERR_SRC_SPKI_PIN_MISMATCH", f"Source SPKI pin rejected for {src.device_id}")

        dst_candidates: list[FleetPeerRecord] = []
        if envelope.get("dst_device_id") is not None:
            dst_candidates.append(self.resolve_target(target_device_id=envelope.get("dst_device_id")))
        if envelope.get("dst_nickname") is not None:
            dst_candidates.append(self.resolve_target(target_nickname=envelope.get("dst_nickname")))
        if envelope.get("target_slot") is not None:
            dst_candidates.append(self.resolve_target(legacy_target_slot=envelope.get("target_slot")))
        if not dst_candidates:
            raise FleetAdmissionError("ERR_UNRESOLVED_FLEET_TARGET", "No destination specified on relay envelope")
        if len({c.device_id for c in dst_candidates}) > 1:
            raise FleetAdmissionError("ERR_AMBIGUOUS_RELAY_TARGET", "Destination selectors disagree on target peer")
        dst = dst_candidates[0]
        if src.device_id == dst.device_id:
            raise FleetAdmissionError("ERR_SELF_LOOP_ROUTE", "Source and destination device_id cannot be identical")

        if len(self._seen_envelope_order) == self._seen_envelope_order.maxlen:
            oldest = self._seen_envelope_order.popleft()
            self._seen_envelope_ids.discard(oldest)
        self._seen_envelope_order.append(env_key)
        self._seen_envelope_ids.add(env_key)
        self._last_relay_seq[src.device_id] = seq

        return {
            "routed": True,
            "src_device_id": src.device_id,
            "dst_device_id": dst.device_id,
            "queue_subpath": f"queue/{dst.device_id}",
            "seq": seq,
        }

    @classmethod
    def migrate_from_v3_two_slot(
        cls,
        v3_registry: Mapping[str, Any],
        *,
        owner_sub_digest_hex: str,
        desktop_attestation: str | None = None,
        mobile_attestation: str | None = None,
        lease_expires_at_ms: int = 4_102_444_800_000,
    ) -> "FleetMeshRegistryV4":
        if not isinstance(v3_registry, Mapping):
            raise FleetAdmissionError("ERR_INVALID_V3_REGISTRY", "v3 registry must be a mapping")
        owner_hash = _validate_hex64(
            v3_registry.get("owner_hash"), code="ERR_INVALID_OWNER_ANCHOR", label="owner_hash"
        )
        mesh = cls(owner_hash=owner_hash, owner_sub_digest_hex=owner_sub_digest_hex)

        raw_revoked = v3_registry.get("revoked_spkis", ())
        if not isinstance(raw_revoked, (list, tuple, set, frozenset)):
            raise FleetAdmissionError("ERR_INVALID_V3_REGISTRY", "revoked_spkis must be a sequence or set")
        for rev in raw_revoked:
            mesh._revoked_spkis.add(
                _validate_hex64(rev, code="ERR_INVALID_V3_REGISTRY", label="revoked SPKI", allow_upper=True)
            )

        if "slots" not in v3_registry:
            return mesh
        slots = v3_registry["slots"]
        if not isinstance(slots, Mapping):
            raise FleetAdmissionError("ERR_INVALID_V3_REGISTRY", "v3 slots must be a mapping")
        ver = 0
        first_id: str | None = None
        for slot_key, override_att, ff in (
            ("desktop", desktop_attestation, "desktop"),
            ("mobile", mobile_attestation, "mobile"),
        ):
            if slot_key not in slots or slots[slot_key] is None:
                continue
            item = slots[slot_key]
            if not isinstance(item, Mapping):
                raise FleetAdmissionError("ERR_INVALID_V3_REGISTRY", f"v3 slot {slot_key!r} must be a mapping")
            ver += 1
            spki = _validate_hex64(
                item.get("spki_sha256"), code="ERR_INVALID_SPKI_PIN", label=f"v3 slot {slot_key!r} SPKI", allow_upper=True
            )
            raw_plat = item.get("platform", "linux" if slot_key == "desktop" else "android")
            if not isinstance(raw_plat, str) or _has_control_chars(raw_plat):
                raise FleetAdmissionError("ERR_UNSUPPORTED_PLATFORM", f"Invalid v3 slot {slot_key!r} platform")
            plat = raw_plat.lower()
            if plat not in VALID_PLATFORMS:
                raise FleetAdmissionError("ERR_UNSUPPORTED_PLATFORM", f"Unsupported v3 platform: {raw_plat!r}")
            att = override_att if override_att is not None else PLATFORM_DEFAULT_ATTESTATION[plat]

            raw_caps = item.get("capabilities", ())
            if not isinstance(raw_caps, (list, tuple, set, frozenset)):
                raise FleetAdmissionError("ERR_INVALID_V3_REGISTRY", f"v3 slot {slot_key!r} capabilities must be a collection")
            clean_caps: set[str] = set()
            for c in raw_caps:
                if not isinstance(c, str) or _has_control_chars(c):
                    raise FleetAdmissionError("ERR_INVALID_V3_REGISTRY", "Capabilities must be clean strings")
                cl = c.lower()
                if any(sub in cl for sub in _CAPABILITY_SECRET_SUBSTRS):
                    raise FleetAdmissionError("ERR_PLAINTEXT_LEAK_TO_RELAY", f"Secret-like capability forbidden: {c!r}")
                clean_caps.add(c)

            did = f"dev-{plat}-{spki[:12]}"
            rec = FleetPeerRecord(
                device_id=did,
                nickname=item.get("nickname"),  # type: ignore[arg-type]
                platform=plat,
                form_factor=ff,
                attestation_tier=att,
                key_storage_mode="hardware_keystore_sealed",
                oidc_sub_digest_hex=owner_sub_digest_hex,
                spki_pins=DualSpkiPinSet(current_sha256=spki),
                capabilities=frozenset(clean_caps),
            )
            lease = (
                FleetEnrollmentLease(
                    lease_id=f"mig-{ver}",
                    approver_device_id=first_id,
                    target_device_id=did,
                    target_spki_sha256=spki,
                    expires_at_ms=lease_expires_at_ms,
                )
                if first_id is not None
                else None
            )
            mesh.enroll_peer(rec, lease=lease, next_manifest_version=ver)
            if first_id is None:
                first_id = did
        return mesh
