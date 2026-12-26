"""Multi-Device Continuity & Connection Doctor Guard for ChaosControl.

Implements:
- ContinuitySessionLease (MAX_APPROVALS = 1, 0 mid/post-run approvals) gating per-app
  VirtualDisplay, Handoff (https/geo/media timestamp), storage-over-relay denial,
  unauthenticated LocalSend (53317) quarantine, and telemetry/unsigned-updater denial.
- Elevated helper lifecycle audit remediating UID-2000 InputServer leaks (#1675),
  60s USB app-window drop (#1692), and HyperOS 4 virtual-display touch target (#1708).
- Sensitive clipboard & OTP firewall + identity keystore posture audit
  (unsealed Linux key block & StrongBox KeyMint -30 software fallback #1734).
- Connection blocker doctor (Windows Public UDP 7718/mDNS 5353, AddrInUse 10048 #1715,
  AP isolation, Tailscale direct, Android 13+ Restricted Settings, OEM battery killers,
  and Play Protect Enhanced Fraud Protection 185-market sideload block).

Pure stdlib + core.version. Zero input(), zero network imports, zero PII.
"""
from __future__ import annotations

import hmac
import math
import re
import unicodedata
from dataclasses import dataclass, field
from typing import Mapping, Sequence

from core.version import APP_VERSION as _APP_VERSION
from core.version import APP_VERSION_CODE as _APP_VERSION_CODE

APP_VERSION: str = _APP_VERSION
VERSION_CODE: int = _APP_VERSION_CODE
FROZEN_APP_VERSION: str = _APP_VERSION
FROZEN_APP_VERSION_CODE: int = _APP_VERSION_CODE
MAX_APPROVALS: int = 1
MID_RUN_APPROVALS_ALLOWED: int = 0
POST_RUN_APPROVALS_ALLOWED: int = 0
LOCALSEND_PORT: int = 53317
UDP_DISCOVERY_PORT: int = 7718
MDNS_PORT: int = 5353

ALLOWED_HANDOFF_SCHEMES: frozenset[str] = frozenset({"https", "geo"})
ALLOWED_LOCAL_PATHS: frozenset[str] = frozenset({"lan", "usb", "direct", "tailscale_direct"})
RELAY_PATHS: frozenset[str] = frozenset({"relay", "derp", "cloud", "wan"})
TELEMETRY_ACTIONS: frozenset[str] = frozenset({"telemetry_ping", "daily_ping", "analytics_ping"})
UPDATER_ACTIONS: frozenset[str] = frozenset({"unsigned_updater", "system_updater_escalate", "self_update"})
LOOPBACK_HOSTS: frozenset[str] = frozenset({"127.0.0.1", "::1"})
_OCTAL_MODE_RE = re.compile(r"0?[0-7]{3}")
_INVISIBLE_CPS_RE = re.compile(r"[\u00ad\u034f\u061c\u180e\u200b-\u200f\u202a-\u202e\u2060-\u2069\ufe00-\ufe0f\ufeff]")
_UNICODE_DASH_RE = re.compile(r"[\u1806\u2010-\u2015\u2212]")
OTP_CODE_RE = re.compile(r"^\d{4,8}$")
_OTP_LABEL_PREFIX_RE = re.compile(r"^(?:(?:otp|code|pin|2fa)\s*[:=-]\s*|[A-Za-z][ -])", re.IGNORECASE)
_OTP_CHARS_RE = re.compile(r"^[\d -]+$")
_FW_SPLIT_RE = re.compile(r"[,;\s|]+")


@dataclass(frozen=True)
class ContinuitySessionLease:
    """Single-approval lease (MAX_APPROVALS = 1) gating continuity actions."""

    lease_id: str
    approvals_consumed: int = 1
    remote_files_over_relay_allowed: bool = False
    paired_peers: frozenset[str] = field(default_factory=frozenset)

    def __post_init__(self) -> None:
        if not isinstance(self.lease_id, str) or not self.lease_id.strip():
            raise ValueError("lease_id must be non-empty")
        if type(self.approvals_consumed) is not int or self.approvals_consumed <= 0:
            raise ValueError("approvals_consumed must be a positive int (missing upfront approval)")
        if self.approvals_consumed > MAX_APPROVALS:
            raise ValueError(f"approvals_consumed exceeds MAX_APPROVALS={MAX_APPROVALS}")
        if type(self.remote_files_over_relay_allowed) is not bool:
            raise ValueError("remote_files_over_relay_allowed must be bool")
        if isinstance(self.paired_peers, (str, bytes)) or not isinstance(self.paired_peers, (frozenset, set)):
            raise ValueError("paired_peers must be a set or frozenset of peer IDs")
        if any(not isinstance(p, str) or not p.strip() for p in self.paired_peers):
            raise ValueError("paired_peers entries must be non-empty strings")
        object.__setattr__(self, "paired_peers", frozenset(p.strip() for p in self.paired_peers))

    def request_additional_approval(self) -> tuple[bool, str]:
        return False, "MID_RUN_APPROVAL_FORBIDDEN"

    def authorize_action(
        self,
        action: str,
        *,
        peer_id: str = "",
        connection_path: str = "lan",
        handoff_scheme: str = "",
        media_timestamp_s: float | None = None,
        port: int | None = None,
        authenticated: bool = True,
    ) -> tuple[bool, str]:
        """Evaluate a continuity action under the single-approval lease (fail-closed)."""
        if not isinstance(action, str) or not isinstance(peer_id, str) or not isinstance(connection_path, str):
            return False, "INVALID_ACTION_PARAMETERS"
        if not isinstance(handoff_scheme, str) or type(authenticated) is not bool:
            return False, "INVALID_ACTION_PARAMETERS"
        if port is not None and (type(port) is not int or not (1 <= port <= 65535)):
            return False, "INVALID_PORT"

        act = action.strip().lower()
        norm_path = connection_path.strip().lower()
        norm_peer = peer_id.strip()

        if act in TELEMETRY_ACTIONS:
            return False, "TELEMETRY_PING_FORBIDDEN"
        if act in UPDATER_ACTIONS:
            return False, "UNSIGNED_UPDATER_FORBIDDEN"

        if port == LOCALSEND_PORT and (not authenticated or not norm_peer or norm_peer not in self.paired_peers):
            return False, "UNPAIRED_LOCALSEND_AUTOWRITE_FORBIDDEN"

        if act == "localsend_write":
            if not authenticated or not norm_peer or norm_peer not in self.paired_peers:
                return False, "UNPAIRED_LOCALSEND_AUTOWRITE_FORBIDDEN"
            if norm_path not in ALLOWED_LOCAL_PATHS:
                return False, "LOCALSEND_PATH_FORBIDDEN"
            return True, "LOCALSEND_WRITE_ALLOWED"

        if act == "storage_access":
            if not authenticated or not norm_peer or norm_peer not in self.paired_peers:
                return False, "UNPAIRED_STORAGE_ACCESS_DENIED"
            if norm_path in RELAY_PATHS and not self.remote_files_over_relay_allowed:
                return False, "STORAGE_OVER_RELAY_DENIED"
            if norm_path not in ALLOWED_LOCAL_PATHS and norm_path not in RELAY_PATHS:
                return False, "STORAGE_PATH_FORBIDDEN"
            return True, "STORAGE_ACCESS_ALLOWED"

        if act == "handoff":
            if not authenticated:
                return False, "UNAUTHENTICATED_HANDOFF_DENIED"
            if norm_peer and norm_peer not in self.paired_peers:
                return False, "UNPAIRED_HANDOFF_DENIED"
            scheme = handoff_scheme.strip().lower()
            if scheme and scheme not in ALLOWED_HANDOFF_SCHEMES:
                return False, "HANDOFF_SCHEME_BLOCKED"
            if media_timestamp_s is not None:
                if type(media_timestamp_s) not in (int, float):
                    return False, "INVALID_MEDIA_TIMESTAMP"
                try:
                    ts = float(media_timestamp_s)
                except OverflowError:
                    return False, "INVALID_MEDIA_TIMESTAMP"
                if not math.isfinite(ts) or ts < 0.0:
                    return False, "INVALID_MEDIA_TIMESTAMP"
                return True, "HANDOFF_MEDIA_TIMESTAMP_ALLOWED"
            if scheme in ALLOWED_HANDOFF_SCHEMES:
                return True, "HANDOFF_SCHEME_ALLOWED"
            return False, "HANDOFF_SCHEME_BLOCKED"

        if act == "virtual_display":
            if not authenticated or not norm_peer or norm_peer not in self.paired_peers:
                return False, "UNPAIRED_VIRTUAL_DISPLAY_DENIED"
            return True, "VIRTUAL_DISPLAY_ALLOWED"

        return False, "UNKNOWN_CONTINUITY_ACTION_DENIED"


@dataclass(frozen=True)
class HelperLifecycleVerdict:
    ok: bool
    stale_pids_to_reap: tuple[int, ...]
    active_pid: int | None
    loopback_token_verified: bool
    display_id_touch_ok: bool
    usb_keepalive_ok: bool
    violations: tuple[str, ...] = field(default_factory=tuple)


def audit_elevated_helper_lifecycle(
    helper_pids: Sequence[int],
    uid: int,
    bind_host: str,
    provided_token: str,
    expected_token: str,
    usb_window_idle_s: float = 0.0,
    hyperos_major: int = 0,
    target_display_id: int = 0,
    virtual_display_id: int = 0,
) -> HelperLifecycleVerdict:
    """Audit UID-2000 InputServer helper lifecycle (#1675, #1692, #1708)."""
    violations: list[str] = []
    if isinstance(helper_pids, (str, bytes)) or not isinstance(helper_pids, Sequence):
        violations.append("INVALID_HELPER_PID")
        valid_pids: list[int] = []
    else:
        valid_pids = []
        for p in helper_pids:
            if type(p) is not int or p <= 0:
                if "INVALID_HELPER_PID" not in violations:
                    violations.append("INVALID_HELPER_PID")
                continue
            valid_pids.append(p)

    sorted_pids = sorted(set(valid_pids))
    active_pid = sorted_pids[-1] if sorted_pids else None
    stale_pids = tuple(sorted_pids[:-1]) if len(sorted_pids) > 1 else ()
    if stale_pids:
        violations.append("UID2000_HELPER_PROCESS_LEAK_DETECTED")
    if type(uid) is not int or uid not in {0, 2000}:
        violations.append("UNEXPECTED_HELPER_UID")

    token_ok = False
    if (
        isinstance(provided_token, str)
        and isinstance(expected_token, str)
        and bool(provided_token.strip())
        and bool(expected_token.strip())
    ):
        try:
            token_ok = hmac.compare_digest(provided_token.encode("utf-8"), expected_token.encode("utf-8"))
        except UnicodeEncodeError:
            token_ok = False
    if not token_ok:
        violations.append("HELPER_LOOPBACK_HMAC_TOKEN_INVALID")
    if not isinstance(bind_host, str) or bind_host not in LOOPBACK_HOSTS:
        violations.append("HELPER_MUST_BIND_LOOPBACK_ONLY")
        token_ok = False

    if type(usb_window_idle_s) not in (int, float):
        usb_ok = False
        violations.append("INVALID_USB_IDLE_DURATION")
    else:
        try:
            idle_f = float(usb_window_idle_s)
        except OverflowError:
            idle_f = float("nan")
        if not math.isfinite(idle_f) or idle_f < 0.0:
            usb_ok = False
            violations.append("INVALID_USB_IDLE_DURATION")
        else:
            usb_ok = idle_f < 60.0
            if not usb_ok:
                violations.append("USB_APP_WINDOW_DROP_RISK_60S")

    display_ok = True
    if any(type(v) is not int or v < 0 for v in (hyperos_major, target_display_id, virtual_display_id)):
        display_ok = False
        violations.append("HYPEROS4_VIRTUAL_DISPLAY_ID_MISMATCH")
    elif hyperos_major >= 4 and virtual_display_id > 0 and target_display_id != virtual_display_id:
        display_ok = False
        violations.append("HYPEROS4_VIRTUAL_DISPLAY_ID_MISMATCH")

    return HelperLifecycleVerdict(
        ok=len(violations) == 0,
        stale_pids_to_reap=stale_pids,
        active_pid=active_pid,
        loopback_token_verified=token_ok,
        display_id_touch_ok=display_ok,
        usb_keepalive_ok=usb_ok,
        violations=tuple(violations),
    )


@dataclass(frozen=True)
class ClipboardScrubVerdict:
    allow_sync: bool
    persist_in_history: bool
    reason_code: str


def scrub_continuity_clipboard(
    text: str,
    *,
    extra_is_sensitive: bool = False,
    exclude_from_monitor_processing: bool = False,
) -> ClipboardScrubVerdict:
    """Block sensitive password-manager copies and forbid OTP history persistence."""
    if (
        not isinstance(text, str)
        or type(extra_is_sensitive) is not bool
        or type(exclude_from_monitor_processing) is not bool
        or extra_is_sensitive
        or exclude_from_monitor_processing
        or any(0xD800 <= ord(ch) <= 0xDFFF for ch in text)
    ):
        return ClipboardScrubVerdict(
            allow_sync=False,
            persist_in_history=False,
            reason_code="SENSITIVE_CLIPBOARD_SYNC_BLOCKED",
        )
    norm = _INVISIBLE_CPS_RE.sub("", unicodedata.normalize("NFKC", text))
    norm = "".join(ch for ch in norm if unicodedata.category(ch) != "Cf")
    norm = _UNICODE_DASH_RE.sub("-", norm)
    norm = re.sub(r"\s+", " ", norm).strip()
    candidate = _OTP_LABEL_PREFIX_RE.sub("", norm).strip()
    compact_digits = re.sub(r"[ -]", "", candidate)
    if _OTP_CHARS_RE.fullmatch(candidate) and OTP_CODE_RE.fullmatch(compact_digits):
        return ClipboardScrubVerdict(
            allow_sync=False,
            persist_in_history=False,
            reason_code="OTP_HISTORY_PERSISTENCE_FORBIDDEN",
        )
    return ClipboardScrubVerdict(
        allow_sync=True,
        persist_in_history=True,
        reason_code="CLIPBOARD_OK",
    )


@dataclass(frozen=True)
class KeystorePostureVerdict:
    ok: bool
    effective_backend: str
    violations: tuple[str, ...] = field(default_factory=tuple)
    remedy: str = ""


def audit_identity_keystore_posture(
    platform: str,
    *,
    linux_key_sealed: bool = True,
    linux_file_mode_octal: str = "0600",
    strongbox_error_code: int | None = None,
    desktop_key_sealed: bool = True,
) -> KeystorePostureVerdict:
    """Audit OS-keyring sealing and StrongBox KeyMint -30 (#1734) software fallback."""
    if not isinstance(platform, str):
        return KeystorePostureVerdict(
            ok=False,
            effective_backend="unsupported_platform",
            violations=("UNSUPPORTED_KEYSTORE_PLATFORM",),
            remedy="Specify platform as 'linux', 'android', 'windows', or 'macos'.",
        )
    plat = platform.strip().lower()
    if plat == "linux":
        if linux_key_sealed is not True:
            return KeystorePostureVerdict(
                ok=False,
                effective_backend="blocked_plaintext_file",
                violations=("UNSEALED_LINUX_IDENTITY_KEY_FORBIDDEN",),
                remedy="Seal identity key in OS Secret Service/keyring instead of a plaintext file.",
            )
        mode_s = linux_file_mode_octal.strip() if isinstance(linux_file_mode_octal, str) else ""
        mode_val = int(mode_s, 8) if _OCTAL_MODE_RE.fullmatch(mode_s) else -1
        if mode_val < 0 or (mode_val & 0o077) != 0 or (mode_val & 0o400) == 0 or (mode_val & 0o111) != 0:
            return KeystorePostureVerdict(
                ok=False,
                effective_backend="blocked_insecure_mode",
                violations=("INSECURE_LINUX_KEY_FILE_MODE",),
                remedy="Restrict identity key store permissions to owner-only non-executable (0600).",
            )
        return KeystorePostureVerdict(ok=True, effective_backend="os_keyring")

    if plat == "android":
        if strongbox_error_code is not None and type(strongbox_error_code) is not int:
            return KeystorePostureVerdict(
                ok=False,
                effective_backend="android_keystore_error",
                violations=("STRONGBOX_KEYSTORE_ERROR",),
                remedy="strongbox_error_code must be an integer KeyMint error code.",
            )
        if strongbox_error_code == -30:
            return KeystorePostureVerdict(
                ok=True,
                effective_backend="android_keystore_software_fallback",
                violations=(),
                remedy=(
                    "StrongBox returned KeyMint -30 (#1734); falling back cleanly to "
                    "software-backed AndroidKeyStore."
                ),
            )
        if strongbox_error_code is not None and strongbox_error_code != 0:
            return KeystorePostureVerdict(
                ok=False,
                effective_backend="android_keystore_error",
                violations=("STRONGBOX_KEYSTORE_ERROR",),
                remedy=f"Unexpected StrongBox KeyMint error {strongbox_error_code}; abort pairing.",
            )
        return KeystorePostureVerdict(ok=True, effective_backend="android_keystore_strongbox")

    if plat in {"windows", "macos", "darwin"}:
        if desktop_key_sealed is not True:
            return KeystorePostureVerdict(
                ok=False,
                effective_backend="blocked_plaintext_file",
                violations=("UNSEALED_DESKTOP_IDENTITY_KEY_FORBIDDEN",),
                remedy=f"Seal identity key in {plat} OS keyring before pairing.",
            )
        return KeystorePostureVerdict(ok=True, effective_backend="os_keyring")

    return KeystorePostureVerdict(
        ok=False,
        effective_backend="unsupported_platform",
        violations=("UNSUPPORTED_KEYSTORE_PLATFORM",),
        remedy=f"Unsupported keystore platform {plat!r}.",
    )


def _norm_signal_tokens(raw: object, *, normalize_hyphens: bool = False) -> set[str]:
    items = raw if isinstance(raw, Sequence) and not isinstance(raw, (str, bytes)) else (raw,)
    out: set[str] = set()
    for item in items:
        if not isinstance(item, str):
            continue
        for part in _FW_SPLIT_RE.split(item):
            tok = part.strip().lower()
            if normalize_hyphens:
                tok = tok.replace("-", "_")
            if tok:
                out.add(tok)
    return out


def diagnose_connection_blockers(signals: Mapping[str, object]) -> dict[str, list[dict[str, str]]]:
    """Classify continuity network, OS, and Play Protect EFP blockers with remedies."""
    if not isinstance(signals, Mapping):
        raise ValueError("signals must be a mapping")
    blockers: list[dict[str, str]] = []

    fw_profiles = _norm_signal_tokens(signals.get("windows_firewall_profile", ""))
    if "public" in fw_profiles:
        blockers.append(
            {
                "code": "WINDOWS_PUBLIC_FIREWALL_BLOCK",
                "remedy": (
                    f"Switch profile to Private or allow inbound UDP {UDP_DISCOVERY_PORT} "
                    f"and mDNS UDP {MDNS_PORT}."
                ),
            }
        )
    if signals.get("udp_addr_in_use_10048") is True:
        blockers.append(
            {
                "code": "UDP_REBIND_ADDR_IN_USE_10048",
                "remedy": f"Release stale listener socket on UDP {UDP_DISCOVERY_PORT} and retry bind (#1715).",
            }
        )
    if signals.get("ap_isolation_detected") is True:
        blockers.append(
            {
                "code": "WIFI_AP_ISOLATION_ACTIVE",
                "remedy": "Disable client/AP isolation on router or switch to USB / Tailscale direct.",
            }
        )
    ts_states = _norm_signal_tokens(signals.get("tailscale_state", ""), normalize_hyphens=True)
    if ts_states & {"derp", "derp_only", "stopped", "offline", "relay"}:
        blockers.append(
            {
                "code": "TAILSCALE_NOT_DIRECT",
                "remedy": "Verify Tailscale direct peer path or UDP hole-punching before streaming.",
            }
        )
    if signals.get("android_restricted_settings") is True:
        blockers.append(
            {
                "code": "ANDROID_13_RESTRICTED_SETTINGS",
                "remedy": "App Info -> More -> Allow restricted settings, then enable accessibility.",
            }
        )
    if signals.get("oem_battery_killer_active") is True:
        blockers.append(
            {
                "code": "OEM_BATTERY_KILLER_ACTIVE",
                "remedy": "Set battery mode to Unrestricted and lock app in OEM recents manager.",
            }
        )
    if signals.get("play_protect_efp_blocked") is True:
        blockers.append(
            {
                "code": "PLAY_PROTECT_EFP_SIDELOAD_BLOCK",
                "remedy": (
                    "Play Protect Enhanced Fraud Protection (185-market sideload block) detected; "
                    "use SHA-256 verified USB `adb install -r`."
                ),
            }
        )

    return {"blockers": blockers}
