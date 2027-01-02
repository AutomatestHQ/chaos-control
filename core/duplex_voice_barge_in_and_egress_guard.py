# SPDX-License-Identifier: MIT
"""Full-Duplex 16k/24k PCM16LE Barge-In, Client-AEC & Biometric Egress Guard (QA4-CTL-E1).

Preserves APP_VERSION = "4.0.3", APP_VERSION_CODE = 38, and MAX_APPROVALS = 1.
Enforces:
  1. Asymmetric PCM16LE framing required by live duplex sessions:
     16 kHz mono uplink (640 B / 20 ms, 3,200 B / 100 ms) vs 24 kHz mono
     downlink (960 B / 20 ms), preventing pitch-shift & recognition drift.
  2. Mandatory client-side AEC & noise suppression check before duplex open,
     SRR-gated single-frame (<= 20 ms) TTS barge-in cancellation (suppressing
     background chatter false triggers), event_id subtitle deduplication across
     dual WebRTC/AOQ + control-WS channels, and 0 ms instant halt on
     USER_STOPPED_GUIDE / USER_TAKEOVER_EPOCH_REVOKED.
  3. Canonical neutral device alias enforcement ("phone"/"mobile" &
     "desktop"/"workstation"; retired aliases blocked), loopback-only local
     daemon transport, deprecated /api-ws/v1/realtime block, and biometric
     voiceprint zero-egress lock.
"""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field
import re
from typing import Sequence

from core._ctl3_hardening import (
    MAX_DECODE_CHARS,
    decode_fixed_point,
    has_cf_or_control_char,
    has_raw_traversal_segment,
    normalize_posix_path_no_traversal,
    strict_bool,
    strict_float,
    strict_int,
    strip_cf_and_bidi,
)
from core.version import APP_VERSION, APP_VERSION_CODE

MAX_APPROVALS: int = 1

UPLINK_SAMPLE_RATE_HZ: int = 16000
DOWNLINK_SAMPLE_RATE_HZ: int = 24000
FRAME_DURATION_MS: int = 20
UPLINK_20MS_BYTES: int = 640
UPLINK_100MS_BYTES: int = 3200
DOWNLINK_20MS_BYTES: int = 960

ALLOWED_SLOTS: dict[str, str] = {
    "phone": "mobile",
    "mobile": "mobile",
    "desktop": "desktop",
    "workstation": "desktop",
}
FORBIDDEN_ALIASES: frozenset[str] = frozenset(
    {"legacy-phone", "legacy-desktop", "retired-handheld"}
)
LOOPBACK_BINDS: frozenset[str] = frozenset({"127.0.0.1", "::1", "localhost"})
ABORT_EPOCHS: frozenset[str] = frozenset(
    {"USER_STOPPED_GUIDE", "USER_TAKEOVER_EPOCH_REVOKED"}
)
LOCKED_BIOMETRIC_VOICE_FILES: frozenset[str] = frozenset({"ref_t3_c011.wav"})
_BIOMETRIC_VOICE_REF_RE = re.compile(
    r"(?i)^(?:ref_t\d+_c\d+|voice_ref_[a-z0-9_-]+|biometric_voice_[a-z0-9_-]+)\.(?:wav|flac|ogg|mp3|pcm)$"
)
_DEPRECATED_REALTIME_SEGMENT = "/api-ws/v1/realtime"
_CANONICAL_LIVE_WS_PATH = "/api-ws/v1/live"
_MAX_DEDUP_SEEN = 100_000


def _clean_identifier(raw: object, *, max_len: int = 256) -> tuple[str, bool]:
    if not isinstance(raw, str) or len(raw) > max_len:
        return "", False
    if has_cf_or_control_char(raw):
        return "", False
    cleaned = raw.strip()
    return cleaned, bool(cleaned)


def _normalize_ws_path(remote_ws_path: object) -> tuple[str | None, str | None]:
    if not isinstance(remote_ws_path, str) or not remote_ws_path or len(remote_ws_path) > MAX_DECODE_CHARS:
        return None, "invalid_remote_ws_path"
    if (
        has_cf_or_control_char(remote_ws_path)
        or any(ch.isspace() for ch in remote_ws_path)
        or "%00" in remote_ws_path.lower()
    ):
        return None, "invalid_remote_ws_path"
    if has_raw_traversal_segment(remote_ws_path):
        return None, "remote_ws_path_traversal_forbidden"
    try:
        decoded = decode_fixed_point(remote_ws_path)
        if decode_fixed_point(decoded, max_rounds=1) != decoded:
            return None, "invalid_remote_ws_path"
    except ValueError:
        return None, "invalid_remote_ws_path"
    if has_cf_or_control_char(decoded) or any(ch.isspace() for ch in decoded):
        return None, "invalid_remote_ws_path"
    path_only = decoded.split("?", 1)[0].split("#", 1)[0]
    norm = normalize_posix_path_no_traversal(path_only)
    if norm is None or not norm.startswith("/"):
        return None, "invalid_remote_ws_path"
    return norm.lower(), None


def _is_locked_biometric_voice_ref(uploaded_voice_ref: object) -> tuple[bool, str]:
    if not isinstance(uploaded_voice_ref, str) or len(uploaded_voice_ref) > MAX_DECODE_CHARS:
        return True, "invalid_voice_ref"
    if (
        has_cf_or_control_char(uploaded_voice_ref)
        or has_raw_traversal_segment(uploaded_voice_ref)
        or "%00" in uploaded_voice_ref.lower()
    ):
        return True, "unsafe_voice_ref_path"
    try:
        decoded = decode_fixed_point(uploaded_voice_ref)
        if decode_fixed_point(decoded, max_rounds=1) != decoded:
            return True, "invalid_voice_ref"
    except ValueError:
        return True, "invalid_voice_ref"
    if has_cf_or_control_char(decoded) or has_raw_traversal_segment(decoded):
        return True, "unsafe_voice_ref_path"
    path_part = decoded.split("?", 1)[0].split("#", 1)[0]
    raw_base = path_part.replace("\\", "/").split("/")[-1].strip().lower()
    if ":" in raw_base:
        return True, "unsafe_voice_ref_ads"
    base = raw_base.rstrip(". ")
    if not base:
        return True, "invalid_voice_ref"
    if base in LOCKED_BIOMETRIC_VOICE_FILES or _BIOMETRIC_VOICE_REF_RE.fullmatch(base):
        return True, base
    return False, base


def validate_duplex_transport_and_pcm_contract(
    *,
    device_alias: str,
    local_bind_host: str,
    has_bearer_or_spki: bool,
    client_aec_enabled: bool,
    client_ns_enabled: bool,
    uplink_rate_hz: int,
    uplink_frame_bytes: int,
    downlink_rate_hz: int,
    downlink_frame_bytes: int,
    remote_ws_path: str = _CANONICAL_LIVE_WS_PATH,
    uploaded_voice_ref: str | None = None,
    approvals_requested: int = 0,
) -> dict[str, object]:
    """Validate duplex audio session against ChaosControl v4.x & asymmetric PCM rules."""
    strict_bool(has_bearer_or_spki, name="has_bearer_or_spki")
    strict_bool(client_aec_enabled, name="client_aec_enabled")
    strict_bool(client_ns_enabled, name="client_ns_enabled")
    strict_int(uplink_rate_hz, name="uplink_rate_hz", min_value=1)
    strict_int(uplink_frame_bytes, name="uplink_frame_bytes", min_value=1)
    strict_int(downlink_rate_hz, name="downlink_rate_hz", min_value=1)
    strict_int(downlink_frame_bytes, name="downlink_frame_bytes", min_value=1)
    strict_int(approvals_requested, name="approvals_requested")

    violations: list[str] = []

    alias_raw, alias_ok = _clean_identifier(device_alias)
    alias = alias_raw.lower()
    if not alias_ok:
        violations.append("invalid_device_alias")
    elif alias in FORBIDDEN_ALIASES:
        violations.append(f"forbidden_legacy_device_alias:{alias}")
    elif alias not in ALLOWED_SLOTS:
        violations.append(f"unknown_device_alias:{alias}")

    if approvals_requested < 0 or approvals_requested > MAX_APPROVALS:
        violations.append(f"approval_budget_exceeded:{approvals_requested}>{MAX_APPROVALS}")

    bind_raw, bind_ok = _clean_identifier(local_bind_host)
    bind_norm = bind_raw.lower()
    if bind_norm.startswith("[") and bind_norm.endswith("]"):
        bind_norm = bind_norm[1:-1]
    if not bind_ok or bind_norm not in LOOPBACK_BINDS:
        violations.append(f"non_loopback_bind_forbidden:{local_bind_host}")

    if not has_bearer_or_spki:
        violations.append("missing_loopback_bearer_or_spki_pin")
    if not client_aec_enabled or not client_ns_enabled:
        violations.append("client_side_aec_and_ns_required_for_duplex")
    if uplink_rate_hz != UPLINK_SAMPLE_RATE_HZ or uplink_frame_bytes not in (
        UPLINK_20MS_BYTES,
        UPLINK_100MS_BYTES,
    ):
        violations.append(f"invalid_uplink_pcm16le:{uplink_rate_hz}Hz/{uplink_frame_bytes}B")
    if downlink_rate_hz != DOWNLINK_SAMPLE_RATE_HZ or downlink_frame_bytes != DOWNLINK_20MS_BYTES:
        violations.append(f"invalid_downlink_pcm16le:{downlink_rate_hz}Hz/{downlink_frame_bytes}B")

    norm_ws_path, ws_err = _normalize_ws_path(remote_ws_path)
    if ws_err is not None or norm_ws_path is None:
        violations.append(ws_err or "invalid_remote_ws_path")
    elif _DEPRECATED_REALTIME_SEGMENT in norm_ws_path:
        violations.append("deprecated_realtime_endpoint_forbidden_use_v1_live")
    elif norm_ws_path != _CANONICAL_LIVE_WS_PATH and not norm_ws_path.startswith(
        f"{_CANONICAL_LIVE_WS_PATH}/"
    ):
        violations.append(f"unsupported_duplex_ws_path:{norm_ws_path}")

    if uploaded_voice_ref is not None:
        if uploaded_voice_ref == "":
            violations.append("biometric_voice_ref_cloud_egress_forbidden:empty_ref")
        else:
            locked, label = _is_locked_biometric_voice_ref(uploaded_voice_ref)
            if locked:
                violations.append(f"biometric_voice_ref_cloud_egress_forbidden:{label}")

    return {
        "ok": len(violations) == 0,
        "app_version": APP_VERSION,
        "version_code": APP_VERSION_CODE,
        "max_approvals": MAX_APPROVALS,
        "slot": ALLOWED_SLOTS.get(alias) if alias_ok else None,
        "violations": violations,
    }


def evaluate_single_frame_barge_in(
    *,
    speech_energy_dbfs: float,
    direct_to_background_srr_db: float,
    tts_playing: bool,
    control_state: str = "ACTIVE",
) -> dict[str, object]:
    """Cancel TTS within <= 1 frame (20 ms) on foreground speech while rejecting background chatter."""
    energy = strict_float(speech_energy_dbfs, name="speech_energy_dbfs", min_value=-144.0, max_value=24.0)
    srr = strict_float(direct_to_background_srr_db, name="direct_to_background_srr_db", min_value=-60.0, max_value=120.0)
    playing = strict_bool(tts_playing, name="tts_playing")
    state_clean, state_ok = _clean_identifier(control_state, max_len=64)
    if not state_ok:
        raise ValueError("control_state must be a non-empty clean string")

    if state_clean in ABORT_EPOCHS:
        return {
            "cancel_tts": True,
            "halted_epoch": True,
            "cancel_latency_ms": 0,
            "reason": state_clean,
        }
    is_foreground_user_speech = energy >= -34.0 and srr >= 6.0
    if playing and is_foreground_user_speech:
        return {
            "cancel_tts": True,
            "halted_epoch": False,
            "cancel_latency_ms": FRAME_DURATION_MS,
            "reason": "FOREGROUND_BARGE_IN_ONSET",
        }
    return {
        "cancel_tts": False,
        "halted_epoch": False,
        "cancel_latency_ms": None,
        "reason": "BACKGROUND_CHATTER_IGNORED" if energy >= -34.0 else "SILENCE",
    }


@dataclass
class DualChannelSubtitleDeduplicator:
    """Deduplicate identical event_id subtitles arriving on both WebRTC/AOQ and control WS."""

    max_seen: int = 256
    _order: deque[str] = field(default_factory=deque)
    _seen: set[str] = field(default_factory=set)

    def __post_init__(self) -> None:
        self.max_seen = strict_int(
            self.max_seen, name="max_seen", min_value=1, max_value=_MAX_DEDUP_SEEN
        )

    def accept(self, event_id: str) -> bool:
        if not isinstance(event_id, str) or len(event_id) > 256 or has_cf_or_control_char(event_id):
            return False
        cleaned_raw, _, _ = strip_cf_and_bidi(event_id)
        clean = cleaned_raw.strip()
        if not clean or clean in self._seen:
            return False
        if len(self._order) >= self.max_seen:
            oldest = self._order.popleft()
            self._seen.discard(oldest)
        self._order.append(clean)
        self._seen.add(clean)
        return True

    def filter_events(self, events: Sequence[tuple[str, str]]) -> list[tuple[str, str]]:
        if isinstance(events, (str, bytes)) or not isinstance(events, Sequence):
            raise ValueError("events must be a sequence of (event_id, text) tuples")
        return [(eid, txt) for eid, txt in events if self.accept(eid)]
