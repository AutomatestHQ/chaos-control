"""On-device TinyASR dictation, VAD speech-only LID gate, PII scrubber, and lease guard."""

from __future__ import annotations

import math
import re
from collections import Counter
from typing import Any

from core.linear_jwt_scrubber import scrub_jwts_linear
from core.version import APP_VERSION as TARGET_APP_VERSION
from core.version import APP_VERSION_CODE as TARGET_APP_VERSION_CODE

MAX_APPROVALS = 1
MID_RUN_APPROVALS_ALLOWED = 0
POST_RUN_APPROVALS_ALLOWED = 0

DEFAULT_EXCLUDED_PACKAGES: tuple[str, ...] = (
    "com.google.android.apps.authenticator2",
    "com.bitwarden.mobile",
    "com.onepassword.android",
    "com.android.settings",
)

VAD_SPEECH_PROB_THRESHOLD = 0.55
LITERT_GPU_MIN_RAM_MIB = 512
LITERT_GPU_MAX_TEMP_C = 42.0
CPU_INT4_MIN_RAM_MIB = 160
CPU_INT4_RAM_BUDGET_MIB = 120

_BCP47_RE = re.compile(r"^[a-z]{2,3}(?:-[a-z0-9]{2,8}){0,6}$")
_MAX_BCP47_LEN = 35
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_TOKEN_RE = re.compile(
    r"(?:"
    r"\b(?:Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{8,}"
    r"|\b(?:sk-[A-Za-z0-9_\-]{8,}|ghp_[A-Za-z0-9]{10,}|gho_[A-Za-z0-9]{10,}|ghu_[A-Za-z0-9]{10,}"
    r"|ghs_[A-Za-z0-9]{10,}|github_pat_[A-Za-z0-9_]{10,}|(?:AKIA|ASIA)[0-9A-Z]{16}"
    r"|AIza[0-9A-Za-z_\-]{20,}|xox[baprs]-[0-9A-Za-z\-]{10,}|GOCSPX-[0-9A-Za-z_\-]{10,}|ya29\.[0-9A-Za-z._\-]{10,})"
    r")",
    re.IGNORECASE,
)
_DIGIT_SEQ_RE = re.compile(
    r"(?<!\d)(?:\+?\(?\d[\d\s.\-()]{4,}\d|\d{6,})(?!\d)"
)


def _is_excluded_package(foreground_package: str, excluded_packages: Any) -> bool:
    if not isinstance(foreground_package, str) or "\x00" in foreground_package:
        return True
    if not isinstance(excluded_packages, (list, tuple, set, frozenset)):
        return True
    pkg = foreground_package.strip().lower()
    if not pkg:
        return True
    effective_excluded: set[str] = {p.strip().lower() for p in DEFAULT_EXCLUDED_PACKAGES}
    for excluded in excluded_packages:
        if not isinstance(excluded, str) or "\x00" in excluded:
            # Fail closed on malformed/non-str exclusion entries (#443/#407).
            return True
        clean_ex = excluded.strip().lower()
        if clean_ex:
            effective_excluded.add(clean_ex)
    for ex in effective_excluded:
        if ex and (pkg == ex or pkg.startswith((ex + ".", ex + ":", ex + "/"))):
            return True
    return False


def _is_finite_real(value: Any) -> bool:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return False
    try:
        return math.isfinite(float(value))
    except (TypeError, ValueError, OverflowError):
        return False


def _finite_unit_prob(value: Any) -> float | None:
    if isinstance(value, bool):
        return None
    try:
        parsed = float(value)
    except (TypeError, ValueError, OverflowError):
        return None
    if not math.isfinite(parsed) or parsed < 0.0 or parsed > 1.0:
        return None
    return parsed


def evaluate_vad_speech_only_lid_gate(
    vad_frames: list[dict],
    foreground_package: str,
    excluded_packages: tuple[str, ...] = DEFAULT_EXCLUDED_PACKAGES,
) -> dict:
    """Block excluded packages and compute dominant tinylid tag from speech frames only."""
    frames = list(vad_frames) if isinstance(vad_frames, (list, tuple)) else []
    if _is_excluded_package(foreground_package, excluded_packages):
        return {
            "allowed": False,
            "reason": "EXCLUDED_PACKAGE_VOICE_CAPTURE_BLOCKED",
            "foreground_package": foreground_package,
            "total_frames": len(frames),
            "speech_frame_count": 0,
            "dropped_frame_count": len(frames),
            "dominant_lang": None,
            "lang_counts": {},
            "outbound_cloud_egress": False,
        }

    speech_frames = []
    for frame in frames:
        if not isinstance(frame, dict):
            continue
        prob = _finite_unit_prob(frame.get("speech_prob", 0.0))
        if prob is not None and prob >= VAD_SPEECH_PROB_THRESHOLD:
            speech_frames.append(frame)
    dropped = len(frames) - len(speech_frames)

    counts: Counter[str] = Counter()
    for frame in speech_frames:
        lang = frame.get("tinylid") or frame.get("lang")
        if isinstance(lang, str):
            norm_lang = lang.strip().lower()
            if len(norm_lang) <= _MAX_BCP47_LEN and _BCP47_RE.fullmatch(norm_lang):
                counts[norm_lang] += 1

    if not speech_frames or not counts:
        return {
            "allowed": False,
            "reason": "NO_SPEECH_FRAMES_FOR_LID",
            "foreground_package": foreground_package,
            "total_frames": len(frames),
            "speech_frame_count": len(speech_frames),
            "dropped_frame_count": dropped,
            "dominant_lang": None,
            "lang_counts": dict(counts),
            "outbound_cloud_egress": False,
        }

    dominant_lang = sorted(counts.items(), key=lambda item: (-item[1], item[0]))[0][0]
    return {
        "allowed": True,
        "reason": "SPEECH_ONLY_LID_READY",
        "foreground_package": foreground_package,
        "total_frames": len(frames),
        "speech_frame_count": len(speech_frames),
        "dropped_frame_count": dropped,
        "dominant_lang": dominant_lang,
        "lang_counts": dict(counts),
        "outbound_cloud_egress": False,
    }


def _replace_long_digits(match: re.Match[str]) -> str:
    text = match.group(0)
    digit_count = sum(1 for ch in text if ch.isdigit())
    if digit_count >= 6:
        return "[REDACTED_DIGITS]"
    return text


def scrub_spoken_pii_for_observation(transcript: str) -> str:
    """Redact JWTs, emails, secret tokens, and digit sequences >= 6 digits for 0600 observations."""
    if not isinstance(transcript, str):
        raise TypeError("transcript must be a string")
    cleaned = scrub_jwts_linear(transcript)
    cleaned = _EMAIL_RE.sub("[REDACTED_EMAIL]", cleaned)
    cleaned = _TOKEN_RE.sub("[REDACTED_TOKEN]", cleaned)
    cleaned = _DIGIT_SEQ_RE.sub(_replace_long_digits, cleaned)
    return cleaned


def guard_voice_intent_mutation_lease(
    transcript: str,
    eou_prob: float,
    mutability: str,
    has_campaign_lease: bool,
    approvals_consumed: int,
    generation_epoch: int,
    active_takeover_epoch: int,
) -> dict:
    """Enforce Stop Guide epoch safety, EOU gate, MAX_APPROVALS, and verified-lease pre-check.

    Note: `has_campaign_lease` MUST come from a verified ECDSA P-256 `CampaignApprovalLease`
    check (`core.lease_verifier`) in the caller; this guard enforces policy invariants fail-closed.
    """
    base: dict[str, Any] = {
        "app_version": TARGET_APP_VERSION,
        "app_version_code": TARGET_APP_VERSION_CODE,
        "transcript_scrubbed": "",
        "generation_epoch": generation_epoch,
        "active_takeover_epoch": active_takeover_epoch,
        "approvals_consumed": approvals_consumed,
        "max_approvals": MAX_APPROVALS,
        "mid_run_approvals_allowed": MID_RUN_APPROVALS_ALLOWED,
        "post_run_approvals_allowed": POST_RUN_APPROVALS_ALLOWED,
        "outbound_cloud_egress": False,
    }

    if (
        isinstance(generation_epoch, bool)
        or isinstance(active_takeover_epoch, bool)
        or not isinstance(generation_epoch, int)
        or not isinstance(active_takeover_epoch, int)
        or generation_epoch <= 0
        or active_takeover_epoch <= 0
        or generation_epoch != active_takeover_epoch
    ):
        return {
            **base,
            "allowed": False,
            "status_code": 409,
            "reason": "USER_TAKEOVER_EPOCH_REVOKED",
            "action": None,
        }

    scrubbed = scrub_spoken_pii_for_observation(transcript)
    base["transcript_scrubbed"] = scrubbed

    valid_eou = _finite_unit_prob(eou_prob)
    if valid_eou is None or valid_eou <= 0.5:
        return {
            **base,
            "allowed": False,
            "status_code": 202,
            "reason": "OPEN_UTTERANCE_HOLD_NO_DISPATCH",
            "action": None,
        }

    if (
        isinstance(approvals_consumed, bool)
        or not isinstance(approvals_consumed, int)
        or approvals_consumed < 0
        or approvals_consumed > MAX_APPROVALS
    ):
        return {
            **base,
            "allowed": False,
            "status_code": 409,
            "reason": "409 APPROVAL_BUDGET_EXCEEDED",
            "action": None,
        }

    norm_mutability = mutability.strip().upper() if isinstance(mutability, str) else ""
    if norm_mutability == "READ_ONLY":
        return {
            **base,
            "allowed": True,
            "status_code": 200,
            "phase": "INVESTIGATE",
            "reason": "READ_ONLY_INVESTIGATE_ALLOWED",
            "action": "investigate.read_only",
            "approvals_required": 0,
        }

    if norm_mutability != "MUTATING":
        return {
            **base,
            "allowed": False,
            "status_code": 403,
            "reason": "403 INVALID_MUTABILITY_FORBIDDEN",
            "action": None,
        }

    if has_campaign_lease is not True:
        return {
            **base,
            "allowed": False,
            "status_code": 403,
            "reason": "403 UNLEASED_MUTATION_FORBIDDEN",
            "action": None,
        }

    return {
        **base,
        "allowed": True,
        "status_code": 200,
        "phase": "EXECUTE",
        "reason": "LEASED_VOICE_MUTATION_AUTHORIZED",
        "action": "ui.replace_text",
        "receipt_type": "atomic_leased_batch",
    }


def select_mobile_litert_or_rust_pack(
    ram_free_mib: int,
    battery_temp_c: float,
    gpu_delegate_available: bool,
) -> dict:
    """Select LiteRT 2.5.0 FP16 GPU, 4-thread INT4 CPU/.tzf.gz, or backpressure."""
    valid_ram = _is_finite_real(ram_free_mib)
    valid_temp = _is_finite_real(battery_temp_c)
    if (
        gpu_delegate_available is True
        and valid_ram
        and valid_temp
        and ram_free_mib >= LITERT_GPU_MIN_RAM_MIB
        and battery_temp_c < LITERT_GPU_MAX_TEMP_C
    ):
        return {
            "allowed": True,
            "runtime": "litert_2_5_0_gpu",
            "artifact": "encoder_fp16.tflite",
            "delegate": "gpu",
            "threads": 1,
            "ram_budget_mib": 256,
            "reason": "LITERT_FP16_GPU_SELECTED",
            "outbound_cloud_egress": False,
        }

    if valid_ram and ram_free_mib >= CPU_INT4_MIN_RAM_MIB:
        return {
            "allowed": True,
            "runtime": "cpu_int4_fallback",
            "artifact": "encoder_int4.tflite / .tzf.gz",
            "delegate": "cpu_4_thread",
            "threads": 4,
            "ram_budget_mib": CPU_INT4_RAM_BUDGET_MIB,
            "reason": "INT4_CPU_TZF_FALLBACK_SELECTED",
            "outbound_cloud_egress": False,
        }

    return {
        "allowed": False,
        "runtime": None,
        "artifact": None,
        "delegate": None,
        "threads": 0,
        "ram_budget_mib": 0,
        "reason": "LOW_MEMORY_ASR_BACKPRESSURE",
        "outbound_cloud_egress": False,
    }
