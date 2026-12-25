"""Deterministic Guide-HUD earcon sync, duplex-voice ducking & zero-leak contract.

Pure Python stdlib (zero network imports). Aligned with ``ce-sfx-manifest/v1``.
Preserves ``MAX_APPROVALS = 1`` (ADR-003/ADR-005) and hard background audio mute.
"""
from __future__ import annotations

import math
import re
from dataclasses import dataclass
from typing import Mapping, Optional, Sequence, Tuple

MAX_PEAK_DBTP: float = -3.0
MIN_UNDER_VO_DB: float = -8.0
MAX_UNDER_VO_DB: float = -1.0
DEFAULT_ECHO_REFRACTORY_MS: int = 120
VALID_MEETS: frozenset[str] = frozenset({"instant", "action-start", "move-peak", "arrival", "release"})
VALID_SURFACES: frozenset[str] = frozenset({"background", "guide", "foreground"})
ALLOWED_LICENSES: frozenset[str] = frozenset({"CC0-1.0"})
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


@dataclass(frozen=True)
class EarconEnvelope:
    audible_start_s: float
    onset_s: float
    peak_s: float
    body_end_s: float
    audible_end_s: float

    def __post_init__(self) -> None:
        pts = (self.audible_start_s, self.onset_s, self.peak_s, self.body_end_s, self.audible_end_s)
        if not all(math.isfinite(p) and p >= 0.0 for p in pts):
            raise ValueError("Envelope timestamps must be finite and >= 0.0")
        if not (self.audible_start_s <= self.onset_s <= self.peak_s <= self.body_end_s <= self.audible_end_s):
            raise ValueError("Envelope must satisfy audible_start <= onset <= peak <= body_end <= audible_end")


@dataclass(frozen=True)
class EarconManifestEntry:
    stem_id: str
    sha256: str
    spdx_license: str
    sync_at_s: float
    meets: str
    true_peak_dbtp: float
    under_voiceover_db: float
    envelope: EarconEnvelope
    echo_refractory_ms: int = DEFAULT_ECHO_REFRACTORY_MS

    def __post_init__(self) -> None:
        if not self.stem_id or not self.stem_id.strip():
            raise ValueError("stem_id must be non-empty")
        if not _SHA256_RE.match(self.sha256):
            raise ValueError(f"Invalid lowercase 64-hex sha256: {self.sha256!r}")
        if self.spdx_license not in ALLOWED_LICENSES:
            raise ValueError(f"Disallowed SPDX license {self.spdx_license!r}; require CC0-1.0")
        if self.meets not in VALID_MEETS:
            raise ValueError(f"Unsupported sync.meets mode: {self.meets!r}")
        if not math.isfinite(self.sync_at_s) or self.sync_at_s < 0.0:
            raise ValueError("sync_at_s must be finite and >= 0.0")
        if not math.isfinite(self.true_peak_dbtp) or self.true_peak_dbtp > MAX_PEAK_DBTP:
            raise ValueError(f"true_peak_dbtp {self.true_peak_dbtp} exceeds {MAX_PEAK_DBTP} dBTP ceiling")
        if not (MIN_UNDER_VO_DB <= self.under_voiceover_db <= MAX_UNDER_VO_DB):
            raise ValueError(f"under_voiceover_db {self.under_voiceover_db} outside [{MIN_UNDER_VO_DB}, {MAX_UNDER_VO_DB}]")
        if self.echo_refractory_ms < 0:
            raise ValueError("echo_refractory_ms must be >= 0")


@dataclass(frozen=True)
class ScheduledEarcon:
    stem_id: str
    execution_surface: str
    audible_allowed: bool
    start_ms: int
    gain_db: float
    ducked_for_speech: bool
    echo_guard_until_ms: Optional[int]
    reason: str


def schedule_earcon(
    entry: EarconManifestEntry,
    *,
    visual_event_ms: int,
    execution_surface: str,
    allowlist_sha256: Mapping[str, str],
    playback_rate: float = 1.0,
    first_transient_offset_ms: int = 0,
    speech_spans_ms: Sequence[Tuple[int, int]] = (),
    base_gain_db: float = 0.0,
) -> ScheduledEarcon:
    """Resolve deterministic earcon scheduling, ducking, and background hard mute."""
    if execution_surface not in VALID_SURFACES:
        raise ValueError(f"Unknown execution_surface: {execution_surface!r}")
    if not math.isfinite(playback_rate) or playback_rate <= 0.0:
        raise ValueError("playback_rate must be finite and > 0.0")
    if not math.isfinite(base_gain_db) or base_gain_db > 0.0:
        raise ValueError("base_gain_db must be finite and <= 0.0")

    expected_sha = allowlist_sha256.get(entry.stem_id)
    if expected_sha is None or expected_sha != entry.sha256:
        raise PermissionError(f"Stem {entry.stem_id!r} failed CC0-1.0 SHA-256 allowlist check")

    # Universal rate-compensated placement formula
    start_ms = visual_event_ms - round((entry.sync_at_s / playback_rate) * 1000.0) + first_transient_offset_ms

    # Hard Background Audio Mute Law: zero Display-0 speaker leakage on background VirtualDisplay/tasks
    if execution_surface == "background":
        return ScheduledEarcon(
            stem_id=entry.stem_id,
            execution_surface=execution_surface,
            audible_allowed=False,
            start_ms=start_ms,
            gain_db=-math.inf,
            ducked_for_speech=False,
            echo_guard_until_ms=None,
            reason="BACKGROUND_HARD_MUTE",
        )

    # Check overlap between scaled [onset, body_end] and any active duplex TTS/VAD speech span
    active_start_ms = start_ms + round((entry.envelope.onset_s / playback_rate) * 1000.0)
    active_end_ms = start_ms + round((entry.envelope.body_end_s / playback_rate) * 1000.0)
    ducked = any(active_start_ms < sp_end and active_end_ms > sp_start for sp_start, sp_end in speech_spans_ms)

    # Enforce true_peak_dbtp <= MAX_PEAK_DBTP ceiling after gain
    effective_gain = base_gain_db + (entry.under_voiceover_db if ducked else 0.0)
    headroom_cap = MAX_PEAK_DBTP - entry.true_peak_dbtp
    if effective_gain > headroom_cap:
        effective_gain = headroom_cap

    audible_end_ms = start_ms + round((entry.envelope.audible_end_s / playback_rate) * 1000.0)
    echo_guard_until_ms = audible_end_ms + entry.echo_refractory_ms
    return ScheduledEarcon(
        stem_id=entry.stem_id,
        execution_surface=execution_surface,
        audible_allowed=True,
        start_ms=start_ms,
        gain_db=effective_gain,
        ducked_for_speech=ducked,
        echo_guard_until_ms=echo_guard_until_ms,
        reason="DUCKED_FOR_SPEECH" if ducked else "GUIDE_SYNC_OK",
    )
