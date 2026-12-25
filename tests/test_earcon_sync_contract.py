"""Unit tests for core.earcon_sync_contract (background hard mute, sync, ducking, allowlist)."""
from __future__ import annotations

import math
import unittest

from core.earcon_sync_contract import (
    EarconEnvelope,
    EarconManifestEntry,
    schedule_earcon,
)
from core.version import APP_VERSION, APP_VERSION_CODE

SHA_OK = "a" * 64


def _make_entry(sync_at_s: float = 0.250, peak_dbtp: float = -4.0, under_vo_db: float = -4.5) -> EarconManifestEntry:
    return EarconManifestEntry(
        stem_id="guide-pill-ack",
        sha256=SHA_OK,
        spdx_license="CC0-1.0",
        sync_at_s=sync_at_s,
        meets="arrival",
        true_peak_dbtp=peak_dbtp,
        under_voiceover_db=under_vo_db,
        envelope=EarconEnvelope(0.01, 0.04, 0.36, 0.42, 0.50),
        echo_refractory_ms=120,
    )


class TestEarconSyncContract(unittest.TestCase):
    def test_version_constants_preserved(self) -> None:
        self.assertEqual(APP_VERSION, "4.0.3")
        self.assertEqual(APP_VERSION_CODE, 38)

    def test_background_surface_is_hard_muted(self) -> None:
        res = schedule_earcon(
            _make_entry(),
            visual_event_ms=2000,
            execution_surface="background",
            allowlist_sha256={"guide-pill-ack": SHA_OK},
            speech_spans_ms=[(1800, 2500)],
        )
        self.assertFalse(res.audible_allowed)
        self.assertTrue(math.isinf(res.gain_db) and res.gain_db < 0)
        self.assertEqual(res.reason, "BACKGROUND_HARD_MUTE")
        self.assertIsNone(res.echo_guard_until_ms)

    def test_guide_surface_aligns_and_ducks_on_speech_overlap(self) -> None:
        entry = _make_entry(sync_at_s=0.250, peak_dbtp=-4.0, under_vo_db=-4.5)
        res_clean = schedule_earcon(
            entry,
            visual_event_ms=2000,
            execution_surface="guide",
            allowlist_sha256={"guide-pill-ack": SHA_OK},
            playback_rate=1.0,
        )
        self.assertTrue(res_clean.audible_allowed)
        self.assertEqual(res_clean.start_ms, 1750)
        self.assertFalse(res_clean.ducked_for_speech)
        self.assertEqual(res_clean.gain_db, 0.0)
        self.assertEqual(res_clean.echo_guard_until_ms, 2370)  # 1750 + 500 + 120

        res_duck = schedule_earcon(
            entry,
            visual_event_ms=2000,
            execution_surface="foreground",
            allowlist_sha256={"guide-pill-ack": SHA_OK},
            playback_rate=1.25,
            speech_spans_ms=[(1850, 2100)],
        )
        self.assertEqual(res_duck.start_ms, 1800)  # 2000 - round(250/1.25)
        self.assertTrue(res_duck.ducked_for_speech)
        self.assertEqual(res_duck.gain_db, -4.5)
        self.assertEqual(res_duck.reason, "DUCKED_FOR_SPEECH")

    def test_allowlist_and_ceiling_and_license_enforced(self) -> None:
        with self.assertRaises(PermissionError):
            schedule_earcon(
                _make_entry(),
                visual_event_ms=1000,
                execution_surface="guide",
                allowlist_sha256={"guide-pill-ack": "b" * 64},
            )
        with self.assertRaises(ValueError):
            _make_entry(peak_dbtp=-2.5)
        with self.assertRaises(ValueError):
            EarconManifestEntry(
                stem_id="bad-lic",
                sha256=SHA_OK,
                spdx_license="CC-BY-4.0",
                sync_at_s=0.05,
                meets="instant",
                true_peak_dbtp=-4.0,
                under_voiceover_db=-3.0,
                envelope=EarconEnvelope(0.0, 0.01, 0.02, 0.05, 0.08),
            )
        with self.assertRaises(ValueError):
            EarconEnvelope(0.1, 0.2, 0.15, 0.3, 0.4)


if __name__ == "__main__":
    unittest.main()
