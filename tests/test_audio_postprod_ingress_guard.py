from __future__ import annotations

import hashlib
import hmac
import importlib.util
from pathlib import Path
import sys
import unittest

_ROOT = Path(__file__).resolve().parents[1]
_MOD_PATH = _ROOT / "core" / "audio_postprod_ingress_guard.py"
_SPEC = importlib.util.spec_from_file_location("audio_postprod_ingress_guard", _MOD_PATH)
assert _SPEC and _SPEC.loader
grd = importlib.util.module_from_spec(_SPEC)
sys.modules[_SPEC.name] = grd
_SPEC.loader.exec_module(grd)


class AudioPostprodIngressGuardTests(unittest.TestCase):
    def test_lease_enforces_max_approvals_one_vram_thermal_and_local_only(self) -> None:
        self.assertEqual(grd.MAX_APPROVALS, 1)
        self.assertEqual(grd.MID_RUN_APPROVALS_ALLOWED, 0)
        self.assertEqual(grd.POST_RUN_APPROVALS_ALLOWED, 0)
        self.assertTrue(grd.AudioPostprodLease("lease-1", 1, 2_400, 68.0, True).validate()["ok"])
        self.assertEqual(grd.AudioPostprodLease("  ", 1, 100, 50.0, True).validate()["error_code"], "LEASE_ID_REQUIRED")
        self.assertEqual(grd.AudioPostprodLease("id\r\nbad", 1, 100, 50.0, True).validate()["error_code"], "LEASE_ID_REQUIRED")
        self.assertEqual(grd.AudioPostprodLease("lease-a", True, 100, 50.0, True).validate()["error_code"], "APPROVAL_BUDGET_EXCEEDED")  # type: ignore[arg-type]
        self.assertEqual(grd.AudioPostprodLease("lease-b", 2, 100, 50.0, True).validate()["error_code"], "APPROVAL_BUDGET_EXCEEDED")
        self.assertEqual(grd.AudioPostprodLease("lease-2", 1, 5_100, 68.0, True).validate()["error_code"], "VRAM_BUDGET_EXCEEDED")
        self.assertEqual(grd.AudioPostprodLease("lease-neg", 1, -1, 68.0, True).validate()["error_code"], "VRAM_BUDGET_INVALID")
        self.assertEqual(grd.AudioPostprodLease("lease-t", 1, 1_200, 84.0, True).validate()["error_code"], "THERMAL_THROTTLE_HOLD")
        for bad_temp in (float("nan"), float("inf"), -1.0, 10**400):
            self.assertEqual(
                grd.AudioPostprodLease("lease-badt", 1, 1_200, bad_temp, True).validate()["error_code"],
                "THERMAL_READING_INVALID",
            )
        self.assertEqual(grd.AudioPostprodLease("lease-3", 1, 1_200, 65.0, False).validate()["error_code"], "CLOUD_AUDIO_EGRESS_FORBIDDEN")

    def test_pre_denoise_agc_gate_and_invalid_inputs(self) -> None:
        clean = grd.inspect_raw_capture_pre_agc(
            hardware_agc_enabled=False, hardware_noise_gate_enabled=False, quiet_floor_variance_db=1.8
        )
        self.assertTrue(clean["ok"])
        pumped = grd.inspect_raw_capture_pre_agc(
            hardware_agc_enabled=True, hardware_noise_gate_enabled=True, quiet_floor_variance_db=9.2
        )
        self.assertFalse(pumped["ok"])
        self.assertTrue(pumped["recommend_raw_unprocessed_source"])
        self.assertEqual(len(pumped["warnings"]), 2)
        for bad_var in (-1.0, float("nan"), float("inf"), True, 10**400):
            with self.assertRaises(ValueError):
                grd.inspect_raw_capture_pre_agc(
                    hardware_agc_enabled=False,
                    hardware_noise_gate_enabled=False,
                    quiet_floor_variance_db=bad_var,  # type: ignore[arg-type]
                )

    def test_signed_webhook_blocks_http_ssrf_collision_boundary_shift_and_replay(self) -> None:
        secret = b"chaos-webhook-hmac-key"
        body = b'{"uuid":"prod-1","status":3}'
        nonce = "nonce-0123456789abcdef"
        ts = 1_798_294_000
        sig = hmac.new(secret, f"{ts}.{nonce}.".encode("utf-8") + body, hashlib.sha256).hexdigest()
        headers = {
            "X-Chaos-Signature-256": sig,
            "X-Chaos-Timestamp": str(ts),
            "X-Chaos-Nonce": nonce,
        }
        seen: set[str] = set()
        for bad_url in (
            "http://workstation.local/hook",
            "https://user:pass@example.com/hook",
            "https://127.0.0.1/hook",
            "https://168.63.129.16/hook",
            "https://100.64.0.1/hook",
            "https://metadata.google.internal/hook",
            "https://[fe80::1%25eth0]/hook",
            "https://127.0.0.1\\evil.com/hook",
            "https://example.com:99999/hook",
            "https://example.com:0/hook",
            "https://１２７。０。０。１/hook",
            " https://example.com/hook",
            "https://[invalid/hook",
            "https://example.com]/hook",
            "https://[::1/hook",
            "https://[::1]./hook",
            "https://localhost../hook",
            "https://a..b/hook",
        ):
            self.assertEqual(
                grd.verify_signed_media_webhook(
                    callback_url=bad_url,
                    content_type="application/json",
                    raw_body=body,
                    headers=headers,
                    secret=secret,
                    now_epoch_s=ts,
                    seen_nonces=seen,
                )["error_code"],
                "WEBHOOK_HTTPS_REQUIRED",
                bad_url,
            )

        # Duplicate header differing only in case fails closed.
        self.assertEqual(
            grd.verify_signed_media_webhook(
                callback_url="https://workstation.example/hook",
                content_type="application/json",
                raw_body=body,
                headers={"x-chaos-signature-256": "0" * 64, **headers},
                secret=secret,
                now_epoch_s=ts,
                seen_nonces=seen,
            )["error_code"],
            "WEBHOOK_DUPLICATE_HEADER",
        )

        # Nonce dot boundary-shift exploit rejected, and oversized/leading-zero ts rejected cleanly.
        for bad_override in (
            {"X-Chaos-Nonce": "nonce-0123456789."},
            {"X-Chaos-Timestamp": "²"},
            {"X-Chaos-Timestamp": "9" * 5000},
            {"X-Chaos-Timestamp": f"0{ts}"},
        ):
            self.assertEqual(
                grd.verify_signed_media_webhook(
                    callback_url="https://workstation.example/hook",
                    content_type="application/json",
                    raw_body=body,
                    headers={**headers, **bad_override},
                    secret=secret,
                    now_epoch_s=ts,
                    seen_nonces=seen,
                )["error_code"],
                "WEBHOOK_AUTH_HEADERS_MISSING",
                repr(bad_override),
            )

        self.assertEqual(
            grd.verify_signed_media_webhook(
                callback_url="https://workstation.example/hook",
                content_type="multipart/form-data",
                raw_body=body,
                headers=headers,
                secret=secret,
                now_epoch_s=ts,
                seen_nonces=seen,
            )["error_code"],
            "WEBHOOK_CONTENT_TYPE_REJECTED",
        )
        self.assertEqual(
            grd.verify_signed_media_webhook(
                callback_url="https://workstation.example/hook",
                content_type="application/json\r\n",
                raw_body=body,
                headers=headers,
                secret=secret,
                now_epoch_s=ts,
                seen_nonces=seen,
            )["error_code"],
            "WEBHOOK_CONTENT_TYPE_REJECTED",
        )
        self.assertEqual(
            grd.verify_signed_media_webhook(
                callback_url="https://workstation.example/hook",
                content_type="application/json",
                raw_body=body,
                headers=headers,
                secret=secret,
                now_epoch_s=ts,
                seen_nonces=seen,
                max_body_bytes=4,
            )["error_code"],
            "WEBHOOK_BODY_INVALID",
        )
        for bad_hdr_map in (
            {**headers, "x-café": "v"},
            {**headers, 123: "v"},
        ):
            self.assertEqual(
                grd.verify_signed_media_webhook(
                    callback_url="https://workstation.example/hook",
                    content_type="application/json",
                    raw_body=body,
                    headers=bad_hdr_map,  # type: ignore[arg-type]
                    secret=secret,
                    now_epoch_s=ts,
                    seen_nonces=seen,
                )["error_code"],
                "WEBHOOK_AUTH_HEADERS_MISSING",
            )
        with self.assertRaises(ValueError):
            grd.verify_signed_media_webhook(
                callback_url="https://workstation.example/hook",
                content_type="application/json",
                raw_body=body,
                headers=headers,
                secret=secret,
                now_epoch_s=-1,
                seen_nonces=seen,
            )
        self.assertEqual(
            grd.verify_signed_media_webhook(
                callback_url="https://workstation.example/hook",
                content_type="application/json",
                raw_body=body,
                headers={**headers, "X-Chaos-Signature-256": "0" * 64},
                secret=secret,
                now_epoch_s=ts,
                seen_nonces=seen,
            )["error_code"],
            "WEBHOOK_SIGNATURE_INVALID",
        )
        self.assertNotIn(nonce, seen)
        self.assertEqual(
            grd.verify_signed_media_webhook(
                callback_url="https://workstation.example/hook",
                content_type="application/json",
                raw_body=body,
                headers=headers,
                secret=secret,
                now_epoch_s=ts + 301,
                seen_nonces=seen,
            )["error_code"],
            "WEBHOOK_TIMESTAMP_SKEW",
        )
        self.assertEqual(
            grd.verify_signed_media_webhook(
                callback_url="https://workstation.example/hook",
                content_type="application/json",
                raw_body=body,
                headers=headers,
                secret=b"",
                now_epoch_s=ts,
                seen_nonces=seen,
            )["error_code"],
            "WEBHOOK_SECRET_MISSING",
        )
        # Case-insensitive HTTP headers accepted and replay blocked thereafter.
        lower_headers = {k.lower(): v for k, v in headers.items()}
        first = grd.verify_signed_media_webhook(
            callback_url="https://workstation.example/hook",
            content_type="application/json; charset=utf-8",
            raw_body=body,
            headers=lower_headers,
            secret=secret,
            now_epoch_s=ts,
            seen_nonces=seen,
        )
        self.assertTrue(first["ok"])
        replay = grd.verify_signed_media_webhook(
            callback_url="https://workstation.example/hook",
            content_type="application/json",
            raw_body=body,
            headers=headers,
            secret=secret,
            now_epoch_s=ts + 1,
            seen_nonces=seen,
        )
        self.assertEqual(replay["error_code"], "WEBHOOK_REPLAY_DETECTED")


if __name__ == "__main__":
    unittest.main()
