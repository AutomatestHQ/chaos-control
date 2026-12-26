"""Unit tests for voice_persona_bundle_and_worker_guard ([OVS-CTL-E1])."""

from __future__ import annotations

import io
import os
from pathlib import Path
import stat
import sys
import tempfile
import unittest

_ROOT = Path(__file__).resolve().parents[1]
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from core.voice_persona_bundle_and_worker_guard import (  # noqa: E402
    EphemeralVoiceClipGuard,
    MAX_APPROVALS,
    MAX_CONSENT_AUDIO_BYTES,
    MAX_OVSVOICE_BUNDLE_BYTES,
    MAX_SUBTITLE_IMPORT_BYTES,
    MID_RUN_APPROVALS_ALLOWED,
    POST_RUN_APPROVALS_ALLOWED,
    VoiceGuardError,
    authorize_remote_gpu_voice_worker_lease,
    enforce_streaming_voice_upload_caps,
)

_PIN = "86504fba99cd2fea7c9de8df010b6855d9d9ed089351573ca7ebb0a499477db8"


class TestVoicePersonaBundleAndWorkerGuard(unittest.TestCase):
    def test_single_approval_law_constants(self) -> None:
        self.assertEqual(MAX_APPROVALS, 1)
        self.assertEqual(MID_RUN_APPROVALS_ALLOWED, 0)
        self.assertEqual(POST_RUN_APPROVALS_ALLOWED, 0)

    def test_streaming_upload_caps_fail_closed(self) -> None:
        ok_sub = enforce_streaming_voice_upload_caps(io.BytesIO(b"WEBVTT\n"), kind="subtitle_import")
        self.assertEqual(ok_sub, b"WEBVTT\n")
        exact_sub = b"s" * MAX_SUBTITLE_IMPORT_BYTES
        self.assertEqual(
            len(enforce_streaming_voice_upload_caps(io.BytesIO(exact_sub), kind="subtitle_import")),
            MAX_SUBTITLE_IMPORT_BYTES,
        )

        with self.assertRaises(VoiceGuardError) as ctx_kind:
            enforce_streaming_voice_upload_caps(io.BytesIO(b"x"), kind="unknown")
        self.assertEqual(ctx_kind.exception.code, "UNSUPPORTED_UPLOAD_KIND")

        with self.assertRaises(VoiceGuardError) as ctx_unhash:
            enforce_streaming_voice_upload_caps(io.BytesIO(b"x"), kind=["bad"])  # type: ignore[arg-type]
        self.assertEqual(ctx_unhash.exception.code, "UNSUPPORTED_UPLOAD_KIND")

        for bad_chunk in (0, -1, True):
            with self.assertRaises(ValueError):
                enforce_streaming_voice_upload_caps(io.BytesIO(b"x"), kind="subtitle_import", chunk_size=bad_chunk)  # type: ignore[arg-type]

        class _BadChunkStream:
            def read(self, _n: int) -> object:
                return "not-bytes"

        with self.assertRaises(VoiceGuardError) as ctx_bad:
            enforce_streaming_voice_upload_caps(_BadChunkStream(), kind="subtitle_import")  # type: ignore[arg-type]
        self.assertEqual(ctx_bad.exception.code, "INVALID_UPLOAD_CHUNK")

        with self.assertRaises(VoiceGuardError) as ctx_sub:
            enforce_streaming_voice_upload_caps(
                io.BytesIO(b"x" * (MAX_SUBTITLE_IMPORT_BYTES + 1)),
                kind="subtitle_import",
            )
        self.assertEqual(ctx_sub.exception.code, "OVERSIZED_SUBTITLE_IMPORT_5010")

        with self.assertRaises(VoiceGuardError) as ctx_aud:
            enforce_streaming_voice_upload_caps(
                io.BytesIO(b"\x00" * (MAX_CONSENT_AUDIO_BYTES + 1)),
                kind="consent_audio",
            )
        self.assertEqual(ctx_aud.exception.code, "OVERSIZED_CONSENT_AUDIO_5011")

        class _CountingOverStream:
            def __init__(self, target: int) -> None:
                self.remaining = target

            def read(self, n: int) -> bytes:
                take = min(n, self.remaining)
                self.remaining -= take
                return b"z" * take

        with self.assertRaises(VoiceGuardError) as ctx_ovs:
            enforce_streaming_voice_upload_caps(
                _CountingOverStream(MAX_OVSVOICE_BUNDLE_BYTES + 1),  # type: ignore[arg-type]
                kind="ovsvoice_bundle",
                chunk_size=1024 * 1024,
            )
        self.assertEqual(ctx_ovs.exception.code, "OVERSIZED_OVSVOICE_BUNDLE")

    def test_worker_lease_blocks_cleartext_pin_wildcard_spki_budget_and_ssrf(self) -> None:
        base = {
            "tls_version": "TLSv1.3",
            "mtls_verified": True,
            "spki_sha256": _PIN,
            "envelope_schema": "3.2",
            "host_header": "127.0.0.1:8443",
            "bind_host": "127.0.0.1",
            "approvals_requested": 1,
        }
        for pin_override in (
            {"x_omnivoice_pin": "1234"},
            {"X-OmniVoice-Pin": "1234"},
            {"x-omnivoice-pin": ""},
            {"x-omnivoice-pin": 0},
            {"cleartext_pin_header": 0.0},
            {"Cleartext-Pin-Header": "1"},
        ):
            self.assertEqual(
                authorize_remote_gpu_voice_worker_lease({**base, **pin_override}, pinned_spki_sha256=_PIN).reason_code,
                "CLEARTEXT_PIN_SHARE_FORBIDDEN",
                repr(pin_override),
            )
        for bad_bind in ("0.0.0.0", "::", "[::]", "0", "   ", "*", "::ffff:0.0.0.0", "0.0.0.0:8443", "0x0", "0.0", "evil.host", "[127.0.0.1]"):
            res = authorize_remote_gpu_voice_worker_lease({**base, "bind_host": bad_bind}, pinned_spki_sha256=_PIN)
            self.assertFalse(res.allowed, repr(bad_bind))
            self.assertEqual(res.reason_code, "WILDCARD_BIND_FORBIDDEN_3900", repr(bad_bind))
        # Empty pin, float schema, missing host_header, and bare-str allowlists fail closed.
        self.assertEqual(
            authorize_remote_gpu_voice_worker_lease(base, pinned_spki_sha256="").reason_code,
            "SPKI_PIN_MISMATCH",
        )
        self.assertEqual(
            authorize_remote_gpu_voice_worker_lease({**base, "envelope_schema": 3.2}, pinned_spki_sha256=_PIN).reason_code,
            "ENVELOPE_V3_2_REQUIRED",
        )
        missing_host = dict(base)
        del missing_host["host_header"]
        self.assertEqual(
            authorize_remote_gpu_voice_worker_lease(missing_host, pinned_spki_sha256=_PIN).reason_code,
            "DNS_REBINDING_HOST_BLOCKED",
        )
        with self.assertRaises(ValueError):
            authorize_remote_gpu_voice_worker_lease(base, allowed_origins="https://docs.automatest.org", pinned_spki_sha256=_PIN)  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            authorize_remote_gpu_voice_worker_lease(base, allowed_hosts="127.0.0.1", pinned_spki_sha256=_PIN)  # type: ignore[arg-type]
        self.assertEqual(
            authorize_remote_gpu_voice_worker_lease({**base, "mtls_verified": "true"}, pinned_spki_sha256=_PIN).reason_code,
            "MTLS_1_3_REQUIRED",
        )
        for bad_budget in (0, 2, True, "1"):
            self.assertEqual(
                authorize_remote_gpu_voice_worker_lease({**base, "approvals_requested": bad_budget}, pinned_spki_sha256=_PIN).reason_code,
                "EXCEEDS_SINGLE_APPROVAL_LAW",
            )
        for ssrf_url in (
            "http://example.com/voice.wav",
            "https://169.254.169.254/latest/meta-data/",
            "https://168.63.129.16/machine/",
            "https://100.100.100.200/latest/meta-data/",
            "https://[::ffff:127.0.0.1]/admin",
            "https://[::ffff:168.63.129.16]/admin",
            "https://[64:ff9b::127.0.0.1]/admin",
            "https://127.0.0.1\\evil.com/",
            "https://metadata.google.internal/computeMetadata/v1/",
            "https://foo.local/",
            "https://2130706433/",
            "https://0x7f000001/",
            "https://sub.localhost/",
            "https://user:pass@example.com/",
            "https://１２７。０。０。１/",
            "https://[invalid/hook",
            "https://example.com]/hook",
            "https://[::1/hook",
            "https://[::1]./hook",
            "https://localhost../hook",
            " \n ",
        ):
            r_ssrf = authorize_remote_gpu_voice_worker_lease(
                {**base, "import_url": ssrf_url},
                pinned_spki_sha256=_PIN,
            )
            self.assertFalse(r_ssrf.allowed, repr(ssrf_url))
            self.assertEqual(r_ssrf.reason_code, "SSRF_PRIVATE_IP_BLOCKED", repr(ssrf_url))

    def test_worker_lease_authorizes_mtls13_ipv6_host_and_blocks_rebind_or_origin(self) -> None:
        req = {
            "tls_version": "TLSv1.3",
            "mtls_verified": True,
            "spki_sha256": _PIN,
            "envelope_schema": "3.2",
            "host_header": "[0:0:0:0:0:0:0:1]:8443",
            "origin_header": "https://docs.automatest.org",
            "bind_host": "127.0.0.1",
            "approvals_requested": 1,
        }
        ok = authorize_remote_gpu_voice_worker_lease(
            req,
            allowed_origins=("https://docs.automatest.org",),
            pinned_spki_sha256=_PIN,
        )
        self.assertTrue(ok.allowed)
        self.assertEqual(ok.reason_code, "LEASE_AUTHORIZED")

        for bad_host in ("[::1]:99999", "[::1]:0", "[evil.com]", "127.0.0.1:" + ("9" * 5000), "[::1]:" + ("9" * 5000)):
            self.assertEqual(
                authorize_remote_gpu_voice_worker_lease(
                    {**req, "host_header": bad_host},
                    allowed_origins=("https://docs.automatest.org",),
                    pinned_spki_sha256=_PIN,
                ).reason_code,
                "DNS_REBINDING_HOST_BLOCKED",
            )
        # Non-empty Origin with empty allowed_origins fails closed.
        self.assertEqual(
            authorize_remote_gpu_voice_worker_lease(req, pinned_spki_sha256=_PIN).reason_code,
            "DISALLOWED_ORIGIN_HEADER",
        )
        rebind = authorize_remote_gpu_voice_worker_lease(
            {**req, "host_header": "evil.attacker.example"},
            allowed_origins=("https://docs.automatest.org",),
            pinned_spki_sha256=_PIN,
        )
        self.assertFalse(rebind.allowed)
        self.assertEqual(rebind.reason_code, "DNS_REBINDING_HOST_BLOCKED")

    def test_ephemeral_voice_clip_guard_0600_and_full_zeroize_unlink(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            big_clip = b"RIFF" + (b"A" * 1_100_000)
            read_fd: int | None = None
            with EphemeralVoiceClipGuard(big_clip, temp_dir=td) as clip_path:
                self.assertTrue(clip_path.exists())
                mode = stat.S_IMODE(clip_path.stat().st_mode)
                self.assertEqual(mode, 0o600)
                if os.name == "posix":
                    read_fd = os.open(str(clip_path), os.O_RDONLY)
                saved_path = clip_path
            self.assertFalse(saved_path.exists())
            if read_fd is not None:
                try:
                    data = bytearray()
                    while True:
                        chunk = os.read(read_fd, 65_536)
                        if not chunk:
                            break
                        data.extend(chunk)
                    self.assertEqual(len(data), len(big_clip))
                    self.assertEqual(bytes(data), b"\x00" * len(big_clip))
                finally:
                    os.close(read_fd)

            with self.assertRaises(VoiceGuardError) as bad_prefix:
                EphemeralVoiceClipGuard(b"abc", temp_dir=td, prefix="../evil_")
            self.assertEqual(bad_prefix.exception.code, "INVALID_TEMP_CLIP_NAME")

            # Swapping a different file (distinct inode) onto clip_path before __exit__ MUST NOT destroy it.
            with EphemeralVoiceClipGuard(b"ORIG", temp_dir=td) as orig_path:
                replacement = Path(td) / "replacement.tmp"
                replacement.write_bytes(b"SWAPPED_KEEP")
                os.replace(replacement, orig_path)
                swapped_path = orig_path
            self.assertEqual(swapped_path.read_bytes(), b"SWAPPED_KEEP")

            # Removing temp_dir inside with-body MUST NOT mask the body's exception in __exit__.
            sub_dir = Path(td) / "ephemeral_sub"
            with self.assertRaises(RuntimeError):
                with EphemeralVoiceClipGuard(b"SECRET", temp_dir=sub_dir) as p_gone:
                    p_gone.unlink()
                    sub_dir.rmdir()
                    raise RuntimeError("body error preserved")

    def test_orphan_sweep_skips_symlinks_hardlinks_and_refuses_app_install_dir(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tpath = Path(td)
            install_dir = tpath / "app"
            install_dir.mkdir()
            with self.assertRaises(VoiceGuardError) as ctx:
                EphemeralVoiceClipGuard.sweep_orphaned_temp_clips(
                    install_dir, app_install_dir=install_dir
                )
            self.assertEqual(ctx.exception.code, "TEMP_CLIP_INSIDE_APP_INSTALL_DIR_4962")

            if os.name == "posix":
                link_dir = tpath / "link_tmp"
                link_dir.symlink_to(tpath)
                with self.assertRaises(VoiceGuardError) as sym_ctx:
                    EphemeralVoiceClipGuard.sweep_orphaned_temp_clips(link_dir)
                self.assertEqual(sym_ctx.exception.code, "SYMLINK_TEMP_DIR_FORBIDDEN")

                # Symlink ancestor directory must also be refused.
                nested_under_link = link_dir / "nested"
                with self.assertRaises(VoiceGuardError) as anc_ctx:
                    EphemeralVoiceClipGuard.sweep_orphaned_temp_clips(nested_under_link)
                self.assertEqual(anc_ctx.exception.code, "SYMLINK_TEMP_DIR_FORBIDDEN")

                # Hard-link pointing to external victim must NOT be zeroized or deleted.
                victim = tpath / "victim.wav"
                victim.write_bytes(b"KEEP_VICTIM_DATA")
                hlink = tpath / "omnivoice_hardlink.wav"
                os.link(victim, hlink)

            for name in ("omnivoice_a.wav", "moss_tts_b.wav", "cosyvoice_c.wav", "voxcpm2_d.wav", "keep.wav"):
                (tpath / name).write_bytes(b"sample")
            removed = EphemeralVoiceClipGuard.sweep_orphaned_temp_clips(
                tpath, app_install_dir=install_dir
            )
            self.assertEqual(
                removed,
                ["cosyvoice_c.wav", "moss_tts_b.wav", "omnivoice_a.wav", "voxcpm2_d.wav"],
            )
            self.assertTrue((tpath / "keep.wav").exists())
            if os.name == "posix":
                self.assertEqual((tpath / "victim.wav").read_bytes(), b"KEEP_VICTIM_DATA")


if __name__ == "__main__":
    unittest.main()
