"""Unit tests for headed tmux argv budget, per-task session_id isolation, and GPU lease receipts."""

from __future__ import annotations

import importlib.util
import json
import os
from pathlib import Path
import sys
import tempfile
import time
import unittest

_SCRIPT_PATH = Path(__file__).resolve().parents[1] / "core" / "tmux_argv_budget_and_gpu_session_lease_guard.py"
_SPEC = importlib.util.spec_from_file_location("tmux_argv_budget_and_gpu_session_lease_guard", _SCRIPT_PATH)
assert _SPEC and _SPEC.loader
guard = importlib.util.module_from_spec(_SPEC)
sys.modules[_SPEC.name] = guard
_SPEC.loader.exec_module(guard)


class TmuxArgvBudgetAndGpuSessionLeaseGuardTests(unittest.TestCase):
    def _make_ok_receipt(self, **overrides: object) -> guard.GpuTrainingSessionReceipt:
        tid = "20270102-vsr-az-lora1"
        base: dict[str, object] = {
            "task_id": tid,
            "session_id": guard.derive_task_session_id(tid),
            "owner_approved": True,
            "approval_count": 1,
            "peak_vram_mib": 3920,
            "resident_llm_paused_pid": 3073667,
            "resident_llm_restored_ok": True,
        }
        base.update(overrides)
        return guard.GpuTrainingSessionReceipt(**base)

    def test_compact_tmux_bootstrap_passes_and_oversize_inline_payload_fails(self) -> None:
        step = {
            "cmd": "terminal.launch_headed",
            "backend": "tmux",
            "cwd": "/home/example/workspace",
            "argv": ["/usr/bin/python3", "-c", "import subprocess; subprocess.run(['/usr/bin/python3', 'worker.py'])"],
        }
        sz = guard.validate_headed_launch_envelope(
            step,
            session_id=guard.derive_task_session_id("20270102-vsr-az-probe1"),
            is_heavy_ml_or_audio=True,
        )
        self.assertLessEqual(sz, guard.MAX_TMUX_ARGV_UTF8_BYTES)

        # Exact 1,500 B boundary passes; 1,501 B fails closed.
        exact = dict(step, argv=["X" * guard.MAX_TMUX_ARGV_UTF8_BYTES])
        self.assertEqual(
            guard.validate_headed_launch_envelope(exact, session_id="sess-exact1"),
            guard.MAX_TMUX_ARGV_UTF8_BYTES,
        )
        over_by_one = dict(step, argv=["X" * (guard.MAX_TMUX_ARGV_UTF8_BYTES + 1)])
        with self.assertRaises(ValueError):
            guard.validate_headed_launch_envelope(over_by_one, session_id="sess-over01")

        # Oversize inline payload fails closed.
        oversize = dict(step, argv=["/usr/bin/python3", "-c", "X" * 1600])
        with self.assertRaises(ValueError):
            guard.validate_headed_launch_envelope(oversize, session_id="sess-bad001")

        # POSIX shell-quoting expansion past 1,500 B is caught even when raw UTF-8 sum < 1,500 B.
        quote_heavy = dict(step, argv=["echo", "a'b" * 300])
        self.assertLess(sum(len(t.encode("utf-8")) for t in quote_heavy["argv"]), guard.MAX_TMUX_ARGV_UTF8_BYTES)
        with self.assertRaises(ValueError):
            guard.validate_headed_launch_envelope(quote_heavy, session_id="sess-qexp01")

    def test_pty_backend_and_shared_default_session_rejected_for_ml_workloads(self) -> None:
        pty_step = {
            "cmd": "terminal.launch_headed",
            "backend": "pty",
            "argv": ["/usr/bin/python3", "train.py"],
        }
        with self.assertRaises(PermissionError):
            guard.validate_headed_launch_envelope(
                pty_step,
                session_id="sess-pty001",
                is_heavy_ml_or_audio=True,
            )
        # Non-heavy PTY launch with valid isolated session_id succeeds.
        sz = guard.validate_headed_launch_envelope(
            pty_step,
            session_id="sess-pty001",
            is_heavy_ml_or_audio=False,
        )
        self.assertGreater(sz, 0)

        tmux_step = dict(pty_step, backend="tmux")
        for bad_sid in (
            "default",
            "sess-default",
            "sess-shared",
            "sess-ok0001\n",
            "sess-../escape",
            "sess--flag",
            "sess-ab",
            "sess-ok\u200b1234",
            "",
        ):
            with self.subTest(bad_sid=bad_sid):
                with self.assertRaises(ValueError):
                    guard.validate_headed_launch_envelope(
                        tmux_step,
                        session_id=bad_sid,
                        is_heavy_ml_or_audio=True,
                    )

    def test_headed_launch_rejects_injection_control_surrogates_and_traversal(self) -> None:
        base = {
            "cmd": "terminal.launch_headed",
            "backend": "tmux",
            "argv": ["/usr/bin/python3", "worker.py"],
        }
        # Flag injection via argv[0] or cwd
        with self.assertRaises(ValueError):
            guard.validate_headed_launch_envelope(
                dict(base, argv=["-t", "hijack"]),
                session_id="sess-flag01",
            )
        with self.assertRaises(ValueError):
            guard.validate_headed_launch_envelope(
                dict(base, cwd="-t"),
                session_id="sess-cflag1",
            )
        # Path traversal (raw and percent-encoded) in cwd
        for bad_cwd in ("/home/example/../outside", "/home/example/%2e%2e/outside", "/home/example/a\x00b"):
            with self.subTest(bad_cwd=bad_cwd):
                with self.assertRaises(ValueError):
                    guard.validate_headed_launch_envelope(
                        dict(base, cwd=bad_cwd),
                        session_id="sess-ctrav1",
                    )
        # Forbidden unit-control / privilege binary
        with self.assertRaises(PermissionError):
            guard.validate_headed_launch_envelope(
                dict(base, argv=["/usr/bin/systemctl", "stop", "llama-server"]),
                session_id="sess-sysd01",
            )
        # NUL, newline, ESC, Cf bidi, unpaired surrogate, non-str token in argv
        for bad_tok in ("ok\x00rest", "ok\nnew-window", "ok\x1b[31m", "ok\u202ehi", "bad\ud800surr", 123):
            with self.subTest(bad_tok=bad_tok):
                with self.assertRaises(ValueError):
                    guard.validate_headed_launch_envelope(
                        dict(base, argv=["/usr/bin/python3", bad_tok]),
                        session_id="sess-ctrl01",
                    )
        # Bool/type guards and session/task smuggling
        with self.assertRaises(ValueError):
            guard.validate_headed_launch_envelope(
                base,
                session_id="sess-bool01",
                is_heavy_ml_or_audio=1,  # type: ignore[arg-type]
            )
        with self.assertRaises(ValueError):
            guard.validate_headed_launch_envelope(
                dict(base, session_id="sess-other1"),
                session_id="sess-smug01",
            )
        with self.assertRaises(ValueError):
            guard.validate_headed_launch_envelope(
                base,
                session_id="sess-task0a",
                task_id="task0b",
            )

    def test_per_task_session_sequence_isolator_prevents_cross_task_collision_and_replay(self) -> None:
        iso = guard.TaskSessionSequenceIsolator(max_sessions=2)
        sid_a = guard.derive_task_session_id("20270102-task-alpha")
        sid_b = guard.derive_task_session_id("20270102-task-beta")
        self.assertEqual(sid_a, "sess-20270102-task-alpha")

        # Concurrent tasks accept independent out-of-order seq_ms without colliding.
        self.assertEqual(iso.accept(sid_a, 2000, task_id="20270102-task-alpha"), 2000)
        self.assertEqual(iso.accept(sid_b, 1000, task_id="20270102-task-beta"), 1000)
        self.assertEqual(iso.accept(sid_a, 2500), 2500)
        self.assertEqual(iso.last_seq(sid_a), 2500)
        self.assertEqual(iso.last_seq(sid_b), 1000)

        # Same-session replay or regression rejected.
        with self.assertRaises(ValueError):
            iso.accept(sid_a, 2500)
        with self.assertRaises(ValueError):
            iso.accept(sid_a, 2499)
        # Bool masquerading as seq_ms rejected.
        with self.assertRaises(ValueError):
            iso.accept(sid_a, True)  # type: ignore[arg-type]

        # Bounded table fails closed rather than silently evicting active sessions.
        with self.assertRaises(RuntimeError):
            iso.accept(guard.derive_task_session_id("20270102-task-gamma"), 10)
        self.assertTrue(iso.close_session(sid_b))
        self.assertEqual(iso.accept(guard.derive_task_session_id("20270102-task-gamma"), 10), 10)

    def test_gpu_training_session_receipt_enforces_max_approvals_vram_and_llm_restore(self) -> None:
        ok = self._make_ok_receipt()
        guard.verify_gpu_training_session_receipt(ok)

        # Exact VRAM ceiling passes; +1 MiB or <= 0 fails.
        guard.verify_gpu_training_session_receipt(self._make_ok_receipt(peak_vram_mib=guard.MAX_WORKSTATION_VRAM_MIB))
        with self.assertRaises(PermissionError):
            guard.verify_gpu_training_session_receipt(self._make_ok_receipt(peak_vram_mib=5100))
        with self.assertRaises(PermissionError):
            guard.verify_gpu_training_session_receipt(self._make_ok_receipt(peak_vram_mib=0))

        # LLM restore failure fails closed with RuntimeError.
        with self.assertRaises(RuntimeError):
            guard.verify_gpu_training_session_receipt(self._make_ok_receipt(resident_llm_restored_ok=False))

        # Approval budget violations & bool masquerading guards.
        for bad_kwargs in (
            {"owner_approved": False},
            {"owner_approved": 1},
            {"approval_count": 0},
            {"approval_count": 2},
            {"approval_count": True},
            {"peak_vram_mib": True},
            {"rollback_doc_verified": False},
        ):
            with self.subTest(bad_kwargs=bad_kwargs):
                with self.assertRaises(PermissionError):
                    guard.verify_gpu_training_session_receipt(self._make_ok_receipt(**bad_kwargs))

        # Cross-task session_id mismatch, invalid PID, bool PID/restored_ok rejected.
        for bad_kwargs in (
            {"session_id": "sess-other1"},
            {"task_id": "bad/../id"},
            {"resident_llm_paused_pid": True},
            {"resident_llm_paused_pid": 0},
            {"resident_llm_paused_pid": -5},
            {"resident_llm_restored_ok": "yes"},
        ):
            with self.subTest(bad_kwargs=bad_kwargs):
                with self.assertRaises(ValueError):
                    guard.verify_gpu_training_session_receipt(self._make_ok_receipt(**bad_kwargs))

    def test_gpu_receipt_cryptographic_digest_and_o_nofollow_file_loader(self) -> None:
        base = self._make_ok_receipt(rollback_doc_verified=True)
        digest = guard.compute_gpu_receipt_digest(base)
        signed = self._make_ok_receipt(rollback_doc_verified=True, receipt_sha256=digest)
        guard.verify_gpu_training_session_receipt(
            signed,
            expected_sha256=digest,
            require_digest=True,
            require_rollback_doc=True,
        )

        # Tampered peak_vram_mib breaks digest verification.
        tampered = self._make_ok_receipt(peak_vram_mib=3921, rollback_doc_verified=True, receipt_sha256=digest)
        with self.assertRaises(PermissionError):
            guard.verify_gpu_training_session_receipt(tampered, require_digest=True)

        # HMAC-SHA256 binding verification.
        mac_k = bytes(range(32))
        bad_k = bytes(range(1, 33))
        mac = guard.compute_gpu_receipt_digest(base, hmac_key=mac_k)
        hmac_signed = self._make_ok_receipt(rollback_doc_verified=True, receipt_sha256=mac)
        guard.verify_gpu_training_session_receipt(hmac_signed, hmac_key=mac_k, require_digest=True)
        with self.assertRaises(PermissionError):
            guard.verify_gpu_training_session_receipt(hmac_signed, hmac_key=bad_k, require_digest=True)

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            receipt_file = root / "gpu_lease_receipt.json"
            payload = {
                "task_id": signed.task_id,
                "session_id": signed.session_id,
                "owner_approved": signed.owner_approved,
                "approval_count": signed.approval_count,
                "peak_vram_mib": signed.peak_vram_mib,
                "resident_llm_paused_pid": signed.resident_llm_paused_pid,
                "resident_llm_restored_ok": signed.resident_llm_restored_ok,
                "rollback_doc_verified": True,
                "receipt_sha256": digest,
            }
            receipt_file.write_text(json.dumps(payload, indent=2), encoding="utf-8")
            os.chmod(receipt_file, 0o600)

            loaded = guard.load_and_verify_gpu_training_receipt_file(
                root,
                receipt_file,
                expected_sha256=digest,
                require_digest=True,
                require_rollback_doc=True,
            )
            self.assertEqual(loaded, signed)

            # Symlink rejected via O_NOFOLLOW confinement.
            link_path = root / "receipt_link.json"
            os.symlink(receipt_file, link_path)
            with self.assertRaises(ValueError):
                guard.load_and_verify_gpu_training_receipt_file(root, link_path)

            # World-readable 0644 rejected on POSIX when enforce_0600=True.
            if os.name == "posix":
                os.chmod(receipt_file, 0o644)
                with self.assertRaises(PermissionError):
                    guard.load_and_verify_gpu_training_receipt_file(root, receipt_file)
                os.chmod(receipt_file, 0o600)

            # Duplicate JSON key rejected.
            dup_file = root / "dup.json"
            dup_raw = (
                '{"task_id":"lora01","task_id":"lora01",'
                '"session_id":"sess-lora01","owner_approved":true,'
                '"approval_count":1,"peak_vram_mib":3920,"resident_llm_paused_pid":1,'
                '"resident_llm_restored_ok":true}'
            )
            dup_file.write_text(dup_raw, encoding="utf-8")
            os.chmod(dup_file, 0o600)
            with self.assertRaises(ValueError):
                guard.load_and_verify_gpu_training_receipt_file(root, dup_file, require_digest=False)

            # Unexpected extra key rejected.
            extra_file = root / "extra.json"
            extra_file.write_text(json.dumps({**payload, "unexpected": 1}), encoding="utf-8")
            os.chmod(extra_file, 0o600)
            with self.assertRaises(ValueError):
                guard.load_and_verify_gpu_training_receipt_file(root, extra_file)

            # Raw '..' traversal rejected.
            with self.assertRaises(ValueError):
                guard.load_and_verify_gpu_training_receipt_file(root, "../gpu_lease_receipt.json")

    def test_linear_time_performance_budget_under_200ms(self) -> None:
        step = {
            "cmd": "terminal.launch_headed",
            "backend": "tmux",
            "cwd": "/home/example/workspace",
            "argv": ["/usr/bin/python3", "-c", "a" * 1200],
        }
        receipt = self._make_ok_receipt(rollback_doc_verified=True)
        digest = guard.compute_gpu_receipt_digest(receipt)
        signed = self._make_ok_receipt(rollback_doc_verified=True, receipt_sha256=digest)

        t0 = time.perf_counter()
        for i in range(500):
            guard.validate_headed_launch_envelope(
                step,
                session_id=f"sess-perf{i:04d}",
                is_heavy_ml_or_audio=True,
            )
            guard.verify_gpu_training_session_receipt(signed, expected_sha256=digest, require_digest=True)
        elapsed = time.perf_counter() - t0
        self.assertLess(elapsed, 0.2, f"Linear-time validation exceeded 0.2s budget: {elapsed:.4f}s")


if __name__ == "__main__":
    unittest.main()
