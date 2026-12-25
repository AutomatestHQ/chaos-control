import os
import stat
import sys
import tempfile
import threading
import types
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from core import exploratory_seed_guard as esg  # noqa: E402
from core.exploratory_seed_guard import (  # noqa: E402
    MAX_APPROVALS,
    CampaignApprovalLease,
    ExploratorySeedGuard,
    evaluate_two_gate,
)


class ExploratorySeedGuardTest(unittest.TestCase):
    def test_0600_permissions_and_non_repeating_draw(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "history.jsonl"
            g = ExploratorySeedGuard(p)
            r1 = g.draw_and_record(domain="ui", axis="palette", candidates=["navy", "slate", "ochre"])
            r2 = g.draw_and_record(domain="ui", axis="palette", candidates=["navy", "slate", "ochre"])
            self.assertNotEqual(r1.value, r2.value)
            if os.name == "posix":
                self.assertEqual(stat.S_IMODE(p.stat().st_mode), 0o600)
            with self.assertRaises(ValueError):
                ExploratorySeedGuard(p, limit=0)
            with self.assertRaises(ValueError):
                g.draw_and_record(domain="ui", axis="palette", candidates="navy")

    def test_corrupt_jsonl_lines_quarantined_fail_visibly(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "history.jsonl"
            p.write_text('{"domain":"d","axis":"a","value":"alpha"}\nNOT-JSON\n[]\n', encoding="utf-8")
            g = ExploratorySeedGuard(p)
            g.quarantine_path.write_text("OLD-CORRUPT", encoding="utf-8")
            entries, corrupt = g.load_entries(domain="d")
            self.assertEqual(len(entries), 1)
            self.assertEqual(corrupt, 2)
            res = g.draw_and_record(domain="d", axis="a", candidates=["alpha", "beta"])
            self.assertEqual(res.value, "beta")
            self.assertEqual(res.corrupt_lines_quarantined, 2)
            q_lines = g.quarantine_path.read_text(encoding="utf-8").splitlines()
            self.assertEqual(q_lines, ["OLD-CORRUPT", "NOT-JSON", "[]"])
            if os.name == "posix":
                self.assertEqual(stat.S_IMODE(g.quarantine_path.stat().st_mode), 0o600)

    def test_symlink_state_file_and_quarantine_refused(self) -> None:
        if os.name != "posix":
            self.skipTest("POSIX symlink test")
        with tempfile.TemporaryDirectory() as td:
            target = Path(td) / "real.jsonl"
            target.write_text("", encoding="utf-8")
            link = Path(td) / "link.jsonl"
            link.symlink_to(target)
            g = ExploratorySeedGuard(link)
            with self.assertRaises(OSError):
                g.draw_and_record(domain="d", axis="a", candidates=["one"])

            state = Path(td) / "state.jsonl"
            state.write_text("CORRUPT\n", encoding="utf-8")
            qlink = Path(td) / "state.jsonl.quarantine"
            qlink.symlink_to(target)
            g2 = ExploratorySeedGuard(state)
            with self.assertRaises(OSError):
                g2.draw_and_record(domain="d", axis="a", candidates=["one"])

    def test_concurrent_threads_no_lost_updates_and_windows_lock_retry(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "concurrent.jsonl"
            g = ExploratorySeedGuard(p, limit=100)
            errors: list[BaseException] = []

            def worker(idx: int) -> None:
                try:
                    for j in range(5):
                        g.draw_and_record(domain="par", axis="k", candidates=[f"c-{idx}-{j}", f"alt-{idx}-{j}"])
                except BaseException as exc:  # pragma: no cover
                    errors.append(exc)

            threads = [threading.Thread(target=worker, args=(i,)) for i in range(6)]
            for t in threads:
                t.start()
            for t in threads:
                t.join()
            self.assertEqual(errors, [])
            entries, corrupt = g.load_entries(domain="par")
            self.assertEqual(corrupt, 0)
            self.assertEqual(len(entries), 30)

        calls: list[tuple[int, int]] = []

        def fake_locking(fd: int, mode: int, nbytes: int) -> None:
            calls.append((mode, nbytes))
            if len(calls) == 1:
                raise OSError(13, "busy")

        fake_msvcrt = types.SimpleNamespace(LK_NBLCK=2, LK_UNLCK=0, locking=fake_locking)
        with tempfile.NamedTemporaryFile() as tf:
            with (
                mock.patch.object(esg.os, "name", "nt"),
                mock.patch.object(esg, "msvcrt", fake_msvcrt),
            ):
                esg._acquire_os_lock(tf.fileno(), timeout_s=2.0)
                esg._release_os_lock(tf.fileno())
        self.assertEqual(calls, [(2, 1), (2, 1), (0, 1)])

        # Non-retryable OSError (e.g. ENOSPC=28) must fail fast without spinning
        def fake_enospc(fd: int, mode: int, nbytes: int) -> None:
            raise OSError(28, "no space")

        with tempfile.NamedTemporaryFile() as tf:
            with (
                mock.patch.object(esg.os, "name", "nt"),
                mock.patch.object(esg, "msvcrt", types.SimpleNamespace(LK_NBLCK=2, LK_UNLCK=0, locking=fake_enospc)),
            ):
                with self.assertRaises(OSError) as exc_ctx:
                    esg._acquire_os_lock(tf.fileno(), timeout_s=5.0)
                self.assertEqual(exc_ctx.exception.errno, 28)

        with self.assertRaises(ValueError):
            evaluate_two_gate(
                goal="g",
                domain="d",
                axes=["a"],
                high_cost_ambiguity="false",  # type: ignore[arg-type]
            )

    def test_two_gate_contract_max_approvals_and_tamper_detection(self) -> None:
        plan = evaluate_two_gate(
            goal="Explore checkout error messages",
            domain="shaft-exploratory",
            axes=["tone", "layout"],
            avoid_list=["generic sorry"],
            high_cost_ambiguity=True,
        )
        self.assertIsNotNone(plan.gate1_question)
        self.assertEqual(plan.gate2_lease.approvals_used, MAX_APPROVALS)
        self.assertEqual(plan.gate2_lease.mid_run_prompts, 0)
        self.assertTrue(plan.gate2_lease.verify())

        for bad_kwargs in (
            {"approvals_used": 2},
            {"approvals_used": True},
            {"digest_sha256": "é" * 64},
            {"axes": "ab"},
        ):
            base = {
                "goal": plan.gate2_lease.goal,
                "domain": plan.gate2_lease.domain,
                "axes": plan.gate2_lease.axes,
                "avoid_list": plan.gate2_lease.avoid_list,
                "seed_commitment": plan.gate2_lease.seed_commitment,
                "approvals_used": plan.gate2_lease.approvals_used,
                "mid_run_prompts": plan.gate2_lease.mid_run_prompts,
                "digest_sha256": plan.gate2_lease.digest_sha256,
            }
            base.update(bad_kwargs)
            self.assertFalse(CampaignApprovalLease(**base).verify())  # type: ignore[arg-type]


if __name__ == "__main__":
    unittest.main()
