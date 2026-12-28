#!/usr/bin/env python3
"""Single-source GenerationEpochGuard AST lock, identity-sharing, and race tests (#100)."""

from __future__ import annotations

import ast
import base64
import shutil
import sys
import tempfile
import threading
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
DESKTOP_DIR = REPO_ROOT / "desktop-agent"
for _p in (str(REPO_ROOT), str(DESKTOP_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import chaos_desktop_daemon as desktop_daemon  # noqa: E402
import guide_hud as gh  # noqa: E402
import shaft_mcp_bridge as smb  # noqa: E402
from core.device_registry import DeviceRegistry  # noqa: E402
from scripts.ci import check_single_approval_law as csal  # noqa: E402
from security import chaos_crypto as cc  # noqa: E402


class GenerationEpochSingleSourceTests(unittest.TestCase):
    def _copy_runtime_tree(self, dst_root: Path) -> None:
        for rel in (
            *csal.RUNTIME_PYTHON_FILES,
            csal.PROTOCOL_MANIFEST_REL,
            csal.SKILL_MD_REL,
            csal.JAVA_VERIFIER_REL,
            csal.JAVA_ADAPTER_REL,
            csal.JAVA_SERVICE_REL,
            "core/__init__.py",
            "core/version.py",
            "security/__init__.py",
            "desktop-agent/__init__.py",
        ):
            src = REPO_ROOT / rel
            if not src.is_file():
                continue
            dst = dst_root / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src, dst)

    def test_repo_wide_ast_uniqueness(self) -> None:
        matches: list[tuple[str, str, int]] = []
        for py_path in sorted(REPO_ROOT.rglob("*.py")):
            rel = py_path.relative_to(REPO_ROOT).as_posix()
            if rel.startswith(("tests/", "relay-server/tests/", ".git/", "build/", "dist/")):
                continue
            tree = ast.parse(py_path.read_text(encoding="utf-8"), filename=rel)
            for node in ast.walk(tree):
                if isinstance(node, ast.ClassDef) and node.name.endswith("EpochGuard"):
                    matches.append((rel, node.name, node.lineno))

        self.assertEqual(len(matches), 1, msg=matches)
        self.assertEqual(matches[0][0], "security/chaos_crypto.py")
        self.assertEqual(matches[0][1], "GenerationEpochGuard")
        self.assertEqual(csal.audit_single_approval_law(REPO_ROOT), [])

    def test_ast_lock_rejects_duplicate_and_custom_epoch_guard_in_temp_tree(self) -> None:
        for rel, class_name in (
            ("desktop-agent/guide_hud.py", "GenerationEpochGuard"),
            ("desktop-agent/shaft_mcp_bridge.py", "CustomEpochGuard"),
        ):
            with self.subTest(rel=rel, class_name=class_name):
                with tempfile.TemporaryDirectory() as td:
                    tmp_root = Path(td)
                    self._copy_runtime_tree(tmp_root)
                    target = tmp_root / rel
                    target.write_text(
                        target.read_text(encoding="utf-8") + f"\n\nclass {class_name}:\n    pass\n",
                        encoding="utf-8",
                    )
                    errs = csal.audit_single_approval_law(tmp_root)
                    self.assertTrue(
                        any(rel in e and class_name in e for e in errs),
                        msg=errs,
                    )

        with tempfile.TemporaryDirectory() as td:
            tmp_root = Path(td)
            self._copy_runtime_tree(tmp_root)
            crypto_p = tmp_root / "security/chaos_crypto.py"
            crypto_p.write_text(
                crypto_p.read_text(encoding="utf-8") + "\n\nclass GenerationEpochGuard:\n    pass\n",
                encoding="utf-8",
            )
            errs = csal.audit_single_approval_law(tmp_root)
            self.assertTrue(
                any("exactly once" in e and "found 2" in e for e in errs),
                msg=errs,
            )

    def test_epoch_guard_identity_sharing_across_constructor_permutations(self) -> None:
        self.assertIs(gh.GenerationEpochGuard, cc.GenerationEpochGuard)

        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            secrets_dir = td_p / "secrets"
            bus_root = td_p / "bus"
            ws_root = td_p / "ws"
            ws_root.mkdir()
            vault = cc.generate_owner_vault(secrets_dir, owner_identifier="owner@example.com")
            registry = DeviceRegistry(vault)
            _, desk_spki = cc.generate_p256_keypair()
            desk_entry = registry.enroll_device(
                slot="desktop",
                nickname="workstation",
                platform="linux",
                device_spki_b64=base64.b64encode(desk_spki).decode("ascii"),
            )

            # Permutation 1: StandaloneDesktopDaemon auto-creates GuideHudController
            d_auto = desktop_daemon.StandaloneDesktopDaemon(
                nickname="workstation",
                secrets_dir=secrets_dir,
                bus_root=bus_root,
                workspace_roots=[ws_root],
                mock_backend=True,
            )
            try:
                self.assertIsNotNone(d_auto.guide_hud)
                self.assertIs(d_auto.guide_hud.epoch_guard, d_auto.executor.epoch_guard)
                self.assertIs(type(d_auto.executor.epoch_guard), cc.GenerationEpochGuard)
                self.assertIs(type(d_auto.guide_hud.epoch_guard), gh.GenerationEpochGuard)
            finally:
                d_auto.close_clients()
                d_auto._exec_pool.shutdown(wait=True)

            # Permutation 2: StandaloneDesktopDaemon with pre-supplied HUD (default guard)
            hud_default = gh.GuideHudController(enable_tk=False)
            d_hud = desktop_daemon.StandaloneDesktopDaemon(
                nickname="workstation",
                secrets_dir=secrets_dir,
                bus_root=bus_root,
                workspace_roots=[ws_root],
                mock_backend=True,
                guide_hud=hud_default,
            )
            try:
                self.assertIs(d_hud.guide_hud, hud_default)
                self.assertIs(d_hud.guide_hud.epoch_guard, hud_default.epoch_guard)
                self.assertIs(d_hud.executor.epoch_guard, hud_default.epoch_guard)
                self.assertIs(type(d_hud.executor.epoch_guard), cc.GenerationEpochGuard)
            finally:
                d_hud.close_clients()
                d_hud._exec_pool.shutdown(wait=True)

            # Permutation 3: StandaloneDesktopDaemon with pre-supplied HUD & explicit guard
            explicit_guard = gh.GenerationEpochGuard(initial_epoch=5)
            hud_explicit = gh.GuideHudController(epoch_guard=explicit_guard, enable_tk=False)
            d_explicit = desktop_daemon.StandaloneDesktopDaemon(
                nickname="workstation",
                secrets_dir=secrets_dir,
                bus_root=bus_root,
                workspace_roots=[ws_root],
                mock_backend=True,
                guide_hud=hud_explicit,
            )
            try:
                self.assertIs(d_explicit.guide_hud.epoch_guard, explicit_guard)
                self.assertIs(d_explicit.executor.epoch_guard, explicit_guard)
                self.assertEqual(d_explicit.executor.epoch_guard.current(), 5)
            finally:
                d_explicit.close_clients()
                d_explicit._exec_pool.shutdown(wait=True)

            # Permutation 4: DesktopBatchExecutor direct constructor permutations
            hud_a = gh.GuideHudController(enable_tk=False)
            exe_from_hud = smb.DesktopBatchExecutor(
                nickname="workstation",
                device_spki_sha256=str(desk_entry["spki_sha256"]),
                allowed_workspace_roots=[ws_root],
                mock_backend=True,
                guide_hud=hud_a,
            )
            self.assertIs(exe_from_hud.epoch_guard, hud_a.epoch_guard)

            hud_b = gh.GuideHudController(enable_tk=False)
            override_guard = cc.GenerationEpochGuard(initial_epoch=9)
            exe_override = smb.DesktopBatchExecutor(
                nickname="workstation",
                device_spki_sha256=str(desk_entry["spki_sha256"]),
                allowed_workspace_roots=[ws_root],
                mock_backend=True,
                guide_hud=hud_b,
                epoch_guard=override_guard,
            )
            self.assertIs(exe_override.epoch_guard, override_guard)
            self.assertIs(hud_b.epoch_guard, override_guard)

            exe_standalone = smb.DesktopBatchExecutor(
                nickname="workstation",
                device_spki_sha256=str(desk_entry["spki_sha256"]),
                allowed_workspace_roots=[ws_root],
                mock_backend=True,
            )
            self.assertIs(type(exe_standalone.epoch_guard), cc.GenerationEpochGuard)

    def test_concurrent_bump_takeover_and_validate_step_monotonic(self) -> None:
        guard = cc.GenerationEpochGuard(initial_epoch=1)
        bumpers = 4
        validators = 4
        iters = 200
        barrier = threading.Barrier(bumpers + validators)
        done = threading.Event()
        bump_results: list[list[int]] = [[] for _ in range(bumpers)]
        failures: list[BaseException] = []
        fail_lock = threading.Lock()
        stale_rejections = [0] * validators

        def _record_failure(exc: BaseException) -> None:
            with fail_lock:
                failures.append(exc)

        def _bumper(idx: int) -> None:
            try:
                barrier.wait(timeout=10.0)
                local_epochs: list[int] = []
                for _ in range(iters):
                    ep = guard.bump_takeover()
                    if local_epochs and ep <= local_epochs[-1]:
                        raise AssertionError(f"Non-monotonic epoch: {local_epochs[-1]} -> {ep}")
                    local_epochs.append(ep)
                bump_results[idx] = local_epochs
            except BaseException as exc:  # pragma: no cover - surfaced by self.assertEqual(failures, [])
                _record_failure(exc)

        def _validator(idx: int) -> None:
            try:
                barrier.wait(timeout=10.0)
                rejected = 0
                prev_seen = 0
                while not done.is_set() or rejected < iters:
                    seen = guard.current()
                    if seen < prev_seen:
                        raise AssertionError(f"current() regressed: {prev_seen} -> {seen}")
                    prev_seen = seen
                    stale = seen - 1
                    try:
                        guard.validate_step({"generation_epoch": stale})
                        raise AssertionError(f"Accepted stale epoch {stale} when observed={seen}")
                    except cc.ChaosSecurityError as err:
                        if err.code != "GENERATION_EPOCH_STALE":
                            raise
                        rejected += 1
                    guard.validate_step({"generation_epoch": seen + 1_000_000})
                stale_rejections[idx] = rejected
            except BaseException as exc:  # pragma: no cover - surfaced by self.assertEqual(failures, [])
                _record_failure(exc)

        bumper_threads = [threading.Thread(target=_bumper, args=(i,)) for i in range(bumpers)]
        validator_threads = [threading.Thread(target=_validator, args=(i,)) for i in range(validators)]
        for t in (*bumper_threads, *validator_threads):
            t.start()
        for t in bumper_threads:
            t.join(timeout=15.0)
            self.assertFalse(t.is_alive())
        done.set()
        for t in validator_threads:
            t.join(timeout=15.0)
            self.assertFalse(t.is_alive())

        self.assertEqual(failures, [])
        all_epochs = [ep for seq in bump_results for ep in seq]
        expected_final = 1 + bumpers * iters
        self.assertEqual(guard.current(), expected_final)
        self.assertEqual(sorted(all_epochs), list(range(2, expected_final + 1)))
        self.assertTrue(all(c >= iters for c in stale_rejections), msg=stale_rejections)

        for stale_ep in (0, 1, expected_final - 1):
            with self.assertRaises(cc.ChaosSecurityError) as ctx:
                guard.validate_step({"generation_epoch": stale_ep})
            self.assertEqual(ctx.exception.code, "GENERATION_EPOCH_STALE")
        guard.validate_step({"generation_epoch": expected_final})
        self.assertTrue(guard.is_current(expected_final))
        self.assertFalse(guard.is_current(expected_final - 1))


if __name__ == "__main__":
    unittest.main()
