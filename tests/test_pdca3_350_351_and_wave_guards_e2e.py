"""PDCA-3 Real E2E Suite for #350, #351, and Wired Wave Guards (#352, #354, #355, #360-#363)."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))
DESKTOP_DIR = REPO_ROOT / "desktop-agent"
if str(DESKTOP_DIR) not in sys.path:
    sys.path.insert(0, str(DESKTOP_DIR))

import gpu_readiness  # noqa: E402
import kernel_sandbox_runner as ksr  # noqa: E402
from core import agent_done_receipt_and_lease_tamper_guard as sky_guard  # noqa: E402
from core import mobile_back_gesture_and_diagnostics_contract as cvx_guard  # noqa: E402
from core import trace_workshop_sandbox_and_alias_guard as ovm_guard  # noqa: E402
from scripts.ci import check_single_approval_law as single_law_ci  # noqa: E402
from scripts.ci import verify_desktop_bundle as bundle_ci  # noqa: E402
from security import chaos_crypto  # noqa: E402


def _bwrap_live() -> bool:
    exe = shutil.which("bwrap")
    if not exe or not shutil.which("prlimit") or not sys.platform.startswith("linux"):
        return False
    try:
        r = subprocess.run(
            [exe, "--unshare-user", "--ro-bind", "/", "/", "--", "true"],
            capture_output=True,
            timeout=10,
            check=False,
        )
        return r.returncode == 0
    except OSError:
        return False


class Pdca3Issue350AndroidReliabilityE2ETests(unittest.TestCase):
    def test_01_jdk17_virtual_display_90s_watchdog_rollover_and_recovery(self) -> None:
        javac = shutil.which("javac")
        java_bin = shutil.which("java")
        self.assertIsNotNone(javac, "javac required for JDK 17 VirtualDisplayWatchdog verification")
        self.assertIsNotNone(java_bin, "java required for JDK 17 VirtualDisplayWatchdog verification")

        vd_java = REPO_ROOT / "android-app/src/main/java/org/automatest/chaoscontrol/VirtualDisplayWatchdog.java"
        hints_java = REPO_ROOT / "android-app/src/main/java/org/automatest/chaoscontrol/MobileCommandHints.java"

        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            classes_dir = td_path / "classes"
            classes_dir.mkdir()
            driver = td_path / "WatchdogRecoveryDriver.java"
            driver.write_text(
                """import java.util.*;
import java.util.concurrent.atomic.*;
import org.automatest.chaoscontrol.MobileCommandHints;
import org.automatest.chaoscontrol.VirtualDisplayWatchdog;

public class WatchdogRecoveryDriver {
    public static void main(String[] args) {
        List<String> events = new ArrayList<>();
        AtomicBoolean alive = new AtomicBoolean(true);
        VirtualDisplayWatchdog wd = new VirtualDisplayWatchdog(
                pid -> alive.get(),
                () -> {
                    events.add("ime_restore");
                    throw new RuntimeException("simulated IME failure");
                },
                () -> events.add("release_displays"));

        // 1. Live client registered -> tick does not reap
        wd.noteClient(4242);
        if (wd.tick(true)) throw new AssertionError("Live client should not be reaped");
        if (wd.reapCount() != 0) throw new AssertionError("reapCount must remain 0");

        // 2. Client SIGKILLed -> tick reaps once, IME restore runs before release even on exception
        alive.set(false);
        if (!wd.tick(true)) throw new AssertionError("Dead client must trigger reap");
        if (wd.tick(true)) throw new AssertionError("Reap must be idempotent");
        if (wd.reapCount() != 1) throw new AssertionError("reapCount expected 1, got " + wd.reapCount());
        if (!events.equals(Arrays.asList("ime_restore", "release_displays"))) {
            throw new AssertionError("Unexpected cleanup order: " + events);
        }

        // 3. Recovery: new client re-arms watchdog cleanly
        alive.set(true);
        wd.noteClient(5151);
        if (wd.clientPid() != 5151) throw new AssertionError("Re-armed clientPid mismatch");

        // 4. Orphan sweep detects leaked chaos-vd-* displays on startup
        List<VirtualDisplayWatchdog.DisplayInfo> disps = Arrays.asList(
                new VirtualDisplayWatchdog.DisplayInfo(239, VirtualDisplayWatchdog.displayName("bg-1")),
                new VirtualDisplayWatchdog.DisplayInfo(240, VirtualDisplayWatchdog.displayName("bg-2")),
                new VirtualDisplayWatchdog.DisplayInfo(0, "Built-in Screen"));
        List<Integer> orphans = VirtualDisplayWatchdog.orphanSweep(disps, Collections.singleton(240));
        if (!orphans.equals(Collections.singletonList(239))) {
            throw new AssertionError("Expected orphan [239], got " + orphans);
        }

        // 5. 90s idle rollover: expired display -> EXPIRED_RELAUNCH_REQUIRED, auto_relaunch -> AUTO_RELAUNCH
        VirtualDisplayWatchdog.RolloverTracker rt = new VirtualDisplayWatchdog.RolloverTracker();
        rt.onBackgroundLaunched(239, "com.android.chrome");
        rt.onIdleExpired(239);
        VirtualDisplayWatchdog.RolloverTracker.Evaluation evNoAuto =
                rt.evaluateBackgroundAccess("tap", 239, false, false, false, false);
        if (evNoAuto.decision != VirtualDisplayWatchdog.RolloverTracker.Decision.EXPIRED_RELAUNCH_REQUIRED) {
            throw new AssertionError("Expected EXPIRED_RELAUNCH_REQUIRED, got " + evNoAuto.decision);
        }
        VirtualDisplayWatchdog.RolloverTracker.Evaluation evAuto =
                rt.evaluateBackgroundAccess("tap", 239, false, false, true, false);
        if (evAuto.decision != VirtualDisplayWatchdog.RolloverTracker.Decision.AUTO_RELAUNCH
                || !"com.android.chrome".equals(evAuto.lastPackage)) {
            throw new AssertionError("Expected AUTO_RELAUNCH for chrome, got " + evAuto.decision + "/" + evAuto.lastPackage);
        }
        VirtualDisplayWatchdog.RolloverTracker.Evaluation evBlocked =
                rt.evaluateBackgroundAccess("tap", 239, false, false, true, true);
        if (evBlocked.decision != VirtualDisplayWatchdog.RolloverTracker.Decision.EXPIRED_RELAUNCH_REQUIRED) {
            throw new AssertionError("Expected EXPIRED_RELAUNCH_REQUIRED for owner-blocked target, got " + evBlocked.decision);
        }
        rt.onBackgroundLaunched(240, "com.android.chrome");
        VirtualDisplayWatchdog.RolloverTracker.Evaluation evRecovered =
                rt.evaluateBackgroundAccess("tap", 240, true, true, false, false);
        if (evRecovered.decision != VirtualDisplayWatchdog.RolloverTracker.Decision.ALLOW) {
            throw new AssertionError("Expected ALLOW post-relaunch, got " + evRecovered.decision);
        }

        // 6. Mobile allowlist remediation hints remain non-empty & actionable
        if (!MobileCommandHints.mobileCommandHint("long_press").contains("long_press_ms")) {
            throw new AssertionError("Missing long_press hint");
        }
        if (!MobileCommandHints.blockedPackageHint("com.example.secret").contains("OwnerPolicy")) {
            throw new AssertionError("Missing OwnerPolicy hint");
        }
        System.out.println("WATCHDOG_RECOVERY_350_OK");
    }
}
""",
                encoding="utf-8",
            )
            comp = subprocess.run(
                [javac, "--release", "17", "-d", str(classes_dir), str(vd_java), str(hints_java), str(driver)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(comp.returncode, 0, f"javac failed:\n{comp.stderr}")
            run = subprocess.run(
                [java_bin, "-cp", str(classes_dir), "WatchdogRecoveryDriver"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(run.returncode, 0, f"java failed:\n{run.stderr}")
            self.assertIn("WATCHDOG_RECOVERY_350_OK", run.stdout)

    def test_02_no_silent_catches_in_a11y_and_tap_dispatchers(self) -> None:
        a11y_src = (
            REPO_ROOT / "android-app/src/main/java/org/automatest/chaoscontrol/ChaosAccessibilityService.java"
        ).read_text(encoding="utf-8")
        self.assertIn("MobileCommandHints.mobileCommandHint(cmd)", a11y_src)
        for decl in (
            "private int queryDefaultDisplayState()",
            "private List<AccessibilityWindowInfo> safeGetWindows()",
            "private JSONObject captureScreenshotCompat(",
        ):
            idx = a11y_src.index(decl)
            snippet = a11y_src[idx : idx + 1400]
            self.assertNotIn("catch (Throwable ignored)", snippet, f"Silent catch found in {decl}")

        bg_src = (
            REPO_ROOT / "android-app/src/main/java/org/automatest/chaoscontrol/ChaosBgUserService.java"
        ).read_text(encoding="utf-8")
        for decl in (
            "private A11yClickResult tryA11yClickWithAncestorDetailed(",
            "private String queryForegroundPackageOnDisplay(",
            "private Boolean queryHasWindowForPackage(",
        ):
            idx = bg_src.index(decl)
            snippet = bg_src[idx : idx + 1600]
            self.assertNotIn("catch (Throwable ignored)", snippet, f"Silent catch found in {decl}")

    def test_03_jdk17_text_insert_policy_and_keycombination_batch_contract(self) -> None:
        # Real pure-JDK-17 compilation & execution of ChaosControl's TextInsertPolicy + SwipeValidator + MobileCommandHints
        javac = shutil.which("javac")
        java_bin = shutil.which("java")
        self.assertIsNotNone(javac)
        self.assertIsNotNone(java_bin)
        tip_java = REPO_ROOT / "android-app/src/main/java/org/automatest/chaoscontrol/TextInsertPolicy.java"
        hints_java = REPO_ROOT / "android-app/src/main/java/org/automatest/chaoscontrol/MobileCommandHints.java"
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            classes_dir = td_path / "classes"
            classes_dir.mkdir()
            driver = td_path / "TextPolicyDriver.java"
            driver.write_text(
                """package org.automatest.chaoscontrol;

import java.util.List;

public class TextPolicyDriver {
    public static void main(String[] args) {
        if (!TextInsertPolicy.canRewrite(false, true)) {
            throw new AssertionError("Expected non-password editable field to allow rewrite");
        }
        if (TextInsertPolicy.canRewrite(true, true)) {
            throw new AssertionError("Password field must refuse blind rewrite");
        }
        List<String> pastePlan = TextInsertPolicy.planMethods(true, true);
        if (pastePlan.isEmpty() || !"paste".equals(pastePlan.get(0))) {
            throw new AssertionError("Expected paste-first plan for large CodeMirror buffers, got " + pastePlan);
        }
        if (!MobileCommandHints.mobileCommandHint("replace_text").contains("replace_existing=true")) {
            throw new AssertionError("Missing replace_text hint");
        }
        if (!MobileCommandHints.mobileCommandHint("select_all").contains("select_all=true")) {
            throw new AssertionError("Missing select_all hint");
        }
        System.out.println("TEXT_POLICY_350_OK");
    }
}
""",
                encoding="utf-8",
            )
            comp = subprocess.run(
                [javac, "--release", "17", "-d", str(classes_dir), str(tip_java), str(hints_java), str(driver)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(comp.returncode, 0, f"javac failed:\n{comp.stderr}")
            run = subprocess.run(
                [java_bin, "-cp", str(classes_dir), "org.automatest.chaoscontrol.TextPolicyDriver"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(run.returncode, 0, f"java failed:\n{run.stderr}")
            self.assertIn("TEXT_POLICY_350_OK", run.stdout)

        # Verify ChaosControl Python validator accepts real Ctrl+A keycombination + replace_existing batch
        cm_batch = {
            "steps": [
                {"cmd": "key", "keycode": 29, "meta": ["ctrl"]},
                {"cmd": "type", "text": "/* CM5_CM6_BUFFER */", "replace_existing": True, "select_all_fallback": True},
            ]
        }
        chaos_crypto.validate_task_commands_v3(cm_batch, "mobile")
        with self.assertRaises(Exception):
            chaos_crypto.validate_task_commands_v3({"cmd": "long_press", "x": 10, "y": 20}, "mobile")


class Pdca3Issue351CiAppleAndBwrapE2ETests(unittest.TestCase):
    def test_01_single_approval_law_python_java_swift_parity_and_ci_stability(self) -> None:
        self.assertEqual(chaos_crypto.MAX_APPROVALS, 1)
        swift_path = REPO_ROOT / "ios-companion-app/ChaosControlIOS/Bridge/ChaosCompanionBridgeContract.swift"
        self.assertTrue(swift_path.is_file())
        swift_src = swift_path.read_text(encoding="utf-8")
        self.assertIn('appDisplayName: String = "Chaos Control"', swift_src)
        self.assertIn("maxApprovals: Int = 1", swift_src)
        self.assertIn("midRunApprovalsAllowed: Int = 0", swift_src)
        self.assertIn("postRunApprovalsAllowed: Int = 0", swift_src)
        self.assertIn('midRunApprovalPolicy: String = "FORBIDDEN"', swift_src)
        self.assertIn('postRunApprovalPolicy: String = "FORBIDDEN"', swift_src)
        self.assertIn("CaliberTokens.resolve(dark: dark)", swift_src)
        self.assertIn("CaliberControlMeta.iosFittsMinPt", swift_src)

        # Ensure every Swift Phase-0 op is inside Python's PHASE0_READONLY_OPS (zero mutating opcodes)
        m = re.search(r"phase0ReadonlyOps:\s*Set<String>\s*=\s*\[(.*?)\]", swift_src, re.DOTALL)
        self.assertIsNotNone(m)
        swift_ops = set(re.findall(r'"([^"]+)"', m.group(1)))
        self.assertTrue(swift_ops, "Swift phase0ReadonlyOps must be non-empty")
        self.assertTrue(
            swift_ops.issubset(chaos_crypto.PHASE0_READONLY_OPS),
            f"Swift Phase-0 ops not in Python PHASE0_READONLY_OPS: {swift_ops - chaos_crypto.PHASE0_READONLY_OPS}",
        )

        # CI stability checks (#351 / #389)
        ci_yml = (REPO_ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
        ci_apple_yml = (REPO_ROOT / ".github/workflows/ci-apple.yml").read_text(encoding="utf-8")
        self.assertIn("cancel-in-progress: ${{ github.event_name == 'pull_request' }}", ci_yml)
        self.assertNotIn("runs-on: macos-", ci_yml)
        self.assertIn("cancel-in-progress: ${{ github.event_name == 'pull_request' }}", ci_apple_yml)
        self.assertNotIn("runs-on: macos-latest", ci_apple_yml)
        self.assertIn("ChaosCompanionBridgeContract.swift", ci_apple_yml)
        self.assertIn("ChaosTransportPersistenceContract.swift", ci_apple_yml)
        self.assertIn("CaliberControlKit.swift", ci_apple_yml)

    @unittest.skipUnless(_bwrap_live(), "bwrap with unprivileged userns + prlimit required")
    def test_02_bwrap_fhs_isolation_outside_tmp_and_bridge_ro_bind(self) -> None:
        # Create workspace & helper outside /tmp so --tmpfs /tmp never shadows them.
        with tempfile.TemporaryDirectory(dir=os.path.expanduser("~")) as ws, \
                tempfile.TemporaryDirectory(dir=os.path.expanduser("~")) as home:
            helper = Path(ws) / "helper.py"
            helper.write_text("VALUE = 'OUTSIDE_TMP_VISIBLE'\n", encoding="utf-8")
            manifest = {
                "steps": [{"id": "s1", "depends_on": [], "fan_in_row_ids": ["r1"]}],
                "network_egress": False,
                "host_mounts": (),
                "credentials_injected": False,
                "trace_count": 50,
                "batch_rows": 50,
                "requires_global_sort_or_dedup": False,
                "expanded_jsonl_mb": 4.0,
                "scratch_mb": 32.0,
            }
            trace_file = Path(ws) / "trace.jsonl"
            trace_file.write_text('{"span":"ok"}\n', encoding="utf-8")

            profile = ksr.build_airgapped_workshop_profile(
                [ws],
                manifest=manifest,
                trace_file_path=str(trace_file),
                home=home,
            )
            self.assertTrue(profile["ok"])
            self.assertTrue(profile["unshare_net"])
            self.assertEqual(profile["max_approvals"], 1)

            runner: ksr.KernelSandboxRunner = profile["runner"]
            probe = (
                f"import os, sys; sys.path.insert(0, {ws!r}); import helper; "
                "open('/tmp/private_probe', 'w').write('ok'); "
                "print(helper.VALUE, os.path.exists('/tmp/private_probe'))"
            )
            proc = runner.spawn(
                [sys.executable, "-c", probe],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                stdin=subprocess.DEVNULL,
                text=True,
            )
            out, err = proc.communicate(timeout=45)
            self.assertEqual(proc.returncode, 0, err)
            self.assertIn("OUTSIDE_TMP_VISIBLE True", out)
            self.assertFalse(Path("/tmp/private_probe").exists(), "Sandbox /tmp leaked to host /tmp")

            # Verify bwrap_argv emits explicit --ro-bind for BRIDGE_SCRIPT when repo lives under /tmp
            sock_path = Path(ws) / "proxy.sock"
            net_runner = ksr.KernelSandboxRunner(
                [ws],
                network=True,
                allowed_domains=("example.com",),
                proxy_socket=sock_path,
                home=home,
            )
            net_runner._seccomp_fd = 99
            argv = net_runner.bwrap_argv(["true"])
            if str(ksr.BRIDGE_SCRIPT).startswith("/tmp/"):
                expected_slice = ["--ro-bind", str(ksr.BRIDGE_SCRIPT), str(ksr.BRIDGE_SCRIPT)]
                self.assertTrue(
                    any(argv[i : i + 3] == expected_slice for i in range(len(argv) - 2)),
                    f"Missing --ro-bind for /tmp BRIDGE_SCRIPT in {argv}",
                )
            else:
                self.assertIn(str(ksr.BRIDGE_SCRIPT), argv)


class Pdca3WaveGuardsLiveWiringTests(unittest.TestCase):
    def test_01_all_seven_wave_modules_registered_in_ci_and_bundle(self) -> None:
        new_mods = (
            "core/byte_cap_media_and_clipboard_guard.py",
            "core/vr_cinema_intent_and_gpu_offload_guard.py",
            "core/mobile_back_gesture_and_diagnostics_contract.py",
            "core/strata_runtime_canary_and_failover_guard.py",
            "core/trace_workshop_sandbox_and_alias_guard.py",
            "core/eval_sandbox_and_trajectory_guard.py",
            "core/agent_done_receipt_and_lease_tamper_guard.py",
        )
        for rel in new_mods:
            self.assertTrue((REPO_ROOT / rel).is_file(), f"Missing {rel}")
            self.assertEqual(single_law_ci.RUNTIME_PYTHON_FILES.count(rel), 1, f"Not registered once in single_law: {rel}")
            self.assertEqual(bundle_ci.REQUIRED_CORE_FILES.count(rel), 1, f"Not registered once in bundle: {rel}")

    def test_02_workstation_guard_preflight_live_wiring(self) -> None:
        ok_res = gpu_readiness.evaluate_workstation_guard_preflight(
            requested_cores=(0, 1, 2, 3),
            projected_peak_vram_mib=3800,
            resident_vram_mib=2400,
            free_vram_mib=2048,
            gpu_temp_c=72.0,
            canary_passed=True,
            cuda_no_sysmem_fallback=True,
            op13_healthy=True,
        )
        self.assertTrue(ok_res["ok"], ok_res)
        self.assertEqual(ok_res["cinema_offload"]["execution_target"], "workstation_pcvr_90hz")
        self.assertEqual(ok_res["strata_canary"]["status"], "HEALTHY")

        bad_res = gpu_readiness.evaluate_workstation_guard_preflight(
            requested_cores=(0, 1, 2, 3),
            projected_peak_vram_mib=5470,
            resident_vram_mib=4500,
            free_vram_mib=120,
            gpu_temp_c=91.5,
            canary_passed=False,
            cuda_no_sysmem_fallback=False,
            op13_healthy=True,
        )
        self.assertFalse(bad_res["ok"])
        self.assertEqual(bad_res["cinema_offload"]["execution_target"], "mobile_local_60hz_fallback")
        self.assertEqual(bad_res["strata_canary"]["status"], "FAILOVER_OP13")

    def test_03_workshop_preflight_rejects_symlink_trace_and_done_gate_checks_end_to_end(self) -> None:
        with tempfile.TemporaryDirectory(dir=os.path.expanduser("~")) as ws:
            real_trace = Path(ws) / "real.jsonl"
            real_trace.write_text("{}\n", encoding="utf-8")
            sym_trace = Path(ws) / "sym.jsonl"
            os.symlink(real_trace, sym_trace)
            manifest = {
                "steps": [{"id": "s1", "depends_on": [], "fan_in_row_ids": ["r1"]}],
                "network_egress": False,
                "host_mounts": (),
                "credentials_injected": False,
                "trace_count": 10,
                "batch_rows": 10,
                "requires_global_sort_or_dedup": False,
                "expanded_jsonl_mb": 1.0,
                "scratch_mb": 10.0,
            }
            with self.assertRaisesRegex(ValueError, "symlink_rejected"):
                ksr.build_airgapped_workshop_profile([ws], manifest=manifest, trace_file_path=str(sym_trace))

            # #355 edge-back swipe + diagnostics harvest + #363 done-gate receipt file invariants
            swipe = cvx_guard.build_immersive_edge_back_swipe(2400, 1080, density=3.0, edge="left", duration_ms=220)
            self.assertEqual(swipe.to_step_dict()["cmd"], "ui.swipe")
            harvest = cvx_guard.normalize_harvested_diagnostics_bundle(
                json.dumps({"kind": "exit_info", "exit_reason": "REASON_SIGNALED", "status": 9})
            )
            self.assertEqual(harvest["actionable_exits"], 1)

            receipt = {
                "head_sha": "deadbeef",
                "status": "PASS",
                "test_budget_seconds": 60,
                "elapsed_seconds": 15,
            }
            receipt["sha256"] = sky_guard.compute_receipt_digest(receipt)
            self.assertTrue(sky_guard.verify_done_receipt(receipt, "deadbeef")["passed"])
            rcpt_file = Path(ws) / "done_receipt.json"
            rcpt_file.write_text(json.dumps(receipt), encoding="utf-8")
            os.chmod(rcpt_file, 0o600)
            self.assertTrue(sky_guard.check_receipt_file_invariants(str(rcpt_file))["passed"])
            self.assertTrue(
                ovm_guard.authorize_local_training_or_alias_switch(
                    resident_vram_mib=2000,
                    adapter_job_vram_mib=2000,
                    gpu_temp_c=72.0,
                    approvals_requested=1,
                    has_signed_campaign_lease=True,
                    switching_active_alias=True,
                    reload_and_benchmark_verified=True,
                )
            )

    def test_04_r1_adversarial_security_regressions(self) -> None:
        from core import byte_cap_media_and_clipboard_guard as vsk_guard
        from core import strata_runtime_canary_and_failover_guard as str_guard
        from core import vr_cinema_intent_and_gpu_offload_guard as cmc_guard

        # P1 #1: workshop profile rejects privileged, non-loopback bind, missing driver, and cannot accept rlimits override
        base_manifest = {
            "steps": [{"id": "s1", "depends_on": [], "fan_in_row_ids": ["r1"]}],
            "network_egress": False,
            "host_mounts": (),
            "credentials_injected": False,
            "trace_count": 10,
            "batch_rows": 10,
            "requires_global_sort_or_dedup": False,
            "expanded_jsonl_mb": 1.0,
            "scratch_mb": 10.0,
        }
        with tempfile.TemporaryDirectory(dir=os.path.expanduser("~")) as ws:
            with self.assertRaises(ksr.SandboxError):
                ksr.build_airgapped_workshop_profile([ws], manifest={**base_manifest, "privileged": True})
            with self.assertRaises(ksr.SandboxError):
                ksr.build_airgapped_workshop_profile([ws], manifest={**base_manifest, "bind_host": "0.0.0.0"})
            with self.assertRaises(ksr.SandboxError):
                ksr.build_airgapped_workshop_profile([ws], manifest=base_manifest, driver_available=False)
            with self.assertRaises(TypeError):
                ksr.build_airgapped_workshop_profile([ws], manifest=base_manifest, rlimits={})  # type: ignore[call-arg]

            # P1 #3: FIFO non-blocking rejection (never hangs)
            fifo_path = Path(ws) / "pipe.fifo"
            os.mkfifo(fifo_path)
            with self.assertRaisesRegex(ValueError, "non_regular_file_rejected"):
                ovm_guard.validate_trace_ingest_file(str(fifo_path))
            self.assertFalse(vsk_guard.validate_offline_evidence_file(fifo_path).allowed)

        # P1 #2 + P2 #8: scrubber preserves HH:MM:SS, scrubs token=abc, JSON keys, escaped paths, full IPv6, non-int status
        ts_clean = cvx_guard.scrub_diagnostic_text("at 07:36:25 token=topsecret fe80::1234:5678")
        self.assertIn("07:36:25", ts_clean)
        self.assertNotIn("topsecret", ts_clean)
        self.assertNotIn("5678", ts_clean)
        escaped_line = (
            '{"time":"07:36:25","token":"my_secret","path":"\\/storage\\/emulated\\/0\\/clip.mkv",'
            '"email":"u\\u0040example.com","exit_reason":"REASON_SIGNALED","status":"SIGKILL"}'
        )
        harv = cvx_guard.normalize_harvested_diagnostics_bundle(escaped_line)
        dumped = json.dumps(harv)
        self.assertIn("07:36:25", dumped)
        self.assertNotIn("my_secret", dumped)
        self.assertNotIn("/storage/emulated/0", dumped)
        self.assertNotIn("u@example.com", dumped)

        # P1 #3 + P2 #6 + P2 #7: NaN/negative/bool fail-closed, duplicate step ID, normpath CI tamper
        with self.assertRaises(ValueError):
            ovm_guard.validate_airgapped_workshop_package({**base_manifest, "expanded_jsonl_mb": float("nan")})
        with self.assertRaises(ValueError):
            ovm_guard.validate_airgapped_workshop_package(
                {**base_manifest, "steps": [{"id": "s1", "depends_on": []}, {"id": "s1", "depends_on": []}]}
            )
        with self.assertRaises(ValueError):
            ovm_guard.authorize_local_training_or_alias_switch(
                resident_vram_mib=-1000,
                adapter_job_vram_mib=2000,
                gpu_temp_c=float("nan"),
                approvals_requested=1,
                has_signed_campaign_lease=True,
                switching_active_alias=False,
                reload_and_benchmark_verified=True,
            )
        self.assertFalse(cmc_guard.evaluate_workstation_cinema_offload_budget(resident_vram_mib=1000, gpu_temp_c=float("nan"))["ok"])
        self.assertFalse(sky_guard.validate_base_done_gate_policy({"max_approvals": 1}, {"max_approvals": True, "zero_pii_required": True, "safe_fs_o_nofollow_required": True})["passed"])
        self.assertFalse(sky_guard.verify_done_receipt({"head_sha": "abc", "status": "PASS", "test_budget_seconds": 10, "elapsed_seconds": float("nan"), "sha256": "0" * 64}, "abc")["passed"])
        self.assertFalse(sky_guard.detect_ci_law_script_tampering(["scripts/ci/../ci/check_single_approval_law.py"])["passed"])

        # P1 #4: split GGUF rejects backslash traversal, absolute paths, and NUL
        for bad_path in ("models\\..\\evil.gguf", "/etc/passwd", "C:\\evil.gguf", "a\x00b.gguf"):
            ok_g, _reasons = str_guard.validate_split_gguf_manifest(
                split_paths=[bad_path], declared_tensor_count=10, observed_tensor_count=10
            )
            self.assertFalse(ok_g, f"Expected split GGUF rejection for {bad_path!r}")

        # R2 regressions: quoted secrets, IPv4-mapped IPv6, NaN/bool/truthy-string bypasses, LOG_TAG check
        from core import eval_sandbox_and_trajectory_guard as fag_guard

        r2_scrub = cvx_guard.scrub_diagnostic_text(
            'password="hunter2" token: "abc123" Authorization: Bearer eyJhbGci.123 Authorization: Basic dXNlcjpwYXNz ::ffff:192.0.2.128 /Users/example/secret.mkv'
        )
        self.assertNotIn("hunter2", r2_scrub)
        self.assertNotIn("abc123", r2_scrub)
        self.assertNotIn("eyJhbGci", r2_scrub)
        self.assertNotIn("dXNlcjpwYXNz", r2_scrub)
        self.assertNotIn("192.0.2.128", r2_scrub)
        self.assertNotIn(".0.2.128", r2_scrub)
        self.assertNotIn("/Users/example", r2_scrub)

        self.assertFalse(vsk_guard.validate_shared_workstation_budget([0], float("nan")).allowed)  # type: ignore[arg-type]
        self.assertFalse(vsk_guard.evaluate_clipboard_auto_copy("false", False, 10).allowed)  # type: ignore[arg-type]
        self.assertFalse(vsk_guard.validate_offline_evidence_file("/dev/null", max_bytes=float("nan")).allowed)  # type: ignore[arg-type]
        self.assertFalse(cmc_guard.validate_android_media_open_intent("content://org.example.provider/v.mkv", "video/x-matroska", file_size_bytes=float("nan"), grant_read_uri_permission="false", approvals_requested=float("nan"))["ok"])  # type: ignore[arg-type]
        self.assertFalse(cmc_guard.evaluate_workstation_cinema_offload_budget(resident_vram_mib=float("nan"))["ok"])  # type: ignore[arg-type]
        self.assertEqual(str_guard.evaluate_startup_canary(canary_passed="false", cuda_no_sysmem_fallback=True, used_vram_mib=float("nan"), free_vram_mib=1024, op13_healthy=False).status, "ROLLBACK")  # type: ignore[arg-type]
        self.assertFalse(str_guard.validate_split_gguf_manifest(split_paths=["a.gguf"], declared_tensor_count=True, observed_tensor_count=True)[0])  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            fag_guard.compute_active_second_lease([("active", float("nan"))])  # type: ignore[list-item]
        with self.assertRaises(ValueError):
            fag_guard.compute_active_second_lease([("active", 1000)], rate_usd_per_active_hour=float("inf"))
        self.assertFalse(sky_guard.verify_done_receipt({"head_sha": "abc", "status": "PASS", "test_budget_seconds": 10, "sha256": "é" * 64}, "abc")["passed"])
        self.assertFalse(sky_guard.detect_ci_law_script_tampering([], "+ MAX_APPROVALS: int = 3")["passed"])

        # R2 P0 guard: verify ChaosBgUserService uses LOG_TAG (never undefined TAG)
        bg_src = (REPO_ROOT / "android-app/src/main/java/org/automatest/chaoscontrol/ChaosBgUserService.java").read_text(encoding="utf-8")
        self.assertNotIn("Log.w(TAG,", bg_src)
        self.assertIn("Log.w(LOG_TAG,", bg_src)


if __name__ == "__main__":
    unittest.main()
