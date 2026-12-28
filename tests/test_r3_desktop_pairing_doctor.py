#!/usr/bin/env python3
"""
test_r3_desktop_pairing_doctor.py - Round 3 verification suite (#28, remainder of #30):
  1. 4-way allowlist parity for ui.drag, ui.double_tap, ui.long_press (mutating-only) + pure-JDK-17 adapter normalization
  2. Fail-closed desktop backends, _LINUX_ATSPI_SCRIPT redaction/actions/focus_stolen, _WINDOWS_UIA_SCRIPT walk/no-Bypass, _MACOS_AX_SCRIPT ui_tree/TCC
  3. Unified desktop helpers (compact_desktop_tree, norm1000, clipboard paste-with-restore, guide spec, shell=False launch/deeplink, shaft-cli press/select)
  4. blocked_apps.json safe_fs/strict JSON hardening + DesktopBatchExecutor BLOCKED_APP_VISIBLE enforcement
  5. cmd_doctor layered exit-code taxonomy + zero-secret leakage under simulated partial failures
  6. Pure-JDK-17 multi-threaded ZeroPcPairingManager single-instance pairing lock + desktop 0600 exclusive lock
"""

from __future__ import annotations

import importlib.util
import io
import json
import math
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from tests._jdk_cache import compile_cached_java

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))
if str(REPO_ROOT / "relay-server") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "relay-server"))

from scripts import chaos_control as cc_cli  # noqa: E402
from security import chaos_crypto as cc  # noqa: E402


def _load_mod(name: str, rel_path: str):
    path = REPO_ROOT / rel_path
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


bridge = _load_mod("cc_r3_shaft_mcp_bridge", "desktop-agent/shaft_mcp_bridge.py")
relay = _load_mod("cc_r3_relay", "relay-server/chaos_control_relay.py")

JAVA_DIR = REPO_ROOT / "android-app" / "src" / "main" / "java" / "org" / "automatest" / "chaoscontrol"
NEW_MUTATING_OPS = ("ui.drag", "ui.double_tap", "ui.long_press")


def _extract_java_set(source: str, field_name: str) -> set[str]:
    m = re.search(rf"public\s+static\s+final\s+Set<String>\s+{re.escape(field_name)}\s*=.*?Arrays\.asList\((.*?)\)", source, re.S)
    if not m:
        raise AssertionError(f"Could not find Java Set<String> {field_name}")
    return set(re.findall(r'"([^"]+)"', m.group(1)))


def _run_atspi_script(harness_prefix: str, req: dict) -> dict:
    script = harness_prefix + bridge._LINUX_ATSPI_SCRIPT
    proc = subprocess.run(
        [sys.executable, "-I", "-W", "error::SyntaxWarning", "-c", script],
        input=json.dumps(req),
        text=True,
        encoding="utf-8",
        capture_output=True,
        timeout=10,
        check=True,
    )
    return json.loads(proc.stdout)


class FourWayAllowlistAndJavaParityTests(unittest.TestCase):
    def test_four_way_allowlist_mutating_only(self) -> None:
        verifier_src = (JAVA_DIR / "ChaosEnvelopeVerifier.java").read_text(encoding="utf-8")
        adapter_src = (JAVA_DIR / "ShaftMcpMobileAdapter.java").read_text(encoding="utf-8")

        j_verifier_mut = _extract_java_set(verifier_src, "MUTATING_OPS")
        j_verifier_mob = _extract_java_set(verifier_src, "ALLOWED_V3_MOBILE_COMMANDS")
        j_verifier_ro = _extract_java_set(verifier_src, "PHASE0_READONLY_OPS")
        j_adapter_mob = _extract_java_set(adapter_src, "MOBILE_ALLOWED_V3_COMMANDS")

        for op in NEW_MUTATING_OPS:
            self.assertIn(op, cc.MUTATING_OPS)
            self.assertIn(op, cc.SHARED_V3_COMMANDS)
            self.assertIn(op, cc.MOBILE_ALLOWED_V3_COMMANDS)
            self.assertIn(op, cc.DESKTOP_ALLOWED_V3_COMMANDS)
            self.assertNotIn(op, cc.MOBILE_PHASE0_READONLY_OPS)
            self.assertNotIn(op, cc.PHASE0_READONLY_OPS)
            self.assertTrue(cc.is_mutating_step({"cmd": op}))

            self.assertIn(op, relay._FALLBACK_ALLOWED_MOBILE_V3)
            self.assertIn(op, relay._FALLBACK_MUTATING_OPS)
            self.assertNotIn(op, relay._FALLBACK_READONLY_OPS)
            self.assertNotIn(op, relay._FALLBACK_MOBILE_READONLY_OPS)
            self.assertNotIn(op, relay._FALLBACK_DESKTOP_EXTRA_READONLY_OPS)

            self.assertIn(op, j_verifier_mut)
            self.assertIn(op, j_verifier_mob)
            self.assertNotIn(op, j_verifier_ro)
            self.assertIn(op, j_adapter_mob)

    @unittest.skipUnless(shutil.which("javac") and shutil.which("java"), "JDK 17 required")
    def test_pure_jdk17_adapter_normalization_and_pairing_lock_concurrency(self) -> None:
        harness = r"""
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.*;
import org.automatest.chaoscontrol.*;

public class R3JavaHarness {
    static void check(boolean cond, String msg) {
        if (!cond) throw new AssertionError(msg);
    }
    static void expectThrows(Runnable r, Class<? extends Throwable> cls, String sub, String label) {
        try {
            r.run();
            throw new AssertionError("Expected " + cls.getSimpleName() + " for " + label);
        } catch (Throwable t) {
            if (!cls.isInstance(t)) throw new AssertionError("Wrong exc for " + label + ": " + t);
            if (sub != null && !String.valueOf(t.getMessage()).contains(sub)) {
                throw new AssertionError("Wrong msg for " + label + ": " + t.getMessage());
            }
        }
    }
    public static void main(String[] args) throws Exception {
        // 1. ui.drag valid
        Map<String, Object> drag = new LinkedHashMap<>();
        drag.put("cmd", "ui.drag");
        drag.put("x1", 100); drag.put("y1", 200);
        drag.put("x2", 450); drag.put("y2", 200);
        drag.put("duration_ms", 400);
        Map<String, Object> dOut = ShaftMcpMobileAdapter.normalizeStepMap(drag);
        check("swipe".equals(dOut.get("cmd")), "drag cmd");
        check("drag".equals(dOut.get("gesture")), "drag gesture");
        check(Long.valueOf(400L).equals(dOut.get("duration_ms")), "drag dur");

        // ui.drag rejects short, zero-delta, bool, NaN, over-cap
        Map<String, Object> shortDrag = new LinkedHashMap<>(drag);
        shortDrag.put("x2", 150);
        expectThrows(() -> ShaftMcpMobileAdapter.normalizeStepMap(shortDrag), SecurityException.class, "PAYLOAD_INVALID", "short drag");

        Map<String, Object> nanDrag = new LinkedHashMap<>(drag);
        nanDrag.put("x1", Double.NaN);
        expectThrows(() -> ShaftMcpMobileAdapter.normalizeStepMap(nanDrag), SecurityException.class, "PAYLOAD_INVALID", "NaN drag");

        Map<String, Object> boolDrag = new LinkedHashMap<>(drag);
        boolDrag.put("duration_ms", Boolean.TRUE);
        expectThrows(() -> ShaftMcpMobileAdapter.normalizeStepMap(boolDrag), SecurityException.class, "PAYLOAD_INVALID", "bool dur drag");

        Map<String, Object> overDrag = new LinkedHashMap<>(drag);
        overDrag.put("duration_ms", 5001L);
        expectThrows(() -> ShaftMcpMobileAdapter.normalizeStepMap(overDrag), SecurityException.class, "5000", "over cap drag");

        // ui.drag rejects dx/dy-only payloads and rounds finite floats to Long
        Map<String, Object> deltaDrag = new LinkedHashMap<>();
        deltaDrag.put("cmd", "ui.drag");
        deltaDrag.put("dx", 200); deltaDrag.put("dy", 0);
        expectThrows(() -> ShaftMcpMobileAdapter.normalizeStepMap(deltaDrag), SecurityException.class, "x1, y1, x2, y2", "dx/dy-only drag");

        // ui.drag rejects fractional coords in default px space and preserves finite Double in explicit dp space
        Map<String, Object> floatDragPx = new LinkedHashMap<>();
        floatDragPx.put("cmd", "ui.drag");
        floatDragPx.put("x1", 100.4); floatDragPx.put("y1", 200.6);
        floatDragPx.put("x2", 450.4); floatDragPx.put("y2", 200.4);
        expectThrows(() -> ShaftMcpMobileAdapter.normalizeStepMap(floatDragPx), SecurityException.class, "PAYLOAD_INVALID", "fractional px drag");

        Map<String, Object> floatDragDp = new LinkedHashMap<>(floatDragPx);
        floatDragDp.put("coord_space", "dp");
        Map<String, Object> fdOut = ShaftMcpMobileAdapter.normalizeStepMap(floatDragDp);
        check("dp".equals(fdOut.get("coord_space")), "dp drag coord_space");
        check(Double.valueOf(100.4).equals(fdOut.get("x1")), "dp drag x1 Double");
        check(Double.valueOf(200.6).equals(fdOut.get("y1")), "dp drag y1 Double");
        check(Double.valueOf(450.4).equals(fdOut.get("x2")), "dp drag x2 Double");
        check(Double.valueOf(200.4).equals(fdOut.get("y2")), "dp drag y2 Double");

        // 2. ui.double_tap
        Map<String, Object> dt = new LinkedHashMap<>();
        dt.put("cmd", "ui.double_tap");
        dt.put("bounds", Arrays.asList(10, 20, 110, 120));
        Map<String, Object> dtOut = ShaftMcpMobileAdapter.normalizeStepMap(dt);
        check("tap".equals(dtOut.get("cmd")), "double_tap cmd");
        check(Boolean.TRUE.equals(dtOut.get("double")), "double flag");
        check(Long.valueOf(60L).equals(dtOut.get("x")) && Long.valueOf(70L).equals(dtOut.get("y")), "double_tap center");

        Map<String, Object> badDt = new LinkedHashMap<>();
        badDt.put("cmd", "ui.double_tap");
        expectThrows(() -> ShaftMcpMobileAdapter.normalizeStepMap(badDt), SecurityException.class, "PAYLOAD_INVALID", "missing coords dt");
        for (Object badVal : new Object[]{Boolean.TRUE, Double.NaN, Double.POSITIVE_INFINITY, -1.0}) {
            Map<String, Object> bDt = new LinkedHashMap<>();
            bDt.put("cmd", "ui.double_tap");
            bDt.put("x", badVal); bDt.put("y", 10);
            expectThrows(() -> ShaftMcpMobileAdapter.normalizeStepMap(bDt), SecurityException.class, "PAYLOAD_INVALID", "bad dt " + badVal);
        }
        Map<String, Object> badBoundsDt = new LinkedHashMap<>();
        badBoundsDt.put("cmd", "ui.double_tap");
        badBoundsDt.put("bounds", Arrays.asList(100, 20, 50, 120));
        expectThrows(() -> ShaftMcpMobileAdapter.normalizeStepMap(badBoundsDt), SecurityException.class, "PAYLOAD_INVALID", "inverted bounds dt");

        // 3. ui.long_press
        Map<String, Object> lp = new LinkedHashMap<>();
        lp.put("cmd", "ui.long_press");
        lp.put("x", 300); lp.put("y", 400); lp.put("long_press_ms", 800);
        Map<String, Object> lpOut = ShaftMcpMobileAdapter.normalizeStepMap(lp);
        check("tap".equals(lpOut.get("cmd")), "long_press cmd");
        check(Boolean.FALSE.equals(lpOut.get("double")), "long_press double false");
        check(Long.valueOf(800L).equals(lpOut.get("long_press_ms")), "long_press_ms");

        Map<String, Object> lpLow = new LinkedHashMap<>(lp);
        lpLow.put("long_press_ms", 50);
        expectThrows(() -> ShaftMcpMobileAdapter.normalizeStepMap(lpLow), SecurityException.class, "PAYLOAD_INVALID", "low long_press");

        Map<String, Object> lpHigh = new LinkedHashMap<>(lp);
        lpHigh.put("long_press_ms", 5001);
        expectThrows(() -> ShaftMcpMobileAdapter.normalizeStepMap(lpHigh), SecurityException.class, "PAYLOAD_INVALID", "high long_press");
        for (Object badVal : new Object[]{Boolean.FALSE, Double.NaN, Double.NEGATIVE_INFINITY, -5}) {
            Map<String, Object> bLp = new LinkedHashMap<>(lp);
            bLp.put("x", badVal);
            expectThrows(() -> ShaftMcpMobileAdapter.normalizeStepMap(bLp), SecurityException.class, "PAYLOAD_INVALID", "bad lp " + badVal);
        }

        // 4. ZeroPcPairingManager multi-threaded single-instance pairing lock
        ZeroPcPairingManager.DeviceIdentity id = ZeroPcPairingManager.generateOrLoadDeviceIdentity("r3-test-alias");
        ZeroPcPairingManager mgr = new ZeroPcPairingManager(id);
        check(!mgr.isPairingInProgress(), "initially idle");

        // Invalid nickname does not acquire lock
        expectThrows(() -> mgr.beginPairingSession("INVALID NICK!"), SecurityException.class, "NICKNAME_INVALID", "bad nick");
        check(!mgr.isPairingInProgress(), "still idle after bad nick");

        int threads = 8;
        CyclicBarrier barrier = new CyclicBarrier(threads);
        ExecutorService pool = Executors.newFixedThreadPool(threads);
        AtomicInteger wins = new AtomicInteger(0);
        AtomicInteger rejects = new AtomicInteger(0);
        AtomicReference<String> winnerTok = new AtomicReference<>("");
        List<Future<?>> futs = new ArrayList<>();
        for (int i = 0; i < threads; i++) {
            final String nick = "phone" + i;
            futs.add(pool.submit(() -> {
                try {
                    barrier.await(5, TimeUnit.SECONDS);
                    String tok = mgr.beginPairingSession(nick);
                    wins.incrementAndGet();
                    winnerTok.set(tok);
                } catch (IllegalStateException ise) {
                    if ("PAIRING_ALREADY_IN_PROGRESS".equals(ise.getMessage())) {
                        rejects.incrementAndGet();
                    } else {
                        throw new RuntimeException(ise);
                    }
                } catch (Exception e) {
                    throw new RuntimeException(e);
                }
            }));
        }
        for (Future<?> f : futs) f.get(10, TimeUnit.SECONDS);
        pool.shutdownNow();
        check(wins.get() == 1, "exactly one winner, got " + wins.get());
        check(rejects.get() == threads - 1, "exactly N-1 rejects, got " + rejects.get());
        check(mgr.isPairingInProgress(), "lock held");

        // Mismatched token cannot unlock active session
        expectThrows(() -> mgr.endPairingSession("deadbeef"), SecurityException.class, "PAIRING_SESSION_TOKEN_MISMATCH", "wrong token");
        check(mgr.isPairingInProgress(), "lock still held");

        // Winner token releases cleanly, clears pendingNickname, and next session succeeds
        mgr.endPairingSession(winnerTok.get());
        check(!mgr.isPairingInProgress(), "released");
        java.lang.reflect.Field pnField = ZeroPcPairingManager.class.getDeclaredField("pendingNickname");
        pnField.setAccessible(true);
        check("".equals(pnField.get(mgr)), "pendingNickname cleared on endPairingSession");
        mgr.endPairingSession(winnerTok.get()); // idempotent release
        String tok2 = mgr.beginPairingSession("phone_next");
        try {
            check(mgr.isPairingInProgress(), "reacquired");
            check("phone_next".equals(pnField.get(mgr)), "pendingNickname updated");
        } finally {
            mgr.endPairingSession(tok2);
        }
        check(!mgr.isPairingInProgress(), "released finally");
        check("".equals(pnField.get(mgr)), "pendingNickname cleared after finally");
        System.out.println("R3_JAVA_OK");
    }
}
"""
        with tempfile.TemporaryDirectory() as td:
            out_dir = Path(td)
            src_file = out_dir / "R3JavaHarness.java"
            src_file.write_text(harness, encoding="utf-8")
            java_files = [
                str(JAVA_DIR / "SealedConfig.java"),
                str(JAVA_DIR / "SwipeValidator.java"),
                str(JAVA_DIR / "MobileCommandHints.java"),
                str(JAVA_DIR / "ShaftMcpMobileAdapter.java"),
                str(JAVA_DIR / "ZeroPcPairingManager.java"),
                str(src_file),
            ]
            out_dir = compile_cached_java(java_files)
            self.assertTrue((out_dir / "R3JavaHarness.class").is_file())
            r_proc = subprocess.run(
                ["java", "-cp", str(out_dir), "R3JavaHarness"],
                capture_output=True,
                text=True,
                timeout=20,
            )
            self.assertEqual(r_proc.returncode, 0, msg=r_proc.stdout + r_proc.stderr)
            self.assertIn("R3_JAVA_OK", r_proc.stdout)


class DesktopAdaptersAndScriptsTests(unittest.TestCase):
    def test_windows_no_execution_policy_bypass_and_bounded_walk(self) -> None:
        win = bridge.WindowsUiAutomationAdapter()
        argv = win.build_window_query_argv()
        self.assertNotIn("-ExecutionPolicy", argv)
        self.assertNotIn("Bypass", argv)
        s = bridge._WINDOWS_UIA_SCRIPT
        for tok in (
            "Walk-UiaNode",
            "TreeWalker]::ControlViewWalker",
            "BoundingRectangle",
            "InvokePattern",
            "ValuePattern",
            "ScrollPattern",
            "SetFocus",
            "focus_stolen",
            "minimized",
            "active",
            "NativeWindowHandle",
            "ControlType]::Window",
            "Get-ActiveWinInfo",
            "$activeHwnd",
            "$allWins[$wi]",
            "$isAct = if ($null -eq $activeHwnd",
            "masked = $true",
            "title = ''",
            "pid = 0",
            "[bool]$SkipPassword = $true",
            "$skipPw = ($act -ne 'read')",
            "if ($winEl -eq $null)",
            "$isPw = $true",
            "$wLimit = [Math]::Min($allWins.Count, 64)",
            "$null -eq $before -or $null -eq $after -or $before -ne $after",
            "Find-UiaWindow",
            "TreeScope]::Children",
            "Find-UiaWindow ([string]$req.target)",
            "Find-UiaWindow ([string]$req.window_title)",
            "if ($curPw) { '' }",
            "-not $curPw -and $nm",
            "elseif ($dir -eq 'down')",
            "UIA scroll direction unsupported",
            "PAYLOAD_INVALID",
            "[System.Windows.Automation.AutomationElement]::FocusedElement",
        ):
            self.assertIn(tok, s)
        self.assertNotIn("HasKeyboardFocus", s)
        self.assertNotIn(".Item(", s)
        self.assertNotIn("[double]::IsFinite", s)
        self.assertEqual(s.count("{"), s.count("}"))
        self.assertEqual(s.count("("), s.count(")"))
        self.assertEqual(
            win._supported_ops,
            frozenset({"window_list", "ui_tree", "focus_window", "act_background", "ui_replace_text", "scroll"}),
        )

    def test_macos_ax_script_contains_ui_tree_actions_and_permission_missing(self) -> None:
        mac = bridge.MacOsAccessibilityAdapter()
        s = bridge._MACOS_AX_SCRIPT
        for tok in (
            "ui_tree",
            "focus_window",
            "act_background",
            "ui_replace_text",
            "AXPress",
            "AXScroll",
            "PERMISSION_MISSING",
            "bounds",
            "active",
            "minimized",
            "focus_stolen",
            "isSecureEl",
            "axsecuretextfield",
            "return true",
            "roleOk",
            "subroleOk",
            "findTargetWindows",
            "AX scroll direction unsupported",
            "isFinite(rawMax)",
            "Math.min(procs.length, 64)",
            "focus_window target required",
            "before === null || after === null || before !== after",
            "var frontOk = false;",
            "frontOk = true;",
            "var winsOk = false;",
            "winsOk = true;",
            "!frontOk || !winsOk",
            "active: null, masked: true, minimized: false",
        ):
            self.assertIn(tok, s)
        self.assertEqual(s.count("{"), s.count("}"))
        self.assertEqual(s.count("("), s.count(")"))
        node_bin = shutil.which("node")
        if node_bin:
            chk = subprocess.run(
                [node_bin, "-e", "const fs=require('fs'); new Function(fs.readFileSync(0,'utf8'));"],
                input=s,
                text=True,
                capture_output=True,
                timeout=10,
            )
            self.assertEqual(chk.returncode, 0, msg=chk.stderr)
            ax_runner = (
                "const reqStr = JSON.stringify({ op: 'window_list' });\n"
                "const ObjC = { import: () => {} };\n"
                "const $ = {\n"
                "  NSFileHandle: { fileHandleWithStandardInput: { readDataToEndOfFile: reqStr } },\n"
                "  NSString: { alloc: { initWithDataEncoding: (d) => ({ js: d }) } },\n"
                "  NSUTF8StringEncoding: 4,\n"
                "};\n"
                "const mockProcs = [\n"
                "  { name: () => 'FrontFail', frontmost: () => { throw new Error('boom'); }, windows: () => [{ name: () => 'Secret1' }] },\n"
                "  { name: () => 'WinFail', frontmost: () => true, windows: () => { throw new Error('boom'); } },\n"
                "  { name: () => 'App3', frontmost: () => false, windows: () => [{ name: () => 'Doc', attributes: { byName: () => ({ value: () => false }) }, position: () => [0, 0], size: () => [100, 50] }] },\n"
                "];\n"
                "const Application = () => ({ applicationProcesses: { whose: () => mockProcs } });\n"
                f"const out = (() => eval({json.dumps(s)}))();\n"
                "process.stdout.write(out);\n"
            )
            rt = subprocess.run(
                [node_bin, "-e", ax_runner],
                text=True,
                capture_output=True,
                timeout=10,
            )
            self.assertEqual(rt.returncode, 0, msg=rt.stderr)
            wl_ax = json.loads(rt.stdout)
            self.assertTrue(wl_ax["ok"])
            self.assertEqual(len(wl_ax["windows"]), 3)
            for idx in (0, 1):
                self.assertEqual(wl_ax["windows"][idx]["app"], "")
                self.assertEqual(wl_ax["windows"][idx]["title"], "")
                self.assertIsNone(wl_ax["windows"][idx]["active"])
                self.assertTrue(wl_ax["windows"][idx]["masked"])
                self.assertFalse(wl_ax["windows"][idx]["minimized"])
            self.assertEqual(wl_ax["windows"][2]["app"], "App3")
            self.assertEqual(wl_ax["windows"][2]["title"], "Doc")
            self.assertFalse(wl_ax["windows"][2]["active"])
            self.assertFalse(wl_ax["windows"][2]["masked"])
            self.assertNotIn("FrontFail", rt.stdout)
            self.assertNotIn("Secret1", rt.stdout)
            self.assertNotIn("WinFail", rt.stdout)
            ws_runner = (
                "const reqStr = JSON.stringify({ op: 'act_background', action: 'invoke', window_title: '   ', selector: 'Doc' });\n"
                "const ObjC = { import: () => {} };\n"
                "const $ = {\n"
                "  NSFileHandle: { fileHandleWithStandardInput: { readDataToEndOfFile: reqStr } },\n"
                "  NSString: { alloc: { initWithDataEncoding: (d) => ({ js: d }) } },\n"
                "  NSUTF8StringEncoding: 4,\n"
                "};\n"
                "let touchedFront = false;\n"
                "const frontWin = { name: () => 'Doc', role: () => 'AXButton', subrole: () => '', roleDescription: () => 'button', title: () => 'Doc', description: () => '', enabled: () => true, uiElements: () => [], actions: { byName: () => ({ perform: () => { touchedFront = true; } }) } };\n"
                "const Application = () => ({ applicationProcesses: { whose: (q) => q && q.frontmost ? [{ name: () => 'App', windows: () => [frontWin] }] : [] } });\n"
                f"const out = (() => eval({json.dumps(s)}))();\n"
                "process.stdout.write(JSON.stringify({ res: JSON.parse(out), touchedFront }));\n"
            )
            rt_ws = subprocess.run([node_bin, "-e", ws_runner], text=True, capture_output=True, timeout=10)
            self.assertEqual(rt_ws.returncode, 0, msg=rt_ws.stderr)
            ws_out = json.loads(rt_ws.stdout)
            self.assertFalse(ws_out["res"]["ok"])
            self.assertEqual(ws_out["res"]["error_code"], "ELEMENT_NOT_FOUND")
            self.assertFalse(ws_out["touchedFront"])
        self.assertIn("ui_tree", mac._supported_ops)
        self.assertIn("act_background", mac._supported_ops)

    def test_focus_window_propagates_masked_and_focused(self) -> None:
        masked_ad = bridge.select_os_ui_adapter(
            "linux",
            runner=lambda _a, *, stdin_text=None: {
                "returncode": 0,
                "stdout": json.dumps({"ok": True, "masked": True, "focused": "SECRET_TITLE", "focus_stolen": True}),
                "stderr": "",
            },
        )
        m_res = masked_ad.focus_window("Target")
        self.assertTrue(m_res["ok"])
        self.assertTrue(m_res["masked"])
        self.assertEqual(m_res["focused"], "")
        self.assertTrue(m_res["focus_stolen"])

        ok_ad = bridge.select_os_ui_adapter(
            "linux",
            runner=lambda _a, *, stdin_text=None: {
                "returncode": 0,
                "stdout": json.dumps({"ok": True, "focused": "ActualTitle", "focus_stolen": False}),
                "stderr": "",
            },
        )
        o_res = ok_ad.focus_window("Target")
        self.assertTrue(o_res["ok"])
        self.assertFalse(o_res["masked"])
        self.assertEqual(o_res["focused"], "ActualTitle")
        self.assertFalse(o_res["focus_stolen"])

        def_ad = bridge.select_os_ui_adapter(
            "linux",
            runner=lambda _a, *, stdin_text=None: {
                "returncode": 0,
                "stdout": json.dumps({"ok": True}),
                "stderr": "",
            },
        )
        d_res = def_ad.focus_window("Fallback")
        self.assertTrue(d_res["ok"])
        self.assertFalse(d_res["masked"])
        self.assertEqual(d_res["focused"], "Fallback")

    def test_missing_desktop_backends_fail_closed(self) -> None:
        for plat in ("linux", "windows", "macos"):
            adapter = bridge.select_os_ui_adapter(plat, which_fn=lambda _b: None)
            self.assertEqual(adapter.window_list()["error_code"], "UNSUPPORTED_BACKEND")
            self.assertEqual(adapter.ui_tree()["error_code"], "UNSUPPORTED_BACKEND")
            self.assertEqual(adapter.focus_window("Editor")["error_code"], "UNSUPPORTED_BACKEND")
            self.assertEqual(adapter.act_background("invoke", selector="btn")["error_code"], "UNSUPPORTED_BACKEND")
            self.assertEqual(adapter.guide_annotate(label="hi")["error_code"], "UNSUPPORTED_BACKEND")
            self.assertEqual(adapter.double_tap(10, 20)["error_code"], "UNSUPPORTED_BACKEND")
            self.assertEqual(adapter.long_press(10, 20, 500)["error_code"], "UNSUPPORTED_BACKEND")
            if plat != "linux":
                self.assertEqual(adapter.drag(0, 0, 200, 200, 300)["error_code"], "UNSUPPORTED_BACKEND")
                self.assertEqual(adapter.key("ENTER")["error_code"], "UNSUPPORTED_BACKEND")

    def test_linux_atspi_script_redacts_when_state_fails_and_supports_live_actions(self) -> None:
        compile(bridge._LINUX_ATSPI_SCRIPT, "<_LINUX_ATSPI_SCRIPT>", "exec")
        harness = (
            "import sys, types\n"
            "ACTIVE_WIN = {'title': 'Editor'}\n"
            "class _Action:\n"
            "    def __init__(self, names=None, steal_to=None):\n"
            "        self._names = list(names or ['click'])\n"
            "        self._steal_to = steal_to\n"
            "    def get_n_actions(self): return len(self._names)\n"
            "    def get_action_name(self, i): return self._names[i]\n"
            "    def do_action(self, _i):\n"
            "        if self._steal_to: ACTIVE_WIN['title'] = self._steal_to\n"
            "        return True\n"
            "class _Edit:\n"
            "    def __init__(self, buf): self._buf = buf\n"
            "    def set_text_contents(self, val):\n"
            "        self._buf['text'] = val\n"
            "        return True\n"
            "class _Comp:\n"
            "    def __init__(self, title): self._title = title\n"
            "    def grab_focus(self):\n"
            "        ACTIVE_WIN['title'] = self._title\n"
            "        return True\n"
            "class _Node:\n"
            "    def __init__(self, name, role='panel', children=(), fail_state=False, protected=False, secret='', action=None, edit=None, comp=None, is_min=False):\n"
            "        self._name, self._role, self._children = name, role, list(children)\n"
            "        self._fail_state, self._protected = fail_state, protected\n"
            "        self._buf = {'text': secret}\n"
            "        self._action, self._edit, self._comp, self._is_min = action, edit, comp, is_min\n"
            "    def get_name(self): return self._name\n"
            "    def get_role_name(self): return self._role\n"
            "    def get_state_set(self):\n"
            "        if self._fail_state: raise RuntimeError('state fail')\n"
            "        nm, prot, is_min = self._name, self._protected, self._is_min\n"
            "        def _c(st):\n"
            "            if st == 1: return True\n"
            "            if st == 2: return prot\n"
            "            if st == 3: return ACTIVE_WIN['title'] == nm\n"
            "            if st == 4: return is_min\n"
            "            return False\n"
            "        return types.SimpleNamespace(contains=_c)\n"
            "    def get_text_iface(self):\n"
            "        t = self._buf['text']\n"
            "        if not t: return None\n"
            "        return types.SimpleNamespace(get_character_count=lambda: len(t), get_text=lambda _a, _b: t)\n"
            "    def get_extents(self, _c): return types.SimpleNamespace(x=10, y=20, width=100, height=40)\n"
            "    def get_action_iface(self): return self._action\n"
            "    def get_editable_text_iface(self): return self._edit(self._buf) if callable(self._edit) else self._edit\n"
            "    def get_component_iface(self): return self._comp\n"
            "    def get_child_count(self): return len(self._children)\n"
            "    def get_child_at_index(self, i): return self._children[i]\n"
            "btn_bg = _Node('RunBg', 'push button', action=_Action(['click']))\n"
            "btn_steal = _Node('StealBtn', 'push button', action=_Action(['click'], steal_to='Other'))\n"
            "edit_box = _Node('QueryBox', 'text', edit=lambda b: _Edit(b), secret='old')\n"
            "scroll_box = _Node('Feed', 'list', action=_Action(['scroll down']))\n"
            "prot_state_fail = _Node('SECRET_LABEL_ON_STATE_FAIL', 'text', fail_state=True, protected=True, secret='PW_BODY')\n"
            "win1 = _Node('Editor', 'frame', [btn_bg, btn_steal, edit_box, scroll_box, prot_state_fail], comp=_Comp('Editor'))\n"
            "win2 = _Node('Other', 'frame', [], comp=_Comp('Other'), is_min=True)\n"
            "app1 = _Node('CodeApp', 'application', [win1, win2])\n"
            "desk = _Node('desk', 'desktop frame', [app1])\n"
            "atspi = types.SimpleNamespace(\n"
            "    CoordType=types.SimpleNamespace(SCREEN=0),\n"
            "    StateType=types.SimpleNamespace(ENABLED=1, PROTECTED=2, ACTIVE=3, ICONIFIED=4),\n"
            "    KeySynthType=types.SimpleNamespace(SYM=0),\n"
            "    get_desktop=lambda _i: desk,\n"
            "    generate_keyboard_event=lambda kv, s, t: kv == 65293,\n"
            "    generate_mouse_event=lambda x, y, ev: True,\n"
            ")\n"
            "gi = types.ModuleType('gi')\n"
            "gi.require_version = lambda _a, _b: None\n"
            "repo = types.ModuleType('gi.repository')\n"
            "repo.Atspi = atspi\n"
            "sys.modules['gi'] = gi\n"
            "sys.modules['gi.repository'] = repo\n"
        )
        # 1. state_ok=False must redact name AND text
        tr = _run_atspi_script(harness, {"op": "ui_tree", "max_nodes": 30})
        self.assertTrue(tr["ok"])
        raw_tr = json.dumps(tr)
        self.assertNotIn("SECRET_LABEL_ON_STATE_FAIL", raw_tr)
        self.assertNotIn("PW_BODY", raw_tr)

        # 2. window_list richer metadata
        wl = _run_atspi_script(harness, {"op": "window_list"})
        self.assertTrue(wl["ok"])
        ed = next(w for w in wl["windows"] if w["title"] == "Editor")
        ot = next(w for w in wl["windows"] if w["title"] == "Other")
        self.assertEqual(ed["bounds"], [10, 20, 110, 60])
        self.assertTrue(ed["active"])
        self.assertFalse(ed["minimized"])
        self.assertFalse(ot["active"])
        self.assertTrue(ot["minimized"])

        # 3. honest focus_stolen delta
        bg_res = _run_atspi_script(harness, {"op": "act_background", "action": "invoke", "selector": "RunBg"})
        self.assertTrue(bg_res["ok"])
        self.assertFalse(bg_res["focus_stolen"])

        steal_res = _run_atspi_script(harness, {"op": "act_background", "action": "invoke", "selector": "StealBtn"})
        self.assertTrue(steal_res["ok"])
        self.assertTrue(steal_res["focus_stolen"])

        # 4. focus_window, ui_replace_text, scroll, key, drag, guide_annotate fail closed
        foc = _run_atspi_script(harness, {"op": "focus_window", "target": "Other"})
        self.assertTrue(foc["ok"])
        self.assertTrue(foc["focus_stolen"])

        rep = _run_atspi_script(harness, {"op": "ui_replace_text", "selector": "QueryBox", "text": "hello"})
        self.assertTrue(rep["ok"])

        prot_rep = _run_atspi_script(harness, {"op": "ui_replace_text", "selector": "SECRET_LABEL_ON_STATE_FAIL", "text": "x"})
        self.assertFalse(prot_rep["ok"])

        scr = _run_atspi_script(harness, {"op": "scroll", "selector": "Feed", "direction": "down"})
        self.assertTrue(scr["ok"])

        key_ok = _run_atspi_script(harness, {"op": "key", "keyval": 65293})
        self.assertTrue(key_ok["ok"])
        key_bad = _run_atspi_script(harness, {"op": "key"})
        self.assertEqual(key_bad["error_code"], "UNSUPPORTED_BACKEND")

        drag_ok = _run_atspi_script(harness, {"op": "drag", "x1": 10, "y1": 10, "x2": 200, "y2": 200})
        self.assertTrue(drag_ok["ok"])

        guide_no = _run_atspi_script(harness, {"op": "guide_annotate", "label": "tip"})
        self.assertEqual(guide_no["error_code"], "UNSUPPORTED_BACKEND")

        # 5. Unmatched window_title fails closed instead of falling back to desk
        unmatched = _run_atspi_script(harness, {"op": "act_background", "action": "invoke", "window_title": "DoesNotExist", "selector": "RunBg"})
        self.assertFalse(unmatched["ok"])
        self.assertEqual(unmatched["error_code"], "ELEMENT_NOT_FOUND")

        # 6. Negative drag coords rejected
        neg_drag = _run_atspi_script(harness, {"op": "drag", "x1": -5, "y1": 10, "x2": 200, "y2": 200})
        self.assertFalse(neg_drag["ok"])
        self.assertEqual(neg_drag["error_code"], "PAYLOAD_INVALID")

        # 7. Drag releases b1r in finally even when abs raises, and ui_replace_text uses UTF-8 byte length
        drag_err_harness = harness + (
            "MOUSE_EVS = []\n"
            "def _mouse_boom(x, y, ev):\n"
            "    MOUSE_EVS.append((x, y, ev))\n"
            "    if ev == 'abs': raise RuntimeError('abs boom')\n"
            "    return True\n"
            "atspi.generate_mouse_event = _mouse_boom\n"
            "import atexit\n"
            "atexit.register(lambda: sys.stderr.write('EVENTS=' + json.dumps(MOUSE_EVS)))\n"
        )
        script = drag_err_harness + bridge._LINUX_ATSPI_SCRIPT
        proc = subprocess.run(
            [sys.executable, "-I", "-W", "error::SyntaxWarning", "-c", script],
            input=json.dumps({"op": "drag", "x1": 10, "y1": 10, "x2": 200, "y2": 200}),
            text=True, encoding="utf-8", capture_output=True, timeout=10, check=True,
        )
        d_res = json.loads(proc.stdout)
        self.assertFalse(d_res["ok"])
        self.assertEqual(d_res["error_code"], "BACKEND_EXEC_FAILED")
        self.assertIn('["b1p"'.replace('["', ''), proc.stderr.replace(' ', ''))
        self.assertIn('"b1r"', proc.stderr)
        evs = json.loads(proc.stderr.split("EVENTS=", 1)[1])
        self.assertEqual([e[2] for e in evs], ["b1p", "abs", "b1r"])

        utf8_sample = "مرحبا 🚀"
        utf8_harness = harness + (
            "INSERTED = []\n"
            "class _InsertOnlyEdit:\n"
            "    def delete_text(self, a, b): return True\n"
            "    def insert_text(self, pos, val, length):\n"
            "        INSERTED.append((pos, val, length))\n"
            "        return True\n"
            "edit_box._edit = _InsertOnlyEdit()\n"
            "import atexit\n"
            "atexit.register(lambda: sys.stderr.write('INS=' + json.dumps(INSERTED)))\n"
        )
        u_proc = subprocess.run(
            [sys.executable, "-I", "-W", "error::SyntaxWarning", "-c", utf8_harness + bridge._LINUX_ATSPI_SCRIPT],
            input=json.dumps({"op": "ui_replace_text", "selector": "QueryBox", "text": utf8_sample}),
            text=True, encoding="utf-8", capture_output=True, timeout=10, check=True,
        )
        self.assertTrue(json.loads(u_proc.stdout)["ok"])
        ins = json.loads(u_proc.stderr.split("INS=", 1)[1])
        self.assertEqual(ins[0][2], len(utf8_sample.encode("utf-8")))
        self.assertNotEqual(ins[0][2], len(utf8_sample))

        # 8. Missing state_set in window_list and focus_window redacts app/title/focused and reports focus_stolen=True
        masked_win = (
            "bad_win = _Node('SECRET_WIN', 'frame', fail_state=True, comp=_Comp('SECRET_WIN'))\n"
            "app1._children.append(bad_win)\n"
        )
        wl_m = _run_atspi_script(harness + masked_win, {"op": "window_list"})
        masked_entries = [w for w in wl_m["windows"] if w.get("masked")]
        self.assertEqual(len(masked_entries), 1)
        self.assertEqual(masked_entries[0]["app"], "")
        self.assertEqual(masked_entries[0]["title"], "")
        self.assertIsNone(masked_entries[0]["active"])
        self.assertNotIn("SECRET_WIN", json.dumps(wl_m))

        foc_m = _run_atspi_script(harness + masked_win, {"op": "focus_window", "target": "SECRET_WIN"})
        self.assertTrue(foc_m["ok"])
        self.assertTrue(foc_m["masked"])
        self.assertEqual(foc_m["focused"], "")
        self.assertTrue(foc_m["focus_stolen"])
        self.assertNotIn("SECRET_WIN", json.dumps(foc_m))

        # 9. Missing active window returns None -> conservative focus_stolen=True
        no_act = "ACTIVE_WIN['title'] = 'NoSuchWindow'\n"
        bg_unk = _run_atspi_script(harness + no_act, {"op": "act_background", "action": "invoke", "selector": "RunBg"})
        self.assertTrue(bg_unk["ok"])
        self.assertTrue(bg_unk["focus_stolen"])

        # 10. Same-title active window switch across different app/window ids sets focus_stolen=True
        same_title_harness = harness + (
            "ACTIVE_ID = {'id': 'w1'}\n"
            "def _make_same_win(wid, steal_to=None):\n"
            "    class _SAct:\n"
            "        def get_n_actions(self): return 1\n"
            "        def get_action_name(self, i): return 'click'\n"
            "        def do_action(self, _i):\n"
            "            if steal_to: ACTIVE_ID['id'] = steal_to\n"
            "            return True\n"
            "    b = _Node('SwitchBtn', 'push button', action=_SAct())\n"
            "    w = _Node('SameTitle', 'frame', [b])\n"
            "    orig_ss = w.get_state_set\n"
            "    def _ss(_wid=wid):\n"
            "        def _c(st):\n"
            "            if st == 1: return True\n"
            "            if st == 3: return ACTIVE_ID['id'] == _wid\n"
            "            return False\n"
            "        return types.SimpleNamespace(contains=_c)\n"
            "    w.get_state_set = _ss\n"
            "    return w\n"
            "sw1 = _make_same_win('w1', steal_to='w2')\n"
            "sw2 = _make_same_win('w2')\n"
            "app2 = _Node('OtherApp', 'application', [sw2])\n"
            "app1._children[:] = [sw1]\n"
            "desk._children.append(app2)\n"
        )
        same_res = _run_atspi_script(same_title_harness, {"op": "act_background", "action": "invoke", "selector": "SwitchBtn"})
        self.assertTrue(same_res["ok"])
        self.assertTrue(same_res["focus_stolen"])

        # 11. Drag returning False (without raising) reports error_code=BACKEND_EXEC_FAILED
        drag_false_harness = harness + "atspi.generate_mouse_event = lambda x, y, ev: False\n"
        drag_false = _run_atspi_script(drag_false_harness, {"op": "drag", "x1": 10, "y1": 10, "x2": 200, "y2": 200})
        self.assertFalse(drag_false["ok"])
        self.assertEqual(drag_false["error_code"], "BACKEND_EXEC_FAILED")


class UnifiedDesktopHelpersAndBrowserTests(unittest.TestCase):
    def test_compact_desktop_tree_and_norm1000_validation(self) -> None:
        nodes = [
            {"name": "Lower", "role": "button", "bounds": [10, 200, 100, 240]},
            {"name": "TopRight", "role": "button", "bounds": [300, 20, 400, 60]},
            {"name": "TopLeft", "role": "button", "bounds": [10, 20, 100, 60]},
            {"name": "TopLeft", "role": "button", "bounds": [10, 20, 100, 60]},  # duplicate
            {"name": "Occluded", "role": "button", "bounds": [10, 20, 50, 50], "occluded": True},
            {"name": "PW", "text": "SUPER_PW_123", "role": "password text", "password": True, "bounds": [10, 80, 100, 110]},
            {"name": "AxPW", "text": "AX_SECRET_456", "role": "AXTextField", "subrole": "AXSecureTextField", "bounds": [10, 90, 100, 115]},
            {"name": "ProtPW", "text": "PROT_SECRET_789", "role": "text", "protected": True, "bounds": [10, 95, 100, 118]},
            {"name": "Mail", "text": "user@example.com", "role": "label", "bounds": [10, 120, 120, 150]},
        ]
        res = bridge.compact_desktop_tree(nodes, coord_space="norm1000", without_repeats=True)
        self.assertTrue(res["untrusted_screen_content"])
        self.assertEqual(res["content_origin"], "desktop_ui_tree")
        names = [n["name"] for n in res["nodes"]]
        self.assertEqual(names, ["TopLeft", "TopRight", "", "", "", "Mail", "Lower"])
        self.assertNotIn("SUPER_PW_123", json.dumps(res))
        self.assertNotIn("AX_SECRET_456", json.dumps(res))
        self.assertNotIn("PROT_SECRET_789", json.dumps(res))
        self.assertNotIn("user@example.com", json.dumps(res))
        self.assertEqual(res["nodes"][0]["ref"], "@n1")

        # Invalid norm1000 coords rejected strictly
        for bad in (True, False, float("nan"), float("inf"), float("-inf"), -1, 1001, "500"):
            with self.assertRaises(cc.ChaosSecurityError):
                bridge.validate_norm1000_coord(bad)
            with self.assertRaises(cc.ChaosSecurityError):
                bridge.compact_desktop_tree([{"name": "X", "bounds": [bad, 0, 10, 10]}], coord_space="norm1000")

        # Coordinate conversions
        self.assertEqual(bridge.convert_desktop_coords(500, 250, from_space="norm1000", to_space="px", screen_width=1920, screen_height=1080), (960.0, 270.0))
        self.assertEqual(bridge.convert_desktop_coords(200, 100, from_space="px", to_space="dp", scale_factor=2.0), (100.0, 50.0))

    def test_sensitive_desktop_node_and_telemetry_scrubbing(self) -> None:
        from core.learning_engine import scrub_sensitive_telemetry

        ax_node = {"role": "AXTextField", "subrole": "AXSecureTextField", "text": "SECRET", "id": "axpw"}
        prot_node = {"protected": True, "text": "SECRET", "id": "protpw"}
        role_node = {"role": "Password Text", "text": "SECRET", "id": "pwrole"}
        normal_node = {"role": "button", "text": "OK", "id": "okbtn"}

        for n in (ax_node, prot_node, role_node):
            self.assertTrue(bridge._is_sensitive_desktop_node(n))
            for for_tap in (False, True):
                self.assertIsNone(bridge._find_desktop_node([n], {"text": "SECRET"}, for_tap=for_tap))
                self.assertIsNone(bridge._find_desktop_node([n], {"target": "SECRET"}, for_tap=for_tap))
            self.assertIsNone(bridge._find_desktop_node([n], {"id": n["id"]}, for_tap=True))
            scrubbed = scrub_sensitive_telemetry(n)
            self.assertEqual(scrubbed["text"], "[REDACTED_PASSWORD]")
            self.assertNotIn("SECRET", json.dumps(scrubbed))

        self.assertFalse(bridge._is_sensitive_desktop_node(normal_node))
        self.assertIs(bridge._find_desktop_node([normal_node], {"text": "OK"}, for_tap=True), normal_node)

    def test_clipboard_paste_with_restore(self) -> None:
        state = {"clip": "original-clipboard"}
        pasted = []

        res = bridge.clipboard_paste_with_restore(
            "مرحبا 🚀",
            read_clipboard_fn=lambda: state["clip"],
            write_clipboard_fn=lambda s: state.__setitem__("clip", s),
            paste_fn=lambda: (pasted.append(state["clip"]), {"ok": True})[1],
        )
        self.assertTrue(res["ok"])
        self.assertTrue(res["clipboard_restored"])
        self.assertEqual(pasted, ["مرحبا 🚀"])
        self.assertEqual(state["clip"], "original-clipboard")

        # Read unavailable fails closed without clobbering
        wrote = []
        fail_res = bridge.clipboard_paste_with_restore(
            "secret",
            read_clipboard_fn=lambda: None,
            write_clipboard_fn=lambda s: wrote.append(s),
            paste_fn=lambda: {"ok": True},
        )
        self.assertEqual(fail_res["error_code"], "UNSUPPORTED_BACKEND")
        self.assertEqual(wrote, [])

        # Write failure tries restoring original (does NOT blindly call clear_clipboard_fn)
        cleared = []
        write_calls = []
        def _boom_write(s):
            write_calls.append(s)
            raise RuntimeError("clip write err")
        w_fail = bridge.clipboard_paste_with_restore(
            "hello",
            read_clipboard_fn=lambda: "orig",
            write_clipboard_fn=_boom_write,
            paste_fn=lambda: {"ok": True},
            clear_clipboard_fn=lambda: cleared.append(True),
        )
        self.assertFalse(w_fail["ok"])
        self.assertFalse(w_fail["clipboard_restored"])
        self.assertEqual(write_calls, ["hello", "orig"])
        self.assertEqual(cleared, [])

        # Restore failure in finally after successful write falls back to clear_clipboard_fn
        cleared2 = []
        state2 = {"n": 0}
        def _fail_on_restore(s):
            state2["n"] += 1
            if state2["n"] >= 2:
                raise RuntimeError("restore failed")
        r_fail = bridge.clipboard_paste_with_restore(
            "temp-secret",
            read_clipboard_fn=lambda: "orig",
            write_clipboard_fn=_fail_on_restore,
            paste_fn=lambda: {"ok": True},
            clear_clipboard_fn=lambda: cleared2.append(True),
        )
        self.assertTrue(r_fail["ok"])
        self.assertFalse(r_fail["clipboard_restored"])
        self.assertEqual(cleared2, [True])

    def test_guide_overlay_and_shell_false_launch_deeplink(self) -> None:
        spec = bridge.build_guide_overlay_spec([{"label": "Click", "bounds": [0, 0, 100, 40]}], label="Hint", platform_name="linux")
        self.assertEqual(spec["error_code"], "UNSUPPORTED_BACKEND")
        self.assertTrue(spec["click_through"])
        self.assertFalse(spec["focus_stolen"])
        self.assertFalse(spec["requires_elevation"])

        self.assertEqual(bridge.build_app_launch_argv("org.example.App", platform_name="linux"), ["gtk-launch", "org.example.App"])
        self.assertEqual(bridge.build_deeplink_argv("https://example.com/a", platform_name="linux"), ["xdg-open", "https://example.com/a"])
        for bad_uri in ("intent://scan/#Intent", "file:///etc/passwd", "javascript:alert(1)", "https://example.com/$(id)", "https://example.com/\nfoo"):
            with self.assertRaises(cc.ChaosSecurityError):
                bridge.validate_desktop_deeplink(bad_uri)
        for bad_app in ("-rf", "foo;id", "../evil", "app/sub"):
            with self.assertRaises(cc.ChaosSecurityError):
                bridge.build_app_launch_argv(bad_app, platform_name="linux")

    def test_browser_shaft_cli_press_and_select(self) -> None:
        mgr = bridge.BrowserSessionManager(shaft_cli_path="/bin/true")
        mgr.active = True
        mgr._backend_kind = "shaft-cli"
        calls: list[list[str]] = []

        def _fake_run(args: list[str], **_kw):
            calls.append(args)
            return {"ok": True}

        with mock.patch.object(mgr, "_run_shaft_cli", side_effect=_fake_run):
            self.assertTrue(mgr.act("press", "#search", "ENTER")["ok"])
            self.assertTrue(mgr.act("press", "", "TAB")["ok"])
            self.assertTrue(mgr.act("select", "#country", "Egypt")["ok"])
            with self.assertRaises(cc.ChaosSecurityError):
                mgr.act("select", "", "Egypt")

        self.assertEqual(calls[0][1], "element_press_keys")
        self.assertEqual(json.loads(calls[0][-1]), {"keys": "ENTER", "locatorStrategy": "css", "locatorValue": "#search"})
        self.assertEqual(calls[1][1], "element_press_keys")
        self.assertEqual(json.loads(calls[1][-1]), {"keys": "TAB"})
        self.assertEqual(calls[2][1], "element_select")
        self.assertEqual(json.loads(calls[2][-1]), {"locatorStrategy": "css", "locatorValue": "#country", "valueOrVisibleText": "Egypt"})

    def test_desktop_batch_executor_dispatches_drag_double_tap_long_press_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            exe = bridge.DesktopBatchExecutor(
                nickname="workstation",
                device_spki_sha256="a" * 64,
                allowed_workspace_roots=[td],
                platform_name="windows",
                which_fn=lambda _b: None,
            )
            self.assertEqual(exe.execute_step({"cmd": "ui.drag", "x1": 0, "y1": 0, "x2": 200, "y2": 200, "duration_ms": 300})["error_code"], "UNSUPPORTED_BACKEND")
            self.assertEqual(exe.execute_step({"cmd": "ui.double_tap", "x": 100, "y": 100})["error_code"], "UNSUPPORTED_BACKEND")
            self.assertEqual(exe.execute_step({"cmd": "ui.long_press", "x": 100, "y": 100, "long_press_ms": 500})["error_code"], "UNSUPPORTED_BACKEND")
            with self.assertRaises(cc.ChaosSecurityError):
                exe.execute_step({"cmd": "ui.long_press", "x": 100, "y": 100, "long_press_ms": 9999})

    def test_exec_validated_argv_paths(self) -> None:
        host_plat = bridge.detect_desktop_platform()
        other_plat = "windows" if host_plat != "windows" else "linux"
        with tempfile.TemporaryDirectory() as td:
            fake_bin = Path(td) / "fake_launcher"
            fake_bin.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            os.chmod(fake_bin, 0o755)
            exe = bridge.DesktopBatchExecutor(
                nickname="workstation",
                device_spki_sha256="a" * 64,
                allowed_workspace_roots=[td],
                platform_name=host_plat,
                which_fn=lambda b: str(fake_bin) if b == "fake_launcher" else None,
            )
            # Success
            with mock.patch.object(
                bridge,
                "_default_subprocess_runner",
                return_value={"returncode": 0, "stdout": "", "stderr": ""},
            ):
                ok_res = exe._exec_validated_argv("app.launch", ["fake_launcher", "org.example.App"])
            self.assertTrue(ok_res["ok"])
            self.assertEqual(ok_res["argv0"], "fake_launcher")

            # Non-zero exit scrubbing secret
            with mock.patch.object(
                bridge,
                "_default_subprocess_runner",
                return_value={
                    "returncode": 7,
                    "stdout": "",
                    "stderr": "failed Bearer TOP_SECRET_TOK_12345 owner@example.com",
                },
            ):
                err_res = exe._exec_validated_argv("app.launch", ["fake_launcher", "org.example.App"])
            self.assertFalse(err_res["ok"])
            self.assertEqual(err_res["error_code"], "BACKEND_EXEC_FAILED")
            self.assertEqual(err_res["returncode"], 7)
            self.assertNotIn("TOP_SECRET_TOK_12345", err_res["error"])
            self.assertNotIn("owner@example.com", err_res["error"])
            self.assertIn("[REDACTED_TOKEN]", err_res["error"])
            self.assertIn("[REDACTED_EMAIL]", err_res["error"])

            # TimeoutExpired
            with mock.patch.object(
                bridge,
                "_default_subprocess_runner",
                side_effect=subprocess.TimeoutExpired(["fake_launcher"], 10),
            ):
                to_res = exe._exec_validated_argv("app.launch", ["fake_launcher", "org.example.App"])
            self.assertFalse(to_res["ok"])
            self.assertEqual(to_res["error_code"], "BACKEND_TIMEOUT")

            # Cross-platform mismatch
            exe_other = bridge.DesktopBatchExecutor(
                nickname="workstation",
                device_spki_sha256="a" * 64,
                allowed_workspace_roots=[td],
                platform_name=other_plat,
                which_fn=lambda b: str(fake_bin) if b == "fake_launcher" else None,
            )
            mm_res = exe_other._exec_validated_argv("app.launch", ["fake_launcher", "org.example.App"])
            self.assertFalse(mm_res["ok"])
            self.assertEqual(mm_res["error_code"], "UNSUPPORTED_BACKEND")


class BlockedAppsAndDoctorAndPairingLockTests(unittest.TestCase):
    def test_blocked_apps_safe_fs_validation_and_runtime_enforcement(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            sec = Path(td) / "secrets"
            sec.mkdir(mode=0o700)
            ws = Path(td) / "ws"
            ws.mkdir()

            # Save 0600 union-only
            saved = bridge.save_blocked_apps(sec, ["1Password"])
            self.assertEqual(saved, frozenset({"1password"}))
            bp = sec / "blocked_apps.json"
            self.assertEqual(bp.stat().st_mode & 0o777, 0o600)
            merged = bridge.save_blocked_apps(sec, ["Bitwarden"])
            self.assertEqual(merged, frozenset({"1password", "bitwarden"}))

            def _runner(_argv, *, stdin_text=None):
                req = json.loads(stdin_text or "{}")
                if req.get("op") == "window_list":
                    return {"returncode": 0, "stdout": json.dumps({"ok": True, "windows": [{"title": "1Password Vault", "app": "1password", "active": False}, {"title": "Editor", "app": "code", "active": True}]}), "stderr": ""}
                return {"returncode": 0, "stdout": json.dumps({"ok": True, "nodes": [{"name": "SafeBtn", "app": "code"}, {"name": "MasterPW", "app": "1password"}]}), "stderr": ""}

            exe = bridge.DesktopBatchExecutor(
                nickname="workstation",
                device_spki_sha256="a" * 64,
                allowed_workspace_roots=[ws],
                platform_name="linux",
                ui_runner=_runner,
                secrets_dir=sec,
            )
            self.assertEqual(exe.execute_step({"cmd": "desktop.focus_window", "title": "1Password"})["error_code"], "BLOCKED_APP_VISIBLE")
            # Substring / title-vs-app bypass caught via live window_list metadata
            self.assertEqual(exe.execute_step({"cmd": "desktop.focus_window", "title": "Vault"})["error_code"], "BLOCKED_APP_VISIBLE")
            self.assertEqual(exe.execute_step({"cmd": "desktop.act_background", "action": "invoke", "window_title": "Bitwarden", "selector": "ok"})["error_code"], "BLOCKED_APP_VISIBLE")
            # cli.exec_scoped argv[0] check
            self.assertEqual(exe.execute_step({"cmd": "cli.exec_scoped", "argv": ["1password", "--version"]})["error_code"], "BLOCKED_APP_VISIBLE")
            wl = exe.execute_step({"cmd": "desktop.window_list"})
            self.assertTrue(wl["ok"])
            self.assertEqual([w["title"] for w in wl["windows"]], ["Editor"])
            obs = exe.execute_step({"cmd": "ui.observe_state", "exclude_packages": []})
            self.assertNotIn("MasterPW", json.dumps(obs))

            # Active blocked window blocks focus_window, act_background, drag, double_tap, long_press, browser.*, cli.exec_scoped, guide.*
            def _active_blocked_runner(_argv, *, stdin_text=None):
                req = json.loads(stdin_text or "{}")
                if req.get("op") == "window_list":
                    return {"returncode": 0, "stdout": json.dumps({"ok": True, "windows": [{"title": "1Password Vault", "app": "1password", "active": True}]}), "stderr": ""}
                return {"returncode": 0, "stdout": json.dumps({"ok": True, "nodes": []}), "stderr": ""}

            exe_blk = bridge.DesktopBatchExecutor(
                nickname="workstation", device_spki_sha256="a" * 64, allowed_workspace_roots=[ws],
                platform_name="linux", ui_runner=_active_blocked_runner, secrets_dir=sec, mock_backend=True,
            )
            for step in (
                {"cmd": "desktop.window_list"},
                {"cmd": "desktop.focus_window", "title": "Editor"},
                {"cmd": "desktop.act_background", "action": "invoke", "selector": "ok"},
                {"cmd": "ui.drag", "x1": 0, "y1": 0, "x2": 200, "y2": 200, "duration_ms": 300},
                {"cmd": "ui.double_tap", "x": 10, "y": 20},
                {"cmd": "ui.long_press", "x": 10, "y": 20, "long_press_ms": 500},
                {"cmd": "browser.open", "headless": False},
                {"cmd": "browser.open", "mode": "live_attach"},
                {"cmd": "browser.open", "ws_url": "ws://127.0.0.1:9222/devtools/browser/abc"},
                {"cmd": "browser.navigate", "url": "https://example.com"},
                {"cmd": "guide.annotate", "label": "tip"},
                {"cmd": "guide.clear"},
            ):
                self.assertEqual(exe_blk.execute_step(step)["error_code"], "BLOCKED_APP_VISIBLE", msg=step)

            # Headless background browser.open and cli.exec_scoped skip live window_list() on locked desktops.
            self.assertTrue(exe_blk.execute_step({"cmd": "browser.open"})["ok"])
            self.assertEqual(
                exe_blk.execute_step({"cmd": "cli.exec_scoped", "argv": ["1password", "--version"]})["error_code"],
                "BLOCKED_APP_VISIBLE",
            )

            # Explicit browser.close succeeds for session teardown even when blocked app is focused,
            # while still rejecting explicit blocked fields on the step itself.
            close_res = exe_blk.execute_step({"cmd": "browser.close"})
            self.assertTrue(close_res["ok"])
            self.assertEqual(
                exe_blk.execute_step({"cmd": "browser.close", "window_title": "1password"})["error_code"],
                "BLOCKED_APP_VISIBLE",
            )

            # app.deeplink checks uri/url against blocked_apps even without live window_list check
            self.assertEqual(
                exe_blk.execute_step({"cmd": "app.deeplink", "uri": "https://1password.com/vault"})["error_code"],
                "BLOCKED_APP_VISIBLE",
            )

            # Failed window_list or masked/missing active fails closed when blocked_apps is non-empty
            for bad_wl in (
                {"ok": False, "error_code": "UNSUPPORTED_BACKEND"},
                {"ok": True, "windows": [{"app": "", "title": "", "masked": True, "active": None}]},
                {"ok": True, "windows": [{"app": "code", "title": "Editor"}]},
            ):
                exe_unk = bridge.DesktopBatchExecutor(
                    nickname="workstation", device_spki_sha256="a" * 64, allowed_workspace_roots=[ws],
                    platform_name="linux",
                    ui_runner=lambda _a, *, stdin_text=None, _bw=bad_wl: {"returncode": 0, "stdout": json.dumps(_bw), "stderr": ""},
                    secrets_dir=sec,
                )
                self.assertEqual(exe_unk.execute_step({"cmd": "desktop.window_list"})["error_code"], "BLOCKED_APP_VISIBLE")
                self.assertEqual(exe_unk.execute_step({"cmd": "ui.drag", "x1": 0, "y1": 0, "x2": 200, "y2": 200})["error_code"], "BLOCKED_APP_VISIBLE")

            # ui.wait_tree_settle ignores churn in blocked-app nodes
            tick = {"n": 0}
            def _churn_runner(_argv, *, stdin_text=None):
                req = json.loads(stdin_text or "{}")
                if req.get("op") == "window_list":
                    return {"returncode": 0, "stdout": json.dumps({"ok": True, "windows": [{"title": "Editor", "app": "code", "active": True}]}), "stderr": ""}
                tick["n"] += 1
                nodes = [{"name": "Editor", "app": "code"}, {"name": f"tick-{tick['n']}", "app": "1password"}]
                return {"returncode": 0, "stdout": json.dumps({"ok": True, "nodes": nodes}), "stderr": ""}

            exe_settle = bridge.DesktopBatchExecutor(
                nickname="workstation", device_spki_sha256="a" * 64, allowed_workspace_roots=[ws],
                platform_name="linux", ui_runner=_churn_runner, secrets_dir=sec,
            )
            settle = exe_settle.execute_step({"cmd": "ui.wait_tree_settle", "timeout_ms": 500, "poll_ms": 20, "settle_polls": 2})
            self.assertTrue(settle["ok"])
            self.assertTrue(settle["settled"])

            # act_background read returns scrubbed bounded value + ui.key wired to adapter.key + app.launch/deeplink fail closed when missing
            read_res = bridge.select_os_ui_adapter(
                "linux",
                runner=lambda _a, *, stdin_text=None: {"returncode": 0, "stdout": json.dumps({"ok": True, "value": "hello owner@example.com", "focus_stolen": False}), "stderr": ""},
            ).act_background("read", selector="lbl")
            self.assertTrue(read_res["ok"])
            self.assertNotIn("owner@example.com", read_res["value"])
            self.assertIn("[REDACTED_EMAIL]", read_res["value"])

            key_calls = []
            exe_wire = bridge.DesktopBatchExecutor(
                nickname="workstation", device_spki_sha256="a" * 64, allowed_workspace_roots=[ws],
                platform_name="linux",
                ui_runner=lambda _a, *, stdin_text=None: (key_calls.append(json.loads(stdin_text or "{}")), {"returncode": 0, "stdout": json.dumps({"ok": True, "focus_stolen": False}), "stderr": ""})[1],
                which_fn=lambda _b: None,
            )
            self.assertTrue(exe_wire.execute_step({"cmd": "ui.key", "keycode": "ENTER", "keyval": 65293})["ok"])
            self.assertEqual(key_calls[-1]["op"], "key")
            self.assertTrue(exe_wire.execute_step({"cmd": "ui.replace_text", "selector": "QueryBox", "text": "hi", "window_title": "Editor"})["ok"])
            self.assertEqual(key_calls[-1]["op"], "ui_replace_text")
            self.assertEqual(key_calls[-1]["window_title"], "Editor")
            self.assertEqual(exe.execute_step({"cmd": "app.deeplink", "uri": "https://1password.com/vault"})["error_code"], "BLOCKED_APP_VISIBLE")
            self.assertEqual(exe.execute_step({"cmd": "app.deeplink", "url": "https://bitwarden.com/vault"})["error_code"], "BLOCKED_APP_VISIBLE")
            self.assertEqual(exe_wire.execute_step({"cmd": "app.launch", "app_id": "org.example.App"})["error_code"], "UNSUPPORTED_BACKEND")
            self.assertEqual(exe_wire.execute_step({"cmd": "app.deeplink", "uri": "https://example.com"})["error_code"], "UNSUPPORTED_BACKEND")
            with self.assertRaises(cc.ChaosSecurityError):
                exe_wire.execute_step({"cmd": "app.deeplink", "uri": "javascript:alert(1)"})

            # Unknown top-level key rejected (e.g. typo blockedApps)
            bp.write_text('{"blockedApps":["1password"]}', encoding="utf-8")
            with self.assertRaises(cc.ChaosSecurityError) as unk_ctx:
                bridge.load_blocked_apps(sec)
            self.assertEqual(unk_ctx.exception.code, "BLOCKED_APPS_INVALID")

            # Symlinked secrets_dir rejected by load_blocked_apps, save_blocked_apps, and DesktopBatchExecutor
            sym_sec = Path(td) / "secrets_link"
            sym_sec.symlink_to(sec)
            with self.assertRaises(cc.ChaosSecurityError):
                bridge.load_blocked_apps(sym_sec)
            with self.assertRaises(cc.ChaosSecurityError):
                bridge.save_blocked_apps(sym_sec, ["keepass"])
            with self.assertRaises(cc.ChaosSecurityError):
                bridge.DesktopBatchExecutor(
                    nickname="workstation", device_spki_sha256="a" * 64, allowed_workspace_roots=[ws],
                    platform_name="linux", secrets_dir=sym_sec,
                )

            # Duplicate key rejection
            bp.write_text('{"blocked_apps":["a"],"blocked_apps":["b"]}', encoding="utf-8")
            with self.assertRaises(cc.ChaosSecurityError):
                bridge.load_blocked_apps(sec)

            # NaN rejection
            bp.write_text('{"blocked_apps":["a"], "bad": NaN}', encoding="utf-8")
            with self.assertRaises(cc.ChaosSecurityError):
                bridge.load_blocked_apps(sec)

            # Symlink rejection
            real_target = Path(td) / "real.json"
            real_target.write_text('{"blocked_apps":["ok"]}', encoding="utf-8")
            bp.unlink()
            bp.symlink_to(real_target)
            with self.assertRaises(cc.ChaosSecurityError):
                bridge.load_blocked_apps(sec)
            bp.unlink()

            # FIFO non-blocking rejection
            if hasattr(os, "mkfifo"):
                os.mkfifo(bp)
                with self.assertRaises(cc.ChaosSecurityError):
                    bridge.load_blocked_apps(sec)
                bp.unlink()

    def test_doctor_layered_exit_codes_and_zero_secret_leak(self) -> None:
        self.assertEqual(cc_cli.DOCTOR_EXIT_CODES, {
            "ok": 0, "warn": 0, "fail": 1, "explicit_reject": 2,
            "cleanup_unconfirmed": 3, "already_running": 4, "timeout": 5, "cancelled": 6,
        })
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            home = tmp / "home"
            sec = home / ".chaos-control" / "secrets"
            bus = home / ".chaos-control" / "bus"
            inst = home / ".local" / "share" / "chaos-control"
            bdir = home / ".local" / "bin"
            manifest = home / ".config" / "systemd" / "user" / "chaos-control-desktop.service"
            for d in (sec, bus, inst, bdir, manifest.parent):
                d.mkdir(parents=True, mode=0o700)
            manifest.write_text("[Unit]\nDescription=Test\n", encoding="utf-8")
            fake_wrap = inst / "chaos-control"
            fake_wrap.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            os.chmod(fake_wrap, 0o755)
            (bdir / "chaos-control").symlink_to(fake_wrap)

            # 1. Symlink vault file -> explicit_reject (exit 2)
            decoy = tmp / "decoy.pem"
            decoy.write_text("x", encoding="utf-8")
            (sec / "owner_signing_key.pem").symlink_to(decoy)
            (sec / "owner_signing_pub.spki.b64").write_text("a" * 128, encoding="utf-8")
            (sec / "owner_identity_lock.json").write_text(json.dumps({"owner_hash": "a" * 64}), encoding="utf-8")
            (sec / "registry.json").write_text("{}", encoding="utf-8")
            rep_sym = cc_cli.run_doctor_checks(
                secrets_dir=sec, bus_root=bus, install_dir=inst, bin_dir=bdir,
                service_manifest=manifest, home_dir=home, skip_systemd=True,
                path_env=f"{bdir}{os.pathsep}/usr/bin",
            )
            self.assertEqual(rep_sym["exit_reason"], "explicit_reject")
            self.assertEqual(rep_sym["exit_code"], 2)

            # 2. Timeout from systemctl -> exit 5
            def _timeout_runner(_cmd):
                raise subprocess.TimeoutExpired(_cmd, 10)
            rep_to = cc_cli.run_doctor_checks(
                secrets_dir=sec, bus_root=bus, install_dir=inst, bin_dir=bdir,
                service_manifest=manifest, home_dir=home, skip_systemd=False,
                systemctl_runner=_timeout_runner, path_env=f"{bdir}{os.pathsep}/usr/bin",
            )
            self.assertEqual(rep_to["exit_reason"], "timeout")
            self.assertEqual(rep_to["exit_code"], 5)

            # 3. cmd_doctor cancel (KeyboardInterrupt) -> exit 6 and already_running -> exit 4
            with mock.patch.object(cc_cli, "run_doctor_checks", side_effect=KeyboardInterrupt):
                buf = io.StringIO()
                with redirect_stdout(buf):
                    rc = cc_cli.main(["doctor", "--json"])
                self.assertEqual(rc, 6)
                self.assertEqual(json.loads(buf.getvalue())["exit_reason"], "cancelled")

            with mock.patch.object(cc_cli, "run_doctor_checks", side_effect=FileExistsError("locked")):
                buf = io.StringIO()
                with redirect_stdout(buf):
                    rc = cc_cli.main(["doctor", "--json"])
                self.assertEqual(rc, 4)
                self.assertEqual(json.loads(buf.getvalue())["exit_reason"], "already_running")

            # 4. Symlinked secrets_dir and symlinked bus_root -> explicit_reject (exit 2)
            sym_sec = tmp / "sec_symlink"
            sym_sec.symlink_to(sec)
            rep_sym_sec = cc_cli.run_doctor_checks(
                secrets_dir=sym_sec, bus_root=bus, install_dir=inst, bin_dir=bdir,
                service_manifest=manifest, home_dir=home, skip_systemd=True,
                path_env=f"{bdir}{os.pathsep}/usr/bin",
            )
            self.assertEqual(rep_sym_sec["exit_reason"], "explicit_reject")
            self.assertEqual(rep_sym_sec["exit_code"], 2)

            sym_bus = tmp / "bus_symlink"
            sym_bus.symlink_to(bus)
            rep_sym_bus = cc_cli.run_doctor_checks(
                secrets_dir=sec, bus_root=sym_bus, install_dir=inst, bin_dir=bdir,
                service_manifest=manifest, home_dir=home, skip_systemd=True,
                path_env=f"{bdir}{os.pathsep}/usr/bin",
            )
            self.assertEqual(rep_sym_bus["exit_reason"], "explicit_reject")
            self.assertEqual(rep_sym_bus["exit_code"], 2)

            # 5. Zero-secret leakage when corrupt file exception embeds token + email + synthetic PEM + raw hex
            (sec / "owner_signing_key.pem").unlink()
            (sec / "owner_signing_key.pem").write_text("k", encoding="utf-8")
            os.chmod(sec / "owner_signing_key.pem", 0o600)
            synth_pem = (
                "-----BEGIN " + "EC PRIVATE KEY-----\n"
                "MHcCAQEEISYNTHETICKEYBODYFORTESTINGONLY1234567890\n"
                "-----END " + "EC PRIVATE KEY-----"
            )
            raw_hex = "deadbeef" * 8
            fake_secret = f"Bearer SUPER_SECRET_TOKEN_XYZ999 owner@example.com {raw_hex}\n{synth_pem}"
            with mock.patch.object(cc_cli, "_read_strict_json_safe", side_effect=ValueError(fake_secret)):
                buf = io.StringIO()
                with redirect_stdout(buf):
                    rc = cc_cli.main([
                        "doctor", "--secrets-dir", str(sec), "--bus-root", str(bus),
                        "--install-dir", str(inst), "--bin-dir", str(bdir), "--skip-systemd", "--json",
                    ])
                self.assertEqual(rc, 1)
                raw = buf.getvalue()
                self.assertNotIn("SUPER_SECRET_TOKEN_XYZ999", raw)
                self.assertNotIn("owner@example.com", raw)
                self.assertNotIn("MHcCAQEEISYNTHETICKEYBODY", raw)
                self.assertNotIn(raw_hex, raw)

    def test_desktop_pairing_lock_exclusive_0600_and_symlink_reject(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            sec = Path(td) / "secrets"
            with cc_cli.acquire_pairing_lock(sec, label="test1") as lp:
                self.assertTrue(lp.is_file())
                self.assertEqual(stat.S_IMODE(lp.lstat().st_mode), 0o600)
                with self.assertRaises(FileExistsError):
                    with cc_cli.acquire_pairing_lock(sec, label="test2"):
                        pass
                # cmd_revoke shares the pairing lock
                with self.assertRaises(FileExistsError):
                    cc_cli.cmd_revoke(SimpleNamespace(secrets_dir=str(sec), nickname="workstation"))
            self.assertFalse((sec / ".pairing.lock").exists())

            # Symlink secrets_dir and regular-file secrets_dir rejected with PermissionError
            sym_sec = Path(td) / "sec_link"
            sym_sec.symlink_to(sec)
            with self.assertRaises(PermissionError) as sym_dir_ctx:
                with cc_cli.acquire_pairing_lock(sym_sec, label="symdir"):
                    pass
            self.assertIn("EXPLICIT_REJECT", str(sym_dir_ctx.exception))

            file_sec = Path(td) / "sec_file"
            file_sec.write_text("not a dir", encoding="utf-8")
            with self.assertRaises(PermissionError) as file_dir_ctx:
                with cc_cli.acquire_pairing_lock(file_sec, label="filedir"):
                    pass
            self.assertIn("EXPLICIT_REJECT", str(file_dir_ctx.exception))

            # Symlink lock rejected with PermissionError (EXPLICIT_REJECT) without touching target
            tgt = Path(td) / "target"
            tgt.write_text("KEEP", encoding="utf-8")
            (sec / ".pairing.lock").symlink_to(tgt)
            with self.assertRaises(PermissionError) as sym_lock_ctx:
                with cc_cli.acquire_pairing_lock(sec, label="sym"):
                    pass
            self.assertIn("EXPLICIT_REJECT", str(sym_lock_ctx.exception))
            self.assertEqual(tgt.read_text(encoding="utf-8"), "KEEP")
            (sec / ".pairing.lock").unlink()

            # Stale dead-PID lock (>300s old) recovered atomically; live-PID old lock and dead-PID fresh lock stay rejected
            lock_p = sec / ".pairing.lock"
            lock_p.write_text(json.dumps({"pid": os.getpid(), "created_at": time.time() - 600, "label": "live"}), encoding="utf-8")
            with self.assertRaises(FileExistsError):
                with cc_cli.acquire_pairing_lock(sec, label="vs_live"):
                    pass

            dead_pid = 999_999_999
            lock_p.write_text(json.dumps({"pid": dead_pid, "created_at": time.time() - 30, "label": "fresh_dead"}), encoding="utf-8")
            with self.assertRaises(FileExistsError):
                with cc_cli.acquire_pairing_lock(sec, label="vs_fresh_dead"):
                    pass

            lock_p.write_text(json.dumps({"pid": dead_pid, "created_at": time.time() - 600, "label": "stale_dead"}), encoding="utf-8")
            with mock.patch("os.kill", side_effect=PermissionError):
                with self.assertRaises(FileExistsError):
                    with cc_cli.acquire_pairing_lock(sec, label="vs_perm_err"):
                        pass
            self.assertTrue(lock_p.exists())

            # Non-finite created_at (NaN) rejected as non-stale
            lock_p.write_text('{"pid": 999999999, "created_at": NaN, "label": "nan_ts"}', encoding="utf-8")
            with mock.patch("os.kill", side_effect=ProcessLookupError):
                with self.assertRaises(FileExistsError):
                    with cc_cli.acquire_pairing_lock(sec, label="vs_nan"):
                        pass
            self.assertTrue(lock_p.exists())

            # Stale dead-PID lock recovered cleanly
            lock_p.write_text(json.dumps({"pid": dead_pid, "created_at": time.time() - 600, "label": "stale_dead"}), encoding="utf-8")
            with mock.patch("os.kill", side_effect=ProcessLookupError):
                with cc_cli.acquire_pairing_lock(sec, label="recovered") as rec_lp:
                    self.assertTrue(rec_lp.is_file())
                    self.assertEqual(json.loads(rec_lp.read_text(encoding="utf-8"))["label"], "recovered")
            self.assertFalse(lock_p.exists())

            # FIFO .pairing.lock rejected with PermissionError("EXPLICIT_REJECT")
            if hasattr(os, "mkfifo"):
                os.mkfifo(lock_p)
                try:
                    with self.assertRaises(PermissionError) as fifo_ctx:
                        with cc_cli.acquire_pairing_lock(sec, label="fifo"):
                            pass
                    self.assertIn("EXPLICIT_REJECT", str(fifo_ctx.exception))
                finally:
                    lock_p.unlink()

            # Symlink secrets_dir rejected via cmd_pair_phone and cmd_enroll_desktop
            with self.assertRaises(PermissionError) as pair_sym_ctx:
                cc_cli.cmd_pair_phone(SimpleNamespace(secrets_dir=str(sym_sec)))
            self.assertIn("EXPLICIT_REJECT", str(pair_sym_ctx.exception))

            with self.assertRaises(PermissionError) as enroll_sym_ctx:
                cc_cli.cmd_enroll_desktop(SimpleNamespace(secrets_dir=str(sym_sec)))
            self.assertIn("EXPLICIT_REJECT", str(enroll_sym_ctx.exception))


if __name__ == "__main__":
    unittest.main()
