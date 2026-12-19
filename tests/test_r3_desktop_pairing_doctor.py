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
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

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

        // Winner token releases cleanly and next session succeeds
        mgr.endPairingSession(winnerTok.get());
        check(!mgr.isPairingInProgress(), "released");
        mgr.endPairingSession(winnerTok.get()); // idempotent release
        String tok2 = mgr.beginPairingSession("phone_next");
        try {
            check(mgr.isPairingInProgress(), "reacquired");
        } finally {
            mgr.endPairingSession(tok2);
        }
        check(!mgr.isPairingInProgress(), "released finally");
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
                str(JAVA_DIR / "ShaftMcpMobileAdapter.java"),
                str(JAVA_DIR / "ZeroPcPairingManager.java"),
                str(src_file),
            ]
            c_proc = subprocess.run(
                ["javac", "--release", "17", "-d", str(out_dir), *java_files],
                capture_output=True,
                text=True,
            )
            self.assertEqual(c_proc.returncode, 0, msg=c_proc.stderr)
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
        self.assertIn("Walk-UiaNode", bridge._WINDOWS_UIA_SCRIPT)
        self.assertIn("TreeWalker]::ControlViewWalker", bridge._WINDOWS_UIA_SCRIPT)
        self.assertIn("BoundingRectangle", bridge._WINDOWS_UIA_SCRIPT)
        self.assertIn("InvokePattern", bridge._WINDOWS_UIA_SCRIPT)
        self.assertIn("ValuePattern", bridge._WINDOWS_UIA_SCRIPT)
        self.assertIn("ScrollPattern", bridge._WINDOWS_UIA_SCRIPT)
        self.assertIn("SetFocus", bridge._WINDOWS_UIA_SCRIPT)
        self.assertIn("focus_stolen", bridge._WINDOWS_UIA_SCRIPT)
        self.assertIn("minimized", bridge._WINDOWS_UIA_SCRIPT)
        self.assertIn("active", bridge._WINDOWS_UIA_SCRIPT)
        self.assertNotIn("[double]::IsFinite", bridge._WINDOWS_UIA_SCRIPT)
        self.assertEqual(
            win._supported_ops,
            frozenset({"window_list", "ui_tree", "focus_window", "act_background", "ui_replace_text", "scroll"}),
        )

    def test_macos_ax_script_contains_ui_tree_actions_and_permission_missing(self) -> None:
        mac = bridge.MacOsAccessibilityAdapter()
        s = bridge._MACOS_AX_SCRIPT
        for tok in ("ui_tree", "focus_window", "act_background", "ui_replace_text", "AXPress", "AXScroll", "PERMISSION_MISSING", "bounds", "active", "minimized", "focus_stolen", "isSecureEl"):
            self.assertIn(tok, s)
        self.assertIn("ui_tree", mac._supported_ops)
        self.assertIn("act_background", mac._supported_ops)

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


class UnifiedDesktopHelpersAndBrowserTests(unittest.TestCase):
    def test_compact_desktop_tree_and_norm1000_validation(self) -> None:
        nodes = [
            {"name": "Lower", "role": "button", "bounds": [10, 200, 100, 240]},
            {"name": "TopRight", "role": "button", "bounds": [300, 20, 400, 60]},
            {"name": "TopLeft", "role": "button", "bounds": [10, 20, 100, 60]},
            {"name": "TopLeft", "role": "button", "bounds": [10, 20, 100, 60]},  # duplicate
            {"name": "Occluded", "role": "button", "bounds": [10, 20, 50, 50], "occluded": True},
            {"name": "PW", "text": "SUPER_PW_123", "role": "password text", "password": True, "bounds": [10, 80, 100, 110]},
            {"name": "Mail", "text": "user@example.com", "role": "label", "bounds": [10, 120, 120, 150]},
        ]
        res = bridge.compact_desktop_tree(nodes, coord_space="norm1000", without_repeats=True)
        self.assertTrue(res["untrusted_screen_content"])
        self.assertEqual(res["content_origin"], "desktop_ui_tree")
        names = [n["name"] for n in res["nodes"]]
        self.assertEqual(names, ["TopLeft", "TopRight", "", "Mail", "Lower"])
        self.assertNotIn("SUPER_PW_123", json.dumps(res))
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

        # Write failure triggers clear cleanup
        cleared = []
        def _boom_write(_s):
            raise RuntimeError("clip write err")
        w_fail = bridge.clipboard_paste_with_restore(
            "hello",
            read_clipboard_fn=lambda: "orig",
            write_clipboard_fn=_boom_write,
            paste_fn=lambda: {"ok": True},
            clear_clipboard_fn=lambda: cleared.append(True),
        )
        self.assertFalse(w_fail["ok"])
        self.assertEqual(cleared, [True])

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
                nickname="rog",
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
                nickname="rog",
                device_spki_sha256="a" * 64,
                allowed_workspace_roots=[ws],
                platform_name="linux",
                ui_runner=_runner,
                secrets_dir=sec,
            )
            self.assertEqual(exe.execute_step({"cmd": "desktop.focus_window", "title": "1Password"})["error_code"], "BLOCKED_APP_VISIBLE")
            self.assertEqual(exe.execute_step({"cmd": "desktop.act_background", "action": "invoke", "window_title": "Bitwarden", "selector": "ok"})["error_code"], "BLOCKED_APP_VISIBLE")
            wl = exe.execute_step({"cmd": "desktop.window_list"})
            self.assertTrue(wl["ok"])
            self.assertEqual([w["title"] for w in wl["windows"]], ["Editor"])
            obs = exe.execute_step({"cmd": "ui.observe_state", "exclude_packages": []})
            self.assertNotIn("MasterPW", json.dumps(obs))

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

            # 4. Zero-secret leakage when corrupt file exception embeds token + email + PEM
            (sec / "owner_signing_key.pem").unlink()
            (sec / "owner_signing_key.pem").write_text("k", encoding="utf-8")
            os.chmod(sec / "owner_signing_key.pem", 0o600)
            fake_secret = "Bearer SUPER_SECRET_TOKEN_XYZ999 owner@example.com"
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

    def test_desktop_pairing_lock_exclusive_0600_and_symlink_reject(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            sec = Path(td) / "secrets"
            with cc_cli.acquire_pairing_lock(sec, label="test1") as lp:
                self.assertTrue(lp.is_file())
                self.assertEqual(stat.S_IMODE(lp.lstat().st_mode), 0o600)
                with self.assertRaises(FileExistsError):
                    with cc_cli.acquire_pairing_lock(sec, label="test2"):
                        pass
            self.assertFalse((sec / ".pairing.lock").exists())

            # Symlink lock rejected without touching target
            tgt = Path(td) / "target"
            tgt.write_text("KEEP", encoding="utf-8")
            (sec / ".pairing.lock").symlink_to(tgt)
            with self.assertRaises(FileExistsError):
                with cc_cli.acquire_pairing_lock(sec, label="sym"):
                    pass
            self.assertEqual(tgt.read_text(encoding="utf-8"), "KEEP")


if __name__ == "__main__":
    unittest.main()
