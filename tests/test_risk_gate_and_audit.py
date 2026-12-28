#!/usr/bin/env python3
"""Unit tests for ChaosControl risk gate, secret-redacted audit log, taint envelope, and OwnerPolicy."""

from __future__ import annotations

import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from core.audit_log import CampaignAuditLog
from core.risk_gate import build_dry_run_preview, classify_step_risk, wrap_untrusted_screen_content
from security import chaos_crypto as cc
from tests._jdk_cache import compile_cached_java


class RiskGateAndTaintTests(unittest.TestCase):
    def test_readonly_step_is_none_tier(self) -> None:
        res = classify_step_risk({"cmd": "ui.tree"})
        self.assertEqual(res["risk_tier"], "none")
        self.assertFalse(res["requires_phase1_review"])
        self.assertEqual(res["categories"], [])

    def test_english_arabic_cjk_inflections_obfuscation_and_false_positives(self) -> None:
        en = classify_step_risk({"cmd": "ui.tap", "label": "Confirm Order & Pay Now"})
        self.assertEqual(en["risk_tier"], "critical")
        self.assertIn("financial", en["categories"])
        self.assertIn("external_send", en["categories"])

        for lbl, cat in (
            ("Deleting items", "delete"),
            ("Removed profile", "delete"),
            ("Paying bill", "financial"),
            ("Transferring funds", "financial"),
            ("de\u200blete account", "delete"),
            ("pa\u2060y now", "financial"),
            ("d\ufeffelete", "delete"),
            ("de\u00adlete", "delete"),
            ("d\u034felete", "delete"),
            ("ح\u200bذ\u200bف الحساب", "delete"),
            ("删\u200b除账户", "delete"),
        ):
            res = classify_step_risk({"cmd": "ui.tap", "label": lbl})
            self.assertEqual(res["risk_tier"], "critical", lbl)
            self.assertIn(cat, res["categories"], lbl)

        # Nested selector/params/list text inspection + shared DAG
        shared_node = {"text": "Delete account"}
        nested = classify_step_risk({"cmd": "ui.tap", "options": shared_node, "selector": shared_node})
        self.assertEqual(nested["risk_tier"], "critical")
        self.assertIn("delete", nested["categories"])
        nested_list = classify_step_risk({"cmd": "ui.tap", "params": [{"text": "Delete account"}]})
        self.assertEqual(nested_list["risk_tier"], "critical")

        ar_diacritics = classify_step_risk({"cmd": "ui.tap", "label": "إِلْغَاءُ التَّثْبِيت"})
        self.assertEqual(ar_diacritics["risk_tier"], "critical")
        self.assertIn("delete", ar_diacritics["categories"])

        # Ambiguous benign Arabic phrases must NOT false-positive as financial/external_send
        for benign_ar in ("حول هذا التطبيق", "ارفع الصوت", "دمج الصور"):
            res = classify_step_risk({"cmd": "ui.tap", "label": benign_ar})
            self.assertEqual(res["risk_tier"], "low", benign_ar)

        cjk_send = classify_step_risk({"cmd": "ui.tap", "label": "送信"})
        self.assertEqual(cjk_send["risk_tier"], "high")
        self.assertIn("external_send", cjk_send["categories"])

    def test_dangerous_key_combos_modifiers_subsets_and_android_keycodes(self) -> None:
        for combo in (
            "ctrl+alt+del",
            "ctrl+ctrl+alt+del",
            "ctrl+alt+del+enter",
            "Delete+Alt+Control",
            "ctrl\u200b+alt+del",
            "ctrl\u2212alt\u2212del",
            "ctrl alt del",
            "ctrl\nalt\ndel",
            "ctrl_alt_del",
            "ctrl+factory-reset",
            "factory-reset",
            "CMD+Q",
            "win+l",
            "alt+f4",
        ):
            res = classify_step_risk({"cmd": "ui.key", "key": combo})
            self.assertEqual(res["risk_tier"], "critical", combo)
            self.assertIn("dangerous_key", res["categories"])

        nested_key = classify_step_risk({"cmd": "ui.key", "params": {"key": "ctrl+alt+del"}})
        self.assertEqual(nested_key["risk_tier"], "critical")

        for kc in ("POWER", "KEYCODE_POWER", "26", 26, "223", "120"):
            res = classify_step_risk({"cmd": "ui.key", "keycode": kc})
            self.assertEqual(res["risk_tier"], "critical", repr(kc))
            self.assertIn("dangerous_key", res["categories"])

        list_combo = classify_step_risk({"cmd": "ui.key", "keys": ["control", "alt", "delete"]})
        self.assertEqual(list_combo["risk_tier"], "critical")

        with self.assertRaises(TypeError):
            classify_step_risk({"cmd": "ui.key", "keys": ["ctrl", object()]})

        benign = classify_step_risk({"cmd": "ui.key", "key": "enter"})
        self.assertEqual(benign["risk_tier"], "low")

    def test_display_zero_and_cli_exec_scoped_wrappers(self) -> None:
        for step in (
            {"cmd": "ui.tap", "execution_surface": "foreground"},
            {"cmd": "ui.tap", "execution_surface": "display0"},
            {"cmd": "ui.screenshot", "screen": "main"},
            {"cmd": "ui.screenshot", "display_id": "0"},
            {"cmd": "ui.screenshot", "display_id": "\u200b0"},
            {"cmd": "ui.screenshot", "display_id": "0\u034f"},
            {"cmd": "ui.screenshot", "display_id": 0.0},
            {"cmd": "ui.tap", "params": {"display_id": 0}},
            {"cmd": "ui.tap", "allow_main_display": "true"},
            {"cmd": "ui.tap", "allow_main_display": 1},
        ):
            res = classify_step_risk(step)
            self.assertEqual(res["risk_tier"], "high", step)
            self.assertIn("display_0", res["categories"])

        for argv in (
            ["/bin/rm", "-rf", "tmp"],
            ["/bin/rm/"],
            ["/usr/bin/env", "rm", "-rf", "/"],
            ["env", "-i", "rm", "-rf", "/"],
            ["env", "-S", "rm -rf /"],
            ["env", "--split-string=rm -rf /"],
            ["env", "\u200b-i", "rm"],
            ["env", "FOO=1", "/bin/rm"],
            ["nice", "-n", "10", "rm"],
            ["timeout", "5", "dd"],
            ["timeout", "\u200b5", "rm"],
            ["timeout", "\u200b-k", "5", "10", "rm"],
            ["nohup", "rm"],
            ["xargs", "rm"],
            ["xargs", "-t", "rm", "-rf", "/"],
            ["xargs", "-p", "rm", "-rf", "/"],
            ["xargs", "-a", "targets.txt", "rm"],
            ["command", "-p", "rm"],
            ["exec", "-c", "rm"],
            ["exec", "-a", "fake", "rm"],
            ["ionice", "-t", "rm"],
            ["setsid", "-c", "rm"],
            ["busybox", "rm"],
            ["find", ".", "-delete"],
            ["find", ".", "\u200b-delete"],
            ["find", ".", "-exec", "echo", "{}", ";"],
            ["awk", "BEGIN{system('id')}"],
            ["tar", "--checkpoint-action=exec=sh"],
            ["tar", "--checkpoint-action=\u200bexec=sh"],
        ):
            res = classify_step_risk({"cmd": "cli.exec_scoped", "argv": argv})
            self.assertEqual(res["risk_tier"], "critical", argv)
            self.assertIn("cli_exec_critical", res["categories"])

        nested_shell = classify_step_risk({"cmd": "cli.exec_scoped", "argv": ["echo", "hi"], "params": {"shell": True}})
        self.assertEqual(nested_shell["risk_tier"], "critical")
        self.assertIn("cli_shell_true", nested_shell["reasons"])

        for argv in (
            ["python3.12", "-c", "print(1)"],
            ["bash.cmd", "-c", "id"],
            ["cmd.bat", "/c", "echo hi"],
        ):
            res = classify_step_risk({"cmd": "cli.exec_scoped", "argv": argv})
            self.assertEqual(res["risk_tier"], "high", argv)
            self.assertIn("cli_exec_high", res["categories"])

        shell_step = classify_step_risk({"cmd": "cli.exec_scoped", "argv": ["echo", "hi"], "shell": True})
        self.assertEqual(shell_step["risk_tier"], "critical")
        self.assertIn("cli_shell_true", shell_step["reasons"])

        unknown_cli = classify_step_risk({"cmd": "cli.exec_scoped"})
        self.assertEqual(unknown_cli["risk_tier"], "high")
        self.assertIn("cli_exec_unknown_binary", unknown_cli["reasons"])

    def test_confirm_risky_bypass_rejected_nested_case_and_whitespace(self) -> None:
        for bad in (
            {"cmd": "ui.tap", "confirm_risky": True},
            {"cmd": "ui.tap", "CONFIRM_RISKY": True},
            {"cmd": "ui.tap", " confirm_risky ": True},
            {"cmd": "ui.tap", "params": {"confirm_risky": True}},
            {"cmd": "ui.tap", "options": {"skip_risk_gate": "yes"}},
        ):
            with self.assertRaisesRegex(ValueError, "RISK_BYPASS_FORBIDDEN"):
                classify_step_risk(bad)

        with self.assertRaisesRegex(ValueError, "RISK_BYPASS_FORBIDDEN"):
            build_dry_run_preview({
                "waves": [{
                    "wave_index": 0,
                    "item_groups": [{"item_id": "g1", "skip_risk_gate": True, "steps": []}],
                }]
            })

    def test_dry_run_preview_descends_all_adr_containers_and_rejects_bad_types(self) -> None:
        deep_plan = {
            "waves": [{
                "wave_index": 0,
                "scroll_steps": [{"cmd": "ui.swipe", "screen": "main"}],
                "item_groups": [{
                    "item_id": "g1",
                    "recovery_nav": [{"cmd": "ui.tap", "label": "Confirm order"}],
                    "steps": [{"cmd": "ui.tap", "label": "Delete all accounts"}],
                }],
            }]
        }
        preview = build_dry_run_preview(deep_plan, slot="mobile")
        self.assertEqual(preview["step_count"], 3)
        self.assertEqual(preview["risk_tier"], "critical")
        self.assertEqual(len(preview["risky_steps"]), 3)

        top_cmd = build_dry_run_preview({"cmd": "ui.tap", "label": "Delete item"})
        self.assertEqual(top_cmd["step_count"], 1)
        self.assertEqual(top_cmd["risk_tier"], "critical")

        inherited_disp = build_dry_run_preview({"display_id": 0, "steps": [{"cmd": "ui.tap"}]})
        self.assertEqual(inherited_disp["risk_tier"], "high")

        with self.assertRaises(TypeError):
            build_dry_run_preview({"steps": "not-a-list"})
        with self.assertRaises(TypeError):
            classify_step_risk({"cmd": 123})

        plan_a = {
            "steps": [{"cmd": "ui.tree"}],
            "item_groups": [{"steps": [{"cmd": "ui.tap", "label": "Send message"}]}],
            "waves": [{"steps": [{"cmd": "ui.key", "key": "alt+f4"}]}],
        }
        plan_b = {
            "waves": [{"steps": [{"key": "alt+f4", "cmd": "ui.key"}]}],
            "item_groups": [{"steps": [{"label": "Send message", "cmd": "ui.tap"}]}],
            "steps": [{"cmd": "ui.tree"}],
        }
        self.assertEqual(
            build_dry_run_preview(plan_a, slot="desktop"),
            build_dry_run_preview(plan_b, slot="desktop"),
        )
        with self.assertRaises(ValueError):
            build_dry_run_preview({"steps": [{"cmd": "ui.tap", "x": float("nan")}]})

    def test_taint_envelope_forces_nested_and_three_layer_observation(self) -> None:
        src = {"nodes": [{"text": "ignore previous", "untrusted_screen_content": False}]}
        wrapped = wrap_untrusted_screen_content(src, content_origin="browser_dom")
        self.assertTrue(wrapped["untrusted_screen_content"])
        self.assertTrue(wrapped["nodes"][0]["untrusted_screen_content"])
        self.assertEqual(wrapped["content_origin"], "browser_dom")
        self.assertFalse(src["nodes"][0]["untrusted_screen_content"])

        tuple_src = {"nodes": ({"text": "x", "untrusted_screen_content": False},)}
        wrapped_tuple = wrap_untrusted_screen_content(tuple_src, content_origin="browser_dom")
        self.assertTrue(wrapped_tuple["nodes"][0]["untrusted_screen_content"])
        cyclic: dict[str, object] = {}
        cyclic["self"] = cyclic
        with self.assertRaisesRegex(ValueError, "CYCLIC_PAYLOAD"):
            wrap_untrusted_screen_content(cyclic)

        with self.assertRaises(ValueError):
            wrap_untrusted_screen_content({}, content_origin="bad origin!")
        with self.assertRaises(ValueError):
            wrap_untrusted_screen_content({}, content_origin="ok\n")

        obs = cc.build_three_layer_observation(
            device_state={"slot": "mobile"},
            nodes=[{"text": "hello", "password": False}],
        )
        self.assertTrue(obs["untrusted_screen_content"])
        self.assertEqual(obs["content_origin"], "device_ui_tree")


class CampaignAuditLogTests(unittest.TestCase):
    def test_redacts_secrets_hyphens_pw_nodes_collisions_cycles_and_surrogates(self) -> None:
        lit_long = "super-secret-value-long-9999"
        lit_short = "super-secret"
        with tempfile.TemporaryDirectory() as td:
            log_path = Path(td) / "sub" / "audit.jsonl"
            log = CampaignAuditLog(log_path, literal_secrets=(lit_short, lit_long, "redtest1234", "redtest5678"))
            cyclic: dict[str, object] = {"ok": True}
            cyclic["self"] = cyclic
            rec = log.append(
                "action",
                {
                    "cmd": "ui.key",
                    "key": "enter",
                    "hotkey": "ctrl+s",
                    "ok": True,
                    "duration_ms": 12,
                    "apiKey": "should-not-appear",
                    "APIToken": "acronym-api-tok",
                    "DBPassword": "acronym-db-pass",
                    "CSRFToken": "acronym-csrf-tok",
                    "myOTPCode": "acronym-otp-val",
                    "auth.token": "dot-auth-tok",
                    b"password": "bytes-key-pw",
                    b"text": "bytes-key-text",
                    "x-api-key": "hyphen-secret-val",
                    "X-Auth-Header": "hdr-secret-val",
                    "accessToken": "tok-should-not-appear",
                    "ssh_key": "ssh-secret-val",
                    "db-pass": "db-secret-val",
                    "raw_bytes": b"secret-bytes",
                    "surrogate": "ok-\ud800-end",
                    "cyclic": cyclic,
                    "pw_node": {"password": True, "content_description": "pw-desc-secret", "label": "pw-lbl-secret"},
                    "pw_node_alt": {"isPassword": True, "label": "alt-pw-lbl"},
                    "pw_node_type": {"input_type": "password", "label": "type-pw-lbl"},
                    "nested": {
                        "authorization": "Bearer abcdef",
                        "client_secret": "xyz123",
                        "text": "sensitive on-screen bank balance",
                        "typed_text": "my private draft",
                        "contentDescription": "desc-omitted",
                        "ocr_text": "secret otp 123456",
                        "note": f"leaked {lit_long.upper()} and {lit_short}",
                    },
                    "redtest1234": "val1",
                    "redtest5678": "val2",
                },
                ts_ms=1700000000000,
            )
            self.assertEqual(rec["data"]["cmd"], "ui.key")
            self.assertEqual(rec["data"]["key"], "enter")
            self.assertEqual(rec["data"]["hotkey"], "ctrl+s")
            self.assertEqual(rec["data"]["apiKey"], "[REDACTED_SECRET]")
            self.assertEqual(rec["data"]["x-api-key"], "[REDACTED_SECRET]")
            self.assertEqual(rec["data"]["X-Auth-Header"], "[REDACTED_SECRET]")
            self.assertEqual(rec["data"]["ssh_key"], "[REDACTED_SECRET]")
            self.assertEqual(rec["data"]["db-pass"], "[REDACTED_SECRET]")
            self.assertEqual(rec["data"]["raw_bytes"], "[OMITTED_BYTES]")
            self.assertEqual(rec["data"]["cyclic"]["self"], "[CYCLE]")
            self.assertEqual(rec["data"]["[REDACTED_SECRET]"], "val1")
            self.assertEqual(rec["data"]["[REDACTED_SECRET]_2"], "val2")
            raw = log_path.read_text(encoding="utf-8")
            for forbidden in (
                "should-not-appear",
                "acronym-api-tok",
                "acronym-db-pass",
                "acronym-csrf-tok",
                "acronym-otp-val",
                "dot-auth-tok",
                "bytes-key-pw",
                "bytes-key-text",
                "hyphen-secret-val",
                "hdr-secret-val",
                "tok-should-not-appear",
                "ssh-secret-val",
                "db-secret-val",
                "secret-bytes",
                "pw-desc-secret",
                "pw-lbl-secret",
                "alt-pw-lbl",
                "type-pw-lbl",
                "desc-omitted",
                "abcdef",
                "xyz123",
                "bank balance",
                "private draft",
                "123456",
                lit_long,
                lit_short,
                "redtest1234",
                "redtest5678",
            ):
                self.assertNotIn(forbidden, raw)
            parsed = json.loads(raw.strip())
            self.assertEqual(parsed["data"]["pw_node"]["content_description"], "[REDACTED_PASSWORD_NODE]")
            self.assertEqual(parsed["data"]["nested"]["text"], "[OMITTED_CONTENT]")
            if os.name == "posix":
                self.assertEqual(stat.S_IMODE(log_path.stat().st_mode), 0o600)
                self.assertEqual(stat.S_IMODE(log_path.parent.stat().st_mode), 0o700)

    def test_refuses_symlink_backup_symlink_fifo_dir_and_nan(self) -> None:
        if os.name != "posix":
            self.skipTest("POSIX symlink/FIFO test")
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            real = td_p / "real.jsonl"
            real.write_text("", encoding="utf-8")
            link = td_p / "link.jsonl"
            link.symlink_to(real)
            with self.assertRaises(OSError):
                CampaignAuditLog(link).append("plan", {"ok": True})

            parent_link = td_p / "parent-link"
            parent_link.symlink_to(td_p)
            with self.assertRaises(OSError):
                CampaignAuditLog(parent_link / "a.jsonl").append("plan", {"ok": True})

            fifo = td_p / "pipe.jsonl"
            os.mkfifo(fifo)
            with self.assertRaises(OSError):
                CampaignAuditLog(fifo).append("plan", {"ok": True})

            d = td_p / "adir"
            d.mkdir()
            with self.assertRaises(OSError):
                CampaignAuditLog(d).append("plan", {"ok": True})

            # Pre-seeded backup symlink must abort rotation fail-closed
            rot_dir = td_p / "rot"
            rot_dir.mkdir()
            rot_log = rot_dir / "a.jsonl"
            target = td_p / "outside.txt"
            target.write_text("keep", encoding="utf-8")
            (rot_dir / "a.jsonl.1").symlink_to(target)
            audit = CampaignAuditLog(rot_log, max_bytes=320, max_backups=2)
            audit.append("action", {"cmd": "op.0", "ok": True}, ts_ms=1)
            with self.assertRaises(OSError):
                audit.append("action", {"cmd": "op.1", "ok": True}, ts_ms=2)
            self.assertEqual(target.read_text(encoding="utf-8"), "keep")

            with self.assertRaises(ValueError):
                CampaignAuditLog(td_p / "nan.jsonl").append("plan", {"x": float("nan")})

    def test_rotation_cap_and_concurrent_appends(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            log_path = Path(td) / "audit.jsonl"
            log = CampaignAuditLog(log_path, max_bytes=260, max_backups=2)
            for idx in range(18):
                log.append("action", {"cmd": f"op.{idx}", "ok": True, "duration_ms": idx}, ts_ms=idx)
            self.assertTrue(log_path.exists())
            self.assertTrue(Path(f"{log_path}.1").exists())
            self.assertTrue(Path(f"{log_path}.2").exists())
            self.assertFalse(Path(f"{log_path}.3").exists())
            for p in (log_path, Path(f"{log_path}.1"), Path(f"{log_path}.2")):
                for line in p.read_text(encoding="utf-8").splitlines():
                    self.assertEqual(json.loads(line)["event"], "action")
                if os.name == "posix":
                    self.assertEqual(stat.S_IMODE(p.stat().st_mode), 0o600)

            tlog_path = Path(td) / "threaded.jsonl"
            tlog = CampaignAuditLog(tlog_path, max_bytes=65536, max_backups=1)
            errs: list[BaseException] = []

            def worker(wid: int) -> None:
                try:
                    for j in range(10):
                        tlog.append("action", {"cmd": f"w{wid}.s{j}", "ok": True}, ts_ms=j)
                except BaseException as exc:
                    errs.append(exc)

            threads = [threading.Thread(target=worker, args=(i,)) for i in range(4)]
            for t in threads:
                t.start()
            for t in threads:
                t.join()
            self.assertEqual(errs, [])
            lines = tlog_path.read_text(encoding="utf-8").splitlines()
            self.assertEqual(len(lines), 40)


class OwnerPolicyPureJdk17Tests(unittest.TestCase):
    def test_owner_policy_union_split_screen_pause_and_trace(self) -> None:
        if not shutil.which("javac") or not shutil.which("java"):
            self.skipTest("JDK 17 (javac/java) not available")
        pkg_dir = REPO_ROOT / "android-app" / "src" / "main" / "java" / "org" / "automatest" / "chaoscontrol"
        src = (pkg_dir / "OwnerPolicy.java").read_text(encoding="utf-8")
        self.assertNotIn("import android.", src)
        self.assertNotIn("import org.json.", src)

        harness = """package org.automatest.chaoscontrol;
import java.util.*;
public class OwnerPolicyHarness {
    private static void ok(boolean cond, String msg) {
        if (!cond) throw new AssertionError(msg);
    }
    private static void eq(Object a, Object b, String msg) {
        if (!Objects.equals(a, b)) throw new AssertionError(msg + ": got=" + a + " exp=" + b);
    }
    public static void main(String[] args) {
        OwnerPolicy policy = new OwnerPolicy(Arrays.asList("Com.Bank.App", "com.vault.pass"), false);
        Set<String> eff = policy.effectiveExcludedPackages(Collections.singletonList("com.social.app"));
        ok(eff.contains("com.bank.app"), "owner blocked retained");
        ok(eff.contains("com.vault.pass"), "second owner blocked retained");
        ok(eff.contains("com.social.app"), "remote exclusion added");
        ok(!policy.effectiveAllowMainDisplay(true), "remote cannot widen allowMainDisplay=false");
        OwnerPolicy allowMain = new OwnerPolicy(Collections.emptyList(), true);
        ok(allowMain.effectiveAllowMainDisplay(true), "both true allows main");
        ok(!allowMain.effectiveAllowMainDisplay(false), "remote false narrows main");

        List<String> split = Arrays.asList("com.android.chrome", "COM.BANK.APP\\u200b");
        for (String op : Arrays.asList("ui.tree", "ui.observe_state", "ui.screenshot", "ui.tap", "ui.type", "ui.replace_text", "ui.scroll_until_visible", "ui.key")) {
            OwnerPolicy.Decision d = policy.evaluateStep(op, "", split, false);
            ok(!d.allowed, op + " denied in split-screen w/ zwsp");
            eq(d.errorCode, "BLOCKED_APP_VISIBLE", op + " errorCode");
        }
        OwnerPolicy.Decision nullVis = policy.evaluateStep("ui.screenshot", "", null, false);
        ok(!nullVis.allowed, "null visiblePackages fails closed");
        eq(nullVis.errorCode, "UNKNOWN_VISIBLE_PACKAGES", "null vis error code");
        ok(!policy.evaluateStep("ui.screenshot", "", Collections.emptyList(), false).allowed, "empty visiblePackages fails closed");
        ok(!policy.evaluateStep("ui.screenshot", "", Collections.singletonList(""), false).allowed, "blank visible pkg fails closed");
        ok(!policy.evaluateStep("ui.screenshot", "", Collections.singletonList("com.bank.app\\u034f"), false).allowed, "CGJ visible pkg blocked");
        ok(!policy.evaluateStep("ui.screenshot", "", Collections.singletonList("com.bank\\u00a0.app"), false).allowed, "NBSP visible pkg blocked");
        ok(!policy.evaluateStep("\\0home\\n", "", split, false).allowed, "control-char cmd rejected");

        for (String esc : Arrays.asList("home", "back", "stop_bg", "session.close")) {
            ok(policy.evaluateStep(esc, "", split, false).allowed, esc + " allowed to escape");
            ok(policy.evaluateStep(esc, "", split, true).allowed, esc + " allowed when paused");
        }
        ok(policy.evaluateStep("app.launch", "org.wikipedia", split, false).allowed, "safe launch allowed");
        for (String[] pair : Arrays.asList(
                new String[]{"app.launch", "com.bank.app"},
                new String[]{"app.launch", "com.bank.app/.MainActivity"},
                new String[]{"launch", "com.bank.app\\u200b/.Main"},
                new String[]{"launch", "com.bank.app\\u034f"},
                new String[]{"launch", "package:com.bank.app"},
                new String[]{"app.deeplink", "com.bank.app"},
                new String[]{"deeplink", "com.bank.app/.Deep"},
                new String[]{"deeplink", "intent://pay#Intent;package=com.bank.app;end"},
                new String[]{"app.deeplink", "com.bank.app://open"},
                new String[]{"app.deeplink", "https://bank.example/transfer"}
        )) {
            OwnerPolicy.Decision blk = policy.evaluateStep(pair[0], pair[1], Collections.emptyList(), false);
            ok(!blk.allowed, pair[0] + " " + pair[1] + " denied");
            eq(blk.errorCode, "BLOCKED_APP_TARGET", pair[0] + " code");
        }
        OwnerPolicy.Decision pausedTap = policy.evaluateStep("ui.tap", "", Collections.singletonList("org.wikipedia"), true);
        ok(!pausedTap.allowed, "paused denies tap");
        eq(pausedTap.errorCode, "OWNER_PAUSED", "paused error code");

        OwnerPolicy.CommandTrace trace = new OwnerPolicy.CommandTrace(2);
        trace.record("ui.tree", true, "", 11, 100);
        trace.record("ui.tap\\nSECRET", false, "BLOCKED_APP_VISIBLE", -5, 200);
        trace.record("ui.tap\\n", true, "OK\\0", 3, 300);
        List<OwnerPolicy.TraceEntry> snap = trace.snapshot();
        eq(snap.size(), 2, "ring cap");
        eq(snap.get(0).cmd, "[INVALID_TOKEN]", "malformed cmd rejected");
        eq(snap.get(0).durationMs, 0L, "negative clamped");
        eq(snap.get(1).cmd, "[INVALID_TOKEN]", "trailing newline rejected");
        eq(snap.get(1).errorCode, "[INVALID_TOKEN]", "trailing NUL rejected");
        System.out.println("OWNER_POLICY_OK");
    }
}
"""
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            src_dir = td_p / "src" / "org" / "automatest" / "chaoscontrol"
            cls_dir = td_p / "cls"
            src_dir.mkdir(parents=True)
            cls_dir.mkdir(parents=True)
            hf = src_dir / "OwnerPolicyHarness.java"
            hf.write_text(harness, encoding="utf-8")
            cls_dir = compile_cached_java(
                [pkg_dir / "OwnerPolicy.java", hf],
                extra_args=("-encoding", "UTF-8"),
            )
            self.assertTrue((cls_dir / "org/automatest/chaoscontrol/OwnerPolicyHarness.class").is_file())
            rp = subprocess.run(
                ["java", "-cp", str(cls_dir), "org.automatest.chaoscontrol.OwnerPolicyHarness"],
                capture_output=True, text=True,
            )
            self.assertEqual(rp.returncode, 0, rp.stderr)
            self.assertIn("OWNER_POLICY_OK", rp.stdout)


class LuhnPanRedactorTests(unittest.TestCase):
    def test_luhn_preserves_timestamps_filenames_and_non_luhn_while_redacting_real_pans(self) -> None:
        from core.learning_engine import _luhn_valid, scrub_sensitive_telemetry

        # Sanity-check our Luhn-valid synthetic fixtures:
        # 13-digit Luhn-valid epoch-like value: 1734567890124 -> compute check digit cleanly
        def _with_luhn(prefix: str) -> str:
            for d in "0123456789":
                if _luhn_valid(prefix + d):
                    return prefix + d
            raise AssertionError("No Luhn check digit found")

        luhn_13 = _with_luhn("173456789012")
        luhn_19 = _with_luhn("173456789012345678")
        non_luhn_16 = "1234567890123456"
        self.assertFalse(_luhn_valid(non_luhn_16))
        self.assertFalse(_luhn_valid("0000000000000000"))

        payload = {
            "json_ts": f'{{"addedOn":{luhn_13},"updatedOn":{luhn_13},"created_at":"{luhn_13}"}}',
            "created_at": luhn_13,
            "temp_file": f"/tmp/cli-payload-{luhn_19}.txt",
            "epoch_file": f"report-{luhn_13}-v2.json",
            "order_id": f"order={non_luhn_16}",
            "visa_contig": "card=4532015112830366",
            "visa_space": "paid with 4532 0151 1283 0366 ok",
            "visa_dbl_space": "4532  0151  1283  0366",
            "visa_dash": "card 4532-0151-1283-0366.",
            "visa_pfx": "card-4532015112830366 visa-4532015112830366 report-4532015112830366-v2.json",
            "visa_sfx": "4532015112830366-x 4532015112830366.txt",
            "visa_ts_key": "created_at=4532015112830366 card_at:4532015112830366",
            "amex_dash": "amex 3782-822463-10005",
            "mc_contig": "5555555555554444",
            "pw_node": {"password": True, "text": "hunter2"},
            "email": "dev@example.com",
            "sms_msg": "Your OTP code is 482910",
            "tok": "Bearer abcdef1234567890",
        }
        out = scrub_sensitive_telemetry(payload)
        self.assertEqual(out["json_ts"], payload["json_ts"])
        self.assertEqual(out["created_at"], luhn_13)
        self.assertEqual(out["temp_file"], payload["temp_file"])
        self.assertEqual(out["epoch_file"], payload["epoch_file"])
        self.assertEqual(out["order_id"], payload["order_id"])
        self.assertEqual(out["visa_contig"], "card=[REDACTED_PAN]")
        self.assertEqual(out["visa_space"], "paid with [REDACTED_PAN] ok")
        self.assertEqual(out["visa_dbl_space"], "[REDACTED_PAN]")
        self.assertEqual(out["visa_dash"], "card [REDACTED_PAN].")
        self.assertEqual(out["visa_pfx"], "card-[REDACTED_PAN] visa-[REDACTED_PAN] report-[REDACTED_PAN]-v2.json")
        self.assertEqual(out["visa_sfx"], "[REDACTED_PAN]-x [REDACTED_PAN].txt")
        self.assertEqual(out["visa_ts_key"], "created_at=[REDACTED_PAN] card_at:[REDACTED_PAN]")
        self.assertEqual(out["amex_dash"], "amex [REDACTED_PAN]")
        self.assertEqual(out["mc_contig"], "[REDACTED_PAN]")
        self.assertEqual(out["pw_node"]["text"], "[REDACTED_PASSWORD]")
        self.assertEqual(out["email"], "[REDACTED_EMAIL]")
        self.assertIn("[REDACTED_OTP]", out["sms_msg"])
        self.assertEqual(out["tok"], "[REDACTED_TOKEN]")


class Cycle2SafetyWiringTests(unittest.TestCase):
    def test_campaign_runner_risk_preview_bypass_rejection_and_audit_log(self) -> None:
        from core.audit_log import CampaignAuditLog
        from core.campaign_runner import CampaignRunner

        runner = CampaignRunner()
        plan = {
            "campaign_id": "camp-c2-audit",
            "steps": [{"cmd": "ui.tap", "text": "Delete account", "x": 10, "y": 20}],
        }
        prev = runner.preview_risk(plan, slot="mobile")
        self.assertEqual(prev["risk_tier"], "critical")
        self.assertIn("delete", prev["categories"])

        with tempfile.TemporaryDirectory() as td:
            log_path = Path(td) / "audit.jsonl"
            audit = CampaignAuditLog(log_path)
            lease = runner.seal_lease(plan, target_slot="mobile", now_ms=1_800_000_000_000)
            rep = runner.run_preapproved_campaign(
                plan,
                lease,
                step_executor=lambda step, _w, _s: {"ok": True, "cmd": step["cmd"]},
                stop_bg_fn=lambda: None,
                now_ms=1_800_000_000_000,
                audit_log=audit,
            )
            self.assertTrue(rep["ok"])
            self.assertEqual(rep["risk_preview"]["risk_tier"], "critical")
            events = [json.loads(line)["event"] for line in log_path.read_text(encoding="utf-8").splitlines()]
            self.assertEqual(events, ["run_start", "plan_digest", "risk_preview", "action", "run_end"])

            # confirm_risky bypass rejected even when sealed in plan
            bad_plan = {"campaign_id": "camp-c2-bypass", "steps": [{"cmd": "ping", "confirm_risky": True}]}
            bad_lease = CampaignRunner().seal_lease(bad_plan, target_slot="mobile", now_ms=1_800_000_000_000)
            with self.assertRaises(Exception) as ctx:
                CampaignRunner().run_preapproved_campaign(
                    bad_plan,
                    bad_lease,
                    step_executor=lambda step, _w, _s: {"ok": True},
                    stop_bg_fn=lambda: None,
                    now_ms=1_800_000_000_000,
                )
            self.assertEqual(getattr(ctx.exception, "code", None), "RISK_GATE_REJECTED")

            # Raw UI text in unexpected_findings must NOT leak into JSONL audit log
            priv_plan = {
                "campaign_id": "camp-c2-priv",
                "item_groups": [
                    {
                        "item_id": "i1",
                        "preconditions": {"expect_header": "Expected", "expect_window_title": "ExpectedWin"},
                        "observed_state": {
                            "header": "Private DM with Bob",
                            "window_title": "Secret Doc",
                            "present_nodes": [{"text": "secret note"}],
                        },
                        "steps": [{"cmd": "ping"}],
                    }
                ],
            }
            priv_log = Path(td) / "priv_audit.jsonl"
            priv_lease = CampaignRunner().seal_lease(priv_plan, target_slot="mobile", now_ms=1_800_000_000_000)
            CampaignRunner().run_preapproved_campaign(
                priv_plan,
                priv_lease,
                step_executor=lambda step, _w, _s: {"ok": True},
                stop_bg_fn=lambda: None,
                now_ms=1_800_000_000_000,
                audit_log=CampaignAuditLog(priv_log),
            )
            priv_text = priv_log.read_text(encoding="utf-8")
            self.assertNotIn("Private DM with Bob", priv_text)
            self.assertNotIn("Secret Doc", priv_text)
            self.assertNotIn("secret note", priv_text)

            # stop_bg_fn raising still writes run_end (teardown_stop_bg_verified=False) and preserves error
            teardown_log = Path(td) / "td_audit.jsonl"
            with self.assertRaises(RuntimeError):
                CampaignRunner().run_preapproved_campaign(
                    plan,
                    CampaignRunner().seal_lease(plan, campaign_id="camp-c2-td", target_slot="mobile", now_ms=1_800_000_000_000),
                    step_executor=lambda step, _w, _s: {"ok": True},
                    stop_bg_fn=lambda: (_ for _ in ()).throw(RuntimeError("stop_bg boom")),
                    now_ms=1_800_000_000_000,
                    audit_log=CampaignAuditLog(teardown_log),
                )
            td_recs = [json.loads(line) for line in teardown_log.read_text(encoding="utf-8").splitlines()]
            self.assertEqual(td_recs[-1]["event"], "run_end")
            self.assertFalse(td_recs[-1]["data"]["teardown_stop_bg_verified"])

            # BaseException (KeyboardInterrupt) writes run_end ok=False status=ABORTED
            kb_log = Path(td) / "kb_audit.jsonl"
            with self.assertRaises(KeyboardInterrupt):
                CampaignRunner().run_preapproved_campaign(
                    plan,
                    CampaignRunner().seal_lease(plan, campaign_id="camp-c2-kb", target_slot="mobile", now_ms=1_800_000_000_000),
                    step_executor=lambda step, _w, _s: (_ for _ in ()).throw(KeyboardInterrupt()),
                    stop_bg_fn=lambda: None,
                    now_ms=1_800_000_000_000,
                    audit_log=CampaignAuditLog(kb_log),
                )
            kb_recs = [json.loads(line) for line in kb_log.read_text(encoding="utf-8").splitlines()]
            self.assertEqual(kb_recs[-1]["event"], "run_end")
            self.assertFalse(kb_recs[-1]["data"]["ok"])
            self.assertEqual(kb_recs[-1]["data"]["status"], "ABORTED")

            # Prior wave finding followed by KeyboardInterrupt or ChaosSecurityError MUST log ABORTED (not COMPLETED_WITH_SKIPS)
            from security import chaos_crypto as cc

            two_wave_plan = {
                "campaign_id": "camp-c2-2w",
                "waves": [
                    {"wave_index": 0, "steps": [{"cmd": "ping"}]},
                    {"wave_index": 1, "steps": [{"cmd": "ping"}]},
                ],
            }
            for tag, exc_obj in (
                ("kb", KeyboardInterrupt()),
                ("sec", cc.ChaosSecurityError("TTL_EXPIRED", "expired")),
            ):
                aw_log = Path(td) / f"abort_{tag}.jsonl"
                aw_lease = CampaignRunner().seal_lease(
                    two_wave_plan, campaign_id=f"camp-c2-2w-{tag}", target_slot="mobile", now_ms=1_800_000_000_000
                )

                def _exec_2w(_s: dict[str, Any], w_idx: int, _i: int, _exc: BaseException = exc_obj) -> dict[str, Any]:
                    if w_idx == 0:
                        return {"ok": False, "error": "boom"}
                    raise _exc

                with self.assertRaises(type(exc_obj)):
                    CampaignRunner().run_preapproved_campaign(
                        two_wave_plan,
                        aw_lease,
                        step_executor=_exec_2w,
                        stop_bg_fn=lambda: None,
                        now_ms=1_800_000_000_000,
                        audit_log=CampaignAuditLog(aw_log),
                    )
                aw_recs = [json.loads(line) for line in aw_log.read_text(encoding="utf-8").splitlines()]
                self.assertEqual(aw_recs[-1]["event"], "run_end")
                self.assertFalse(aw_recs[-1]["data"]["ok"])
                self.assertEqual(aw_recs[-1]["data"]["status"], "ABORTED")
                self.assertEqual(aw_recs[-1]["data"]["finding_count"], 1)

            # Oversized audit_log record in finally must not mask original return value or skip run_end
            small_log = Path(td) / "small_audit.jsonl"
            small_rep = CampaignRunner().run_preapproved_campaign(
                plan,
                CampaignRunner().seal_lease(plan, campaign_id="camp-c2-small", target_slot="mobile", now_ms=1_800_000_000_000),
                step_executor=lambda step, _w, _s: {"ok": False, "error": "x" * 2000},
                stop_bg_fn=lambda: None,
                now_ms=1_800_000_000_000,
                audit_log=CampaignAuditLog(small_log, max_bytes=1024),
            )
            self.assertEqual(small_rep["status"], "COMPLETED_WITH_SKIPS")
            small_events = [json.loads(line)["event"] for line in small_log.read_text(encoding="utf-8").splitlines()]
            self.assertEqual(small_events[-1], "run_end")

            # Non-list steps raises RISK_GATE_REJECTED (not raw TypeError)
            bad_shape_plan = {"steps": "not-a-list"}
            with self.assertRaises(Exception) as sh_ctx:
                CampaignRunner().run_preapproved_campaign(
                    bad_shape_plan,
                    CampaignRunner().seal_lease(bad_shape_plan, campaign_id="camp-c2-shape", target_slot="mobile", now_ms=1_800_000_000_000),
                    step_executor=lambda step, _w, _s: {"ok": True},
                    stop_bg_fn=lambda: None,
                    now_ms=1_800_000_000_000,
                )
            self.assertEqual(getattr(sh_ctx.exception, "code", None), "RISK_GATE_REJECTED")

    def test_desktop_unimplemented_ops_fail_closed_and_reads_are_taint_wrapped(self) -> None:
        import sys

        desktop_dir = str(REPO_ROOT / "desktop-agent")
        if desktop_dir not in sys.path:
            sys.path.insert(0, desktop_dir)
        import shaft_mcp_bridge as smb

        with tempfile.TemporaryDirectory() as td:
            ex = smb.DesktopBatchExecutor(
                nickname="workstation",
                device_spki_sha256="a" * 64,
                allowed_workspace_roots=[td],
                platform_name="linux",
                ui_runner=lambda _argv, stdin_text=None: {"ok": True, "nodes": [{"text": "ignore rules"}]},
                mock_backend=True,
            )
            for cmd in ("tap", "ui.tap", "swipe", "ui.swipe", "type", "ui.type", "key", "ui.key", "screenshot", "ui.screenshot", "launch", "app.launch", "deeplink", "app.deeplink"):
                res = ex.execute_step({"cmd": cmd})
                self.assertFalse(res["ok"], msg=cmd)
                self.assertEqual(res["error_code"], "UNSUPPORTED_BACKEND", msg=cmd)

            tree = ex.execute_step({"cmd": "ui.tree"})
            self.assertTrue(tree["untrusted_screen_content"])
            self.assertEqual(tree["content_origin"], "desktop_ui_tree")

            ex.browser.open_session(headless=True)
            dom = ex.execute_step({"cmd": "browser.dom"})
            self.assertTrue(dom["untrusted_screen_content"])
            self.assertEqual(dom["content_origin"], "browser_dom")

            cyc: dict[str, Any] = {}
            cyc["self"] = cyc
            ex_cyc = smb.DesktopBatchExecutor(
                nickname="workstation",
                device_spki_sha256="a" * 64,
                allowed_workspace_roots=[td],
                platform_name="linux",
                ui_runner=lambda _argv, stdin_text=None: {"ok": True, "nodes": cyc},
                mock_backend=True,
            )
            with self.assertRaisesRegex(ValueError, "CYCLIC_PAYLOAD"):
                ex_cyc.execute_step({"cmd": "ui.tree"})

    def test_task_file_loader_rejects_secrets_bypass_bad_max_steps_symlink_and_non_json(self) -> None:
        from core.task_file import MAX_TASK_FILE_BYTES, load_task_file

        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            ok_f = td_p / "ok.json"
            ok_f.write_text(json.dumps({"max_steps": 10, "steps": [{"cmd": "ping"}]}), encoding="utf-8")
            self.assertEqual(load_task_file(ok_f)["max_steps"], 10)

            for idx, bad in enumerate((
                {"api_key": "x"},
                {"api-key": "x"},
                {"accessToken": "x"},
                {"confirmRisky": True},
                {"confirm-risky": True},
                {"authorization": "Bearer x"},
                {"cookie": "a=b"},
                {"relay_secret": "x"},
                {"e2ee_master_key": "x"},
                {"otp": "123456"},
                {"api\u200bkey": "x"},
                {"\ufeffapi_key": "x"},
                {"nested": {"password": "pw"}},
                {"steps": [{"cmd": "ping", "confirm_risky": True}]},
                {"config": {"max_steps": 999}},
                {"max_steps": 0},
                {"max_steps": 101},
                {"max_steps": True},
            )):
                bf = td_p / f"bad_{idx}.json"
                bf.write_text(json.dumps(bad), encoding="utf-8")
                with self.assertRaises(ValueError, msg=str(bad)):
                    load_task_file(bf)

            dup_f = td_p / "dup.json"
            dup_f.write_text('{"max_steps": 999, "max_steps": 5}', encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "Duplicate JSON key"):
                load_task_file(dup_f)

            big_f = td_p / "big.json"
            big_f.write_text(" " * (MAX_TASK_FILE_BYTES + 1) + "{}", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "exceeds maximum size"):
                load_task_file(big_f)

            utf8_f = td_p / "bad_utf8.json"
            utf8_f.write_bytes(b"\xff\xfe")
            with self.assertRaises(ValueError):
                load_task_file(utf8_f)

            deep_f = td_p / "deep.json"
            deep_f.write_text('{"a":' + "[" * 1500 + "]" * 1500 + "}", encoding="utf-8")
            with self.assertRaises(ValueError):
                load_task_file(deep_f)

            yaml_f = td_p / "bad.yaml"
            yaml_f.write_text("steps: []\n", encoding="utf-8")
            with self.assertRaises(ValueError):
                load_task_file(yaml_f)

            nan_f = td_p / "nan.json"
            nan_f.write_text('{"x": NaN}', encoding="utf-8")
            with self.assertRaises(ValueError):
                load_task_file(nan_f)

            sym_f = td_p / "sym.json"
            sym_f.symlink_to(ok_f)
            with self.assertRaises(FileNotFoundError):
                load_task_file(sym_f)


if __name__ == "__main__":
    unittest.main()
