"""Tests for Round 2 Android control helpers, ui.paste_text parity, display sentinels, and OwnerPolicy wiring."""

from __future__ import annotations

import re
import shutil
import subprocess
import tempfile
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

from security import chaos_crypto as cc
from tests._jdk_cache import compile_cached_java
import chaos_control_relay as relay

REPO_ROOT = Path(__file__).resolve().parents[1]
JAVA_DIR = REPO_ROOT / "android-app/src/main/java/org/automatest/chaoscontrol"
ANDROID_NS = "{http://schemas.android.com/apk/res/android}"

_R2_JDK17_HARNESS = r"""
package org.automatest.chaoscontrol;

import java.math.*;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.*;

public final class R2HelpersHarness {
    private static void check(boolean cond, String msg) {
        if (!cond) throw new AssertionError(msg);
    }

    private static void expectIllegalArg(String label, String needle, Runnable fn) {
        try {
            fn.run();
            throw new AssertionError(label + ": expected IllegalArgumentException containing " + needle);
        } catch (IllegalArgumentException iae) {
            check(String.valueOf(iae.getMessage()).contains(needle),
                    label + ": expected '" + needle + "', got " + iae.getMessage());
        }
    }

    private static void expectSecurity(String label, String needle, Runnable fn) {
        try {
            fn.run();
            throw new AssertionError(label + ": expected SecurityException containing " + needle);
        } catch (SecurityException se) {
            check(String.valueOf(se.getMessage()).contains(needle),
                    label + ": expected '" + needle + "', got " + se.getMessage());
        }
    }

    public static void main(String[] args) throws Exception {
        // 1. AndroidTreeCompact: TreeSignature changes when text changes at equal node count
        AndroidTreeCompact.NodeSnapshot a1 = new AndroidTreeCompact.NodeSnapshot(
                "com.demo", "TextView", "title", "Inbox", "", "", 0, 0, 400, 100,
                Arrays.asList("enabled"), false, "none", true, 2);
        AndroidTreeCompact.NodeSnapshot a2 = new AndroidTreeCompact.NodeSnapshot(
                "com.demo", "TextView", "title", "Sent", "", "", 0, 0, 400, 100,
                Arrays.asList("enabled"), false, "none", true, 2);
        AndroidTreeCompact.TreeSignature s1 = AndroidTreeCompact.TreeSignature.compute(Collections.singletonList(a1));
        AndroidTreeCompact.TreeSignature s2 = AndroidTreeCompact.TreeSignature.compute(Collections.singletonList(a2));
        check(s1.nodeCount == s2.nodeCount, "node counts must match");
        check(!s1.matches(s2), "TreeSignature must change when text changes at identical count");
        check(s1.matches(AndroidTreeCompact.TreeSignature.compute(Collections.singletonList(a1))), "TreeSignature deterministic");

        // QuietWindowTracker
        check(AndroidTreeCompact.FIRST_CHANGE_MS == 600L, "FIRST_CHANGE_MS");
        check(AndroidTreeCompact.QUIET_MS == 250L, "QUIET_MS");
        check(AndroidTreeCompact.CAP_MS == 2500L, "CAP_MS");
        AndroidTreeCompact.QuietWindowTracker q1 = new AndroidTreeCompact.QuietWindowTracker(s1.sha256Hex, 1000L);
        check(!q1.update(s1.sha256Hex, 1200L).done, "waiting before first change timeout");
        AndroidTreeCompact.QuietWindowStatus noChg = q1.update(s1.sha256Hex, 1600L);
        check(noChg.done && noChg.settled && !noChg.changed, "no_change_timeout at 600ms");

        AndroidTreeCompact.QuietWindowTracker q2 = new AndroidTreeCompact.QuietWindowTracker(s1.sha256Hex, 1000L);
        check(!q2.update(s2.sha256Hex, 1100L).done, "change detected, quiet window not yet met");
        check(!q2.update(s2.sha256Hex, 1349L).done, "still within 250ms quiet window");
        AndroidTreeCompact.QuietWindowStatus settled = q2.update(s2.sha256Hex, 1350L);
        check(settled.done && settled.settled && settled.changed, "settled after 250ms quiet window");

        AndroidTreeCompact.QuietWindowTracker q3 = new AndroidTreeCompact.QuietWindowTracker(s1.sha256Hex, 0L);
        for (int i = 1; i <= 12; i++) {
            AndroidTreeCompact.QuietWindowStatus st = q3.update(i % 2 == 0 ? s1.sha256Hex : s2.sha256Hex, i * 200L);
            if (i * 200L < 2500L) check(!st.done, "flapping must not settle before cap");
        }
        AndroidTreeCompact.QuietWindowStatus capped = q3.update(s2.sha256Hex, 2500L);
        check(capped.done && !capped.settled && "cap_reached".equals(capped.reason), "cap_reached at 2500ms");

        // Occlusion culling (union of two higher-z opaque rects covers 100%)
        AndroidTreeCompact.NodeSnapshot topL = new AndroidTreeCompact.NodeSnapshot(
                "com.demo", "View", "tl", "L", "", "", 0, 0, 50, 100, Collections.emptyList(), false, "none", true, 3);
        AndroidTreeCompact.NodeSnapshot topR = new AndroidTreeCompact.NodeSnapshot(
                "com.demo", "View", "tr", "R", "", "", 50, 0, 100, 100, Collections.emptyList(), false, "none", true, 2);
        AndroidTreeCompact.NodeSnapshot glass = new AndroidTreeCompact.NodeSnapshot(
                "com.demo", "View", "g", "G", "", "", 0, 100, 100, 200, Collections.emptyList(), false, "none", false, 2);
        AndroidTreeCompact.NodeSnapshot hidden = new AndroidTreeCompact.NodeSnapshot(
                "com.demo", "View", "h", "H", "", "", 0, 0, 100, 100, Collections.emptyList(), false, "none", true, 1);
        AndroidTreeCompact.NodeSnapshot visibleUnderGlass = new AndroidTreeCompact.NodeSnapshot(
                "com.demo", "View", "v", "V", "", "", 0, 100, 100, 200, Collections.emptyList(), false, "none", true, 1);
        List<AndroidTreeCompact.NodeSnapshot> culled = AndroidTreeCompact.cullOccluded(
                Arrays.asList(topL, topR, glass, hidden, visibleUnderGlass));
        check(culled.size() == 4, "hidden node must be culled while transparent-covered node stays");

        // Hint & checkedState distinguish TreeSignature and withoutRepeats
        AndroidTreeCompact.NodeSnapshot h1 = new AndroidTreeCompact.NodeSnapshot(
                "com.demo", "EditText", "in", "", "", "Email", 0, 0, 400, 100,
                Arrays.asList("enabled", "editable"), false, "none", false, 2);
        AndroidTreeCompact.NodeSnapshot h2 = new AndroidTreeCompact.NodeSnapshot(
                "com.demo", "EditText", "in", "", "", "Phone", 0, 0, 400, 100,
                Arrays.asList("enabled", "editable"), false, "none", false, 2);
        check(!AndroidTreeCompact.TreeSignature.compute(Collections.singletonList(h1))
                .matches(AndroidTreeCompact.TreeSignature.compute(Collections.singletonList(h2))),
                "TreeSignature must distinguish hint");
        check(AndroidTreeCompact.withoutRepeats(Arrays.asList(h1, h2)).size() == 2,
                "withoutRepeats must distinguish hint");

        AndroidTreeCompact.NodeSnapshot cFalse = new AndroidTreeCompact.NodeSnapshot(
                "com.demo", "CheckBox", "cb", "Accept", "", "", 0, 0, 200, 80,
                Arrays.asList("enabled"), false, "false", false, 2);
        AndroidTreeCompact.NodeSnapshot cNone = new AndroidTreeCompact.NodeSnapshot(
                "com.demo", "CheckBox", "cb", "Accept", "", "", 0, 0, 200, 80,
                Arrays.asList("enabled"), false, "none", false, 2);
        check(!AndroidTreeCompact.TreeSignature.compute(Collections.singletonList(cFalse))
                .matches(AndroidTreeCompact.TreeSignature.compute(Collections.singletonList(cNone))),
                "TreeSignature must distinguish checked=false vs none");
        check(AndroidTreeCompact.withoutRepeats(Arrays.asList(cFalse, cNone)).size() == 2,
                "withoutRepeats must distinguish checked=false vs none");

        // NaN threshold coerces to DEFAULT_OCCLUSION_THRESHOLD
        AndroidTreeCompact.NodeSnapshot partialCover = new AndroidTreeCompact.NodeSnapshot(
                "com.demo", "View", "pc", "P", "", "", 0, 0, 90, 100, Collections.emptyList(), false, "none", true, 3);
        AndroidTreeCompact.NodeSnapshot under90 = new AndroidTreeCompact.NodeSnapshot(
                "com.demo", "View", "u90", "U", "", "", 0, 0, 100, 100, Collections.emptyList(), false, "none", true, 1);
        check(AndroidTreeCompact.cullOccluded(Arrays.asList(partialCover, under90), Double.NaN).size() == 2,
                "NaN threshold coerces to 0.95 so 90% covered node stays");
        check(AndroidTreeCompact.cullOccluded(Arrays.asList(topL, topR, hidden), Double.NaN).size() == 2,
                "NaN threshold coerces to 0.95 so 100% covered node is culled");

        // Integer-overflow bounds safety
        AndroidTreeCompact.NodeSnapshot hugeTop = new AndroidTreeCompact.NodeSnapshot(
                "com.demo", "View", "ht", "HT", "", "",
                Integer.MIN_VALUE, Integer.MIN_VALUE, Integer.MAX_VALUE, Integer.MAX_VALUE,
                Collections.emptyList(), false, "none", true, 5);
        AndroidTreeCompact.NodeSnapshot hugeBot = new AndroidTreeCompact.NodeSnapshot(
                "com.demo", "View", "hb", "HB", "", "",
                Integer.MIN_VALUE, Integer.MIN_VALUE, Integer.MAX_VALUE, Integer.MAX_VALUE,
                Collections.emptyList(), false, "none", false, 1);
        check(hugeTop.area() == Long.MAX_VALUE, "huge area saturates cleanly without overflow");
        check(hugeTop.areaDouble() > 0.0, "huge areaDouble positive");
        check(AndroidTreeCompact.cullOccluded(Arrays.asList(hugeTop, hugeBot)).size() == 1,
                "huge bounds cull cleanly without integer overflow");

        // Strict cross-zOrder parent-child non-occlusion
        AndroidTreeCompact.NodeSnapshot sameZParent = new AndroidTreeCompact.NodeSnapshot(
                "com.demo", "FrameLayout", "parent", "P", "", "", 0, 0, 500, 500,
                Collections.emptyList(), false, "none", true, 2);
        AndroidTreeCompact.NodeSnapshot sameZChild = new AndroidTreeCompact.NodeSnapshot(
                "com.demo", "TextView", "child", "C", "", "", 10, 10, 200, 100,
                Collections.emptyList(), false, "none", false, 2);
        check(AndroidTreeCompact.cullOccluded(Arrays.asList(sameZParent, sameZChild)).size() == 2,
                "same-zOrder opaque parent must never cull its child");

        // MAX_OCCLUDERS = 64 cap, WINDOW_OCCLUDER_CLASS constant, and non-destructive translucent overlay
        check(AndroidTreeCompact.MAX_OCCLUDERS == 64, "MAX_OCCLUDERS must be 64");
        check("__window_occluder__".equals(AndroidTreeCompact.WINDOW_OCCLUDER_CLASS), "WINDOW_OCCLUDER_CLASS constant");
        List<AndroidTreeCompact.NodeSnapshot> capInput = new ArrayList<>();
        for (int i = 0; i < AndroidTreeCompact.MAX_OCCLUDERS + 6; i++) {
            int x0 = i * 10;
            capInput.add(new AndroidTreeCompact.NodeSnapshot(
                    "com.demo", "View", "occ" + i, "", "", "", x0, 0, x0 + 10, 10,
                    Collections.emptyList(), false, "none", true, 5));
        }
        AndroidTreeCompact.NodeSnapshot underFirst = new AndroidTreeCompact.NodeSnapshot(
                "com.demo", "TextView", "uf", "First", "", "", 0, 0, 10, 10,
                Collections.emptyList(), false, "none", false, 1);
        AndroidTreeCompact.NodeSnapshot under65th = new AndroidTreeCompact.NodeSnapshot(
                "com.demo", "TextView", "u65", "65th", "", "", 640, 0, 650, 10,
                Collections.emptyList(), false, "none", false, 1);
        capInput.add(underFirst);
        capInput.add(under65th);
        List<AndroidTreeCompact.NodeSnapshot> capCulled = AndroidTreeCompact.cullOccluded(capInput);
        boolean sawUnderFirst = false;
        boolean sawUnder65th = false;
        for (AndroidTreeCompact.NodeSnapshot sn : capCulled) {
            if ("uf".equals(sn.id)) sawUnderFirst = true;
            if ("u65".equals(sn.id)) sawUnder65th = true;
        }
        check(!sawUnderFirst && sawUnder65th, "MAX_OCCLUDERS=64 must cull under #1 and keep under #65");

        AndroidTreeCompact.NodeSnapshot translucentTop = new AndroidTreeCompact.NodeSnapshot(
                "com.demo", "FrameLayout", "scrim", "Sheet", "", "", 0, 0, 500, 500,
                Collections.emptyList(), false, "none", false, 4);
        AndroidTreeCompact.NodeSnapshot lowerInteractive = new AndroidTreeCompact.NodeSnapshot(
                "com.demo", "Button", "btn", "Continue", "", "", 50, 50, 300, 120,
                Arrays.asList("clickable", "enabled"), false, "none", false, 1);
        check(AndroidTreeCompact.cullOccluded(Arrays.asList(translucentTop, lowerInteractive)).size() == 2,
                "translucent higher-z window must not drop lower interactive node");
        List<int[]> winBounds = Collections.singletonList(new int[]{0, 0, 500, 500, 4});
        check(AndroidTreeCompact.isOverlappedByHigherZWindow(lowerInteractive, winBounds),
                "lower overlapping node flagged possibly_occluded");
        check(!AndroidTreeCompact.isOverlappedByHigherZWindow(translucentTop, winBounds),
                "same-z window node not flagged possibly_occluded");
        AndroidTreeCompact.NodeSnapshot outsideNode = new AndroidTreeCompact.NodeSnapshot(
                "com.demo", "Button", "out", "Other", "", "", 600, 600, 800, 700,
                Arrays.asList("clickable", "enabled"), false, "none", false, 1);
        check(!AndroidTreeCompact.isOverlappedByHigherZWindow(outsideNode, winBounds),
                "non-overlapping lower node not flagged possibly_occluded");

        // withoutRepeats + transitive sortRowOrder
        List<AndroidTreeCompact.NodeSnapshot> deduped = AndroidTreeCompact.withoutRepeats(Arrays.asList(a1, a1, a2));
        check(deduped.size() == 2, "withoutRepeats deduped duplicate node");
        AndroidTreeCompact.NodeSnapshot r1 = new AndroidTreeCompact.NodeSnapshot("p", "T", "1", "a", "", "", 50, 10, 80, 30, null, false, "none", false, 0);
        AndroidTreeCompact.NodeSnapshot r2 = new AndroidTreeCompact.NodeSnapshot("p", "T", "2", "b", "", "", 10, 10, 40, 30, null, false, "none", false, 0);
        AndroidTreeCompact.NodeSnapshot r3 = new AndroidTreeCompact.NodeSnapshot("p", "T", "3", "c", "", "", 0, 50, 100, 90, null, false, "none", false, 0);
        List<AndroidTreeCompact.NodeSnapshot> sorted = AndroidTreeCompact.sortRowOrder(Arrays.asList(r3, r1, r2));
        check("2".equals(sorted.get(0).id) && "1".equals(sorted.get(1).id) && "3".equals(sorted.get(2).id), "row order top then left");
        check(AndroidTreeCompact.compareWindowRoot(1, 1, "b", 0, 10, 10, 20, 2, 1, "a", 0, 0, 10, 10) < 0, "canonical window layer order");
        check(AndroidTreeCompact.compareWindowRoot(1, 1, "a", 0, 0, 10, 10, 1, 1, "b", 0, 0, 10, 10) < 0, "canonical window package order");
        check(AndroidTreeCompact.spatiallyRelated(new int[]{0, 12, 10, 22}, new int[]{0, 0, 10, 10}, "below"), "spatial below");
        check(!AndroidTreeCompact.spatiallyRelated(new int[]{0, 0, 10, 10}, new int[]{0, 12, 10, 22}, "below"), "spatial below rejects above");
        check(AndroidTreeCompact.animationLeashStuck("starting_reveal splash", 1500L), "leash stuck after 1.5s");
        check(!AndroidTreeCompact.animationLeashStuck("starting_reveal splash", 1499L), "leash not stuck before 1.5s");

        // coord_space + hint + tri-state checked
        int[] dp = AndroidTreeCompact.convertBounds(0, 320, 480, 640, 1080, 2400, 320, "dp");
        check(Arrays.equals(dp, new int[]{0, 160, 240, 320}), "dp conversion");
        int[] norm = AndroidTreeCompact.convertBounds(0, 600, 540, 1200, 1080, 2400, 320, "norm1000");
        check(Arrays.equals(norm, new int[]{0, 250, 500, 500}), "norm1000 conversion");
        check("[REDACTED_PASSWORD]".equals(AndroidTreeCompact.extractTextHint("PIN", true)), "hint redacted on password");
        check("mixed".equals(AndroidTreeCompact.triStateCheckedFromCode(AndroidTreeCompact.CHECKED_STATE_PARTIAL, false, true)), "tri-state mixed");
        check("none".equals(AndroidTreeCompact.triStateChecked(false, false)), "tri-state none");
        try {
            AndroidTreeCompact.normalizeCoordSpace("bogus");
            throw new AssertionError("expected IllegalArgumentException for bogus coord_space");
        } catch (IllegalArgumentException expected) {
            // ok
        }

        // 2. TextInsertPolicy
        check(!TextInsertPolicy.canRewrite(true, true), "password rewrite forbidden");
        check(TextInsertPolicy.canRewrite(false, true), "normal editable rewrite allowed");
        check(Arrays.asList("set_text", "paste", "ime").equals(TextInsertPolicy.PLAN_ORDER), "plan order");
        check(Arrays.asList("focus", "insert", "verify", "enter").equals(TextInsertPolicy.VERIFY_STAGES), "verify stages");
        check(Arrays.asList("paste", "set_text", "ime").equals(TextInsertPolicy.planMethods(true, true)), "paste first");

        TextInsertPolicy.InsertOutcome pwOut = TextInsertPolicy.evaluatePostInsert(true, true, false, true, "secret123", "paste");
        check(TextInsertPolicy.UNKNOWN_NO_RETRY.equals(pwOut.outcome) && "[REDACTED_PASSWORD]".equals(pwOut.value), "password outcome");
        TextInsertPolicy.InsertOutcome unvOut = TextInsertPolicy.evaluatePostInsert(true, false, false, false, "", "set_text");
        check(TextInsertPolicy.UNKNOWN_NO_RETRY.equals(unvOut.outcome) && unvOut.committed, "unverified committed UNKNOWN_NO_RETRY");
        check(TextInsertPolicy.redactEcho("4111 1111 1111 1111", false).contains("[REDACTED_PAN]"), "PAN redacted");
        check(TextInsertPolicy.redactEcho("OTP code is 482910", false).contains("[REDACTED_OTP]"), "OTP redacted");
        check(TextInsertPolicy.redactEcho("Bearer abcdefgh12345678", false).contains("[REDACTED_SECRET]"), "Bearer redacted");
        check("Hello world".equals(TextInsertPolicy.redactEcho("Hello world", false)), "plain text preserved");

        // containsSensitive & hintLooksSensitive
        check(TextInsertPolicy.containsSensitive("Bearer abcdefgh12345678"), "Bearer sensitive");
        check(TextInsertPolicy.containsSensitive("sk-abcdefghijklmnop"), "sk- sensitive");
        check(TextInsertPolicy.containsSensitive("AKIA1234567890ABCDEF"), "AKIA sensitive");
        check(TextInsertPolicy.containsSensitive("4111 1111 1111 1111"), "PAN sensitive");
        check(TextInsertPolicy.containsSensitive("Code: 482910"), "OTP sensitive");
        check(!TextInsertPolicy.containsSensitive("Hello world"), "plain text not sensitive");
        check(!TextInsertPolicy.containsSensitive("alice@example.com"), "email not sensitive");
        check(TextInsertPolicy.hintLooksSensitive("Password"), "Password hint sensitive");
        check(TextInsertPolicy.hintLooksSensitive("Enter PIN"), "PIN hint sensitive");
        check(TextInsertPolicy.hintLooksSensitive("user_api_key"), "api_key hint sensitive");
        check(TextInsertPolicy.hintLooksSensitive("creditCardNumber"), "camelCase card hint sensitive");
        check(TextInsertPolicy.hintLooksSensitive("One-Time Code"), "OTP label sensitive");
        check(TextInsertPolicy.hintLooksSensitive("2FA token"), "2FA hint sensitive");
        check(!TextInsertPolicy.hintLooksSensitive("Search"), "Search hint not sensitive");
        check(!TextInsertPolicy.hintLooksSensitive("Opinion"), "Opinion must not false-match pin");
        check(!TextInsertPolicy.hintLooksSensitive("Company name"), "Company must not false-match pan");

        // Full multi-line PEM body redaction (RSA, PKCS#8, unterminated)
        String pemStart = "-----BEG" + "IN ";
        String pemEnd = "-----E" + "ND ";
        String rsaPem = "prefix\n" + pemStart + "RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEASECRETBODY\nLINE2SECRET\n"
                + pemEnd + "RSA PRIVATE KEY-----\nsuffix";
        String redRsa = TextInsertPolicy.redactEcho(rsaPem, false);
        check(!redRsa.contains("SECRETBODY") && !redRsa.contains("LINE2SECRET") && redRsa.contains("prefix") && redRsa.contains("suffix"),
                "RSA PEM body must be fully redacted while preserving surrounding text");
        check(TextInsertPolicy.containsSensitive(rsaPem), "RSA PEM sensitive");
        String pkcs8Pem = pemStart + "PRIVATE KEY-----\nBODYSECRET\n" + pemEnd + "PRIVATE KEY-----";
        check(!TextInsertPolicy.redactEcho(pkcs8Pem, false).contains("BODYSECRET"), "PKCS#8 PEM redacted");
        String unterminatedPem = "lead " + pemStart + "EC PRIVATE KEY-----\nUNTERMSECRET\nMORE";
        String redUnterm = TextInsertPolicy.redactEcho(unterminatedPem, false);
        check(redUnterm.contains("lead") && !redUnterm.contains("UNTERMSECRET") && !redUnterm.contains("MORE"),
                "unterminated PEM redacted to EOF");

        // ReDoS latency guard (warm up JIT before timing; keep strict < 200 ms budget)
        String redosSpaces = "-----BEG" + "IN" + " ".repeat(65536);
        String redosWords = "-----BEG" + "IN " + "A ".repeat(65536);
        String warmupSpaces = "-----BEG" + "IN" + " ".repeat(4096);
        String warmupWords = "-----BEG" + "IN " + "A ".repeat(4096);
        for (int w = 0; w < 3; w++) {
            TextInsertPolicy.redactEcho(warmupSpaces, false);
            TextInsertPolicy.redactEcho(warmupWords, false);
        }
        long tRe0 = System.nanoTime();
        String rSpace = TextInsertPolicy.redactEcho(redosSpaces, false);
        long reMs1 = (System.nanoTime() - tRe0) / 1_000_000L;
        check(reMs1 < 200L && rSpace.length() == redosSpaces.length(), "PEM spaces ReDoS took " + reMs1 + "ms");
        long tRe1 = System.nanoTime();
        TextInsertPolicy.redactEcho(redosWords, false);
        long reMs2 = (System.nanoTime() - tRe1) / 1_000_000L;
        check(reMs2 < 200L, "PEM words ReDoS took " + reMs2 + "ms");

        // 3. CommandQueueGate: FIFO + expired + expireAll()
        CommandQueueGate gate = new CommandQueueGate();
        CommandQueueGate.Ticket expired = gate.enqueue("old", 100L, 150L);
        check(expired.isRejected() && CommandQueueGate.DEADLINE_EXPIRED.equals(expired.rejectReason), "pre-expired rejected");

        CommandQueueGate.Ticket t1 = gate.enqueue("first", 5000L, 100L);
        CommandQueueGate.Ticket t2 = gate.enqueue("second", 5000L, 100L);
        CommandQueueGate.Ticket t3 = gate.enqueue("third", 5000L, 100L);
        check(gate.awaitTurn(t1, () -> 200L).admitted, "t1 admitted");
        int cancelled = gate.expireAll();
        check(cancelled == 2, "expireAll cancels t2 & t3");
        CommandQueueGate.GateResult gr2 = gate.awaitTurn(t2, () -> 250L);
        check(!gr2.admitted && CommandQueueGate.CANCELLED_STOP_GUIDE.equals(gr2.errorCode), "t2 cancelled Stop Guide");
        CommandQueueGate.GateResult gr3 = gate.awaitTurn(t3, () -> 250L);
        check(!gr3.admitted && CommandQueueGate.CANCELLED_STOP_GUIDE.equals(gr3.errorCode), "t3 cancelled Stop Guide");
        gate.release(t1);

        // Expired head evicted so live follower runs
        CommandQueueGate.Ticket eHead = gate.enqueue("stale_head", 300L, 100L);
        CommandQueueGate.Ticket live = gate.enqueue("live", 5000L, 100L);
        check(gate.awaitTurn(live, () -> 400L).admitted, "live follower admitted after expired head");
        check(CommandQueueGate.DEADLINE_EXPIRED.equals(eHead.rejectReason), "expired head marked DEADLINE_EXPIRED");
        gate.release(live);

        // Multi-threaded FIFO ordering across 4 workers
        CommandQueueGate mtGate = new CommandQueueGate();
        List<Integer> order = Collections.synchronizedList(new ArrayList<>());
        CommandQueueGate.Ticket hold = mtGate.enqueue("hold", System.currentTimeMillis() + 5000L, System.currentTimeMillis());
        check(mtGate.awaitTurn(hold, System::currentTimeMillis).admitted, "hold admitted");
        CountDownLatch workersQueued = new CountDownLatch(4);
        CountDownLatch workersDone = new CountDownLatch(4);
        List<Thread> fifoThreads = new ArrayList<>();
        for (int idx = 0; idx < 4; idx++) {
            final int id = idx;
            final CommandQueueGate.Ticket wt = mtGate.enqueue("w" + id, System.currentTimeMillis() + 5000L, System.currentTimeMillis());
            Thread th = new Thread(() -> {
                workersQueued.countDown();
                CommandQueueGate.GateResult res = mtGate.awaitTurn(wt, System::currentTimeMillis);
                if (res.admitted) {
                    order.add(id);
                    mtGate.release(wt);
                }
                workersDone.countDown();
            });
            fifoThreads.add(th);
            th.start();
        }
        check(workersQueued.await(2, TimeUnit.SECONDS), "4 workers queued");
        Thread.sleep(60L);
        mtGate.release(hold);
        check(workersDone.await(3, TimeUnit.SECONDS), "4 workers completed");
        check(Arrays.asList(0, 1, 2, 3).equals(order), "multi-threaded FIFO order expected [0,1,2,3], got " + order);

        // Multi-threaded expireAll wakes 3 blocked waiters promptly with CANCELLED_STOP_GUIDE
        CommandQueueGate expGate = new CommandQueueGate();
        CommandQueueGate.Ticket blocker = expGate.enqueue("blocker", System.currentTimeMillis() + 10_000L, System.currentTimeMillis());
        check(expGate.awaitTurn(blocker, System::currentTimeMillis).admitted, "blocker admitted");
        CountDownLatch waitersStarted = new CountDownLatch(3);
        CountDownLatch waitersDone = new CountDownLatch(3);
        AtomicInteger stopCancelledCount = new AtomicInteger(0);
        for (int i = 0; i < 3; i++) {
            final CommandQueueGate.Ticket wt = expGate.enqueue("b" + i, System.currentTimeMillis() + 10_000L, System.currentTimeMillis());
            new Thread(() -> {
                waitersStarted.countDown();
                CommandQueueGate.GateResult r = expGate.awaitTurn(wt, System::currentTimeMillis);
                if (!r.admitted && CommandQueueGate.CANCELLED_STOP_GUIDE.equals(r.errorCode)) {
                    stopCancelledCount.incrementAndGet();
                }
                waitersDone.countDown();
            }).start();
        }
        check(waitersStarted.await(2, TimeUnit.SECONDS), "3 waiters started");
        Thread.sleep(60L);
        long tExp0 = System.nanoTime();
        check(expGate.expireAll() == 3, "expireAll returned 3");
        check(waitersDone.await(1, TimeUnit.SECONDS), "3 waiters woke promptly");
        long expMs = (System.nanoTime() - tExp0) / 1_000_000L;
        check(stopCancelledCount.get() == 3 && expMs < 500L, "3 waiters cancelled in " + expMs + "ms");
        expGate.release(blocker);

        // 4. AppMatcher + SwipeValidator reuse
        Map<String, String> apps = new LinkedHashMap<>();
        apps.put("com.whatsapp", "WhatsApp");
        apps.put("org.mozilla.firefox", "Firefox");
        check("com.whatsapp".equals(AppMatcher.bestMatchPackage("whats app", apps)), "fuzzy WhatsApp match");
        check("org.mozilla.firefox".equals(AppMatcher.bestMatchPackage("firefx", apps)), "typo Firefox match");
        Set<String> dynLaunchers = new HashSet<>(Collections.singletonList("com.example.customhome"));
        check(AppMatcher.isLauncherPackage("COM.EXAMPLE.CUSTOMHOME", dynLaunchers), "dynamic launcher match");
        check(!AppMatcher.isLauncherPackage("com.miui.home", dynLaunchers), "no hardcoded substring match");
        Map<String, Object> shortSwipe = new LinkedHashMap<>();
        shortSwipe.put("x1", 0); shortSwipe.put("y1", 0); shortSwipe.put("x2", 20); shortSwipe.put("y2", 0); shortSwipe.put("duration_ms", 200);
        check(AppMatcher.validateSwipe(shortSwipe, "test") != null, "SwipeValidator rejects short swipe");
        Map<String, Object> validSwipe = new LinkedHashMap<>();
        validSwipe.put("x1", 0); validSwipe.put("y1", 0); validSwipe.put("x2", 300); validSwipe.put("y2", 0); validSwipe.put("duration_ms", 250);
        check(AppMatcher.validateSwipe(validSwipe, "test") == null, "SwipeValidator accepts valid swipe");

        // 5. OwnerPolicy
        OwnerPolicy op = new OwnerPolicy(Collections.singletonList("com.secret.bank"), false);
        check(op.effectiveExcludedPackages(Collections.singletonList("com.other")).contains("com.secret.bank"), "union keeps owner blocked");
        check(!op.effectiveAllowMainDisplay(true), "allowMainDisplay=false supremacy");
        check(!op.evaluateStep("ui.tap", "", Arrays.asList("org.wiki", "com.secret.bank"), false).allowed, "split-screen deny");
        check(op.evaluateStep("home", "", Collections.singletonList("com.secret.bank"), true).allowed, "home escape allowed");
        check(op.evaluateStep("back", "", Collections.singletonList("com.secret.bank"), true).allowed, "back escape allowed");
        check(op.evaluateStep("stop_bg", "", Collections.singletonList("com.secret.bank"), true).allowed, "stop_bg escape allowed");
        check(op.evaluateStep("launch", "org.wikipedia", Collections.singletonList("com.secret.bank"), false).allowed, "non-blocked launch allowed");
        check("OWNER_PAUSED".equals(op.evaluateStep("ui.tap", "", Collections.singletonList("org.wiki"), true).errorCode), "paused deny");
        check(op.evaluateStep("ping", "", Collections.singletonList("com.secret.bank"), true).allowed, "ping exempt from pause and blocked app");
        check(op.evaluateStep("session.close", "", Collections.singletonList("com.secret.bank"), true).allowed, "session.close exempt from pause and blocked app");
        check(op.blocksAny(Collections.singletonList("")), "blocksAny fails closed on empty sentinel when blocked non-empty");
        check(!new OwnerPolicy(Collections.emptyList(), false).blocksAny(Collections.singletonList("")), "blocksAny allows empty sentinel when no blocked packages");

        // OwnerPolicy.resolvePolicyCommand
        check("home".equals(OwnerPolicy.resolvePolicyCommand("key", "HOME")), "key HOME");
        check("home".equals(OwnerPolicy.resolvePolicyCommand("ui.key", "KEYCODE_HOME")), "ui.key KEYCODE_HOME");
        check("home".equals(OwnerPolicy.resolvePolicyCommand("key", "3")), "key 3");
        check("back".equals(OwnerPolicy.resolvePolicyCommand("key", "back")), "key back");
        check("back".equals(OwnerPolicy.resolvePolicyCommand("ui.key", "KEYCODE_BACK")), "ui.key KEYCODE_BACK");
        check("back".equals(OwnerPolicy.resolvePolicyCommand("ui.key", " 4 ")), "ui.key 4");
        check("key".equals(OwnerPolicy.resolvePolicyCommand("key", "ENTER")), "non-escape key stays key");
        check("".equals(OwnerPolicy.resolvePolicyCommand(null, "HOME")), "null cmd -> empty");

        // OwnerPolicy.mergeExcludePackages strict validation
        Set<String> mergedEx = OwnerPolicy.mergeExcludePackages(
                Arrays.asList("com.other.app/.Main", "org.example.two"),
                Collections.singleton("com.secret.bank"));
        check(mergedEx.contains("com.secret.bank") && mergedEx.contains("com.other.app") && mergedEx.contains("org.example.two"),
                "mergeExcludePackages keeps union and normalizes component");
        check(OwnerPolicy.mergeExcludePackages(null, Collections.singleton("com.secret.bank")).contains("com.secret.bank"),
                "mergeExcludePackages accepts null requested list");
        expectIllegalArg("null entry", "EXCLUDE_PACKAGES_INVALID",
                () -> OwnerPolicy.mergeExcludePackages(Collections.singletonList(null), Collections.emptySet()));
        expectIllegalArg("blank entry", "EXCLUDE_PACKAGES_INVALID",
                () -> OwnerPolicy.mergeExcludePackages(Collections.singletonList("   "), Collections.emptySet()));
        expectIllegalArg("zwsp entry", "EXCLUDE_PACKAGES_INVALID",
                () -> OwnerPolicy.mergeExcludePackages(Collections.singletonList("com.bad\u200b.app"), Collections.emptySet()));
        expectIllegalArg("invalid syntax", "EXCLUDE_PACKAGES_INVALID",
                () -> OwnerPolicy.mergeExcludePackages(Collections.singletonList("not a pkg"), Collections.emptySet()));
        expectIllegalArg("single segment", "EXCLUDE_PACKAGES_INVALID",
                () -> OwnerPolicy.mergeExcludePackages(Collections.singletonList("single"), Collections.emptySet()));

        OwnerPolicy.CommandTrace tr = new OwnerPolicy.CommandTrace(4);
        tr.record("ui.paste_text", true, "", 12L, 123456L);
        tr.record("bad secret with spaces", false, "err!", 5L, 123457L);
        check("[INVALID_TOKEN]".equals(tr.snapshot().get(1).cmd), "CommandTrace rejects non-token PII");

        // 6. ShaftMcpMobileAdapter ui.paste_text normalization
        String normPaste = ShaftMcpMobileAdapter.normalizeStepJson("{\"cmd\":\"ui.paste_text\",\"text\":\"hello\",\"replace_existing\":true}");
        check(normPaste.contains("\"cmd\":\"ui.paste_text\"") && normPaste.contains("\"clear_first\":true"), "paste normalized");
        expectSecurity("missing text", "PAYLOAD_INVALID", () -> ShaftMcpMobileAdapter.normalizeStepJson("{\"cmd\":\"ui.paste_text\"}"));
        expectSecurity("non-string text", "PAYLOAD_INVALID", () -> ShaftMcpMobileAdapter.normalizeStepJson("{\"cmd\":\"ui.paste_text\",\"text\":123}"));
        expectSecurity("non-bool replace", "PAYLOAD_INVALID", () -> ShaftMcpMobileAdapter.normalizeStepJson("{\"cmd\":\"ui.paste_text\",\"text\":\"ok\",\"replace_existing\":\"yes\"}"));
        String tooBig = "x".repeat(ShaftMcpMobileAdapter.MAX_PASTE_TEXT_LENGTH + 1);
        expectSecurity("oversized text", "PAYLOAD_INVALID", () -> ShaftMcpMobileAdapter.normalizeStepJson("{\"cmd\":\"ui.paste_text\",\"text\":\"" + tooBig + "\"}"));

        // 7. ShaftMcpMobileAdapter.maskExcludedPackages normalization (mixed-case, component, ZWSP)
        List<Map<String, Object>> boxes = new ArrayList<>();
        Map<String, Object> mCase = new LinkedHashMap<>();
        mCase.put("ref", "@n1"); mCase.put("package", "Com.Secret.Bank"); mCase.put("text", "Balance");
        Map<String, Object> mComp = new LinkedHashMap<>();
        mComp.put("ref", "@n2"); mComp.put("package", "com.secret.bank/.Main"); mComp.put("text", "PIN");
        Map<String, Object> mZwsp = new LinkedHashMap<>();
        mZwsp.put("ref", "@n3"); mZwsp.put("package", "com.secret.bank\u200b"); mZwsp.put("text", "OTP");
        Map<String, Object> mSafe = new LinkedHashMap<>();
        mSafe.put("ref", "@n4"); mSafe.put("package", "org.safe.app"); mSafe.put("text", "Hello");
        boxes.add(mCase); boxes.add(mComp); boxes.add(mZwsp); boxes.add(mSafe);
        List<Map<String, Object>> maskedBoxes = ShaftMcpMobileAdapter.maskExcludedPackages(
                boxes, Collections.singleton("Com.Secret.Bank\u200b/.Activity"));
        check(maskedBoxes.size() == 4, "all 4 boxes preserved");
        for (int i = 0; i < 3; i++) {
            check(Boolean.TRUE.equals(maskedBoxes.get(i).get("masked"))
                    && "[MASKED_PACKAGE]".equals(maskedBoxes.get(i).get("text"))
                    && "com.secret.bank".equals(maskedBoxes.get(i).get("package")),
                    "box " + i + " must be masked with normalized package: " + maskedBoxes.get(i));
        }
        check(!Boolean.TRUE.equals(maskedBoxes.get(3).get("masked"))
                && "Hello".equals(maskedBoxes.get(3).get("text")),
                "safe package box must remain unmasked");

        // 8. Issue #64: TextInsertPolicy alphanumeric suffixes, non-English hints, PGP block redaction
        for (String h : new String[]{
                "CVV2", "CVC2", "PIN1", "OTP2", "password1", "cvv2_code",
                "\u0643\u0644\u0645\u0629 \u0627\u0644\u0645\u0631\u0648\u0631",
                "\u0631\u0645\u0632 \u0627\u0644\u062a\u062d\u0642\u0642",
                "\u0627\u0644\u0631\u0642\u0645 \u0627\u0644\u0633\u0631\u064a",
                "\u0631\u0642\u0645 \u0627\u0644\u0628\u0637\u0627\u0642\u0629",
                "contrase\u00f1a", "c\u00f3digo de verificaci\u00f3n",
                "mot de passe", "code de v\u00e9rification",
                "Passwort", "Sicherheitscode", "senha", "\u015fifre",
                "\u043f\u0430\u0440\u043e\u043b\u044c", "\u30d1\u30b9\u30ef\u30fc\u30c9",
                "\u8bf7\u8f93\u5165\u5bc6\u7801", "\ube44\ubc00\ubc88\ud638"
        }) {
            check(TextInsertPolicy.hintLooksSensitive(h), "expected sensitive hint: " + h);
        }
        for (String nh : new String[]{"Opinion", "Company name", "Search", "\u0627\u0644\u0628\u062d\u062b", "Adresse"}) {
            check(!TextInsertPolicy.hintLooksSensitive(nh), "unexpected sensitive hint: " + nh);
        }
        String pgpHdr = pemStart + "PGP " + "PRIVATE KEY " + "BLOCK-----";
        String pgpFtr = pemEnd + "PGP " + "PRIVATE KEY " + "BLOCK-----";
        String pgpBlock = "head\n" + pgpHdr + "\nPGPBODYSECRET\n" + pgpFtr + "\ntail";
        String redPgp = TextInsertPolicy.redactEcho(pgpBlock, false);
        check(!redPgp.contains("PGPBODYSECRET") && redPgp.contains("head") && redPgp.contains("tail"),
                "PGP private key block must be fully redacted");
        check(TextInsertPolicy.containsSensitive(pgpBlock), "PGP block sensitive");
        String pgpUnterm = "pre " + pgpHdr + "\nPGPUNTERMSECRET";
        String redPgpUnterm = TextInsertPolicy.redactEcho(pgpUnterm, false);
        check(redPgpUnterm.contains("pre") && !redPgpUnterm.contains("PGPUNTERMSECRET"),
                "unterminated PGP block redacted to EOF");
        String pgpRedos = "-----BEG" + "IN PGP " + "PRIVATE KEY " + " ".repeat(32768);
        String pgpWarmup = "-----BEG" + "IN PGP " + "PRIVATE KEY " + " ".repeat(4096);
        for (int w = 0; w < 3; w++) {
            TextInsertPolicy.redactEcho(pgpWarmup, false);
        }
        long tPgp0 = System.nanoTime();
        TextInsertPolicy.redactEcho(pgpRedos, false);
        check(((System.nanoTime() - tPgp0) / 1_000_000L) < 200L, "PGP ReDoS guard");

        // 9. Issue #64: executeItemGroups propagates EXCLUDE_PACKAGES_INVALID directly while still calling stopBgFn
        Map<String, Object> badPkgGrp = new LinkedHashMap<>();
        badPkgGrp.put("item_id", "g1");
        Map<String, Object> badPkgStep = new LinkedHashMap<>();
        badPkgStep.put("cmd", "ping");
        badPkgGrp.put("steps", Collections.singletonList(badPkgStep));
        AtomicBoolean stopCalledOnBadPkg = new AtomicBoolean(false);
        expectIllegalArg("item_groups EXCLUDE_PACKAGES_INVALID", "EXCLUDE_PACKAGES_INVALID", () ->
                ShaftMcpMobileAdapter.executeItemGroups(
                        Collections.singletonList(badPkgGrp),
                        s -> { throw new IllegalArgumentException("EXCLUDE_PACKAGES_INVALID: bad pkg"); },
                        (g, w) -> Collections.emptyMap(),
                        () -> stopCalledOnBadPkg.set(true),
                        0,
                        1000L));
        check(stopCalledOnBadPkg.get(), "stopBgFn must run when EXCLUDE_PACKAGES_INVALID propagates");

        AtomicBoolean stopCalledOnOther = new AtomicBoolean(false);
        Map<String, Object> otherRep = ShaftMcpMobileAdapter.executeItemGroups(
                Collections.singletonList(badPkgGrp),
                s -> { throw new IllegalArgumentException("OTHER_ERR: boom"); },
                (g, w) -> Collections.emptyMap(),
                () -> stopCalledOnOther.set(true),
                0,
                1000L);
        check(stopCalledOnOther.get(), "stopBgFn must run on non-EXCLUDE IllegalArgumentException");
        check(otherRep.get("unexpected_findings").toString().contains("EXECUTION_EXCEPTION:OTHER_ERR: boom"),
                "other IllegalArgumentException remains wrapped as EXECUTION_EXCEPTION");

        // 10. Issue #68 & #70: ShaftMcpMobileAdapter ui.drag saturation guard & coord_space handling
        for (Object badCoord : new Object[]{0x1.0p63, 1e20, Double.MAX_VALUE, -1.0, Double.NaN, Double.POSITIVE_INFINITY}) {
            Map<String, Object> badDrag = new LinkedHashMap<>();
            badDrag.put("cmd", "ui.drag");
            badDrag.put("x1", badCoord); badDrag.put("y1", 0);
            badDrag.put("x2", 200); badDrag.put("y2", 0);
            expectSecurity("ui.drag bad " + badCoord, "PAYLOAD_INVALID",
                    () -> ShaftMcpMobileAdapter.normalizeStepMap(badDrag));
        }
        Map<String, Object> edgeDrag = new LinkedHashMap<>();
        edgeDrag.put("cmd", "ui.drag");
        edgeDrag.put("x1", 0); edgeDrag.put("y1", 0);
        edgeDrag.put("x2", Math.nextDown(0x1.0p63)); edgeDrag.put("y2", 0);
        Map<String, Object> edgeOut = ShaftMcpMobileAdapter.normalizeStepMap(edgeDrag);
        check(Long.valueOf(Math.round(Math.nextDown(0x1.0p63))).equals(edgeOut.get("x2")),
                "ui.drag below 2^63 must not saturate to Long.MAX_VALUE");
        check(!Long.valueOf(Long.MAX_VALUE).equals(edgeOut.get("x2")), "ui.drag must not saturate");

        Map<String, Object> normDrag = new LinkedHashMap<>();
        normDrag.put("cmd", "ui.drag");
        normDrag.put("coord_space", "norm1000");
        normDrag.put("x1", 0); normDrag.put("y1", 500.0);
        normDrag.put("x2", 0); normDrag.put("y2", 560.5);
        Map<String, Object> normDragOut = ShaftMcpMobileAdapter.normalizeStepMap(normDrag);
        check("norm1000".equals(normDragOut.get("coord_space"))
                && Double.valueOf(560.5).equals(normDragOut.get("y2"))
                && "swipe".equals(normDragOut.get("cmd"))
                && "drag".equals(normDragOut.get("gesture")),
                "norm1000 drag preserves fractional coord and defers px distance check");

        Map<String, Object> dpDrag = new LinkedHashMap<>();
        dpDrag.put("cmd", "ui.drag");
        dpDrag.put("coord_space", "dp");
        dpDrag.put("x1", 0); dpDrag.put("y1", 100);
        dpDrag.put("x2", 0); dpDrag.put("y2", 160);
        Map<String, Object> dpDragOut = ShaftMcpMobileAdapter.normalizeStepMap(dpDrag);
        check("dp".equals(dpDragOut.get("coord_space")) && Double.valueOf(160.0).equals(dpDragOut.get("y2")),
                "dp drag defers px distance check");

        Map<String, Object> normDragOver = new LinkedHashMap<>(normDrag);
        normDragOver.put("y2", 1000.1);
        expectSecurity("norm1000 drag > 1000", "PAYLOAD_INVALID",
                () -> ShaftMcpMobileAdapter.normalizeStepMap(normDragOver));

        Map<String, Object> normDragZero = new LinkedHashMap<>(normDrag);
        normDragZero.put("y2", 500.0);
        expectSecurity("norm1000 zero delta", "PAYLOAD_INVALID",
                () -> ShaftMcpMobileAdapter.normalizeStepMap(normDragZero));

        Map<String, Object> badCsDrag = new LinkedHashMap<>(normDrag);
        badCsDrag.put("coord_space", "em");
        expectSecurity("drag bad coord_space", "PAYLOAD_INVALID",
                () -> ShaftMcpMobileAdapter.normalizeStepMap(badCsDrag));

        Map<String, Object> nonStrCsDrag = new LinkedHashMap<>(normDrag);
        nonStrCsDrag.put("coord_space", 123);
        expectSecurity("drag non-string coord_space", "PAYLOAD_INVALID",
                () -> ShaftMcpMobileAdapter.normalizeStepMap(nonStrCsDrag));

        Map<String, Object> shortPxDrag = new LinkedHashMap<>();
        shortPxDrag.put("cmd", "ui.drag");
        shortPxDrag.put("coord_space", "px");
        shortPxDrag.put("x1", 0); shortPxDrag.put("y1", 0);
        shortPxDrag.put("x2", 50); shortPxDrag.put("y2", 0);
        expectSecurity("short px drag still rejected", "PAYLOAD_INVALID",
                () -> ShaftMcpMobileAdapter.normalizeStepMap(shortPxDrag));

        // B2: fractional px ui.drag rejected across Double/Float/BigDecimal/String and coord_space defaults
        for (Object fracPx : new Object[]{
                100.4, 200.6, 100.4f,
                new BigDecimal("100.0000000000000001"),
                "100.5", "100.0000000000000001"
        }) {
            Map<String, Object> fracDrag = new LinkedHashMap<>();
            fracDrag.put("cmd", "ui.drag");
            fracDrag.put("x1", fracPx); fracDrag.put("y1", 0);
            fracDrag.put("x2", 400); fracDrag.put("y2", 0);
            expectSecurity("fractional default-px drag " + fracPx, "must be an integer for coord_space 'px'",
                    () -> ShaftMcpMobileAdapter.normalizeStepMap(fracDrag));
        }
        for (Object pxAlias : new Object[]{null, "   ", " PX ", "px"}) {
            Map<String, Object> aliasDrag = new LinkedHashMap<>();
            aliasDrag.put("cmd", "ui.drag");
            aliasDrag.put("coord_space", pxAlias);
            aliasDrag.put("x1", 100.4); aliasDrag.put("y1", 0);
            aliasDrag.put("x2", 400); aliasDrag.put("y2", 0);
            expectSecurity("fractional px alias " + pxAlias, "PAYLOAD_INVALID",
                    () -> ShaftMcpMobileAdapter.normalizeStepMap(aliasDrag));
        }
        for (Object badStr : new Object[]{"NaN", "Infinity", "abc"}) {
            Map<String, Object> badStrDrag = new LinkedHashMap<>();
            badStrDrag.put("cmd", "ui.drag");
            badStrDrag.put("x1", badStr); badStrDrag.put("y1", 0);
            badStrDrag.put("x2", 400); badStrDrag.put("y2", 0);
            expectSecurity("bad str px drag " + badStr, "PAYLOAD_INVALID",
                    () -> ShaftMcpMobileAdapter.normalizeStepMap(badStrDrag));
        }
        for (Object exactPx : new Object[]{
                100, 100.0, 100.0f, new BigDecimal("100.0"), BigInteger.valueOf(100), "100", "100.0"
        }) {
            Map<String, Object> okPxDrag = new LinkedHashMap<>();
            okPxDrag.put("cmd", "ui.drag");
            okPxDrag.put("coord_space", "px");
            okPxDrag.put("x1", exactPx); okPxDrag.put("y1", 0);
            okPxDrag.put("x2", 400); okPxDrag.put("y2", 0);
            Map<String, Object> okOut = ShaftMcpMobileAdapter.normalizeStepMap(okPxDrag);
            check(Long.valueOf(100L).equals(okOut.get("x1")),
                    "exact integral px drag must store Long 100 for " + exactPx.getClass().getSimpleName() + ": " + okOut.get("x1"));
        }
        Map<String, Object> exactLongDrag = new LinkedHashMap<>();
        exactLongDrag.put("cmd", "ui.drag");
        exactLongDrag.put("x1", 9223372036854774785L); exactLongDrag.put("y1", 0);
        exactLongDrag.put("x2", 9223372036854772737L); exactLongDrag.put("y2", 0);
        Map<String, Object> exactLongOut = ShaftMcpMobileAdapter.normalizeStepMap(exactLongDrag);
        check(Long.valueOf(9223372036854774785L).equals(exactLongOut.get("x1")),
                "exact Long px coord must not lose precision via double round-trip");
        Map<String, Object> fracDpDrag = new LinkedHashMap<>();
        fracDpDrag.put("cmd", "ui.drag");
        fracDpDrag.put("coord_space", "dp");
        fracDpDrag.put("x1", 0); fracDpDrag.put("y1", 100.5);
        fracDpDrag.put("x2", 0); fracDpDrag.put("y2", 160.25);
        Map<String, Object> fracDpOut = ShaftMcpMobileAdapter.normalizeStepMap(fracDpDrag);
        check(Double.valueOf(100.5).equals(fracDpOut.get("y1")) && Double.valueOf(160.25).equals(fracDpOut.get("y2")),
                "dp drag preserves fractional coords");

        // 11. Issue #70: AndroidTreeCompact.resolveCoordPx parity rules
        check(AndroidTreeCompact.resolveCoordPx(100.0, "px", 1080, 450, "x") == 100, "integral double px ok");
        check(AndroidTreeCompact.resolveCoordPx(new BigDecimal("10.0"), "px", 1080, 450, "x") == 10, "integral BigDecimal px ok");
        check(AndroidTreeCompact.resolveCoordPx(Integer.MAX_VALUE, "px", 1080, 450, "x") == Integer.MAX_VALUE, "INT_MAX px ok");
        check(AndroidTreeCompact.resolveCoordPx(Integer.MAX_VALUE, "dp", 1080, 160, "x") == Integer.MAX_VALUE, "INT_MAX dp@160 ok");
        check(AndroidTreeCompact.resolveCoordPx(100.5, "dp", 1080, 320, "x") == 201, "fractional dp ok");
        expectIllegalArg("fractional px double", "COORD_INVALID",
                () -> AndroidTreeCompact.resolveCoordPx(100.5, "px", 1080, 450, "x"));
        expectIllegalArg("fractional px BigDecimal", "COORD_INVALID",
                () -> AndroidTreeCompact.resolveCoordPx(new BigDecimal("10.1"), "px", 1080, 450, "x"));
        expectIllegalArg("negative px", "COORD_INVALID",
                () -> AndroidTreeCompact.resolveCoordPx(-1, "px", 1080, 450, "x"));
        expectIllegalArg("negative dp", "COORD_INVALID",
                () -> AndroidTreeCompact.resolveCoordPx(-0.5, "dp", 1080, 320, "x"));
        expectIllegalArg("px > INT_MAX", "COORD_INVALID",
                () -> AndroidTreeCompact.resolveCoordPx(2147483648L, "px", 1080, 450, "x"));
        expectIllegalArg("px BigInteger > INT_MAX", "COORD_INVALID",
                () -> AndroidTreeCompact.resolveCoordPx(new BigInteger("99999999999999"), "px", 1080, 450, "x"));
        expectIllegalArg("dp input > INT_MAX", "COORD_INVALID",
                () -> AndroidTreeCompact.resolveCoordPx(2147483648L, "dp", 1080, 160, "x"));
        expectIllegalArg("dp scaled > INT_MAX", "COORD_INVALID",
                () -> AndroidTreeCompact.resolveCoordPx(1_500_000_000, "dp", 1080, 320, "x"));
        expectIllegalArg("px NaN", "COORD_INVALID",
                () -> AndroidTreeCompact.resolveCoordPx(Double.NaN, "px", 1080, 450, "x"));
        expectIllegalArg("dp Inf", "COORD_INVALID",
                () -> AndroidTreeCompact.resolveCoordPx(Double.POSITIVE_INFINITY, "dp", 1080, 320, "x"));
        expectIllegalArg("px bool", "COORD_INVALID",
                () -> AndroidTreeCompact.resolveCoordPx(Boolean.TRUE, "px", 1080, 450, "x"));

        System.out.println("R2_PURE_JDK17_OK");
    }
}
"""


def _extract_java_set(src: str, name: str) -> set[str]:
    m = re.search(
        rf"(?:public|private)\s+static final Set<String>\s+{re.escape(name)}\s*=.*?Arrays\.asList\((.*?)\)\s*\)\s*\);",
        src,
        flags=re.DOTALL,
    )
    if not m:
        raise AssertionError(f"Missing Java set {name}")
    return set(re.findall(r'"([^"]+)"', m.group(1)))


class PasteTextParityAndGateTests(unittest.TestCase):
    def test_four_way_paste_text_allowlist_and_readonly_exclusion(self) -> None:
        verifier_src = (JAVA_DIR / "ChaosEnvelopeVerifier.java").read_text(encoding="utf-8")
        adapter_src = (JAVA_DIR / "ShaftMcpMobileAdapter.java").read_text(encoding="utf-8")

        self.assertIn("ui.paste_text", cc.MUTATING_OPS)
        self.assertIn("ui.paste_text", cc.SHARED_V3_COMMANDS)
        self.assertNotIn("ui.paste_text", cc.MOBILE_PHASE0_READONLY_OPS)
        self.assertNotIn("ui.paste_text", cc.PHASE0_READONLY_OPS)

        self.assertIn("ui.paste_text", relay._FALLBACK_ALLOWED_MOBILE_V3)
        self.assertIn("ui.paste_text", relay._FALLBACK_MUTATING_OPS)
        self.assertNotIn("ui.paste_text", relay._FALLBACK_READONLY_OPS)

        self.assertIn("ui.paste_text", _extract_java_set(verifier_src, "MUTATING_OPS"))
        self.assertIn("ui.paste_text", _extract_java_set(verifier_src, "ALLOWED_V3_MOBILE_COMMANDS"))
        self.assertNotIn("ui.paste_text", _extract_java_set(verifier_src, "PHASE0_READONLY_OPS"))

        self.assertIn("ui.paste_text", _extract_java_set(adapter_src, "MOBILE_ALLOWED_V3_COMMANDS"))
        self.assertNotIn("ui.paste_text", _extract_java_set(adapter_src, "READONLY_RECOVERY_OPS"))

    def test_paste_text_rejected_in_phase0_and_unleased(self) -> None:
        with self.assertRaises(cc.ReadOnlyViolationError) as ctx:
            cc.validate_phase0_investigate_steps([{"cmd": "ui.paste_text", "text": "hello"}], slot="mobile")
        self.assertEqual(ctx.exception.code, "PHASE0_MUTATION_FORBIDDEN")

        with self.assertRaises(relay.Phase0MutationForbiddenError):
            relay._validate_phase0_step_fallback({"cmd": "ui.paste_text", "text": "hello"}, 0, slot="mobile")

        self.assertTrue(relay._is_mutating_rpc_payload({"cmd": "ui.paste_text", "text": "hello"}, slot="mobile"))

        with tempfile.TemporaryDirectory() as td:
            vault = cc.generate_owner_vault(Path(td) / "vault", owner_identifier="owner@example.com")
            dev_spki = cc.spki_sha256_hex(vault["device_ecdh_pub_spki_b64"])
            env = cc.seal_task_envelope_v3(
                {"task_id": "paste-unleased-1", "steps": [{"cmd": "ui.paste_text", "text": "hello"}]},
                vault,
                target_nickname="phone",
                target_slot="mobile",
                target_device_spki_sha256=dev_spki,
                batch_preauthorized=False,
                seq=1,
            )
            with self.assertRaises(cc.ChaosSecurityError) as unleased_err:
                cc.open_and_verify_envelope_v3_with_lease(
                    env,
                    vault["owner_pub_spki_b64"],
                    vault["e2ee_master_key"],
                    vault["owner_hash"],
                    cc.BoundedReplayCache(max_entries=16),
                    expected_target_nickname="phone",
                    expected_target_slot="mobile",
                    expected_device_spki_sha256=dev_spki,
                )
            self.assertEqual(unleased_err.exception.code, "UNLEASED_MUTATION_FORBIDDEN")


class AndroidManifestAndRuntimeContractTests(unittest.TestCase):
    def test_manifest_non_exported_a11y_and_qs_tile(self) -> None:
        manifest = ET.parse(REPO_ROOT / "android-app/src/main/AndroidManifest.xml").getroot()
        services = {
            s.attrib.get(f"{ANDROID_NS}name"): s
            for s in manifest.findall("./application/service")
        }
        self.assertIn(".ChaosAccessibilityService", services)
        self.assertIn(".ChaosQuickSettingsTileService", services)

        a11y = services[".ChaosAccessibilityService"]
        self.assertEqual(a11y.attrib.get(f"{ANDROID_NS}exported"), "false")
        self.assertEqual(
            a11y.attrib.get(f"{ANDROID_NS}permission"),
            "android.permission.BIND_ACCESSIBILITY_SERVICE",
        )

        tile = services[".ChaosQuickSettingsTileService"]
        self.assertEqual(tile.attrib.get(f"{ANDROID_NS}exported"), "false")
        self.assertEqual(
            tile.attrib.get(f"{ANDROID_NS}permission"),
            "android.permission.BIND_QUICK_SETTINGS_TILE",
        )

        for name, svc in services.items():
            self.assertEqual(svc.attrib.get(f"{ANDROID_NS}exported"), "false", f"{name} must not be exported")

        receivers = manifest.findall("./application/receiver")
        self.assertEqual(len(receivers), 1)
        recv = receivers[0]
        self.assertEqual(recv.attrib.get(f"{ANDROID_NS}name"), ".PackageReplacedReceiver")
        self.assertEqual(recv.attrib.get(f"{ANDROID_NS}enabled"), "true")
        self.assertEqual(recv.attrib.get(f"{ANDROID_NS}exported"), "false")
        filters = recv.findall("intent-filter")
        self.assertEqual(len(filters), 1)
        actions = [a.attrib.get(f"{ANDROID_NS}name") for a in filters[0].findall("action")]
        self.assertEqual(
            actions,
            [
                "android.intent.action.MY_PACKAGE_REPLACED",
                "android.intent.action.BOOT_COMPLETED",
            ],
        )
        self.assertEqual(filters[0].findall("category"), [])
        self.assertEqual(filters[0].findall("data"), [])

    def test_accessibility_xml_and_service_safety(self) -> None:
        cfg_xml = (REPO_ROOT / "android-app/src/main/res/xml/chaos_accessibility_config.xml").read_text(encoding="utf-8")
        root = ET.fromstring(cfg_xml)
        self.assertEqual(root.attrib.get(f"{ANDROID_NS}isAccessibilityTool"), "false")
        self.assertIn("flagIncludeNotImportantViews", root.attrib.get(f"{ANDROID_NS}accessibilityFlags", ""))
        self.assertNotIn("typeinputmethod", cfg_xml.lower())
        self.assertNotIn("flagRequestFilterKeyEvents", cfg_xml)

        a11y_java = (JAVA_DIR / "ChaosAccessibilityService.java").read_text(encoding="utf-8")
        self.assertIn("CLIPBOARD_LOCK", a11y_java)
        self.assertIn("EXTRA_IS_SENSITIVE", a11y_java)
        self.assertIn("finally {", a11y_java)
        self.assertIn("clearPrimaryClip", a11y_java)
        self.assertIn("attemptedWrite", a11y_java)
        self.assertIn("canSafelyOverwriteClipboard", a11y_java)
        self.assertIn("isDeviceLockedSafe", a11y_java)
        self.assertIn("canReadClipboardOp", a11y_java)
        self.assertIn("effectivePolicy.evaluateStep", a11y_java)
        self.assertIn("allowMainDisplay", a11y_java)
        self.assertIn("OwnerPolicy.resolvePolicyCommand", a11y_java)
        self.assertIn("ERROR_TAKE_SCREENSHOT_SECURE_WINDOW", a11y_java)
        self.assertIn("ERROR_TAKE_SCREENSHOT_INTERVAL_TIME_SHORT", a11y_java)
        self.assertNotIn("WINDOW_OCCLUDER_CLASS", a11y_java)
        self.assertIn("isOverlappedByHigherZWindow", a11y_java)
        self.assertIn("possibly_occluded", a11y_java)
        self.assertNotIn("commandTrace().record", a11y_java)
        self.assertIn("List<AndroidTreeCompact.NodeSnapshot> rawItems = new ArrayList<>();", a11y_java)
        self.assertIn("ChaosBgUserService.performSelectAllPaste(", a11y_java)
        self.assertNotIn('ACTION_ARGUMENT_SET_TEXT_CHARSEQUENCE, ""', a11y_java)

    def test_config_store_frozen_literal_and_owner_policy_persistence(self) -> None:
        cfg_src = (JAVA_DIR / "ChaosConfigStore.java").read_text(encoding="utf-8")
        self.assertIn('"ChaosControl-SealedDefaults-v3.1.1|"', cfg_src)
        self.assertIn("blocked_packages_csv", cfg_src)
        self.assertIn("owner_paused", cfg_src)
        self.assertNotIn("OwnerPolicy", cfg_src)
        shizuku_src = (JAVA_DIR / "ShizukuBridgeManager.java").read_text(encoding="utf-8")
        self.assertIn("buildOwnerPolicy()", shizuku_src)
        self.assertIn("commandTrace()", shizuku_src)

    def test_critical_cross_class_wiring_guards(self) -> None:
        bg_src = (JAVA_DIR / "ChaosBgUserService.java").read_text(encoding="utf-8")
        self.assertIn("DISPLAY_STATE_UNKNOWN = -1;", bg_src)
        self.assertIn("DISPLAY_GROUP_UNKNOWN = -1;", bg_src)
        self.assertIn("return DISPLAY_STATE_UNKNOWN;", bg_src)
        self.assertIn("return DISPLAY_GROUP_UNKNOWN;", bg_src)
        self.assertIn("display_state_known", bg_src)
        self.assertIn("display_group_known", bg_src)
        self.assertIn("shouldPulseKeepalive(queryDisplayGroup(displayId))", bg_src)
        self.assertNotIn("allowUnfocusedFallback", bg_src)
        self.assertNotIn("captureScreenshotErrorCode", bg_src)
        self.assertIn("IMAGE_READER_EMPTY_OR_SECURE", bg_src)
        self.assertIn("OwnerPolicy.resolvePolicyCommand", bg_src)
        self.assertIn("QuietWindowTracker", bg_src)
        self.assertIn("require_change", bg_src)
        self.assertIn("baseline_signature", bg_src)
        self.assertIn("STALE_TREE_UNCHANGED", bg_src)
        self.assertIn("keyboard_visible", bg_src)
        self.assertIn("coord_space", bg_src)
        self.assertIn("ACTION_IME_ENTER", bg_src)
        self.assertIn("EXTRA_IS_SENSITIVE", bg_src)
        self.assertIn("clearPrimaryClip()", bg_src)
        self.assertIn("attemptedWrite", bg_src)
        self.assertIn("canSafelyOverwriteClipboard", bg_src)
        self.assertIn("isDeviceLockedSafe", bg_src)
        self.assertIn("canReadClipboardOp", bg_src)
        self.assertIn("TextInsertPolicy.evaluatePostInsert", bg_src)
        self.assertIn("CATEGORY_HOME", bg_src)
        self.assertIn("ownerPolicy.effectiveExcludedPackages", bg_src)
        self.assertIn("effectivePolicy.effectiveExcludedPackages", bg_src)
        self.assertIn("ownerPolicy.evaluateStep", bg_src)
        self.assertIn("include_post_state", bg_src)
        self.assertIn("attachPostStateIfRequested", bg_src)
        self.assertIn("sawBlankPkg", bg_src)
        self.assertIn('"UNKNOWN_VISIBLE_PACKAGES"', bg_src)
        self.assertIn("DEEPLINK_SCHEME_FORBIDDEN", bg_src)
        self.assertIn("isForbiddenDeeplinkScheme(uri)", bg_src)
        self.assertIn("SwipeValidator.parseStrictIntegralLongOrNull", bg_src)
        self.assertNotIn("WINDOW_OCCLUDER_CLASS", bg_src)
        self.assertIn("isOverlappedByHigherZWindow", bg_src)
        self.assertIn("possibly_occluded", bg_src)
        self.assertNotIn('optString("coord_space"', bg_src)
        self.assertIn("performSelectAllPaste(", bg_src)
        self.assertNotIn('ACTION_ARGUMENT_SET_TEXT_CHARSEQUENCE, ""', bg_src)
        self.assertIn("MAX_PROCESS_OUTPUT_BYTES", bg_src)
        self.assertIn("validateDragDistancePx(", bg_src)

        m_post = re.search(r"private JSONObject attachPostStateIfRequested\(.*?\n    \}", bg_src, re.S)
        self.assertIsNotNone(m_post)
        post_src = m_post.group(0)
        self.assertLess(post_src.index('"UNKNOWN_VISIBLE_PACKAGES"'), post_src.index('resp.put("post_state", postTree)'))

        relay_src = (JAVA_DIR / "ChaosRelayService.java").read_text(encoding="utf-8")
        self.assertIn("OwnerPolicy.mergeExcludePackages", relay_src)
        self.assertIn("OwnerPolicy.resolvePolicyCommand", relay_src)
        self.assertIn("applyOwnerPolicyToStep", relay_src)
        self.assertIn("OwnerPolicy.mergeExcludePackages(remoteExclude, policy.blockedPackages())", relay_src)
        self.assertIn("policy.effectiveAllowMainDisplay", relay_src)
        self.assertIn("catch (IllegalArgumentException iae)", relay_src)
        self.assertIn('iae.getMessage().startsWith("EXCLUDE_PACKAGES_INVALID")', relay_src)

        pair_src = (JAVA_DIR / "ZeroPcPairingManager.java").read_text(encoding="utf-8")
        m_build_desc = re.search(r"public String buildSignedPairingDescriptor\(.*?\n    \}", pair_src, re.S)
        m_complete = re.search(r"public String completeZeroPcHandshake\(.*?\n    \}", pair_src, re.S)
        self.assertIsNotNone(m_build_desc)
        self.assertIsNotNone(m_complete)
        self.assertIn("synchronized (pairingLock)", m_build_desc.group(0))
        self.assertIn("synchronized (pairingLock)", m_complete.group(0))
        self.assertNotIn("pendingNickname.isEmpty()", m_complete.group(0))
        self.assertNotIn("pendingChallengeNonce.isEmpty()", m_complete.group(0))

        shizuku_src = (JAVA_DIR / "ShizukuBridgeManager.java").read_text(encoding="utf-8")
        self.assertIn("OwnerPolicy.resolvePolicyCommand", shizuku_src)
        self.assertIn("ChaosAccessibilityService.executeFallbackRpc", shizuku_src)
        self.assertIn("queueGate.expireAll()", shizuku_src)
        rpc_src = shizuku_src[shizuku_src.index("JSONObject executeRpc(JSONObject req)"):]
        pos_initial = rpc_src.index("checkOwnerPolicySnapshot(")
        pos_queue = rpc_src.index("queueGate.awaitTurn(")
        pos_post_queue = rpc_src.index("checkOwnerPolicySnapshot(", pos_queue + 1)
        pos_await_svc = rpc_src.index("awaitService(")
        pos_post_bind = rpc_src.index("checkOwnerPolicySnapshot(", pos_await_svc + 1)
        self.assertLess(pos_initial, pos_queue)
        self.assertLess(pos_queue, pos_post_queue)
        self.assertLess(pos_post_queue, pos_await_svc)
        self.assertLess(pos_await_svc, pos_post_bind)

        main_src = (JAVA_DIR / "MainActivity.java").read_text(encoding="utf-8")
        self.assertIn("Blocked Packages", main_src)
        self.assertIn("Pause automation", main_src)
        self.assertIn("CommandTrace", main_src)
        self.assertIn("restricted settings", main_src.lower())
        self.assertIn("isIgnoringBatteryOptimizations", main_src)

    def test_pure_jdk17_helpers_have_no_android_or_org_json_imports(self) -> None:
        for fname in (
            "AndroidTreeCompact.java",
            "TextInsertPolicy.java",
            "CommandQueueGate.java",
            "AppMatcher.java",
            "OwnerPolicy.java",
            "SwipeValidator.java",
            "MobileCommandHints.java",
            "ShaftMcpMobileAdapter.java",
        ):
            src = (JAVA_DIR / fname).read_text(encoding="utf-8")
            self.assertNotIn("import android.", src, f"{fname} must not import android.*")
            self.assertNotIn("import org.json.", src, f"{fname} must not import org.json.*")


class PureJdk17Round2HelpersTests(unittest.TestCase):
    def test_compile_and_run_all_pure_jdk17_helpers(self) -> None:
        if not shutil.which("javac") or not shutil.which("java"):
            self.skipTest("javac/java not available")

        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            src_dir = td_p / "src/org/automatest/chaoscontrol"
            cls_dir = td_p / "cls"
            src_dir.mkdir(parents=True)
            cls_dir.mkdir(parents=True)
            harness_file = src_dir / "R2HelpersHarness.java"
            harness_file.write_text(_R2_JDK17_HARNESS, encoding="utf-8")

            sources = [
                str(JAVA_DIR / "AndroidTreeCompact.java"),
                str(JAVA_DIR / "TextInsertPolicy.java"),
                str(JAVA_DIR / "CommandQueueGate.java"),
                str(JAVA_DIR / "AppMatcher.java"),
                str(JAVA_DIR / "OwnerPolicy.java"),
                str(JAVA_DIR / "SwipeValidator.java"),
                str(JAVA_DIR / "MobileCommandHints.java"),
                str(JAVA_DIR / "ShaftMcpMobileAdapter.java"),
                str(harness_file),
            ]
            cls_dir = compile_cached_java(sources, extra_args=("-encoding", "UTF-8"))
            self.assertTrue((cls_dir / "org/automatest/chaoscontrol/R2HelpersHarness.class").is_file())
            r = subprocess.run(
                ["java", "-cp", str(cls_dir), "org.automatest.chaoscontrol.R2HelpersHarness"],
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(r.returncode, 0, f"java harness failed:\n{r.stderr}\n{r.stdout}")
            self.assertIn("R2_PURE_JDK17_OK", r.stdout)

    def test_compile_and_run_bg_display_and_config_store_pkg_helpers(self) -> None:
        if not shutil.which("javac") or not shutil.which("java"):
            self.skipTest("javac/java not available")

        bg_src = (JAVA_DIR / "ChaosBgUserService.java").read_text(encoding="utf-8")
        m_grp = re.search(r"static String checkDisplayGroup0Awake\(.*?\n    \}", bg_src, re.S)
        m_keep = re.search(r"static boolean shouldPulseKeepalive\(.*?\n    \}", bg_src, re.S)
        m_clip = re.search(r"static boolean canSafelyOverwriteClipboard\(.*?\n    \}", bg_src, re.S)
        m_scheme = re.search(r"static boolean isForbiddenDeeplinkScheme\(.*?\n    \}", bg_src, re.S)
        m_drag = re.search(r"static String validateDragDistancePx\(.*?\n    \}", bg_src, re.S)
        m_proc_cls = re.search(r"private static final class ProcResult \{.*?\n    \}", bg_src, re.S)
        m_proc_cap = re.search(r"static final int MAX_PROCESS_OUTPUT_BYTES =.*?;", bg_src)
        m_exec = re.search(r"private static ProcResult execProcessResult\(.*?\n    \}", bg_src, re.S)
        self.assertIsNotNone(m_grp)
        self.assertIsNotNone(m_keep)
        self.assertIsNotNone(m_clip)
        self.assertIsNotNone(m_scheme)
        self.assertIsNotNone(m_drag)
        self.assertIsNotNone(m_proc_cls)
        self.assertIsNotNone(m_proc_cap)
        self.assertIsNotNone(m_exec)

        cfg_src = (JAVA_DIR / "ChaosConfigStore.java").read_text(encoding="utf-8")
        m_re = re.search(r"private static final Pattern STRICT_ANDROID_PACKAGE_RE =.*?;", cfg_src, re.S)
        m_hc = re.search(r"private static boolean isHiddenControlCodePoint\(.*?\n    \}", cfg_src, re.S)
        m_np = re.search(r"private static String normalizeBlockedPackageOrNull\(.*?\n    \}", cfg_src, re.S)
        m_iv = re.search(r"static boolean isValidBlockedPackage\(.*?\n    \}", cfg_src, re.S)
        m_nb = re.search(r"static Set<String> normalizeBlockedPackages\(.*?\n    \}", cfg_src, re.S)
        for name, m in (
            ("STRICT_ANDROID_PACKAGE_RE", m_re),
            ("isHiddenControlCodePoint", m_hc),
            ("normalizeBlockedPackageOrNull", m_np),
            ("isValidBlockedPackage", m_iv),
            ("normalizeBlockedPackages", m_nb),
        ):
            self.assertIsNotNone(m, f"Missing {name} in ChaosConfigStore.java")

        harness = (
            "package org.automatest.chaoscontrol;\n"
            "import java.io.ByteArrayOutputStream;\n"
            "import java.io.InputStream;\n"
            "import java.nio.charset.StandardCharsets;\n"
            "import java.util.*;\n"
            "import java.util.concurrent.TimeUnit;\n"
            "import java.util.concurrent.atomic.AtomicBoolean;\n"
            "import java.util.regex.Pattern;\n"
            "public final class ExtractedPolicyHarness {\n"
            "    private static final int DISPLAY_STATE_ON = 2;\n"
            f"    {m_proc_cls.group(0)}\n"
            f"    {m_proc_cap.group(0)}\n"
            f"    {m_exec.group(0)}\n"
            f"    {m_drag.group(0)}\n"
            f"    {m_grp.group(0)}\n"
            f"    {m_keep.group(0)}\n"
            f"    {m_clip.group(0)}\n"
            f"    {m_scheme.group(0)}\n"
            f"    {m_re.group(0)}\n"
            f"    {m_hc.group(0)}\n"
            f"    {m_np.group(0)}\n"
            f"    {m_iv.group(0)}\n"
            f"    {m_nb.group(0)}\n"
            "    private static void check(boolean cond, String msg) { if (!cond) throw new AssertionError(msg); }\n"
            "    public static void main(String[] args) throws Exception {\n"
            "        check(!shouldPulseKeepalive(-1), \"unknown group -1 must not pulse\");\n"
            "        check(!shouldPulseKeepalive(0), \"group 0 must not pulse\");\n"
            "        check(shouldPulseKeepalive(1), \"group 1 must pulse\");\n"
            "        check(checkDisplayGroup0Awake(0, -1) == null, \"unknown state (0,-1)\");\n"
            "        check(checkDisplayGroup0Awake(-1, 1) == null, \"unknown group (-1,1)\");\n"
            "        check(\"DISPLAY_GROUP_0_ASLEEP\".equals(checkDisplayGroup0Awake(0, 0)), \"off state (0,0)\");\n"
            "        check(checkDisplayGroup0Awake(0, 2) == null, \"awake state (0,2)\");\n"
            "        check(!canSafelyOverwriteClipboard(true, true, false, true), \"locked must refuse\");\n"
            "        check(!canSafelyOverwriteClipboard(false, false, false, true), \"unreadable must refuse\");\n"
            "        check(!canSafelyOverwriteClipboard(false, true, true, false), \"hadPrev && !readOk must refuse\");\n"
            "        check(canSafelyOverwriteClipboard(false, true, true, true), \"safe readable allowed\");\n"
            "        check(canSafelyOverwriteClipboard(false, true, false, true), \"safe empty (readOk=true) allowed\");\n"
            "        check(canSafelyOverwriteClipboard(false, true, false, false), \"safe empty (no clip) allowed\");\n"
            "        check(isForbiddenDeeplinkScheme(\"intent://pay#Intent;package=com.bank;end\"), \"intent:// forbidden\");\n"
            "        check(isForbiddenDeeplinkScheme(\"INTENT://pay\"), \"INTENT:// forbidden\");\n"
            "        check(isForbiddenDeeplinkScheme(\" \\t\\n\\u200bInTeNt:#Intent;end\"), \"padded intent: forbidden\");\n"
            "        check(isForbiddenDeeplinkScheme(\"in\\u200btent://pay\"), \"embedded zwsp intent:// forbidden\");\n"
            "        check(isForbiddenDeeplinkScheme(\"android-app://com.bank.app\"), \"android-app:// forbidden\");\n"
            "        check(isForbiddenDeeplinkScheme(\"\\u0000\\u034fANDROID-APP://com.bank.app\"), \"padded ANDROID-APP:// forbidden\");\n"
            "        check(!isForbiddenDeeplinkScheme(\"https://example.com\"), \"https:// allowed\");\n"
            "        check(!isForbiddenDeeplinkScheme(\"mailto:owner@example.com\"), \"mailto: allowed\");\n"
            "        check(!isForbiddenDeeplinkScheme(null), \"null not forbidden scheme\");\n"
            "        check(!isForbiddenDeeplinkScheme(\"\"), \"empty not forbidden scheme\");\n"
            "        check(!isForbiddenDeeplinkScheme(\"no-scheme\"), \"no colon not forbidden scheme\");\n"
            "        check(isValidBlockedPackage(\"Com.Bank.App\\u200b/.Main\"), \"Cf stripped + component normalized\");\n"
            "        check(!isValidBlockedPackage(\"com.bank app\"), \"internal space rejected\");\n"
            "        check(!isValidBlockedPackage(\"singleword\"), \"single segment rejected\");\n"
            "        check(!isValidBlockedPackage(\"123.bad\"), \"leading digit rejected\");\n"
            "        check(!isValidBlockedPackage(\"com..app\"), \"empty segment rejected\");\n"
            "        Set<String> norm = normalizeBlockedPackages(Arrays.asList(\"Com.Bank.App\\u200b\", \"bad pkg\", \"org.demo.app/.Act\", \"\\n\"));\n"
            "        check(norm.equals(new LinkedHashSet<>(Arrays.asList(\"com.bank.app\", \"org.demo.app\"))), \"normalized set mismatch: \" + norm);\n"
            "        // Issue #70: validateDragDistancePx after coord_space resolution\n"
            "        int nY1 = AndroidTreeCompact.resolveCoordPx(500.0, \"norm1000\", 2340, 450, \"y1\");\n"
            "        int nY2 = AndroidTreeCompact.resolveCoordPx(560.0, \"norm1000\", 2340, 450, \"y2\");\n"
            "        check(validateDragDistancePx(0, nY1, 0, nY2, 300L) == null, \"norm1000 140px drag allowed\");\n"
            "        int nX1 = AndroidTreeCompact.resolveCoordPx(100.0, \"norm1000\", 1080, 450, \"x1\");\n"
            "        int nX2 = AndroidTreeCompact.resolveCoordPx(150.0, \"norm1000\", 1080, 450, \"x2\");\n"
            "        check(validateDragDistancePx(nX1, 500, nX2, 500, 300L) != null, \"norm1000 54px drag rejected\");\n"
            "        int d480a = AndroidTreeCompact.resolveCoordPx(100, \"dp\", 2340, 480, \"y1\");\n"
            "        int d480b = AndroidTreeCompact.resolveCoordPx(150, \"dp\", 2340, 480, \"y2\");\n"
            "        check(validateDragDistancePx(0, d480a, 0, d480b, 300L) == null, \"dp@480 150px drag allowed\");\n"
            "        int d160a = AndroidTreeCompact.resolveCoordPx(100, \"dp\", 2340, 160, \"y1\");\n"
            "        int d160b = AndroidTreeCompact.resolveCoordPx(150, \"dp\", 2340, 160, \"y2\");\n"
            "        check(validateDragDistancePx(0, d160a, 0, d160b, 300L) != null, \"dp@160 50px drag rejected\");\n"
            "        // Issue #64: execProcessResult timeout + bounded stdout/stderr cap\n"
            "        long tHang0 = System.nanoTime();\n"
            "        ProcResult hung = execProcessResult(Arrays.asList(\"sh\", \"-c\", \"echo hi; sleep 10\"), 250L);\n"
            "        long hangMs = (System.nanoTime() - tHang0) / 1_000_000L;\n"
            "        check(hung.timedOut && hung.exitCode == -1 && hangMs < 2500L, \"hung child must time out promptly: \" + hangMs + \"ms\");\n"
            "        ProcResult noisy = execProcessResult(Arrays.asList(\"sh\", \"-c\", \"dd if=/dev/zero bs=1024 count=512 2>&1 | tr '\\\\0' 'A'; dd if=/dev/zero bs=1024 count=512 2>/dev/null | tr '\\\\0' 'B' >&2\"), 5000L);\n"
            "        check(!noisy.timedOut && noisy.exitCode == 0 && noisy.output.length() == MAX_PROCESS_OUTPUT_BYTES, \"noisy stdout+stderr must stay capped at MAX_PROCESS_OUTPUT_BYTES, got \" + noisy.output.length());\n"
            "        AtomicBoolean sawIe = new AtomicBoolean(false);\n"
            "        AtomicBoolean keptFlag = new AtomicBoolean(false);\n"
            "        Thread intWorker = new Thread(() -> {\n"
            "            try {\n"
            "                execProcessResult(Arrays.asList(\"sh\", \"-c\", \"sleep 10\"), 10_000L);\n"
            "            } catch (InterruptedException ie) {\n"
            "                sawIe.set(true);\n"
            "                keptFlag.set(Thread.currentThread().isInterrupted());\n"
            "            } catch (Exception ignored) {\n"
            "            }\n"
            "        });\n"
            "        intWorker.start();\n"
            "        Thread.sleep(150L);\n"
            "        long tInt0 = System.nanoTime();\n"
            "        intWorker.interrupt();\n"
            "        intWorker.join(2500L);\n"
            "        long intMs = (System.nanoTime() - tInt0) / 1_000_000L;\n"
            "        check(!intWorker.isAlive() && sawIe.get() && keptFlag.get() && intMs < 2000L, \"interrupted execProcessResult must rethrow with flag preserved promptly: \" + intMs + \"ms\");\n"
            "        System.out.println(\"EXTRACTED_HELPERS_OK\");\n"
            "    }\n"
            "}\n"
        )
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            src_dir = td_p / "src/org/automatest/chaoscontrol"
            cls_dir = td_p / "cls"
            src_dir.mkdir(parents=True)
            cls_dir.mkdir(parents=True)
            hf = src_dir / "ExtractedPolicyHarness.java"
            hf.write_text(harness, encoding="utf-8")
            cls_dir = compile_cached_java(
                [
                    JAVA_DIR / "AndroidTreeCompact.java",
                    JAVA_DIR / "SwipeValidator.java",
                    hf,
                ],
                extra_args=("-encoding", "UTF-8"),
            )
            self.assertTrue((cls_dir / "org/automatest/chaoscontrol/ExtractedPolicyHarness.class").is_file())
            r = subprocess.run(
                ["java", "-cp", str(cls_dir), "org.automatest.chaoscontrol.ExtractedPolicyHarness"],
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(r.returncode, 0, f"java harness failed:\n{r.stderr}\n{r.stdout}")
            self.assertIn("EXTRACTED_HELPERS_OK", r.stdout)


if __name__ == "__main__":
    unittest.main()
