#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Real JDK 17 exhaustive behavioral tests for Issue #366:
- ConnectionSnapshot state machine across ALL 8 States
- Mathematical proof: OFFLINE + Disconnect is IMPOSSIBLE
- Honest empty state: "No computer connected yet" iff CONNECTED && remotePeers.isEmpty()
- Peer deduplication by trimmed lowercased deviceId, newest lastSeenMs, live/non-cached tie-break
- Self-device exclusion from remotePeers() and legacy state mapping
"""

from __future__ import annotations

from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

_ROOT = Path(__file__).resolve().parents[1]
JAVA_DIR = _ROOT / "android-app" / "src" / "main" / "java" / "org" / "automatest" / "chaoscontrol"

_HARNESS_JAVA = r"""
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import org.automatest.chaoscontrol.ConnectionSnapshot;
import org.automatest.chaoscontrol.ConnectionSnapshot.PeerView;
import org.automatest.chaoscontrol.ConnectionSnapshot.State;

public class TestConnectionSnapshotHarness {
    private static void check(boolean cond, String msg) {
        if (!cond) {
            throw new AssertionError("FAIL: " + msg);
        }
    }

    private static void checkEq(Object expected, Object actual, String msg) {
        if (expected == null ? actual != null : !expected.equals(actual)) {
            throw new AssertionError("FAIL: " + msg + " expected=<" + expected + "> actual=<" + actual + ">");
        }
    }

    private static PeerView peer(
            String id,
            String nick,
            boolean online,
            boolean disconnectedByUser,
            long lastSeenMs,
            boolean cachedOnly,
            boolean isSelf
    ) {
        return new PeerView(id, nick, "linux", "slot-1", "relay", online, disconnectedByUser, lastSeenMs, cachedOnly, isSelf);
    }

    private static void testLegacyMapping() {
        checkEq(State.CONNECTED, ConnectionSnapshot.fromLegacyRelayState("CONNECTED", false, false), "CONNECTED");
        checkEq(State.CONNECTED, ConnectionSnapshot.fromLegacyRelayState("  connected ", true, true), "connected trim");
        checkEq(State.CONNECTING, ConnectionSnapshot.fromLegacyRelayState("CONNECTING", false, false), "CONNECTING");
        checkEq(State.NO_NETWORK, ConnectionSnapshot.fromLegacyRelayState("CONNECTING", true, false), "CONNECTING offline");
        checkEq(State.BACKOFF, ConnectionSnapshot.fromLegacyRelayState("RECONNECTING", false, true), "RECONNECTING");
        checkEq(State.NO_NETWORK, ConnectionSnapshot.fromLegacyRelayState("RECONNECTING", true, true), "RECONNECTING offline");
        checkEq(State.BACKOFF, ConnectionSnapshot.fromLegacyRelayState("BACKOFF", false, false), "BACKOFF");
        checkEq(State.NO_NETWORK, ConnectionSnapshot.fromLegacyRelayState("NO_NETWORK", false, false), "NO_NETWORK");
        checkEq(State.FETCHING_ROUTE, ConnectionSnapshot.fromLegacyRelayState("FETCHING_ROUTE", false, false), "FETCHING_ROUTE");
        checkEq(State.AUTHENTICATING, ConnectionSnapshot.fromLegacyRelayState("AUTHENTICATING", false, false), "AUTHENTICATING");
        checkEq(State.STOPPING, ConnectionSnapshot.fromLegacyRelayState("STOPPING", false, false), "STOPPING");
        checkEq(State.STOPPED, ConnectionSnapshot.fromLegacyRelayState("DISCONNECTED", false, false), "DISCONNECTED");
        checkEq(State.STOPPED, ConnectionSnapshot.fromLegacyRelayState("STOPPED", false, false), "STOPPED");
        checkEq(State.STOPPED, ConnectionSnapshot.fromLegacyRelayState("CONFIG NEEDED", false, false), "CONFIG NEEDED");
        checkEq(State.STOPPED, ConnectionSnapshot.fromLegacyRelayState("CONFIG_NEEDED", false, false), "CONFIG_NEEDED");
        checkEq(State.NO_NETWORK, ConnectionSnapshot.fromLegacyRelayState(null, true, false), "null offline");
        checkEq(State.BACKOFF, ConnectionSnapshot.fromLegacyRelayState(null, false, true), "null retry");
        checkEq(State.STOPPED, ConnectionSnapshot.fromLegacyRelayState(null, false, false), "null stopped");
    }

    private static void testExhaustiveStateTable() {
        PeerView self = peer("dev-mob-1", "phone", true, false, 1000L, false, true);
        PeerView liveDesk = peer("dev-desk-1", "workstation", true, false, 2000L, false, false);
        PeerView offDesk = peer("dev-desk-2", "laptop", false, false, 1500L, false, false);
        PeerView userDiscDesk = peer("dev-desk-3", "mini", true, true, 1800L, false, false);

        for (State st : State.values()) {
            ConnectionSnapshot empty = new ConnectionSnapshot(st, 12, Collections.singletonList(self));
            ConnectionSnapshot withPeers = new ConnectionSnapshot(
                    st, 12, Arrays.asList(self, liveDesk, offDesk, userDiscDesk)
            );

            // Global invariant: OFFLINE + Disconnect is IMPOSSIBLE
            for (ConnectionSnapshot snap : Arrays.asList(empty, withPeers)) {
                String pill = snap.selfCardPillLabel();
                String action = snap.selfCardActionLabel();
                check(!("OFFLINE".equals(pill) && "Disconnect".equals(action)),
                        "FORBIDDEN OFFLINE+Disconnect in state=" + st);
                check("Disconnect".equals(action) == (st == State.CONNECTED),
                        "Disconnect must be shown iff CONNECTED (state=" + st + ")");
                check("ONLINE".equals(pill) == (st == State.CONNECTED),
                        "self ONLINE iff CONNECTED (state=" + st + ")");
                check(snap.shouldRunBackgroundDevicesPoll() == (st == State.CONNECTED),
                        "background poll iff CONNECTED (state=" + st + ")");
                check(snap.showRetryNowButton() == (st == State.BACKOFF || st == State.NO_NETWORK),
                        "Retry Now iff BACKOFF or NO_NETWORK (state=" + st + ")");
            }

            // Honest empty state invariant
            check(empty.shouldShowNoComputerConnectedYet() == (st == State.CONNECTED),
                    "empty state 'No computer connected yet' iff CONNECTED && empty (state=" + st + ")");
            check(!withPeers.shouldShowNoComputerConnectedYet(),
                    "must NOT show empty state when remotePeers non-empty (state=" + st + ")");

            // Remote peer pill invariant: never fake ONLINE while not CONNECTED
            if (st == State.CONNECTED) {
                checkEq("ONLINE", withPeers.peerPillLabel(liveDesk), "CONNECTED liveDesk");
                checkEq("OFFLINE", withPeers.peerPillLabel(offDesk), "CONNECTED offDesk");
                checkEq("OFFLINE", withPeers.peerPillLabel(userDiscDesk), "CONNECTED userDiscDesk");
                checkEq("No computer connected yet", empty.emptyRemoteStateTitle(), "CONNECTED empty title");
                checkEq("Run ./chaos-control enroll-desktop --nickname desktop",
                        empty.emptyRemoteStateSubtitle(), "CONNECTED empty subtitle");
                checkEq("CONNECTED", empty.card2PillLabel(), "card2 CONNECTED");
                checkEq("Stop Agent Relay", empty.card2PrimaryActionLabel(), "card2 action CONNECTED");
                checkEq("ONLINE", empty.selfCardPillLabel(), "self CONNECTED");
                checkEq("Disconnect", empty.selfCardActionLabel(), "self action CONNECTED");
            } else if (st == State.FETCHING_ROUTE || st == State.CONNECTING || st == State.AUTHENTICATING) {
                checkEq("SYNCING", withPeers.peerPillLabel(liveDesk), st + " peer syncing");
                checkEq("CONNECTING", empty.selfCardPillLabel(), st + " self pill");
                checkEq("Cancel", empty.selfCardActionLabel(), st + " self action");
                checkEq("Cancel", empty.card2PrimaryActionLabel(), st + " card2 action");
                checkEq("Syncing paired devices\u2026", empty.emptyRemoteStateTitle(), st + " title");
                checkEq("Waiting for relay connection", empty.emptyRemoteStateSubtitle(), st + " subtitle");
            } else if (st == State.BACKOFF) {
                checkEq("UNREACHABLE", withPeers.peerPillLabel(liveDesk), "BACKOFF peer unreachable");
                checkEq("RETRYING IN 12s", empty.card2PillLabel(), "BACKOFF card2 pill");
                checkEq("Stop", empty.card2PrimaryActionLabel(), "BACKOFF card2 action");
                checkEq("RETRYING", empty.selfCardPillLabel(), "BACKOFF self pill");
                checkEq("Stop", empty.selfCardActionLabel(), "BACKOFF self action");
                checkEq("Relay unreachable", empty.emptyRemoteStateTitle(), "BACKOFF title");
                checkEq("Retrying in 12s - cached peers shown as unreachable",
                        empty.emptyRemoteStateSubtitle(), "BACKOFF subtitle");
                check(!empty.emptyRemoteStateSubtitle().contains("\u2014"), "BACKOFF subtitle must not contain em-dash");
            } else if (st == State.NO_NETWORK) {
                checkEq("UNREACHABLE", withPeers.peerPillLabel(liveDesk), "NO_NETWORK peer unreachable");
                checkEq("NO NETWORK", empty.card2PillLabel(), "NO_NETWORK card2 pill");
                checkEq("Stop", empty.card2PrimaryActionLabel(), "NO_NETWORK card2 action");
                checkEq("NO NETWORK", empty.selfCardPillLabel(), "NO_NETWORK self pill");
                checkEq("Stop", empty.selfCardActionLabel(), "NO_NETWORK self action");
                checkEq("No validated network", empty.emptyRemoteStateTitle(), "NO_NETWORK title");
            } else if (st == State.STOPPING) {
                checkEq("UNREACHABLE", withPeers.peerPillLabel(liveDesk), "STOPPING peer unreachable");
                checkEq("STOPPING", empty.card2PillLabel(), "STOPPING card2 pill");
                checkEq("Stopping...", empty.card2PrimaryActionLabel(), "STOPPING card2 action");
                checkEq("STOPPING", empty.selfCardPillLabel(), "STOPPING self pill");
                checkEq("Stopping...", empty.selfCardActionLabel(), "STOPPING self action");
                check(!empty.isPrimaryActionEnabled(), "STOPPING primary action disabled");
                check(!empty.isSelfActionEnabled(), "STOPPING self action disabled");
                checkEq("Relay stopped", empty.emptyRemoteStateTitle(), "STOPPING title");
            } else if (st == State.STOPPED) {
                checkEq("UNREACHABLE", withPeers.peerPillLabel(liveDesk), "STOPPED peer unreachable");
                checkEq("STOPPED", empty.card2PillLabel(), "STOPPED card2 pill");
                checkEq("Start Agent Relay", empty.card2PrimaryActionLabel(), "STOPPED card2 action");
                checkEq("OFFLINE", empty.selfCardPillLabel(), "STOPPED self pill");
                checkEq("Reconnect", empty.selfCardActionLabel(), "STOPPED self action");
                checkEq("Relay stopped", empty.emptyRemoteStateTitle(), "STOPPED title");
            }
            if (st != State.STOPPING) {
                check(empty.isPrimaryActionEnabled(), "primary action enabled in state=" + st);
                check(empty.isSelfActionEnabled(), "self action enabled in state=" + st);
            }
            check(!empty.emptyRemoteStateTitle().contains("\u2014"), "title must not contain em-dash in " + st);
            check(!empty.emptyRemoteStateSubtitle().contains("\u2014"), "subtitle must not contain em-dash in " + st);
        }
    }

    private static void testPeerDeduplication() {
        List<PeerView> raw = Arrays.asList(
                null,
                peer("   ", "blank-id", true, false, 9999L, false, false),
                peer("DEV-Desk-1 ", "old-cached", false, false, 1000L, true, false),
                peer("dev-desk-1", "newer-offline", false, false, 2000L, true, false),
                peer("  dev-desk-1", "newer-live-same-ts", true, false, 2000L, false, false),
                peer("DEV-DESK-1", "stale-after-live", true, false, 1500L, false, false),
                peer("dev-mob-1", "phone-cached", false, false, 500L, true, true),
                peer("DEV-MOB-1", "phone-live", true, false, 500L, false, true),
                peer("dev-desk-2", "tie-offline", false, false, 3000L, false, false),
                peer("dev-desk-2", "tie-online", true, false, 3000L, false, false)
        );
        List<PeerView> dedup = ConnectionSnapshot.deduplicatePeers(raw);
        checkEq(3, dedup.size(), "expected 3 unique peers");
        checkEq("newer-live-same-ts", dedup.get(0).nickname, "desk-1 picked live non-cached on newest ts");
        checkEq("phone-live", dedup.get(1).nickname, "mob-1 picked non-cached on tie");
        checkEq("tie-online", dedup.get(2).nickname, "desk-2 picked live online on tie");

        ConnectionSnapshot snap = new ConnectionSnapshot(State.CONNECTED, raw);
        checkEq(2, snap.remotePeers().size(), "self excluded from remotePeers");
        check(snap.selfPeer() != null && "phone-live".equals(snap.selfPeer().nickname), "selfPeer extracted");
        check(!snap.shouldShowNoComputerConnectedYet(), "2 remote peers -> not empty");

        // BACKOFF with retryInSeconds == 0 emits RETRYING / "Retrying shortly" instead of "0s"
        ConnectionSnapshot backoffZero = new ConnectionSnapshot(State.BACKOFF, 0, null);
        checkEq("RETRYING", backoffZero.card2PillLabel(), "backoff 0s pill must not show 0s");
        checkEq("Retrying shortly - cached peers shown as unreachable",
                backoffZero.emptyRemoteStateSubtitle(), "backoff 0s subtitle must not show 0s");

        // Negative retryInSeconds clamped to 0, null state -> STOPPED
        ConnectionSnapshot clamped = new ConnectionSnapshot(null, -5, null);
        checkEq(State.STOPPED, clamped.state, "null state -> STOPPED");
        checkEq(0, clamped.retryInSeconds, "negative retry clamped to 0");
        checkEq(0, clamped.remotePeers().size(), "null peers -> empty");
    }

    public static void main(String[] args) {
        testLegacyMapping();
        testExhaustiveStateTable();
        testPeerDeduplication();
        System.out.println("ALL_CONNECTION_SNAPSHOT_TESTS_OK");
    }
}
"""


class TestConnectionSnapshotStateMachine366(unittest.TestCase):
    def test_pure_jdk17_connection_snapshot_suite(self) -> None:
        javac = shutil.which("javac")
        java = shutil.which("java")
        if not javac or not java:
            self.fail("javac/java must be available on PATH")

        src = JAVA_DIR / "ConnectionSnapshot.java"
        self.assertTrue(src.is_file(), f"Missing Java source: {src}")

        with tempfile.TemporaryDirectory(prefix="cc-conn-snap-366-") as td:
            tmp = Path(td)
            out_dir = tmp / "classes"
            out_dir.mkdir()
            harness = tmp / "TestConnectionSnapshotHarness.java"
            harness.write_text(_HARNESS_JAVA, encoding="utf-8")

            compile_cmd = [
                javac,
                "--release",
                "17",
                "-encoding",
                "UTF-8",
                "-Xlint:-options",
                "-d",
                str(out_dir),
                str(src),
                str(harness),
            ]
            cproc = subprocess.run(
                compile_cmd,
                capture_output=True,
                text=True,
                check=False,
                timeout=60,
            )
            self.assertEqual(
                cproc.returncode,
                0,
                f"javac failed:\nstdout:\n{cproc.stdout}\nstderr:\n{cproc.stderr}",
            )

            run_cmd = [java, "-cp", str(out_dir), "TestConnectionSnapshotHarness"]
            rproc = subprocess.run(
                run_cmd,
                capture_output=True,
                text=True,
                check=False,
                timeout=30,
            )
            self.assertEqual(
                rproc.returncode,
                0,
                f"java harness failed:\nstdout:\n{rproc.stdout}\nstderr:\n{rproc.stderr}",
            )
            self.assertIn("ALL_CONNECTION_SNAPSHOT_TESTS_OK", rproc.stdout)

    def test_chaos_config_store_allow_main_and_cached_peers_persistence(self) -> None:
        import importlib.util

        javac = shutil.which("javac")
        java = shutil.which("java")
        if not javac or not java:
            self.fail("javac/java must be available on PATH")

        stubs_spec = importlib.util.spec_from_file_location(
            "check_android_stubs_366",
            _ROOT / "scripts" / "ci" / "check_android_stubs_compile.py",
        )
        assert stubs_spec and stubs_spec.loader
        stubs_mod = importlib.util.module_from_spec(stubs_spec)
        stubs_spec.loader.exec_module(stubs_mod)

        harness_src = r"""
package org.automatest.chaoscontrol;

import android.content.Context;
import android.content.SharedPreferences;
import java.util.HashMap;
import java.util.Map;

public final class TestConfigPersist366 {
    static final class MemPrefs implements SharedPreferences {
        final Map<String, Object> map = new HashMap<>();
        int commitCount = 0;

        @Override public String getString(String k, String d) {
            return map.containsKey(k) ? String.valueOf(map.get(k)) : d;
        }
        @Override public boolean getBoolean(String k, boolean d) {
            return map.containsKey(k) ? (Boolean) map.get(k) : d;
        }
        @Override public Editor edit() {
            return new Editor() {
                final Map<String, Object> staged = new HashMap<>();
                @Override public Editor putString(String k, String v) { staged.put(k, v); return this; }
                @Override public Editor putBoolean(String k, boolean v) { staged.put(k, v); return this; }
                @Override public void apply() { map.putAll(staged); }
                public boolean commit() { commitCount++; map.putAll(staged); return true; }
            };
        }
    }

    static final class MemCtx extends Context {
        final MemPrefs prefs = new MemPrefs();
        @Override public SharedPreferences getSharedPreferences(String name, int mode) { return prefs; }
    }

    private static void check(boolean cond, String msg) {
        if (!cond) throw new AssertionError("FAIL: " + msg);
    }

    public static void main(String[] args) {
        MemCtx ctx = new MemCtx();
        ChaosConfigStore.resetInstanceForTest();
        ChaosConfigStore store = ChaosConfigStore.get(ctx);
        check(!store.allowMainDisplay(), "default allowMainDisplay is false");
        check("".equals(store.cachedPeersJson()), "default cachedPeersJson is empty");

        // Durable allowMainDisplay persistence across resetInstanceForTest
        store.setAllowMainDisplay(true);
        check(ctx.prefs.commitCount >= 1, "setAllowMainDisplay must commit durably");
        ChaosConfigStore.resetInstanceForTest();
        store = ChaosConfigStore.get(ctx);
        check(store.allowMainDisplay(), "allowMainDisplay=true persisted");

        store.setAllowMainDisplay(false);
        ChaosConfigStore.resetInstanceForTest();
        store = ChaosConfigStore.get(ctx);
        check(!store.allowMainDisplay(), "allowMainDisplay=false persisted");

        // cachedPeersJson persists <= 32KB and ignores oversized payloads
        String sample = "[{\"device_id\":\"workstation\",\"nickname\":\"workstation\"}]";
        store.setCachedPeersJson("  " + sample + "  ");
        ChaosConfigStore.resetInstanceForTest();
        store = ChaosConfigStore.get(ctx);
        check(sample.equals(store.cachedPeersJson()), "cachedPeersJson trimmed and persisted");

        StringBuilder huge = new StringBuilder(ChaosConfigStore.MAX_CACHED_PEERS_JSON_BYTES + 128);
        for (int i = 0; i < ChaosConfigStore.MAX_CACHED_PEERS_JSON_BYTES + 64; i++) {
            huge.append('x');
        }
        int commitsBefore = ctx.prefs.commitCount;
        store.setCachedPeersJson(huge.toString());
        check(ctx.prefs.commitCount == commitsBefore, "oversized cachedPeersJson must not write");
        check(sample.equals(store.cachedPeersJson()), "existing valid cache preserved");

        store.setCachedPeersJson(null);
        check("".equals(store.cachedPeersJson()), "null clears cachedPeersJson");
        System.out.println("CONFIG_PERSIST_366_OK");
    }
}
"""
        with tempfile.TemporaryDirectory(prefix="cc-cfg-366-") as td:
            tmp = Path(td)
            stubs_dir = tmp / "stubs"
            out_dir = tmp / "classes"
            out_dir.mkdir()
            stub_paths: list[Path] = []
            for rel, content in stubs_mod.STUB_FILES.items():
                fp = stubs_dir / rel
                fp.parent.mkdir(parents=True, exist_ok=True)
                fp.write_text(content, encoding="utf-8")
                stub_paths.append(fp)
            harness = tmp / "TestConfigPersist366.java"
            harness.write_text(harness_src, encoding="utf-8")
            sources = [
                JAVA_DIR / "ChaosConfigStore.java",
                JAVA_DIR / "SealedConfig.java",
                JAVA_DIR / "SealedPairingDefaults.java",
                harness,
            ]
            cproc = subprocess.run(
                [
                    javac,
                    "--release",
                    "17",
                    "-encoding",
                    "UTF-8",
                    "-Xlint:-options",
                    "-d",
                    str(out_dir),
                    *(str(p) for p in stub_paths),
                    *(str(p) for p in sources),
                ],
                capture_output=True,
                text=True,
                check=False,
                timeout=60,
            )
            self.assertEqual(
                cproc.returncode,
                0,
                f"javac failed:\nstdout:\n{cproc.stdout}\nstderr:\n{cproc.stderr}",
            )
            rproc = subprocess.run(
                [java, "-cp", str(out_dir), "org.automatest.chaoscontrol.TestConfigPersist366"],
                capture_output=True,
                text=True,
                check=False,
                timeout=30,
            )
            self.assertEqual(
                rproc.returncode,
                0,
                f"java harness failed:\nstdout:\n{rproc.stdout}\nstderr:\n{rproc.stderr}",
            )
            self.assertIn("CONFIG_PERSIST_366_OK", rproc.stdout)

    def test_main_and_mirror_issue_366_wiring(self) -> None:
        conn_src = (JAVA_DIR / "ConnectionSnapshot.java").read_text(encoding="utf-8")
        self.assertNotIn("\u2014", conn_src)
        self.assertNotIn("\\u2014", conn_src)

        ma = (JAVA_DIR / "MainActivity.java").read_text(encoding="utf-8")
        mirror = (JAVA_DIR / "LiveScreenMirrorActivity.java").read_text(encoding="utf-8")
        for token in (
            "allowMainSwitch.setOnCheckedChangeListener(",
            "updatingAllowMainUi",
            "ChaosConfigStore.get(this).setAllowMainDisplay(isChecked);",
            "AuditLogBuffer.Category.SECURITY",
            "private final ExecutorService userActionExec = Executors.newSingleThreadExecutor();",
            "private final AtomicBoolean devicesPollInFlight = new AtomicBoolean(false);",
            "if (!currentConnectionSnapshot().shouldRunBackgroundDevicesPoll())",
            "if (!devicesPollInFlight.compareAndSet(false, true))",
            "userActionExec.shutdownNow();",
            "restoreCachedPeersOnStartup(cfg);",
            "persistCachedPeersJson(mergedPeers, cfg);",
            "snap.selfCardPillLabel()",
            "snap.selfCardActionLabel()",
            "snap.isSelfActionEnabled()",
            "connSnap.isPrimaryActionEnabled()",
            "snap.emptyRemoteStateTitle()",
            "snap.emptyRemoteStateSubtitle()",
            "snap.peerPillLabel(pv)",
            "connSnap.card2PillLabel()",
            "connSnap.card2PrimaryActionLabel()",
            "desktopBox.setVisibility(View.GONE);",
            "private FrameLayout rootContainer;",
            "private View bottomNavScrim;",
            "WindowInsets.Type.mandatorySystemGestures()",
            "WindowInsets.Type.ime()",
            "addOnAttachStateChangeListener(",
            "v.requestApplyInsets();",
            "GradientDrawable.Orientation.TOP_BOTTOM",
            "withAlpha(pageBg, 0x00), withAlpha(pageBg, 0xEB)",
            "titleLp.setMarginEnd(dp(12));",
            '"UID 2000 Shizuku service active"',
            "selfTestInFlight.compareAndSet(false, true)",
            "protected void onSaveInstanceState(Bundle outState)",
            "STATE_ADVANCED_EXPANDED",
        ):
            self.assertIn(token, ma)

        for token in (
            "WindowInsets.Type.mandatorySystemGestures()",
            "WindowInsets.Type.ime()",
            "addOnAttachStateChangeListener(",
            "v.requestApplyInsets();",
        ):
            self.assertIn(token, mirror)


if __name__ == "__main__":
    unittest.main()
