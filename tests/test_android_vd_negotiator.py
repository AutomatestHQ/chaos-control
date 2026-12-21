#!/usr/bin/env python3
"""#150 Android 14-16 VirtualDisplay ladder, client-EOF watchdog, 256 KiB Binder framing (JVM harness)."""
from __future__ import annotations

import json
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

from tests._jdk_cache import compile_cached_java  # noqa: E402

PKG = REPO_ROOT / "android-app" / "src" / "main" / "java" / "org" / "automatest" / "chaoscontrol"
SOURCES = [PKG / "VirtualDisplayFlagNegotiator.java", PKG / "VirtualDisplayWatchdog.java", PKG / "ShizukuBinderTransport.java"]

HARNESS = r"""
import org.automatest.chaoscontrol.*;
import java.util.*;

public class VdHarness {
    static final int TRUSTED = VirtualDisplayFlagNegotiator.FLAG_TRUSTED;
    public static void main(String[] a) throws Exception {
        StringBuilder o = new StringBuilder("{");
        // 1. Android 15/16: trusted rungs throw ADD_TRUSTED_DISPLAY -> untrusted rung wins, no crash.
        final List<Integer> tried = new ArrayList<>();
        VirtualDisplayFlagNegotiator.Result<String> r = VirtualDisplayFlagNegotiator.negotiate(35, f -> {
            tried.add(f);
            if ((f & TRUSTED) != 0) throw new SecurityException("Requires ADD_TRUSTED_DISPLAY permission");
            return "vd";
        });
        o.append("\"rungs35\":").append(VirtualDisplayFlagNegotiator.ladder(35).length)
         .append(",\"tried\":").append(tried.size())
         .append(",\"trusted\":").append(r.trusted)
         .append(",\"fallback0\":\"").append(r.fallbacks.get(0)).append("\"");
        // API 31 has no trusted rung.
        o.append(",\"rungs31\":").append(VirtualDisplayFlagNegotiator.ladder(31).length)
         .append(",\"rung31_trusted\":").append((VirtualDisplayFlagNegotiator.ladder(31)[0] & TRUSTED) != 0);
        // All rungs refused -> structured exception (no Display 0 takeover).
        String code = "";
        try {
            VirtualDisplayFlagNegotiator.negotiate(36, f -> { throw new SecurityException("denied"); });
        } catch (VirtualDisplayFlagNegotiator.NegotiationException e) { code = e.code; }
        o.append(",\"all_refused\":\"").append(code).append("\"");
        // FLAG_SECURE black frame classification.
        int[] black = new int[64 * 64];
        Arrays.fill(black, 0xFF000000);
        int[] ui = black.clone();
        ui[64 * 32 + 32] = 0xFFFFFFFF;
        for (int i = 0; i < ui.length; i += 7) ui[i] = 0xFF336699;
        o.append(",\"black\":\"").append(VirtualDisplayFlagNegotiator.classifyFrame(black, 64, 64)).append("\"")
         .append(",\"ui\":\"").append(VirtualDisplayFlagNegotiator.classifyFrame(ui, 64, 64)).append("\"");
        o.append(",\"keepalive36\":").append(VirtualDisplayFlagNegotiator.needsIdleKeepalive(36, false));

        // 2. Watchdog: simulated client EOF releases every display exactly once, IME restored first.
        final Set<Integer> live = new HashSet<>();
        final List<String> order = new ArrayList<>();
        final Map<Integer, String> displays = new HashMap<>();
        displays.put(7, "chaos-vd-bg"); displays.put(8, "chaos-vd-bg2");
        VirtualDisplayWatchdog w = new VirtualDisplayWatchdog(pid -> live.contains(pid),
            () -> order.add("ime"), () -> { order.add("release"); displays.clear(); });
        live.add(4242);
        w.noteClient(4242);
        boolean t1 = w.tick(true);
        live.remove(4242);          // SIGKILL: socket/pipe EOF
        boolean t2 = w.tick(true);
        boolean t3 = w.tick(true);  // idempotent
        o.append(",\"tick_alive\":").append(t1).append(",\"tick_dead\":").append(t2).append(",\"tick_again\":").append(t3)
         .append(",\"leaked\":").append(displays.size()).append(",\"order\":\"").append(String.join(">", order)).append("\"")
         .append(",\"reaps\":").append(w.reapCount());
        List<VirtualDisplayWatchdog.DisplayInfo> all = Arrays.asList(
            new VirtualDisplayWatchdog.DisplayInfo(0, "Built-in Screen"),
            new VirtualDisplayWatchdog.DisplayInfo(5, "chaos-vd-old"),
            new VirtualDisplayWatchdog.DisplayInfo(9, "chaos-vd-bg"));
        o.append(",\"orphans\":").append(VirtualDisplayWatchdog.orphanSweep(all, new HashSet<>(Arrays.asList(9))));

        // 3. 4 MiB UI tree across 16 x 256 KiB frames, shuffled, lossless.
        byte[] payload = new byte[4 * 1024 * 1024];
        new Random(7).nextBytes(payload);
        List<byte[]> frames = ShizukuBinderTransport.frame(payload, 99);
        int maxFrame = 0;
        for (byte[] f : frames) maxFrame = Math.max(maxFrame, f.length);
        List<byte[]> shuffled = new ArrayList<>(frames);
        Collections.shuffle(shuffled, new Random(3));
        ShizukuBinderTransport.Reassembler re = new ShizukuBinderTransport.Reassembler(99);
        byte[] out = null;
        for (byte[] f : shuffled) { byte[] x = re.accept(f); if (x != null) out = x; }
        o.append(",\"frames\":").append(frames.size()).append(",\"max_frame\":").append(maxFrame)
         .append(",\"lossless\":").append(Arrays.equals(payload, out));
        String dup = "";
        try { ShizukuBinderTransport.Reassembler d = new ShizukuBinderTransport.Reassembler(99); d.accept(frames.get(0)); d.accept(frames.get(0)); }
        catch (IllegalArgumentException e) { dup = "rejected"; }
        String tamper = "";
        try {
            ShizukuBinderTransport.Reassembler d = new ShizukuBinderTransport.Reassembler(99);
            List<byte[]> fs = ShizukuBinderTransport.frame(new byte[1000], 99);
            fs.get(0)[ShizukuBinderTransport.HEADER_BYTES + 5] ^= 1;
            d.accept(fs.get(0));
        } catch (IllegalArgumentException e) { tamper = "rejected"; }
        o.append(",\"dup\":\"").append(dup).append("\",\"tamper\":\"").append(tamper).append("\"");
        ShizukuBinderTransport.RebindState rb = new ShizukuBinderTransport.RebindState();
        long d0 = rb.onBinderDied(), d1 = rb.onBinderDied();
        for (int i = 0; i < 10; i++) rb.onBinderDied();
        long dmax = rb.onBinderDied();
        rb.onBound();
        o.append(",\"backoff\":[").append(d0).append(",").append(d1).append(",").append(dmax).append("]")
         .append(",\"after_bound\":").append(rb.attempts())
         .append(",\"selinux\":\"").append(ShizukuBinderTransport.classifyError(new SecurityException("avc: denied { call } scontext=u:r:shell:s0"))).append("\"")
         .append(",\"ttl\":\"").append(ShizukuBinderTransport.classifyError(new RuntimeException("android.os.TransactionTooLargeException: data parcel size 1100000"))).append("\"");
        o.append("}");
        System.out.println(o);
    }
}
"""


class AndroidVdNegotiatorTests(unittest.TestCase):
    def test_sources_are_pure_java(self) -> None:
        for src in SOURCES:
            text = src.read_text(encoding="utf-8")
            for imp in re.findall(r"^\s*import\s+([^;]+);", text, flags=re.MULTILINE):
                self.assertTrue(imp.startswith("java."), f"{src.name} imports {imp}")

    def test_service_wires_ladder_watchdog_and_chunking(self) -> None:
        svc = (PKG / "ChaosBgUserService.java").read_text(encoding="utf-8")
        self.assertIn("VirtualDisplayFlagNegotiator.negotiate(Build.VERSION.SDK_INT", svc)
        self.assertNotIn("flags(true));\n            } catch (SecurityException se)", svc)
        self.assertIn("clientWatchdog.noteClient(req.optInt(\"client_pid\", -1));", svc)
        self.assertIn("return maybeChunk(out.toString());", svc)
        self.assertIn("restoreImePolicy(displayId);\n            vd.release();", svc)
        self.assertIn("VirtualDisplayFlagNegotiator.classifyFrame(sample, 32, 32)", svc)
        mgr = (PKG / "ShizukuBridgeManager.java").read_text(encoding="utf-8")
        self.assertIn("reassembleChunked(svc, svc.executeJson(forwarded.toString()))", mgr)
        self.assertIn('forwarded.put("client_pid", android.os.Process.myPid());', mgr)

    @unittest.skipUnless(shutil.which("javac") and shutil.which("java"), "JDK 17 required")
    def test_jvm_harness(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            out_dir = Path(td) / "classes"
            out_dir.mkdir()
            harness = Path(td) / "VdHarness.java"
            harness.write_text(HARNESS, encoding="utf-8")
            compile_cached_java([*SOURCES, harness], out_dir=out_dir, extra_args=("-encoding", "UTF-8"))
            run = subprocess.run(["java", "-cp", str(out_dir), "VdHarness"], capture_output=True, text=True,
                                 check=False, timeout=120)
        self.assertEqual(run.returncode, 0, run.stderr)
        res = json.loads(run.stdout.strip())
        self.assertEqual(res["rungs35"], 4)
        self.assertEqual(res["tried"], 4)
        self.assertFalse(res["trusted"])
        self.assertEqual(res["fallback0"], "rung0:TRUSTED_DISPLAY_DENIED")
        self.assertEqual(res["rungs31"], 1)
        self.assertFalse(res["rung31_trusted"])
        self.assertEqual(res["all_refused"], "NO_VIRTUAL_DISPLAY")
        self.assertEqual(res["black"], "SECURE_SURFACE_PROTECTED")
        self.assertEqual(res["ui"], "OK")
        self.assertTrue(res["keepalive36"])
        self.assertEqual([res["tick_alive"], res["tick_dead"], res["tick_again"]], [False, True, False])
        self.assertEqual(res["leaked"], 0)
        self.assertEqual(res["order"], "ime>release")
        self.assertEqual(res["reaps"], 1)
        self.assertEqual(res["orphans"], [5])
        self.assertEqual(res["frames"], 16)
        self.assertLessEqual(res["max_frame"], 256 * 1024 + 20)
        self.assertTrue(res["lossless"])
        self.assertEqual(res["dup"], "rejected")
        self.assertEqual(res["tamper"], "rejected")
        self.assertEqual(res["backoff"], [250, 500, 4000])
        self.assertEqual(res["after_bound"], 0)
        self.assertEqual(res["selinux"], "SELINUX_DENIED")
        self.assertEqual(res["ttl"], "TRANSACTION_TOO_LARGE")


if __name__ == "__main__":
    unittest.main()
