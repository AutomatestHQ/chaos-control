#!/usr/bin/env python3
"""#81 HUD capture self-exclusion."""

from __future__ import annotations

import importlib.util
import json
import shutil
import subprocess
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))


def _load(name: str, rel: str):
    spec = importlib.util.spec_from_file_location(name, REPO_ROOT / rel)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


capture_driver = _load("capture_driver", "desktop-agent/capture_driver.py")
guide_hud = _load("guide_hud", "desktop-agent/guide_hud.py")


class HudCaptureExclusionTests(unittest.TestCase):
    def test_zero_hud_pixel_leaks_and_fail_closed_incomplete_ids(self) -> None:
        driver = capture_driver.CaptureDriver(
            backend="x11-mit-shm",
            hud_window_ids=["hud-border", "hud-pill"],
            matched_hud_ids=["hud-border", "hud-pill"],
            frame_provider=lambda: b"clean-frame",
            hud_pixels=b"HUDPIXEL",
        )
        ok = driver.capture()
        self.assertTrue(ok["ok"])
        self.assertEqual(ok["hud_exclusion_pixel_leak_count"], 0)
        self.assertTrue(ok["hud_exclusion_verified"])

        unverified = capture_driver.CaptureDriver(frame_provider=lambda: b"clean-frame").capture()
        self.assertTrue(unverified["ok"])
        self.assertFalse(unverified["hud_exclusion_verified"])
        self.assertIsNone(unverified["hud_exclusion_pixel_leak_count"])

        leaky = capture_driver.CaptureDriver(
            hud_window_ids=["hud-border"],
            matched_hud_ids=["hud-border"],
            frame_provider=lambda: b"xxHUDPIXELyy",
            hud_pixels=b"HUDPIXEL",
        )
        leaked = leaky.capture()
        self.assertFalse(leaked["ok"])
        self.assertEqual(leaked["error_code"], "HUD_PIXEL_LEAK")

        incomplete = capture_driver.CaptureDriver(
            hud_window_ids=["hud-border", "hud-pill"],
            matched_hud_ids=["hud-border"],
            frame_provider=lambda: b"clean",
        )
        closed = incomplete.capture()
        self.assertEqual(closed["error_code"], "HUD_EXCLUSION_INCOMPLETE")

    def test_guide_hud_generation_and_epoch_single_source(self) -> None:
        from security.chaos_crypto import GenerationEpochGuard

        hud = guide_hud.GuideHudController(enable_tk=False)
        self.assertIsInstance(hud.epoch_guard, GenerationEpochGuard)
        self.assertGreaterEqual(hud.hud_generation, 1)
        self.assertTrue(hud.hud_window_ids)
        hud.hide_around_capture()
        self.assertTrue(hud.hidden_for_capture)
        hud.restore_after_capture()
        self.assertFalse(hud.hidden_for_capture)
        hud_src = (REPO_ROOT / "desktop-agent/guide_hud.py").read_text(encoding="utf-8")
        self.assertIn("root.withdraw()", hud_src)
        self.assertIn("root.deiconify()", hud_src)
        overlay = (REPO_ROOT / "android-app/src/main/java/org/automatest/chaoscontrol/ChaosGuideOverlayManager.java").read_text(encoding="utf-8")
        self.assertIn("hideAroundObserve", overlay)
        self.assertIn("restoreAfterObserve", overlay)
        self.assertIn("removeViewImmediate", overlay)
        self.assertIn("detachOverlayWindowsOnMain", overlay)
        self.assertIn("Thread.sleep(160L)", overlay)
        a11y = (REPO_ROOT / "android-app/src/main/java/org/automatest/chaoscontrol/ChaosAccessibilityService.java").read_text(encoding="utf-8")
        self.assertIn('case "ui.observe_state":', a11y)
        bridge = (REPO_ROOT / "android-app/src/main/java/org/automatest/chaoscontrol/ShizukuBridgeManager.java").read_text(encoding="utf-8")
        hide_at = bridge.find("hideAroundObserve()")
        restore_at = bridge.find("restoreAfterObserve()")
        observe_at = bridge.find("ui.observe_state")
        self.assertGreater(hide_at, 0)
        self.assertGreater(restore_at, hide_at)
        self.assertGreater(observe_at, 0)
        self.assertIn("hudObserve", bridge)
        self.assertIn("finally", bridge[hide_at:])

    def test_live_capture_reads_display_and_fails_closed_without_one(self) -> None:
        import hashlib
        import os
        from unittest import mock

        synthetic = hashlib.sha256(b"synthetic-frame").hexdigest()
        if os.environ.get("DISPLAY"):
            live = capture_driver.CaptureDriver().capture()
            self.assertTrue(live["ok"], live)
            self.assertFalse(live["synthetic"])
            self.assertGreater(live["frame_bytes"], 0)
            self.assertNotEqual(live["frame_sha256"], synthetic)
        with mock.patch.dict(os.environ, {"DISPLAY": "", "WAYLAND_DISPLAY": ""}, clear=False):
            closed = capture_driver.CaptureDriver(backend="x11-mit-shm").capture()
        self.assertFalse(closed["ok"])
        self.assertEqual(closed["error_code"], "CAPTURE_UNAVAILABLE")

        for backend in ("win32-dib", "screencapturekit", "wayland-pipewire"):
            mocked = capture_driver.CaptureDriver(
                backend=backend,
                hud_window_ids=["hud-border"],
                matched_hud_ids=["hud-border"],
                frame_provider=lambda: b"os-mock-frame",
                hud_pixels=b"HUDPIXEL",
            ).capture()
            self.assertTrue(mocked["ok"], mocked)
            self.assertEqual(mocked["backend"], backend)
            self.assertEqual(mocked["hud_exclusion_pixel_leak_count"], 0)

        closed_win = capture_driver.CaptureDriver(backend="win32-dib").capture()
        self.assertFalse(closed_win["ok"])
        self.assertEqual(closed_win["error_code"], "CAPTURE_UNAVAILABLE")
        closed_mac = capture_driver.CaptureDriver(backend="screencapturekit").capture()
        self.assertFalse(closed_mac["ok"])
        closed_wl = capture_driver.CaptureDriver(backend="wayland-pipewire").capture()
        self.assertFalse(closed_wl["ok"])

    def test_win32_affinity_and_cross_os_fail_closed_seams(self) -> None:
        import ctypes

        class FakeUser32:
            def __init__(self) -> None:
                self.affinity: dict[int, int] = {}

            def SetWindowDisplayAffinity(self, hwnd: int, value: int) -> int:
                self.affinity[int(hwnd)] = int(value)
                return 1

            def GetWindowDisplayAffinity(self, hwnd: int, affinity_ptr: object) -> int:
                ctypes.cast(affinity_ptr, ctypes.POINTER(ctypes.c_uint)).contents.value = self.affinity.get(int(hwnd), 0)
                return 1

        fake = FakeUser32()
        self.assertTrue(capture_driver.apply_win32_hud_exclusion([11, 22], fake))
        self.assertEqual(fake.affinity[11], 0x00000011)
        self.assertEqual(fake.affinity[22], 0x00000011)
        resolved = capture_driver.resolve_win32_hud_hwnds(
            ["hud-border", "hud-pill"],
            enumerator=lambda: [(11, "ChaosControl Active"), (22, "hud-pill overlay"), (33, "Other")],
        )
        self.assertEqual(resolved, [11, 22])

        class BrokenUser32(FakeUser32):
            def SetWindowDisplayAffinity(self, hwnd: int, value: int) -> int:
                return 0

        self.assertFalse(capture_driver.apply_win32_hud_exclusion([11], BrokenUser32()))

        grabbed = capture_driver.capture_screencapturekit(
            hud_window_ids=["hud-border"],
            matched_hud_ids=["hud-border"],
            grabber=lambda: b"mac-frame",
        )
        self.assertEqual(grabbed, b"mac-frame")
        with self.assertRaises(RuntimeError) as mac_closed:
            capture_driver.capture_screencapturekit(
                hud_window_ids=["hud-border"],
                matched_hud_ids=[],
                grabber=lambda: b"mac-frame",
            )
        self.assertIn("HUD_EXCLUSION_INCOMPLETE", str(mac_closed.exception))
        with self.assertRaises(RuntimeError):
            capture_driver.capture_wayland_pipewire(
                hud_window_ids=["hud-border"],
                matched_hud_ids=["hud-border"],
            )

    @unittest.skipUnless(shutil.which("xvfb-run"), "xvfb-run required")
    def test_xvfb_harness_captures_a_real_frame(self) -> None:
        script = (
            "import json,sys;"
            "sys.path.insert(0, 'desktop-agent');"
            "from capture_driver import CaptureDriver;"
            "print(json.dumps(CaptureDriver().capture()))"
        )
        proc = subprocess.run(
            ["xvfb-run", "-a", sys.executable, "-c", script],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            timeout=20,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        report = json.loads(proc.stdout)
        self.assertTrue(report["ok"], report)
        self.assertFalse(report["synthetic"])
        self.assertGreater(report["frame_bytes"], 0)

    @unittest.skipUnless(shutil.which("xvfb-run"), "xvfb-run required")
    def test_xvfb_live_hud_pixels_are_excluded_from_root_grab(self) -> None:
        script = r'''
import ctypes, ctypes.util, hashlib, json, os, sys, time
sys.path.insert(0, "desktop-agent")
import capture_driver
from capture_driver import CaptureDriver, capture_x11_mit_shm, discover_x11_hud_ids

x11 = ctypes.cdll.LoadLibrary(ctypes.util.find_library("X11"))
x11.XOpenDisplay.restype = ctypes.c_void_p
x11.XOpenDisplay.argtypes = [ctypes.c_char_p]
x11.XDefaultScreen.restype = ctypes.c_int
x11.XDefaultScreen.argtypes = [ctypes.c_void_p]
x11.XRootWindow.restype = ctypes.c_ulong
x11.XRootWindow.argtypes = [ctypes.c_void_p, ctypes.c_int]
x11.XCreateSimpleWindow.restype = ctypes.c_ulong
x11.XCreateSimpleWindow.argtypes = [
    ctypes.c_void_p, ctypes.c_ulong, ctypes.c_int, ctypes.c_int,
    ctypes.c_uint, ctypes.c_uint, ctypes.c_uint, ctypes.c_ulong, ctypes.c_ulong,
]
x11.XStoreName.argtypes = [ctypes.c_void_p, ctypes.c_ulong, ctypes.c_char_p]
x11.XMapRaised.argtypes = [ctypes.c_void_p, ctypes.c_ulong]
x11.XSync.argtypes = [ctypes.c_void_p, ctypes.c_int]
x11.XCloseDisplay.argtypes = [ctypes.c_void_p]
display = x11.XOpenDisplay(None)
screen = x11.XDefaultScreen(display)
root = x11.XRootWindow(display, screen)
win = x11.XCreateSimpleWindow(display, root, 0, 0, 64, 64, 0, 0, 0xFF00FF)
x11.XStoreName(display, win, b"ChaosControl HUD")
x11.XMapRaised(display, win)
x11.XSync(display, 0)
time.sleep(0.05)
ids = discover_x11_hud_ids()
raw = capture_x11_mit_shm()
raw_hits = raw.count(b"\xff\x00\xff") + raw.count(b"\xff\x00\xff\x00")
frames = []
orig = capture_driver.capture_x11_mit_shm
def _wrap():
    frame = orig()
    frames.append(frame)
    return frame
capture_driver.capture_x11_mit_shm = _wrap
report = CaptureDriver().capture()
driver_frame = frames[-1] if frames else b""
driver_hits = driver_frame.count(b"\xff\x00\xff") + driver_frame.count(b"\xff\x00\xff\x00")
print(json.dumps({
    "ids": ids,
    "raw_hits": raw_hits,
    "driver_hits": driver_hits,
    "driver": report,
    "driver_sha": hashlib.sha256(driver_frame).hexdigest(),
    "remapped_ids": discover_x11_hud_ids(),
}))
'''
        proc = subprocess.run(
            ["xvfb-run", "-a", sys.executable, "-c", script],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            timeout=20,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
        payload = json.loads(proc.stdout)
        self.assertTrue(payload["ids"], payload)
        self.assertGreater(payload["raw_hits"], 0, payload)
        self.assertEqual(payload["driver_hits"], 0, payload)
        self.assertTrue(payload["driver"]["ok"], payload)
        self.assertTrue(payload["driver"]["hud_exclusion_verified"], payload)
        self.assertEqual(payload["driver"]["frame_sha256"], payload["driver_sha"], payload)
        self.assertTrue(payload["remapped_ids"], payload)
        overlay = (REPO_ROOT / "desktop-agent/guide_hud.py").read_text(encoding="utf-8")
        self.assertIn('root.title("ChaosControl HUD")', overlay)
        self.assertIn("root.withdraw()", overlay)
        driver_src = (REPO_ROOT / "desktop-agent/capture_driver.py").read_text(encoding="utf-8")
        self.assertIn("unmap_x11_hud_windows", driver_src)
        self.assertIn("map_x11_hud_windows", driver_src)
        self.assertIn("if not x11.XUnmapWindow(display, win):", driver_src)
        self.assertIn("if int(attrs.map_state) == _IS_VIEWABLE:", driver_src)
        self.assertNotIn("_HUD_ID_CACHE", driver_src)
        self.assertIn("wait_x11_hud_rects_changed", driver_src)

    def test_compositor_lag_waits_until_hud_rect_changes(self) -> None:
        before = bytes([0xFF, 0x00, 0xFF, 0x00] * 4)
        after = bytes([0x10, 0x20, 0x30, 0x00] * 4)
        frames = [before, before, after]

        def grab() -> bytes:
            return frames.pop(0) if frames else after

        self.assertEqual(
            capture_driver.wait_x11_hud_rects_changed(
                [(0, 0, 2, 2)],
                before,
                timeout_s=0.2,
                grab=grab,
                screen_size=(2, 2),
            ),
            after,
        )

    def test_compositor_lag_fails_closed_when_hud_rect_never_changes(self) -> None:
        stuck = bytes([0xFF, 0x00, 0xFF, 0x00] * 4)
        self.assertIsNone(
            capture_driver.wait_x11_hud_rects_changed(
                [(0, 0, 2, 2)],
                stuck,
                timeout_s=0.05,
                grab=lambda: stuck,
                screen_size=(2, 2),
            )
        )

    def test_capture_returns_settled_frame_not_a_later_regressed_grab(self) -> None:
        from unittest import mock

        before = bytes([0xFF, 0x00, 0xFF, 0x00] * 4)
        cleared = bytes([0x10, 0x20, 0x30, 0x00] * 4)
        grabs = [before, cleared, before]

        def grab() -> bytes:
            return grabs.pop(0) if grabs else before

        with mock.patch.dict("os.environ", {"DISPLAY": ":99"}, clear=False), mock.patch.object(
            capture_driver.platform, "system", return_value="Linux"
        ), mock.patch.object(capture_driver, "discover_x11_hud_ids", return_value=["11"]), mock.patch.object(
            capture_driver, "capture_x11_mit_shm", side_effect=grab
        ), mock.patch.object(
            capture_driver, "x11_hud_root_rects", return_value=[(0, 0, 2, 2)]
        ), mock.patch.object(
            capture_driver, "unmap_x11_hud_windows", return_value=["11"]
        ), mock.patch.object(
            capture_driver, "map_x11_hud_windows"
        ), mock.patch.object(
            capture_driver, "_x11_screen_size", return_value=(2, 2)
        ):
            report = capture_driver.CaptureDriver(backend="x11-mit-shm").capture()
        self.assertTrue(report["ok"], report)
        self.assertEqual(report["frame_sha256"], __import__("hashlib").sha256(cleared).hexdigest())
        self.assertEqual(grabs, [before])

    @unittest.skipUnless(shutil.which("xvfb-run"), "xvfb-run required")
    def test_xvfb_hud_mapped_after_empty_discover_cannot_return_verified_leak(self) -> None:
        script = r'''
import ctypes, ctypes.util, json, sys, time
sys.path.insert(0, "desktop-agent")
import capture_driver
from capture_driver import CaptureDriver, discover_x11_hud_ids

x11 = ctypes.cdll.LoadLibrary(ctypes.util.find_library("X11"))
x11.XOpenDisplay.restype = ctypes.c_void_p
x11.XOpenDisplay.argtypes = [ctypes.c_char_p]
x11.XDefaultScreen.restype = ctypes.c_int
x11.XDefaultScreen.argtypes = [ctypes.c_void_p]
x11.XRootWindow.restype = ctypes.c_ulong
x11.XRootWindow.argtypes = [ctypes.c_void_p, ctypes.c_int]
x11.XCreateSimpleWindow.restype = ctypes.c_ulong
x11.XCreateSimpleWindow.argtypes = [
    ctypes.c_void_p, ctypes.c_ulong, ctypes.c_int, ctypes.c_int,
    ctypes.c_uint, ctypes.c_uint, ctypes.c_uint, ctypes.c_ulong, ctypes.c_ulong,
]
x11.XStoreName.argtypes = [ctypes.c_void_p, ctypes.c_ulong, ctypes.c_char_p]
x11.XMapRaised.argtypes = [ctypes.c_void_p, ctypes.c_ulong]
x11.XSync.argtypes = [ctypes.c_void_p, ctypes.c_int]
x11.XCloseDisplay.argtypes = [ctypes.c_void_p]
empty_ids = discover_x11_hud_ids()
display = None
for _ in range(20):
    display = x11.XOpenDisplay(None)
    if display:
        break
    time.sleep(0.05)
if not display:
    sys.stderr.write("XOpenDisplay failed\n")
    sys.exit(1)
screen = x11.XDefaultScreen(display)
root = x11.XRootWindow(display, screen)
win = x11.XCreateSimpleWindow(display, root, 0, 0, 64, 64, 0, 0, 0xFF00FF)
x11.XStoreName(display, win, b"ChaosControl HUD")
x11.XMapRaised(display, win)
x11.XSync(display, 0)
frames = []
orig = capture_driver.capture_x11_mit_shm
def _wrap():
    frame = orig()
    frames.append(frame)
    return frame
capture_driver.capture_x11_mit_shm = _wrap
reports = []
leaks = []
for _ in range(8):
    frames.clear()
    report = CaptureDriver().capture()
    driver_frame = frames[-1] if frames else b""
    hits = driver_frame.count(b"\xff\x00\xff") + driver_frame.count(b"\xff\x00\xff\x00")
    reports.append(report)
    leaks.append(hits)
print(json.dumps({
    "empty_ids": empty_ids,
    "mapped_ids": discover_x11_hud_ids(),
    "reports": reports,
    "leaks": leaks,
}))
'''
        proc = None
        for _attempt in range(2):
            proc = subprocess.run(
                ["xvfb-run", "-a", sys.executable, "-c", script],
                cwd=str(REPO_ROOT),
                capture_output=True,
                text=True,
                timeout=30,
            )
            # A dead display or an MIT-SHM SIGSEGV under parallel CI gets one retry.
            if proc.returncode != 139 and "XOpenDisplay failed" not in (proc.stderr or ""):
                break
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
        payload = json.loads(proc.stdout)
        self.assertEqual(payload["empty_ids"], [], payload)
        self.assertTrue(payload["mapped_ids"], payload)
        self.assertEqual(len(payload["reports"]), 8, payload)
        for report, hits in zip(payload["reports"], payload["leaks"]):
            leaked_verified = bool(report.get("ok")) and bool(report.get("hud_exclusion_verified")) and hits > 0
            self.assertFalse(leaked_verified, payload)
            if report.get("ok"):
                self.assertEqual(hits, 0, payload)
                self.assertTrue(report.get("hud_exclusion_verified"), payload)

    def test_zero_copy_truthfulness_and_region_bounds(self) -> None:
        buf = bytearray(b"abcd" * 8)
        mv_ok = capture_driver.CaptureDriver(
            hud_window_ids=["hud-border"],
            matched_hud_ids=["hud-border"],
            frame_provider=lambda: memoryview(buf),
        ).capture()
        self.assertTrue(mv_ok["ok"])
        self.assertTrue(mv_ok["zero_copy"])

        mv_copy = capture_driver.CaptureDriver(
            hud_window_ids=["hud-border"],
            matched_hud_ids=["hud-border"],
            frame_provider=lambda: memoryview(buf),
            hud_pixels=b"ZZZZ",
        ).capture()
        self.assertTrue(mv_copy["ok"])
        self.assertFalse(mv_copy["zero_copy"])

        bytes_rep = capture_driver.CaptureDriver(
            frame_provider=lambda: b"clean-bytes",
        ).capture()
        self.assertTrue(bytes_rep["ok"])
        self.assertFalse(bytes_rep["zero_copy"])

        with self.assertRaises(RuntimeError):
            capture_driver._normalize_region((10, 0, 20, 10), 25, 25)
        with self.assertRaises(RuntimeError):
            capture_driver._normalize_region((-1, 0, 10, 10), 25, 25)
        with self.assertRaises(RuntimeError):
            capture_driver._normalize_region((0, 0, 0, 10), 25, 25)

    @unittest.skipUnless(shutil.which("xvfb-run"), "xvfb-run required")
    def test_xvfb_region_shm_capture_and_zero_copy(self) -> None:
        script = (
            "import json,sys; sys.path.insert(0, 'desktop-agent');"
            "from capture_driver import CaptureDriver;"
            "r=CaptureDriver(region=(0,0,320,240)).capture();"
            "m=CaptureDriver(region=(0,0,320,240), hud_rects=[(8,8,32,32)], hud_pixels=b'\\xff\\x00\\xff\\x00').capture();"
            "oob=CaptureDriver(region=(1900,0,100,100)).capture();"
            "print(json.dumps({'r':r,'m':m,'oob':oob}))"
        )
        proc = subprocess.run(
            ["xvfb-run", "-a", "-s", "-screen 0 1920x1080x24", sys.executable, "-c", script],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            timeout=20,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
        data = json.loads(proc.stdout)
        self.assertTrue(data["r"]["ok"], data)
        self.assertTrue(data["r"]["zero_copy"], data)
        self.assertEqual(data["r"]["frame_bytes"], 320 * 240 * 4, data)
        self.assertTrue(data["m"]["ok"], data)
        self.assertTrue(data["m"]["zero_copy"], data)
        self.assertTrue(data["m"]["hud_exclusion_verified"], data)
        self.assertEqual(data["m"]["hud_exclusion_pixel_leak_count"], 0, data)
        self.assertEqual(data["m"]["frame_bytes"], 320 * 240 * 4, data)
        self.assertFalse(data["oob"]["ok"], data)
        self.assertEqual(data["oob"]["error_code"], "CAPTURE_UNAVAILABLE", data)

    @unittest.skipUnless(shutil.which("xvfb-run"), "xvfb-run required")
    def test_xvfb_hud_renamed_after_map_and_region_with_hud(self) -> None:
        script = r'''
import ctypes, ctypes.util, json, sys, time
sys.path.insert(0, "desktop-agent")
import capture_driver
from capture_driver import CaptureDriver, capture_x11_mit_shm, discover_x11_hud_ids

x11 = ctypes.cdll.LoadLibrary(ctypes.util.find_library("X11"))
x11.XOpenDisplay.restype = ctypes.c_void_p
x11.XOpenDisplay.argtypes = [ctypes.c_char_p]
x11.XDefaultScreen.restype = ctypes.c_int
x11.XDefaultScreen.argtypes = [ctypes.c_void_p]
x11.XRootWindow.restype = ctypes.c_ulong
x11.XRootWindow.argtypes = [ctypes.c_void_p, ctypes.c_int]
x11.XCreateSimpleWindow.restype = ctypes.c_ulong
x11.XCreateSimpleWindow.argtypes = [
    ctypes.c_void_p, ctypes.c_ulong, ctypes.c_int, ctypes.c_int,
    ctypes.c_uint, ctypes.c_uint, ctypes.c_uint, ctypes.c_ulong, ctypes.c_ulong,
]
x11.XStoreName.argtypes = [ctypes.c_void_p, ctypes.c_ulong, ctypes.c_char_p]
x11.XMapRaised.argtypes = [ctypes.c_void_p, ctypes.c_ulong]
x11.XSync.argtypes = [ctypes.c_void_p, ctypes.c_int]
dpy = x11.XOpenDisplay(None)
root = x11.XRootWindow(dpy, x11.XDefaultScreen(dpy))
win = x11.XCreateSimpleWindow(dpy, root, 0, 0, 64, 64, 0, 0, 0xFF00FF)
x11.XStoreName(dpy, win, b"Generic Title")
x11.XMapRaised(dpy, win)
x11.XSync(dpy, 0)
pre_ids = discover_x11_hud_ids()
x11.XStoreName(dpy, win, b"ChaosControl HUD")
x11.XSync(dpy, 0)
post_ids = discover_x11_hud_ids()
raw_hits = capture_x11_mit_shm(region=(0, 0, 128, 128)).count(b"\xff\x00\xff")
frames = []
orig_crop = capture_driver._crop_frame_region
def _wrap_crop(*args):
    out = orig_crop(*args)
    frames.append(out)
    return out
capture_driver._crop_frame_region = _wrap_crop
reg_hud = CaptureDriver(region=(0, 0, 128, 128)).capture()
reg_hits = frames[-1].count(b"\xff\x00\xff") if frames else -1
oob_hud = CaptureDriver(region=(1900, 0, 100, 100)).capture()
print(json.dumps({"pre_ids": pre_ids, "post_ids": post_ids, "raw_hits": raw_hits, "reg_hits": reg_hits, "reg_hud": reg_hud, "oob_hud": oob_hud}))
'''
        proc = subprocess.run(
            ["xvfb-run", "-a", "-s", "-screen 0 1920x1080x24", sys.executable, "-c", script],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            timeout=20,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
        data = json.loads(proc.stdout)
        self.assertEqual(data["pre_ids"], [], data)
        self.assertTrue(data["post_ids"], data)
        self.assertGreater(data["raw_hits"], 0, data)
        self.assertEqual(data["reg_hits"], 0, data)
        self.assertTrue(data["reg_hud"]["ok"], data)
        self.assertTrue(data["reg_hud"]["hud_exclusion_verified"], data)
        self.assertEqual(data["reg_hud"]["frame_bytes"], 128 * 128 * 4, data)
        self.assertFalse(data["reg_hud"]["zero_copy"], data)
        self.assertFalse(data["oob_hud"]["ok"], data)
        self.assertEqual(data["oob_hud"]["error_code"], "CAPTURE_UNAVAILABLE", data)

    def test_win32_dib_section_64bit_signatures_and_reuse(self) -> None:
        import ctypes

        class _Sig:
            def __init__(self, fn):
                self._fn = fn
                self.argtypes = None
                self.restype = None

            def __call__(self, *args):
                return self._fn(*args)

        buf = (ctypes.c_ubyte * 16)(*range(16))
        calls = {"create_dib": 0, "blt": 0, "flush": 0, "delete_obj": 0, "delete_dc": 0}

        class FakeUser32:
            def __init__(self) -> None:
                self.affinity: dict[int, int] = {}
                self.GetDesktopWindow = _Sig(lambda: 0x100000001)
                self.GetWindowDC = _Sig(lambda _h: 0x200000002)
                self.ReleaseDC = _Sig(lambda _h, _dc: 1)
                self.GetSystemMetrics = _Sig(lambda _i: 2)
                self.EnumWindows = _Sig(lambda _cb, _lp: 1)
                self.GetWindowTextLengthW = _Sig(lambda _h: 0)
                self.GetWindowTextW = _Sig(lambda _h, _b, _n: 0)
                self.SetWindowDisplayAffinity = _Sig(self._set_aff)
                self.GetWindowDisplayAffinity = _Sig(self._get_aff)

            def _set_aff(self, hwnd: int, val: int) -> int:
                self.affinity[int(hwnd)] = int(val)
                return 1

            def _get_aff(self, hwnd: int, ptr: object) -> int:
                ctypes.cast(ptr, ctypes.POINTER(ctypes.c_uint)).contents.value = self.affinity.get(int(hwnd), 0)
                return 1

        class FakeGdi32:
            def __init__(self) -> None:
                self.CreateCompatibleDC = _Sig(lambda _hdc: 0x300000003)
                self.CreateDIBSection = _Sig(self._create_dib)
                self.SelectObject = _Sig(lambda _dc, _obj: 0x400000004)
                self.BitBlt = _Sig(self._blt)
                self.GdiFlush = _Sig(self._flush)
                self.DeleteObject = _Sig(self._del_obj)
                self.DeleteDC = _Sig(self._del_dc)

            def _create_dib(self, _hdc, _bmi, _usage, bits_out, _sec, _off):
                calls["create_dib"] += 1
                ctypes.cast(bits_out, ctypes.POINTER(ctypes.c_void_p)).contents.value = ctypes.addressof(buf)
                return 0x500000005

            def _blt(self, *_args):
                calls["blt"] += 1
                return 1

            def _flush(self):
                calls["flush"] += 1
                return 1

            def _del_obj(self, _obj):
                calls["delete_obj"] += 1
                return 1

            def _del_dc(self, _dc):
                calls["delete_dc"] += 1
                return 1

        u32 = FakeUser32()
        g32 = FakeGdi32()
        try:
            f1 = capture_driver.capture_win32_dib([0x600000006], user32=u32, gdi32=g32)
            f2 = capture_driver.capture_win32_dib([0x600000006], user32=u32, gdi32=g32)
        finally:
            capture_driver._close_win32_dib_session()
        self.assertEqual(f1, bytes(range(16)))
        self.assertEqual(f2, bytes(range(16)))
        self.assertEqual(calls["create_dib"], 1)
        self.assertEqual(calls["blt"], 2)
        self.assertEqual(calls["flush"], 2)
        self.assertEqual(calls["delete_obj"], 1)
        self.assertEqual(calls["delete_dc"], 1)
        self.assertEqual(u32.GetDesktopWindow.restype, ctypes.c_void_p)
        self.assertEqual(g32.CreateDIBSection.restype, ctypes.c_void_p)
        self.assertEqual(g32.BitBlt.argtypes[0], ctypes.c_void_p)

    def test_sck_wrapper_and_wayland_ppm_helpers(self) -> None:
        import subprocess
        from pathlib import Path

        with self.assertRaises(RuntimeError) as non_num:
            capture_driver.capture_screencapturekit(
                hud_window_ids=["hud-symbolic"],
                matched_hud_ids=["hud-symbolic"],
                runner=lambda *a, **k: subprocess.CompletedProcess(a[0], 0, '{"ok":true}', ""),
            )
        self.assertIn("HUD_EXCLUSION_INCOMPLETE", str(non_num.exception))

        def _tcc_denied(cmd, **_kw):
            return subprocess.CompletedProcess(
                cmd,
                2,
                json.dumps({
                    "ok": False,
                    "error_code": "HUD_EXCLUSION_INCOMPLETE",
                    "domain": "com.apple.ScreenCaptureKit.SCStreamErrorDomain",
                    "code": -3801,
                    "message": "TCC denied",
                }),
                "",
            )

        with self.assertRaises(RuntimeError) as tcc_exc:
            capture_driver.capture_screencapturekit(
                hud_window_ids=["42"],
                matched_hud_ids=["42"],
                runner=_tcc_denied,
            )
        self.assertIn("HUD_EXCLUSION_INCOMPLETE", str(tcc_exc.exception))
        self.assertIn("-3801", str(tcc_exc.exception))

        def _sck_ok(cmd, **_kw):
            out_idx = cmd.index("--output") + 1
            Path(cmd[out_idx]).write_bytes(b"\x01\x02\x03\xff")
            return subprocess.CompletedProcess(cmd, 0, json.dumps({"ok": True, "bytes": 4}), "")

        self.assertEqual(
            capture_driver.capture_screencapturekit(hud_window_ids=["42"], matched_hud_ids=["42"], runner=_sck_ok),
            b"\x01\x02\x03\xff",
        )

        # PPM P6 parser + sway tree HUD discovery
        ppm = b"P6\n# comment\n2 1\n255\n\xff\x00\xff\x00\x00\x00"
        self.assertEqual(capture_driver._parse_ppm_p6(ppm), b"\xff\x00\xff\x00\x00\x00")
        with self.assertRaises(RuntimeError):
            capture_driver._parse_ppm_p6(b"P3\n1 1\n255\n0 0 0")
        with self.assertRaises(RuntimeError):
            capture_driver._parse_ppm_p6(b"P6\n2 2\n255\nshort")

        tree = {
            "id": 1,
            "type": "root",
            "name": "root",
            "nodes": [
                {"id": 9, "type": "workspace", "name": "ChaosControl", "nodes": []},
                {"id": 2, "type": "con", "name": "Editor", "nodes": []},
                {"id": 3, "type": "con", "name": "ChaosControl HUD", "floating_nodes": []},
            ],
            "floating_nodes": [{"id": 4, "type": "floating_con", "name": "hud-pill", "nodes": []}],
        }
        found: list[str] = []
        capture_driver._walk_sway_tree_huds(tree, found)
        self.assertEqual(found, ["3", "4"])

        # Explicit wayland-pipewire backend must NOT be hijacked onto X11 when DISPLAY is set.
        import os
        from unittest import mock

        with mock.patch.dict(os.environ, {"DISPLAY": ":0", "WAYLAND_DISPLAY": ""}, clear=False):
            hijack_check = capture_driver.CaptureDriver(
                backend="wayland-pipewire",
                hud_window_ids=["hud-missing"],
                matched_hud_ids=[],
            ).capture()
        self.assertFalse(hijack_check["ok"])
        self.assertEqual(hijack_check["error_code"], "HUD_EXCLUSION_INCOMPLETE")

        # swaymsg failure must fail closed rather than returning []
        with mock.patch.dict(os.environ, {"WAYLAND_DISPLAY": "wayland-1"}, clear=False), mock.patch.object(
            capture_driver.subprocess,
            "run",
            return_value=subprocess.CompletedProcess(["swaymsg"], 1, "", "IPC failed"),
        ):
            with self.assertRaises(RuntimeError) as sw_err:
                capture_driver.discover_wayland_hud_ids(swaymsg_bin="swaymsg")
        self.assertIn("HUD_EXCLUSION_INCOMPLETE", str(sw_err.exception))

    def test_in_place_hud_masking_preserves_zero_copy_and_only_mutates_hud_rect(self) -> None:
        from contextlib import contextmanager
        import hashlib
        import os
        from unittest import mock

        # 4x4 BGRA frame: desktop pixels are 0x11223344, HUD rect (1, 1, 2, 2) has 0xFF00FF00.
        desktop_px = b"\x11\x22\x33\x44"
        hud_px = b"\xff\x00\xff\x00"
        width, height = 4, 4

        def _make_frame() -> bytearray:
            buf = bytearray(desktop_px * (width * height))
            for row in (1, 2):
                for col in (1, 2):
                    off = (row * width + col) * 4
                    buf[off : off + 4] = hud_px
            return buf

        # 1. Synthetic mutable memoryview with hud_rects keeps zero_copy=True and mutates ONLY HUD rect pixels.
        buf = _make_frame()
        rep = capture_driver.CaptureDriver(
            hud_window_ids=["hud-border"],
            matched_hud_ids=["hud-border"],
            frame_provider=lambda: memoryview(buf),
            hud_pixels=hud_px,
            hud_rects=[(1, 1, 2, 2)],
            frame_size=(width, height),
        ).capture()
        self.assertTrue(rep["ok"], rep)
        self.assertTrue(rep["zero_copy"], rep)
        self.assertTrue(rep["hud_exclusion_verified"], rep)
        self.assertEqual(rep["hud_exclusion_pixel_leak_count"], 0, rep)
        self.assertEqual(rep["frame_sha256"], hashlib.sha256(buf).hexdigest())
        mask_px = bytes([capture_driver._select_mask_fill_byte(hud_px)]) * 4
        for row in range(height):
            for col in range(width):
                off = (row * width + col) * 4
                expected = mask_px if (1 <= row <= 2 and 1 <= col <= 2) else desktop_px
                self.assertEqual(bytes(buf[off : off + 4]), expected, (row, col))

        # 2. Read-only memoryview fails closed with HUD_EXCLUSION_INCOMPLETE when masking is required.
        ro_buf = _make_frame()
        ro_rep = capture_driver.CaptureDriver(
            hud_window_ids=["hud-border"],
            matched_hud_ids=["hud-border"],
            frame_provider=lambda: memoryview(ro_buf).toreadonly(),
            hud_pixels=hud_px,
            hud_rects=[(1, 1, 2, 2)],
            frame_size=(width, height),
        ).capture()
        self.assertFalse(ro_rep["ok"], ro_rep)
        self.assertEqual(ro_rep["error_code"], "HUD_EXCLUSION_INCOMPLETE", ro_rep)

        # 3. Live X11 SHM path stays zero_copy=True with hud_pixels + hud_rects (and catches leaks outside rect).
        shm_buf = _make_frame()
        writable_flags: list[bool] = []

        @contextmanager
        def _fake_shm_view(region=None, *, writable=False):
            writable_flags.append(bool(writable))
            mv = memoryview(shm_buf) if writable else memoryview(shm_buf).toreadonly()
            try:
                yield mv
            finally:
                mv.release()

        with mock.patch.dict(os.environ, {"DISPLAY": ":99"}, clear=False), mock.patch.object(
            capture_driver.platform, "system", return_value="Linux"
        ), mock.patch.object(capture_driver, "discover_x11_hud_ids", return_value=[]), mock.patch.object(
            capture_driver, "_x11_screen_size", return_value=(width, height)
        ), mock.patch.object(
            capture_driver, "capture_x11_mit_shm_view", side_effect=_fake_shm_view
        ), mock.patch.object(
            capture_driver, "_X11_SHM_SESSION", None
        ):
            live_rep = capture_driver.CaptureDriver(
                backend="x11-mit-shm",
                hud_pixels=hud_px,
                hud_rects=[(1, 1, 2, 2)],
                frame_size=(width, height),
            ).capture()
        self.assertTrue(live_rep["ok"], live_rep)
        self.assertTrue(live_rep["zero_copy"], live_rep)
        self.assertTrue(live_rep["hud_exclusion_verified"], live_rep)
        self.assertEqual(live_rep["hud_exclusion_pixel_leak_count"], 0, live_rep)
        self.assertEqual(writable_flags, [True])
        self.assertEqual(live_rep["frame_sha256"], hashlib.sha256(shm_buf).hexdigest())
        for row in range(height):
            for col in range(width):
                off = (row * width + col) * 4
                expected = mask_px if (1 <= row <= 2 and 1 <= col <= 2) else desktop_px
                self.assertEqual(bytes(shm_buf[off : off + 4]), expected, (row, col))

        # Leak outside HUD rect must still fail closed with HUD_PIXEL_LEAK on the zero-copy SHM path.
        leak_buf = _make_frame()
        leak_buf[0:4] = hud_px

        @contextmanager
        def _fake_leaky_shm_view(region=None, *, writable=False):
            mv = memoryview(leak_buf) if writable else memoryview(leak_buf).toreadonly()
            try:
                yield mv
            finally:
                mv.release()

        with mock.patch.dict(os.environ, {"DISPLAY": ":99"}, clear=False), mock.patch.object(
            capture_driver.platform, "system", return_value="Linux"
        ), mock.patch.object(capture_driver, "discover_x11_hud_ids", return_value=[]), mock.patch.object(
            capture_driver, "_x11_screen_size", return_value=(width, height)
        ), mock.patch.object(
            capture_driver, "capture_x11_mit_shm_view", side_effect=_fake_leaky_shm_view
        ), mock.patch.object(
            capture_driver, "_X11_SHM_SESSION", None
        ):
            leak_rep = capture_driver.CaptureDriver(
                backend="x11-mit-shm",
                hud_pixels=hud_px,
                hud_rects=[(1, 1, 2, 2)],
                frame_size=(width, height),
            ).capture()
        self.assertFalse(leak_rep["ok"], leak_rep)
        self.assertEqual(leak_rep["error_code"], "HUD_PIXEL_LEAK", leak_rep)
        self.assertEqual(leak_rep["hud_exclusion_pixel_leak_count"], 1, leak_rep)

    def test_settled_live_root_hud_rects_and_padded_24bit_and_guards(self) -> None:
        import hashlib
        import os
        from unittest import mock

        # P1-1: live_x11 settled_frame with hud_rects and region=None, frame_size=None resolves root size.
        before = bytes([0xFF, 0x00, 0xFF, 0x00] * 4)
        cleared = bytes([0x10, 0x20, 0x30, 0x40] * 4)
        grabs = [before, cleared]

        def _grab() -> bytes:
            return grabs.pop(0) if grabs else cleared

        with mock.patch.dict(os.environ, {"DISPLAY": ":99"}, clear=False), mock.patch.object(
            capture_driver.platform, "system", return_value="Linux"
        ), mock.patch.object(capture_driver, "discover_x11_hud_ids", return_value=["11"]), mock.patch.object(
            capture_driver, "capture_x11_mit_shm", side_effect=_grab
        ), mock.patch.object(
            capture_driver, "x11_hud_root_rects", return_value=[(0, 0, 2, 2)]
        ), mock.patch.object(
            capture_driver, "unmap_x11_hud_windows", return_value=["11"]
        ), mock.patch.object(
            capture_driver, "map_x11_hud_windows"
        ), mock.patch.object(
            capture_driver, "_x11_screen_size", return_value=(2, 2)
        ):
            settled_rep = capture_driver.CaptureDriver(
                backend="x11-mit-shm",
                hud_rects=[(0, 0, 1, 1)],
            ).capture()
        expected_settled = bytearray(cleared)
        expected_settled[0:4] = b"\x00\x00\x00\x00"
        self.assertTrue(settled_rep["ok"], settled_rep)
        self.assertTrue(settled_rep["hud_exclusion_verified"], settled_rep)
        self.assertEqual(settled_rep["frame_sha256"], hashlib.sha256(expected_settled).hexdigest())

        # P1-2: Padded 24-bit frames: (3x2, bpp=3, stride=12) and (5x2, bpp=3, stride=16).
        # Case A: width=3, height=2, bpp=3, stride=12 (3 bytes row padding per row).
        row_3x2 = bytearray(b"\xaa\xbb\xcc" * 3 + b"\xee\xee\xee")
        buf_3x2 = bytearray(row_3x2 * 2)
        mv_3x2 = memoryview(buf_3x2)
        try:
            masked_a = capture_driver.mask_hud_rects_in_place(
                mv_3x2, [(1, 0, 1, 2)], 3, 2, bytes_per_line=12, bytes_per_pixel=3
            )
        finally:
            mv_3x2.release()
        self.assertEqual(masked_a, 6)
        for r in range(2):
            base = r * 12
            self.assertEqual(bytes(buf_3x2[base : base + 3]), b"\xaa\xbb\xcc")
            self.assertEqual(bytes(buf_3x2[base + 3 : base + 6]), b"\x00\x00\x00")
            self.assertEqual(bytes(buf_3x2[base + 6 : base + 9]), b"\xaa\xbb\xcc")
            self.assertEqual(bytes(buf_3x2[base + 9 : base + 12]), b"\xee\xee\xee")

        # Case B: width=5, height=2, bpp=3, stride=16 (1 byte row padding per row).
        row_5x2 = bytearray(b"\x11\x22\x33" * 5 + b"\xdd")
        buf_5x2 = bytearray(row_5x2 * 2)
        mv_5x2 = memoryview(buf_5x2)
        try:
            # Without explicit bytes_per_pixel, padded stride 16 != 5 * (16 // 5) must fail closed.
            with self.assertRaises(RuntimeError) as pad_err:
                capture_driver.mask_hud_rects_in_place(mv_5x2, [(0, 0, 2, 1)], 5, 2, bytes_per_line=16)
            self.assertIn("HUD_EXCLUSION_INCOMPLETE", str(pad_err.exception))
            masked_b = capture_driver.mask_hud_rects_in_place(
                mv_5x2, [(0, 0, 2, 1)], 5, 2, bytes_per_line=16, bytes_per_pixel=3
            )
        finally:
            mv_5x2.release()
        self.assertEqual(masked_b, 6)
        self.assertEqual(bytes(buf_5x2[0:6]), b"\x00" * 6)
        self.assertEqual(bytes(buf_5x2[6:15]), b"\x11\x22\x33" * 3)
        self.assertEqual(bytes(buf_5x2[15:16]), b"\xdd")
        self.assertEqual(bytes(buf_5x2[16:32]), bytes(row_5x2))

        # Case C: XGetImage fallback passes exact bytes_per_line + bytes_per_pixel for padded 24-bit.
        raw_pad = bytes(row_3x2 * 2)
        with mock.patch.dict(os.environ, {"DISPLAY": ":99"}, clear=False), mock.patch.object(
            capture_driver.platform, "system", return_value="Linux"
        ), mock.patch.object(capture_driver, "discover_x11_hud_ids", return_value=[]), mock.patch.object(
            capture_driver, "_x11_screen_size", return_value=(3, 2)
        ), mock.patch.object(
            capture_driver, "capture_x11_mit_shm_view", side_effect=RuntimeError("SHM unavailable")
        ), mock.patch.object(
            capture_driver, "_capture_x11_root_with_meta", return_value=(raw_pad, 12, 3)
        ):
            fb_rep = capture_driver.CaptureDriver(
                backend="x11-mit-shm",
                hud_rects=[(1, 0, 1, 2)],
            ).capture()
        self.assertTrue(fb_rep["ok"], fb_rep)
        self.assertFalse(fb_rep["zero_copy"], fb_rep)
        self.assertEqual(fb_rep["frame_sha256"], hashlib.sha256(buf_3x2).hexdigest())

        # P2-1: Re-entry guard on capture_x11_mit_shm_view refuses same-thread nested entry cleanly.
        prev_active = capture_driver._X11_SHM_VIEW_ACTIVE
        try:
            capture_driver._X11_SHM_VIEW_ACTIVE = True
            with self.assertRaises(RuntimeError) as reenter_err:
                with capture_driver.capture_x11_mit_shm_view():
                    pass
            self.assertIn("already active", str(reenter_err.exception))
        finally:
            capture_driver._X11_SHM_VIEW_ACTIVE = prev_active

        # P2-2: fill_byte avoids colliding with hud_pixels (e.g., all-zero sentinel) and fails closed if all 256 used.
        zero_hud = b"\x00\x00\x00\x00"
        zbuf = bytearray(b"\x55\x66\x77\x88" * 4)
        zbuf[0:4] = zero_hud
        zrep = capture_driver.CaptureDriver(
            hud_window_ids=["hud-border"],
            matched_hud_ids=["hud-border"],
            frame_provider=lambda: memoryview(zbuf),
            hud_pixels=zero_hud,
            hud_rects=[(0, 0, 1, 1)],
            frame_size=(2, 2),
        ).capture()
        self.assertTrue(zrep["ok"], zrep)
        self.assertTrue(zrep["zero_copy"], zrep)
        self.assertEqual(bytes(zbuf[0:4]), b"\x01\x01\x01\x01")
        with self.assertRaises(RuntimeError) as all256_err:
            capture_driver._select_mask_fill_byte(bytes(range(256)))
        self.assertIn("HUD_EXCLUSION_INCOMPLETE", str(all256_err.exception))

        # P2-3: Non-C-contiguous memoryview fails closed with HUD_EXCLUSION_INCOMPLETE, and bad hud_rects raise ValueError.
        raw_stride = bytearray(64)
        non_contig_rep = capture_driver.CaptureDriver(
            hud_window_ids=["hud-border"],
            matched_hud_ids=["hud-border"],
            frame_provider=lambda: memoryview(raw_stride)[::2],
            hud_rects=[(0, 0, 1, 1)],
            frame_size=(2, 2),
        ).capture()
        self.assertFalse(non_contig_rep["ok"], non_contig_rep)
        self.assertEqual(non_contig_rep["error_code"], "HUD_EXCLUSION_INCOMPLETE", non_contig_rep)
        with self.assertRaises(ValueError):
            capture_driver.CaptureDriver(hud_rects=[(0, 0, 10)])  # type: ignore[list-item]

    @unittest.skipUnless(shutil.which("xvfb-run"), "xvfb-run required")
    def test_xvfb_batched_xcb_discovery_ewmh_omitted_nested_hud_and_fallback(self) -> None:
        """P0-1 regression: reparented depth>=2 HUD omitted from _NET_CLIENT_LIST must still be found & excluded."""
        script = r'''
import ctypes, ctypes.util, json, sys
sys.path.insert(0, "desktop-agent")
import capture_driver
from capture_driver import CaptureDriver, capture_x11_mit_shm, discover_x11_hud_ids

x11 = ctypes.cdll.LoadLibrary(ctypes.util.find_library("X11"))
x11.XOpenDisplay.restype = ctypes.c_void_p
x11.XOpenDisplay.argtypes = [ctypes.c_char_p]
x11.XDefaultScreen.restype = ctypes.c_int
x11.XDefaultScreen.argtypes = [ctypes.c_void_p]
x11.XRootWindow.restype = ctypes.c_ulong
x11.XRootWindow.argtypes = [ctypes.c_void_p, ctypes.c_int]
x11.XCreateSimpleWindow.restype = ctypes.c_ulong
x11.XCreateSimpleWindow.argtypes = [
    ctypes.c_void_p, ctypes.c_ulong, ctypes.c_int, ctypes.c_int,
    ctypes.c_uint, ctypes.c_uint, ctypes.c_uint, ctypes.c_ulong, ctypes.c_ulong,
]
x11.XStoreName.argtypes = [ctypes.c_void_p, ctypes.c_ulong, ctypes.c_char_p]
x11.XMapRaised.argtypes = [ctypes.c_void_p, ctypes.c_ulong]
x11.XInternAtom.restype = ctypes.c_ulong
x11.XInternAtom.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_int]
x11.XChangeProperty.argtypes = [
    ctypes.c_void_p, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong,
    ctypes.c_int, ctypes.c_int, ctypes.c_void_p, ctypes.c_int,
]
x11.XSync.argtypes = [ctypes.c_void_p, ctypes.c_int]

dpy = x11.XOpenDisplay(None)
root = x11.XRootWindow(dpy, x11.XDefaultScreen(dpy))

# Simulate EWMH desktop where _NET_CLIENT_LIST only lists other_app, while a reparented
# depth-2 magenta ChaosControl HUD sits inside frame and is OMITTED from _NET_CLIENT_LIST.
other_app = x11.XCreateSimpleWindow(dpy, root, 220, 0, 64, 64, 0, 0, 0x112233)
x11.XStoreName(dpy, other_app, b"Other App")
frame = x11.XCreateSimpleWindow(dpy, root, 0, 0, 128, 128, 0, 0, 0)
nested_hud = x11.XCreateSimpleWindow(dpy, frame, 0, 0, 64, 64, 0, 0, 0xFF00FF)
direct_hud = x11.XCreateSimpleWindow(dpy, root, 140, 0, 64, 64, 0, 0, 0xFF00FF)
x11.XStoreName(dpy, nested_hud, b"ChaosControl HUD")
x11.XStoreName(dpy, direct_hud, b"hud-pill")
x11.XMapRaised(dpy, other_app)
x11.XMapRaised(dpy, frame)
x11.XMapRaised(dpy, nested_hud)
x11.XMapRaised(dpy, direct_hud)

atom_cl = x11.XInternAtom(dpy, b"_NET_CLIENT_LIST", 0)
arr = (ctypes.c_ulong * 1)(other_app)
x11.XChangeProperty(dpy, root, atom_cl, 33, 32, 0, arr, 1)
x11.XSync(dpy, 0)

raw = capture_x11_mit_shm()
raw_hits_before = raw.count(b"\xff\x00\xff") + raw.count(b"\xff\x00\xff\x00")

xcb_ids = sorted(discover_x11_hud_ids())
conn = capture_driver._get_x11_conn()
used_xcb = conn.get("xcb_conn") is not None

# Capture must unmap & exclude nested_hud + direct_hud with 0 leaked magenta pixels.
frames = []
orig = capture_driver.capture_x11_mit_shm
def _wrap():
    f = orig()
    frames.append(f)
    return f
capture_driver.capture_x11_mit_shm = _wrap
rep = CaptureDriver(hud_pixels=b"\xff\x00\xff\x00").capture()
capture_driver.capture_x11_mit_shm = orig
captured_frame = frames[-1] if frames else b""
captured_hits = captured_frame.count(b"\xff\x00\xff") + captured_frame.count(b"\xff\x00\xff\x00")

# Verify Xlib fallback matches when xcb_conn is absent.
saved_xcb = conn["xcb_conn"]
conn["xcb_conn"] = None
try:
    xlib_ids = sorted(discover_x11_hud_ids())
finally:
    conn["xcb_conn"] = saved_xcb

print(json.dumps({
    "used_xcb": used_xcb,
    "expected": sorted([str(nested_hud), str(direct_hud)]),
    "xcb_ids": xcb_ids,
    "xlib_ids": xlib_ids,
    "raw_hits_before": raw_hits_before,
    "captured_hits": captured_hits,
    "rep": rep,
}))
'''
        proc = subprocess.run(
            ["xvfb-run", "-a", sys.executable, "-c", script],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            timeout=20,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
        data = json.loads(proc.stdout)
        self.assertTrue(data["used_xcb"], data)
        self.assertEqual(data["xcb_ids"], data["expected"], data)
        self.assertEqual(data["xlib_ids"], data["expected"], data)
        self.assertGreater(data["raw_hits_before"], 0, data)
        self.assertEqual(data["captured_hits"], 0, data)
        self.assertTrue(data["rep"]["ok"], data)
        self.assertTrue(data["rep"]["hud_exclusion_verified"], data)
        self.assertEqual(data["rep"]["hud_exclusion_pixel_leak_count"], 0, data)

    def test_xcb_connection_error_malformed_replies_scan_limit_and_init_cleanup(self) -> None:
        """P0-2, P1-1, P2-1 regressions: OOB/NULL XCB replies, >4096 scan limit, Display* cleanup."""
        import ctypes
        import os
        from unittest import mock

        class _FakeXcb:
            def __init__(
                self,
                *,
                tree_replies: dict[int, object] | None = None,
                prop_replies: dict[int, object] | None = None,
                children_ptrs: dict[int, object] | None = None,
                children_lens: dict[int, int] | None = None,
                prop_ptrs: dict[int, object] | None = None,
                prop_lens: dict[int, int] | None = None,
                conn_err: int = 0,
            ) -> None:
                self._tree_replies = tree_replies or {}
                self._prop_replies = prop_replies or {}
                self._children_ptrs = children_ptrs or {}
                self._children_lens = children_lens or {}
                self._prop_ptrs = prop_ptrs or {}
                self._prop_lens = prop_lens or {}
                self._conn_err = conn_err

            def xcb_get_property(self, _c, _d, win, *_a):
                return capture_driver._XcbCookie(int(win))

            def xcb_query_tree(self, _c, win):
                return capture_driver._XcbCookie(int(win))

            def xcb_flush(self, *_a):
                return 0

            def xcb_get_property_reply(self, _c, cookie, _e):
                return self._prop_replies.get(int(cookie.sequence))

            def xcb_get_property_value(self, rep):
                return self._prop_ptrs.get(id(rep))

            def xcb_get_property_value_length(self, rep):
                if id(rep) in self._prop_lens:
                    return self._prop_lens[id(rep)]
                return int(rep.contents.value_len)

            def xcb_query_tree_reply(self, _c, cookie, _e):
                return self._tree_replies.get(int(cookie.sequence))

            def xcb_query_tree_children(self, rep):
                return self._children_ptrs.get(id(rep))

            def xcb_query_tree_children_length(self, rep):
                if id(rep) in self._children_lens:
                    return self._children_lens[id(rep)]
                return int(rep.contents.children_len)

            def xcb_connection_has_error(self, *_a):
                return self._conn_err

            def xcb_disconnect(self, *_a):
                return None

        class _FakeLibc:
            def free(self, *_a):
                return None

        def _make_conn(fake_xcb: _FakeXcb) -> dict[str, object]:
            return {
                "x11": mock.MagicMock(),
                "display": 1,
                "screen": 0,
                "root": 1,
                "display_name": ":99",
                "xcb": fake_xcb,
                "libc": _FakeLibc(),
                "xcb_conn": 12345,
            }

        # Case 1: NULL root xcb_query_tree_reply fails closed.
        with mock.patch.dict(os.environ, {"DISPLAY": ":99"}, clear=False), mock.patch.object(
            capture_driver, "_get_x11_conn", return_value=_make_conn(_FakeXcb(tree_replies={}, conn_err=0))
        ), mock.patch.object(capture_driver, "_close_x11_conn"):
            with self.assertRaises(RuntimeError) as null_err:
                capture_driver.discover_x11_hud_ids()
            self.assertIn("xcb_query_tree(root) failed", str(null_err.exception))
            rep = capture_driver.CaptureDriver(backend="x11-mit-shm").capture()
        self.assertFalse(rep["ok"], rep)
        self.assertEqual(rep["error_code"], "HUD_EXCLUSION_INCOMPLETE", rep)

        # Case 2: Non-NULL root reply with xcb_connection_has_error() != 0 fails closed.
        empty_root = ctypes.pointer(capture_driver._XcbQueryTreeReply(length=0, children_len=0))
        with mock.patch.dict(os.environ, {"DISPLAY": ":99"}, clear=False), mock.patch.object(
            capture_driver, "_get_x11_conn", return_value=_make_conn(_FakeXcb(tree_replies={1: empty_root}, conn_err=1))
        ), mock.patch.object(capture_driver, "_close_x11_conn"):
            with self.assertRaises(RuntimeError) as conn_err:
                capture_driver.discover_x11_hud_ids()
            self.assertIn("XCB connection error", str(conn_err.exception))
            rep2 = capture_driver.CaptureDriver(backend="x11-mit-shm").capture()
        self.assertFalse(rep2["ok"], rep2)
        self.assertEqual(rep2["error_code"], "HUD_EXCLUSION_INCOMPLETE", rep2)

        # Case 3 (P0-2a): Malformed query_tree reply (length=0, children_len=5) + NULL children ptr fails closed.
        bad_tree_oob = ctypes.pointer(capture_driver._XcbQueryTreeReply(length=0, children_len=5))
        with mock.patch.dict(os.environ, {"DISPLAY": ":99"}, clear=False), mock.patch.object(
            capture_driver, "_get_x11_conn", return_value=_make_conn(_FakeXcb(tree_replies={1: bad_tree_oob}))
        ), mock.patch.object(capture_driver, "_close_x11_conn"):
            with self.assertRaises(RuntimeError) as oob_tree_err:
                capture_driver.discover_x11_hud_ids()
            self.assertIn("malformed XCB query_tree reply length", str(oob_tree_err.exception))

        bad_tree_null = ctypes.pointer(capture_driver._XcbQueryTreeReply(length=5, children_len=5))
        with mock.patch.dict(os.environ, {"DISPLAY": ":99"}, clear=False), mock.patch.object(
            capture_driver,
            "_get_x11_conn",
            return_value=_make_conn(_FakeXcb(tree_replies={1: bad_tree_null}, children_ptrs={id(bad_tree_null): None})),
        ), mock.patch.object(capture_driver, "_close_x11_conn"):
            with self.assertRaises(RuntimeError) as null_ch_err:
                capture_driver.discover_x11_hud_ids()
            self.assertIn("NULL XCB query_tree children pointer", str(null_ch_err.exception))

        # Case 4 (P0-2b): Malformed get_property reply (format=8, length=0, value_len=16) + NULL value ptr fails closed.
        bad_prop_oob = ctypes.pointer(capture_driver._XcbGetPropertyReply(format=8, length=0, value_len=16))
        with mock.patch.dict(os.environ, {"DISPLAY": ":99"}, clear=False), mock.patch.object(
            capture_driver,
            "_get_x11_conn",
            return_value=_make_conn(_FakeXcb(tree_replies={1: empty_root}, prop_replies={1: bad_prop_oob})),
        ), mock.patch.object(capture_driver, "_close_x11_conn"):
            with self.assertRaises(RuntimeError) as oob_prop_err:
                capture_driver.discover_x11_hud_ids()
            self.assertIn("malformed XCB get_property reply length", str(oob_prop_err.exception))

        bad_prop_null = ctypes.pointer(capture_driver._XcbGetPropertyReply(format=8, length=4, value_len=16))
        with mock.patch.dict(os.environ, {"DISPLAY": ":99"}, clear=False), mock.patch.object(
            capture_driver,
            "_get_x11_conn",
            return_value=_make_conn(
                _FakeXcb(tree_replies={1: empty_root}, prop_replies={1: bad_prop_null}, prop_ptrs={id(bad_prop_null): None})
            ),
        ), mock.patch.object(capture_driver, "_close_x11_conn"):
            with self.assertRaises(RuntimeError) as null_val_err:
                capture_driver.discover_x11_hud_ids()
            self.assertIn("NULL XCB get_property value pointer", str(null_val_err.exception))

        # Case 5 (P1-1): Window tree exceeding _MAX_X11_SCAN_WINDOWS fails closed in BOTH XCB and Xlib paths.
        child_arr = (ctypes.c_uint32 * 3)(2, 3, 4)
        big_root = ctypes.pointer(capture_driver._XcbQueryTreeReply(length=3, children_len=3))
        with mock.patch.dict(os.environ, {"DISPLAY": ":99"}, clear=False), mock.patch.object(
            capture_driver, "_MAX_X11_SCAN_WINDOWS", 3
        ), mock.patch.object(
            capture_driver,
            "_get_x11_conn",
            return_value=_make_conn(
                _FakeXcb(tree_replies={1: big_root}, children_ptrs={id(big_root): child_arr})
            ),
        ), mock.patch.object(capture_driver, "_close_x11_conn"):
            with self.assertRaises(RuntimeError) as xcb_cap_err:
                capture_driver.discover_x11_hud_ids()
            self.assertIn("exceeded scan limit", str(xcb_cap_err.exception))

        class _FakeXlibCap:
            def __init__(self) -> None:
                self._arr = (ctypes.c_ulong * 3)(2, 3, 4)

            def XFetchName(self, *_a):
                return 0

            def XFree(self, *_a):
                return 0

            def XQueryTree(self, _d, win, _r, _p, ch_ptr, nch_ptr):
                if int(win) == 1:
                    ctypes.cast(ch_ptr, ctypes.POINTER(ctypes.c_void_p)).contents.value = ctypes.addressof(self._arr)
                    ctypes.cast(nch_ptr, ctypes.POINTER(ctypes.c_uint)).contents.value = 3
                    return 1
                ctypes.cast(nch_ptr, ctypes.POINTER(ctypes.c_uint)).contents.value = 0
                return 1

        xlib_cap_conn = {
            "x11": _FakeXlibCap(),
            "display": 1,
            "screen": 0,
            "root": 1,
            "display_name": ":99",
            "xcb": None,
            "libc": None,
            "xcb_conn": None,
        }
        with mock.patch.dict(os.environ, {"DISPLAY": ":99"}, clear=False), mock.patch.object(
            capture_driver, "_MAX_X11_SCAN_WINDOWS", 3
        ), mock.patch.object(
            capture_driver, "_get_x11_conn", return_value=xlib_cap_conn
        ), mock.patch.object(capture_driver, "_close_x11_conn"):
            with self.assertRaises(RuntimeError) as xlib_cap_err:
                capture_driver.discover_x11_hud_ids()
            self.assertIn("exceeded scan limit", str(xlib_cap_err.exception))

        # Case 6 (P2-1): Exception during XCB init closes Display* and rejects embedded NUL in DISPLAY.
        closed_displays: list[int] = []

        class _FakeX11Init:
            def XOpenDisplay(self, _b):
                return 0xDEAD

            def XDefaultScreen(self, _d):
                return 0

            def XRootWindow(self, _d, _s):
                return 1

            def XCloseDisplay(self, d):
                closed_displays.append(int(d))
                return 0

        capture_driver._close_x11_conn()
        with mock.patch.object(capture_driver.os, "environ", {"DISPLAY": ":99\x00evil"}):
            with self.assertRaises(RuntimeError) as nul_err:
                capture_driver._get_x11_conn()
            self.assertIn("invalid", str(nul_err.exception))

        with mock.patch.dict(os.environ, {"DISPLAY": ":99"}, clear=False), mock.patch.object(
            capture_driver, "_load_x11_lib", return_value=_FakeX11Init()
        ), mock.patch.object(
            capture_driver, "_load_xcb_libs", side_effect=RuntimeError("boom during xcb init")
        ):
            with self.assertRaises(RuntimeError) as init_err:
                capture_driver._get_x11_conn()
            self.assertIn("boom during xcb init", str(init_err.exception))
        self.assertEqual(closed_displays, [0xDEAD])
