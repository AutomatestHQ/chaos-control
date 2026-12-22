"""Zero-copy capture driver with fail-closed HUD self-exclusion seams."""

from __future__ import annotations

import atexit
import ctypes
import ctypes.util
import hashlib
import os
import platform
import threading
import time
from typing import Any, Callable

HUD_EXCLUSION_INCOMPLETE = "HUD_EXCLUSION_INCOMPLETE"
CAPTURE_UNAVAILABLE = "CAPTURE_UNAVAILABLE"


class _XWindowAttributes(ctypes.Structure):
    _fields_ = [
        ("x", ctypes.c_int),
        ("y", ctypes.c_int),
        ("width", ctypes.c_int),
        ("height", ctypes.c_int),
        ("border_width", ctypes.c_int),
        ("depth", ctypes.c_int),
        ("visual", ctypes.c_void_p),
        ("root", ctypes.c_ulong),
        ("class_", ctypes.c_int),
        ("bit_gravity", ctypes.c_int),
        ("win_gravity", ctypes.c_int),
        ("backing_store", ctypes.c_int),
        ("backing_planes", ctypes.c_ulong),
        ("backing_pixel", ctypes.c_ulong),
        ("save_under", ctypes.c_int),
        ("colormap", ctypes.c_ulong),
        ("map_installed", ctypes.c_int),
        ("map_state", ctypes.c_int),
        ("all_event_masks", ctypes.c_long),
        ("your_event_mask", ctypes.c_long),
        ("do_not_propagate_mask", ctypes.c_long),
        ("override_redirect", ctypes.c_int),
        ("screen", ctypes.c_void_p),
    ]


class _XImage(ctypes.Structure):
    _fields_ = [
        ("width", ctypes.c_int),
        ("height", ctypes.c_int),
        ("xoffset", ctypes.c_int),
        ("format", ctypes.c_int),
        ("data", ctypes.c_void_p),
        ("byte_order", ctypes.c_int),
        ("bitmap_unit", ctypes.c_int),
        ("bitmap_bit_order", ctypes.c_int),
        ("bitmap_pad", ctypes.c_int),
        ("depth", ctypes.c_int),
        ("bytes_per_line", ctypes.c_int),
        ("bits_per_pixel", ctypes.c_int),
    ]


def _bind_x11(x11: Any) -> None:
    x11.XOpenDisplay.restype = ctypes.c_void_p
    x11.XOpenDisplay.argtypes = [ctypes.c_char_p]
    x11.XDefaultScreen.argtypes = [ctypes.c_void_p]
    x11.XDefaultScreen.restype = ctypes.c_int
    x11.XRootWindow.argtypes = [ctypes.c_void_p, ctypes.c_int]
    x11.XRootWindow.restype = ctypes.c_ulong
    x11.XDisplayWidth.argtypes = [ctypes.c_void_p, ctypes.c_int]
    x11.XDisplayWidth.restype = ctypes.c_int
    x11.XDisplayHeight.argtypes = [ctypes.c_void_p, ctypes.c_int]
    x11.XDisplayHeight.restype = ctypes.c_int
    x11.XDefaultDepth.argtypes = [ctypes.c_void_p, ctypes.c_int]
    x11.XDefaultDepth.restype = ctypes.c_int
    x11.XDefaultVisual.argtypes = [ctypes.c_void_p, ctypes.c_int]
    x11.XDefaultVisual.restype = ctypes.c_void_p
    x11.XGetImage.restype = ctypes.POINTER(_XImage)
    x11.XGetImage.argtypes = [
        ctypes.c_void_p,
        ctypes.c_ulong,
        ctypes.c_int,
        ctypes.c_int,
        ctypes.c_uint,
        ctypes.c_uint,
        ctypes.c_ulong,
        ctypes.c_int,
    ]
    x11.XDestroyImage.argtypes = [ctypes.POINTER(_XImage)]
    x11.XDestroyImage.restype = ctypes.c_int
    x11.XCloseDisplay.argtypes = [ctypes.c_void_p]
    x11.XCloseDisplay.restype = ctypes.c_int
    x11.XSync.argtypes = [ctypes.c_void_p, ctypes.c_int]
    x11.XSync.restype = ctypes.c_int
    x11.XFetchName.argtypes = [ctypes.c_void_p, ctypes.c_ulong, ctypes.POINTER(ctypes.c_char_p)]
    x11.XFetchName.restype = ctypes.c_int
    x11.XFree.argtypes = [ctypes.c_void_p]
    x11.XFree.restype = ctypes.c_int
    x11.XQueryTree.argtypes = [
        ctypes.c_void_p,
        ctypes.c_ulong,
        ctypes.POINTER(ctypes.c_ulong),
        ctypes.POINTER(ctypes.c_ulong),
        ctypes.POINTER(ctypes.POINTER(ctypes.c_ulong)),
        ctypes.POINTER(ctypes.c_uint),
    ]
    x11.XQueryTree.restype = ctypes.c_int
    x11.XUnmapWindow.argtypes = [ctypes.c_void_p, ctypes.c_ulong]
    x11.XUnmapWindow.restype = ctypes.c_int
    x11.XMapWindow.argtypes = [ctypes.c_void_p, ctypes.c_ulong]
    x11.XMapWindow.restype = ctypes.c_int
    x11.XGetWindowAttributes.argtypes = [
        ctypes.c_void_p,
        ctypes.c_ulong,
        ctypes.POINTER(_XWindowAttributes),
    ]
    x11.XGetWindowAttributes.restype = ctypes.c_int
    x11.XTranslateCoordinates.argtypes = [
        ctypes.c_void_p,
        ctypes.c_ulong,
        ctypes.c_ulong,
        ctypes.c_int,
        ctypes.c_int,
        ctypes.POINTER(ctypes.c_int),
        ctypes.POINTER(ctypes.c_int),
        ctypes.POINTER(ctypes.c_ulong),
    ]
    x11.XTranslateCoordinates.restype = ctypes.c_int


def discover_x11_hud_ids() -> list[str]:
    """Return live X11 window ids whose title marks a ChaosControl HUD overlay."""
    if not os.environ.get("DISPLAY"):
        return []
    libname = ctypes.util.find_library("X11")
    if not libname:
        raise RuntimeError("libX11 is unavailable")
    x11 = ctypes.cdll.LoadLibrary(libname)
    _bind_x11(x11)
    display = x11.XOpenDisplay(None)
    if not display:
        raise RuntimeError("XOpenDisplay failed")
    found: list[str] = []
    try:
        screen = x11.XDefaultScreen(display)
        root = x11.XRootWindow(display, screen)
        stack = [int(root)]
        seen: set[int] = set()
        while stack and len(seen) < 4096:
            win = stack.pop()
            if win in seen:
                continue
            seen.add(win)
            name = ctypes.c_char_p()
            if x11.XFetchName(display, win, ctypes.byref(name)) and name.value:
                title = name.value.decode("utf-8", errors="replace")
                x11.XFree(name)
                if "ChaosControl" in title or title.startswith("hud-"):
                    found.append(str(win))
            root_ret = ctypes.c_ulong()
            parent_ret = ctypes.c_ulong()
            children = ctypes.POINTER(ctypes.c_ulong)()
            nchildren = ctypes.c_uint()
            if x11.XQueryTree(
                display, win, ctypes.byref(root_ret), ctypes.byref(parent_ret), ctypes.byref(children), ctypes.byref(nchildren)
            ):
                for idx in range(int(nchildren.value)):
                    stack.append(int(children[idx]))
                if children:
                    x11.XFree(children)
    finally:
        x11.XCloseDisplay(display)
    return found


_IS_VIEWABLE = 2


def unmap_x11_hud_windows(window_ids: list[str]) -> list[str]:
    """Unmap viewable HUD windows so a root grab cannot include their pixels."""
    if not window_ids:
        return []
    if not os.environ.get("DISPLAY"):
        raise RuntimeError("DISPLAY is unset")
    libname = ctypes.util.find_library("X11")
    if not libname:
        raise RuntimeError("libX11 is unavailable")
    x11 = ctypes.cdll.LoadLibrary(libname)
    _bind_x11(x11)
    display = x11.XOpenDisplay(None)
    if not display:
        raise RuntimeError("XOpenDisplay failed")
    unmapped: list[str] = []
    try:
        for raw in window_ids:
            win = int(raw)
            attrs = _XWindowAttributes()
            if not x11.XGetWindowAttributes(display, win, ctypes.byref(attrs)):
                raise RuntimeError("HUD_EXCLUSION_INCOMPLETE")
            if int(attrs.map_state) != _IS_VIEWABLE:
                continue
            if not x11.XUnmapWindow(display, win):
                raise RuntimeError("HUD_EXCLUSION_INCOMPLETE")
            unmapped.append(str(win))
        x11.XSync(display, 0)
        for raw in unmapped:
            attrs = _XWindowAttributes()
            if not x11.XGetWindowAttributes(display, int(raw), ctypes.byref(attrs)):
                raise RuntimeError("HUD_EXCLUSION_INCOMPLETE")
            if int(attrs.map_state) == _IS_VIEWABLE:
                raise RuntimeError("HUD_EXCLUSION_INCOMPLETE")
        return unmapped
    finally:
        x11.XCloseDisplay(display)


def x11_hud_root_rects(window_ids: list[str]) -> list[tuple[int, int, int, int]]:
    """Return root-relative HUD rectangles as (x, y, width, height)."""
    if not window_ids or not os.environ.get("DISPLAY"):
        return []
    libname = ctypes.util.find_library("X11")
    if not libname:
        raise RuntimeError("libX11 is unavailable")
    x11 = ctypes.cdll.LoadLibrary(libname)
    _bind_x11(x11)
    display = x11.XOpenDisplay(None)
    if not display:
        raise RuntimeError("XOpenDisplay failed")
    rects: list[tuple[int, int, int, int]] = []
    try:
        screen = x11.XDefaultScreen(display)
        root = x11.XRootWindow(display, screen)
        for raw in window_ids:
            win = int(raw)
            attrs = _XWindowAttributes()
            if not x11.XGetWindowAttributes(display, win, ctypes.byref(attrs)):
                raise RuntimeError("HUD_EXCLUSION_INCOMPLETE")
            dest_x = ctypes.c_int()
            dest_y = ctypes.c_int()
            child = ctypes.c_ulong()
            if not x11.XTranslateCoordinates(
                display, win, root, 0, 0, ctypes.byref(dest_x), ctypes.byref(dest_y), ctypes.byref(child)
            ):
                raise RuntimeError("HUD_EXCLUSION_INCOMPLETE")
            rects.append((int(dest_x.value), int(dest_y.value), int(attrs.width), int(attrs.height)))
        return rects
    finally:
        x11.XCloseDisplay(display)


def _x11_screen_size() -> tuple[int, int]:
    libname = ctypes.util.find_library("X11")
    if not libname:
        raise RuntimeError("libX11 is unavailable")
    x11 = ctypes.cdll.LoadLibrary(libname)
    _bind_x11(x11)
    display = x11.XOpenDisplay(None)
    if not display:
        raise RuntimeError("XOpenDisplay failed")
    try:
        screen = x11.XDefaultScreen(display)
        return int(x11.XDisplayWidth(display, screen)), int(x11.XDisplayHeight(display, screen))
    finally:
        x11.XCloseDisplay(display)


def _sample_hud_rects(frame: bytes, rects: list[tuple[int, int, int, int]], width: int, height: int) -> list[bytes]:
    if width <= 0 or height <= 0 or len(frame) < width * height:
        return []
    bpp = len(frame) // (width * height)
    if bpp < 3 or len(frame) != width * height * bpp:
        return []
    samples: list[bytes] = []
    stride = width * bpp
    for x, y, rect_w, rect_h in rects:
        left = max(0, x)
        top = max(0, y)
        right = min(width, x + max(0, rect_w))
        bottom = min(height, y + max(0, rect_h))
        if right <= left or bottom <= top:
            continue
        rows = []
        for row in range(top, bottom):
            start = row * stride + left * bpp
            rows.append(frame[start : start + (right - left) * bpp])
        samples.append(b"".join(rows))
    return samples


def wait_x11_hud_rects_changed(
    rects: list[tuple[int, int, int, int]],
    before: bytes,
    *,
    timeout_s: float = 0.45,
    grab: Callable[[], bytes] | None = None,
    screen_size: tuple[int, int] | None = None,
) -> bytes | None:
    """Return the first frame whose HUD rects differ from the pre-unmap sample."""
    grabber = grab or capture_x11_mit_shm
    width, height = screen_size or _x11_screen_size()
    previous = _sample_hud_rects(before, rects, width, height)
    if not previous:
        return None
    deadline = time.monotonic() + max(0.0, timeout_s)
    while True:
        frame = grabber()
        current = _sample_hud_rects(frame, rects, width, height)
        if len(current) == len(previous) and all(now != old for now, old in zip(current, previous)):
            return frame
        if time.monotonic() >= deadline:
            return None
        time.sleep(0.01)


def map_x11_hud_windows(window_ids: list[str]) -> None:
    """Restore HUD windows unmapped for a capture."""
    if not window_ids or not os.environ.get("DISPLAY"):
        return
    libname = ctypes.util.find_library("X11")
    if not libname:
        return
    x11 = ctypes.cdll.LoadLibrary(libname)
    _bind_x11(x11)
    display = x11.XOpenDisplay(None)
    if not display:
        return
    try:
        for raw in window_ids:
            x11.XMapWindow(display, int(raw))
        x11.XSync(display, 0)
    finally:
        x11.XCloseDisplay(display)


def capture_x11_root() -> bytes:
    """Capture the X11 root window. Raises RuntimeError when the display cannot be read."""
    if not os.environ.get("DISPLAY"):
        raise RuntimeError("DISPLAY is unset")
    libname = ctypes.util.find_library("X11")
    if not libname:
        raise RuntimeError("libX11 is unavailable")
    x11 = ctypes.cdll.LoadLibrary(libname)
    _bind_x11(x11)
    display = x11.XOpenDisplay(None)
    if not display:
        raise RuntimeError("XOpenDisplay failed")
    image = None
    try:
        screen = x11.XDefaultScreen(display)
        root = x11.XRootWindow(display, screen)
        width = int(x11.XDisplayWidth(display, screen))
        height = int(x11.XDisplayHeight(display, screen))
        if width <= 0 or height <= 0:
            raise RuntimeError("X11 display has no pixels")
        image = x11.XGetImage(display, root, 0, 0, width, height, ctypes.c_ulong(-1).value, 2)
        if not image:
            raise RuntimeError("XGetImage failed")
        frame = image.contents
        if not frame.data or frame.bytes_per_line <= 0 or frame.height <= 0:
            raise RuntimeError("XGetImage returned an empty frame")
        nbytes = int(frame.bytes_per_line) * int(frame.height)
        return ctypes.string_at(frame.data, nbytes)
    finally:
        if image:
            x11.XDestroyImage(image)
        x11.XCloseDisplay(display)


class CaptureDriver:
    def __init__(
        self,
        *,
        backend: str | None = None,
        hud_window_ids: list[str] | None = None,
        matched_hud_ids: list[str] | None = None,
        frame_provider: Callable[[], bytes] | None = None,
        hud_pixels: bytes | None = None,
    ) -> None:
        self.backend = backend or _default_backend()
        self.hud_window_ids = list(hud_window_ids or [])
        self.matched_hud_ids = list(matched_hud_ids or [])
        self.frame_provider = frame_provider
        self.hud_pixels = hud_pixels or b""

    def capture(self) -> dict[str, Any]:
        live = self.frame_provider is None
        unmapped_hud: list[str] = []
        settled_frame: bytes | None = None
        before_unmap = b""
        hud_rects: list[tuple[int, int, int, int]] = []
        live_x11 = live and platform.system().lower() == "linux" and bool(os.environ.get("DISPLAY"))
        if live_x11:
            try:
                discovered = discover_x11_hud_ids()
            except Exception:
                return {
                    "ok": False,
                    "error_code": HUD_EXCLUSION_INCOMPLETE,
                    "backend": self.backend,
                }
            if discovered:
                self.hud_window_ids = list(discovered)
                self.matched_hud_ids = list(discovered)
                try:
                    before_unmap = capture_x11_mit_shm()
                    hud_rects = x11_hud_root_rects(discovered)
                    unmapped_hud = unmap_x11_hud_windows(discovered)
                    if unmapped_hud:
                        settled_frame = wait_x11_hud_rects_changed(hud_rects, before_unmap)
                        if not settled_frame:
                            raise RuntimeError("HUD_EXCLUSION_INCOMPLETE")
                except Exception:
                    map_x11_hud_windows(unmapped_hud)
                    return {
                        "ok": False,
                        "error_code": HUD_EXCLUSION_INCOMPLETE,
                        "backend": self.backend,
                    }
        if self.hud_window_ids and set(self.matched_hud_ids) != set(self.hud_window_ids):
            map_x11_hud_windows(unmapped_hud)
            return {
                "ok": False,
                "error_code": HUD_EXCLUSION_INCOMPLETE,
                "backend": self.backend,
            }
        if live and self.hud_window_ids and set(self.matched_hud_ids) != set(self.hud_window_ids):
            map_x11_hud_windows(unmapped_hud)
            return {
                "ok": False,
                "error_code": HUD_EXCLUSION_INCOMPLETE,
                "backend": self.backend,
            }
        try:
            if settled_frame is not None:
                frame = settled_frame
            else:
                frame = self.frame_provider() if self.frame_provider else self._capture_live()
        except Exception as exc:
            map_x11_hud_windows(unmapped_hud)
            return {
                "ok": False,
                "error_code": CAPTURE_UNAVAILABLE,
                "backend": self.backend,
                "error": type(exc).__name__,
            }
        finally:
            map_x11_hud_windows(unmapped_hud)
        if not frame:
            return {
                "ok": False,
                "error_code": CAPTURE_UNAVAILABLE,
                "backend": self.backend,
            }
        if settled_frame is not None:
            width, height = _x11_screen_size()
            before_samples = _sample_hud_rects(before_unmap, hud_rects, width, height)
            frame_samples = _sample_hud_rects(frame, hud_rects, width, height)
            if (
                not before_samples
                or len(frame_samples) != len(before_samples)
                or any(now == old for now, old in zip(frame_samples, before_samples))
            ):
                return {
                    "ok": False,
                    "error_code": HUD_EXCLUSION_INCOMPLETE,
                    "backend": self.backend,
                }
        leak = 0
        if self.hud_pixels and self.hud_pixels in frame:
            leak = frame.count(self.hud_pixels)
        if leak:
            return {
                "ok": False,
                "error_code": "HUD_PIXEL_LEAK",
                "hud_exclusion_pixel_leak_count": leak,
            }
        exclusion_verified = (not live) and bool(self.hud_window_ids) and set(self.matched_hud_ids) == set(self.hud_window_ids)
        if live:
            discovered_now = discover_x11_hud_ids() if platform.system().lower() == "linux" else []
            exclusion_verified = not discovered_now or (
                bool(self.matched_hud_ids) and set(discovered_now).issubset(set(self.matched_hud_ids))
            )
            if not exclusion_verified:
                return {
                    "ok": False,
                    "error_code": HUD_EXCLUSION_INCOMPLETE,
                    "backend": self.backend,
                }
        leak_checked = bool(self.hud_pixels) or exclusion_verified
        return {
            "ok": True,
            "backend": self.backend,
            "hud_exclusion_pixel_leak_count": 0 if leak_checked else None,
            "hud_exclusion_verified": exclusion_verified,
            "frame_sha256": hashlib.sha256(frame).hexdigest(),
            "frame_bytes": len(frame),
            "zero_copy": False,
            "synthetic": self.frame_provider is not None,
        }

    def _capture_live(self) -> bytes:
        if self.backend in {"x11-mit-shm", "x11"} or (
            self.backend not in {"win32-dib", "screencapturekit", "wayland-pipewire"}
            and platform.system().lower() == "linux"
            and os.environ.get("DISPLAY")
        ):
            return capture_x11_mit_shm()
        if self.backend == "win32-dib":
            if self.hud_window_ids and set(self.matched_hud_ids) != set(self.hud_window_ids):
                raise RuntimeError("HUD_EXCLUSION_INCOMPLETE")
            hwnds = resolve_win32_hud_hwnds(self.hud_window_ids)
            if self.hud_window_ids and not hwnds:
                raise RuntimeError("HUD_EXCLUSION_INCOMPLETE")
            return capture_win32_dib(hwnds)
        if self.backend == "screencapturekit":
            return capture_screencapturekit(
                hud_window_ids=self.hud_window_ids,
                matched_hud_ids=self.matched_hud_ids,
            )
        if self.backend == "wayland-pipewire":
            return capture_wayland_pipewire(
                hud_window_ids=self.hud_window_ids,
                matched_hud_ids=self.matched_hud_ids,
            )
        raise RuntimeError(f"live capture is unavailable for backend {self.backend}")


def _default_backend() -> str:
    system = platform.system().lower()
    if system == "windows":
        return "win32-dib"
    if system == "darwin":
        return "screencapturekit"
    if os_wayland() and not os.environ.get("DISPLAY"):
        return "wayland-pipewire"
    if system == "linux":
        return "x11-mit-shm"
    return "unavailable"


def os_wayland() -> bool:
    return bool(os.environ.get("WAYLAND_DISPLAY"))


_X11_SHM_LOCK = threading.Lock()
_X11_SHM_SESSION: dict[str, Any] | None = None


def capture_x11_mit_shm() -> bytes:
    """Prefer MIT-SHM when libXext is present; fall back to XGetImage."""
    try:
        frame = _capture_x11_shm()
        if frame:
            return frame
    except Exception:
        pass
    return capture_x11_root()


def _close_x11_shm_session() -> None:
    global _X11_SHM_SESSION
    sess = _X11_SHM_SESSION
    _X11_SHM_SESSION = None
    if not sess:
        return
    x11 = sess["x11"]
    xext = sess["xext"]
    libc = sess["libc"]
    display = sess["display"]
    try:
        xext.XShmDetach(display, ctypes.byref(sess["seg"]))
    except Exception:
        pass
    shmaddr = sess.get("shmaddr")
    if shmaddr not in (None, ctypes.c_void_p(-1).value) and shmaddr != -1:
        libc.shmdt(shmaddr)
    shmid = int(sess.get("shmid") or -1)
    if shmid >= 0:
        libc.shmctl(shmid, 0, None)
    image = sess.get("image")
    if image:
        try:
            image.contents.data = None
        except Exception:
            pass
        x11.XDestroyImage(image)
    if display:
        x11.XCloseDisplay(display)


atexit.register(_close_x11_shm_session)


def _open_x11_shm_session() -> dict[str, Any]:
    if not os.environ.get("DISPLAY"):
        raise RuntimeError("DISPLAY is unset")
    x11_name = ctypes.util.find_library("X11")
    xext_name = ctypes.util.find_library("Xext")
    if not x11_name or not xext_name:
        raise RuntimeError("MIT-SHM libraries unavailable")
    x11 = ctypes.cdll.LoadLibrary(x11_name)
    xext = ctypes.cdll.LoadLibrary(xext_name)
    libc_name = ctypes.util.find_library("c")
    if not libc_name:
        raise RuntimeError("libc unavailable")
    libc = ctypes.cdll.LoadLibrary(libc_name)
    _bind_x11(x11)
    libc.shmget.argtypes = [ctypes.c_int, ctypes.c_size_t, ctypes.c_int]
    libc.shmget.restype = ctypes.c_int
    libc.shmat.argtypes = [ctypes.c_int, ctypes.c_void_p, ctypes.c_int]
    libc.shmat.restype = ctypes.c_void_p
    libc.shmdt.argtypes = [ctypes.c_void_p]
    libc.shmdt.restype = ctypes.c_int
    libc.shmctl.argtypes = [ctypes.c_int, ctypes.c_int, ctypes.c_void_p]
    libc.shmctl.restype = ctypes.c_int
    xext.XShmQueryExtension.argtypes = [ctypes.c_void_p]
    xext.XShmQueryExtension.restype = ctypes.c_int
    xext.XShmCreateImage.argtypes = [
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.c_int,
        ctypes.c_int,
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.c_uint,
        ctypes.c_uint,
    ]
    xext.XShmCreateImage.restype = ctypes.POINTER(_XImage)
    xext.XShmAttach.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
    xext.XShmAttach.restype = ctypes.c_int
    xext.XShmGetImage.argtypes = [
        ctypes.c_void_p,
        ctypes.c_ulong,
        ctypes.POINTER(_XImage),
        ctypes.c_int,
        ctypes.c_int,
        ctypes.c_ulong,
    ]
    xext.XShmGetImage.restype = ctypes.c_int
    xext.XShmDetach.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
    xext.XShmDetach.restype = ctypes.c_int
    display = x11.XOpenDisplay(None)
    if not display:
        raise RuntimeError("XOpenDisplay failed")
    if not xext.XShmQueryExtension(display):
        x11.XCloseDisplay(display)
        raise RuntimeError("MIT-SHM extension missing")
    screen = int(x11.XDefaultScreen(display))
    root = int(x11.XRootWindow(display, screen))
    width = int(x11.XDisplayWidth(display, screen))
    height = int(x11.XDisplayHeight(display, screen))
    if width <= 0 or height <= 0:
        x11.XCloseDisplay(display)
        raise RuntimeError("X11 display has no pixels")
    depth = int(x11.XDefaultDepth(display, screen))
    visual = x11.XDefaultVisual(display, screen)
    if not visual:
        x11.XCloseDisplay(display)
        raise RuntimeError("XDefaultVisual failed")

    class _ShmSeg(ctypes.Structure):
        _fields_ = [
            ("shmseg", ctypes.c_ulong),
            ("shmid", ctypes.c_int),
            ("shmaddr", ctypes.c_void_p),
            ("readOnly", ctypes.c_int),
        ]

    seg = _ShmSeg()
    image = xext.XShmCreateImage(display, visual, depth, 2, None, ctypes.byref(seg), width, height)
    if not image:
        x11.XCloseDisplay(display)
        raise RuntimeError("XShmCreateImage failed")
    frame = image.contents
    nbytes = int(frame.bytes_per_line) * int(frame.height)
    shmid = int(libc.shmget(0, nbytes, 0o1000 | 0o600))
    if shmid < 0:
        x11.XDestroyImage(image)
        x11.XCloseDisplay(display)
        raise RuntimeError("shmget failed")
    shmaddr = libc.shmat(shmid, None, 0)
    failed_attach = ctypes.c_void_p(-1).value
    if shmaddr in (None, failed_attach) or int(shmaddr) == -1:
        libc.shmctl(shmid, 0, None)
        x11.XDestroyImage(image)
        x11.XCloseDisplay(display)
        raise RuntimeError("shmat failed")
    frame.data = shmaddr
    seg.shmseg = 0
    seg.shmid = shmid
    seg.shmaddr = shmaddr
    seg.readOnly = 0
    if not xext.XShmAttach(display, ctypes.byref(seg)):
        libc.shmdt(shmaddr)
        libc.shmctl(shmid, 0, None)
        x11.XDestroyImage(image)
        x11.XCloseDisplay(display)
        raise RuntimeError("XShmAttach failed")
    return {
        "x11": x11,
        "xext": xext,
        "libc": libc,
        "display": display,
        "root": root,
        "image": image,
        "seg": seg,
        "shmaddr": shmaddr,
        "shmid": shmid,
        "nbytes": nbytes,
        "display_name": os.environ.get("DISPLAY"),
        "width": width,
        "height": height,
    }


def _capture_x11_shm() -> bytes:
    global _X11_SHM_SESSION
    with _X11_SHM_LOCK:
        sess = _X11_SHM_SESSION
        display_name = os.environ.get("DISPLAY")
        if sess is None or sess.get("display_name") != display_name:
            _close_x11_shm_session()
            sess = _open_x11_shm_session()
            _X11_SHM_SESSION = sess
        if not sess["xext"].XShmGetImage(
            sess["display"], sess["root"], sess["image"], 0, 0, ctypes.c_ulong(-1).value
        ):
            _close_x11_shm_session()
            raise RuntimeError("XShmGetImage failed")
        sess["x11"].XSync(sess["display"], 0)
        return ctypes.string_at(sess["shmaddr"], int(sess["nbytes"]))


def resolve_win32_hud_hwnds(
    hud_window_ids: list[str] | None,
    *,
    enumerator: Callable[[], list[tuple[int, str]]] | None = None,
) -> list[int]:
    """Map numeric or symbolic HUD ids onto Win32 window handles."""
    wanted = [str(x) for x in (hud_window_ids or [])]
    if not wanted:
        return []
    numeric: list[int] = []
    symbolic = False
    for raw in wanted:
        try:
            numeric.append(int(raw))
        except (TypeError, ValueError):
            symbolic = True
            break
    if not symbolic:
        return numeric
    windows = list(enumerator() if enumerator is not None else discover_win32_windows())
    resolved: list[int] = []
    for hwnd, title in windows:
        blob = f"{title} {hwnd}".lower()
        if any(token in blob for token in ("chaoscontrol", "chaos control", "hud-border", "hud-pill", "hud-canvas", "hud-confirm")):
            resolved.append(int(hwnd))
    return resolved


def discover_win32_windows() -> list[tuple[int, str]]:
    if platform.system().lower() != "windows":
        return []
    user32 = ctypes.windll.user32  # type: ignore[attr-defined]
    found: list[tuple[int, str]] = []

    @ctypes.WINFUNCTYPE(ctypes.c_bool, ctypes.c_void_p, ctypes.c_void_p)
    def _enum(hwnd: int, _lparam: int) -> bool:
        length = int(user32.GetWindowTextLengthW(hwnd))
        buf = ctypes.create_unicode_buffer(length + 1)
        user32.GetWindowTextW(hwnd, buf, length + 1)
        found.append((int(hwnd), buf.value))
        return True

    user32.EnumWindows(_enum, 0)
    return found


def apply_win32_hud_exclusion(hwnds: list[int], user32: Any | None = None) -> bool:
    """Apply and read back WDA_EXCLUDEFROMCAPTURE on every HUD hwnd."""
    if not hwnds:
        return True
    api = user32
    if api is None:
        if platform.system().lower() != "windows":
            return False
        api = ctypes.windll.user32  # type: ignore[attr-defined]
    WDA_EXCLUDEFROMCAPTURE = 0x00000011
    try:
        api.SetWindowDisplayAffinity.argtypes = [ctypes.c_void_p, ctypes.c_uint]
        api.SetWindowDisplayAffinity.restype = ctypes.c_int
        api.GetWindowDisplayAffinity.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_uint)]
        api.GetWindowDisplayAffinity.restype = ctypes.c_int
    except Exception:
        # Injectable test doubles may not accept ctypes signatures.
        pass
    for hwnd in hwnds:
        if not api.SetWindowDisplayAffinity(hwnd, WDA_EXCLUDEFROMCAPTURE):
            return False
        affinity = ctypes.c_uint(0)
        if not api.GetWindowDisplayAffinity(hwnd, ctypes.byref(affinity)):
            return False
        if int(affinity.value) != WDA_EXCLUDEFROMCAPTURE:
            return False
    return True


def capture_win32_dib(hud_hwnds: list[int] | None = None, user32: Any | None = None) -> bytes:
    if platform.system().lower() != "windows" and user32 is None:
        raise RuntimeError("Win32 DIB capture is unavailable on this OS")
    api = user32
    gdi32 = None
    if api is None:
        api = ctypes.windll.user32  # type: ignore[attr-defined]
        gdi32 = ctypes.windll.gdi32  # type: ignore[attr-defined]
    hwnds = list(hud_hwnds or [])
    if hwnds and not apply_win32_hud_exclusion(hwnds, api):
        raise RuntimeError("HUD_EXCLUSION_INCOMPLETE")
    if gdi32 is None:
        raise RuntimeError("Win32 DIB capture is unavailable on this OS")
    hwnd = api.GetDesktopWindow()
    hdc = api.GetWindowDC(hwnd)
    if not hdc:
        raise RuntimeError("GetWindowDC failed")
    mem = None
    bmp = None
    try:
        width = int(api.GetSystemMetrics(0))
        height = int(api.GetSystemMetrics(1))
        if width <= 0 or height <= 0:
            raise RuntimeError("Win32 desktop has no pixels")
        mem = gdi32.CreateCompatibleDC(hdc)
        bmp = gdi32.CreateCompatibleBitmap(hdc, width, height)
        gdi32.SelectObject(mem, bmp)
        if not gdi32.BitBlt(mem, 0, 0, width, height, hdc, 0, 0, 0x00CC0020):
            raise RuntimeError("BitBlt failed")
        buf = (ctypes.c_char * (width * height * 4))()
        class _BMI(ctypes.Structure):
            _fields_ = [
                ("biSize", ctypes.c_uint32), ("biWidth", ctypes.c_int32),
                ("biHeight", ctypes.c_int32), ("biPlanes", ctypes.c_uint16),
                ("biBitCount", ctypes.c_uint16), ("biCompression", ctypes.c_uint32),
                ("biSizeImage", ctypes.c_uint32), ("biXPelsPerMeter", ctypes.c_int32),
                ("biYPelsPerMeter", ctypes.c_int32), ("biClrUsed", ctypes.c_uint32),
                ("biClrImportant", ctypes.c_uint32),
            ]
        info = _BMI(40, width, -height, 1, 32, 0, 0, 0, 0, 0, 0)
        got = gdi32.GetDIBits(mem, bmp, 0, height, buf, ctypes.byref(info), 0)
        if got == 0:
            raise RuntimeError("GetDIBits failed")
        return bytes(buf)
    finally:
        if bmp:
            gdi32.DeleteObject(bmp)
        if mem:
            gdi32.DeleteDC(mem)
        api.ReleaseDC(hwnd, hdc)


def capture_screencapturekit(
    *,
    hud_window_ids: list[str] | None = None,
    matched_hud_ids: list[str] | None = None,
    grabber: Callable[[], bytes] | None = None,
) -> bytes:
    if platform.system().lower() != "darwin" and grabber is None:
        raise RuntimeError("ScreenCaptureKit capture is unavailable on this OS")
    wanted = list(hud_window_ids or [])
    matched = list(matched_hud_ids or [])
    if wanted and set(wanted) != set(matched):
        raise RuntimeError("HUD_EXCLUSION_INCOMPLETE")
    if grabber is not None:
        return grabber()
    raise RuntimeError("ScreenCaptureKit live grab requires a verified HUD exclusion filter")


def capture_wayland_pipewire(
    *,
    hud_window_ids: list[str] | None = None,
    matched_hud_ids: list[str] | None = None,
    grabber: Callable[[], bytes] | None = None,
) -> bytes:
    if not os_wayland() and grabber is None:
        raise RuntimeError("WAYLAND_DISPLAY is unset")
    wanted = list(hud_window_ids or [])
    matched = list(matched_hud_ids or [])
    if wanted and set(wanted) != set(matched):
        raise RuntimeError("HUD_EXCLUSION_INCOMPLETE")
    if grabber is not None:
        if wanted and set(wanted) != set(matched):
            raise RuntimeError("HUD_EXCLUSION_INCOMPLETE")
        return grabber()
    raise RuntimeError("Wayland PipeWire live grab requires a warm ScreenCast session")
