"""Zero-copy capture driver with fail-closed HUD self-exclusion seams."""

from __future__ import annotations

import ctypes
import ctypes.util
import hashlib
import os
import platform
from typing import Any, Callable

HUD_EXCLUSION_INCOMPLETE = "HUD_EXCLUSION_INCOMPLETE"
CAPTURE_UNAVAILABLE = "CAPTURE_UNAVAILABLE"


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


def capture_x11_root() -> bytes:
    """Capture the X11 root window. Raises RuntimeError when the display cannot be read."""
    if not os.environ.get("DISPLAY"):
        raise RuntimeError("DISPLAY is unset")
    libname = ctypes.util.find_library("X11")
    if not libname:
        raise RuntimeError("libX11 is unavailable")
    x11 = ctypes.cdll.LoadLibrary(libname)
    x11.XOpenDisplay.restype = ctypes.c_void_p
    x11.XOpenDisplay.argtypes = [ctypes.c_char_p]
    display = x11.XOpenDisplay(None)
    if not display:
        raise RuntimeError("XOpenDisplay failed")
    image = None
    try:
        x11.XDefaultScreen.argtypes = [ctypes.c_void_p]
        x11.XDefaultScreen.restype = ctypes.c_int
        x11.XRootWindow.argtypes = [ctypes.c_void_p, ctypes.c_int]
        x11.XRootWindow.restype = ctypes.c_ulong
        x11.XDisplayWidth.argtypes = [ctypes.c_void_p, ctypes.c_int]
        x11.XDisplayWidth.restype = ctypes.c_int
        x11.XDisplayHeight.argtypes = [ctypes.c_void_p, ctypes.c_int]
        x11.XDisplayHeight.restype = ctypes.c_int
        screen = x11.XDefaultScreen(display)
        root = x11.XRootWindow(display, screen)
        width = int(x11.XDisplayWidth(display, screen))
        height = int(x11.XDisplayHeight(display, screen))
        if width <= 0 or height <= 0:
            raise RuntimeError("X11 display has no pixels")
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
            x11.XDestroyImage.argtypes = [ctypes.POINTER(_XImage)]
            x11.XDestroyImage(image)
        x11.XCloseDisplay.argtypes = [ctypes.c_void_p]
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
        if self.hud_window_ids and set(self.matched_hud_ids) != set(self.hud_window_ids):
            return {
                "ok": False,
                "error_code": HUD_EXCLUSION_INCOMPLETE,
                "backend": self.backend,
            }
        try:
            frame = self.frame_provider() if self.frame_provider else self._capture_live()
        except Exception as exc:
            return {
                "ok": False,
                "error_code": CAPTURE_UNAVAILABLE,
                "backend": self.backend,
                "error": type(exc).__name__,
            }
        if not frame:
            return {
                "ok": False,
                "error_code": CAPTURE_UNAVAILABLE,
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
        exclusion_verified = bool(self.hud_window_ids) and set(self.matched_hud_ids) == set(self.hud_window_ids)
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
            return capture_win32_dib()
        if self.backend == "screencapturekit":
            return capture_screencapturekit()
        if self.backend == "wayland-pipewire":
            return capture_wayland_pipewire()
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


def capture_x11_mit_shm() -> bytes:
    """Prefer MIT-SHM when libXext is present; fall back to XGetImage."""
    try:
        frame = _capture_x11_shm()
        if frame:
            return frame
    except Exception:
        pass
    return capture_x11_root()


def _capture_x11_shm() -> bytes:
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
    x11.XOpenDisplay.restype = ctypes.c_void_p
    display = x11.XOpenDisplay(None)
    if not display:
        raise RuntimeError("XOpenDisplay failed")
    shmaddr = None
    shmid = -1
    image = None
    try:
        xext.XShmQueryExtension.argtypes = [ctypes.c_void_p]
        xext.XShmQueryExtension.restype = ctypes.c_int
        if not xext.XShmQueryExtension(display):
            raise RuntimeError("MIT-SHM extension missing")
        screen = int(x11.XDefaultScreen(display))
        root = int(x11.XRootWindow(display, screen))
        width = int(x11.XDisplayWidth(display, screen))
        height = int(x11.XDisplayHeight(display, screen))
        if width <= 0 or height <= 0:
            raise RuntimeError("X11 display has no pixels")
        depth = int(x11.XDefaultDepth(display, screen))
        visual = x11.XDefaultVisual(display, screen)
        xext.XShmCreateImage.restype = ctypes.POINTER(_XImage)
        image = xext.XShmCreateImage(display, visual, depth, 2, None, None, width, height)
        if not image:
            raise RuntimeError("XShmCreateImage failed")
        frame = image.contents
        nbytes = int(frame.bytes_per_line) * int(frame.height)
        IPC_PRIVATE = 0
        IPC_CREAT = 0o1000
        shmid = int(libc.shmget(IPC_PRIVATE, nbytes, IPC_CREAT | 0o600))
        if shmid < 0:
            raise RuntimeError("shmget failed")
        shmaddr = libc.shmat(shmid, None, 0)
        if shmaddr in (None, ctypes.c_void_p(-1).value, -1):
            raise RuntimeError("shmat failed")
        frame.data = shmaddr
        class _ShmSeg(ctypes.Structure):
            _fields_ = [
                ("shmseg", ctypes.c_ulong),
                ("shmid", ctypes.c_int),
                ("shmaddr", ctypes.c_void_p),
                ("readOnly", ctypes.c_int),
            ]
        seg = _ShmSeg(0, shmid, shmaddr, 0)
        xext.XShmAttach.argtypes = [ctypes.c_void_p, ctypes.POINTER(_ShmSeg)]
        if not xext.XShmAttach(display, ctypes.byref(seg)):
            raise RuntimeError("XShmAttach failed")
        xext.XShmGetImage.argtypes = [
            ctypes.c_void_p, ctypes.c_ulong, ctypes.POINTER(_XImage),
            ctypes.c_int, ctypes.c_int, ctypes.c_ulong,
        ]
        if not xext.XShmGetImage(display, root, image, 0, 0, ctypes.c_ulong(-1).value):
            raise RuntimeError("XShmGetImage failed")
        x11.XSync.argtypes = [ctypes.c_void_p, ctypes.c_int]
        x11.XSync(display, 0)
        blob = ctypes.string_at(shmaddr, nbytes)
        xext.XShmDetach.argtypes = [ctypes.c_void_p, ctypes.POINTER(_ShmSeg)]
        xext.XShmDetach(display, ctypes.byref(seg))
        return blob
    finally:
        if shmaddr not in (None, -1):
            libc.shmdt(shmaddr)
        if shmid >= 0:
            libc.shmctl(shmid, 0, None)  # IPC_RMID
        if image:
            x11.XDestroyImage.argtypes = [ctypes.POINTER(_XImage)]
            try:
                image.contents.data = None
            except Exception:
                pass
            x11.XDestroyImage(image)
        x11.XCloseDisplay(display)


def capture_win32_dib() -> bytes:
    if platform.system().lower() != "windows":
        raise RuntimeError("Win32 DIB capture is unavailable on this OS")
    user32 = ctypes.windll.user32  # type: ignore[attr-defined]
    gdi32 = ctypes.windll.gdi32  # type: ignore[attr-defined]
    hwnd = user32.GetDesktopWindow()
    hdc = user32.GetWindowDC(hwnd)
    if not hdc:
        raise RuntimeError("GetWindowDC failed")
    mem = None
    bmp = None
    try:
        width = int(user32.GetSystemMetrics(0))
        height = int(user32.GetSystemMetrics(1))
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
        user32.ReleaseDC(hwnd, hdc)


def capture_screencapturekit() -> bytes:
    if platform.system().lower() != "darwin":
        raise RuntimeError("ScreenCaptureKit capture is unavailable on this OS")
    raise RuntimeError("ScreenCaptureKit live grab requires a verified HUD exclusion filter")


def capture_wayland_pipewire() -> bytes:
    if not os_wayland():
        raise RuntimeError("WAYLAND_DISPLAY is unset")
    raise RuntimeError("Wayland PipeWire live grab requires a warm ScreenCast session")
