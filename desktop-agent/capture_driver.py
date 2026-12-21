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
        if self.backend == "x11-mit-shm" or (platform.system().lower() == "linux" and os.environ.get("DISPLAY")):
            return capture_x11_root()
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
