#!/usr/bin/env python3
"""
desktop_stream_backend.py - Pure-stdlib desktop frame PNG encoder, capturer, and OS input injector.

Zero Pillow dependency. Reuses `capture_driver` for HUD-excluded OS screen capture and provides
real ctypes-backed OS input injection across Linux (X11/XTest + xdotool fallback), Windows
(SendInput), and macOS (CoreGraphics).
"""

from __future__ import annotations

import base64
import collections
import ctypes
import ctypes.util
import hashlib
import os
import platform
import re
import shutil
import stat
import struct
import subprocess
import sys
import threading
import time
import zlib
from pathlib import Path
from typing import Any, Callable

_HERE = Path(__file__).resolve().parent
if str(_HERE) not in sys.path:
    sys.path.insert(0, str(_HERE))

_PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"
_DEFAULT_MAX_WIDTH = 1280
_DEFAULT_IDLE_HEARTBEAT_S = 5.0
_DEFAULT_SCROLL_STEPS = 3
_MAX_PNG_DIMENSION = 16384
_MAX_INJECT_TEXT_LEN = 4096
_MAX_CAPTURE_TELEMETRY_RING = 256
_SAFE_KEY_NAME_RE = re.compile(r"^[A-Za-z0-9_+]+$")
_ENV_LOCK = threading.Lock()

_X11_BUTTON_MAP = {
    "left": 1,
    "middle": 2,
    "right": 3,
}

_X11_MODIFIER_KEYSYMS = {
    "ctrl": "Control_L",
    "control": "Control_L",
    "alt": "Alt_L",
    "shift": "Shift_L",
    "meta": "Super_L",
    "super": "Super_L",
    "win": "Super_L",
    "cmd": "Super_L",
}

_X11_KEY_ALIASES = {
    "enter": "Return",
    "return": "Return",
    "esc": "Escape",
    "escape": "Escape",
    "tab": "Tab",
    "space": "space",
    "backspace": "BackSpace",
    "delete": "Delete",
    "del": "Delete",
    "up": "Up",
    "down": "Down",
    "left": "Left",
    "right": "Right",
    "home": "Home",
    "end": "End",
    "pageup": "Page_Up",
    "page_up": "Page_Up",
    "pgup": "Page_Up",
    "pagedown": "Page_Down",
    "page_down": "Page_Down",
    "pgdn": "Page_Down",
    "insert": "Insert",
}

_MACOS_KEYCODES = {
    "return": 36,
    "enter": 36,
    "tab": 48,
    "space": 49,
    " ": 49,
    "backspace": 51,
    "escape": 53,
    "esc": 53,
    "delete": 117,
    "del": 117,
    "left": 123,
    "right": 124,
    "down": 125,
    "up": 126,
    "home": 115,
    "end": 119,
    "pageup": 116,
    "page_up": 116,
    "pagedown": 121,
    "page_down": 121,
    "ctrl": 59,
    "control": 59,
    "shift": 56,
    "alt": 58,
    "meta": 55,
    "cmd": 55,
    "super": 55,
    "a": 0, "b": 11, "c": 8, "d": 2, "e": 14, "f": 3, "g": 5, "h": 4, "i": 34,
    "j": 38, "k": 40, "l": 37, "m": 46, "n": 45, "o": 31, "p": 35, "q": 12,
    "r": 15, "s": 1, "t": 17, "u": 32, "v": 9, "w": 13, "x": 7, "y": 16, "z": 6,
    "0": 29, "1": 18, "2": 19, "3": 20, "4": 21, "5": 23, "6": 22, "7": 26, "8": 28, "9": 25,
}

_WIN_VK_MAP = {
    "backspace": 0x08,
    "tab": 0x09,
    "return": 0x0D,
    "enter": 0x0D,
    "shift": 0x10,
    "ctrl": 0x11,
    "control": 0x11,
    "alt": 0x12,
    "esc": 0x1B,
    "escape": 0x1B,
    "space": 0x20,
    "pageup": 0x21,
    "page_up": 0x21,
    "pagedown": 0x22,
    "page_down": 0x22,
    "end": 0x23,
    "home": 0x24,
    "left": 0x25,
    "up": 0x26,
    "right": 0x27,
    "down": 0x28,
    "insert": 0x2D,
    "delete": 0x2E,
    "del": 0x2E,
    "meta": 0x5B,
    "win": 0x5B,
    "super": 0x5B,
    "cmd": 0x5B,
}


def _png_chunk(chunk_type: bytes, data: bytes) -> bytes:
    crc = zlib.crc32(chunk_type)
    crc = zlib.crc32(data, crc) & 0xFFFFFFFF
    return struct.pack("!I", len(data)) + chunk_type + data + struct.pack("!I", crc)


def encode_rgb_or_bgra_to_png(
    raw: bytes | memoryview,
    width: int,
    height: int,
    *,
    pixel_format: str = "bgra",
    max_width: int = _DEFAULT_MAX_WIDTH,
    bytes_per_line: int | None = None,
    compression_level: int = 1,
) -> tuple[bytes, int, int]:
    """Encode packed RGB/BGR/RGBA/BGRA bytes into a valid PNG using pure stdlib (zlib + struct)."""
    if (
        isinstance(width, bool)
        or isinstance(height, bool)
        or not isinstance(width, int)
        or not isinstance(height, int)
        or width <= 0
        or height <= 0
    ):
        raise ValueError("Invalid frame dimensions")
    if width > _MAX_PNG_DIMENSION or height > _MAX_PNG_DIMENSION:
        raise ValueError(f"Frame dimensions exceed maximum {_MAX_PNG_DIMENSION}")
    if isinstance(max_width, bool) or not isinstance(max_width, int) or max_width <= 0:
        raise ValueError("max_width must be a positive integer")
    if bytes_per_line is not None and (isinstance(bytes_per_line, bool) or not isinstance(bytes_per_line, int)):
        raise ValueError("bytes_per_line must be an integer")
    fmt = str(pixel_format or "bgra").strip().lower()
    if fmt in ("bgra", "bgrx"):
        bpp = 4
        r_off, g_off, b_off = 2, 1, 0
    elif fmt in ("rgba", "rgbx"):
        bpp = 4
        r_off, g_off, b_off = 0, 1, 2
    elif fmt == "rgb":
        bpp = 3
        r_off, g_off, b_off = 0, 1, 2
    elif fmt == "bgr":
        bpp = 3
        r_off, g_off, b_off = 2, 1, 0
    else:
        raise ValueError(f"Unsupported pixel_format: {pixel_format!r}")

    stride = int(bytes_per_line) if bytes_per_line is not None else (width * bpp)
    if stride < width * bpp:
        raise ValueError("bytes_per_line smaller than row pixel width")
    view = raw if isinstance(raw, memoryview) else memoryview(raw)
    if view.nbytes < stride * height:
        raise ValueError(f"Raw frame too short: got {view.nbytes}, expected >= {stride * height}")

    step = 1
    if width > max_width:
        step = (width + max_width - 1) // max_width
    out_w = (width + step - 1) // step
    out_h = (height + step - 1) // step

    # Build filtered scanlines (filter byte 0 = None) as compact RGB (color type 2).
    raw_lines = bytearray((out_w * 3 + 1) * out_h)
    row_out_stride = out_w * 3 + 1
    pixel_step = step * bpp

    # Slice-assignment fast path extracts channels directly from C-contiguous bytes/memoryview.
    b_view = view if (view.format == "B" and view.ndim == 1) else view.cast("B")
    try:
        for oy in range(out_h):
            sy = oy * step
            src_start = sy * stride
            src_end = src_start + width * bpp
            dst_base = oy * row_out_stride
            raw_lines[dst_base] = 0
            if step == 1 and bpp == 3 and r_off == 0 and g_off == 1 and b_off == 2:
                raw_lines[dst_base + 1 : dst_base + row_out_stride] = b_view[src_start:src_end]
            else:
                rgb_base = dst_base + 1
                rgb_end = dst_base + row_out_stride
                raw_lines[rgb_base:rgb_end:3] = b_view[src_start + r_off : src_end : pixel_step]
                raw_lines[rgb_base + 1 : rgb_end : 3] = b_view[src_start + g_off : src_end : pixel_step]
                raw_lines[rgb_base + 2 : rgb_end : 3] = b_view[src_start + b_off : src_end : pixel_step]
    finally:
        if b_view is not view:
            b_view.release()

    ihdr = struct.pack("!IIBBBBB", out_w, out_h, 8, 2, 0, 0, 0)
    compressed = zlib.compress(raw_lines, level=max(0, min(9, int(compression_level))))
    png = b"".join(
        (
            _PNG_SIGNATURE,
            _png_chunk(b"IHDR", ihdr),
            _png_chunk(b"IDAT", compressed),
            _png_chunk(b"IEND", b""),
        )
    )
    return png, out_w, out_h


def _load_capture_driver() -> Any:
    import capture_driver

    return capture_driver


def _is_socket_nosymlink(path: Path) -> bool:
    try:
        if path.is_symlink():
            return False
        st = os.lstat(path)
        return stat.S_ISSOCK(st.st_mode)
    except OSError:
        return False


def _is_regular_nosymlink(path: Path) -> bool:
    try:
        if path.is_symlink():
            return False
        st = os.lstat(path)
        return stat.S_ISREG(st.st_mode)
    except OSError:
        return False


def _discover_linux_display_env() -> dict[str, str]:
    if not sys.platform.startswith("linux"):
        return {}
    if os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY"):
        return {}
    extra: dict[str, str] = {}
    uid = os.getuid() if hasattr(os, "getuid") else None
    runtime_dir = Path(os.environ.get("XDG_RUNTIME_DIR") or (f"/run/user/{uid}" if uid is not None else ""))
    if runtime_dir.is_dir():
        wl = sorted(
            p for p in runtime_dir.glob("wayland-*") if not p.name.endswith(".lock") and _is_socket_nosymlink(p)
        )
        if wl:
            extra["WAYLAND_DISPLAY"] = wl[0].name
    if "WAYLAND_DISPLAY" not in extra:
        x11_dir = Path("/tmp/.X11-unix")
        if x11_dir.is_dir():
            socks = sorted(
                (int(p.name[1:]), p)
                for p in x11_dir.iterdir()
                if p.name.startswith("X") and p.name[1:].isdigit() and _is_socket_nosymlink(p)
            )
            if socks:
                extra["DISPLAY"] = f":{socks[0][0]}"
    if extra:
        for cand in (
            Path(os.environ.get("XAUTHORITY") or "") if os.environ.get("XAUTHORITY") else None,
            Path.home() / ".Xauthority",
            runtime_dir / "gdm" / "Xauthority" if str(runtime_dir) else None,
        ):
            if cand is not None and _is_regular_nosymlink(cand):
                extra["XAUTHORITY"] = str(cand)
                break
    return extra


def _parse_ppm_p6_with_dims(data: bytes) -> tuple[bytes, int, int]:
    if not data.startswith(b"P6"):
        raise ValueError("Expected PPM P6 frame bytes")
    tokens: list[bytes] = []
    idx = 0
    n = len(data)
    while len(tokens) < 4 and idx < n:
        ch = data[idx : idx + 1]
        if ch in b" \t\r\n":
            idx += 1
            continue
        if ch == b"#":
            nl = data.find(b"\n", idx)
            idx = n if nl < 0 else nl + 1
            continue
        end = idx
        while end < n and data[end : end + 1] not in b" \t\r\n#":
            end += 1
        tokens.append(data[idx:end])
        idx = end
    if len(tokens) != 4:
        raise ValueError("Malformed PPM P6 header")
    w, h, maxval = int(tokens[1]), int(tokens[2]), int(tokens[3])
    if w <= 0 or h <= 0 or maxval != 255:
        raise ValueError("Unsupported PPM P6 dimensions/maxval")
    if idx < n and data[idx : idx + 1] in b" \t\r\n":
        idx += 1
    expected = w * h * 3
    pixels = data[idx : idx + expected]
    if len(pixels) != expected:
        raise ValueError("Truncated PPM P6 frame")
    return pixels, w, h


class DesktopFrameCapturer:
    """HUD-excluded OS screen capturer with SHA-256 idle link rest and pure-stdlib PNG encoding."""

    def __init__(
        self,
        *,
        max_width: int = _DEFAULT_MAX_WIDTH,
        idle_heartbeat_s: float = _DEFAULT_IDLE_HEARTBEAT_S,
        frame_provider: Callable[[str], Any] | None = None,
        hud_window_ids: list[str] | None = None,
        platform_name: str | None = None,
    ) -> None:
        self.max_width = max(64, int(max_width))
        self.idle_heartbeat_s = max(0.5, float(idle_heartbeat_s))
        self._frame_provider = frame_provider
        self._explicit_hud_ids = list(hud_window_ids or [])
        self.platform_name = (platform_name or platform.system()).strip().lower()
        self.last_frame_sha256: str = ""
        self.last_sent_ts: float = 0.0
        self.last_width: int = 0
        self.last_height: int = 0
        self._capture_telemetry_ring: collections.deque[dict[str, Any]] = collections.deque(
            maxlen=_MAX_CAPTURE_TELEMETRY_RING
        )
        self._lock = threading.Lock()

    def telemetry_summary(self) -> dict[str, Any]:
        with self._lock:
            return {
                "len": len(self._capture_telemetry_ring),
                "maxlen": self._capture_telemetry_ring.maxlen,
                "last": dict(self._capture_telemetry_ring[-1]) if self._capture_telemetry_ring else None,
            }

    def reset_idle_state(self) -> None:
        with self._lock:
            self.last_frame_sha256 = ""
            self.last_sent_ts = 0.0

    def get_screen_size(self) -> tuple[int, int]:
        if self.last_width > 0 and self.last_height > 0:
            return self.last_width, self.last_height
        if self.platform_name == "linux" and os.environ.get("DISPLAY"):
            try:
                cd = _load_capture_driver()
                return cd._x11_screen_size()
            except Exception:
                pass
        return (1920, 1080)

    def _capture_raw_os(self, display_id: str) -> tuple[bytes, int, int, str, int | None, str, bool]:
        """Return (raw_bytes, width, height, pixel_format, bytes_per_line, backend, hud_excluded)."""
        if self._frame_provider is not None:
            item = self._frame_provider(display_id)
            if isinstance(item, dict):
                raw = item["raw"]
                w = int(item["width"])
                h = int(item["height"])
                fmt = str(item.get("pixel_format") or "bgra")
                bpl = int(item["bytes_per_line"]) if item.get("bytes_per_line") is not None else None
                backend = str(item.get("backend") or "custom_provider")
                hud_excl = bool(item.get("hud_excluded", True))
                return raw, w, h, fmt, bpl, backend, hud_excl
            if isinstance(item, tuple) and len(item) >= 4:
                raw, w, h, fmt = item[:4]
                bpl = int(item[4]) if len(item) >= 5 and item[4] is not None else None
                return bytes(raw), int(w), int(h), str(fmt), bpl, "custom_provider", True
            raise ValueError("frame_provider must return dict or (raw, width, height, pixel_format)")

        cd = _load_capture_driver()
        plat = self.platform_name
        if plat == "linux":
            with _ENV_LOCK:
                extra = _discover_linux_display_env()
                saved_env: dict[str, str | None] = {}
                for k, v in extra.items():
                    if not os.environ.get(k):
                        saved_env[k] = os.environ.get(k)
                        os.environ[k] = v
                try:
                    if os.environ.get("WAYLAND_DISPLAY") and not os.environ.get("DISPLAY"):
                        hud_ids = list(self._explicit_hud_ids)
                        raw = cd.capture_wayland_pipewire(hud_window_ids=hud_ids, matched_hud_ids=hud_ids)
                        w, h = self._infer_dims(raw, bpp=3)
                        return raw, w, h, "rgb", w * 3, "wayland_pipewire", True
                    # X11 MIT-SHM with fallback to XGetImage root capture.
                    hud_ids = list(self._explicit_hud_ids)
                    try:
                        live_hud_ids = cd.discover_x11_hud_ids()
                        if live_hud_ids:
                            hud_ids = sorted(set(hud_ids) | set(live_hud_ids))
                    except Exception:
                        pass
                    hud_rects: list[tuple[int, int, int, int]] = []
                    if hud_ids:
                        hud_rects = cd.x11_hud_root_rects(hud_ids)
                    screen_w, screen_h = cd._x11_screen_size()
                    try:
                        with cd.capture_x11_mit_shm_view(writable=bool(hud_rects)) as mv:
                            if hud_rects:
                                bpp = mv.nbytes // (screen_w * screen_h)
                                cd.mask_hud_rects_in_place(
                                    mv,
                                    hud_rects,
                                    screen_w,
                                    screen_h,
                                    bytes_per_pixel=bpp,
                                )
                            raw = mv.tobytes()
                        bpp = len(raw) // (screen_w * screen_h)
                        fmt = "bgra" if bpp == 4 else "bgr"
                        return raw, screen_w, screen_h, fmt, screen_w * bpp, "x11_mit_shm", True
                    except Exception:
                        raw, bpl, bpp = cd._capture_x11_root_with_meta()
                        eff_bpp = bpp if bpp in (3, 4) else (bpl // screen_w)
                        if hud_rects:
                            buf = bytearray(raw)
                            mv = memoryview(buf)
                            try:
                                cd.mask_hud_rects_in_place(
                                    mv,
                                    hud_rects,
                                    screen_w,
                                    screen_h,
                                    bytes_per_line=bpl,
                                    bytes_per_pixel=eff_bpp,
                                )
                            finally:
                                mv.release()
                            raw = bytes(buf)
                        fmt = "bgra" if eff_bpp == 4 else "bgr"
                        return raw, screen_w, screen_h, fmt, bpl, "x11_root", True
                finally:
                    for k, prev in saved_env.items():
                        if prev is None:
                            os.environ.pop(k, None)
                        else:
                            os.environ[k] = prev

        if plat == "windows":
            hwnds = cd.resolve_win32_hud_hwnds(self._explicit_hud_ids) if self._explicit_hud_ids else []
            raw = cd.capture_win32_dib(hud_hwnds=hwnds)
            user32 = ctypes.windll.user32  # type: ignore[attr-defined]
            w = int(user32.GetSystemMetrics(0))
            h = int(user32.GetSystemMetrics(1))
            return raw, w, h, "bgra", w * 4, "win32_dib", True

        if plat in ("darwin", "macos"):
            hud_ids = list(self._explicit_hud_ids)
            raw = cd.capture_screencapturekit(hud_window_ids=hud_ids, matched_hud_ids=hud_ids)
            w, h = self._infer_dims(raw, bpp=4)
            return raw, w, h, "bgra", w * 4, "screencapturekit", True

        raise RuntimeError(f"Unsupported capture platform: {plat!r}")

    @staticmethod
    def _infer_dims(raw: bytes, *, bpp: int) -> tuple[int, int]:
        pixels = len(raw) // bpp
        if pixels == 1920 * 1080:
            return 1920, 1080
        if pixels == 1280 * 720:
            return 1280, 720
        if pixels == 2560 * 1440:
            return 2560, 1440
        if pixels == 3840 * 2160:
            return 3840, 2160
        if pixels <= 0:
            raise RuntimeError("Captured frame is empty")
        raise RuntimeError(f"Unable to infer screen dimensions from {len(raw)} bytes ({bpp} bpp)")

    def capture_frame(
        self,
        *,
        display_id: str = "display-0",
        force: bool = False,
        max_width: int | None = None,
    ) -> dict[str, Any]:
        ts_ms = int(time.time() * 1000)
        now_mono = time.monotonic()
        try:
            raw, src_w, src_h, fmt, bpl, backend, hud_excl = self._capture_raw_os(display_id)
        except Exception as exc:
            with self._lock:
                self._capture_telemetry_ring.append({
                    "ok": False,
                    "idle_unchanged": False,
                    "error_code": "FRAME_CAPTURE_FAILED",
                    "display_id": display_id,
                    "ts_ms": ts_ms,
                })
            return {
                "ok": False,
                "error_code": "FRAME_CAPTURE_FAILED",
                "error": str(exc),
                "display_id": display_id,
                "hud_excluded": True,
                "ts_ms": ts_ms,
            }
        sha = hashlib.sha256(raw).hexdigest()
        with self._lock:
            self.last_width = src_w
            self.last_height = src_h
            if (
                not force
                and self.last_frame_sha256 == sha
                and self.last_sent_ts > 0.0
                and (now_mono - self.last_sent_ts) < self.idle_heartbeat_s
            ):
                self._capture_telemetry_ring.append({
                    "ok": True,
                    "idle_unchanged": True,
                    "display_id": display_id,
                    "backend": backend,
                    "width": src_w,
                    "height": src_h,
                    "png_bytes": 0,
                    "ts_ms": ts_ms,
                })
                return {
                    "ok": True,
                    "idle_unchanged": True,
                    "display_id": display_id,
                    "frame_sha256": sha,
                    "hud_excluded": hud_excl,
                    "backend": backend,
                    "width": src_w,
                    "height": src_h,
                    "ts_ms": ts_ms,
                }
        eff_max_w = int(max_width) if max_width is not None else self.max_width
        png_bytes, out_w, out_h = encode_rgb_or_bgra_to_png(
            raw,
            src_w,
            src_h,
            pixel_format=fmt,
            max_width=eff_max_w,
            bytes_per_line=bpl,
        )
        with self._lock:
            self.last_frame_sha256 = sha
            self.last_sent_ts = now_mono
            self._capture_telemetry_ring.append({
                "ok": True,
                "idle_unchanged": False,
                "display_id": display_id,
                "backend": backend,
                "width": out_w,
                "height": out_h,
                "png_bytes": len(png_bytes),
                "ts_ms": ts_ms,
            })
        return {
            "ok": True,
            "frame_b64": base64.b64encode(png_bytes).decode("ascii"),
            "mime_type": "image/png",
            "width": out_w,
            "height": out_h,
            "source_width": src_w,
            "source_height": src_h,
            "frame_sha256": sha,
            "hud_excluded": hud_excl,
            "backend": backend,
            "idle_unchanged": False,
            "display_id": display_id,
            "ts_ms": ts_ms,
        }

    def close(self) -> None:
        self.reset_idle_state()


def _clamp_norm(val: Any, default: float = 0.5) -> float:
    try:
        f = float(val)
    except (TypeError, ValueError):
        return default
    if f < 0.0:
        return 0.0
    if f > 1.0:
        return 1.0
    return f


def _map_norm_to_px(
    norm_x: Any,
    norm_y: Any,
    width: int,
    height: int,
    origin_x: int = 0,
    origin_y: int = 0,
) -> tuple[int, int]:
    nx = _clamp_norm(norm_x, 0.5)
    ny = _clamp_norm(norm_y, 0.5)
    w = max(1, int(width))
    h = max(1, int(height))
    px = int(origin_x) + min(w - 1, max(0, int(round(nx * (w - 1)))))
    py = int(origin_y) + min(h - 1, max(0, int(round(ny * (h - 1)))))
    return px, py


def _normalize_modifiers(raw_mods: Any) -> list[str]:
    if not raw_mods:
        return []
    if isinstance(raw_mods, str):
        parts = [p.strip().lower() for p in raw_mods.replace("+", ",").split(",") if p.strip()]
    elif isinstance(raw_mods, (list, tuple)):
        parts = [str(p).strip().lower() for p in raw_mods if str(p).strip()]
    else:
        return []
    out: list[str] = []
    for m in parts:
        if m in _X11_MODIFIER_KEYSYMS and m not in out:
            out.append(m)
    return out


_ANDROID_KEYCODE_TO_DESKTOP_KEY: dict[str, str] = {
    "4": "Escape",
    "19": "Up",
    "20": "Down",
    "21": "Left",
    "22": "Right",
    "61": "Tab",
    "62": "space",
    "66": "Return",
    "67": "BackSpace",
    "92": "Page_Up",
    "93": "Page_Down",
    "111": "Escape",
    "112": "Delete",
    "122": "Home",
    "123": "End",
    "131": "F1",
    "132": "F2",
    "133": "F3",
    "134": "F4",
    "135": "F5",
    "136": "F6",
    "137": "F7",
    "138": "F8",
    "139": "F9",
    "140": "F10",
    "141": "F11",
    "142": "F12",
}


class DesktopOsInputInjector:
    """Real OS pointer/keyboard injector (X11/XTest + xdotool, Win32 SendInput, macOS CoreGraphics)."""

    def __init__(
        self,
        *,
        platform_name: str | None = None,
        screen_size_fn: Callable[[], tuple[int, int]] | None = None,
        xdotool_runner: Callable[..., Any] | None = None,
    ) -> None:
        self.platform_name = (platform_name or platform.system()).strip().lower()
        self._screen_size_fn = screen_size_fn
        self._xdotool_runner = xdotool_runner
        self._lock = threading.Lock()
        self._x11_lib: Any = None
        self._xtst_lib: Any = None
        self._x11_display_name: str = ""
        self._x11_display: int | None = None
        self._x11_screen: int = 0
        self._x11_load_failed: bool = False

    def _close_x11_locked(self) -> None:
        if self._x11_display and self._x11_lib is not None:
            try:
                self._x11_lib.XCloseDisplay(ctypes.c_void_p(self._x11_display))
            except Exception:
                pass
        self._x11_display = None
        self._x11_display_name = ""

    def close(self) -> None:
        with self._lock:
            self._close_x11_locked()

    def _ensure_x11_locked(self) -> tuple[Any, Any, ctypes.c_void_p, int] | None:
        if self._x11_load_failed:
            return None
        with _ENV_LOCK:
            extra = _discover_linux_display_env()
            disp_name = os.environ.get("DISPLAY") or extra.get("DISPLAY") or ""
            xauth_override = extra.get("XAUTHORITY") if not os.environ.get("XAUTHORITY") else None
        if not disp_name:
            return None
        if self._x11_lib is None or self._xtst_lib is None:
            x11_name = ctypes.util.find_library("X11") or "libX11.so.6"
            xtst_name = ctypes.util.find_library("Xtst") or "libXtst.so.6"
            try:
                x11 = ctypes.CDLL(x11_name)
                xtst = ctypes.CDLL(xtst_name)
            except OSError:
                self._x11_load_failed = True
                return None
            x11.XOpenDisplay.argtypes = [ctypes.c_char_p]
            x11.XOpenDisplay.restype = ctypes.c_void_p
            x11.XCloseDisplay.argtypes = [ctypes.c_void_p]
            x11.XCloseDisplay.restype = ctypes.c_int
            x11.XDefaultScreen.argtypes = [ctypes.c_void_p]
            x11.XDefaultScreen.restype = ctypes.c_int
            x11.XDisplayWidth.argtypes = [ctypes.c_void_p, ctypes.c_int]
            x11.XDisplayWidth.restype = ctypes.c_int
            x11.XDisplayHeight.argtypes = [ctypes.c_void_p, ctypes.c_int]
            x11.XDisplayHeight.restype = ctypes.c_int
            x11.XFlush.argtypes = [ctypes.c_void_p]
            x11.XFlush.restype = ctypes.c_int
            x11.XStringToKeysym.argtypes = [ctypes.c_char_p]
            x11.XStringToKeysym.restype = ctypes.c_ulong
            x11.XKeysymToKeycode.argtypes = [ctypes.c_void_p, ctypes.c_ulong]
            x11.XKeysymToKeycode.restype = ctypes.c_ubyte
            xtst.XTestFakeMotionEvent.argtypes = [
                ctypes.c_void_p, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_ulong
            ]
            xtst.XTestFakeMotionEvent.restype = ctypes.c_int
            xtst.XTestFakeButtonEvent.argtypes = [
                ctypes.c_void_p, ctypes.c_uint, ctypes.c_int, ctypes.c_ulong
            ]
            xtst.XTestFakeButtonEvent.restype = ctypes.c_int
            xtst.XTestFakeKeyEvent.argtypes = [
                ctypes.c_void_p, ctypes.c_uint, ctypes.c_int, ctypes.c_ulong
            ]
            xtst.XTestFakeKeyEvent.restype = ctypes.c_int
            self._x11_lib = x11
            self._xtst_lib = xtst

        if self._x11_display is None or self._x11_display_name != disp_name:
            self._close_x11_locked()
            with _ENV_LOCK:
                prev_xauth = os.environ.get("XAUTHORITY")
                if xauth_override and not prev_xauth:
                    os.environ["XAUTHORITY"] = xauth_override
                try:
                    ptr = self._x11_lib.XOpenDisplay(disp_name.encode("utf-8"))
                finally:
                    if xauth_override and not prev_xauth:
                        os.environ.pop("XAUTHORITY", None)
            if not ptr:
                return None
            self._x11_display = int(ptr)
            self._x11_display_name = disp_name
            self._x11_screen = int(self._x11_lib.XDefaultScreen(ctypes.c_void_p(self._x11_display)))
        return self._x11_lib, self._xtst_lib, ctypes.c_void_p(self._x11_display), self._x11_screen

    def _x11_char_to_keysym(self, ch: str) -> tuple[int, bool]:
        cp = ord(ch)
        if 0x20 <= cp <= 0x7E:
            need_shift = ch.isupper() or ch in '~!@#$%^&*()_+{}|:"<>?'
            return cp, need_shift
        if ch == "\n":
            return 0xFF0D, False
        if ch == "\t":
            return 0xFF09, False
        return 0x01000000 | cp, False

    def _x11_resolve_keysym(self, x11: Any, key_name: str) -> int:
        raw = str(key_name or "").strip()
        if not raw:
            return 0
        alias = _X11_KEY_ALIASES.get(raw.lower())
        sym_name = alias or (raw if len(raw) > 1 else None)
        if sym_name is not None:
            sym = int(x11.XStringToKeysym(sym_name.encode("ascii", "ignore")))
            if sym:
                return sym
        if len(raw) == 1:
            return self._x11_char_to_keysym(raw)[0]
        return 0

    def _resolve_screen_size(self, event: dict[str, Any]) -> tuple[int, int, int, int]:
        rect = event.get("display_rect")
        if isinstance(rect, dict):
            w = max(1, int(rect.get("width", 1920)))
            h = max(1, int(rect.get("height", 1080)))
            ox = int(rect.get("origin_x", 0))
            oy = int(rect.get("origin_y", 0))
            return ox, oy, w, h
        if self._screen_size_fn is not None:
            w, h = self._screen_size_fn()
            return 0, 0, max(1, int(w)), max(1, int(h))
        if self.platform_name == "linux":
            with self._lock:
                ctx = self._ensure_x11_locked()
                if ctx is not None:
                    x11, _xtst, dpy, scr = ctx
                    return 0, 0, max(1, int(x11.XDisplayWidth(dpy, scr))), max(1, int(x11.XDisplayHeight(dpy, scr)))
        if self.platform_name == "windows":
            try:
                user32 = ctypes.windll.user32  # type: ignore[attr-defined]
                return 0, 0, max(1, int(user32.GetSystemMetrics(0))), max(1, int(user32.GetSystemMetrics(1)))
            except Exception:
                pass
        return 0, 0, 1920, 1080

    def inject(self, event: dict[str, Any]) -> dict[str, Any]:
        action = str(event.get("action") or "move").strip().lower()
        button = str(event.get("button") or "left").strip().lower()
        if action == "right_click":
            action = "click"
            button = "right"
        elif action == "middle_click":
            action = "click"
            button = "middle"
        elif action == "double_tap":
            action = "double_click"
        elif action == "enter":
            action = "key"
            event = {**event, "key": event.get("key") or "Return"}
        elif action == "delete":
            action = "key"
            event = {**event, "key": event.get("key") or "BackSpace"}
        elif action == "back":
            action = "key"
            event = {**event, "key": event.get("key") or "Escape"}
        if button not in _X11_BUTTON_MAP:
            button = "left"
        ox, oy, w, h = self._resolve_screen_size(event)
        px, py = _map_norm_to_px(event.get("norm_x", 0.5), event.get("norm_y", 0.5), w, h, ox, oy)
        if event.get("px") is not None and event.get("py") is not None:
            px, py = int(event["px"]), int(event["py"])
        raw_end_x = event.get("end_norm_x")
        if raw_end_x is None:
            raw_end_x = event.get("norm_x2", event.get("to_norm_x", event.get("norm_x", 0.5)))
        raw_end_y = event.get("end_norm_y")
        if raw_end_y is None:
            raw_end_y = event.get("norm_y2", event.get("to_norm_y", event.get("norm_y", 0.5)))
        end_px, end_py = _map_norm_to_px(raw_end_x, raw_end_y, w, h, ox, oy)
        dx = int(event.get("delta_x", 0) or 0)
        dy = int(event.get("delta_y", 0) or 0)
        key_name = str(event.get("key") or "").strip()
        if not key_name:
            raw_kc = str(event.get("keycode") or "").strip()
            if raw_kc:
                key_name = _ANDROID_KEYCODE_TO_DESKTOP_KEY.get(raw_kc, raw_kc)
        raw_mods: list[str] = []
        if isinstance(event.get("modifiers"), (list, tuple)):
            raw_mods.extend(str(m) for m in event["modifiers"])
        for flag_key, mod_name in (
            ("ctrl", "ctrl"),
            ("alt", "alt"),
            ("shift", "shift"),
            ("super", "super"),
            ("meta", "super"),
            ("cmd", "super"),
        ):
            if event.get(flag_key) is True:
                raw_mods.append(mod_name)
        modifiers = _normalize_modifiers(raw_mods)
        text = str(event.get("text") or "")

        if self.platform_name == "linux":
            return self._inject_linux(action, button, px, py, end_px, end_py, dx, dy, key_name, modifiers, text)
        if self.platform_name == "windows":
            return self._inject_windows(action, button, px, py, end_px, end_py, dx, dy, key_name, modifiers, text, w, h)
        if self.platform_name in ("darwin", "macos"):
            return self._inject_macos(action, button, px, py, end_px, end_py, dx, dy, key_name, modifiers, text)
        return {
            "ok": False,
            "injected": False,
            "error_code": "UNSUPPORTED_PLATFORM",
            "error": f"No OS input injector for {self.platform_name!r}",
        }

    def _inject_linux(
        self,
        action: str,
        button: str,
        px: int,
        py: int,
        end_px: int,
        end_py: int,
        dx: int,
        dy: int,
        key_name: str,
        modifiers: list[str],
        text: str,
    ) -> dict[str, Any]:
        btn_code = _X11_BUTTON_MAP[button]
        with self._lock:
            ctx = self._ensure_x11_locked()
            if ctx is not None:
                x11, xtst, dpy, scr = ctx
                try:
                    if action == "move":
                        xtst.XTestFakeMotionEvent(dpy, scr, px, py, 0)
                    elif action in ("tap", "click"):
                        xtst.XTestFakeMotionEvent(dpy, scr, px, py, 0)
                        xtst.XTestFakeButtonEvent(dpy, btn_code, 1, 0)
                        xtst.XTestFakeButtonEvent(dpy, btn_code, 0, 0)
                    elif action == "double_click":
                        xtst.XTestFakeMotionEvent(dpy, scr, px, py, 0)
                        for _ in range(2):
                            xtst.XTestFakeButtonEvent(dpy, btn_code, 1, 0)
                            xtst.XTestFakeButtonEvent(dpy, btn_code, 0, 0)
                            x11.XFlush(dpy)
                            time.sleep(0.04)
                    elif action == "long_press":
                        xtst.XTestFakeMotionEvent(dpy, scr, px, py, 0)
                        xtst.XTestFakeButtonEvent(dpy, btn_code, 1, 0)
                        x11.XFlush(dpy)
                        time.sleep(0.45)
                        xtst.XTestFakeButtonEvent(dpy, btn_code, 0, 0)
                    elif action in ("drag", "swipe"):
                        xtst.XTestFakeMotionEvent(dpy, scr, px, py, 0)
                        xtst.XTestFakeButtonEvent(dpy, btn_code, 1, 0)
                        x11.XFlush(dpy)
                        steps = 8
                        for i in range(1, steps + 1):
                            ix = px + ((end_px - px) * i) // steps
                            iy = py + ((end_py - py) * i) // steps
                            xtst.XTestFakeMotionEvent(dpy, scr, ix, iy, 0)
                            x11.XFlush(dpy)
                            time.sleep(0.01)
                        xtst.XTestFakeButtonEvent(dpy, btn_code, 0, 0)
                    elif action == "scroll":
                        xtst.XTestFakeMotionEvent(dpy, scr, px, py, 0)
                        if dy != 0:
                            v_btn = 4 if dy < 0 else 5
                            for _ in range(min(20, max(1, abs(dy) // 40 or _DEFAULT_SCROLL_STEPS))):
                                xtst.XTestFakeButtonEvent(dpy, v_btn, 1, 0)
                                xtst.XTestFakeButtonEvent(dpy, v_btn, 0, 0)
                        if dx != 0:
                            h_btn = 6 if dx < 0 else 7
                            for _ in range(min(20, max(1, abs(dx) // 40 or _DEFAULT_SCROLL_STEPS))):
                                xtst.XTestFakeButtonEvent(dpy, h_btn, 1, 0)
                                xtst.XTestFakeButtonEvent(dpy, h_btn, 0, 0)
                    elif action in ("key", "hotkey"):
                        sym = self._x11_resolve_keysym(x11, key_name)
                        kc = int(x11.XKeysymToKeycode(dpy, sym)) if sym else 0
                        if not kc:
                            return {
                                "ok": False,
                                "injected": False,
                                "backend": "x11_xtest",
                                "action": action,
                                "error_code": "UNKNOWN_KEYSYM",
                                "error": f"Unknown X11 key: {key_name!r}",
                            }
                        mod_kcs: list[int] = []
                        try:
                            for mod in modifiers:
                                msym = int(x11.XStringToKeysym(_X11_MODIFIER_KEYSYMS[mod].encode("ascii")))
                                mkc = int(x11.XKeysymToKeycode(dpy, msym)) if msym else 0
                                if mkc:
                                    xtst.XTestFakeKeyEvent(dpy, mkc, 1, 0)
                                    mod_kcs.append(mkc)
                            xtst.XTestFakeKeyEvent(dpy, kc, 1, 0)
                            xtst.XTestFakeKeyEvent(dpy, kc, 0, 0)
                        finally:
                            for mkc in reversed(mod_kcs):
                                try:
                                    xtst.XTestFakeKeyEvent(dpy, mkc, 0, 0)
                                except Exception:
                                    pass
                    elif action == "text":
                        shift_sym = int(x11.XStringToKeysym(b"Shift_L"))
                        shift_kc = int(x11.XKeysymToKeycode(dpy, shift_sym)) if shift_sym else 0
                        for ch in text:
                            sym, need_shift = self._x11_char_to_keysym(ch)
                            kc = int(x11.XKeysymToKeycode(dpy, sym)) if sym else 0
                            if not kc:
                                continue
                            shift_down = False
                            try:
                                if need_shift and shift_kc:
                                    xtst.XTestFakeKeyEvent(dpy, shift_kc, 1, 0)
                                    shift_down = True
                                xtst.XTestFakeKeyEvent(dpy, kc, 1, 0)
                                xtst.XTestFakeKeyEvent(dpy, kc, 0, 0)
                            finally:
                                if shift_down:
                                    try:
                                        xtst.XTestFakeKeyEvent(dpy, shift_kc, 0, 0)
                                    except Exception:
                                        pass
                    else:
                        return {
                            "ok": False,
                            "injected": False,
                            "backend": "x11_xtest",
                            "action": action,
                            "error_code": "UNSUPPORTED_ACTION",
                            "error": f"Unsupported action: {action!r}",
                        }
                    x11.XFlush(dpy)
                    return {
                        "ok": True,
                        "injected": True,
                        "backend": "x11_xtest",
                        "action": action,
                        "px": px,
                        "py": py,
                    }
                except Exception as exc:
                    self._close_x11_locked()
                    return {
                        "ok": False,
                        "injected": False,
                        "backend": "x11_xtest",
                        "action": action,
                        "error_code": "XTEST_INJECT_FAILED",
                        "error": str(exc),
                    }

        return self._inject_xdotool(action, btn_code, px, py, end_px, end_py, dx, dy, key_name, modifiers, text)

    def _inject_xdotool(
        self,
        action: str,
        btn_code: int,
        px: int,
        py: int,
        end_px: int,
        end_py: int,
        dx: int,
        dy: int,
        key_name: str,
        modifiers: list[str],
        text: str,
    ) -> dict[str, Any]:
        xdotool = shutil.which("xdotool") if self._xdotool_runner is None else "xdotool"
        if not xdotool:
            return {
                "ok": False,
                "injected": False,
                "backend": "none",
                "action": action,
                "error_code": "INPUT_BACKEND_UNAVAILABLE",
                "error": "Neither X11/XTest nor xdotool is available",
            }
        cmds: list[list[str]] = []
        if action == "move":
            cmds.append([xdotool, "mousemove", str(px), str(py)])
        elif action in ("tap", "click"):
            cmds.append([xdotool, "mousemove", str(px), str(py), "click", str(btn_code)])
        elif action == "double_click":
            cmds.append([xdotool, "mousemove", str(px), str(py), "click", "--repeat", "2", str(btn_code)])
        elif action == "long_press":
            cmds.append([xdotool, "mousemove", str(px), str(py), "mousedown", str(btn_code)])
            cmds.append([xdotool, "sleep", "0.45"])
            cmds.append([xdotool, "mouseup", str(btn_code)])
        elif action in ("drag", "swipe"):
            cmds.append([xdotool, "mousemove", str(px), str(py), "mousedown", str(btn_code)])
            cmds.append([xdotool, "mousemove", str(end_px), str(end_py), "mouseup", str(btn_code)])
        elif action == "scroll":
            cmds.append([xdotool, "mousemove", str(px), str(py)])
            if dy != 0:
                v_btn = "4" if dy < 0 else "5"
                cmds.append([xdotool, "click", "--repeat", str(min(20, max(1, abs(dy) // 40 or _DEFAULT_SCROLL_STEPS))), v_btn])
            if dx != 0:
                h_btn = "6" if dx < 0 else "7"
                cmds.append([xdotool, "click", "--repeat", str(min(20, max(1, abs(dx) // 40 or _DEFAULT_SCROLL_STEPS))), h_btn])
        elif action in ("key", "hotkey"):
            if not key_name or not _SAFE_KEY_NAME_RE.fullmatch(key_name):
                return {
                    "ok": False,
                    "injected": False,
                    "backend": "xdotool",
                    "action": action,
                    "error_code": "INVALID_KEY_NAME",
                    "error": f"Rejected unsafe key name: {key_name!r}",
                }
            resolved_key = _X11_KEY_ALIASES.get(key_name.lower(), key_name)
            if not resolved_key or not _SAFE_KEY_NAME_RE.fullmatch(resolved_key):
                return {
                    "ok": False,
                    "injected": False,
                    "backend": "xdotool",
                    "action": action,
                    "error_code": "INVALID_KEY_NAME",
                    "error": f"Rejected unsafe resolved key name: {resolved_key!r}",
                }
            parts = [*[_X11_MODIFIER_KEYSYMS[m] for m in modifiers], resolved_key]
            combo = "+".join(p for p in parts if p)
            cmds.append([xdotool, "key", "--clearmodifiers", "--", combo])
        elif action == "text":
            if len(text) > _MAX_INJECT_TEXT_LEN:
                return {
                    "ok": False,
                    "injected": False,
                    "backend": "xdotool",
                    "action": action,
                    "error_code": "TEXT_TOO_LONG",
                    "error": f"Text length {len(text)} exceeds maximum {_MAX_INJECT_TEXT_LEN}",
                }
            cmds.append([xdotool, "type", "--clearmodifiers", "--delay", "2", "--", text])
        else:
            return {
                "ok": False,
                "injected": False,
                "backend": "xdotool",
                "action": action,
                "error_code": "UNSUPPORTED_ACTION",
                "error": f"Unsupported action: {action!r}",
            }

        runner = self._xdotool_runner or subprocess.run
        with _ENV_LOCK:
            sub_env = dict(os.environ)
            extra = _discover_linux_display_env()
        for k, v in extra.items():
            if not sub_env.get(k):
                sub_env[k] = v
        for argv in cmds:
            try:
                proc = runner(argv, env=sub_env, capture_output=True, text=True, timeout=5.0, check=False)
            except subprocess.TimeoutExpired:
                return {
                    "ok": False,
                    "injected": False,
                    "backend": "xdotool",
                    "action": action,
                    "error_code": "UNKNOWN_NO_RETRY",
                    "error": "xdotool command timed out; input state unknown",
                }
            if int(getattr(proc, "returncode", 1)) != 0:
                return {
                    "ok": False,
                    "injected": False,
                    "backend": "xdotool",
                    "action": action,
                    "error_code": "XDOTOOL_FAILED",
                    "error": (getattr(proc, "stderr", "") or "")[:200],
                }
        return {"ok": True, "injected": True, "backend": "xdotool", "action": action, "px": px, "py": py}

    def _inject_windows(
        self,
        action: str,
        button: str,
        px: int,
        py: int,
        end_px: int,
        end_py: int,
        dx: int,
        dy: int,
        key_name: str,
        modifiers: list[str],
        text: str,
        width: int,
        height: int,
    ) -> dict[str, Any]:
        if sys.platform != "win32":
            return {"ok": False, "injected": False, "backend": "win32_sendinput", "error_code": "INPUT_BACKEND_UNAVAILABLE"}
        MOUSEEVENTF_MOVE = 0x0001
        MOUSEEVENTF_LEFTDOWN = 0x0002
        MOUSEEVENTF_LEFTUP = 0x0004
        MOUSEEVENTF_RIGHTDOWN = 0x0008
        MOUSEEVENTF_RIGHTUP = 0x0010
        MOUSEEVENTF_MIDDLEDOWN = 0x0020
        MOUSEEVENTF_MIDDLEUP = 0x0040
        MOUSEEVENTF_WHEEL = 0x0800
        MOUSEEVENTF_HWHEEL = 0x01000
        MOUSEEVENTF_ABSOLUTE = 0x8000
        KEYEVENTF_KEYUP = 0x0002
        KEYEVENTF_UNICODE = 0x0004

        class _MOUSEINPUT(ctypes.Structure):
            _fields_ = [
                ("dx", ctypes.c_long),
                ("dy", ctypes.c_long),
                ("mouseData", ctypes.c_ulong),
                ("dwFlags", ctypes.c_ulong),
                ("time", ctypes.c_ulong),
                ("dwExtraInfo", ctypes.c_size_t),
            ]

        class _KEYBDINPUT(ctypes.Structure):
            _fields_ = [
                ("wVk", ctypes.c_ushort),
                ("wScan", ctypes.c_ushort),
                ("dwFlags", ctypes.c_ulong),
                ("time", ctypes.c_ulong),
                ("dwExtraInfo", ctypes.c_size_t),
            ]

        class _HARDWAREINPUT(ctypes.Structure):
            _fields_ = [("uMsg", ctypes.c_ulong), ("wParamL", ctypes.c_ushort), ("wParamH", ctypes.c_ushort)]

        class _INPUTUNION(ctypes.Union):
            _fields_ = [("mi", _MOUSEINPUT), ("ki", _KEYBDINPUT), ("hi", _HARDWAREINPUT)]

        class _INPUT(ctypes.Structure):
            _anonymous_ = ("u",)
            _fields_ = [("type", ctypes.c_ulong), ("u", _INPUTUNION)]

        user32 = ctypes.windll.user32  # type: ignore[attr-defined]

        def _abs(x: int, y: int) -> tuple[int, int]:
            return int(x * 65535 / max(1, width - 1)), int(y * 65535 / max(1, height - 1))

        def _send(events: list[_INPUT]) -> None:
            arr = (_INPUT * len(events))(*events)
            user32.SendInput(len(events), arr, ctypes.sizeof(_INPUT))

        def _mouse(x: int, y: int, flags: int, data: int = 0) -> _INPUT:
            ax, ay = _abs(x, y)
            ev = _INPUT()
            ev.type = 0
            ev.mi = _MOUSEINPUT(ax, ay, data & 0xFFFFFFFF, flags | MOUSEEVENTF_ABSOLUTE, 0, 0)
            return ev

        def _key_vk(vk: int, up: bool = False) -> _INPUT:
            ev = _INPUT()
            ev.type = 1
            ev.ki = _KEYBDINPUT(vk, 0, KEYEVENTF_KEYUP if up else 0, 0, 0)
            return ev

        def _key_uni(code_unit: int, up: bool = False) -> _INPUT:
            ev = _INPUT()
            ev.type = 1
            ev.ki = _KEYBDINPUT(0, code_unit, KEYEVENTF_UNICODE | (KEYEVENTF_KEYUP if up else 0), 0, 0)
            return ev

        down_f, up_f = {
            "left": (MOUSEEVENTF_LEFTDOWN, MOUSEEVENTF_LEFTUP),
            "right": (MOUSEEVENTF_RIGHTDOWN, MOUSEEVENTF_RIGHTUP),
            "middle": (MOUSEEVENTF_MIDDLEDOWN, MOUSEEVENTF_MIDDLEUP),
        }[button]

        if action == "move":
            _send([_mouse(px, py, MOUSEEVENTF_MOVE)])
        elif action in ("tap", "click"):
            _send([_mouse(px, py, MOUSEEVENTF_MOVE), _mouse(px, py, down_f), _mouse(px, py, up_f)])
        elif action == "double_click":
            _send([
                _mouse(px, py, MOUSEEVENTF_MOVE),
                _mouse(px, py, down_f), _mouse(px, py, up_f),
                _mouse(px, py, down_f), _mouse(px, py, up_f),
            ])
        elif action == "long_press":
            _send([_mouse(px, py, MOUSEEVENTF_MOVE), _mouse(px, py, down_f)])
            time.sleep(0.45)
            _send([_mouse(px, py, up_f)])
        elif action in ("drag", "swipe"):
            _send([_mouse(px, py, MOUSEEVENTF_MOVE), _mouse(px, py, down_f), _mouse(end_px, end_py, MOUSEEVENTF_MOVE), _mouse(end_px, end_py, up_f)])
        elif action == "scroll":
            WHEEL_DELTA = 120
            evs = [_mouse(px, py, MOUSEEVENTF_MOVE)]
            if dy != 0:
                evs.append(_mouse(px, py, MOUSEEVENTF_WHEEL, -dy * WHEEL_DELTA))
            if dx != 0:
                evs.append(_mouse(px, py, MOUSEEVENTF_HWHEEL, dx * WHEEL_DELTA))
            _send(evs)
        elif action in ("key", "hotkey"):
            vk = _WIN_VK_MAP.get(key_name.lower())
            if vk is None and len(key_name) == 1:
                vk = ord(key_name.upper())
            if vk is None:
                return {"ok": False, "injected": False, "backend": "win32_sendinput", "error_code": "UNKNOWN_KEY"}
            evs = [_key_vk(_WIN_VK_MAP[m], False) for m in modifiers if m in _WIN_VK_MAP]
            evs.extend([_key_vk(vk, False), _key_vk(vk, True)])
            evs.extend([_key_vk(_WIN_VK_MAP[m], True) for m in reversed(modifiers) if m in _WIN_VK_MAP])
            _send(evs)
        elif action == "text":
            evs: list[_INPUT] = []
            for ch in text:
                raw_u16 = ch.encode("utf-16-le")
                for i in range(0, len(raw_u16), 2):
                    unit = int.from_bytes(raw_u16[i : i + 2], "little")
                    evs.append(_key_uni(unit, False))
                    evs.append(_key_uni(unit, True))
            if evs:
                _send(evs)
        else:
            return {"ok": False, "injected": False, "backend": "win32_sendinput", "error_code": "UNSUPPORTED_ACTION"}
        return {"ok": True, "injected": True, "backend": "win32_sendinput", "action": action, "px": px, "py": py}

    def _inject_macos(
        self,
        action: str,
        button: str,
        px: int,
        py: int,
        end_px: int,
        end_py: int,
        dx: int,
        dy: int,
        key_name: str,
        modifiers: list[str],
        text: str,
    ) -> dict[str, Any]:
        if sys.platform != "darwin":
            return {"ok": False, "injected": False, "backend": "macos_coregraphics", "error_code": "INPUT_BACKEND_UNAVAILABLE"}

        class _CGPoint(ctypes.Structure):
            _fields_ = [("x", ctypes.c_double), ("y", ctypes.c_double)]

        cg = ctypes.CDLL("/System/Library/Frameworks/CoreGraphics.framework/CoreGraphics")
        cg.CGEventCreateMouseEvent.argtypes = [ctypes.c_void_p, ctypes.c_uint32, _CGPoint, ctypes.c_uint32]
        cg.CGEventCreateMouseEvent.restype = ctypes.c_void_p
        cg.CGEventCreateKeyboardEvent.argtypes = [ctypes.c_void_p, ctypes.c_uint16, ctypes.c_bool]
        cg.CGEventCreateKeyboardEvent.restype = ctypes.c_void_p
        cg.CGEventPost.argtypes = [ctypes.c_uint32, ctypes.c_void_p]
        cg.CFRelease.argtypes = [ctypes.c_void_p]

        kCGHIDEventTap = 0
        kCGEventLeftMouseDown, kCGEventLeftMouseUp = 1, 2
        kCGEventRightMouseDown, kCGEventRightMouseUp = 3, 4
        kCGEventMouseMoved = 5
        kCGEventOtherMouseDown, kCGEventOtherMouseUp = 25, 26
        down_t, up_t, btn_n = {
            "left": (kCGEventLeftMouseDown, kCGEventLeftMouseUp, 0),
            "right": (kCGEventRightMouseDown, kCGEventRightMouseUp, 1),
            "middle": (kCGEventOtherMouseDown, kCGEventOtherMouseUp, 2),
        }[button]

        def _post_mouse(ev_type: int, x: int, y: int) -> None:
            ev = cg.CGEventCreateMouseEvent(None, ev_type, _CGPoint(float(x), float(y)), btn_n)
            if ev:
                cg.CGEventPost(kCGHIDEventTap, ev)
                cg.CFRelease(ev)

        def _post_key(code: int, down: bool) -> None:
            ev = cg.CGEventCreateKeyboardEvent(None, code, down)
            if ev:
                cg.CGEventPost(kCGHIDEventTap, ev)
                cg.CFRelease(ev)

        if action == "move":
            _post_mouse(kCGEventMouseMoved, px, py)
        elif action in ("tap", "click"):
            _post_mouse(down_t, px, py)
            _post_mouse(up_t, px, py)
        elif action == "double_click":
            for _ in range(2):
                _post_mouse(down_t, px, py)
                _post_mouse(up_t, px, py)
        elif action == "long_press":
            _post_mouse(down_t, px, py)
            time.sleep(0.45)
            _post_mouse(up_t, px, py)
        elif action in ("drag", "swipe"):
            _post_mouse(down_t, px, py)
            _post_mouse(kCGEventMouseMoved, end_px, end_py)
            _post_mouse(up_t, end_px, end_py)
        elif action in ("key", "hotkey"):
            kc = _MACOS_KEYCODES.get(key_name.lower())
            if kc is None:
                return {"ok": False, "injected": False, "backend": "macos_coregraphics", "error_code": "UNKNOWN_KEY"}
            mod_codes = [_MACOS_KEYCODES[m] for m in modifiers if m in _MACOS_KEYCODES]
            pressed_mods: list[int] = []
            try:
                for mc in mod_codes:
                    _post_key(mc, True)
                    pressed_mods.append(mc)
                _post_key(kc, True)
                _post_key(kc, False)
            finally:
                for mc in reversed(pressed_mods):
                    try:
                        _post_key(mc, False)
                    except Exception:
                        pass
        elif action == "text":
            for ch in text:
                kc = _MACOS_KEYCODES.get(ch.lower())
                if kc is None:
                    continue
                if ch.isupper():
                    _post_key(56, True)
                _post_key(kc, True)
                _post_key(kc, False)
                if ch.isupper():
                    _post_key(56, False)
        else:
            return {"ok": False, "injected": False, "backend": "macos_coregraphics", "error_code": "UNSUPPORTED_ACTION"}
        return {"ok": True, "injected": True, "backend": "macos_coregraphics", "action": action, "px": px, "py": py}
