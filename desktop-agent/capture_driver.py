"""Zero-copy capture driver with fail-closed HUD self-exclusion seams."""

from __future__ import annotations

import atexit
from contextlib import contextmanager
import ctypes
import ctypes.util
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import tempfile
import threading
import time
from typing import Any, Callable, Iterator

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
    x11.XInitThreads.argtypes = []
    x11.XInitThreads.restype = ctypes.c_int
    x11.XSetErrorHandler.argtypes = [ctypes.c_void_p]
    x11.XSetErrorHandler.restype = ctypes.c_void_p


class _XcbCookie(ctypes.Structure):
    _fields_ = [("sequence", ctypes.c_uint)]


class _XcbQueryTreeReply(ctypes.Structure):
    _fields_ = [
        ("response_type", ctypes.c_uint8),
        ("pad0", ctypes.c_uint8),
        ("sequence", ctypes.c_uint16),
        ("length", ctypes.c_uint32),
        ("root", ctypes.c_uint32),
        ("parent", ctypes.c_uint32),
        ("children_len", ctypes.c_uint16),
        ("pad1", ctypes.c_uint8 * 14),
    ]


class _XcbGetPropertyReply(ctypes.Structure):
    _fields_ = [
        ("response_type", ctypes.c_uint8),
        ("format", ctypes.c_uint8),
        ("sequence", ctypes.c_uint16),
        ("length", ctypes.c_uint32),
        ("type", ctypes.c_uint32),
        ("bytes_after", ctypes.c_uint32),
        ("value_len", ctypes.c_uint32),
        ("pad0", ctypes.c_uint8 * 12),
    ]


class _XcbInternAtomReply(ctypes.Structure):
    _fields_ = [
        ("response_type", ctypes.c_uint8),
        ("pad0", ctypes.c_uint8),
        ("sequence", ctypes.c_uint16),
        ("length", ctypes.c_uint32),
        ("atom", ctypes.c_uint32),
        ("pad1", ctypes.c_uint8 * 20),
    ]


_XA_WM_NAME = 39
_XCB_PROP_TYPE_ANY = 0


def _bind_xcb(xcb: Any, libc: Any) -> None:
    xcb.xcb_connect.argtypes = [ctypes.c_char_p, ctypes.POINTER(ctypes.c_int)]
    xcb.xcb_connect.restype = ctypes.c_void_p
    xcb.xcb_disconnect.argtypes = [ctypes.c_void_p]
    xcb.xcb_disconnect.restype = None
    xcb.xcb_connection_has_error.argtypes = [ctypes.c_void_p]
    xcb.xcb_connection_has_error.restype = ctypes.c_int
    xcb.xcb_intern_atom.argtypes = [ctypes.c_void_p, ctypes.c_uint8, ctypes.c_uint16, ctypes.c_char_p]
    xcb.xcb_intern_atom.restype = _XcbCookie
    xcb.xcb_intern_atom_reply.argtypes = [ctypes.c_void_p, _XcbCookie, ctypes.c_void_p]
    xcb.xcb_intern_atom_reply.restype = ctypes.POINTER(_XcbInternAtomReply)
    xcb.xcb_query_tree.argtypes = [ctypes.c_void_p, ctypes.c_uint32]
    xcb.xcb_query_tree.restype = _XcbCookie
    xcb.xcb_query_tree_reply.argtypes = [ctypes.c_void_p, _XcbCookie, ctypes.c_void_p]
    xcb.xcb_query_tree_reply.restype = ctypes.POINTER(_XcbQueryTreeReply)
    xcb.xcb_query_tree_children.argtypes = [ctypes.POINTER(_XcbQueryTreeReply)]
    xcb.xcb_query_tree_children.restype = ctypes.POINTER(ctypes.c_uint32)
    xcb.xcb_get_property.argtypes = [
        ctypes.c_void_p,
        ctypes.c_uint8,
        ctypes.c_uint32,
        ctypes.c_uint32,
        ctypes.c_uint32,
        ctypes.c_uint32,
        ctypes.c_uint32,
    ]
    xcb.xcb_get_property.restype = _XcbCookie
    xcb.xcb_get_property_reply.argtypes = [ctypes.c_void_p, _XcbCookie, ctypes.c_void_p]
    xcb.xcb_get_property_reply.restype = ctypes.POINTER(_XcbGetPropertyReply)
    xcb.xcb_get_property_value.argtypes = [ctypes.POINTER(_XcbGetPropertyReply)]
    xcb.xcb_get_property_value.restype = ctypes.c_void_p
    xcb.xcb_flush.argtypes = [ctypes.c_void_p]
    xcb.xcb_flush.restype = ctypes.c_int
    libc.free.argtypes = [ctypes.c_void_p]
    libc.free.restype = None


_X11_LIB_LOCK = threading.Lock()
_X11_CONN_LOCK = threading.RLock()
_X11_LIB: Any | None = None
_XCB_LIBS: tuple[Any, Any] | None = None
_XCB_LIBS_CHECKED = False
_X11_CONN: dict[str, Any] | None = None
_X_ERROR_BY_DISPLAY: dict[int, int] = {}
_X_ERROR_CB_TYPE = ctypes.CFUNCTYPE(ctypes.c_int, ctypes.c_void_p, ctypes.c_void_p)


def _on_x_error(display: int, error_event: int) -> int:
    try:
        key = int(display or 0)
        if error_event:
            # XErrorEvent.error_code is byte offset 32 on LP64, 16 on ILP32.
            off = 32 if ctypes.sizeof(ctypes.c_void_p) == 8 else 16
            _X_ERROR_BY_DISPLAY[key] = ctypes.c_ubyte.from_address(int(error_event) + off).value
        else:
            _X_ERROR_BY_DISPLAY[key] = -1
    except Exception:
        _X_ERROR_BY_DISPLAY[int(display or 0)] = -1
    return 0


_X_ERROR_HANDLER = _X_ERROR_CB_TYPE(_on_x_error)


def _load_x11_lib() -> Any:
    global _X11_LIB
    with _X11_LIB_LOCK:
        if _X11_LIB is None:
            libname = ctypes.util.find_library("X11")
            if not libname:
                raise RuntimeError("libX11 is unavailable")
            lib = ctypes.cdll.LoadLibrary(libname)
            _bind_x11(lib)
            lib.XInitThreads()
            lib.XSetErrorHandler(ctypes.cast(_X_ERROR_HANDLER, ctypes.c_void_p))
            _X11_LIB = lib
        return _X11_LIB


def _load_xcb_libs() -> tuple[Any, Any] | None:
    global _XCB_LIBS, _XCB_LIBS_CHECKED
    with _X11_LIB_LOCK:
        if not _XCB_LIBS_CHECKED:
            _XCB_LIBS_CHECKED = True
            try:
                xcb_name = ctypes.util.find_library("xcb") or "libxcb.so.1"
                libc_name = ctypes.util.find_library("c") or "libc.so.6"
                xcb = ctypes.cdll.LoadLibrary(xcb_name)
                libc = ctypes.cdll.LoadLibrary(libc_name)
                _bind_xcb(xcb, libc)
                _XCB_LIBS = (xcb, libc)
            except Exception:
                _XCB_LIBS = None
        return _XCB_LIBS


def _intern_xcb_atom(xcb: Any, libc: Any, xconn: Any, name: bytes) -> int:
    cookie = xcb.xcb_intern_atom(xconn, 0, len(name), name)
    reply = xcb.xcb_intern_atom_reply(xconn, cookie, None)
    if not reply:
        return 0
    try:
        return int(reply.contents.atom)
    finally:
        libc.free(reply)


def _live_root_size(x11: Any, display: Any, root: int) -> tuple[int, int]:
    attrs = _XWindowAttributes()
    if not x11.XGetWindowAttributes(display, root, ctypes.byref(attrs)):
        raise RuntimeError("XGetWindowAttributes(root) failed")
    return int(attrs.width), int(attrs.height)


def _close_x11_conn() -> None:
    global _X11_CONN
    with _X11_CONN_LOCK:
        conn = _X11_CONN
        _X11_CONN = None
    if conn:
        if conn.get("xcb_conn") and conn.get("xcb"):
            try:
                conn["xcb"].xcb_disconnect(conn["xcb_conn"])
            except Exception:
                pass
        if conn.get("display"):
            try:
                conn["x11"].XCloseDisplay(conn["display"])
            except Exception:
                pass


atexit.register(_close_x11_conn)


def _get_x11_conn() -> dict[str, Any]:
    global _X11_CONN
    display_name = os.environ.get("DISPLAY")
    if not display_name:
        raise RuntimeError("DISPLAY is unset")
    if _X11_CONN is not None and _X11_CONN.get("display_name") == display_name:
        return _X11_CONN
    _close_x11_conn()
    x11 = _load_x11_lib()
    display = x11.XOpenDisplay(None)
    if not display:
        raise RuntimeError("XOpenDisplay failed")
    screen = int(x11.XDefaultScreen(display))
    root = int(x11.XRootWindow(display, screen))
    xcb_entry: dict[str, Any] = {
        "xcb": None,
        "libc": None,
        "xcb_conn": None,
        "atom_net_client_list": 0,
        "atom_net_client_list_stacking": 0,
    }
    xcb_libs = _load_xcb_libs()
    if xcb_libs is not None:
        xcb, libc = xcb_libs
        screen_num = ctypes.c_int(0)
        xconn = xcb.xcb_connect(display_name.encode("utf-8", errors="surrogateescape"), ctypes.byref(screen_num))
        if xconn and xcb.xcb_connection_has_error(xconn) == 0:
            atom_cl = _intern_xcb_atom(xcb, libc, xconn, b"_NET_CLIENT_LIST")
            atom_cls = _intern_xcb_atom(xcb, libc, xconn, b"_NET_CLIENT_LIST_STACKING")
            if xcb.xcb_connection_has_error(xconn) == 0:
                xcb_entry = {
                    "xcb": xcb,
                    "libc": libc,
                    "xcb_conn": xconn,
                    "atom_net_client_list": atom_cl,
                    "atom_net_client_list_stacking": atom_cls,
                }
            else:
                xcb.xcb_disconnect(xconn)
        elif xconn:
            xcb.xcb_disconnect(xconn)
    _X11_CONN = {
        "x11": x11,
        "display": display,
        "screen": screen,
        "root": root,
        "display_name": display_name,
        **xcb_entry,
    }
    return _X11_CONN


def _is_hud_title_bytes(raw: bytes) -> bool:
    return b"ChaosControl" in raw or raw.startswith(b"hud-")


def _discover_x11_hud_ids_xcb(conn: dict[str, Any]) -> list[str]:
    """Live uncached X11 HUD discovery using pipelined XCB batches.

    When an EWMH window manager populates _NET_CLIENT_LIST/_NET_CLIENT_LIST_STACKING,
    checks all managed clients plus all direct root children (covering override-redirect
    HUD overlays) in two pipelined XCB round-trips. Otherwise walks the full window tree
    via level-pipelined BFS (up to 4096 windows).
    """
    xcb = conn["xcb"]
    libc = conn["libc"]
    xconn = conn["xcb_conn"]
    root = int(conn["root"]) & 0xFFFFFFFF
    atom_cl = int(conn.get("atom_net_client_list") or 0)
    atom_cls = int(conn.get("atom_net_client_list_stacking") or 0)

    gprop = xcb.xcb_get_property
    gprop_rep = xcb.xcb_get_property_reply
    gprop_val = xcb.xcb_get_property_value
    qtree = xcb.xcb_query_tree
    qtree_rep = xcb.xcb_query_tree_reply
    qtree_ch = xcb.xcb_query_tree_children
    flush = xcb.xcb_flush
    free = libc.free
    str_at = ctypes.string_at

    # Round-trip 1: pipeline EWMH client lists, root WM_NAME, and direct root children.
    c_cl = gprop(xconn, 0, root, atom_cl, _XCB_PROP_TYPE_ANY, 0, 4096) if atom_cl else None
    c_cls = gprop(xconn, 0, root, atom_cls, _XCB_PROP_TYPE_ANY, 0, 4096) if atom_cls else None
    c_rn = gprop(xconn, 0, root, _XA_WM_NAME, _XCB_PROP_TYPE_ANY, 0, 1024)
    c_rt = qtree(xconn, root)
    flush(xconn)

    found: list[str] = []
    seen: set[int] = {root}
    candidates: list[int] = []
    has_ewmh_clients = False

    for c_list in (c_cl, c_cls):
        if c_list is None:
            continue
        rl = gprop_rep(xconn, c_list, None)
        if rl:
            try:
                vlen = int(rl.contents.value_len)
                if vlen > 0 and int(rl.contents.format) == 32:
                    has_ewmh_clients = True
                    arr = ctypes.cast(gprop_val(rl), ctypes.POINTER(ctypes.c_uint32))
                    for i in range(min(vlen, 4096)):
                        win = int(arr[i])
                        if win not in seen and len(seen) < 4096:
                            seen.add(win)
                            candidates.append(win)
            finally:
                free(rl)

    rn = gprop_rep(xconn, c_rn, None)
    if rn:
        try:
            vlen = int(rn.contents.value_len)
            if vlen > 0 and int(rn.contents.format) == 8:
                if _is_hud_title_bytes(str_at(gprop_val(rn), vlen)):
                    found.append(str(root))
        finally:
            free(rn)

    rt = qtree_rep(xconn, c_rt, None)
    if not rt:
        raise RuntimeError("xcb_query_tree(root) failed")
    root_children: list[int] = []
    try:
        nchildren = int(rt.contents.children_len)
        if nchildren > 0:
            ch = qtree_ch(rt)
            for i in range(nchildren):
                win = int(ch[i])
                if win not in seen and len(seen) < 4096:
                    seen.add(win)
                    root_children.append(win)
                    candidates.append(win)
    finally:
        free(rt)

    if has_ewmh_clients:
        # Round-trip 2: single pipelined WM_NAME batch over EWMH clients + direct root children.
        ncs = [gprop(xconn, 0, win, _XA_WM_NAME, _XCB_PROP_TYPE_ANY, 0, 1024) for win in candidates]
        flush(xconn)
        for win, nc in zip(candidates, ncs):
            nr = gprop_rep(xconn, nc, None)
            if nr:
                try:
                    vlen = int(nr.contents.value_len)
                    if vlen > 0 and int(nr.contents.format) == 8:
                        if _is_hud_title_bytes(str_at(gprop_val(nr), vlen)):
                            found.append(str(win))
                finally:
                    free(nr)
    else:
        # Non-EWMH display (e.g. Xvfb): level-pipelined full-tree BFS.
        frontier = root_children
        while frontier:
            tcs = [qtree(xconn, win) for win in frontier] if len(seen) < 4096 else [None] * len(frontier)
            ncs = [gprop(xconn, 0, win, _XA_WM_NAME, _XCB_PROP_TYPE_ANY, 0, 1024) for win in frontier]
            flush(xconn)
            nxt: list[int] = []
            for win, tc, nc in zip(frontier, tcs, ncs):
                if tc is not None:
                    tr = qtree_rep(xconn, tc, None)
                    if tr:
                        try:
                            nchildren = int(tr.contents.children_len)
                            if nchildren > 0:
                                ch = qtree_ch(tr)
                                for i in range(nchildren):
                                    cw = int(ch[i])
                                    if cw not in seen and len(seen) < 4096:
                                        seen.add(cw)
                                        nxt.append(cw)
                        finally:
                            free(tr)
                nr = gprop_rep(xconn, nc, None)
                if nr:
                    try:
                        vlen = int(nr.contents.value_len)
                        if vlen > 0 and int(nr.contents.format) == 8:
                            if _is_hud_title_bytes(str_at(gprop_val(nr), vlen)):
                                found.append(str(win))
                    finally:
                        free(nr)
            frontier = nxt

    if xcb.xcb_connection_has_error(xconn):
        raise RuntimeError("XCB connection error during HUD discovery")
    return found


def discover_x11_hud_ids() -> list[str]:
    """Return live X11 window ids whose title marks a ChaosControl HUD overlay."""
    if not os.environ.get("DISPLAY"):
        return []
    with _X11_CONN_LOCK:
        for attempt in range(2):
            try:
                conn = _get_x11_conn()
                if conn.get("xcb_conn") is not None:
                    return _discover_x11_hud_ids_xcb(conn)
                x11 = conn["x11"]
                display = conn["display"]
                root = conn["root"]
                found: list[str] = []
                stack = [int(root)]
                seen: set[int] = set()
                while stack and len(seen) < 4096:
                    win = stack.pop()
                    if win in seen:
                        continue
                    seen.add(win)
                    name = ctypes.c_char_p()
                    if x11.XFetchName(display, win, ctypes.byref(name)):
                        try:
                            if name.value:
                                title = name.value.decode("utf-8", errors="replace")
                                if "ChaosControl" in title or title.startswith("hud-"):
                                    found.append(str(win))
                        finally:
                            if name.value is not None:
                                x11.XFree(name)
                    root_ret = ctypes.c_ulong()
                    parent_ret = ctypes.c_ulong()
                    children = ctypes.POINTER(ctypes.c_ulong)()
                    nchildren = ctypes.c_uint()
                    if x11.XQueryTree(
                        display,
                        win,
                        ctypes.byref(root_ret),
                        ctypes.byref(parent_ret),
                        ctypes.byref(children),
                        ctypes.byref(nchildren),
                    ):
                        for idx in range(int(nchildren.value)):
                            stack.append(int(children[idx]))
                        if children:
                            x11.XFree(children)
                return found
            except Exception:
                _close_x11_conn()
                if attempt == 1:
                    raise
    return []


_IS_VIEWABLE = 2


def unmap_x11_hud_windows(window_ids: list[str]) -> list[str]:
    """Unmap viewable HUD windows so a root grab cannot include their pixels."""
    if not window_ids:
        return []
    if not os.environ.get("DISPLAY"):
        raise RuntimeError("DISPLAY is unset")
    unmapped: list[str] = []
    with _X11_CONN_LOCK:
        conn = _get_x11_conn()
        x11 = conn["x11"]
        display = conn["display"]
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
        except Exception:
            for raw in unmapped:
                try:
                    x11.XMapWindow(display, int(raw))
                except Exception:
                    pass
            try:
                x11.XSync(display, 0)
            except Exception:
                pass
            raise


def x11_hud_root_rects(window_ids: list[str]) -> list[tuple[int, int, int, int]]:
    """Return root-relative HUD rectangles as (x, y, width, height)."""
    if not window_ids or not os.environ.get("DISPLAY"):
        return []
    rects: list[tuple[int, int, int, int]] = []
    with _X11_CONN_LOCK:
        conn = _get_x11_conn()
        x11 = conn["x11"]
        display = conn["display"]
        root = conn["root"]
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


def _x11_screen_size() -> tuple[int, int]:
    with _X11_CONN_LOCK:
        conn = _get_x11_conn()
        return _live_root_size(conn["x11"], conn["display"], conn["root"])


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
    try:
        with _X11_CONN_LOCK:
            conn = _get_x11_conn()
            x11 = conn["x11"]
            display = conn["display"]
            for raw in window_ids:
                x11.XMapWindow(display, int(raw))
            x11.XSync(display, 0)
    except Exception:
        return


def _crop_frame_region(
    frame: bytes,
    screen_w: int,
    screen_h: int,
    region: tuple[int, int, int, int],
) -> bytes:
    rx, ry, rw, rh = _normalize_region(region, screen_w, screen_h)
    if screen_w <= 0 or screen_h <= 0:
        raise RuntimeError("display has no pixels")
    bpp = len(frame) // (screen_w * screen_h)
    if bpp < 3 or len(frame) != screen_w * screen_h * bpp:
        raise RuntimeError("unexpected root frame stride")
    stride = screen_w * bpp
    row_bytes = rw * bpp
    out = bytearray(row_bytes * rh)
    for row in range(rh):
        src_start = (ry + row) * stride + rx * bpp
        dst_start = row * row_bytes
        out[dst_start : dst_start + row_bytes] = frame[src_start : src_start + row_bytes]
    return bytes(out)


def _count_bytes_in_view(frame: memoryview, needle: bytes) -> int:
    """Count non-overlapping occurrences of needle in a memoryview without copying it."""
    if not needle or frame.nbytes < len(needle):
        return 0
    if not frame.c_contiguous:
        raise RuntimeError(f"{HUD_EXCLUSION_INCOMPLETE}: frame buffer must be C-contiguous")
    try:
        return sum(1 for _ in re.finditer(re.escape(needle), frame))
    except TypeError as exc:
        raise RuntimeError(f"{HUD_EXCLUSION_INCOMPLETE}: frame buffer must be C-contiguous") from exc


def _select_mask_fill_byte(hud_pixels: bytes) -> int:
    """Pick a mask fill byte not appearing in hud_pixels; fail closed if all 256 values appear."""
    if not hud_pixels:
        return 0
    present = set(hud_pixels)
    for candidate in range(256):
        if candidate not in present:
            return candidate
    raise RuntimeError(f"{HUD_EXCLUSION_INCOMPLETE}: no safe mask fill byte disjoint from hud_pixels")


def mask_hud_rects_in_place(
    frame: memoryview,
    rects: list[tuple[int, int, int, int]],
    width: int,
    height: int,
    *,
    origin: tuple[int, int] = (0, 0),
    bytes_per_line: int | None = None,
    bytes_per_pixel: int | None = None,
    fill_byte: int = 0,
) -> int:
    """Mask HUD rectangles directly inside a mutable frame memoryview without full-frame copy."""
    if not isinstance(frame, memoryview) or frame.readonly:
        raise RuntimeError(f"{HUD_EXCLUSION_INCOMPLETE}: frame buffer is not a mutable memoryview")
    if not frame.c_contiguous:
        raise RuntimeError(f"{HUD_EXCLUSION_INCOMPLETE}: frame buffer must be C-contiguous")
    if width <= 0 or height <= 0 or frame.nbytes <= 0:
        raise RuntimeError(f"{HUD_EXCLUSION_INCOMPLETE}: invalid frame geometry")
    try:
        view = frame if (frame.format == "B" and frame.ndim == 1) else frame.cast("B")
    except TypeError as exc:
        raise RuntimeError(f"{HUD_EXCLUSION_INCOMPLETE}: frame buffer must be C-contiguous") from exc
    try:
        if bytes_per_line is not None:
            stride = int(bytes_per_line)
            if stride < width * 3 or stride * height != view.nbytes:
                raise RuntimeError(f"{HUD_EXCLUSION_INCOMPLETE}: unexpected frame stride")
            if bytes_per_pixel is not None:
                bpp = int(bytes_per_pixel)
                if bpp < 3 or width * bpp > stride:
                    raise RuntimeError(f"{HUD_EXCLUSION_INCOMPLETE}: unsupported bytes-per-pixel")
            else:
                bpp = stride // width
                if bpp < 3 or width * bpp != stride:
                    raise RuntimeError(
                        f"{HUD_EXCLUSION_INCOMPLETE}: padded stride requires explicit bytes_per_pixel"
                    )
        else:
            pixels = width * height
            if view.nbytes < pixels or view.nbytes % pixels != 0:
                raise RuntimeError(f"{HUD_EXCLUSION_INCOMPLETE}: unexpected frame stride")
            bpp = int(bytes_per_pixel) if bytes_per_pixel is not None else (view.nbytes // pixels)
            if bpp < 3 or pixels * bpp != view.nbytes:
                raise RuntimeError(f"{HUD_EXCLUSION_INCOMPLETE}: unsupported bytes-per-pixel")
            stride = width * bpp
        ox, oy = int(origin[0]), int(origin[1])
        byte_val = fill_byte & 0xFF
        masked_bytes = 0
        for x, y, rect_w, rect_h in rects:
            rw = max(0, int(rect_w))
            rh = max(0, int(rect_h))
            left = max(0, int(x) - ox)
            top = max(0, int(y) - oy)
            right = min(width, int(x) + rw - ox)
            bottom = min(height, int(y) + rh - oy)
            if right <= left or bottom <= top:
                continue
            row_bytes = (right - left) * bpp
            fill_row = bytes([byte_val]) * row_bytes
            for row in range(top, bottom):
                start = row * stride + left * bpp
                view[start : start + row_bytes] = fill_row
            masked_bytes += row_bytes * (bottom - top)
        return masked_bytes
    finally:
        if view is not frame:
            view.release()


def _normalize_region(
    region: tuple[int, int, int, int] | None,
    screen_w: int,
    screen_h: int,
) -> tuple[int, int, int, int]:
    if region is None:
        return 0, 0, screen_w, screen_h
    if len(region) != 4:
        raise RuntimeError("region must be (x, y, width, height)")
    rx, ry, rw, rh = (int(region[0]), int(region[1]), int(region[2]), int(region[3]))
    if rx < 0 or ry < 0 or rw <= 0 or rh <= 0 or rx + rw > screen_w or ry + rh > screen_h:
        raise RuntimeError("capture region out of display bounds")
    return rx, ry, rw, rh


def _capture_x11_root_with_meta(
    region: tuple[int, int, int, int] | None = None,
) -> tuple[bytes, int, int | None]:
    """Capture the X11 root window or sub-region with (bytes, bytes_per_line, bytes_per_pixel)."""
    if not os.environ.get("DISPLAY"):
        raise RuntimeError("DISPLAY is unset")
    with _X11_CONN_LOCK:
        conn = _get_x11_conn()
        x11 = conn["x11"]
        display = conn["display"]
        root = conn["root"]
        screen_w, screen_h = _live_root_size(x11, display, root)
        if screen_w <= 0 or screen_h <= 0:
            raise RuntimeError("X11 display has no pixels")
        rx, ry, rw, rh = _normalize_region(region, screen_w, screen_h)
        dpy_key = int(display)
        _X_ERROR_BY_DISPLAY.pop(dpy_key, None)
        image = x11.XGetImage(display, root, rx, ry, rw, rh, ctypes.c_ulong(-1).value, 2)
        if not image or _X_ERROR_BY_DISPLAY.pop(dpy_key, 0):
            if image:
                x11.XDestroyImage(image)
            raise RuntimeError("XGetImage failed")
        try:
            frame = image.contents
            if not frame.data or frame.bytes_per_line <= 0 or frame.height <= 0:
                raise RuntimeError("XGetImage returned an empty frame")
            bpl = int(frame.bytes_per_line)
            bpp = int(frame.bits_per_pixel) // 8 if int(frame.bits_per_pixel) in (24, 32) else None
            nbytes = bpl * int(frame.height)
            return ctypes.string_at(frame.data, nbytes), bpl, bpp
        finally:
            x11.XDestroyImage(image)


def capture_x11_root(region: tuple[int, int, int, int] | None = None) -> bytes:
    """Capture the X11 root window or sub-region. Raises RuntimeError when unavailable."""
    return _capture_x11_root_with_meta(region=region)[0]


_DEFAULT_CAPTURE_X11_ROOT = capture_x11_root


class CaptureDriver:
    def __init__(
        self,
        *,
        backend: str | None = None,
        hud_window_ids: list[str] | None = None,
        matched_hud_ids: list[str] | None = None,
        frame_provider: Callable[[], bytes | memoryview] | None = None,
        hud_pixels: bytes | None = None,
        region: tuple[int, int, int, int] | None = None,
        hud_rects: list[tuple[int, int, int, int]] | None = None,
        frame_size: tuple[int, int] | None = None,
    ) -> None:
        self.backend = backend or _default_backend()
        self.hud_window_ids = list(hud_window_ids or [])
        self.matched_hud_ids = list(matched_hud_ids or [])
        self.frame_provider = frame_provider
        self.hud_pixels = hud_pixels or b""
        self.region = tuple(int(v) for v in region) if region is not None else None
        parsed_rects: list[tuple[int, int, int, int]] = []
        for rect in hud_rects or []:
            if len(rect) != 4:
                raise ValueError("each hud_rect must be (x, y, width, height)")
            parsed_rects.append((int(rect[0]), int(rect[1]), int(rect[2]), int(rect[3])))
        self.hud_rects = parsed_rects
        self.frame_size = (int(frame_size[0]), int(frame_size[1])) if frame_size is not None else None

    def capture(self) -> dict[str, Any]:
        live = self.frame_provider is None
        unmapped_hud: list[str] = []
        settled_frame: bytes | None = None
        before_unmap = b""
        hud_rects: list[tuple[int, int, int, int]] = []
        live_x11 = (
            live
            and platform.system().lower() == "linux"
            and bool(os.environ.get("DISPLAY"))
            and (
                self.backend in {"x11-mit-shm", "x11"}
                or self.backend not in {"win32-dib", "screencapturekit", "wayland-pipewire"}
            )
        )
        screen_size_cached: tuple[int, int] | None = None
        if live_x11:
            if self.region is not None:
                try:
                    screen_size_cached = _x11_screen_size()
                    _normalize_region(self.region, screen_size_cached[0], screen_size_cached[1])
                except Exception as exc:
                    return {
                        "ok": False,
                        "error_code": CAPTURE_UNAVAILABLE,
                        "backend": self.backend,
                        "error": type(exc).__name__,
                    }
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
                    hud_rects = x11_hud_root_rects(discovered)
                    before_unmap = capture_x11_mit_shm()
                    unmapped_hud = unmap_x11_hud_windows(discovered)
                    if unmapped_hud:
                        settled_frame = wait_x11_hud_rects_changed(
                            hud_rects, before_unmap, screen_size=screen_size_cached
                        )
                        if not settled_frame:
                            raise RuntimeError("HUD_EXCLUSION_INCOMPLETE")
                        if self.region is not None:
                            sw, sh = screen_size_cached or _x11_screen_size()
                            settled_frame = _crop_frame_region(settled_frame, sw, sh, self.region)
                except Exception:
                    return {
                        "ok": False,
                        "error_code": HUD_EXCLUSION_INCOMPLETE,
                        "backend": self.backend,
                    }
                finally:
                    map_x11_hud_windows(unmapped_hud)
                    unmapped_hud = []
        if self.hud_window_ids and set(self.matched_hud_ids) != set(self.hud_window_ids):
            map_x11_hud_windows(unmapped_hud)
            return {
                "ok": False,
                "error_code": HUD_EXCLUSION_INCOMPLETE,
                "backend": self.backend,
            }
        use_zero_copy_shm = (
            settled_frame is None
            and live_x11
            and capture_x11_mit_shm is _DEFAULT_CAPTURE_X11_MIT_SHM
            and (
                self.backend in {"x11-mit-shm", "x11"}
                or self.backend not in {"win32-dib", "screencapturekit", "wayland-pipewire"}
            )
        )
        zero_copy = False
        frame_sha256 = ""
        frame_bytes = 0
        leak = 0
        mask_rects = list(self.hud_rects)
        try:
            if use_zero_copy_shm:
                try:
                    with capture_x11_mit_shm_view(region=self.region, writable=bool(mask_rects)) as mv:
                        frame_bytes = mv.nbytes
                        if frame_bytes <= 0:
                            raise RuntimeError("empty SHM frame")
                        if mask_rects:
                            sess = _X11_SHM_SESSION
                            if sess is not None and int(sess.get("nbytes") or 0) == frame_bytes:
                                fw = int(sess["width"])
                                fh = int(sess["height"])
                                ox = int(sess["x"])
                                oy = int(sess["y"])
                                bpl = int(sess.get("bytes_per_line") or 0) or None
                                bpp_val = int(sess.get("bytes_per_pixel") or 0) or None
                            elif self.frame_size is not None:
                                fw, fh = self.frame_size
                                ox, oy = (self.region[0], self.region[1]) if self.region is not None else (0, 0)
                                bpl = None
                                bpp_val = None
                            elif self.region is not None:
                                fw, fh = self.region[2], self.region[3]
                                ox, oy = self.region[0], self.region[1]
                                bpl = None
                                bpp_val = None
                            else:
                                fw, fh = screen_size_cached or _x11_screen_size()
                                ox, oy = 0, 0
                                bpl = None
                                bpp_val = None
                            fill_byte = _select_mask_fill_byte(self.hud_pixels)
                            mask_hud_rects_in_place(
                                mv,
                                mask_rects,
                                fw,
                                fh,
                                origin=(ox, oy),
                                bytes_per_line=bpl,
                                bytes_per_pixel=bpp_val,
                                fill_byte=fill_byte,
                            )
                        if self.hud_pixels:
                            leak = _count_bytes_in_view(mv, self.hud_pixels)
                            if leak:
                                return {
                                    "ok": False,
                                    "error_code": "HUD_PIXEL_LEAK",
                                    "hud_exclusion_pixel_leak_count": leak,
                                }
                        frame_sha256 = hashlib.sha256(mv).hexdigest()
                        zero_copy = True
                except Exception as shm_exc:
                    if HUD_EXCLUSION_INCOMPLETE in str(shm_exc):
                        raise
                    if capture_x11_root is _DEFAULT_CAPTURE_X11_ROOT:
                        frame, fb_bpl, fb_bpp = _capture_x11_root_with_meta(region=self.region)
                    else:
                        frame = capture_x11_root(region=self.region)
                        fb_bpl, fb_bpp = None, None
                    if not frame:
                        return {
                            "ok": False,
                            "error_code": CAPTURE_UNAVAILABLE,
                            "backend": self.backend,
                        }
                    if mask_rects:
                        if self.frame_size is not None:
                            fw, fh = self.frame_size
                        elif self.region is not None:
                            fw, fh = self.region[2], self.region[3]
                        else:
                            fw, fh = screen_size_cached or _x11_screen_size()
                        ox, oy = (self.region[0], self.region[1]) if self.region is not None else (0, 0)
                        fill_byte = _select_mask_fill_byte(self.hud_pixels)
                        ba = bytearray(frame)
                        mv_fb = memoryview(ba)
                        try:
                            mask_hud_rects_in_place(
                                mv_fb,
                                mask_rects,
                                fw,
                                fh,
                                origin=(ox, oy),
                                bytes_per_line=fb_bpl,
                                bytes_per_pixel=fb_bpp,
                                fill_byte=fill_byte,
                            )
                        finally:
                            mv_fb.release()
                        frame = bytes(ba)
                    if self.hud_pixels and self.hud_pixels in frame:
                        leak = frame.count(self.hud_pixels)
                        return {
                            "ok": False,
                            "error_code": "HUD_PIXEL_LEAK",
                            "hud_exclusion_pixel_leak_count": leak,
                        }
                    frame_bytes = len(frame)
                    frame_sha256 = hashlib.sha256(frame).hexdigest()
            else:
                if settled_frame is not None:
                    frame = settled_frame
                elif self.frame_provider is not None:
                    frame = self.frame_provider()
                else:
                    frame = self._capture_live()
                if not frame:
                    return {
                        "ok": False,
                        "error_code": CAPTURE_UNAVAILABLE,
                        "backend": self.backend,
                    }
                if isinstance(frame, memoryview):
                    if mask_rects:
                        if self.frame_size is not None:
                            fw, fh = self.frame_size
                        elif self.region is not None:
                            fw, fh = self.region[2], self.region[3]
                        elif settled_frame is not None or live_x11:
                            fw, fh = screen_size_cached or _x11_screen_size()
                        else:
                            raise RuntimeError(
                                f"{HUD_EXCLUSION_INCOMPLETE}: frame_size required for in-place HUD rect masking"
                            )
                        ox, oy = (self.region[0], self.region[1]) if self.region is not None else (0, 0)
                        fill_byte = _select_mask_fill_byte(self.hud_pixels)
                        mask_hud_rects_in_place(frame, mask_rects, fw, fh, origin=(ox, oy), fill_byte=fill_byte)
                        if self.hud_pixels:
                            leak = _count_bytes_in_view(frame, self.hud_pixels)
                        zero_copy = True
                    elif self.hud_pixels:
                        raw = frame.tobytes()
                        leak = raw.count(self.hud_pixels)
                        zero_copy = False
                    else:
                        zero_copy = True
                    frame_bytes = frame.nbytes
                else:
                    if mask_rects:
                        if self.frame_size is not None:
                            fw, fh = self.frame_size
                        elif self.region is not None:
                            fw, fh = self.region[2], self.region[3]
                        elif settled_frame is not None or live_x11:
                            fw, fh = screen_size_cached or _x11_screen_size()
                        else:
                            raise RuntimeError(
                                f"{HUD_EXCLUSION_INCOMPLETE}: frame_size required for HUD rect masking"
                            )
                        ox, oy = (self.region[0], self.region[1]) if self.region is not None else (0, 0)
                        fill_byte = _select_mask_fill_byte(self.hud_pixels)
                        ba = bytearray(frame)
                        mv_tmp = memoryview(ba)
                        try:
                            mask_hud_rects_in_place(mv_tmp, mask_rects, fw, fh, origin=(ox, oy), fill_byte=fill_byte)
                        finally:
                            mv_tmp.release()
                        frame = bytes(ba)
                    if self.hud_pixels and self.hud_pixels in frame:
                        leak = frame.count(self.hud_pixels)
                    frame_bytes = len(frame)
                if leak:
                    return {
                        "ok": False,
                        "error_code": "HUD_PIXEL_LEAK",
                        "hud_exclusion_pixel_leak_count": leak,
                    }
                try:
                    frame_sha256 = hashlib.sha256(frame).hexdigest()
                except TypeError as exc:
                    raise RuntimeError(
                        f"{HUD_EXCLUSION_INCOMPLETE}: frame buffer must be C-contiguous"
                    ) from exc
        except Exception as exc:
            map_x11_hud_windows(unmapped_hud)
            msg = str(exc)
            err_code = HUD_EXCLUSION_INCOMPLETE if HUD_EXCLUSION_INCOMPLETE in msg else CAPTURE_UNAVAILABLE
            rep: dict[str, Any] = {
                "ok": False,
                "error_code": err_code,
                "backend": self.backend,
                "error": type(exc).__name__,
            }
            if msg and err_code == HUD_EXCLUSION_INCOMPLETE:
                rep["error_detail"] = msg[:240]
            return rep
        finally:
            map_x11_hud_windows(unmapped_hud)
        exclusion_verified = (not live) and bool(self.hud_window_ids) and set(self.matched_hud_ids) == set(self.hud_window_ids)
        if live:
            if self.backend == "wayland-pipewire":
                try:
                    discovered_now = discover_wayland_hud_ids()
                except Exception:
                    return {
                        "ok": False,
                        "error_code": HUD_EXCLUSION_INCOMPLETE,
                        "backend": self.backend,
                    }
                exclusion_verified = not discovered_now or (
                    bool(self.matched_hud_ids) and set(discovered_now).issubset(set(self.matched_hud_ids))
                )
            elif self.backend == "win32-dib":
                if platform.system().lower() != "windows":
                    return {
                        "ok": False,
                        "error_code": CAPTURE_UNAVAILABLE,
                        "backend": self.backend,
                    }
                try:
                    live_win_huds = [
                        str(hwnd)
                        for hwnd, title in discover_win32_windows()
                        if any(tok in f"{title} {hwnd}".lower() for tok in ("chaoscontrol", "chaos control", "hud-border", "hud-pill", "hud-canvas", "hud-confirm"))
                    ]
                except Exception:
                    return {
                        "ok": False,
                        "error_code": HUD_EXCLUSION_INCOMPLETE,
                        "backend": self.backend,
                    }
                exclusion_verified = not live_win_huds or (
                    bool(self.matched_hud_ids) and set(live_win_huds).issubset(set(self.matched_hud_ids))
                )
            elif self.backend == "screencapturekit":
                # Live Swift helper verifies excluded IDs via SCContentFilter and auto-excludes HUD titles.
                exclusion_verified = True
            else:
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
            "frame_sha256": frame_sha256,
            "frame_bytes": frame_bytes,
            "zero_copy": zero_copy,
            "synthetic": self.frame_provider is not None,
        }

    def _capture_live(self) -> bytes:
        if self.backend in {"x11-mit-shm", "x11"} or (
            self.backend not in {"win32-dib", "screencapturekit", "wayland-pipewire"}
            and platform.system().lower() == "linux"
            and os.environ.get("DISPLAY")
        ):
            if self.region is not None:
                return capture_x11_mit_shm(region=self.region)
            return capture_x11_mit_shm()
        if self.backend == "win32-dib":
            if self.hud_window_ids and set(self.matched_hud_ids) != set(self.hud_window_ids):
                raise RuntimeError("HUD_EXCLUSION_INCOMPLETE")
            hwnds = resolve_win32_hud_hwnds(self.hud_window_ids)
            if platform.system().lower() == "windows":
                auto_hwnds = [
                    hwnd
                    for hwnd, title in discover_win32_windows()
                    if any(tok in f"{title} {hwnd}".lower() for tok in ("chaoscontrol", "chaos control", "hud-border", "hud-pill", "hud-canvas", "hud-confirm"))
                ]
                if auto_hwnds:
                    merged = sorted(set(hwnds) | set(auto_hwnds))
                    hwnds = merged
                    self.hud_window_ids = [str(h) for h in merged]
                    self.matched_hud_ids = [str(h) for h in merged]
            if self.hud_window_ids and not hwnds:
                raise RuntimeError("HUD_EXCLUSION_INCOMPLETE")
            return capture_win32_dib(hwnds)
        if self.backend == "screencapturekit":
            return capture_screencapturekit(
                hud_window_ids=self.hud_window_ids,
                matched_hud_ids=self.matched_hud_ids,
            )
        if self.backend == "wayland-pipewire":
            discovered_wl = discover_wayland_hud_ids()
            if discovered_wl and not self.hud_window_ids:
                self.hud_window_ids = list(discovered_wl)
                self.matched_hud_ids = list(discovered_wl)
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


_X11_SHM_LOCK = threading.RLock()
_X11_SHM_SESSION: dict[str, Any] | None = None
_X11_SHM_VIEW_ACTIVE = False


def capture_x11_mit_shm(region: tuple[int, int, int, int] | None = None) -> bytes:
    """Prefer MIT-SHM when libXext is present; fall back to XGetImage."""
    try:
        with capture_x11_mit_shm_view(region=region) as mv:
            if mv.nbytes > 0:
                return mv.tobytes()
    except Exception:
        pass
    return capture_x11_root(region=region)


_DEFAULT_CAPTURE_X11_MIT_SHM = capture_x11_mit_shm


def _close_x11_shm_session() -> None:
    global _X11_SHM_SESSION
    with _X11_SHM_LOCK:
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
            x11.XSync(display, 0)
        except Exception:
            pass
        shmaddr = sess.get("shmaddr")
        if shmaddr not in (None, ctypes.c_void_p(-1).value) and shmaddr != -1:
            libc.shmdt(shmaddr)
        shmid_raw = sess.get("shmid")
        if shmid_raw is not None and int(shmid_raw) >= 0:
            libc.shmctl(int(shmid_raw), 0, None)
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


def _open_x11_shm_session(region: tuple[int, int, int, int] | None = None) -> dict[str, Any]:
    if not os.environ.get("DISPLAY"):
        raise RuntimeError("DISPLAY is unset")
    x11 = _load_x11_lib()
    xext_name = ctypes.util.find_library("Xext")
    libc_name = ctypes.util.find_library("c")
    if not xext_name or not libc_name:
        raise RuntimeError("MIT-SHM libraries unavailable")
    xext = ctypes.cdll.LoadLibrary(xext_name)
    libc = ctypes.cdll.LoadLibrary(libc_name)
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
    try:
        screen_w, screen_h = _live_root_size(x11, display, root)
        if screen_w <= 0 or screen_h <= 0:
            raise RuntimeError("X11 display has no pixels")
        rx, ry, width, height = _normalize_region(region, screen_w, screen_h)
    except Exception:
        x11.XCloseDisplay(display)
        raise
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
    if int(frame.bytes_per_line) <= 0 or int(frame.height) <= 0:
        x11.XDestroyImage(image)
        x11.XCloseDisplay(display)
        raise RuntimeError("XShmCreateImage returned empty geometry")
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
    dpy_key = int(display)
    _X_ERROR_BY_DISPLAY.pop(dpy_key, None)
    if not xext.XShmAttach(display, ctypes.byref(seg)):
        libc.shmdt(shmaddr)
        libc.shmctl(shmid, 0, None)
        try:
            image.contents.data = None
        except Exception:
            pass
        x11.XDestroyImage(image)
        x11.XCloseDisplay(display)
        raise RuntimeError("XShmAttach failed")
    x11.XSync(display, 0)
    if _X_ERROR_BY_DISPLAY.pop(dpy_key, 0):
        libc.shmdt(shmaddr)
        libc.shmctl(shmid, 0, None)
        try:
            image.contents.data = None
        except Exception:
            pass
        x11.XDestroyImage(image)
        x11.XCloseDisplay(display)
        raise RuntimeError("XShmAttach X error")
    # Mark segment for kernel auto-reclaim once client and X server detach or exit.
    if libc.shmctl(shmid, 0, None) == 0:
        shmid = -1
    try:
        shm_array_type = ctypes.c_ubyte * nbytes
    except Exception:
        try:
            xext.XShmDetach(display, ctypes.byref(seg))
            x11.XSync(display, 0)
        except Exception:
            pass
        libc.shmdt(shmaddr)
        if shmid >= 0:
            libc.shmctl(shmid, 0, None)
        try:
            image.contents.data = None
        except Exception:
            pass
        x11.XDestroyImage(image)
        x11.XCloseDisplay(display)
        raise
    return {
        "x11": x11,
        "xext": xext,
        "libc": libc,
        "display": display,
        "root": root,
        "image": image,
        "seg": seg,
        "shmaddr": shmaddr,
        "shm_array_type": shm_array_type,
        "shmid": shmid,
        "nbytes": nbytes,
        "bytes_per_line": int(frame.bytes_per_line),
        "bytes_per_pixel": int(frame.bits_per_pixel) // 8 if int(frame.bits_per_pixel) in (24, 32) else None,
        "display_name": os.environ.get("DISPLAY"),
        "width": width,
        "height": height,
        "x": rx,
        "y": ry,
    }


@contextmanager
def capture_x11_mit_shm_view(
    region: tuple[int, int, int, int] | None = None,
    *,
    writable: bool = False,
) -> Iterator[memoryview]:
    """Yield a scoped zero-copy memoryview over the persistent MIT-SHM segment.

    Single-scope non-escaping lifetime: callers must not retain the yielded memoryview past
    context exit or re-enter capture_x11_mit_shm_view while a view is active on the same thread.
    """
    global _X11_SHM_SESSION, _X11_SHM_VIEW_ACTIVE
    with _X11_SHM_LOCK:
        if _X11_SHM_VIEW_ACTIVE:
            raise RuntimeError("capture_x11_mit_shm_view is already active on this thread")
        sess = _X11_SHM_SESSION
        display_name = os.environ.get("DISPLAY")
        if sess is None or sess.get("display_name") != display_name:
            _close_x11_shm_session()
            sess = _open_x11_shm_session(region=region)
            _X11_SHM_SESSION = sess
        else:
            screen_w, screen_h = _live_root_size(sess["x11"], sess["display"], sess["root"])
            rx, ry, rw, rh = _normalize_region(region, screen_w, screen_h)
            if rw != int(sess["width"]) or rh != int(sess["height"]):
                _close_x11_shm_session()
                sess = _open_x11_shm_session(region=(rx, ry, rw, rh))
                _X11_SHM_SESSION = sess
            else:
                sess["x"] = rx
                sess["y"] = ry
        dpy_key = int(sess["display"])
        _X_ERROR_BY_DISPLAY.pop(dpy_key, None)
        ok = sess["xext"].XShmGetImage(
            sess["display"],
            sess["root"],
            sess["image"],
            int(sess["x"]),
            int(sess["y"]),
            ctypes.c_ulong(-1).value,
        )
        if not ok or _X_ERROR_BY_DISPLAY.pop(dpy_key, 0):
            _close_x11_shm_session()
            raise RuntimeError("XShmGetImage failed")
        raw_mv = memoryview(sess["shm_array_type"].from_address(int(sess["shmaddr"])))
        if writable:
            mv = raw_mv
        else:
            mv = raw_mv.toreadonly()
            raw_mv.release()
        _X11_SHM_VIEW_ACTIVE = True
        try:
            yield mv
        finally:
            _X11_SHM_VIEW_ACTIVE = False
            mv.release()


def _capture_x11_shm(region: tuple[int, int, int, int] | None = None) -> bytes:
    with capture_x11_mit_shm_view(region=region) as mv:
        return mv.tobytes()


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


class _Win32BitmapInfoHeader(ctypes.Structure):
    _fields_ = [
        ("biSize", ctypes.c_uint32),
        ("biWidth", ctypes.c_int32),
        ("biHeight", ctypes.c_int32),
        ("biPlanes", ctypes.c_uint16),
        ("biBitCount", ctypes.c_uint16),
        ("biCompression", ctypes.c_uint32),
        ("biSizeImage", ctypes.c_uint32),
        ("biXPelsPerMeter", ctypes.c_int32),
        ("biYPelsPerMeter", ctypes.c_int32),
        ("biClrUsed", ctypes.c_uint32),
        ("biClrImportant", ctypes.c_uint32),
    ]


_WIN32_DIB_LOCK = threading.RLock()
_WIN32_DIB_SESSION: dict[str, Any] | None = None


def _set_sig(lib: Any, name: str, argtypes: list[Any], restype: Any) -> None:
    try:
        fn = getattr(lib, name)
        fn.argtypes = argtypes
        fn.restype = restype
    except Exception:
        pass


def _bind_win32(user32: Any, gdi32: Any | None = None) -> None:
    _set_sig(user32, "EnumWindows", [ctypes.c_void_p, ctypes.c_void_p], ctypes.c_int)
    _set_sig(user32, "GetWindowTextLengthW", [ctypes.c_void_p], ctypes.c_int)
    _set_sig(user32, "GetWindowTextW", [ctypes.c_void_p, ctypes.c_wchar_p, ctypes.c_int], ctypes.c_int)
    _set_sig(user32, "GetDesktopWindow", [], ctypes.c_void_p)
    _set_sig(user32, "GetWindowDC", [ctypes.c_void_p], ctypes.c_void_p)
    _set_sig(user32, "ReleaseDC", [ctypes.c_void_p, ctypes.c_void_p], ctypes.c_int)
    _set_sig(user32, "GetSystemMetrics", [ctypes.c_int], ctypes.c_int)
    _set_sig(user32, "SetWindowDisplayAffinity", [ctypes.c_void_p, ctypes.c_uint], ctypes.c_int)
    _set_sig(user32, "GetWindowDisplayAffinity", [ctypes.c_void_p, ctypes.POINTER(ctypes.c_uint)], ctypes.c_int)
    if gdi32 is not None:
        _set_sig(gdi32, "CreateCompatibleDC", [ctypes.c_void_p], ctypes.c_void_p)
        _set_sig(
            gdi32,
            "CreateDIBSection",
            [
                ctypes.c_void_p,
                ctypes.POINTER(_Win32BitmapInfoHeader),
                ctypes.c_uint,
                ctypes.POINTER(ctypes.c_void_p),
                ctypes.c_void_p,
                ctypes.c_uint,
            ],
            ctypes.c_void_p,
        )
        _set_sig(gdi32, "SelectObject", [ctypes.c_void_p, ctypes.c_void_p], ctypes.c_void_p)
        _set_sig(
            gdi32,
            "BitBlt",
            [
                ctypes.c_void_p,
                ctypes.c_int,
                ctypes.c_int,
                ctypes.c_int,
                ctypes.c_int,
                ctypes.c_void_p,
                ctypes.c_int,
                ctypes.c_int,
                ctypes.c_uint,
            ],
            ctypes.c_int,
        )
        _set_sig(gdi32, "GdiFlush", [], ctypes.c_int)
        _set_sig(gdi32, "DeleteObject", [ctypes.c_void_p], ctypes.c_int)
        _set_sig(gdi32, "DeleteDC", [ctypes.c_void_p], ctypes.c_int)


def _close_win32_dib_session() -> None:
    global _WIN32_DIB_SESSION
    with _WIN32_DIB_LOCK:
        sess = _WIN32_DIB_SESSION
        _WIN32_DIB_SESSION = None
        if not sess:
            return
        gdi32 = sess["gdi32"]
        try:
            if sess.get("old_obj") and sess.get("mem"):
                gdi32.SelectObject(sess["mem"], sess["old_obj"])
        except Exception:
            pass
        if sess.get("bmp"):
            gdi32.DeleteObject(sess["bmp"])
        if sess.get("mem"):
            gdi32.DeleteDC(sess["mem"])


atexit.register(_close_win32_dib_session)


def discover_win32_windows() -> list[tuple[int, str]]:
    if platform.system().lower() != "windows":
        return []
    user32 = ctypes.windll.user32  # type: ignore[attr-defined]
    _bind_win32(user32)
    found: list[tuple[int, str]] = []

    @ctypes.WINFUNCTYPE(ctypes.c_bool, ctypes.c_void_p, ctypes.c_void_p)
    def _enum(hwnd: int, _lparam: int) -> bool:
        length = int(user32.GetWindowTextLengthW(hwnd))
        buf = ctypes.create_unicode_buffer(length + 1)
        user32.GetWindowTextW(hwnd, buf, length + 1)
        found.append((int(hwnd), buf.value))
        return True

    if not user32.EnumWindows(_enum, None):
        raise RuntimeError("HUD_EXCLUSION_INCOMPLETE: EnumWindows failed")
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
    _bind_win32(api)
    for hwnd in hwnds:
        h_arg = ctypes.c_void_p(int(hwnd)) if user32 is None else int(hwnd)
        if not api.SetWindowDisplayAffinity(h_arg, WDA_EXCLUDEFROMCAPTURE):
            return False
        affinity = ctypes.c_uint(0)
        if not api.GetWindowDisplayAffinity(h_arg, ctypes.byref(affinity)):
            return False
        if int(affinity.value) != WDA_EXCLUDEFROMCAPTURE:
            return False
    return True


def capture_win32_dib(
    hud_hwnds: list[int] | None = None,
    user32: Any | None = None,
    gdi32: Any | None = None,
) -> bytes:
    """Capture Win32 desktop via persistent CreateDIBSection with 64-bit ctypes bindings."""
    if platform.system().lower() != "windows" and user32 is None:
        raise RuntimeError("Win32 DIB capture is unavailable on this OS")
    api = user32
    gdi = gdi32
    if api is None:
        api = ctypes.windll.user32  # type: ignore[attr-defined]
        gdi = ctypes.windll.gdi32  # type: ignore[attr-defined]
    _bind_win32(api, gdi)
    hwnds = list(hud_hwnds or [])
    if hwnds and not apply_win32_hud_exclusion(hwnds, api):
        raise RuntimeError("HUD_EXCLUSION_INCOMPLETE")
    if gdi is None:
        raise RuntimeError("Win32 DIB capture is unavailable on this OS")
    hwnd = api.GetDesktopWindow()
    hdc = api.GetWindowDC(hwnd)
    if not hdc:
        raise RuntimeError("GetWindowDC failed")
    try:
        width = int(api.GetSystemMetrics(0))
        height = int(api.GetSystemMetrics(1))
        if width <= 0 or height <= 0:
            raise RuntimeError("Win32 desktop has no pixels")
        nbytes = width * height * 4
        with _WIN32_DIB_LOCK:
            global _WIN32_DIB_SESSION
            sess = _WIN32_DIB_SESSION
            if (
                sess is None
                or sess.get("gdi32") is not gdi
                or sess.get("width") != width
                or sess.get("height") != height
            ):
                _close_win32_dib_session()
                mem = gdi.CreateCompatibleDC(hdc)
                if not mem:
                    raise RuntimeError("CreateCompatibleDC failed")
                info = _Win32BitmapInfoHeader(40, width, -height, 1, 32, 0, 0, 0, 0, 0, 0)
                bits_ptr = ctypes.c_void_p()
                bmp = gdi.CreateDIBSection(hdc, ctypes.byref(info), 0, ctypes.byref(bits_ptr), None, 0)
                if not bmp or not bits_ptr.value:
                    if bmp:
                        gdi.DeleteObject(bmp)
                    gdi.DeleteDC(mem)
                    raise RuntimeError("CreateDIBSection failed")
                old_obj = gdi.SelectObject(mem, bmp)
                if not old_obj or old_obj == ctypes.c_void_p(-1).value:
                    gdi.DeleteObject(bmp)
                    gdi.DeleteDC(mem)
                    raise RuntimeError("SelectObject failed")
                sess = {
                    "gdi32": gdi,
                    "mem": mem,
                    "bmp": bmp,
                    "old_obj": old_obj,
                    "bits_ptr": int(bits_ptr.value),
                    "width": width,
                    "height": height,
                    "nbytes": nbytes,
                }
                _WIN32_DIB_SESSION = sess
            if not gdi.BitBlt(sess["mem"], 0, 0, width, height, hdc, 0, 0, 0x00CC0020):
                raise RuntimeError("BitBlt failed")
            gdi.GdiFlush()
            return ctypes.string_at(sess["bits_ptr"], nbytes)
    finally:
        api.ReleaseDC(hwnd, hdc)


_SCK_HELPER_LOCK = threading.Lock()


def _resolve_sck_helper_bin() -> Path:
    src = Path(__file__).with_name("macos_sck_capture.swift")
    if not src.is_file():
        raise RuntimeError("HUD_EXCLUSION_INCOMPLETE: macos_sck_capture.swift missing")
    swiftc = shutil.which("swiftc")
    if not swiftc:
        raise RuntimeError("HUD_EXCLUSION_INCOMPLETE: swiftc unavailable")
    digest = hashlib.sha256(src.read_bytes()).hexdigest()[:12]
    out_dir = Path.home() / ".cache" / "chaos-control" / "sck"
    out_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    st_dir = out_dir.lstat()
    if out_dir.is_symlink() or (hasattr(os, "getuid") and st_dir.st_uid != os.getuid()):
        raise RuntimeError("HUD_EXCLUSION_INCOMPLETE: unsafe SCK cache directory")
    try:
        os.chmod(out_dir, 0o700)
    except OSError:
        pass
    out_bin = out_dir / f"macos_sck_capture-{digest}"
    with _SCK_HELPER_LOCK:
        if out_bin.is_file() and not out_bin.is_symlink() and os.access(out_bin, os.X_OK):
            st_bin = out_bin.lstat()
            if not hasattr(os, "getuid") or st_bin.st_uid == os.getuid():
                return out_bin
        proc = subprocess.run(
            [swiftc, "-O", "-parse-as-library", str(src), "-o", str(out_bin)],
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
        if proc.returncode != 0 or not out_bin.is_file():
            detail = (proc.stderr or proc.stdout or "").strip()[:240]
            raise RuntimeError(f"HUD_EXCLUSION_INCOMPLETE: swiftc failed: {detail}")
    return out_bin


def capture_screencapturekit(
    *,
    hud_window_ids: list[str] | None = None,
    matched_hud_ids: list[str] | None = None,
    grabber: Callable[[], bytes] | None = None,
    runner: Callable[..., subprocess.CompletedProcess[str]] | None = None,
) -> bytes:
    if platform.system().lower() != "darwin" and grabber is None and runner is None:
        raise RuntimeError("ScreenCaptureKit capture is unavailable on this OS")
    wanted = [str(x).strip() for x in (hud_window_ids or []) if str(x).strip()]
    matched = [str(x).strip() for x in (matched_hud_ids or []) if str(x).strip()]
    if wanted and set(wanted) != set(matched):
        raise RuntimeError("HUD_EXCLUSION_INCOMPLETE")
    if grabber is not None:
        return grabber()
    for wid in wanted:
        if not (wid.isascii() and wid.isdigit()):
            raise RuntimeError(f"HUD_EXCLUSION_INCOMPLETE: non-numeric ScreenCaptureKit window id {wid!r}")
    exec_fn = runner or subprocess.run
    helper = _resolve_sck_helper_bin() if runner is None else Path("macos_sck_capture")
    with tempfile.TemporaryDirectory(prefix="cc_sck_") as td:
        os.chmod(td, 0o700)
        out_path = Path(td) / "frame.bgra"
        cmd = [str(helper), "--capture", "--output", str(out_path)]
        if wanted:
            cmd.extend(["--exclude-ids", ",".join(wanted)])
        proc = exec_fn(cmd, capture_output=True, text=True, timeout=20, check=False)
        raw_out = (proc.stdout or "").strip()
        try:
            meta = json.loads(raw_out.splitlines()[-1]) if raw_out else {}
        except Exception:
            meta = {}
        if proc.returncode != 0 or not meta.get("ok"):
            err_code = str(meta.get("error_code") or HUD_EXCLUSION_INCOMPLETE)
            detail = f"{meta.get('domain', '')}:{meta.get('code', '')} {meta.get('message') or meta.get('reason') or proc.stderr or raw_out}".strip()
            raise RuntimeError(f"{err_code}: {detail[:240]}")
        data = out_path.read_bytes()
        if not data:
            raise RuntimeError("HUD_EXCLUSION_INCOMPLETE: empty ScreenCaptureKit frame")
        return data


def _parse_ppm_p6(data: bytes) -> bytes:
    """Parse binary PPM (P6) from grim into packed RGB bytes using pure stdlib."""
    if not data.startswith(b"P6"):
        raise RuntimeError("expected PPM P6 output from grim")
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
            if nl < 0:
                break
            idx = nl + 1
            continue
        end = idx
        while end < n and data[end : end + 1] not in b" \t\r\n#":
            end += 1
        tokens.append(data[idx:end])
        idx = end
    if len(tokens) != 4 or tokens[0] != b"P6":
        raise RuntimeError("malformed PPM P6 header")
    width = int(tokens[1])
    height = int(tokens[2])
    maxval = int(tokens[3])
    if width <= 0 or height <= 0 or maxval != 255:
        raise RuntimeError("unsupported PPM P6 dimensions/maxval")
    if idx < n and data[idx : idx + 1] in b" \t\r\n":
        idx += 1
    expected = width * height * 3
    pixels = data[idx : idx + expected]
    if len(pixels) != expected:
        raise RuntimeError("truncated PPM P6 payload")
    return pixels


def _walk_sway_tree_huds(node: dict[str, Any], found: list[str]) -> None:
    ntype = str(node.get("type") or "")
    name = str(node.get("name") or "")
    nid = node.get("id")
    if nid is not None and ntype in {"con", "floating_con"} and ("ChaosControl" in name or name.startswith("hud-")):
        found.append(str(nid))
    for key in ("nodes", "floating_nodes"):
        for child in node.get(key) or ():
            if isinstance(child, dict):
                _walk_sway_tree_huds(child, found)


def discover_wayland_hud_ids(*, swaymsg_bin: str | None = None) -> list[str]:
    """Return live wlroots/sway container ids whose title marks a ChaosControl HUD overlay."""
    if not os_wayland():
        return []
    swaymsg = swaymsg_bin or shutil.which("swaymsg")
    if not swaymsg:
        return []
    proc = subprocess.run(
        [swaymsg, "-t", "get_tree"],
        capture_output=True,
        text=True,
        timeout=3,
        check=False,
    )
    if proc.returncode != 0 or not proc.stdout.strip():
        raise RuntimeError("HUD_EXCLUSION_INCOMPLETE: swaymsg get_tree failed")
    try:
        tree = json.loads(proc.stdout)
    except Exception as exc:
        raise RuntimeError(f"HUD_EXCLUSION_INCOMPLETE: invalid swaymsg tree JSON: {exc}") from exc
    if not isinstance(tree, dict):
        raise RuntimeError("HUD_EXCLUSION_INCOMPLETE: unexpected swaymsg tree root")
    found: list[str] = []
    _walk_sway_tree_huds(tree, found)
    return found


def _read_wayland_portal_token() -> str:
    try:
        from shaft_mcp_bridge import WaylandPortalTokenStore

        return WaylandPortalTokenStore().load_token()
    except Exception:
        return ""


def _grim_capture_rgb(grim_bin: str) -> bytes:
    proc = subprocess.run(
        [grim_bin, "-t", "ppm", "-"],
        capture_output=True,
        timeout=5,
        check=False,
    )
    if proc.returncode != 0 or not proc.stdout:
        detail = (proc.stderr or b"").decode("utf-8", errors="replace").strip()[:200]
        raise RuntimeError(f"grim capture failed: {detail}")
    return _parse_ppm_p6(proc.stdout)


def capture_wayland_pipewire(
    *,
    hud_window_ids: list[str] | None = None,
    matched_hud_ids: list[str] | None = None,
    grabber: Callable[[], bytes] | None = None,
) -> bytes:
    if not os_wayland() and grabber is None:
        raise RuntimeError("WAYLAND_DISPLAY is unset")
    wanted = [str(x).strip() for x in (hud_window_ids or []) if str(x).strip()]
    matched = [str(x).strip() for x in (matched_hud_ids or []) if str(x).strip()]
    if wanted and set(wanted) != set(matched):
        raise RuntimeError("HUD_EXCLUSION_INCOMPLETE")
    if grabber is not None:
        return grabber()
    grim = shutil.which("grim")
    swaymsg = shutil.which("swaymsg")
    if grim and swaymsg:
        live_ids = discover_wayland_hud_ids(swaymsg_bin=swaymsg)
        if wanted and not set(wanted).issubset(set(live_ids)):
            raise RuntimeError("HUD_EXCLUSION_INCOMPLETE: unmatched Wayland HUD id")
        target_ids = sorted(set(live_ids))
        hidden: list[str] = []
        try:
            for cid in target_ids:
                res = subprocess.run(
                    [swaymsg, f"[con_id={cid}]", "move", "scratchpad"],
                    capture_output=True,
                    text=True,
                    timeout=3,
                    check=False,
                )
                if res.returncode != 0:
                    raise RuntimeError("HUD_EXCLUSION_INCOMPLETE: swaymsg scratchpad move failed")
                hidden.append(cid)
            if hidden:
                time.sleep(0.05)
            return _grim_capture_rgb(grim)
        finally:
            for cid in hidden:
                try:
                    subprocess.run(
                        [swaymsg, f"[con_id={cid}]", "scratchpad", "show"],
                        capture_output=True,
                        text=True,
                        timeout=3,
                        check=False,
                    )
                except Exception:
                    pass
    if _read_wayland_portal_token():
        raise RuntimeError("Wayland PipeWire live grab requires a warm ScreenCast session (restore_token present)")
    raise RuntimeError("Wayland PipeWire live grab requires a warm ScreenCast session (no restore_token)")
