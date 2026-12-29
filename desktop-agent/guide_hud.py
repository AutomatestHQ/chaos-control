#!/usr/bin/env python3
"""
guide_hud.py - Headless-safe click-through Guide HUD & local takeover epoch guard.

Manages the active-campaign visual consent border / corner pill (`focus_stolen: False`),
lazy optional Tkinter rendering only when a display is present and `enable_tk=True`, and
the `Ctrl+Alt+Shift+C` local takeover hotkey bound to `GenerationEpochGuard`.

Pure Python stdlib (+ lazy optional `tkinter`), zero `input()`.
"""

from __future__ import annotations

import functools
import importlib.util
import math
import os
import shutil
import subprocess
import sys
import threading
from pathlib import Path
from typing import Any, Callable

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from core.learning_engine import scrub_sensitive_telemetry  # noqa: E402

@functools.lru_cache(maxsize=1)
def _load_caliber_desktop_kit() -> Any | None:
    try:
        if "caliber_desktop_kit" in sys.modules:
            return sys.modules["caliber_desktop_kit"]
        kit_path = Path(__file__).resolve().with_name("caliber_desktop_kit.py")
        if not kit_path.is_file():
            return None
        mod_name = "_caliber_desktop_kit"
        existing = sys.modules.get(mod_name)
        if existing is not None:
            return existing
        spec = importlib.util.spec_from_file_location(mod_name, kit_path)
        if spec is None or spec.loader is None:
            return None
        mod = importlib.util.module_from_spec(spec)
        sys.modules[mod_name] = mod
        try:
            spec.loader.exec_module(mod)
        except Exception:
            sys.modules.pop(mod_name, None)
            return None
        return mod
    except Exception:
        return None


TAKEOVER_HOTKEY = "Ctrl+Alt+Shift+C"
TAKEOVER_ERROR_CODE = "USER_TAKEOVER_EPOCH_REVOKED"
CONSENT_BORDER_COLOR = "#F59E0B"
HUD_PILL_BG = "#0F172A"
HUD_PILL_FG_DARK = CONSENT_BORDER_COLOR
HUD_PILL_BG_LIGHT = "#FFFFFF"
HUD_PILL_FG_LIGHT = "#181D27"
HUD_STROKE_COLOR = "#C4162A"
HUD_STROKE_COLOR_DARK = "#E11D48"
HUD_SECONDARY_STROKE = "#526378"
HUD_SECONDARY_STROKE_DARK = "#64748B"
HUD_THEME_MODES = ("system", "light", "dark")
_MAX_ANNOTATIONS = 32
_MAX_LABEL_LEN = 128


from pathlib import Path as _Path
import sys as _sys

_REPO_ROOT = _Path(__file__).resolve().parents[1]
if str(_REPO_ROOT) not in _sys.path:
    _sys.path.insert(0, str(_REPO_ROOT))
from security.chaos_crypto import GenerationEpochGuard  # noqa: E402,F401


def _has_display() -> bool:
    if sys.platform.startswith("linux") or sys.platform.endswith("bsd"):
        return bool(os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY"))
    return True


def _normalize_theme_mode(mode: str | None) -> str:
    clean = str(mode or "system").strip().lower()
    if clean in HUD_THEME_MODES:
        return clean
    return "system"


def _normalize_border_color(border_color: str | None) -> str:
    clean = str(border_color or "").strip()
    return clean or CONSENT_BORDER_COLOR


def detect_os_theme() -> str:
    """Return 'dark' or 'light' from OS appearance settings with safe headless fallback."""
    if sys.platform == "win32":
        try:
            import winreg  # type: ignore[import-not-found]

            with winreg.OpenKey(
                winreg.HKEY_CURRENT_USER,
                r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize",
            ) as key:
                val, _ = winreg.QueryValueEx(key, "AppsUseLightTheme")
                return "light" if int(val) == 1 else "dark"
        except Exception:
            pass
    elif sys.platform == "darwin":
        try:
            proc = subprocess.run(
                ["defaults", "read", "-g", "AppleInterfaceStyle"],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=0.5,
                check=False,
            )
            if proc.returncode == 0 and "dark" in proc.stdout.strip().lower():
                return "dark"
            if proc.returncode == 0 or (
                proc.returncode == 1 and "does not exist" in (proc.stderr or "").lower()
            ):
                return "light"
        except Exception:
            pass
    else:
        gsettings_default = False
        if _has_display():
            gsettings_bin = shutil.which("gsettings")
            if gsettings_bin:
                try:
                    proc = subprocess.run(
                        [gsettings_bin, "get", "org.gnome.desktop.interface", "color-scheme"],
                        stdin=subprocess.DEVNULL,
                        capture_output=True,
                        text=True,
                        timeout=0.5,
                        check=False,
                    )
                    if proc.returncode == 0:
                        scheme = proc.stdout.strip().strip("'\"").lower()
                        if scheme in ("prefer-dark", "dark"):
                            return "dark"
                        if scheme in ("prefer-light", "light"):
                            return "light"
                        if scheme == "default":
                            gsettings_default = True
                except Exception:
                    pass
        gtk_theme = os.environ.get("GTK_THEME", "").strip().lower()
        if gtk_theme:
            if gtk_theme == "dark" or gtk_theme.endswith((":dark", "-dark", "_dark")):
                return "dark"
            return "light"
        if gsettings_default:
            return "light"
    colorfgbg = os.environ.get("COLORFGBG", "").strip()
    if ";" in colorfgbg:
        bg_tok = colorfgbg.rsplit(";", 1)[-1].strip()
        try:
            bg_idx = int(bg_tok)
            if bg_idx in (7, 15):
                return "light"
            if 0 <= bg_idx <= 6 or bg_idx == 8:
                return "dark"
        except ValueError:
            pass
    return "dark"


def resolve_hud_palette(
    theme_mode: str = "system",
    *,
    border_color: str = CONSENT_BORDER_COLOR,
    os_theme: str | None = None,
) -> dict[str, str]:
    """Resolve Caliber v2.0 HUD pill colors for system/light/dark mode."""
    norm_mode = _normalize_theme_mode(theme_mode)
    if norm_mode == "system":
        clean_os = str(os_theme or "").strip().lower()
        resolved = clean_os if clean_os in ("light", "dark") else detect_os_theme()
    else:
        resolved = norm_mode
    eff_border = _normalize_border_color(border_color)
    kit = _load_caliber_desktop_kit()
    light_tokens = getattr(kit, "LIGHT_TOKENS", {}) if kit is not None else {}
    dark_tokens = getattr(kit, "DARK_TOKENS", {}) if kit is not None else {}
    if not isinstance(light_tokens, dict):
        light_tokens = {}
    if not isinstance(dark_tokens, dict):
        dark_tokens = {}
    if resolved == "light":
        return {
            "theme_mode": norm_mode,
            "theme": "light",
            "pill_bg": light_tokens.get("bg_l0_page", HUD_PILL_BG_LIGHT),
            "pill_fg": HUD_PILL_FG_LIGHT,
            "border_color": eff_border,
            "stroke_color": light_tokens.get("primary_cta", HUD_STROKE_COLOR),
            "secondary_stroke": light_tokens.get("border", HUD_SECONDARY_STROKE),
        }
    return {
        "theme_mode": norm_mode,
        "theme": "dark",
        "pill_bg": dark_tokens.get("bg_l0_page", HUD_PILL_BG),
        "pill_fg": HUD_PILL_FG_DARK,
        "border_color": eff_border,
        "stroke_color": dark_tokens.get("primary_cta", HUD_STROKE_COLOR_DARK),
        "secondary_stroke": dark_tokens.get("border", HUD_SECONDARY_STROKE_DARK),
    }


def _normalize_hotkey(combo: str) -> str:
    parts = [p.strip().lower() for p in str(combo or "").replace("-", "+").split("+") if p.strip()]
    return "+".join(sorted(parts))


_NORMALIZED_TAKEOVER_HOTKEY = _normalize_hotkey(TAKEOVER_HOTKEY)


class GuideHudController:
    """Active-campaign amber consent border & pill with headless-safe fallback."""

    hotkey = TAKEOVER_HOTKEY

    def __init__(
        self,
        *,
        epoch_guard: GenerationEpochGuard | None = None,
        on_takeover_cb: Callable[[int, str], None] | None = None,
        enable_tk: bool = False,
        border_color: str = CONSENT_BORDER_COLOR,
        theme_mode: str = "system",
    ) -> None:
        self.epoch_guard = epoch_guard if epoch_guard is not None else GenerationEpochGuard()
        self._on_takeover_cb = on_takeover_cb
        self._enable_tk = bool(enable_tk)
        self.border_color = _normalize_border_color(border_color)
        self.theme_mode = _normalize_theme_mode(theme_mode)
        self._lock = threading.RLock()
        self._active = False
        self._label = ""
        self._annotations: list[dict[str, Any]] = []
        self._tk_root: Any | None = None
        self._tk_pill: Any | None = None
        self._rendered = False
        self.hud_generation = 1
        self.hud_window_ids: list[str] = ["hud-border", "hud-pill", "hud-canvas", "hud-confirm"]
        self.hidden_for_capture = False

    @property
    def active(self) -> bool:
        with self._lock:
            return self._active

    def _sanitize_annotations(self, raw_items: list[Any] | None) -> list[dict[str, Any]]:
        safe: list[dict[str, Any]] = []
        for item in list(raw_items or [])[:_MAX_ANNOTATIONS]:
            if not isinstance(item, dict):
                continue
            cleaned: dict[str, Any] = {
                "label": str(scrub_sensitive_telemetry(str(item.get("label") or "")))[:_MAX_LABEL_LEN]
            }
            bounds = item.get("bounds")
            if isinstance(bounds, (list, tuple)) and len(bounds) == 4 and all(not isinstance(v, bool) for v in bounds):
                try:
                    vals = [float(v) for v in bounds]
                    if all(math.isfinite(v) for v in vals):
                        cleaned["bounds"] = vals
                except (TypeError, ValueError, OverflowError):
                    pass
            safe.append(cleaned)
        return safe

    def _render_tk_overlay(self, label: str, palette: dict[str, str] | None = None) -> bool:
        if not self._enable_tk or not _has_display():
            return False
        pal = palette if palette is not None else resolve_hud_palette(
            self.theme_mode, border_color=self.border_color
        )
        pill_text = label or f"ChaosControl Active ({self.hotkey})"
        try:
            import tkinter as tk  # lazy optional stdlib GUI import

            if self._tk_root is None:
                root = tk.Tk()
                root.title("ChaosControl HUD")
                root.overrideredirect(True)
                root.attributes("-topmost", True)
                try:
                    root.attributes("-alpha", 0.85)
                except Exception:
                    pass
                root.configure(bg=pal["border_color"])
                pill = tk.Label(
                    root,
                    text=pill_text,
                    bg=pal["pill_bg"],
                    fg=pal["pill_fg"],
                    padx=8,
                    pady=4,
                )
                pill.pack(padx=2, pady=2)
                root.bind("<Control-Alt-Shift-C>", lambda _e: self.on_takeover())
                root.bind("<Control-Alt-Shift-c>", lambda _e: self.on_takeover())
                root.geometry("+12+12")
                self._tk_root = root
                self._tk_pill = pill
            else:
                self._tk_root.configure(bg=pal["border_color"])
                if self._tk_pill is not None:
                    self._tk_pill.configure(
                        text=pill_text,
                        bg=pal["pill_bg"],
                        fg=pal["pill_fg"],
                    )
            self._tk_root.update_idletasks()
            return True
        except Exception:
            self._destroy_tk_overlay()
            return False

    def _destroy_tk_overlay(self) -> None:
        root = self._tk_root
        self._tk_root = None
        self._tk_pill = None
        if root is not None:
            try:
                root.destroy()
            except Exception:
                pass

    def annotate(
        self,
        step: dict[str, Any] | None = None,
        *,
        annotations: list[dict[str, Any]] | None = None,
        label: str = "",
        cmd: str | None = None,
    ) -> dict[str, Any]:
        src = step if isinstance(step, dict) else {}
        raw_cmd = cmd if cmd is not None else src.get("cmd")
        eff_cmd = (
            raw_cmd.strip()
            if isinstance(raw_cmd, str) and raw_cmd.strip() in ("desktop.guide_annotate", "guide.annotate")
            else "desktop.guide_annotate"
        )
        eff_label = label or str(src.get("label") or "")
        eff_label = str(scrub_sensitive_telemetry(eff_label))[:_MAX_LABEL_LEN]
        eff_items = annotations if annotations is not None else (
            src.get("annotations") if isinstance(src.get("annotations"), list) else []
        )
        safe_items = self._sanitize_annotations(eff_items)
        with self._lock:
            eff_theme_mode = self.theme_mode
            eff_border_color = self.border_color
        palette = resolve_hud_palette(eff_theme_mode, border_color=eff_border_color)
        with self._lock:
            self._active = True
            self._label = eff_label
            self._annotations = safe_items
            rendered = self._render_tk_overlay(eff_label, palette)
            self._rendered = rendered
            headless = not rendered
            epoch = self.epoch_guard.current()
        return {
            "ok": True,
            "cmd": eff_cmd,
            "execution_surface": "guide",
            "active": True,
            "rendered": rendered,
            "headless": headless,
            "click_through": True,
            "focus_stolen": False,
            "border_color": self.border_color,
            "theme_mode": palette["theme_mode"],
            "resolved_theme": palette["theme"],
            "hotkey": self.hotkey,
            "label": eff_label,
            "annotations": safe_items,
            "annotation_count": len(safe_items),
            "epoch": epoch,
        }

    def clear(self) -> dict[str, Any]:
        with self._lock:
            self._active = False
            self._label = ""
            self._annotations = []
            self._rendered = False
            self._destroy_tk_overlay()
            headless = not (self._enable_tk and _has_display())
        return {
            "ok": True,
            "cmd": "guide.clear",
            "execution_surface": "guide",
            "active": False,
            "cleared": True,
            "rendered": False,
            "headless": headless,
            "click_through": True,
            "focus_stolen": False,
        }

    def on_takeover(self, reason: str = TAKEOVER_ERROR_CODE) -> dict[str, Any]:
        new_epoch = self.epoch_guard.bump(reason)
        if self._on_takeover_cb is not None:
            try:
                self._on_takeover_cb(new_epoch, reason)
            except Exception:
                pass
        cleared = self.clear()
        return {
            "ok": True,
            "error_code": TAKEOVER_ERROR_CODE,
            "reason": str(reason or TAKEOVER_ERROR_CODE),
            "epoch": new_epoch,
            "cleared": bool(cleared.get("cleared", True)),
            "focus_stolen": False,
        }

    def handle_hotkey(self, combo: str) -> dict[str, Any] | None:
        if _normalize_hotkey(combo) == _NORMALIZED_TAKEOVER_HOTKEY:
            return self.on_takeover(TAKEOVER_ERROR_CODE)
        return None

    def hide_around_capture(self) -> None:
        self.hidden_for_capture = True
        root = self._tk_root
        if root is not None:
            try:
                root.withdraw()
                root.update_idletasks()
            except Exception:
                pass

    def restore_after_capture(self) -> None:
        self.hidden_for_capture = False
        root = self._tk_root
        if root is not None and self._active:
            try:
                root.deiconify()
                root.attributes("-topmost", True)
                root.update_idletasks()
            except Exception:
                pass

    def close(self) -> None:
        self.clear()
