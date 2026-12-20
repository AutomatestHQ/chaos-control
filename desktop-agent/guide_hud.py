#!/usr/bin/env python3
"""
guide_hud.py - Headless-safe click-through Guide HUD & local takeover epoch guard.

Manages the active-campaign visual consent border / corner pill (`focus_stolen: False`),
lazy optional Tkinter rendering only when a display is present and `enable_tk=True`, and
the `Ctrl+Alt+Shift+C` local takeover hotkey bound to `GenerationEpochGuard`.

Pure Python stdlib (+ lazy optional `tkinter`), zero `input()`.
"""

from __future__ import annotations

import math
import os
import sys
import threading
from pathlib import Path
from typing import Any, Callable

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from core.learning_engine import scrub_sensitive_telemetry  # noqa: E402

TAKEOVER_HOTKEY = "Ctrl+Alt+Shift+C"
TAKEOVER_ERROR_CODE = "USER_TAKEOVER_EPOCH_REVOKED"
CONSENT_BORDER_COLOR = "#F59E0B"
_MAX_ANNOTATIONS = 32
_MAX_LABEL_LEN = 128


class GenerationEpochGuard:
    """Thread-safe monotonic integer takeover epoch guard."""

    def __init__(self, initial_epoch: int = 1) -> None:
        self._lock = threading.Lock()
        self._epoch = max(1, int(initial_epoch))
        self._last_reason = ""

    def current(self) -> int:
        with self._lock:
            return self._epoch

    @property
    def current_epoch(self) -> int:
        return self.current()

    @property
    def last_reason(self) -> str:
        with self._lock:
            return self._last_reason

    def bump(self, reason: str = TAKEOVER_ERROR_CODE) -> int:
        with self._lock:
            self._epoch += 1
            self._last_reason = str(reason or TAKEOVER_ERROR_CODE)
            return self._epoch

    def bump_takeover(self) -> int:
        return self.bump(TAKEOVER_ERROR_CODE)

    def is_current(self, epoch: int) -> bool:
        if isinstance(epoch, bool) or not isinstance(epoch, int):
            return False
        with self._lock:
            return epoch == self._epoch

    def validate_step(self, step: dict[str, Any]) -> None:
        if not isinstance(step, dict):
            return
        if "generation_epoch" in step and step["generation_epoch"] is not None:
            raw = step["generation_epoch"]
            if isinstance(raw, bool) or not isinstance(raw, int):
                raise ValueError(f"GENERATION_EPOCH_INVALID: invalid generation_epoch {raw!r}")
            with self._lock:
                cur = self._epoch
            if raw < cur:
                raise RuntimeError(f"{TAKEOVER_ERROR_CODE}: step epoch {raw} < current {cur}")


def _has_display() -> bool:
    if sys.platform.startswith("linux") or sys.platform.endswith("bsd"):
        return bool(os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY"))
    return True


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
    ) -> None:
        self.epoch_guard = epoch_guard if epoch_guard is not None else GenerationEpochGuard()
        self._on_takeover_cb = on_takeover_cb
        self._enable_tk = bool(enable_tk)
        self.border_color = str(border_color or CONSENT_BORDER_COLOR)
        self._lock = threading.RLock()
        self._active = False
        self._label = ""
        self._annotations: list[dict[str, Any]] = []
        self._tk_root: Any | None = None
        self._rendered = False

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

    def _render_tk_overlay(self, label: str) -> bool:
        if not self._enable_tk or not _has_display():
            return False
        try:
            import tkinter as tk  # lazy optional stdlib GUI import

            if self._tk_root is None:
                root = tk.Tk()
                root.overrideredirect(True)
                root.attributes("-topmost", True)
                try:
                    root.attributes("-alpha", 0.85)
                except Exception:
                    pass
                root.configure(bg=self.border_color)
                pill = tk.Label(
                    root,
                    text=label or f"ChaosControl Active ({self.hotkey})",
                    bg="#111827",
                    fg=self.border_color,
                    padx=8,
                    pady=4,
                )
                pill.pack(padx=2, pady=2)
                root.bind("<Control-Alt-Shift-C>", lambda _e: self.on_takeover())
                root.bind("<Control-Alt-Shift-c>", lambda _e: self.on_takeover())
                root.geometry("+12+12")
                self._tk_root = root
            self._tk_root.update_idletasks()
            return True
        except Exception:
            self._destroy_tk_overlay()
            return False

    def _destroy_tk_overlay(self) -> None:
        root = self._tk_root
        self._tk_root = None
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
            self._active = True
            self._label = eff_label
            self._annotations = safe_items
            rendered = self._render_tk_overlay(eff_label)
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

    def close(self) -> None:
        self.clear()
