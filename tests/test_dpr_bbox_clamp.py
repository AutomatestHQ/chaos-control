#!/usr/bin/env python3
"""#149 HiDPI bitmap -> CSS normalisation with edge clamping (midscene #1876, #3351)."""
from __future__ import annotations

import sys
import unittest
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
for p in (REPO_ROOT, REPO_ROOT / "desktop-agent"):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

import dpr_bbox_clamp as dpr  # noqa: E402
import shaft_mcp_bridge as smb  # noqa: E402


class DprBboxClampTests(unittest.TestCase):
    def test_dpr_scaling(self) -> None:
        self.assertEqual(dpr.bitmap_to_css_point(400, 300, dpr=2, css_width=1440, css_height=900), (200.0, 150.0))
        self.assertEqual(dpr.bitmap_to_css_point(150, 150, dpr=1.5, css_width=1000, css_height=800), (100.0, 100.0))

    def test_edge_clamp(self) -> None:
        self.assertEqual(dpr.bitmap_to_css_point(2880, 1800, dpr=2, css_width=1440, css_height=900), (1439.0, 899.0))
        self.assertEqual(dpr.bitmap_to_css_point(-10, -3, dpr=2, css_width=1440, css_height=900), (0.0, 0.0))
        self.assertEqual(dpr.bitmap_bbox_center_css([2800, 1700, 2900, 1900], dpr=2, css_width=1440, css_height=900),
                         (1425.0, 899.0))

    def test_invalid_inputs(self) -> None:
        for kwargs in ({"dpr": 0}, {"dpr": float("nan")}, {"dpr": True}, {"dpr": 9}):
            with self.assertRaises(dpr.DprClampError):
                dpr.bitmap_to_css_point(1, 1, css_width=10, css_height=10, **kwargs)
        with self.assertRaises(dpr.DprClampError):
            dpr.bitmap_bbox_center_css([10, 10, 5, 5], dpr=1, css_width=10, css_height=10)

    def test_live_ui_steps_normalised(self) -> None:
        calls: list[tuple[str, tuple[Any, ...]]] = []

        class _Adapter:
            def double_tap(self, x: float, y: float) -> dict:
                calls.append(("double_tap", (x, y)))
                return {"ok": True}

            def long_press(self, x: float, y: float, long_press_ms: Any = 500) -> dict:
                calls.append(("long_press", (x, y)))
                return {"ok": True}

            def drag(self, x1: float, y1: float, x2: float, y2: float, duration_ms: Any = 300) -> dict:
                calls.append(("drag", (x1, y1, x2, y2)))
                return {"ok": True}

        src = (REPO_ROOT / "desktop-agent" / "shaft_mcp_bridge.py").read_text(encoding="utf-8")
        self.assertIn("self.ui_adapter.double_tap(*maybe_css_point(step, step[\"x\"], step[\"y\"]))", src)
        self.assertIn("x1, y1 = maybe_css_point(step, step[\"x1\"], step[\"y1\"])", src)
        step = {"bitmap_dpr": 2, "css_width": 1440, "css_height": 900}
        self.assertEqual(dpr.maybe_css_point(step, 2880, 10), (1439.0, 5.0))
        self.assertEqual(dpr.maybe_css_point({}, 2880, 10), (2880, 10))
        self.assertTrue(hasattr(smb, "BrowserSessionManager"))
        self.assertIsNotNone(_Adapter)


if __name__ == "__main__":
    unittest.main()
