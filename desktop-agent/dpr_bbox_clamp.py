"""HiDPI bitmap -> CSS coordinate normalisation with edge clamping (#149; midscene #1876, #3351).

Screenshots are captured in device pixels; clicks are dispatched in CSS pixels. Coordinates
are divided by the device-pixel ratio and clamped to ``[0, css_dim - 1]`` so a box touching the
right or bottom edge can never produce an off-viewport click.
"""

from __future__ import annotations

import math
from typing import Any

DPR_INVALID = "DPR_INVALID"


class DprClampError(ValueError):
    def __init__(self, detail: str) -> None:
        super().__init__(f"{DPR_INVALID}: {detail}")
        self.code = DPR_INVALID


def _num(val: Any, name: str) -> float:
    if isinstance(val, bool):
        raise DprClampError(f"{name} must be a number")
    try:
        out = float(val)
    except (TypeError, ValueError):
        raise DprClampError(f"{name} must be a number") from None
    if not math.isfinite(out):
        raise DprClampError(f"{name} must be finite")
    return out


def clamp_css(value: float, css_dim: float) -> float:
    hi = max(0.0, float(css_dim) - 1.0)
    return min(max(0.0, value), hi)


def bitmap_to_css_point(x: Any, y: Any, *, dpr: Any, css_width: Any, css_height: Any) -> tuple[float, float]:
    ratio = _num(dpr, "dpr")
    if ratio <= 0.0 or ratio > 8.0:
        raise DprClampError("dpr must be in (0, 8]")
    w = _num(css_width, "css_width")
    h = _num(css_height, "css_height")
    if w < 1.0 or h < 1.0:
        raise DprClampError("css viewport must be at least 1x1")
    return (clamp_css(_num(x, "x") / ratio, w), clamp_css(_num(y, "y") / ratio, h))


def bitmap_bbox_center_css(
    bbox: Any, *, dpr: Any, css_width: Any, css_height: Any
) -> tuple[float, float]:
    if not isinstance(bbox, (list, tuple)) or len(bbox) != 4:
        raise DprClampError("bbox must have 4 numbers")
    left, top, right, bottom = (_num(v, "bbox") for v in bbox)
    if right < left or bottom < top:
        raise DprClampError("bbox is inverted")
    return bitmap_to_css_point((left + right) / 2.0, (top + bottom) / 2.0, dpr=dpr, css_width=css_width,
                               css_height=css_height)


def maybe_css_point(step: dict[str, Any], x: Any, y: Any) -> tuple[Any, Any]:
    """Apply DPR normalisation when a step carries ``bitmap_dpr`` + CSS viewport size."""
    if not isinstance(step, dict) or "bitmap_dpr" not in step:
        return (x, y)
    return bitmap_to_css_point(x, y, dpr=step.get("bitmap_dpr"), css_width=step.get("css_width"),
                               css_height=step.get("css_height"))
