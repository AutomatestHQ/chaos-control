package org.automatest.chaoscontrol;

import java.util.Locale;

/**
 * Pure-JDK-17 viewport zoom/pan math and inverse coordinate mapping for {@link LiveScreenMirrorActivity}
 * (zero Android runtime dependencies so unit tests compile and execute directly under JDK 17).
 */
final class MirrorViewportMath {
    static final float MIN_ZOOM_SCALE = 1.0f;
    static final float MAX_ZOOM_SCALE = 4.0f;

    private MirrorViewportMath() {}

    static float clampScale(float rawScale) {
        if (!Float.isFinite(rawScale)) {
            return MIN_ZOOM_SCALE;
        }
        return Math.max(MIN_ZOOM_SCALE, Math.min(MAX_ZOOM_SCALE, rawScale));
    }

    static float computeClampedPan(float rawPan, float contentExtent, float viewExtent, float scale) {
        if (!Float.isFinite(rawPan)
                || !Float.isFinite(contentExtent)
                || !Float.isFinite(viewExtent)
                || !Float.isFinite(scale)
                || scale <= MIN_ZOOM_SCALE
                || contentExtent <= 0f
                || viewExtent <= 0f) {
            return 0f;
        }
        float maxPan = Math.max(0f, (contentExtent * scale - viewExtent) * 0.5f);
        return Math.max(-maxPan, Math.min(maxPan, rawPan));
    }

    static float computeFocalPanAfterScale(
            float currentPan,
            float focusCoord,
            float pivotCoord,
            float oldScale,
            float newScale
    ) {
        if (!Float.isFinite(currentPan)
                || !Float.isFinite(focusCoord)
                || !Float.isFinite(pivotCoord)
                || !Float.isFinite(oldScale)
                || !Float.isFinite(newScale)
                || oldScale <= 0f
                || newScale <= 0f) {
            return 0f;
        }
        float ratio = newScale / oldScale;
        return (focusCoord - pivotCoord) * (1f - ratio) + currentPan * ratio;
    }

    static float inverseMapContainerToFrameCoord(
            float containerCoord,
            float pivotCoord,
            float pan,
            float scale
    ) {
        if (!Float.isFinite(containerCoord) || !Float.isFinite(pivotCoord)) {
            return 0f;
        }
        float safePan = Float.isFinite(pan) ? pan : 0f;
        float safeScale = (Float.isFinite(scale) && scale > 0f) ? scale : MIN_ZOOM_SCALE;
        return ((containerCoord - safePan) - pivotCoord) / safeScale + pivotCoord;
    }

    static double[] mapContainerPointToNormalized(
            float containerX,
            float containerY,
            float pivotX,
            float pivotY,
            float panX,
            float panY,
            float scale,
            float contentLeft,
            float contentTop,
            float contentWidth,
            float contentHeight
    ) {
        if (!Float.isFinite(contentLeft) || !Float.isFinite(contentTop)
                || !Float.isFinite(contentWidth) || !Float.isFinite(contentHeight)
                || contentWidth <= 0f || contentHeight <= 0f) {
            return null;
        }
        float frameX = inverseMapContainerToFrameCoord(containerX, pivotX, panX, scale);
        float frameY = inverseMapContainerToFrameCoord(containerY, pivotY, panY, scale);
        double nx = Math.max(0.0, Math.min(1.0, (double) (frameX - contentLeft) / (double) contentWidth));
        double ny = Math.max(0.0, Math.min(1.0, (double) (frameY - contentTop) / (double) contentHeight));
        return new double[]{nx, ny};
    }

    static String formatZoomLabel(float scale) {
        if (!Float.isFinite(scale) || scale <= 1.05f) {
            return "1x";
        }
        return String.format(Locale.US, "%.1fx", scale);
    }

    /**
     * Formats the read-only top-bar zoom indicator as an integer percentage (`100%`–`400%`)
     * with `tabular-nums` compatibility (#404).
     */
    static String formatZoomPercent(float scale) {
        float clamped = clampScale(scale);
        int pct = Math.max(100, Math.min(400, Math.round(clamped * 100f)));
        return pct + "%";
    }
}
