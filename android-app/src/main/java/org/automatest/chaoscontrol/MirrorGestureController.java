package org.automatest.chaoscontrol;

/**
 * Pure-JDK-17 gesture state machine for {@link LiveScreenMirrorActivity} (#404 + Scope Expansion).
 *
 * <p>Implements full Direct Touch and Trackpad gesture parity:
 * <ul>
 *   <li><b>Direct Touch:</b> 1-finger tap, double-tap ({@code double_click}), long-press
 *       ({@code right_click} on Desktop / {@code long_press} on Android), 1-finger drag,
 *       2-finger parallel drag ({@code scroll}), 2-finger quick tap ({@code right_click}),
 *       and 2-finger pinch ({@code ZOOM_PAN}).</li>
 *   <li><b>Trackpad Mode:</b> throttled (~60 Hz, 16 ms) accelerated relative {@code move} +
 *       cursor reticle coordinates, 1-finger tap ({@code tap}), double-tap ({@code double_click}),
 *       double-tap-hold-drag ({@code drag}), 2-finger quick tap ({@code right_click}),
 *       2-finger drag ({@code scroll}), 3-finger quick tap ({@code middle_click}),
 *       and 2-finger pinch ({@code ZOOM_PAN}).</li>
 * </ul>
 */
final class MirrorGestureController {
    static final long DOUBLE_TAP_WINDOW_MS = 300L;
    static final long MULTI_FINGER_TAP_MAX_MS = 260L;
    static final long TRACKPAD_MOVE_THROTTLE_MS = 16L; // ~60 Hz
    static final float DEFAULT_SENSITIVITY = 1.35f;

    enum ActionType {
        NONE,
        TAP,
        DOUBLE_CLICK,
        RIGHT_CLICK,
        MIDDLE_CLICK,
        LONG_PRESS,
        MOVE,
        DRAG,
        SCROLL
    }

    static final class GestureEvent {
        final ActionType type;
        final double normX;
        final double normY;
        final double endNormX;
        final double endNormY;
        final double deltaX;
        final double deltaY;

        private GestureEvent(
                ActionType type,
                double normX,
                double normY,
                double endNormX,
                double endNormY,
                double deltaX,
                double deltaY
        ) {
            this.type = type;
            this.normX = normX;
            this.normY = normY;
            this.endNormX = endNormX;
            this.endNormY = endNormY;
            this.deltaX = deltaX;
            this.deltaY = deltaY;
        }

        static GestureEvent none() {
            return new GestureEvent(ActionType.NONE, 0.5, 0.5, 0.5, 0.5, 0.0, 0.0);
        }

        static GestureEvent point(ActionType type, double nx, double ny) {
            double cx = clamp01(nx);
            double cy = clamp01(ny);
            return new GestureEvent(type, cx, cy, cx, cy, 0.0, 0.0);
        }

        static GestureEvent drag(double x1, double y1, double x2, double y2) {
            return new GestureEvent(ActionType.DRAG, clamp01(x1), clamp01(y1), clamp01(x2), clamp01(y2), 0.0, 0.0);
        }

        static GestureEvent scroll(double nx, double ny, double dx, double dy) {
            return new GestureEvent(ActionType.SCROLL, clamp01(nx), clamp01(ny), clamp01(nx), clamp01(ny), dx, dy);
        }
    }

    private boolean trackpadMode = false;
    private boolean desktopTarget = true;
    private boolean naturalScroll = true;
    private boolean showRemoteCursor = true;
    private float trackpadSensitivity = DEFAULT_SENSITIVITY;

    private double cursorNormX = 0.5;
    private double cursorNormY = 0.5;
    private long lastMoveEmitMs = -TRACKPAD_MOVE_THROTTLE_MS;

    // Double-tap & double-tap-hold-drag state
    private long lastSingleTapUpMs = -DOUBLE_TAP_WINDOW_MS * 2L;
    private float lastSingleTapX = 0f;
    private float lastSingleTapY = 0f;
    private boolean pendingDoubleTap = false;
    private boolean pendingDoubleTapDrag = false;
    private boolean activeDoubleTapDrag = false;
    private double doubleTapDragStartX = 0.5;
    private double doubleTapDragStartY = 0.5;
    // Deferred single-tap commit prevents emitting TAP + DOUBLE_CLICK (3 clicks total) on double-tap.
    private boolean pendingSingleTap = false;
    private long pendingSingleTapDueMs = 0L;
    private double pendingSingleTapNormX = 0.5;
    private double pendingSingleTapNormY = 0.5;

    // Multi-finger tap & scroll state
    private int maxPointersInGesture = 1;
    private long multiDownMs = 0L;
    private float multiDownCentroidX = 0f;
    private float multiDownCentroidY = 0f;
    private float initialTwoFingerSpanPx = 0f;
    private boolean multiMovedPastSlop = false;
    private double scrollAccumX = 0.0;
    private double scrollAccumY = 0.0;

    void setTrackpadMode(boolean enabled) {
        this.trackpadMode = enabled;
        resetTransientGestureState();
    }

    boolean isTrackpadMode() {
        return trackpadMode;
    }

    void setDesktopTarget(boolean desktop) {
        this.desktopTarget = desktop;
    }

    boolean isDesktopTarget() {
        return desktopTarget;
    }

    void setNaturalScroll(boolean natural) {
        this.naturalScroll = natural;
    }

    boolean isNaturalScroll() {
        return naturalScroll;
    }

    void setShowRemoteCursor(boolean show) {
        this.showRemoteCursor = show;
    }

    boolean isShowRemoteCursor() {
        return showRemoteCursor;
    }

    void setTrackpadSensitivity(float sensitivity) {
        if (Float.isFinite(sensitivity)) {
            this.trackpadSensitivity = Math.max(0.5f, Math.min(3.0f, sensitivity));
        }
    }

    float trackpadSensitivity() {
        return trackpadSensitivity;
    }

    double cursorNormX() {
        return cursorNormX;
    }

    double cursorNormY() {
        return cursorNormY;
    }

    void setCursorNormalized(double nx, double ny) {
        cursorNormX = clamp01(nx);
        cursorNormY = clamp01(ny);
    }

    void resetTransientGestureState() {
        pendingDoubleTap = false;
        pendingDoubleTapDrag = false;
        activeDoubleTapDrag = false;
        pendingSingleTap = false;
        pendingSingleTapDueMs = 0L;
        maxPointersInGesture = 1;
        multiMovedPastSlop = false;
        initialTwoFingerSpanPx = 0f;
        scrollAccumX = 0.0;
        scrollAccumY = 0.0;
    }

    boolean hasPendingTap() {
        return pendingSingleTap;
    }

    long pendingTapDueMs() {
        return pendingSingleTapDueMs;
    }

    void cancelPendingTap() {
        pendingSingleTap = false;
        pendingSingleTapDueMs = 0L;
    }

    GestureEvent flushPendingTap(long nowMs) {
        if (!pendingSingleTap || nowMs < pendingSingleTapDueMs) {
            return GestureEvent.none();
        }
        return flushPendingTapNow();
    }

    GestureEvent flushPendingTapNow() {
        if (!pendingSingleTap) {
            return GestureEvent.none();
        }
        pendingSingleTap = false;
        pendingSingleTapDueMs = 0L;
        return GestureEvent.point(ActionType.TAP, pendingSingleTapNormX, pendingSingleTapNormY);
    }

    /**
     * Called on single-finger ACTION_DOWN. Detects whether this press begins a
     * double-tap or double-tap-hold-drag within {@link #DOUBLE_TAP_WINDOW_MS}.
     */
    void onPrimaryDown(float x, float y, long nowMs, float doubleTapSlopPx) {
        maxPointersInGesture = 1;
        multiMovedPastSlop = false;
        activeDoubleTapDrag = false;
        boolean withinTime = (nowMs - lastSingleTapUpMs) >= 0L && (nowMs - lastSingleTapUpMs) <= DOUBLE_TAP_WINDOW_MS;
        boolean withinSlop = Math.hypot(x - lastSingleTapX, y - lastSingleTapY) <= Math.max(1f, doubleTapSlopPx);
        if (withinTime && withinSlop) {
            pendingSingleTap = false;
            pendingSingleTapDueMs = 0L;
            pendingDoubleTap = true;
        } else {
            pendingDoubleTap = false;
        }
        pendingDoubleTapDrag = trackpadMode && withinTime && withinSlop;
        if (pendingDoubleTapDrag) {
            doubleTapDragStartX = cursorNormX;
            doubleTapDragStartY = cursorNormY;
        }
    }

    /**
     * Called on ACTION_POINTER_DOWN for 2-finger or 3-finger gestures.
     */
    void onPointerDown(int pointerCount, float centroidX, float centroidY, long nowMs) {
        onPointerDown(pointerCount, centroidX, centroidY, 0f, nowMs);
    }

    void onPointerDown(int pointerCount, float centroidX, float centroidY, float spanPx, long nowMs) {
        pendingDoubleTap = false;
        pendingDoubleTapDrag = false;
        activeDoubleTapDrag = false;
        pendingSingleTap = false;
        pendingSingleTapDueMs = 0L;
        if (pointerCount > maxPointersInGesture) {
            maxPointersInGesture = pointerCount;
        }
        if (pointerCount == 2 || multiDownMs == 0L) {
            multiDownMs = nowMs;
            multiDownCentroidX = centroidX;
            multiDownCentroidY = centroidY;
            initialTwoFingerSpanPx = Math.max(0f, spanPx);
            multiMovedPastSlop = false;
            scrollAccumX = 0.0;
            scrollAccumY = 0.0;
        }
    }

    boolean isParallelTwoFingerScroll(float currentSpanPx, float slopPx) {
        if (initialTwoFingerSpanPx <= 0f || currentSpanPx <= 0f) {
            return true;
        }
        return Math.abs(currentSpanPx - initialTwoFingerSpanPx) <= Math.max(8f, slopPx * 0.75f);
    }

    /**
     * Processes relative 1-finger movement in Trackpad mode with velocity acceleration
     * and ~60 Hz throttling. Returns {@link ActionType#MOVE} when throttled emission is due.
     */
    GestureEvent onTrackpadMove(
            float deltaPxX,
            float deltaPxY,
            float surfaceWidthPx,
            float surfaceHeightPx,
            long nowMs,
            boolean movedPastSlop
    ) {
        if (!trackpadMode || surfaceWidthPx <= 0f || surfaceHeightPx <= 0f) {
            return GestureEvent.none();
        }
        if (pendingDoubleTapDrag && movedPastSlop) {
            activeDoubleTapDrag = true;
        }
        double speedPx = Math.hypot(deltaPxX, deltaPxY);
        double accel = trackpadSensitivity * (1.0 + Math.min(1.25, speedPx / 48.0));
        double relDx = ((double) deltaPxX * accel) / (double) surfaceWidthPx;
        double relDy = ((double) deltaPxY * accel) / (double) surfaceHeightPx;
        cursorNormX = clamp01(cursorNormX + relDx);
        cursorNormY = clamp01(cursorNormY + relDy);

        if (nowMs - lastMoveEmitMs >= TRACKPAD_MOVE_THROTTLE_MS) {
            lastMoveEmitMs = nowMs;
            return GestureEvent.point(ActionType.MOVE, cursorNormX, cursorNormY);
        }
        return GestureEvent.none();
    }

    /**
     * Processes 2-finger parallel drag when not actively pinch-zooming (zoom == 1x and scale delta tiny).
     */
    GestureEvent onTwoFingerScrollMove(
            float centroidX,
            float centroidY,
            float deltaX,
            float deltaY,
            float slopPx
    ) {
        if (Math.hypot(centroidX - multiDownCentroidX, centroidY - multiDownCentroidY) > slopPx) {
            multiMovedPastSlop = true;
        }
        if (!multiMovedPastSlop) {
            return GestureEvent.none();
        }
        double sign = naturalScroll ? -1.0 : 1.0;
        scrollAccumX += deltaX * 2.2 * sign;
        scrollAccumY += deltaY * 2.2 * sign;
        if (Math.abs(scrollAccumX) < 4.0 && Math.abs(scrollAccumY) < 4.0) {
            return GestureEvent.none();
        }
        double emitDx = scrollAccumX;
        double emitDy = scrollAccumY;
        scrollAccumX = 0.0;
        scrollAccumY = 0.0;
        return GestureEvent.scroll(cursorNormX, cursorNormY, emitDx, emitDy);
    }

    /**
     * Resolves multi-finger gesture completion on final ACTION_UP.
     * Quick 2-finger tap -> RIGHT_CLICK; quick 3-finger tap -> MIDDLE_CLICK.
     */
    GestureEvent onMultiTouchUp(long nowMs, boolean scalingOccurred) {
        int peaks = maxPointersInGesture;
        boolean moved = multiMovedPastSlop;
        long elapsed = nowMs - multiDownMs;
        maxPointersInGesture = 1;
        multiDownMs = 0L;
        multiMovedPastSlop = false;
        initialTwoFingerSpanPx = 0f;
        scrollAccumX = 0.0;
        scrollAccumY = 0.0;
        if (scalingOccurred || moved || elapsed < 0L || elapsed > MULTI_FINGER_TAP_MAX_MS) {
            return GestureEvent.none();
        }
        if (peaks >= 3) {
            return GestureEvent.point(ActionType.MIDDLE_CLICK, cursorNormX, cursorNormY);
        }
        if (peaks == 2) {
            return GestureEvent.point(ActionType.RIGHT_CLICK, cursorNormX, cursorNormY);
        }
        return GestureEvent.none();
    }

    /**
     * Resolves single-finger long-press timeout.
     * Desktop targets map long-press to {@code RIGHT_CLICK}; Android targets map to {@code LONG_PRESS}.
     */
    GestureEvent onLongPress(double directNormX, double directNormY) {
        pendingDoubleTap = false;
        pendingDoubleTapDrag = false;
        pendingSingleTap = false;
        pendingSingleTapDueMs = 0L;
        double nx = trackpadMode ? cursorNormX : clamp01(directNormX);
        double ny = trackpadMode ? cursorNormY : clamp01(directNormY);
        cursorNormX = nx;
        cursorNormY = ny;
        ActionType type = desktopTarget ? ActionType.RIGHT_CLICK : ActionType.LONG_PRESS;
        return GestureEvent.point(type, nx, ny);
    }

    /**
     * Resolves single-finger ACTION_UP in either Trackpad or Direct Touch mode.
     * Handles tap, double-tap ({@code DOUBLE_CLICK}), drag, and trackpad double-tap-hold-drag.
     */
    GestureEvent onSingleFingerUp(
            float upX,
            float upY,
            long nowMs,
            boolean movedPastSlop,
            float doubleTapSlopPx,
            double startNormX,
            double startNormY,
            double endNormX,
            double endNormY
    ) {
        if (trackpadMode) {
            if (activeDoubleTapDrag) {
                activeDoubleTapDrag = false;
                pendingDoubleTap = false;
                pendingDoubleTapDrag = false;
                pendingSingleTap = false;
                pendingSingleTapDueMs = 0L;
                lastSingleTapUpMs = -DOUBLE_TAP_WINDOW_MS * 2L;
                return GestureEvent.drag(doubleTapDragStartX, doubleTapDragStartY, cursorNormX, cursorNormY);
            }
            if (movedPastSlop) {
                pendingDoubleTap = false;
                pendingDoubleTapDrag = false;
                pendingSingleTap = false;
                pendingSingleTapDueMs = 0L;
                // Emit final pointer settle position so remote cursor matches reticle exactly.
                lastMoveEmitMs = nowMs;
                return GestureEvent.point(ActionType.MOVE, cursorNormX, cursorNormY);
            }
            boolean isDouble = pendingDoubleTap
                    || pendingDoubleTapDrag
                    || ((nowMs - lastSingleTapUpMs) >= 0L
                            && (nowMs - lastSingleTapUpMs) <= DOUBLE_TAP_WINDOW_MS
                            && Math.hypot(upX - lastSingleTapX, upY - lastSingleTapY) <= Math.max(1f, doubleTapSlopPx));
            pendingDoubleTap = false;
            pendingDoubleTapDrag = false;
            if (isDouble) {
                pendingSingleTap = false;
                pendingSingleTapDueMs = 0L;
                lastSingleTapUpMs = -DOUBLE_TAP_WINDOW_MS * 2L;
                return GestureEvent.point(ActionType.DOUBLE_CLICK, cursorNormX, cursorNormY);
            }
            lastSingleTapUpMs = nowMs;
            lastSingleTapX = upX;
            lastSingleTapY = upY;
            pendingSingleTap = true;
            pendingSingleTapDueMs = nowMs + DOUBLE_TAP_WINDOW_MS;
            pendingSingleTapNormX = cursorNormX;
            pendingSingleTapNormY = cursorNormY;
            return GestureEvent.none();
        }

        // Direct Touch mode
        double nx = clamp01(endNormX);
        double ny = clamp01(endNormY);
        cursorNormX = nx;
        cursorNormY = ny;
        if (movedPastSlop) {
            pendingDoubleTap = false;
            pendingSingleTap = false;
            pendingSingleTapDueMs = 0L;
            lastSingleTapUpMs = -DOUBLE_TAP_WINDOW_MS * 2L;
            return GestureEvent.drag(startNormX, startNormY, nx, ny);
        }
        boolean isDouble = pendingDoubleTap
                || ((nowMs - lastSingleTapUpMs) >= 0L
                        && (nowMs - lastSingleTapUpMs) <= DOUBLE_TAP_WINDOW_MS
                        && Math.hypot(upX - lastSingleTapX, upY - lastSingleTapY) <= Math.max(1f, doubleTapSlopPx));
        pendingDoubleTap = false;
        if (isDouble) {
            pendingSingleTap = false;
            pendingSingleTapDueMs = 0L;
            lastSingleTapUpMs = -DOUBLE_TAP_WINDOW_MS * 2L;
            return GestureEvent.point(ActionType.DOUBLE_CLICK, nx, ny);
        }
        lastSingleTapUpMs = nowMs;
        lastSingleTapX = upX;
        lastSingleTapY = upY;
        pendingSingleTap = true;
        pendingSingleTapDueMs = nowMs + DOUBLE_TAP_WINDOW_MS;
        pendingSingleTapNormX = nx;
        pendingSingleTapNormY = ny;
        return GestureEvent.none();
    }

    static double clamp01(double v) {
        if (!Double.isFinite(v)) {
            return 0.5;
        }
        return Math.max(0.0, Math.min(1.0, v));
    }
}
