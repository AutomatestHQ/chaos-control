package org.automatest.chaoscontrol.ui.caliber;

import android.graphics.Paint;
import android.text.TextUtils;
import android.view.MotionEvent;
import android.view.View;
import android.widget.TextView;

import java.util.function.BooleanSupplier;

/**
 * Caliber v2.1 Zero-Deformation Press Physics & Zero-CLS Pre-Measurement helper (#401).
 *
 * <p>Binds press feedback strictly to ACTION_DOWN -> ACTION_UP/ACTION_CANCEL (never post-release
 * in onClick), sets explicit center pivots, clears conflicting Android default StateListAnimator,
 * and respects prefers-reduced-motion with a 0ms instant cut.
 */
public final class CaliberPressFeedback {
    private CaliberPressFeedback() {
    }

    public static void attach(View view, BooleanSupplier reducedMotionSupplier) {
        if (view == null) {
            return;
        }
        try {
            view.setStateListAnimator(null);
        } catch (Throwable ignored) {
        }
        view.setOnTouchListener((v, event) -> {
            if (event == null) {
                return false;
            }
            boolean reduced = reducedMotionSupplier != null && reducedMotionSupplier.getAsBoolean();
            int action = event.getActionMasked();
            if (action == MotionEvent.ACTION_DOWN) {
                if (!v.isEnabled()) {
                    return false;
                }
                applyCenterPivot(v);
                int ms = CaliberLayoutContract.resolvePressDownMs(reduced);
                v.animate().cancel();
                if (ms <= 0) {
                    v.setScaleX(CaliberLayoutContract.REST_SCALE);
                    v.setScaleY(CaliberLayoutContract.REST_SCALE);
                } else {
                    v.animate()
                            .scaleX(CaliberLayoutContract.PRESS_DOWN_SCALE)
                            .scaleY(CaliberLayoutContract.PRESS_DOWN_SCALE)
                            .setDuration(ms)
                            .start();
                }
            } else if (action == MotionEvent.ACTION_UP || action == MotionEvent.ACTION_CANCEL) {
                applyCenterPivot(v);
                int ms = CaliberLayoutContract.resolvePressReleaseMs(reduced);
                v.animate().cancel();
                if (ms <= 0) {
                    v.setScaleX(CaliberLayoutContract.REST_SCALE);
                    v.setScaleY(CaliberLayoutContract.REST_SCALE);
                } else {
                    v.animate()
                            .scaleX(CaliberLayoutContract.REST_SCALE)
                            .scaleY(CaliberLayoutContract.REST_SCALE)
                            .setDuration(ms)
                            .start();
                }
            }
            return false;
        });
    }

    public static void applyCenterPivot(View v) {
        if (v == null) {
            return;
        }
        int w = v.getWidth();
        int h = v.getHeight();
        if (w > 0 && h > 0) {
            v.setPivotX(w * 0.5f);
            v.setPivotY(h * 0.5f);
        }
    }

    /**
     * Pre-measures all possible phase labels at current textSize/fontScale, enforces singleLine +
     * END ellipsize, and locks minWidth so toggling labels causes zero sibling reflow (CLS === 0).
     */
    public static int lockMinWidthForLabels(TextView tv, int minFloorPx, String... phaseLabels) {
        if (tv == null) {
            return Math.max(0, minFloorPx);
        }
        tv.setSingleLine(true);
        tv.setMaxLines(1);
        tv.setEllipsize(TextUtils.TruncateAt.END);
        Paint paint = tv.getPaint();
        float[] widths = new float[phaseLabels == null ? 0 : phaseLabels.length];
        if (paint != null && phaseLabels != null) {
            for (int i = 0; i < phaseLabels.length; i++) {
                String lbl = phaseLabels[i];
                widths[i] = (lbl == null || lbl.isEmpty()) ? 0f : paint.measureText(lbl);
            }
        }
        int padH = Math.max(0, tv.getPaddingLeft()) + Math.max(0, tv.getPaddingRight()) + 8;
        int locked = CaliberLayoutContract.computeLockedMinWidthPx(widths, padH, minFloorPx);
        tv.setMinWidth(locked);
        tv.setMinimumWidth(locked);
        return locked;
    }
}
