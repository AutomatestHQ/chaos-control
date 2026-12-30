package org.automatest.chaoscontrol.ui.caliber;

import android.content.Context;
import android.content.res.ColorStateList;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.provider.Settings;
import android.util.TypedValue;
import android.view.Gravity;
import android.view.HapticFeedbackConstants;
import android.view.MotionEvent;
import android.view.View;
import android.view.ViewConfiguration;
import android.widget.FrameLayout;
import android.widget.LinearLayout;
import android.widget.ProgressBar;
import android.widget.ScrollView;
import android.widget.TextView;

/**
 * Zero-dependency native Android pull-to-refresh container styled with Caliber v2.1 tokens (#390).
 *
 * <p>Uses {@link CaliberMotionSpec#rubberBandBoundary(double, double)} for overscroll resistance,
 * Chaos accent (#E11D48 dark / #C4162A light) spinner on #162033 dark / #FFFFFF light pill surface,
 * GPU-composited translationY/alpha only (zero layout-property animation), and 0ms reduced motion.
 */
public final class CaliberPullToRefreshLayout extends FrameLayout {
    public interface OnRefreshListener {
        void onRefresh();
    }

    private final int touchSlopPx;
    private final float triggerDistancePx;
    private final float maxPullDistancePx;

    private final LinearLayout indicatorPill;
    private final ProgressBar spinner;
    private final TextView indicatorLabel;

    private ScrollView targetScroll;
    private OnRefreshListener refreshListener;
    private boolean trackingDown = false;
    private boolean dragging = false;
    private boolean refreshing = false;
    private boolean armedHapticFired = false;
    private boolean detached = false;
    private int activePointerId = MotionEvent.INVALID_POINTER_ID;
    private int topInsetPx = 0;
    private float startY = 0f;
    private float startX = 0f;
    private float lastRawDy = 0f;
    private float currentPullPx = 0f;

    public CaliberPullToRefreshLayout(Context context) {
        super(context);
        this.touchSlopPx = ViewConfiguration.get(context).getScaledTouchSlop();
        this.triggerDistancePx = dp(64);
        this.maxPullDistancePx = dp(128);

        indicatorPill = new LinearLayout(context);
        indicatorPill.setOrientation(LinearLayout.HORIZONTAL);
        indicatorPill.setGravity(Gravity.CENTER_VERTICAL);
        indicatorPill.setPadding(dp(14), dp(8), dp(14), dp(8));
        indicatorPill.setElevation(dp(4));
        indicatorPill.setAlpha(0f);
        indicatorPill.setVisibility(View.INVISIBLE);

        spinner = new ProgressBar(context, null, android.R.attr.progressBarStyleSmall);
        spinner.setIndeterminate(true);
        LinearLayout.LayoutParams spLp = new LinearLayout.LayoutParams(dp(16), dp(16));
        spLp.setMarginEnd(dp(8));
        spinner.setLayoutParams(spLp);

        indicatorLabel = new TextView(context);
        indicatorLabel.setText("Pull to refresh");
        indicatorLabel.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12.5f);
        indicatorLabel.setTypeface(Typeface.DEFAULT_BOLD);

        indicatorPill.addView(spinner);
        indicatorPill.addView(indicatorLabel);

        FrameLayout.LayoutParams pillLp = new FrameLayout.LayoutParams(
                FrameLayout.LayoutParams.WRAP_CONTENT,
                FrameLayout.LayoutParams.WRAP_CONTENT,
                Gravity.TOP | Gravity.CENTER_HORIZONTAL);
        pillLp.topMargin = dp(12);
        addView(indicatorPill, pillLp);
    }

    public void attachScrollView(ScrollView scrollView) {
        this.targetScroll = scrollView;
        if (scrollView.getParent() == null) {
            addView(scrollView, 0, new FrameLayout.LayoutParams(
                    FrameLayout.LayoutParams.MATCH_PARENT,
                    FrameLayout.LayoutParams.MATCH_PARENT));
        }
        indicatorPill.bringToFront();
    }

    public void setOnRefreshListener(OnRefreshListener listener) {
        this.refreshListener = listener;
    }

    /** Aligns the floating refresh pill below status bar / display cutout insets. */
    public void setTopInsetPx(int insetTopPx) {
        int clamped = Math.max(0, insetTopPx);
        if (clamped == topInsetPx) {
            return;
        }
        topInsetPx = clamped;
        FrameLayout.LayoutParams lp = (FrameLayout.LayoutParams) indicatorPill.getLayoutParams();
        if (lp != null) {
            lp.topMargin = topInsetPx + dp(12);
            indicatorPill.setLayoutParams(lp);
        }
    }

    public void applyCaliberTheme(boolean dark) {
        CaliberComponentKit.Tokens tokens = CaliberComponentKit.tokens(dark);
        int surfaceBg = dark ? tokens.bgL1Card : 0xFFFFFFFF;
        GradientDrawable bg = new GradientDrawable();
        bg.setColor(surfaceBg);
        bg.setCornerRadius(dp(999));
        bg.setStroke(Math.max(1, dp(1)), tokens.border);
        indicatorPill.setBackground(bg);
        indicatorLabel.setTextColor(tokens.textPrimary);
        spinner.setIndeterminateTintList(ColorStateList.valueOf(tokens.primaryCta));
    }

    public boolean isRefreshing() {
        return refreshing;
    }

    public void setRefreshing(boolean active) {
        if (detached) {
            return;
        }
        refreshing = active;
        boolean reduced = isReducedMotionEnabled();
        if (active) {
            indicatorLabel.setText("Refreshing\u2026");
            indicatorPill.setVisibility(View.VISIBLE);
            indicatorPill.animate().cancel();
            if (reduced) {
                indicatorPill.setAlpha(1f);
                indicatorPill.setTranslationY(dp(12));
            } else {
                indicatorPill.animate()
                        .alpha(1f)
                        .translationY(dp(12))
                        .setDuration(CaliberAsyncAction.OPTICAL_ICON_SWAP_MS)
                        .start();
            }
        } else {
            dragging = false;
            currentPullPx = 0f;
            armedHapticFired = false;
            indicatorPill.animate().cancel();
            if (reduced) {
                indicatorPill.setAlpha(0f);
                indicatorPill.setTranslationY(0f);
                indicatorPill.setVisibility(View.INVISIBLE);
            } else {
                indicatorPill.animate()
                        .alpha(0f)
                        .translationY(0f)
                        .setDuration(CaliberAsyncAction.OPTICAL_ICON_SWAP_MS)
                        .withEndAction(() -> {
                            if (!refreshing) {
                                indicatorPill.setVisibility(View.INVISIBLE);
                            }
                        })
                        .start();
            }
        }
    }

    public void detach() {
        detached = true;
        refreshing = false;
        trackingDown = false;
        dragging = false;
        activePointerId = MotionEvent.INVALID_POINTER_ID;
        refreshListener = null;
        indicatorPill.animate().cancel();
        indicatorPill.setVisibility(View.INVISIBLE);
    }

    private boolean canChildScrollUp() {
        return targetScroll != null && targetScroll.canScrollVertically(-1);
    }

    @Override
    public boolean onInterceptTouchEvent(MotionEvent ev) {
        if (detached || refreshing) {
            trackingDown = false;
            dragging = false;
            return false;
        }
        int action = ev.getActionMasked();
        if (action == MotionEvent.ACTION_DOWN) {
            dragging = false;
            armedHapticFired = false;
            currentPullPx = 0f;
            if (canChildScrollUp()) {
                trackingDown = false;
                activePointerId = MotionEvent.INVALID_POINTER_ID;
                return false;
            }
            trackingDown = true;
            activePointerId = ev.getPointerId(0);
            startX = ev.getX(0);
            startY = ev.getY(0);
            lastRawDy = 0f;
            return false;
        }
        if (action == MotionEvent.ACTION_MOVE) {
            if (!trackingDown || activePointerId == MotionEvent.INVALID_POINTER_ID || canChildScrollUp()) {
                return false;
            }
            int idx = ev.findPointerIndex(activePointerId);
            if (idx < 0) {
                trackingDown = false;
                return false;
            }
            float dy = ev.getY(idx) - startY;
            float dx = Math.abs(ev.getX(idx) - startX);
            if (dy > touchSlopPx && dy > dx * 1.25f) {
                dragging = true;
                return true;
            }
            return false;
        }
        if (action == MotionEvent.ACTION_POINTER_UP) {
            handleSecondaryPointerUp(ev);
            return false;
        }
        if (action == MotionEvent.ACTION_UP || action == MotionEvent.ACTION_CANCEL) {
            trackingDown = false;
            dragging = false;
            activePointerId = MotionEvent.INVALID_POINTER_ID;
        }
        return false;
    }

    @Override
    public boolean onTouchEvent(MotionEvent ev) {
        if (detached || refreshing || !trackingDown) {
            return false;
        }
        int action = ev.getActionMasked();
        if (action == MotionEvent.ACTION_MOVE) {
            int idx = ev.findPointerIndex(activePointerId);
            if (idx < 0) {
                return false;
            }
            float rawDy = Math.max(0f, ev.getY(idx) - startY);
            lastRawDy = rawDy;
            double resisted = CaliberMotionSpec.rubberBandBoundary(rawDy, maxPullDistancePx * 2.0d);
            currentPullPx = (float) Math.min(maxPullDistancePx, Math.max(0.0d, resisted));
            float progress = Math.min(1f, currentPullPx / Math.max(1f, triggerDistancePx));
            indicatorPill.setVisibility(View.VISIBLE);
            indicatorPill.setTranslationY(currentPullPx * 0.55f);
            indicatorPill.setAlpha(Math.max(0.25f, progress));
            if (currentPullPx >= triggerDistancePx) {
                indicatorLabel.setText("Release to refresh");
                if (!armedHapticFired) {
                    armedHapticFired = true;
                    performHapticFeedback(HapticFeedbackConstants.CLOCK_TICK);
                }
            } else {
                indicatorLabel.setText("Pull to refresh");
            }
            return true;
        }
        if (action == MotionEvent.ACTION_POINTER_UP) {
            handleSecondaryPointerUp(ev);
            return true;
        }
        if (action == MotionEvent.ACTION_UP || action == MotionEvent.ACTION_CANCEL) {
            boolean shouldTrigger = (action == MotionEvent.ACTION_UP)
                    && dragging
                    && currentPullPx >= triggerDistancePx;
            trackingDown = false;
            dragging = false;
            activePointerId = MotionEvent.INVALID_POINTER_ID;
            if (shouldTrigger && refreshListener != null) {
                performHapticFeedback(HapticFeedbackConstants.VIRTUAL_KEY);
                setRefreshing(true);
                refreshListener.onRefresh();
            } else {
                setRefreshing(false);
            }
            return true;
        }
        return super.onTouchEvent(ev);
    }

    private void handleSecondaryPointerUp(MotionEvent ev) {
        int pointerIndex = ev.getActionIndex();
        int pointerId = ev.getPointerId(pointerIndex);
        if (pointerId == activePointerId) {
            int newIndex = pointerIndex == 0 ? 1 : 0;
            if (newIndex < ev.getPointerCount()) {
                activePointerId = ev.getPointerId(newIndex);
                startX = ev.getX(newIndex);
                startY = ev.getY(newIndex) - lastRawDy;
            } else {
                activePointerId = MotionEvent.INVALID_POINTER_ID;
                trackingDown = false;
                dragging = false;
            }
        }
    }

    private boolean isReducedMotionEnabled() {
        try {
            return Settings.Global.getFloat(
                    getContext().getContentResolver(),
                    Settings.Global.ANIMATOR_DURATION_SCALE, 1f) == 0f;
        } catch (Throwable ignored) {
            return false;
        }
    }

    private int dp(int v) {
        return Math.round(TypedValue.applyDimension(
                TypedValue.COMPLEX_UNIT_DIP, v, getResources().getDisplayMetrics()));
    }
}
