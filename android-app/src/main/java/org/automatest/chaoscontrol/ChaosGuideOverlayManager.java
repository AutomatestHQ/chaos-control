package org.automatest.chaoscontrol;

import android.content.Context;
import android.graphics.Canvas;
import android.graphics.Color;
import android.graphics.Paint;
import android.graphics.PixelFormat;
import android.graphics.RectF;
import android.os.Handler;
import android.os.Looper;
import android.provider.Settings;
import android.view.Gravity;
import android.view.View;
import android.view.WindowManager;
import android.widget.TextView;

import org.json.JSONArray;
import org.json.JSONObject;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.BooleanSupplier;

/**
 * Display-0 Click-Through Guide HUD (`execution_surface == "guide"`).
 *
 * Uses a clean 2-window architecture:
 *   1. Full-screen annotation canvas window with FLAG_NOT_TOUCHABLE | FLAG_NOT_FOCUSABLE
 *      so 100% of user touches pass through untouched to the underlying app.
 *   2. Compact interactive Stop pill window (FLAG_NOT_FOCUSABLE) that clears all guide
 *      overlays in <15 ms on user tap.
 */
final class ChaosGuideOverlayManager {
    private static volatile ChaosGuideOverlayManager instance;

    static final int CANVAS_FLAGS =
            WindowManager.LayoutParams.FLAG_NOT_TOUCHABLE
                    | WindowManager.LayoutParams.FLAG_NOT_FOCUSABLE
                    | WindowManager.LayoutParams.FLAG_LAYOUT_IN_SCREEN
                    | WindowManager.LayoutParams.FLAG_LAYOUT_NO_LIMITS;

    static final int STOP_PILL_FLAGS =
            WindowManager.LayoutParams.FLAG_NOT_FOCUSABLE
                    | WindowManager.LayoutParams.FLAG_NOT_TOUCH_MODAL;

    private final Context appCtx;
    private final Handler mainHandler = new Handler(Looper.getMainLooper());
    private final AtomicBoolean active = new AtomicBoolean(false);
    private volatile GuideCanvasView canvasView;
    private volatile TextView stopPillView;
    private volatile Runnable onUserStopCallback;
    private final AtomicBoolean hiddenForObserve = new AtomicBoolean(false);
    private volatile List<GuideBox> lastBoxes = new ArrayList<>();
    private volatile String lastLabel = "";
    private final AtomicBoolean restoreAfterHide = new AtomicBoolean(false);

    private ChaosGuideOverlayManager(Context ctx) {
        this.appCtx = ctx.getApplicationContext();
    }

    static ChaosGuideOverlayManager get(Context ctx) {
        if (instance == null) {
            synchronized (ChaosGuideOverlayManager.class) {
                if (instance == null) {
                    instance = new ChaosGuideOverlayManager(ctx);
                }
            }
        }
        return instance;
    }

    void setOnUserStopCallback(Runnable cb) {
        this.onUserStopCallback = cb;
    }

    boolean isActive() {
        return active.get();
    }

    boolean canDrawOverlays() {
        try {
            return Settings.canDrawOverlays(appCtx);
        } catch (Throwable t) {
            return false;
        }
    }

    JSONObject annotate(JSONObject req) {
        return annotate(req, () -> true);
    }

    JSONObject annotate(JSONObject req, BooleanSupplier isStillActive) {
        long startNs = System.nanoTime();
        try {
            if (!canDrawOverlays()) {
                return new JSONObject()
                        .put("ok", false)
                        .put("execution_surface", "guide")
                        .put("error", "GUIDE_OVERLAY_PERMISSION_REQUIRED: grant SYSTEM_ALERT_WINDOW to enable Display 0 Guide HUD.");
            }
            List<GuideBox> boxes = parseBoxes(req.optJSONArray("annotations"));
            String label = req.optString("label", "ChaosControl Guide");
            lastBoxes = boxes;
            lastLabel = label;
            restoreAfterHide.set(true);

            final AtomicBoolean cancelled = new AtomicBoolean(false);
            CountDownLatch latch = new CountDownLatch(1);
            mainHandler.post(() -> {
                try {
                    if (isStillActive != null && !isStillActive.getAsBoolean()) {
                        cancelled.set(true);
                        return;
                    }
                    ensureWindowsAttached(boxes, label);
                } finally {
                    latch.countDown();
                }
            });
            latch.await(1_500L, TimeUnit.MILLISECONDS);
            if (cancelled.get()) {
                restoreAfterHide.set(false);
                return new JSONObject()
                        .put("ok", false)
                        .put("cmd", "guide.annotate")
                        .put("execution_surface", "guide")
                        .put("error_code", "USER_STOPPED_GUIDE")
                        .put("error", "User stopped Guide HUD; annotation aborted.");
            }

            double elapsedMs = (System.nanoTime() - startNs) / 1_000_000.0;
            return new JSONObject()
                    .put("ok", true)
                    .put("cmd", "guide.annotate")
                    .put("execution_surface", "guide")
                    .put("overlay_click_through", true)
                    .put("stop_pill_active", true)
                    .put("annotation_count", boxes.size())
                    .put("render_ms", Math.round(elapsedMs * 100.0) / 100.0);
        } catch (Throwable t) {
            try {
                return new JSONObject().put("ok", false).put("error", t.getMessage());
            } catch (Exception ignored) {
                return new JSONObject();
            }
        }
    }

    void hideAroundObserve() {
        hiddenForObserve.set(true);
        CountDownLatch latch = new CountDownLatch(1);
        mainHandler.post(() -> {
            try {
                // Detach overlay windows. View.GONE still leaked HUD pixels into
                // AccessibilityService.takeScreenshot() on this API 35 host.
                if (canvasView != null || stopPillView != null) {
                    restoreAfterHide.set(true);
                    detachOverlayWindowsOnMain(false);
                }
            } finally {
                latch.countDown();
            }
        });
        try {
            latch.await(500L, TimeUnit.MILLISECONDS);
        } catch (InterruptedException ignored) {
            Thread.currentThread().interrupt();
        }
        CountDownLatch frame = new CountDownLatch(1);
        mainHandler.post(frame::countDown);
        try {
            frame.await(500L, TimeUnit.MILLISECONDS);
        } catch (InterruptedException ignored) {
            Thread.currentThread().interrupt();
        }
        // Accessibility takeScreenshot can return the previous composed frame.
        // Give SurfaceFlinger time to drop the detached overlay windows.
        try {
            Thread.sleep(160L);
        } catch (InterruptedException ignored) {
            Thread.currentThread().interrupt();
        }
    }

    void restoreAfterObserve() {
        hiddenForObserve.set(false);
        CountDownLatch latch = new CountDownLatch(1);
        mainHandler.post(() -> {
            try {
                if (restoreAfterHide.get()) {
                    ensureWindowsAttached(lastBoxes, lastLabel);
                }
            } finally {
                latch.countDown();
            }
        });
        try {
            latch.await(500L, TimeUnit.MILLISECONDS);
        } catch (InterruptedException ignored) {
            Thread.currentThread().interrupt();
        }
    }

    boolean observeExclusionActive() {
        return hiddenForObserve.get();
    }

    JSONObject clear() {
        long startNs = System.nanoTime();
        CountDownLatch latch = new CountDownLatch(1);
        mainHandler.post(() -> {
            try {
                detachWindowsOnMain();
            } finally {
                latch.countDown();
            }
        });
        try {
            latch.await(1_000L, TimeUnit.MILLISECONDS);
        } catch (InterruptedException ignored) {
            Thread.currentThread().interrupt();
        }
        double elapsedMs = (System.nanoTime() - startNs) / 1_000_000.0;
        try {
            return new JSONObject()
                    .put("ok", true)
                    .put("cmd", "guide.clear")
                    .put("execution_surface", "guide")
                    .put("cleared", true)
                    .put("clear_latency_ms", Math.round(elapsedMs * 100.0) / 100.0);
        } catch (Exception ignored) {
            return new JSONObject();
        }
    }

    private void ensureWindowsAttached(List<GuideBox> boxes, String label) {
        WindowManager wm = (WindowManager) appCtx.getSystemService(Context.WINDOW_SERVICE);
        if (wm == null) return;

        if (canvasView == null) {
            canvasView = new GuideCanvasView(appCtx);
            WindowManager.LayoutParams lp = new WindowManager.LayoutParams(
                    WindowManager.LayoutParams.MATCH_PARENT,
                    WindowManager.LayoutParams.MATCH_PARENT,
                    WindowManager.LayoutParams.TYPE_APPLICATION_OVERLAY,
                    CANVAS_FLAGS,
                    PixelFormat.TRANSLUCENT
            );
            lp.gravity = Gravity.TOP | Gravity.START;
            wm.addView(canvasView, lp);
        }
        canvasView.setAnnotations(boxes, label);

        if (stopPillView == null) {
            TextView pill = new TextView(appCtx);
            pill.setText("Stop Guide");
            pill.setTextColor(Color.WHITE);
            pill.setTextSize(13f);
            pill.setPadding(28, 14, 28, 14);
            android.graphics.drawable.GradientDrawable pillBg = new android.graphics.drawable.GradientDrawable();
            pillBg.setColor(0xDD0F172A);
            pillBg.setStroke(2, 0xFFC4162A);
            pillBg.setCornerRadius(999f);
            pill.setBackground(pillBg);
            pill.setOnClickListener(v -> {
                detachWindowsOnMain();
                Runnable cb = onUserStopCallback;
                if (cb != null) cb.run();
            });
            WindowManager.LayoutParams pillLp = new WindowManager.LayoutParams(
                    WindowManager.LayoutParams.WRAP_CONTENT,
                    WindowManager.LayoutParams.WRAP_CONTENT,
                    WindowManager.LayoutParams.TYPE_APPLICATION_OVERLAY,
                    STOP_PILL_FLAGS,
                    PixelFormat.TRANSLUCENT
            );
            pillLp.gravity = Gravity.TOP | Gravity.END;
            pillLp.x = 24;
            pillLp.y = 96;
            wm.addView(pill, pillLp);
            stopPillView = pill;
        }
        active.set(true);
    }

    private void detachWindowsOnMain() {
        restoreAfterHide.set(false);
        lastBoxes = new ArrayList<>();
        lastLabel = "";
        detachOverlayWindowsOnMain(true);
    }

    private void detachOverlayWindowsOnMain(boolean markInactive) {
        WindowManager wm = (WindowManager) appCtx.getSystemService(Context.WINDOW_SERVICE);
        if (wm != null) {
            if (canvasView != null) {
                try { wm.removeViewImmediate(canvasView); } catch (Throwable ignored) {}
                canvasView = null;
            }
            if (stopPillView != null) {
                try { wm.removeViewImmediate(stopPillView); } catch (Throwable ignored) {}
                stopPillView = null;
            }
        }
        if (markInactive) {
            active.set(false);
        }
    }

    private static List<GuideBox> parseBoxes(JSONArray arr) {
        List<GuideBox> out = new ArrayList<>();
        if (arr == null) return out;
        for (int i = 0; i < arr.length(); i++) {
            JSONObject o = arr.optJSONObject(i);
            if (o == null) continue;
            JSONArray b = o.optJSONArray("bounds");
            if (b != null && b.length() == 4) {
                out.add(new GuideBox(
                        (float) b.optDouble(0, 0),
                        (float) b.optDouble(1, 0),
                        (float) b.optDouble(2, 0),
                        (float) b.optDouble(3, 0),
                        o.optString("label", "")
                ));
            }
        }
        return out;
    }

    private static final class GuideBox {
        final RectF rect;
        final String label;

        GuideBox(float l, float t, float r, float b, String label) {
            this.rect = new RectF(l, t, r, b);
            this.label = label == null ? "" : label;
        }
    }

    private static final class GuideCanvasView extends View {
        private final Paint strokePaint = new Paint(Paint.ANTI_ALIAS_FLAG);
        private final Paint textPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
        private List<GuideBox> boxes = new ArrayList<>();

        GuideCanvasView(Context ctx) {
            super(ctx);
            strokePaint.setStyle(Paint.Style.STROKE);
            strokePaint.setStrokeWidth(6f);
            strokePaint.setColor(0xFFC4162A);
            textPaint.setColor(Color.WHITE);
            textPaint.setTextSize(32f);
        }

        void setAnnotations(List<GuideBox> next, String ignoredLabel) {
            this.boxes = next == null ? new ArrayList<>() : next;
            invalidate();
        }

        @Override
        protected void onDraw(Canvas canvas) {
            super.onDraw(canvas);
            for (GuideBox box : boxes) {
                canvas.drawRoundRect(box.rect, 12f, 12f, strokePaint);
                if (!box.label.isEmpty()) {
                    canvas.drawText(box.label, box.rect.left + 8f, Math.max(36f, box.rect.top - 8f), textPaint);
                }
            }
        }
    }
}
