package org.automatest.chaoscontrol;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.Context;
import android.content.Intent;
import android.content.res.Configuration;
import android.view.ContextThemeWrapper;
import android.graphics.Bitmap;
import android.graphics.BitmapFactory;
import android.graphics.Insets;
import android.graphics.Matrix;
import android.graphics.RectF;
import android.graphics.Typeface;
import android.graphics.drawable.Drawable;
import android.graphics.drawable.GradientDrawable;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.provider.Settings;
import android.util.Base64;
import android.util.Log;
import android.util.TypedValue;
import android.view.Gravity;
import android.view.HapticFeedbackConstants;
import android.view.MotionEvent;
import android.view.ScaleGestureDetector;
import android.view.View;
import android.view.WindowInsets;
import android.widget.Button;
import android.widget.EditText;
import android.widget.FrameLayout;
import android.widget.HorizontalScrollView;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.TextView;

import org.automatest.chaoscontrol.ui.caliber.CaliberAsyncAction;
import org.automatest.chaoscontrol.ui.caliber.CaliberComponentKit;
import org.automatest.chaoscontrol.ui.caliber.CaliberMotionSpec;
import org.automatest.chaoscontrol.ui.caliber.CaliberPressFeedback;
import org.json.JSONObject;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Live E2EE remote screen mirroring & interactive touch/pointer control viewer (#308 / #346).
 * Authenticates stream control with PeerStreamCapabilityCert + ECDSA P-256 stream_pop,
 * maps FIT_CENTER letterboxed coordinates accurately, supports Trackpad vs Direct-Touch,
 * drag/swipe, long-press, right-click, scroll, soft-keyboard input, modifier bar,
 * monitor switcher, pinch-to-zoom, and 1-tap Stop & Release Control in Caliber v2.1 DayNight theme.
 */
public final class LiveScreenMirrorActivity extends Activity implements ChaosRelayService.StreamListener {
    private static final String LOG_TAG = "LiveScreenMirror";
    static final String EXTRA_TARGET_DEVICE_ID = "target_device_id";
    static final String EXTRA_TARGET_NICKNAME = "target_nickname";
    static final String EXTRA_TARGET_PLATFORM = "target_platform";
    static final String EXTRA_TRANSPORT = "transport";

    private static final int MAX_FRAME_B64_CHARS = 2 * 1024 * 1024;
    private static final int MAX_DECODE_DIM = 1920;
    private static final long LONG_PRESS_TIMEOUT_MS = 550L;
    private static final long CERT_PROVISION_TIMEOUT_MS = 10_000L;
    private static final long STREAM_START_TIMEOUT_MS = 10_000L;
    private static final long RELAY_RETRY_POLL_DELAY_MS = 1_500L;
    private static final float DRAG_SLOP_DP = 10f;

    private final Handler uiHandler = new Handler(Looper.getMainLooper());
    private final ExecutorService decodeExec = Executors.newSingleThreadExecutor();
    private final AtomicBoolean decodeInFlight = new AtomicBoolean(false);
    private final AtomicLong secureSurfaceEpoch = new AtomicLong(0L);
    private final List<Button> neutralButtons = new ArrayList<>();
    private final CaliberAsyncAction retryAction = CaliberAsyncAction.forRetry();
    private long activeRetryToken = -1L;
    private Runnable pendingRetryResetRunnable;

    private String targetDeviceId = "";
    private String targetNickname = "remote";
    private String targetPlatform = "desktop";
    private String transportLabel = "WSS";
    private long generationEpoch = 1L;
    private int currentFps = 0;
    private long lastLatencyMs = 0L;
    private boolean latencyFromTimestamp = false;
    private boolean streamingActive = false;
    private boolean pendingStreamStart = false;
    private boolean certProvisioningInFlight = false;

    private boolean trackpadMode = false;
    private boolean modCtrl = false;
    private boolean modAlt = false;
    private boolean modShift = false;
    private int activeDisplayIndex = 0;

    private static final float MIN_ZOOM_SCALE = MirrorViewportMath.MIN_ZOOM_SCALE;
    private static final float MAX_ZOOM_SCALE = MirrorViewportMath.MAX_ZOOM_SCALE;

    private float zoomScale = MIN_ZOOM_SCALE;
    private float panX = 0f;
    private float panY = 0f;
    private ScaleGestureDetector scaleDetector;
    private boolean scalingActive = false;
    private boolean multiTouchGestureActive = false;
    private float lastTwoFingerX = 0f;
    private float lastTwoFingerY = 0f;
    private float downX = 0f;
    private float downY = 0f;
    private float lastMoveX = 0f;
    private float lastMoveY = 0f;
    private double cursorNormX = 0.5;
    private double cursorNormY = 0.5;
    private boolean movedPastSlop = false;
    private boolean longPressFired = false;
    private final Runnable longPressRunnable = () -> {
        if (!movedPastSlop && !scalingActive && !multiTouchGestureActive) {
            longPressFired = true;
            double[] coords = trackpadMode
                    ? new double[]{cursorNormX, cursorNormY}
                    : mapPointToNormalized(downX, downY);
            if (coords != null) {
                sendNormalizedInput("long_press", coords[0], coords[1]);
            }
        }
    };

    private volatile boolean e2eeErrorActive = false;
    private Bitmap lastRenderedBitmap = null;

    private LinearLayout rootLayout;
    private TextView titleView;
    private TextView telemetryPill;
    private TextView statusBannerView;
    private FrameLayout canvasContainer;
    private ImageView frameView;
    private LinearLayout canvasOverlay;
    private TextView overlayTitleView;
    private TextView overlayDetailView;
    private Button retryBtn;
    private LinearLayout mirrorToastBanner;
    private TextView mirrorToastTextView;
    private Button mirrorToastRetryBtn;
    private Button modeToggleBtn;
    private Button displaySwitchBtn;
    private Button ctrlBtn;
    private Button altBtn;
    private Button shiftBtn;
    private Button zoomResetBtn;
    private Button stopReleaseBtn;
    private final Runnable certProvisionTimeoutRunnable = () -> {
        if (!isFinishing() && !isDestroyed() && certProvisioningInFlight) {
            certProvisioningInFlight = false;
            logStreamAudit(
                    AuditLogBuffer.Category.RPC,
                    AuditLogBuffer.Level.ERROR,
                    "Stream cert provisioning timed out for " + targetNickname + " [SocketTimeoutException].");
            settleRetryError("SocketTimeoutException");
            showCanvasOverlay(
                    "Stream certificate timed out",
                    "Could not provision an owner-signed stream certificate from "
                            + targetNickname + ". Tap Retry to try again.",
                    true);
            if (statusBannerView != null) {
                statusBannerView.setText("Stream certificate provisioning timed out.");
            }
        }
    };
    private final Runnable streamStartTimeoutRunnable = () -> {
        if (!isFinishing() && !isDestroyed() && retryAction.isInFlight()) {
            logStreamAudit(
                    AuditLogBuffer.Category.RPC,
                    AuditLogBuffer.Level.ERROR,
                    "Stream start timed out for " + targetNickname + " [StreamStartTimeout].");
            settleRetryError("SocketTimeoutException");
            if (lastRenderedBitmap == null) {
                showCanvasOverlay(
                        "Stream timed out",
                        "No live frame arrived from " + targetNickname + " [SocketTimeoutException]. Tap Retry.",
                        true);
            }
            if (statusBannerView != null) {
                statusBannerView.setText("Stream timed out [SocketTimeoutException]. Tap Retry.");
            }
        }
    };
    private final Runnable delayedRetryConnectRunnable = () -> {
        if (!isFinishing() && !isDestroyed() && retryAction.isInFlight()) {
            ensureCertAndStartStream();
        }
    };

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        if (getIntent() != null) {
            String rawTargetDeviceId = nonEmpty(getIntent().getStringExtra(EXTRA_TARGET_DEVICE_ID), "desktop");
            targetNickname = nonEmpty(getIntent().getStringExtra(EXTRA_TARGET_NICKNAME), rawTargetDeviceId);
            targetDeviceId = ChaosEnvelopeVerifier.resolveCanonicalStreamTargetHost(rawTargetDeviceId, targetNickname);
            targetPlatform = nonEmpty(getIntent().getStringExtra(EXTRA_TARGET_PLATFORM), "desktop");
            transportLabel = nonEmpty(getIntent().getStringExtra(EXTRA_TRANSPORT), "WSS");
        } else {
            targetDeviceId = ChaosEnvelopeVerifier.resolveCanonicalStreamTargetHost(targetDeviceId, targetNickname);
        }
        scaleDetector = new ScaleGestureDetector(this, new ScaleGestureDetector.SimpleOnScaleGestureListener() {
            @Override
            public boolean onScaleBegin(ScaleGestureDetector detector) {
                scalingActive = true;
                multiTouchGestureActive = true;
                movedPastSlop = true;
                uiHandler.removeCallbacks(longPressRunnable);
                return true;
            }

            @Override
            public boolean onScale(ScaleGestureDetector detector) {
                float oldScale = zoomScale;
                float newScale = MirrorViewportMath.clampScale(oldScale * detector.getScaleFactor());
                if (frameView != null) {
                    float pivotX = frameView.getWidth() * 0.5f;
                    float pivotY = frameView.getHeight() * 0.5f;
                    panX = computeFocalPanAfterScale(panX, detector.getFocusX(), pivotX, oldScale, newScale);
                    panY = computeFocalPanAfterScale(panY, detector.getFocusY(), pivotY, oldScale, newScale);
                }
                zoomScale = newScale;
                applyViewportTransform();
                return true;
            }

            @Override
            public void onScaleEnd(ScaleGestureDetector detector) {
                scalingActive = false;
                applyViewportTransform();
            }
        });
        scaleDetector.setQuickScaleEnabled(false);
        buildUi();
        applyTheme();
    }

    @Override
    protected void onStart() {
        super.onStart();
        ChaosRelayService.setStreamListener(this);
        pendingStreamStart = true;
        ensureCertAndStartStream();
    }

    @Override
    protected void onStop() {
        uiHandler.removeCallbacks(longPressRunnable);
        uiHandler.removeCallbacks(certProvisionTimeoutRunnable);
        uiHandler.removeCallbacks(streamStartTimeoutRunnable);
        uiHandler.removeCallbacks(delayedRetryConnectRunnable);
        if (pendingRetryResetRunnable != null) {
            uiHandler.removeCallbacks(pendingRetryResetRunnable);
            pendingRetryResetRunnable = null;
        }
        retryAction.reset();
        activeRetryToken = -1L;
        if (retryBtn != null) {
            retryBtn.setText(retryAction.idleLabel());
        }
        pendingStreamStart = false;
        certProvisioningInFlight = false;
        ChaosRelayService.setStreamListener(null);
        if (streamingActive) {
            sendStreamStop(false);
        }
        super.onStop();
    }

    @Override
    protected void onDestroy() {
        retryAction.detach();
        activeRetryToken = -1L;
        uiHandler.removeCallbacksAndMessages(null);
        decodeExec.shutdownNow();
        if (frameView != null) {
            frameView.setImageDrawable(null);
        }
        if (lastRenderedBitmap != null && !lastRenderedBitmap.isRecycled()) {
            lastRenderedBitmap.recycle();
            lastRenderedBitmap = null;
        }
        super.onDestroy();
    }

    private void buildUi() {
        final int pad = dp(12);
        final int fittsMinPx = dp(CaliberMotionSpec.ANDROID_FITTS_MIN_DP);
        neutralButtons.clear();

        rootLayout = new LinearLayout(this);
        rootLayout.setOrientation(LinearLayout.VERTICAL);
        rootLayout.setPadding(pad, pad, pad, pad);
        rootLayout.setOnApplyWindowInsetsListener((v, insets) -> {
            Insets sys = insets.getInsets(WindowInsets.Type.systemBars() | WindowInsets.Type.displayCutout());
            Insets gest = insets.getInsets(WindowInsets.Type.mandatorySystemGestures());
            Insets ime = insets.getInsets(WindowInsets.Type.ime());
            v.setPadding(
                    pad + sys.left,
                    pad + sys.top,
                    pad + sys.right,
                    pad + Math.max(sys.bottom, Math.max(gest.bottom, ime.bottom)));
            return insets;
        });
        rootLayout.addOnAttachStateChangeListener(new View.OnAttachStateChangeListener() {
            @Override
            public void onViewAttachedToWindow(View v) {
                v.requestApplyInsets();
            }

            @Override
            public void onViewDetachedFromWindow(View v) {
            }
        });

        LinearLayout header = new LinearLayout(this);
        header.setOrientation(LinearLayout.HORIZONTAL);
        header.setGravity(Gravity.CENTER_VERTICAL);

        titleView = new TextView(this);
        titleView.setText("Mirror: " + targetNickname + " (" + targetPlatform + ")");
        titleView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14f);
        titleView.setTypeface(Typeface.DEFAULT_BOLD);
        titleView.setLayoutParams(new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f));

        telemetryPill = new TextView(this);
        telemetryPill.setText("0 fps • " + transportLabel + " • 0ms");
        telemetryPill.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11f);
        telemetryPill.setTypeface(Typeface.DEFAULT_BOLD);
        telemetryPill.setFontFeatureSettings(CaliberMotionSpec.FONT_FEATURE_TABULAR_ZERO);
        telemetryPill.setPadding(dp(10), dp(4), dp(10), dp(4));

        header.addView(titleView);
        header.addView(telemetryPill);
        rootLayout.addView(header);

        statusBannerView = new TextView(this);
        statusBannerView.setText("Connecting E2EE stream to " + targetNickname + "...");
        statusBannerView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12.5f);
        statusBannerView.setPadding(0, dp(6), 0, dp(6));
        rootLayout.addView(statusBannerView);

        canvasContainer = new FrameLayout(this);
        canvasContainer.setClipChildren(true);
        LinearLayout.LayoutParams ccLp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, 0, 1f);
        ccLp.topMargin = dp(4);
        ccLp.bottomMargin = dp(8);
        canvasContainer.setLayoutParams(ccLp);
        canvasContainer.setOnTouchListener(this::handleCanvasTouch);

        frameView = new ImageView(this);
        frameView.setScaleType(ImageView.ScaleType.FIT_CENTER);
        frameView.setContentDescription("Live remote screen mirror canvas");
        frameView.setLayoutParams(new FrameLayout.LayoutParams(
                FrameLayout.LayoutParams.MATCH_PARENT, FrameLayout.LayoutParams.MATCH_PARENT));
        frameView.addOnLayoutChangeListener((v, left, top, right, bottom, oldLeft, oldTop, oldRight, oldBottom) -> {
            if ((right - left) != (oldRight - oldLeft) || (bottom - top) != (oldBottom - oldTop)) {
                applyViewportTransform();
            }
        });
        canvasContainer.addView(frameView);

        canvasOverlay = new LinearLayout(this);
        canvasOverlay.setOrientation(LinearLayout.VERTICAL);
        canvasOverlay.setGravity(Gravity.CENTER);
        canvasOverlay.setClickable(true);
        canvasOverlay.setPadding(dp(20), dp(20), dp(20), dp(20));
        canvasOverlay.setLayoutParams(new FrameLayout.LayoutParams(
                FrameLayout.LayoutParams.MATCH_PARENT, FrameLayout.LayoutParams.MATCH_PARENT));

        overlayTitleView = new TextView(this);
        overlayTitleView.setText("Connecting to " + targetNickname + "...");
        overlayTitleView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14f);
        overlayTitleView.setTypeface(Typeface.DEFAULT_BOLD);
        overlayTitleView.setGravity(Gravity.CENTER);
        canvasOverlay.addView(overlayTitleView);

        overlayDetailView = new TextView(this);
        overlayDetailView.setText("Establishing E2EE live screen stream.");
        overlayDetailView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12.5f);
        overlayDetailView.setGravity(Gravity.CENTER);
        LinearLayout.LayoutParams odLp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT);
        odLp.topMargin = dp(6);
        odLp.bottomMargin = dp(14);
        overlayDetailView.setLayoutParams(odLp);
        canvasOverlay.addView(overlayDetailView);

        retryBtn = new Button(this);
        retryBtn.setText("Retry");
        retryBtn.setAllCaps(false);
        retryBtn.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14f);
        retryBtn.setTypeface(Typeface.DEFAULT_BOLD);
        retryBtn.setMinimumHeight(fittsMinPx);
        retryBtn.setMinWidth(dp(132));
        retryBtn.setMinimumWidth(dp(132));
        retryBtn.setPadding(dp(20), dp(10), dp(20), dp(10));
        CaliberPressFeedback.attach(retryBtn, this::isReducedMotionEnabled);
        CaliberPressFeedback.lockMinWidthForLabels(
                retryBtn, dp(132), retryAction.idleLabel(), retryAction.loadingLabel());
        retryBtn.setOnClickListener(v -> retryMirrorConnection());
        neutralButtons.add(retryBtn);
        canvasOverlay.addView(retryBtn);

        canvasContainer.addView(canvasOverlay);

        // CaliberToastBanner (T19): redacted error + 1-tap Retry
        mirrorToastBanner = new LinearLayout(this);
        mirrorToastBanner.setOrientation(LinearLayout.HORIZONTAL);
        mirrorToastBanner.setGravity(Gravity.CENTER_VERTICAL);
        mirrorToastBanner.setPadding(dp(12), dp(8), dp(8), dp(8));
        mirrorToastBanner.setVisibility(View.GONE);

        mirrorToastTextView = new TextView(this);
        mirrorToastTextView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12.5f);
        mirrorToastTextView.setTypeface(Typeface.DEFAULT_BOLD);
        mirrorToastTextView.setLayoutParams(new LinearLayout.LayoutParams(
                0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f));
        mirrorToastTextView.setPaddingRelative(0, 0, dp(8), 0);

        mirrorToastRetryBtn = new Button(this);
        mirrorToastRetryBtn.setText("Retry");
        mirrorToastRetryBtn.setAllCaps(false);
        mirrorToastRetryBtn.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12.5f);
        mirrorToastRetryBtn.setTypeface(Typeface.DEFAULT_BOLD);
        mirrorToastRetryBtn.setMinHeight(fittsMinPx);
        mirrorToastRetryBtn.setMinimumHeight(fittsMinPx);
        mirrorToastRetryBtn.setMinWidth(dp(72));
        mirrorToastRetryBtn.setMinimumWidth(dp(72));
        mirrorToastRetryBtn.setPadding(dp(12), dp(6), dp(12), dp(6));
        mirrorToastRetryBtn.setOnClickListener(v -> {
            hideMirrorToastBanner();
            retryMirrorConnection();
        });
        mirrorToastBanner.addView(mirrorToastTextView);
        mirrorToastBanner.addView(mirrorToastRetryBtn);
        FrameLayout.LayoutParams toastLp = new FrameLayout.LayoutParams(
                FrameLayout.LayoutParams.MATCH_PARENT,
                FrameLayout.LayoutParams.WRAP_CONTENT,
                Gravity.BOTTOM | Gravity.FILL_HORIZONTAL);
        toastLp.setMargins(dp(10), 0, dp(10), dp(10));
        canvasContainer.addView(mirrorToastBanner, toastLp);

        rootLayout.addView(canvasContainer);

        // Primary remote control row
        HorizontalScrollView primaryScroll = new HorizontalScrollView(this);
        primaryScroll.setHorizontalScrollBarEnabled(false);
        LinearLayout primaryBar = new LinearLayout(this);
        primaryBar.setOrientation(LinearLayout.HORIZONTAL);
        primaryBar.setPadding(0, 0, 0, dp(6));

        modeToggleBtn = makeToolButton("Touch", fittsMinPx, v -> {
            trackpadMode = !trackpadMode;
            modeToggleBtn.setText(trackpadMode ? "Trackpad" : "Touch");
            performMirrorHaptic(modeToggleBtn, CaliberAsyncAction.HapticCue.LIGHT_TAP);
            statusBannerView.setText(trackpadMode
                    ? "Trackpad mode active: drag moves pointer, tap clicks."
                    : "Direct touch mode active: tap or drag on canvas.");
        });
        CaliberPressFeedback.lockMinWidthForLabels(modeToggleBtn, fittsMinPx, "Touch", "Trackpad");
        displaySwitchBtn = makeToolButton("Display 0", fittsMinPx, v -> {
            activeDisplayIndex = activeDisplayIndex == 0 ? 1 : 0;
            displaySwitchBtn.setText("Display " + activeDisplayIndex);
            performMirrorHaptic(displaySwitchBtn, CaliberAsyncAction.HapticCue.LIGHT_TAP);
            sendStreamStart();
        });
        CaliberPressFeedback.lockMinWidthForLabels(displaySwitchBtn, fittsMinPx, "Display 0", "Display 1");
        Button rightClickBtn = makeToolButton("R-Click", fittsMinPx, v ->
                sendNormalizedInput("right_click", cursorNormX, cursorNormY));
        Button scrollUpBtn = makeToolButton("Scroll Up", fittsMinPx, v -> sendScroll(0.0, 240.0));
        Button scrollDownBtn = makeToolButton("Scroll Dn", fittsMinPx, v -> sendScroll(0.0, -240.0));
        Button kbdBtn = makeToolButton("Keyboard", fittsMinPx, v -> showTextInputDialog());

        primaryBar.addView(modeToggleBtn);
        primaryBar.addView(displaySwitchBtn);
        primaryBar.addView(rightClickBtn);
        primaryBar.addView(scrollUpBtn);
        primaryBar.addView(scrollDownBtn);
        primaryBar.addView(kbdBtn);
        primaryScroll.addView(primaryBar);
        rootLayout.addView(primaryScroll);

        // Modifier + navigation key row
        HorizontalScrollView modScroll = new HorizontalScrollView(this);
        modScroll.setHorizontalScrollBarEnabled(false);
        LinearLayout modBar = new LinearLayout(this);
        modBar.setOrientation(LinearLayout.HORIZONTAL);
        modBar.setPadding(0, 0, 0, dp(8));

        ctrlBtn = makeToolButton("Ctrl", fittsMinPx, v -> {
            modCtrl = !modCtrl;
            ctrlBtn.setText(modCtrl ? "Ctrl*" : "Ctrl");
        });
        CaliberPressFeedback.lockMinWidthForLabels(ctrlBtn, fittsMinPx, "Ctrl", "Ctrl*");
        altBtn = makeToolButton("Alt", fittsMinPx, v -> {
            modAlt = !modAlt;
            altBtn.setText(modAlt ? "Alt*" : "Alt");
        });
        CaliberPressFeedback.lockMinWidthForLabels(altBtn, fittsMinPx, "Alt", "Alt*");
        shiftBtn = makeToolButton("Shift", fittsMinPx, v -> {
            modShift = !modShift;
            shiftBtn.setText(modShift ? "Shift*" : "Shift");
        });
        CaliberPressFeedback.lockMinWidthForLabels(shiftBtn, fittsMinPx, "Shift", "Shift*");
        Button escBtn = makeToolButton("Esc", fittsMinPx, v -> sendKeyInput("key", "111"));
        Button backBtn = makeToolButton("Back", fittsMinPx, v -> sendKeyInput("back", "4"));
        Button homeBtn = makeToolButton("Home", fittsMinPx, v -> sendKeyInput("home", "3"));
        Button recentsBtn = makeToolButton("Recents", fittsMinPx, v -> sendKeyInput("recents", "187"));
        zoomResetBtn = makeToolButton("1x", fittsMinPx, v -> resetViewportZoomAndPan());
        zoomResetBtn.setFontFeatureSettings(CaliberMotionSpec.FONT_FEATURE_TABULAR_ZERO);
        CaliberPressFeedback.lockMinWidthForLabels(zoomResetBtn, fittsMinPx, "1x", "1.25x", "4.0x");

        modBar.addView(ctrlBtn);
        modBar.addView(altBtn);
        modBar.addView(shiftBtn);
        modBar.addView(escBtn);
        modBar.addView(backBtn);
        modBar.addView(homeBtn);
        modBar.addView(recentsBtn);
        modBar.addView(zoomResetBtn);
        modScroll.addView(modBar);
        rootLayout.addView(modScroll);

        stopReleaseBtn = new Button(this);
        stopReleaseBtn.setText("Stop & Release Control");
        stopReleaseBtn.setAllCaps(false);
        stopReleaseBtn.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14f);
        stopReleaseBtn.setTypeface(Typeface.DEFAULT_BOLD);
        stopReleaseBtn.setMinimumHeight(fittsMinPx);
        stopReleaseBtn.setPadding(dp(14), dp(11), dp(14), dp(11));
        CaliberPressFeedback.attach(stopReleaseBtn, this::isReducedMotionEnabled);
        stopReleaseBtn.setOnClickListener(v -> {
            performMirrorHaptic(stopReleaseBtn, CaliberAsyncAction.HapticCue.LIGHT_TAP);
            // #403: normal viewer close sends takeover=false (reserve takeover=true for explicit host revocation);
            // #401: zero post-release shrink flash before finish().
            sendStreamStop(false);
            finish();
        });
        rootLayout.addView(stopReleaseBtn);

        setContentView(rootLayout);
        rootLayout.requestApplyInsets();
    }

    private Button makeToolButton(String label, int minHeightPx, View.OnClickListener listener) {
        Button b = new Button(this);
        b.setText(label);
        b.setAllCaps(false);
        b.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11f);
        b.setTypeface(Typeface.DEFAULT_BOLD);
        b.setMinimumWidth(minHeightPx);
        b.setMinimumHeight(minHeightPx);
        b.setPadding(dp(10), dp(6), dp(10), dp(6));
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.WRAP_CONTENT, LinearLayout.LayoutParams.WRAP_CONTENT);
        lp.rightMargin = dp(6);
        b.setLayoutParams(lp);
        b.setOnClickListener(listener);
        CaliberPressFeedback.attach(b, this::isReducedMotionEnabled);
        neutralButtons.add(b);
        return b;
    }

    private void showTextInputDialog() {
        if (isFinishing() || isDestroyed()) {
            return;
        }
        final ThemePalette p = currentPalette();
        final CaliberComponentKit.Tokens tokens = CaliberComponentKit.tokens(p.dark);
        final int themeRes = p.dark
                ? android.R.style.Theme_DeviceDefault_Dialog_Alert
                : android.R.style.Theme_DeviceDefault_Light_Dialog_Alert;
        final Context dialogCtx = new ContextThemeWrapper(this, themeRes);
        final int fittsMinPx = dp(CaliberMotionSpec.ANDROID_FITTS_MIN_DP);

        final AlertDialog[] dialogRef = new AlertDialog[1];
        final LinearLayout header = new LinearLayout(dialogCtx);
        header.setOrientation(LinearLayout.HORIZONTAL);
        header.setGravity(Gravity.CENTER_VERTICAL);
        header.setPadding(dp(20), dp(14), dp(12), dp(8));

        final TextView titleTv = new TextView(dialogCtx);
        titleTv.setText("Send Text");
        titleTv.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14f);
        titleTv.setTypeface(Typeface.DEFAULT_BOLD);
        titleTv.setTextColor(tokens.textPrimary);
        titleTv.setLayoutParams(new LinearLayout.LayoutParams(
                0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f));
        header.addView(titleTv);

        final Button closeBtn = new Button(dialogCtx);
        closeBtn.setText("✕");
        closeBtn.setAllCaps(false);
        closeBtn.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14f);
        closeBtn.setTypeface(Typeface.DEFAULT_BOLD);
        closeBtn.setIncludeFontPadding(false);
        closeBtn.setTextColor(p.btnSecondaryFg);
        closeBtn.setContentDescription("Close dialog");
        closeBtn.setGravity(Gravity.CENTER);
        closeBtn.setPadding(0, 0, 0, 0);
        closeBtn.setMinWidth(fittsMinPx);
        closeBtn.setMinimumWidth(fittsMinPx);
        closeBtn.setMinHeight(fittsMinPx);
        closeBtn.setMinimumHeight(fittsMinPx);
        closeBtn.setLayoutParams(new LinearLayout.LayoutParams(fittsMinPx, fittsMinPx));
        GradientDrawable closeBg = new GradientDrawable();
        closeBg.setColor(p.btnSecondaryBg);
        closeBg.setStroke(Math.max(1, dp(1)), p.border);
        closeBg.setCornerRadius(dp(10));
        closeBtn.setBackground(closeBg);
        closeBtn.setOnClickListener(v -> {
            if (dialogRef[0] != null && dialogRef[0].isShowing()) {
                dialogRef[0].dismiss();
            }
        });
        header.addView(closeBtn);

        final LinearLayout content = new LinearLayout(dialogCtx);
        content.setOrientation(LinearLayout.VERTICAL);
        content.setPadding(dp(20), dp(8), dp(20), dp(8));

        final EditText input = new EditText(dialogCtx);
        input.setHint("Text to send to remote host");
        input.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14f);
        input.setTextColor(tokens.textPrimary);
        input.setHintTextColor(tokens.textSecondary);
        input.setMinimumHeight(fittsMinPx);
        GradientDrawable inputBg = new GradientDrawable();
        inputBg.setColor(p.bgInput);
        inputBg.setStroke(Math.max(1, dp(1)), p.border);
        inputBg.setCornerRadius(dp(10));
        input.setBackground(inputBg);
        input.setPadding(dp(12), dp(10), dp(12), dp(10));
        content.addView(input);

        AlertDialog dialog = new AlertDialog.Builder(dialogCtx, themeRes)
                .setCustomTitle(header)
                .setView(content)
                .setPositiveButton("Send", (d, w) -> {
                    String txt = input.getText() == null ? "" : input.getText().toString();
                    if (!txt.isEmpty()) {
                        try {
                            String senderId = ChaosRelayService.activeRelayDeviceIdOrNick(this);
                            JSONObject body = new JSONObject()
                                    .put("src_device_id", senderId)
                                    .put("sender_device_id", senderId)
                                    .put("action", "text")
                                    .put("text", txt)
                                    .put("display_id", "display-" + activeDisplayIndex);
                            sendRichInput(body);
                        } catch (Exception e) {
                            Log.w(LOG_TAG, "Failed composing text input: " + e.getClass().getSimpleName());
                            logStreamAudit(
                                    AuditLogBuffer.Category.ERRORS,
                                    AuditLogBuffer.Level.ERROR,
                                    "Stream input text error (" + targetNickname + "): "
                                            + AuditLogBuffer.formatRedactedThrowable(e));
                        }
                    }
                })
                .setNegativeButton("Cancel", null)
                .create();
        dialogRef[0] = dialog;
        if (dialog.getWindow() != null) {
            GradientDrawable winBg = new GradientDrawable();
            winBg.setColor(tokens.bgL1Card);
            winBg.setStroke(Math.max(1, dp(1)), p.border);
            winBg.setCornerRadius(dp(16));
            dialog.getWindow().setBackgroundDrawable(winBg);
        }
        dialog.show();
    }

    private RectF computeRenderedImageRect() {
        if (frameView == null || frameView.getWidth() <= 0 || frameView.getHeight() <= 0) {
            return null;
        }
        Drawable d = frameView.getDrawable();
        if (d == null || d.getIntrinsicWidth() <= 0 || d.getIntrinsicHeight() <= 0) {
            return new RectF(0f, 0f, frameView.getWidth(), frameView.getHeight());
        }
        Matrix m = frameView.getImageMatrix();
        RectF rect = new RectF(0f, 0f, d.getIntrinsicWidth(), d.getIntrinsicHeight());
        if (m != null) {
            m.mapRect(rect);
        }
        if (rect.width() <= 0f || rect.height() <= 0f) {
            return new RectF(0f, 0f, frameView.getWidth(), frameView.getHeight());
        }
        return rect;
    }

    static float computeClampedPan(float rawPan, float contentExtent, float viewExtent, float scale) {
        return MirrorViewportMath.computeClampedPan(rawPan, contentExtent, viewExtent, scale);
    }

    static float computeFocalPanAfterScale(
            float currentPan,
            float focusCoord,
            float pivotCoord,
            float oldScale,
            float newScale
    ) {
        return MirrorViewportMath.computeFocalPanAfterScale(
                currentPan, focusCoord, pivotCoord, oldScale, newScale);
    }

    static float inverseMapContainerToFrameCoord(
            float containerCoord,
            float pivotCoord,
            float pan,
            float scale
    ) {
        return MirrorViewportMath.inverseMapContainerToFrameCoord(containerCoord, pivotCoord, pan, scale);
    }

    private void applyViewportTransform() {
        zoomScale = MirrorViewportMath.clampScale(zoomScale);
        if (frameView != null) {
            float viewW = frameView.getWidth();
            float viewH = frameView.getHeight();
            if (viewW > 0f && viewH > 0f) {
                RectF rect = computeRenderedImageRect();
                float contentW = (rect != null && rect.width() > 0f) ? rect.width() : viewW;
                float contentH = (rect != null && rect.height() > 0f) ? rect.height() : viewH;
                panX = computeClampedPan(panX, contentW, viewW, zoomScale);
                panY = computeClampedPan(panY, contentH, viewH, zoomScale);
                frameView.setPivotX(viewW * 0.5f);
                frameView.setPivotY(viewH * 0.5f);
            } else if (zoomScale <= MIN_ZOOM_SCALE) {
                panX = 0f;
                panY = 0f;
            }
            frameView.setScaleX(zoomScale);
            frameView.setScaleY(zoomScale);
            frameView.setTranslationX(panX);
            frameView.setTranslationY(panY);
        }
        if (zoomResetBtn != null) {
            zoomResetBtn.setText(MirrorViewportMath.formatZoomLabel(zoomScale));
        }
    }

    private void resetViewportZoomAndPan() {
        zoomScale = MIN_ZOOM_SCALE;
        panX = 0f;
        panY = 0f;
        applyViewportTransform();
        performMirrorHaptic(zoomResetBtn, CaliberAsyncAction.HapticCue.LIGHT_TAP);
    }

    private boolean updateTwoFingerCentroid(MotionEvent event, int ignoreIndex) {
        int count = event.getPointerCount();
        float sumX = 0f;
        float sumY = 0f;
        int used = 0;
        for (int i = 0; i < count; i++) {
            if (i == ignoreIndex) {
                continue;
            }
            sumX += event.getX(i);
            sumY += event.getY(i);
            used++;
        }
        if (used < 2) {
            return false;
        }
        lastTwoFingerX = sumX / (float) used;
        lastTwoFingerY = sumY / (float) used;
        return true;
    }

    private double[] mapPointToNormalized(float containerX, float containerY) {
        RectF rect = computeRenderedImageRect();
        if (rect == null || rect.width() <= 0f || rect.height() <= 0f || frameView == null) {
            return null;
        }
        float pivotX = frameView.getWidth() * 0.5f;
        float pivotY = frameView.getHeight() * 0.5f;
        return MirrorViewportMath.mapContainerPointToNormalized(
                containerX, containerY,
                pivotX, pivotY,
                panX, panY,
                zoomScale,
                rect.left, rect.top, rect.width(), rect.height());
    }

    private double[] mapTouchToNormalized(MotionEvent event) {
        if (event == null) {
            return null;
        }
        return mapPointToNormalized(event.getX(), event.getY());
    }

    private boolean handleCanvasTouch(View v, MotionEvent event) {
        if (event == null || v.getWidth() <= 0 || v.getHeight() <= 0) {
            return false;
        }
        final int action = event.getActionMasked();
        final int pointerCount = event.getPointerCount();

        if (action == MotionEvent.ACTION_POINTER_DOWN && pointerCount >= 2) {
            multiTouchGestureActive = true;
            movedPastSlop = true;
            uiHandler.removeCallbacks(longPressRunnable);
            updateTwoFingerCentroid(event, -1);
        } else if (action == MotionEvent.ACTION_MOVE && pointerCount >= 2) {
            uiHandler.removeCallbacks(longPressRunnable);
            movedPastSlop = true;
            float sumX = 0f;
            float sumY = 0f;
            for (int i = 0; i < pointerCount; i++) {
                sumX += event.getX(i);
                sumY += event.getY(i);
            }
            float midX = sumX / (float) pointerCount;
            float midY = sumY / (float) pointerCount;
            if (!multiTouchGestureActive) {
                multiTouchGestureActive = true;
            } else {
                panX += (midX - lastTwoFingerX);
                panY += (midY - lastTwoFingerY);
            }
            lastTwoFingerX = midX;
            lastTwoFingerY = midY;
        }

        if (scaleDetector != null) {
            scaleDetector.onTouchEvent(event);
        }

        if (action == MotionEvent.ACTION_POINTER_DOWN) {
            return true;
        }
        if (action == MotionEvent.ACTION_MOVE && pointerCount >= 2) {
            applyViewportTransform();
            return true;
        }
        if (action == MotionEvent.ACTION_POINTER_UP) {
            multiTouchGestureActive = true;
            movedPastSlop = true;
            uiHandler.removeCallbacks(longPressRunnable);
            updateTwoFingerCentroid(event, event.getActionIndex());
            applyViewportTransform();
            return true;
        }
        if (action == MotionEvent.ACTION_CANCEL) {
            uiHandler.removeCallbacks(longPressRunnable);
            if (multiTouchGestureActive || scalingActive) {
                multiTouchGestureActive = false;
                scalingActive = false;
                applyViewportTransform();
            }
            return true;
        }
        if (action == MotionEvent.ACTION_UP) {
            uiHandler.removeCallbacks(longPressRunnable);
            if (multiTouchGestureActive || scalingActive) {
                multiTouchGestureActive = false;
                scalingActive = false;
                applyViewportTransform();
                return true;
            }
            if (longPressFired) {
                return true;
            }
            if (trackpadMode) {
                if (!movedPastSlop) {
                    sendNormalizedInput("tap", cursorNormX, cursorNormY);
                }
                return true;
            }
            double[] endNorm = mapTouchToNormalized(event);
            if (endNorm == null) {
                return true;
            }
            cursorNormX = endNorm[0];
            cursorNormY = endNorm[1];
            if (movedPastSlop) {
                double[] startNorm = mapPointToNormalized(downX, downY);
                if (startNorm != null) {
                    sendDragInput(startNorm[0], startNorm[1], endNorm[0], endNorm[1]);
                }
            } else {
                sendNormalizedInput("tap", endNorm[0], endNorm[1]);
            }
            return true;
        }
        if (multiTouchGestureActive || scalingActive || pointerCount > 1) {
            uiHandler.removeCallbacks(longPressRunnable);
            movedPastSlop = true;
            return true;
        }

        final float slopPx = DRAG_SLOP_DP * getResources().getDisplayMetrics().density;
        if (action == MotionEvent.ACTION_DOWN) {
            multiTouchGestureActive = false;
            downX = event.getX();
            downY = event.getY();
            lastMoveX = downX;
            lastMoveY = downY;
            movedPastSlop = false;
            longPressFired = false;
            uiHandler.removeCallbacks(longPressRunnable);
            uiHandler.postDelayed(longPressRunnable, LONG_PRESS_TIMEOUT_MS);
            return true;
        }
        if (action == MotionEvent.ACTION_MOVE) {
            float dxTotal = event.getX() - downX;
            float dyTotal = event.getY() - downY;
            if (Math.hypot(dxTotal, dyTotal) > slopPx) {
                movedPastSlop = true;
                uiHandler.removeCallbacks(longPressRunnable);
            }
            if (trackpadMode) {
                double relDx = (double) (event.getX() - lastMoveX) / (double) Math.max(1, v.getWidth());
                double relDy = (double) (event.getY() - lastMoveY) / (double) Math.max(1, v.getHeight());
                cursorNormX = Math.max(0.0, Math.min(1.0, cursorNormX + relDx));
                cursorNormY = Math.max(0.0, Math.min(1.0, cursorNormY + relDy));
            }
            lastMoveX = event.getX();
            lastMoveY = event.getY();
            return true;
        }
        return true;
    }

    private void showCanvasOverlay(String title, String detail, boolean showRetry) {
        if (canvasOverlay == null) {
            return;
        }
        if (overlayTitleView != null) {
            overlayTitleView.setText(title == null ? "" : title);
        }
        if (overlayDetailView != null) {
            overlayDetailView.setText(detail == null ? "" : detail);
        }
        if (retryBtn != null) {
            retryBtn.setVisibility(showRetry ? View.VISIBLE : View.GONE);
        }
        canvasOverlay.setVisibility(View.VISIBLE);
    }

    private void hideCanvasOverlay() {
        if (canvasOverlay != null) {
            canvasOverlay.setVisibility(View.GONE);
        }
    }

    private void retryMirrorConnection() {
        final boolean reduced = isReducedMotionEnabled();
        CaliberAsyncAction.TransitionResult begin = retryAction.tryBegin(System.currentTimeMillis(), reduced);
        if (!begin.accepted) {
            return;
        }
        activeRetryToken = begin.token;
        if (pendingRetryResetRunnable != null) {
            uiHandler.removeCallbacks(pendingRetryResetRunnable);
            pendingRetryResetRunnable = null;
        }
        hideMirrorToastBanner();
        performMirrorHaptic(retryBtn, begin.haptic);
        if (retryBtn != null) {
            int lockW = Math.max(retryBtn.getWidth(), dp(132));
            retryBtn.setMinWidth(lockW);
            retryBtn.setMinimumWidth(lockW);
            applyRetryOpticalSwap(begin.displayLabel, begin.tapScale, begin.motionDurationMs);
        }
        e2eeErrorActive = false;
        pendingStreamStart = true;
        uiHandler.removeCallbacks(streamStartTimeoutRunnable);
        uiHandler.removeCallbacks(delayedRetryConnectRunnable);
        if (!ChaosRelayService.isRelayConnected()) {
            try {
                startService(new Intent(this, ChaosRelayService.class)
                        .setAction(ChaosRelayService.ACTION_RETRY_NOW));
            } catch (Throwable ignored) {
            }
            showCanvasOverlay(
                    "Reconnecting relay...",
                    "Waiting for relay reconnection to reach " + targetNickname + ".",
                    true);
            if (statusBannerView != null) {
                statusBannerView.setText("Reconnecting relay...");
            }
            uiHandler.postDelayed(delayedRetryConnectRunnable, RELAY_RETRY_POLL_DELAY_MS);
            uiHandler.postDelayed(streamStartTimeoutRunnable, STREAM_START_TIMEOUT_MS);
            return;
        }
        ensureCertAndStartStream();
    }

    private void settleRetrySuccess() {
        uiHandler.removeCallbacks(streamStartTimeoutRunnable);
        uiHandler.removeCallbacks(delayedRetryConnectRunnable);
        if (activeRetryToken <= 0L) {
            return;
        }
        final long token = activeRetryToken;
        CaliberAsyncAction.TransitionResult okTr = retryAction.completeSuccess(
                token, System.currentTimeMillis(), isReducedMotionEnabled());
        if (!okTr.accepted) {
            return;
        }
        activeRetryToken = -1L;
        hideMirrorToastBanner();
        performMirrorHaptic(telemetryPill != null ? telemetryPill : retryBtn, okTr.haptic);
        if (telemetryPill != null && okTr.motionDurationMs > 0) {
            applyMotionPulse(telemetryPill, CaliberMotionSpec.confirmPulse(false));
        }
        if (statusBannerView != null) {
            statusBannerView.setText(okTr.displayLabel + " to " + targetNickname);
        }
        if (retryBtn != null) {
            retryBtn.setText(okTr.displayLabel);
        }
        pendingRetryResetRunnable = () -> {
            if (isFinishing() || isDestroyed()) return;
            CaliberAsyncAction.TransitionResult rst = retryAction.onAutoResetTimer(token);
            if (rst.accepted && retryBtn != null) {
                retryBtn.setText(rst.displayLabel);
            }
        };
        uiHandler.postDelayed(pendingRetryResetRunnable, okTr.autoResetDelayMs);
    }

    private void resetRetryActionQuietly() {
        uiHandler.removeCallbacks(streamStartTimeoutRunnable);
        uiHandler.removeCallbacks(delayedRetryConnectRunnable);
        if (pendingRetryResetRunnable != null) {
            uiHandler.removeCallbacks(pendingRetryResetRunnable);
            pendingRetryResetRunnable = null;
        }
        retryAction.reset();
        activeRetryToken = -1L;
        if (retryBtn != null) {
            retryBtn.setText(retryAction.idleLabel());
        }
    }

    private void settleRetryError(String rawErr) {
        uiHandler.removeCallbacks(streamStartTimeoutRunnable);
        uiHandler.removeCallbacks(delayedRetryConnectRunnable);
        if (activeRetryToken <= 0L) {
            showMirrorToastBanner(
                    CaliberAsyncAction.formatErrorBanner("Stream", CaliberAsyncAction.redactErrorCode(rawErr)));
            return;
        }
        final long token = activeRetryToken;
        CaliberAsyncAction.TransitionResult errTr = retryAction.completeError(
                token, rawErr, System.currentTimeMillis(), isReducedMotionEnabled());
        activeRetryToken = -1L;
        if (!errTr.accepted) {
            return;
        }
        performMirrorHaptic(retryBtn, errTr.haptic);
        if (retryBtn != null) {
            retryBtn.setText(errTr.displayLabel);
        }
        showMirrorToastBanner(errTr.errorBannerText);
    }

    private void applyRetryOpticalSwap(String label, double tapScale, int durationMs) {
        if (retryBtn == null) {
            return;
        }
        retryBtn.setText(label);
        retryBtn.setScaleX(1f);
        retryBtn.setScaleY(1f);
        if (durationMs <= 0) {
            retryBtn.setAlpha(1f);
            return;
        }
        retryBtn.animate().cancel();
        retryBtn.setAlpha(0.86f);
        retryBtn.animate()
                .alpha(1f)
                .setDuration(durationMs)
                .start();
    }

    private void performMirrorHaptic(View view, CaliberAsyncAction.HapticCue cue) {
        if (view == null || cue == null || cue == CaliberAsyncAction.HapticCue.NONE) {
            return;
        }
        try {
            if (cue == CaliberAsyncAction.HapticCue.LIGHT_TAP) {
                view.performHapticFeedback(HapticFeedbackConstants.VIRTUAL_KEY);
            } else if (cue == CaliberAsyncAction.HapticCue.CONFIRM) {
                view.performHapticFeedback(HapticFeedbackConstants.CONFIRM);
            } else if (cue == CaliberAsyncAction.HapticCue.REJECT) {
                view.performHapticFeedback(HapticFeedbackConstants.REJECT);
            }
        } catch (Throwable ignored) {
        }
    }

    private void showMirrorToastBanner(String text) {
        if (mirrorToastBanner == null || mirrorToastTextView == null) {
            return;
        }
        mirrorToastTextView.setText(text == null ? "" : text);
        styleMirrorToastBanner(currentPalette());
        mirrorToastBanner.setVisibility(View.VISIBLE);
    }

    private void hideMirrorToastBanner() {
        if (mirrorToastBanner != null) {
            mirrorToastBanner.setVisibility(View.GONE);
        }
    }

    private void styleMirrorToastBanner(ThemePalette p) {
        if (mirrorToastBanner == null || p == null) {
            return;
        }
        GradientDrawable bg = new GradientDrawable();
        bg.setColor(p.pillErrBg);
        bg.setCornerRadius(dp(CaliberMotionSpec.concentricOuterRadiusDp(4, 6)));
        bg.setStroke(Math.max(1, dp(1)), p.border);
        mirrorToastBanner.setBackground(bg);
        if (mirrorToastTextView != null) {
            mirrorToastTextView.setTextColor(p.pillErrFg);
        }
        if (mirrorToastRetryBtn != null) {
            GradientDrawable rb = new GradientDrawable();
            rb.setColor(p.btnSecondaryBg);
            rb.setCornerRadius(dp(CaliberMotionSpec.concentricOuterRadiusDp(2, 6)));
            rb.setStroke(Math.max(1, dp(1)), p.btnSecondaryStroke);
            mirrorToastRetryBtn.setBackground(rb);
            mirrorToastRetryBtn.setTextColor(p.btnSecondaryFg);
        }
    }

    private void ensureCertAndStartStream() {
        uiHandler.removeCallbacks(certProvisionTimeoutRunnable);
        final String canonicalTargetHost = canonicalTargetHost();
        if (!ChaosRelayService.isRelayConnected()) {
            certProvisioningInFlight = false;
            logStreamAudit(
                    AuditLogBuffer.Category.NETWORK,
                    AuditLogBuffer.Level.WARN,
                    "Stream start blocked [RelayOffline] for " + targetNickname + ".");
            settleRetryError("RelayOffline");
            showCanvasOverlay(
                    "Relay offline",
                    "Waiting for ChaosControl relay connection to reach " + targetNickname + ".",
                    true);
            if (statusBannerView != null) {
                statusBannerView.setText("Relay offline. Tap Retry to reconnect.");
            }
            return;
        }
        if (!ChaosRelayService.hasValidPeerStreamCert(this, canonicalTargetHost)) {
            certProvisioningInFlight = true;
            showCanvasOverlay(
                    "Provisioning stream certificate...",
                    "Requesting owner-signed stream capability for " + targetNickname + ".",
                    true);
            if (statusBannerView != null) {
                statusBannerView.setText("Provisioning stream certificate...");
            }
            boolean sent = ChaosRelayService.requestPeerStreamCertIfNeeded(this, canonicalTargetHost);
            if (!sent) {
                certProvisioningInFlight = false;
                logStreamAudit(
                        AuditLogBuffer.Category.RPC,
                        AuditLogBuffer.Level.ERROR,
                        "Stream certificate unavailable [StreamCertUnavailable] for " + targetNickname + ".");
                settleRetryError("StreamCertUnavailable");
                showCanvasOverlay(
                        "Stream certificate unavailable",
                        "Unable to send stream certificate request. Tap Retry to try again.",
                        true);
                if (statusBannerView != null) {
                    statusBannerView.setText("Stream certificate request failed.");
                }
                return;
            }
            uiHandler.postDelayed(certProvisionTimeoutRunnable, CERT_PROVISION_TIMEOUT_MS);
            return;
        }
        certProvisioningInFlight = false;
        if (lastRenderedBitmap == null) {
            showCanvasOverlay(
                    "Connecting to " + targetNickname + "...",
                    "Starting E2EE live screen stream.",
                    true);
        }
        sendStreamStart();
    }

    private void sendStreamStart() {
        streamingActive = true;
        pendingStreamStart = false;
        final String canonicalTargetHost = canonicalTargetHost();
        try {
            String viewerId = ChaosRelayService.activeRelayDeviceIdOrNick(this);
            JSONObject body = new JSONObject()
                    .put("src_device_id", viewerId)
                    .put("viewer_device_id", viewerId)
                    .put("requested_fps", 30)
                    .put("request_control", true)
                    .put("viewer_visible", true)
                    .put("display_id", "display-" + activeDisplayIndex);
            JSONObject msg = ChaosRelayService.buildAuthenticatedStreamPayload(
                    this, "stream.start", canonicalTargetHost, generationEpoch, body);
            boolean sent = ChaosRelayService.sendStreamMessageAsync(msg);
            if (!sent) {
                streamingActive = false;
                logStreamAudit(
                        AuditLogBuffer.Category.NETWORK,
                        AuditLogBuffer.Level.WARN,
                        "stream.start failed [RelayOffline] for " + targetNickname + ".");
                uiHandler.post(() -> {
                    if (!isFinishing() && !isDestroyed()) {
                        settleRetryError("RelayOffline");
                        showCanvasOverlay(
                                "Relay offline",
                                "Cannot start mirror while disconnected. Tap Retry.",
                                true);
                        if (statusBannerView != null) {
                            statusBannerView.setText("Relay offline. Tap Retry.");
                        }
                    }
                });
            } else {
                logStreamAudit(
                        AuditLogBuffer.Category.RPC,
                        AuditLogBuffer.Level.INFO,
                        "stream.start initiated -> " + targetNickname
                                + " (target=" + canonicalTargetHost + ", display-" + activeDisplayIndex + ").");
                if (retryAction.isInFlight()) {
                    uiHandler.removeCallbacks(streamStartTimeoutRunnable);
                    uiHandler.postDelayed(streamStartTimeoutRunnable, STREAM_START_TIMEOUT_MS);
                }
            }
        } catch (Throwable t) {
            streamingActive = false;
            Log.w(LOG_TAG, "Failed sending authenticated stream.start: " + t.getClass().getSimpleName());
            logStreamAudit(
                    AuditLogBuffer.Category.ERRORS,
                    AuditLogBuffer.Level.ERROR,
                    "stream.start error (" + targetNickname + "): " + AuditLogBuffer.formatRedactedThrowable(t));
            uiHandler.post(() -> {
                if (!isFinishing() && !isDestroyed()) {
                    settleRetryError(t.getClass().getSimpleName());
                    showCanvasOverlay(
                            "Stream start error",
                            "Failed starting E2EE stream (" + t.getClass().getSimpleName() + "). Tap Retry.",
                            true);
                    if (statusBannerView != null) {
                        statusBannerView.setText("Stream start error: " + t.getClass().getSimpleName());
                    }
                }
            });
        }
    }

    private void sendStreamStop(boolean releaseTakeover) {
        streamingActive = false;
        final String canonicalTargetHost = canonicalTargetHost();
        try {
            String viewerId = ChaosRelayService.activeRelayDeviceIdOrNick(this);
            JSONObject body = new JSONObject()
                    .put("src_device_id", viewerId)
                    .put("viewer_device_id", viewerId)
                    .put("takeover", releaseTakeover)
                    .put("display_id", "display-" + activeDisplayIndex);
            JSONObject msg = ChaosRelayService.buildAuthenticatedStreamPayload(
                    this, "stream.stop", canonicalTargetHost, generationEpoch, body);
            ChaosRelayService.sendStreamMessageAsync(msg);
        } catch (Throwable t) {
            Log.w(LOG_TAG, "Failed sending authenticated stream.stop: " + t.getClass().getSimpleName());
            logStreamAudit(
                    AuditLogBuffer.Category.ERRORS,
                    AuditLogBuffer.Level.ERROR,
                    "stream.stop error (" + targetNickname + "): " + AuditLogBuffer.formatRedactedThrowable(t));
        }
    }

    private void sendNormalizedInput(String action, double normX, double normY) {
        try {
            String senderId = ChaosRelayService.activeRelayDeviceIdOrNick(this);
            JSONObject body = new JSONObject()
                    .put("src_device_id", senderId)
                    .put("sender_device_id", senderId)
                    .put("action", action)
                    .put("norm_x", normX)
                    .put("norm_y", normY)
                    .put("display_id", "display-" + activeDisplayIndex);
            sendRichInput(body);
        } catch (Throwable t) {
            Log.w(LOG_TAG, "Failed sending normalized input: " + t.getClass().getSimpleName());
            logStreamAudit(
                    AuditLogBuffer.Category.ERRORS,
                    AuditLogBuffer.Level.ERROR,
                    "stream.input error (" + targetNickname + "): " + AuditLogBuffer.formatRedactedThrowable(t));
        }
    }

    private void sendDragInput(double x1, double y1, double x2, double y2) {
        try {
            String senderId = ChaosRelayService.activeRelayDeviceIdOrNick(this);
            JSONObject body = new JSONObject()
                    .put("src_device_id", senderId)
                    .put("sender_device_id", senderId)
                    .put("action", "drag")
                    .put("norm_x", x1)
                    .put("norm_y", y1)
                    .put("norm_x2", x2)
                    .put("norm_y2", y2)
                    .put("duration_ms", 260)
                    .put("display_id", "display-" + activeDisplayIndex);
            sendRichInput(body);
        } catch (Throwable t) {
            Log.w(LOG_TAG, "Failed sending drag input: " + t.getClass().getSimpleName());
            logStreamAudit(
                    AuditLogBuffer.Category.ERRORS,
                    AuditLogBuffer.Level.ERROR,
                    "stream.input drag error (" + targetNickname + "): " + AuditLogBuffer.formatRedactedThrowable(t));
        }
    }

    private void sendScroll(double deltaX, double deltaY) {
        try {
            String senderId = ChaosRelayService.activeRelayDeviceIdOrNick(this);
            JSONObject body = new JSONObject()
                    .put("src_device_id", senderId)
                    .put("sender_device_id", senderId)
                    .put("action", "scroll")
                    .put("norm_x", cursorNormX)
                    .put("norm_y", cursorNormY)
                    .put("delta_x", deltaX)
                    .put("delta_y", deltaY)
                    .put("display_id", "display-" + activeDisplayIndex);
            sendRichInput(body);
        } catch (Throwable t) {
            Log.w(LOG_TAG, "Failed sending scroll input: " + t.getClass().getSimpleName());
            logStreamAudit(
                    AuditLogBuffer.Category.ERRORS,
                    AuditLogBuffer.Level.ERROR,
                    "stream.input scroll error (" + targetNickname + "): " + AuditLogBuffer.formatRedactedThrowable(t));
        }
    }

    private void sendKeyInput(String action, String keycode) {
        try {
            String senderId = ChaosRelayService.activeRelayDeviceIdOrNick(this);
            JSONObject body = new JSONObject()
                    .put("src_device_id", senderId)
                    .put("sender_device_id", senderId)
                    .put("action", action)
                    .put("keycode", keycode)
                    .put("ctrl", modCtrl)
                    .put("alt", modAlt)
                    .put("shift", modShift)
                    .put("display_id", "display-" + activeDisplayIndex);
            sendRichInput(body);
        } catch (Throwable t) {
            Log.w(LOG_TAG, "Failed sending key input: " + t.getClass().getSimpleName());
            logStreamAudit(
                    AuditLogBuffer.Category.ERRORS,
                    AuditLogBuffer.Level.ERROR,
                    "stream.input key error (" + targetNickname + "): " + AuditLogBuffer.formatRedactedThrowable(t));
        }
    }

    private void sendRichInput(JSONObject body) {
        final String canonicalTargetHost = canonicalTargetHost();
        try {
            JSONObject msg = ChaosRelayService.buildAuthenticatedStreamPayload(
                    this, "stream.input", canonicalTargetHost, generationEpoch, body);
            ChaosRelayService.sendStreamMessageAsync(msg);
        } catch (Throwable t) {
            Log.w(LOG_TAG, "Failed sending authenticated stream.input: " + t.getClass().getSimpleName());
            logStreamAudit(
                    AuditLogBuffer.Category.ERRORS,
                    AuditLogBuffer.Level.ERROR,
                    "stream.input error (" + targetNickname + "): " + AuditLogBuffer.formatRedactedThrowable(t));
            uiHandler.post(() -> {
                if (!isFinishing() && !isDestroyed() && statusBannerView != null) {
                    statusBannerView.setText("Stream input error: " + t.getClass().getSimpleName());
                }
            });
        }
    }

    @Override
    public void onStreamMessage(JSONObject msg) {
        if (msg == null) return;
        final String msgType = msg.optString("type", "");
        if ("stream.cert_response".equals(msgType)) {
            final boolean certOk = msg.optBoolean("ok", false);
            final boolean certVerified = msg.optBoolean("cert_verified", false);
            final String certErrCode = msg.optString("error_code", "");
            final String certErr = msg.optString("error", "");
            uiHandler.post(() -> {
                if (isFinishing() || isDestroyed()) return;
                uiHandler.removeCallbacks(certProvisionTimeoutRunnable);
                certProvisioningInFlight = false;
                if (certOk && certVerified) {
                    if (statusBannerView != null) {
                        statusBannerView.setText("Stream certificate verified. Starting mirror...");
                    }
                    if (pendingStreamStart || !streamingActive) {
                        showCanvasOverlay(
                                "Connecting to " + targetNickname + "...",
                                "Starting E2EE live screen stream.",
                                true);
                        sendStreamStart();
                    }
                } else {
                    String reason = !certErrCode.isEmpty()
                            ? certErrCode
                            : (!certErr.isEmpty() ? certErr : "STREAM_CERT_REJECTED");
                    String safeReason = CaliberAsyncAction.redactErrorCode(reason);
                    logStreamAudit(
                            AuditLogBuffer.Category.SECURITY,
                            AuditLogBuffer.Level.ERROR,
                            "Stream certificate rejected for " + targetNickname + " " + safeReason + ".");
                    settleRetryError(reason);
                    showCanvasOverlay(
                            "Stream certificate rejected",
                            "Certificate provisioning failed " + safeReason + ". Tap Retry.",
                            true);
                    if (statusBannerView != null) {
                        statusBannerView.setText("Stream cert error " + safeReason);
                    }
                }
            });
            return;
        }
        final JSONObject payload = msg.optJSONObject("payload");
        final JSONObject src = payload != null ? payload : msg;
        final String msgHost = OwnerPolicy.resolveAuthoritativeStreamHost(
                msg.optString("src_device_id", ""),
                msg.optString("host_device_id", ""),
                payload != null ? payload.optString("host_device_id", "") : "");
        final boolean isTargetHost = OwnerPolicy.isMatchingStreamHost(msgHost, targetDeviceId, targetNickname);
        final String e2eeAlg = src.optString("e2ee_alg", "");
        final String e2eeCtB64 = src.optString("e2ee_ciphertext_b64", "");
        final String e2eeNonceB64 = src.optString("e2ee_nonce_b64", "");
        final String frameState = src.optString("state", "");
        if ("SECURE_SURFACE_PROTECTED".equals(frameState) && isTargetHost) {
            secureSurfaceEpoch.incrementAndGet();
        }
        final boolean isControlStateFrame =
                "SECURE_SURFACE_PROTECTED".equals(frameState) || "IDLE_LINK_REST".equals(frameState);

        if (OwnerPolicy.shouldDecodeStreamFrame(msgType, msgHost, targetDeviceId, targetNickname)
                && !isControlStateFrame) {
            byte[] decodedNonce = null;
            if ("AES-256-GCM".equals(e2eeAlg)
                    && !e2eeNonceB64.isEmpty()
                    && !e2eeCtB64.isEmpty()
                    && e2eeCtB64.length() <= MAX_FRAME_B64_CHARS) {
                try {
                    byte[] ivCandidate = Base64.decode(e2eeNonceB64, Base64.DEFAULT);
                    if (ivCandidate != null && ivCandidate.length == 12) {
                        decodedNonce = ivCandidate;
                    }
                } catch (IllegalArgumentException ignored) {
                    decodedNonce = null;
                }
            }
            if (decodedNonce == null) {
                showE2eeError("Stream E2EE error: missing or invalid AES-256-GCM frame.");
                return;
            }
            if (decodeInFlight.compareAndSet(false, true)) {
                final byte[] iv = decodedNonce;
                final long frameEpoch = secureSurfaceEpoch.get();
                final String frameDisplayId = src.optString("display_id", "display-0");
                final long frameTsMs = src.optLong("ts_ms", src.optLong("sent_at_ms", 0L));
                try {
                    decodeExec.execute(() -> {
                        try {
                            byte[] key = ChaosConfigStore.get(LiveScreenMirrorActivity.this).e2eeKeyBytesOrNull();
                            if (key == null || key.length != 32) {
                                showE2eeError("Stream E2EE error: master key missing.");
                                return;
                            }
                            byte[] ct = Base64.decode(e2eeCtB64, Base64.DEFAULT);
                            if (ct == null || ct.length == 0) {
                                showE2eeError("Stream E2EE error: empty ciphertext.");
                                return;
                            }
                            byte[] aad = ("stream.frame|" + msgHost + "|" + frameDisplayId + "|" + frameTsMs)
                                    .getBytes(java.nio.charset.StandardCharsets.UTF_8);
                            javax.crypto.Cipher cipher = javax.crypto.Cipher.getInstance("AES/GCM/NoPadding");
                            cipher.init(
                                    javax.crypto.Cipher.DECRYPT_MODE,
                                    new javax.crypto.spec.SecretKeySpec(key, "AES"),
                                    new javax.crypto.spec.GCMParameterSpec(128, iv));
                            cipher.updateAAD(aad);
                            byte[] raw = cipher.doFinal(ct);
                            BitmapFactory.Options bounds = new BitmapFactory.Options();
                            bounds.inJustDecodeBounds = true;
                            BitmapFactory.decodeByteArray(raw, 0, raw.length, bounds);
                            int sample = 1;
                            while (bounds.outWidth / sample > MAX_DECODE_DIM || bounds.outHeight / sample > MAX_DECODE_DIM) {
                                sample *= 2;
                            }
                            BitmapFactory.Options opts = new BitmapFactory.Options();
                            opts.inSampleSize = sample;
                            Bitmap bmp = BitmapFactory.decodeByteArray(raw, 0, raw.length, opts);
                            if (bmp != null) {
                                uiHandler.post(() -> {
                                    if (!isFinishing() && !isDestroyed() && secureSurfaceEpoch.get() == frameEpoch) {
                                        e2eeErrorActive = false;
                                        settleRetrySuccess();
                                        Bitmap prev = lastRenderedBitmap;
                                        lastRenderedBitmap = bmp;
                                        frameView.setImageBitmap(bmp);
                                        applyViewportTransform();
                                        hideCanvasOverlay();
                                        if (prev != null && prev != bmp && !prev.isRecycled()) {
                                            prev.recycle();
                                        }
                                    } else {
                                        bmp.recycle();
                                    }
                                });
                            } else {
                                showE2eeError("Stream frame decode failed.");
                            }
                        } catch (Throwable t) {
                            showE2eeError("Stream E2EE decrypt failed: " + t.getClass().getSimpleName());
                        } finally {
                            decodeInFlight.set(false);
                        }
                    });
                } catch (Throwable t) {
                    decodeInFlight.set(false);
                    Log.w(LOG_TAG, "Decode dispatch failed: " + t.getClass().getSimpleName());
                }
            }
        }

        if (!isTargetHost || (!"stream.status".equals(msgType) && !"stream.frame".equals(msgType))) {
            return;
        }

        uiHandler.post(() -> {
            if (isFinishing() || isDestroyed()) return;
            String errCode = src.optString("error_code", "");
            String state = src.optString("state", "");
            boolean isVerifiedControlMsg = "stream.status".equals(msgType);
            if (isVerifiedControlMsg && (src.optBoolean("ok", false) || "USER_TAKEOVER_EPOCH_REVOKED".equals(errCode))) {
                long epoch = src.optLong("generation_epoch", -1L);
                if (epoch > 0L) {
                    generationEpoch = epoch;
                }
            }
            int fps = src.optInt("target_fps", currentFps);
            currentFps = fps;
            long sentAtMs = src.optLong("sent_at_ms", src.optLong("updated_at_ms", 0L));
            if (sentAtMs > 0L) {
                long delta = System.currentTimeMillis() - sentAtMs;
                lastLatencyMs = Math.max(0L, Math.min(9999L, delta));
                latencyFromTimestamp = true;
            }

            if ("USER_TAKEOVER_EPOCH_REVOKED".equals(errCode)) {
                e2eeErrorActive = false;
                logStreamAudit(
                        AuditLogBuffer.Category.SECURITY,
                        AuditLogBuffer.Level.WARN,
                        "Stream control revoked [USER_TAKEOVER_EPOCH_REVOKED] on " + targetNickname
                                + " (epoch " + generationEpoch + ").");
                settleRetryError(errCode);
                statusBannerView.setText("Control revoked by local user takeover (epoch " + generationEpoch + ").");
                showCanvasOverlay(
                        "Control released",
                        "Local user takeover revoked control (epoch " + generationEpoch + "). Tap Retry to reconnect.",
                        true);
            } else if ("SECURE_SURFACE_PROTECTED".equals(state)) {
                e2eeErrorActive = false;
                logStreamAudit(
                        AuditLogBuffer.Category.SECURITY,
                        AuditLogBuffer.Level.WARN,
                        "Stream surface protected [SECURE_SURFACE_PROTECTED] on " + targetNickname + ".");
                resetRetryActionQuietly();
                hideMirrorToastBanner();
                if (frameView != null) {
                    frameView.setImageBitmap(null);
                }
                if (lastRenderedBitmap != null && !lastRenderedBitmap.isRecycled()) {
                    lastRenderedBitmap.recycle();
                    lastRenderedBitmap = null;
                }
                statusBannerView.setText("Remote window is FLAG_SECURE protected (0 fps).");
                showCanvasOverlay(
                        "Protected window",
                        "Remote window is FLAG_SECURE protected (0 fps).",
                        false);
                currentFps = 0;
            } else if ("IDLE_LINK_REST".equals(state)) {
                e2eeErrorActive = false;
                resetRetryActionQuietly();
                statusBannerView.setText("Idle link rest (0 fps).");
                if (lastRenderedBitmap == null) {
                    showCanvasOverlay(
                            "Stream idle",
                            "Waiting for active frames from " + targetNickname + ".",
                            true);
                }
                currentFps = 0;
            } else if (!errCode.isEmpty() || (isVerifiedControlMsg && src.has("ok") && !src.optBoolean("ok", true))) {
                String effErrCode = !errCode.isEmpty() ? errCode : src.optString("error", "STREAM_STATUS_FAILED");
                if ("STREAM_CERT_EPOCH_REVOKED".equals(effErrCode)
                        || "STREAM_CERT_EXPIRED".equals(effErrCode)
                        || "STREAM_CERT_REVOKED".equals(effErrCode)
                        || "STREAM_CERT_HOST_MISMATCH".equals(effErrCode)) {
                    ChaosRelayService.clearStoredPeerStreamCert(this);
                }
                String safeErr = CaliberAsyncAction.redactErrorCode(effErrCode);
                String guidance = CaliberAsyncAction.guidanceForErrorCode(effErrCode);
                logStreamAudit(
                        AuditLogBuffer.Category.ERRORS,
                        AuditLogBuffer.Level.ERROR,
                        "Remote stream.status error (" + targetNickname + ") " + safeErr + ".");
                settleRetryError(effErrCode);
                statusBannerView.setText("Stream error " + safeErr);
                if (lastRenderedBitmap == null) {
                    showCanvasOverlay(
                            "Mirror unavailable " + safeErr,
                            guidance,
                            true);
                }
            } else if (!state.isEmpty() && !e2eeErrorActive) {
                statusBannerView.setText("Streaming (" + state + ", epoch " + generationEpoch + ") - tap or drag to control.");
            }

            String latLabel = latencyFromTimestamp ? (lastLatencyMs + "ms") : "--";
            String pillLabel = String.format(
                    Locale.US, "%d fps • %s • %s", currentFps, transportLabel, latLabel);
            telemetryPill.setText(currentPalette().dark ? "● " + pillLabel : pillLabel);
        });
    }

    private ThemePalette currentPalette() {
        Configuration cfg = getResources() == null ? null : getResources().getConfiguration();
        boolean sysDark = cfg != null && (cfg.uiMode & Configuration.UI_MODE_NIGHT_MASK) == Configuration.UI_MODE_NIGHT_YES;
        return ThemePalette.resolve(ChaosConfigStore.get(this).themeMode(), sysDark);
    }

    private void applyTheme() {
        ThemePalette p = currentPalette();
        CaliberComponentKit.Tokens tokens = CaliberComponentKit.tokens(p.dark);
        CaliberComponentKit.ComponentSpec actionSpec = CaliberComponentKit.spec(
                CaliberComponentKit.ComponentId.CALIBER_ACTION_BUTTON,
                CaliberComponentKit.ComponentState.DEFAULT,
                p.dark);
        CaliberComponentKit.ComponentSpec pillSpec = CaliberComponentKit.spec(
                CaliberComponentKit.ComponentId.CALIBER_CALM_PILL,
                CaliberComponentKit.ComponentState.DEFAULT,
                p.dark);
        CaliberComponentKit.ComponentSpec cardSpec = CaliberComponentKit.spec(
                CaliberComponentKit.ComponentId.CALIBER_CARD_SURFACE,
                CaliberComponentKit.ComponentState.DEFAULT,
                p.dark);
        CaliberComponentKit.ComponentSpec statusSpec = CaliberComponentKit.spec(
                CaliberComponentKit.ComponentId.CALIBER_STATUS_INDICATOR,
                CaliberComponentKit.ComponentState.DEFAULT,
                p.dark);
        boolean reduced = isReducedMotionEnabled();
        int settleMs = CaliberMotionSpec.frequencyZeroGate(
                CaliberMotionSpec.MotionContext.APPROVAL_LEASE, reduced);
        if (!CaliberComponentKit.validateSurface(
                CaliberMotionSpec.MAX_PRIMARY_CTA_PER_SURFACE,
                true,
                false,
                true,
                actionSpec.minTouchTargetDp,
                0,
                settleMs)) {
            Log.w(LOG_TAG, "Caliber v2.1 surface validation failed");
        }
        int fittsMinPx = dp(actionSpec.minTouchTargetDp);

        rootLayout.setBackgroundColor(tokens.bgL0Page);
        titleView.setTextColor(tokens.textPrimary);
        statusBannerView.setTextColor(tokens.textSecondary);

        GradientDrawable pillBg = new GradientDrawable();
        pillBg.setColor(p.pillOkBg);
        if (p.dark) {
            pillBg.setStroke(Math.max(1, dp(1)), p.border);
        }
        pillBg.setCornerRadius(dp(999));
        telemetryPill.setBackground(pillBg);
        telemetryPill.setTextColor(p.pillOkFg);
        telemetryPill.setFontFeatureSettings(statusSpec.fontFeatureSettings);
        telemetryPill.setAlpha((float) pillSpec.opacity);
        CharSequence rawPill = telemetryPill.getText();
        String pillTxt = rawPill == null ? "" : rawPill.toString();
        String cleanPill = pillTxt.startsWith("● ") ? pillTxt.substring(2) : pillTxt;
        telemetryPill.setText(p.dark ? "● " + cleanPill : cleanPill);

        GradientDrawable canvasBg = new GradientDrawable();
        canvasBg.setColor(p.bgConsole);
        canvasBg.setCornerRadius(dp(CaliberMotionSpec.concentricOuterRadiusDp(6, 6)));
        canvasBg.setStroke(dp(1), p.border);
        if (canvasContainer != null) {
            canvasContainer.setBackground(canvasBg);
        } else {
            frameView.setBackground(canvasBg);
        }
        if (overlayTitleView != null) {
            overlayTitleView.setTextColor(tokens.textPrimary);
        }
        if (overlayDetailView != null) {
            overlayDetailView.setTextColor(tokens.textSecondary);
        }

        int toolCornerPx = dp(CaliberMotionSpec.concentricOuterRadiusDp(2, 6));
        for (Button b : neutralButtons) {
            GradientDrawable nb = new GradientDrawable();
            nb.setColor(p.btnSecondaryBg);
            nb.setCornerRadius(toolCornerPx);
            nb.setStroke(Math.max(1, dp(1)), p.btnSecondaryStroke);
            b.setMinimumHeight(fittsMinPx);
            b.setBackground(nb);
            b.setTextColor(p.btnSecondaryFg);
        }

        GradientDrawable btnBg = new GradientDrawable();
        btnBg.setColor(actionSpec.bgArgb);
        btnBg.setCornerRadius(dp(Math.max(11, cardSpec.innerRadiusDp)));
        if (p.dark) {
            btnBg.setStroke(Math.max(1, dp(1)), p.border);
        }
        stopReleaseBtn.setMinimumHeight(fittsMinPx);
        stopReleaseBtn.setBackground(btnBg);
        stopReleaseBtn.setTextColor(actionSpec.fgArgb);
        styleMirrorToastBanner(p);
    }

    private boolean isReducedMotionEnabled() {
        try {
            return Settings.Global.getFloat(
                    getContentResolver(),
                    Settings.Global.ANIMATOR_DURATION_SCALE, 1f) == 0f;
        } catch (Throwable ignored) {
            return false;
        }
    }

    private void applyMotionPulse(View view, CaliberMotionSpec.MotionTiming timing) {
        if (view == null || timing == null || !timing.isValid() || timing.durationMs <= 0) {
            return;
        }
        if (view instanceof android.view.ViewGroup && ((android.view.ViewGroup) view).getChildCount() > 1) {
            return;
        }
        CaliberPressFeedback.applyCenterPivot(view);
        view.animate().cancel();
        view.setAlpha((float) timing.startAlpha);
        view.setScaleX((float) timing.startScale);
        view.setScaleY((float) timing.startScale);
        view.animate()
                .alpha((float) timing.endAlpha)
                .scaleX((float) timing.endScale)
                .scaleY((float) timing.endScale)
                .setDuration(timing.durationMs)
                .start();
    }

    private String canonicalTargetHost() {
        return ChaosEnvelopeVerifier.resolveCanonicalStreamTargetHost(targetDeviceId, targetNickname);
    }

    private void logStreamAudit(AuditLogBuffer.Category category, AuditLogBuffer.Level level, String message) {
        try {
            String safe = MultiTransportFailover.redactSensitive(message);
            ShizukuBridgeManager.get(this).appendLog(category, level, safe);
        } catch (Throwable ignored) {
        }
    }

    private void showE2eeError(String message) {
        e2eeErrorActive = true;
        Log.w(LOG_TAG, message);
        logStreamAudit(
                AuditLogBuffer.Category.SECURITY,
                AuditLogBuffer.Level.ERROR,
                "Stream E2EE error (" + targetNickname + "): " + MultiTransportFailover.redactSensitive(message));
        uiHandler.post(() -> {
            if (!isFinishing() && !isDestroyed()) {
                settleRetryError("E2EEDecryptError");
                if (statusBannerView != null) {
                    statusBannerView.setText(message);
                }
                if (lastRenderedBitmap == null) {
                    showCanvasOverlay("Stream decryption error", message, true);
                }
            }
        });
    }

    private static String nonEmpty(String val, String fallback) {
        return (val == null || val.trim().isEmpty()) ? fallback : val.trim();
    }

    private int dp(int v) {
        return Math.round(v * getResources().getDisplayMetrics().density);
    }
}
