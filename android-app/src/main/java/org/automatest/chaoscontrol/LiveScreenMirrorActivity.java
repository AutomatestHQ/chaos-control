package org.automatest.chaoscontrol;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.Intent;
import android.content.res.Configuration;
import android.graphics.Bitmap;
import android.graphics.BitmapFactory;
import android.graphics.Canvas;
import android.graphics.Insets;
import android.graphics.Matrix;
import android.graphics.Paint;
import android.graphics.RectF;
import android.graphics.Typeface;
import android.graphics.drawable.Drawable;
import android.graphics.drawable.GradientDrawable;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.os.SystemClock;
import android.provider.Settings;
import android.util.Base64;
import android.util.Log;
import android.util.TypedValue;
import android.view.ContextThemeWrapper;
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
import android.widget.ScrollView;
import android.widget.TextView;

import org.automatest.chaoscontrol.ui.caliber.CaliberAsyncAction;
import org.automatest.chaoscontrol.ui.caliber.CaliberComponentKit;
import org.automatest.chaoscontrol.ui.caliber.CaliberMotionSpec;
import org.automatest.chaoscontrol.ui.caliber.CaliberPressFeedback;
import org.json.JSONArray;
import org.json.JSONObject;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Live E2EE remote screen mirroring & interactive touch/pointer control viewer (#308 / #346 / #402 / #404).
 *
 * <p>Caliber v2.1 TeamViewer-class layout:
 * <ul>
 *   <li>Compact &lt;= 48dp top bar: peer/OS badge, honest 6dp semantic status dot, read-only Zoom %
 *       indicator (100%–400%, tabular-nums), honest measured decoded FPS + echo RTT, and 48dp ✕ Disconnect.</li>
 *   <li>Full Direct Touch &amp; Trackpad gesture parity (throttled ~60 Hz accelerated relative move +
 *       virtual cursor reticle, tap, double-tap, long-press, drag, double-tap-hold-drag, 2-finger
 *       scroll/right-click, 3-finger middle-click, pinch zoom/pan).</li>
 *   <li>Single-row 5-item action rail (Portrait bottom / Landscape compact side rail):
 *       Touch/Trackpad, Keyboard (IME + special keys), Files, Display/Android Nav, More ⋯ sheet.</li>
 *   <li>Single Source of Error Truth (overlay when no frame vs dimmed canvas + single toast when stale).</li>
 * </ul>
 */
public final class LiveScreenMirrorActivity extends Activity implements ChaosRelayService.StreamListener {
    private static final String LOG_TAG = "LiveScreenMirror";
    static final String EXTRA_TARGET_DEVICE_ID = "target_device_id";
    static final String EXTRA_TARGET_NICKNAME = "target_nickname";
    static final String EXTRA_TARGET_PLATFORM = "target_platform";
    static final String EXTRA_TRANSPORT = "transport";

    private static final int MAX_FRAME_B64_CHARS = 2 * 1024 * 1024;
    private static final int MAX_DECODE_DIM = 1920;
    private static final int REQ_CODE_PICK_UPLOAD_FILE = 4101;
    private static final long FILE_RPC_TIMEOUT_MS = 20_000L;
    private static final long LONG_PRESS_TIMEOUT_MS = 550L;
    private static final long CERT_PROVISION_TIMEOUT_MS = 10_000L;
    private static final long STREAM_START_TIMEOUT_MS = 10_000L;
    private static final long RELAY_RETRY_POLL_DELAY_MS = 1_500L;
    private static final long TELEMETRY_TICK_MS = 500L;
    private static final float DRAG_SLOP_DP = 10f;
    private static final float DOUBLE_TAP_SLOP_DP = 36f;

    private static final float MIN_ZOOM_SCALE = MirrorViewportMath.MIN_ZOOM_SCALE;
    private static final float MAX_ZOOM_SCALE = MirrorViewportMath.MAX_ZOOM_SCALE;

    private final Handler uiHandler = new Handler(Looper.getMainLooper());
    private final ExecutorService decodeExec = Executors.newSingleThreadExecutor();
    private final ExecutorService fileExec = Executors.newSingleThreadExecutor();
    private final java.util.concurrent.ConcurrentHashMap<String, java.util.concurrent.CompletableFuture<JSONObject>> pendingFileResponses =
            new java.util.concurrent.ConcurrentHashMap<>();
    private final AtomicLong fileReqSeq = new AtomicLong(0L);
    private final AtomicBoolean fileTransferCancelled = new AtomicBoolean(false);
    private final AtomicBoolean fileTransferInFlight = new AtomicBoolean(false);
    private static final class PendingCertUpgrade {
        final String reqId;
        final java.util.concurrent.CompletableFuture<Boolean> future;

        PendingCertUpgrade(String reqId, java.util.concurrent.CompletableFuture<Boolean> future) {
            this.reqId = reqId == null ? "" : reqId;
            this.future = future;
        }
    }

    private volatile java.util.concurrent.CompletableFuture<JSONObject> activeFileRpcFuture = null;
    private volatile PendingCertUpgrade pendingFileCertUpgrade = null;
    private volatile String activeStreamCertReqId = "";
    private final Object kexStateLock = new Object();
    private final AtomicLong kexGeneration = new AtomicLong(0L);
    private volatile StreamE2eeKeyExchange.PendingOffer pendingKexOffer = null;
    private volatile StreamE2eeKeyExchange.SessionKey activeE2eeSession = null;
    private volatile boolean kexFailed = false;
    private volatile String activeFileTransferId = "";
    private volatile String currentRemoteFileDir = "";
    private volatile Runnable lastFileTransferRetry = null;
    private TextView filesPathView;
    private TextView filesStatusView;
    private android.widget.ProgressBar filesProgressBar;
    private Button filesCancelBtn;
    private Button filesRetryBtn;
    private LinearLayout filesListContainer;
    private final AtomicBoolean decodeInFlight = new AtomicBoolean(false);
    private final AtomicLong secureSurfaceEpoch = new AtomicLong(0L);
    private final List<Button> neutralButtons = new ArrayList<>();
    private final List<AlertDialog> openDialogs = new ArrayList<>();
    private final CaliberAsyncAction retryAction = CaliberAsyncAction.forRetry();
    private final MirrorTelemetryModel telemetryModel = new MirrorTelemetryModel();
    private final MirrorGestureController gestureController = new MirrorGestureController();

    private long activeRetryToken = -1L;
    private Runnable pendingRetryResetRunnable;

    private String targetDeviceId = "";
    private String targetNickname = "remote";
    private String targetPlatform = "desktop";
    private String transportLabel = "WSS";
    private MirrorTelemetryModel.PlatformFamily platformFamily = MirrorTelemetryModel.PlatformFamily.DESKTOP;

    private long generationEpoch = 1L;
    private int requestedFpsProfile = 30;
    private int requestedQuality = 70;
    private int activeDisplayIndex = 0;
    private boolean androidUseBackgroundDisplay = false;
    private volatile boolean streamingActive = false;
    private volatile boolean pendingStreamStart = false;
    private boolean staleErrorBlockingInput = false;

    private volatile long pendingEchoSentElapsedMs = -1L;
    private volatile boolean e2eeErrorActive = false;
    private Bitmap lastRenderedBitmap = null;

    // Modifier toggles for remote special-key strip
    private boolean modCtrl = false;
    private boolean modAlt = false;
    private boolean modShift = false;
    private boolean modSuper = false;

    // Viewport pan/zoom & touch state
    private float zoomScale = MIN_ZOOM_SCALE;
    private float panX = 0f;
    private float panY = 0f;
    private ScaleGestureDetector scaleDetector;
    private boolean scalingActive = false;
    private boolean scalingOccurredInGesture = false;
    private boolean multiTouchGestureActive = false;
    private float lastTwoFingerX = 0f;
    private float lastTwoFingerY = 0f;
    private float downX = 0f;
    private float downY = 0f;
    private float lastMoveX = 0f;
    private float lastMoveY = 0f;
    private boolean movedPastSlop = false;
    private boolean longPressFired = false;

    private final Runnable pendingSingleTapRunnable = () -> {
        if (isFinishing() || isDestroyed() || staleErrorBlockingInput) {
            gestureController.cancelPendingTap();
            return;
        }
        MirrorGestureController.GestureEvent ev = gestureController.flushPendingTapNow();
        if (ev.type == MirrorGestureController.ActionType.TAP) {
            dispatchGestureEvent(ev);
        }
    };

    private final Runnable longPressRunnable = () -> {
        if (!movedPastSlop && !scalingActive && !multiTouchGestureActive && !staleErrorBlockingInput) {
            uiHandler.removeCallbacks(pendingSingleTapRunnable);
            longPressFired = true;
            double[] directCoords = mapPointToNormalized(downX, downY);
            double nx = directCoords != null ? directCoords[0] : gestureController.cursorNormX();
            double ny = directCoords != null ? directCoords[1] : gestureController.cursorNormY();
            MirrorGestureController.GestureEvent ev = gestureController.onLongPress(nx, ny);
            performMirrorHaptic(this.canvasContainer, CaliberAsyncAction.HapticCue.LIGHT_TAP);
            if (!gestureController.isTrackpadMode() && this.cursorOverlayView != null) {
                this.cursorOverlayView.triggerTapRipple(downX, downY, isReducedMotionEnabled());
            }
            dispatchGestureEvent(ev);
        }
    };

    private final Runnable telemetryWatchdogRunnable = new Runnable() {
        @Override
        public void run() {
            if (isFinishing() || isDestroyed()) {
                return;
            }
            updateTelemetryUi();
            uiHandler.postDelayed(this, TELEMETRY_TICK_MS);
        }
    };

    // Views
    private LinearLayout rootLayout;
    private LinearLayout topBar;
    private View statusDotView;
    private TextView titleView;
    private TextView osBadgeView;
    private TextView zoomPercentBadge;
    private TextView telemetryPill;
    private Button disconnectBtn;

    private LinearLayout workspaceLayout;
    private FrameLayout canvasContainer;
    private ImageView frameView;
    private MirrorCursorOverlayView cursorOverlayView;

    private LinearLayout canvasOverlay;
    private TextView overlayTitleView;
    private TextView overlayDetailView;
    private Button retryBtn;

    private LinearLayout mirrorToastBanner;
    private TextView mirrorToastTextView;
    private Button mirrorToastRetryBtn;

    private LinearLayout actionRail;
    private Button modeToggleBtn;
    private Button keyboardBtn;
    private Button filesBtn;
    private Button displayOrNavBtn;
    private Button moreBtn;

    private final Runnable certProvisionTimeoutRunnable = () -> {
        if (!isFinishing() && !isDestroyed() && !activeStreamCertReqId.isEmpty()) {
            activeStreamCertReqId = "";
            logStreamAudit(
                    AuditLogBuffer.Category.RPC,
                    AuditLogBuffer.Level.ERROR,
                    "Stream cert provisioning timed out for " + targetNickname + " [SocketTimeoutException].");
            telemetryModel.setStatusState(MirrorTelemetryModel.StatusState.ERROR);
            settleRetryError("SocketTimeoutException");
            applyErrorSurface(
                    "Stream certificate timed out",
                    "Could not provision an owner-signed stream certificate from "
                            + targetNickname + ". Tap Retry to try again.",
                    "Stream cert timed out [SocketTimeoutException]");
            updateTelemetryUi();
        }
    };

    private final Runnable streamStartTimeoutRunnable = () -> {
        if (!isFinishing() && !isDestroyed() && (retryAction.isInFlight() || pendingStreamStart)) {
            pendingStreamStart = false;
            logStreamAudit(
                    AuditLogBuffer.Category.RPC,
                    AuditLogBuffer.Level.ERROR,
                    "Stream start timed out for " + targetNickname + " [StreamStartTimeout].");
            telemetryModel.setStatusState(MirrorTelemetryModel.StatusState.ERROR);
            settleRetryError("SocketTimeoutException");
            applyErrorSurface(
                    "Stream timed out",
                    "No live frame arrived from " + targetNickname + " [SocketTimeoutException]. Tap Retry.",
                    "Stream timed out [SocketTimeoutException]");
            updateTelemetryUi();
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
        platformFamily = MirrorTelemetryModel.classifyPlatform(targetPlatform);
        gestureController.setDesktopTarget(platformFamily == MirrorTelemetryModel.PlatformFamily.DESKTOP);
        gestureController.setTrackpadMode(false);

        scaleDetector = new ScaleGestureDetector(this, new ScaleGestureDetector.SimpleOnScaleGestureListener() {
            @Override
            public boolean onScaleBegin(ScaleGestureDetector detector) {
                scalingActive = true;
                scalingOccurredInGesture = true;
                multiTouchGestureActive = true;
                movedPastSlop = true;
                uiHandler.removeCallbacks(longPressRunnable);
                return true;
            }

            @Override
            public boolean onScale(ScaleGestureDetector detector) {
                float factor = detector.getScaleFactor();
                if (!Float.isFinite(factor) || Math.abs(factor - 1.0f) < 0.002f) {
                    return false;
                }
                float oldScale = zoomScale;
                float newScale = MirrorViewportMath.clampScale(oldScale * factor);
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
        applyOrientationLayout(isLandscape());
        applyTheme();
        updateTelemetryUi();
    }

    @Override
    public void onConfigurationChanged(Configuration newConfig) {
        super.onConfigurationChanged(newConfig);
        if (isFinishing() || isDestroyed()) {
            return;
        }
        boolean landscape = newConfig != null
                && newConfig.orientation == Configuration.ORIENTATION_LANDSCAPE;
        applyOrientationLayout(landscape);
        applyTheme();
        applyViewportTransform();
        updateTelemetryUi();
    }

    @Override
    protected void onStart() {
        super.onStart();
        ChaosRelayService.setStreamListener(this);
        pendingStreamStart = true;
        telemetryModel.resetForReconnect();
        uiHandler.removeCallbacks(telemetryWatchdogRunnable);
        uiHandler.postDelayed(telemetryWatchdogRunnable, TELEMETRY_TICK_MS);
        ensureCertAndStartStream();
    }

    @Override
    protected void onStop() {
        uiHandler.removeCallbacks(pendingSingleTapRunnable);
        gestureController.cancelPendingTap();
        uiHandler.removeCallbacks(longPressRunnable);
        uiHandler.removeCallbacks(certProvisionTimeoutRunnable);
        uiHandler.removeCallbacks(streamStartTimeoutRunnable);
        uiHandler.removeCallbacks(delayedRetryConnectRunnable);
        uiHandler.removeCallbacks(telemetryWatchdogRunnable);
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
        activeStreamCertReqId = "";
        dismissOpenDialogs();
        ChaosRelayService.setStreamListener(null);
        if (streamingActive) {
            sendStreamStop(false);
        }
        clearE2eeKexState();
        super.onStop();
    }

    @Override
    protected void onDestroy() {
        clearE2eeKexState();
        cancelActiveFileTransfer();
        for (java.util.concurrent.CompletableFuture<JSONObject> f : pendingFileResponses.values()) {
            f.cancel(true);
        }
        pendingFileResponses.clear();
        PendingCertUpgrade certUpgrade = pendingFileCertUpgrade;
        if (certUpgrade != null) {
            pendingFileCertUpgrade = null;
            certUpgrade.future.cancel(true);
        }
        activeStreamCertReqId = "";
        dismissOpenDialogs();
        retryAction.detach();
        activeRetryToken = -1L;
        uiHandler.removeCallbacksAndMessages(null);
        decodeExec.shutdownNow();
        fileExec.shutdownNow();
        if (frameView != null) {
            frameView.setImageDrawable(null);
        }
        if (lastRenderedBitmap != null && !lastRenderedBitmap.isRecycled()) {
            lastRenderedBitmap.recycle();
            lastRenderedBitmap = null;
        }
        super.onDestroy();
    }

    private boolean isLandscape() {
        Configuration cfg = getResources() == null ? null : getResources().getConfiguration();
        return cfg != null && cfg.orientation == Configuration.ORIENTATION_LANDSCAPE;
    }

    private boolean isAndroidTarget() {
        return platformFamily == MirrorTelemetryModel.PlatformFamily.ANDROID;
    }

    private boolean isIosTarget() {
        return platformFamily == MirrorTelemetryModel.PlatformFamily.IOS;
    }

    private void buildUi() {
        final int pad = dp(8);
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

        // ── Compact <= 48dp Top Bar (Peer/OS + 6dp Dot + Read-Only Zoom % + Honest FPS/RTT + 48dp ✕) ──
        topBar = new LinearLayout(this);
        topBar.setOrientation(LinearLayout.HORIZONTAL);
        topBar.setGravity(Gravity.CENTER_VERTICAL);
        LinearLayout.LayoutParams topBarLp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, fittsMinPx);
        topBarLp.bottomMargin = dp(6);
        topBar.setLayoutParams(topBarLp);

        statusDotView = new View(this);
        int dotPx = dp(6);
        LinearLayout.LayoutParams dotLp = new LinearLayout.LayoutParams(dotPx, dotPx);
        dotLp.setMarginEnd(dp(6));
        statusDotView.setLayoutParams(dotLp);
        topBar.addView(statusDotView);

        titleView = new TextView(this);
        titleView.setText(targetNickname);
        titleView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14f);
        titleView.setTypeface(Typeface.DEFAULT_BOLD);
        titleView.setSingleLine(true);
        titleView.setEllipsize(android.text.TextUtils.TruncateAt.END);
        titleView.setIncludeFontPadding(false);
        LinearLayout.LayoutParams titleLp = new LinearLayout.LayoutParams(
                0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f);
        titleLp.setMarginEnd(dp(4));
        titleView.setLayoutParams(titleLp);
        topBar.addView(titleView);

        osBadgeView = new TextView(this);
        osBadgeView.setText(formatShortOsBadge(targetPlatform));
        osBadgeView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11f);
        osBadgeView.setTypeface(Typeface.DEFAULT_BOLD);
        osBadgeView.setIncludeFontPadding(false);
        osBadgeView.setPadding(dp(6), dp(3), dp(6), dp(3));
        LinearLayout.LayoutParams osLp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.WRAP_CONTENT, LinearLayout.LayoutParams.WRAP_CONTENT);
        osLp.setMarginEnd(dp(4));
        osBadgeView.setLayoutParams(osLp);
        topBar.addView(osBadgeView);

        // Zoom % indicator (100%–400%, tabular-nums), 1-tap reset to 100% when zoomed (#404/#428)
        zoomPercentBadge = new TextView(this);
        zoomPercentBadge.setText(MirrorViewportMath.formatZoomPercent(zoomScale));
        zoomPercentBadge.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11f);
        zoomPercentBadge.setTypeface(Typeface.DEFAULT_BOLD);
        zoomPercentBadge.setFontFeatureSettings(CaliberMotionSpec.FONT_FEATURE_TABULAR_ZERO);
        zoomPercentBadge.setIncludeFontPadding(false);
        zoomPercentBadge.setClickable(false);
        zoomPercentBadge.setFocusable(false);
        zoomPercentBadge.setContentDescription("Viewport zoom percentage");
        zoomPercentBadge.setPadding(dp(6), dp(3), dp(6), dp(3));
        zoomPercentBadge.setOnClickListener(v -> {
            if (zoomScale > MIN_ZOOM_SCALE + 0.001f) {
                performMirrorHaptic(zoomPercentBadge, CaliberAsyncAction.HapticCue.LIGHT_TAP);
                resetViewportZoomAndPan();
            }
        });
        LinearLayout.LayoutParams zoomLp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.WRAP_CONTENT, LinearLayout.LayoutParams.WRAP_CONTENT);
        zoomLp.setMarginEnd(dp(4));
        zoomPercentBadge.setLayoutParams(zoomLp);
        topBar.addView(zoomPercentBadge);
        // Fitts >= 48dp TouchDelegate around compact zoomPercentBadge only while zoomed (> 1.0f) (#432).
        topBar.addOnLayoutChangeListener((v, left, top, right, bottom, oldLeft, oldTop, oldRight, oldBottom) -> {
            updateZoomBadgeTouchDelegate();
        });

        telemetryPill = new TextView(this);
        telemetryPill.setText("0 fps • " + transportLabel + " • --");
        telemetryPill.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11f);
        telemetryPill.setTypeface(Typeface.DEFAULT_BOLD);
        telemetryPill.setFontFeatureSettings(CaliberMotionSpec.FONT_FEATURE_TABULAR_ZERO);
        telemetryPill.setIncludeFontPadding(false);
        telemetryPill.setSingleLine(true);
        telemetryPill.setPadding(dp(7), dp(3), dp(7), dp(3));
        LinearLayout.LayoutParams pillLp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.WRAP_CONTENT, LinearLayout.LayoutParams.WRAP_CONTENT);
        pillLp.setMarginEnd(dp(6));
        telemetryPill.setLayoutParams(pillLp);
        topBar.addView(telemetryPill);

        disconnectBtn = new Button(this);
        disconnectBtn.setText("✕");
        disconnectBtn.setAllCaps(false);
        disconnectBtn.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14f);
        disconnectBtn.setTypeface(Typeface.DEFAULT_BOLD);
        disconnectBtn.setIncludeFontPadding(false);
        disconnectBtn.setGravity(Gravity.CENTER);
        disconnectBtn.setPadding(0, 0, 0, 0);
        disconnectBtn.setMinWidth(fittsMinPx);
        disconnectBtn.setMinimumWidth(fittsMinPx);
        disconnectBtn.setMinHeight(fittsMinPx);
        disconnectBtn.setMinimumHeight(fittsMinPx);
        disconnectBtn.setContentDescription("Disconnect mirror session");
        disconnectBtn.setLayoutParams(new LinearLayout.LayoutParams(fittsMinPx, fittsMinPx));
        CaliberPressFeedback.attach(disconnectBtn, this::isReducedMotionEnabled);
        disconnectBtn.setOnClickListener(v -> disconnectAndFinish());
        topBar.addView(disconnectBtn);

        rootLayout.addView(topBar);

        // ── Workspace (Canvas + Adaptive Single-Row Action Rail: Bottom in Portrait, Side in Landscape) ──
        workspaceLayout = new LinearLayout(this);
        workspaceLayout.setOrientation(LinearLayout.VERTICAL);
        workspaceLayout.setLayoutParams(new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, 0, 1f));

        canvasContainer = new FrameLayout(this);
        canvasContainer.setClipChildren(true);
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

        cursorOverlayView = new MirrorCursorOverlayView(this);
        cursorOverlayView.setLayoutParams(new FrameLayout.LayoutParams(
                FrameLayout.LayoutParams.MATCH_PARENT, FrameLayout.LayoutParams.MATCH_PARENT));
        canvasContainer.addView(cursorOverlayView);

        // Center overlay (Single Source of Error Truth when no frame rendered yet)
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
        retryBtn.setVisibility(View.GONE); // Hidden while Connecting...
        CaliberPressFeedback.attach(retryBtn, this::isReducedMotionEnabled);
        CaliberPressFeedback.lockMinWidthForLabels(
                retryBtn, dp(132), retryAction.idleLabel(), retryAction.loadingLabel());
        retryBtn.setOnClickListener(v -> retryMirrorConnection());
        neutralButtons.add(retryBtn);
        canvasOverlay.addView(retryBtn);

        canvasContainer.addView(canvasOverlay);

        // Stale-frame toast banner (Single Source of Error Truth ONLY when a frozen frame exists)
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
        CaliberPressFeedback.attach(mirrorToastRetryBtn, this::isReducedMotionEnabled);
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

        workspaceLayout.addView(canvasContainer);

        // ── Clean Single-Row 5-Item Action Rail (Zero Clipped 2-Row Slab) ──
        actionRail = new LinearLayout(this);
        actionRail.setGravity(Gravity.CENTER);

        modeToggleBtn = makeRailButton("Touch", fittsMinPx, v -> toggleInputMode());
        CaliberPressFeedback.lockMinWidthForLabels(modeToggleBtn, fittsMinPx, "Touch", "Trackpad");

        keyboardBtn = makeRailButton("Keys", fittsMinPx, v -> showKeyboardAndSpecialKeysDialog());
        filesBtn = makeRailButton("Files", fittsMinPx, v -> showFilesBottomSheet());

        if (isAndroidTarget()) {
            // Aligned 1:1 with MirrorTelemetryModel.primaryRailSlots(ANDROID): mode, keyboard, files, nav, more.
            displayOrNavBtn = makeRailButton("Nav", fittsMinPx, v -> showAndroidNavDialog());
        } else if (isIosTarget()) {
            // Aligned 1:1 with MirrorTelemetryModel.primaryRailSlots(IOS): mode, keyboard, files, info, more.
            displayOrNavBtn = makeRailButton("Info", fittsMinPx, v -> showSessionTelemetryDialog());
        } else {
            displayOrNavBtn = makeRailButton("Display", fittsMinPx, v -> showDisplayPickerDialog());
        }

        moreBtn = makeRailButton("More ⋯", fittsMinPx, v -> showMoreSheetDialog());

        actionRail.addView(modeToggleBtn);
        actionRail.addView(keyboardBtn);
        actionRail.addView(filesBtn);
        actionRail.addView(displayOrNavBtn);
        actionRail.addView(moreBtn);

        workspaceLayout.addView(actionRail);
        rootLayout.addView(workspaceLayout);

        setContentView(rootLayout);
        rootLayout.requestApplyInsets();
    }

    private void applyOrientationLayout(boolean landscape) {
        if (workspaceLayout == null || canvasContainer == null || actionRail == null) {
            return;
        }
        final int fittsMinPx = dp(CaliberMotionSpec.ANDROID_FITTS_MIN_DP);
        if (landscape) {
            workspaceLayout.setOrientation(LinearLayout.HORIZONTAL);
            LinearLayout.LayoutParams ccLp = new LinearLayout.LayoutParams(
                    0, LinearLayout.LayoutParams.MATCH_PARENT, 1f);
            ccLp.setMarginEnd(dp(6));
            canvasContainer.setLayoutParams(ccLp);

            actionRail.setOrientation(LinearLayout.VERTICAL);
            LinearLayout.LayoutParams railLp = new LinearLayout.LayoutParams(
                    dp(76), LinearLayout.LayoutParams.MATCH_PARENT);
            actionRail.setLayoutParams(railLp);
            for (int i = 0; i < actionRail.getChildCount(); i++) {
                View child = actionRail.getChildAt(i);
                LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                        LinearLayout.LayoutParams.MATCH_PARENT, 0, 1f);
                lp.topMargin = i == 0 ? 0 : dp(4);
                child.setLayoutParams(lp);
            }
        } else {
            workspaceLayout.setOrientation(LinearLayout.VERTICAL);
            LinearLayout.LayoutParams ccLp = new LinearLayout.LayoutParams(
                    LinearLayout.LayoutParams.MATCH_PARENT, 0, 1f);
            ccLp.bottomMargin = dp(6);
            canvasContainer.setLayoutParams(ccLp);

            actionRail.setOrientation(LinearLayout.HORIZONTAL);
            LinearLayout.LayoutParams railLp = new LinearLayout.LayoutParams(
                    LinearLayout.LayoutParams.MATCH_PARENT, fittsMinPx);
            actionRail.setLayoutParams(railLp);
            for (int i = 0; i < actionRail.getChildCount(); i++) {
                View child = actionRail.getChildAt(i);
                LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                        0, LinearLayout.LayoutParams.MATCH_PARENT, 1f);
                lp.setMarginStart(i == 0 ? 0 : dp(4));
                child.setLayoutParams(lp);
            }
        }
    }

    private Button makeRailButton(String label, int minHeightPx, View.OnClickListener listener) {
        Button b = new Button(this);
        b.setText(label);
        b.setAllCaps(false);
        b.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11f);
        b.setTypeface(Typeface.DEFAULT_BOLD);
        b.setIncludeFontPadding(false);
        b.setSingleLine(true);
        b.setGravity(Gravity.CENTER);
        b.setMinWidth(minHeightPx);
        b.setMinimumWidth(minHeightPx);
        b.setMinHeight(minHeightPx);
        b.setMinimumHeight(minHeightPx);
        b.setPadding(dp(4), dp(4), dp(4), dp(4));
        b.setOnClickListener(listener);
        CaliberPressFeedback.attach(b, this::isReducedMotionEnabled);
        neutralButtons.add(b);
        return b;
    }

    private void showAndroidNavDialog() {
        if (isFinishing() || isDestroyed()) {
            return;
        }
        final String displayOption = androidUseBackgroundDisplay
                ? "Switch to Main Display"
                : "Switch to Background Display";
        final String[] items = new String[]{
                "◀ Back",
                "● Home",
                "▢ Recents",
                displayOption
        };
        final AlertDialog[] dialogRef = new AlertDialog[1];
        AlertDialog.Builder builder = createCaliberDialogBuilder("Android Navigation", dialogRef);
        builder.setItems(items, (dialog, which) -> {
            performMirrorHaptic(displayOrNavBtn, CaliberAsyncAction.HapticCue.LIGHT_TAP);
            if (which == 0) {
                sendAndroidGlobalKey("back", "4");
            } else if (which == 1) {
                sendAndroidGlobalKey("home", "3");
            } else if (which == 2) {
                sendAndroidGlobalKey("recents", "187");
            } else if (which == 3) {
                androidUseBackgroundDisplay = !androidUseBackgroundDisplay;
                sendStreamStart();
            }
        });
        builder.setNegativeButton("Close", null);
        showCaliberDialog(builder.create(), dialogRef);
    }

    private void toggleInputMode() {
        boolean next = !gestureController.isTrackpadMode();
        gestureController.setTrackpadMode(next);
        if (modeToggleBtn != null) {
            modeToggleBtn.setText(next ? "Trackpad" : "Touch");
        }
        performMirrorHaptic(modeToggleBtn, CaliberAsyncAction.HapticCue.LIGHT_TAP);
        refreshCursorOverlay();
    }

    private void disconnectAndFinish() {
        performMirrorHaptic(disconnectBtn, CaliberAsyncAction.HapticCue.LIGHT_TAP);
        sendStreamStop(false);
        finish();
    }

    // ── Dialogs & Action Sheets ───────────────────────────────────────────────────────────────────

    private void showDisplayPickerDialog() {
        if (isFinishing() || isDestroyed()) {
            return;
        }
        final String[] labels = new String[]{"Display 0 (Primary)", "Display 1", "Display 2"};
        final AlertDialog[] dialogRef = new AlertDialog[1];
        AlertDialog.Builder builder = createCaliberDialogBuilder("Select Display", dialogRef);
        builder.setSingleChoiceItems(labels, Math.max(0, Math.min(2, activeDisplayIndex)), (d, which) -> {
            activeDisplayIndex = which;
            d.dismiss();
            performMirrorHaptic(displayOrNavBtn, CaliberAsyncAction.HapticCue.LIGHT_TAP);
            sendStreamStart();
        });
        builder.setNegativeButton("Cancel", null);
        showCaliberDialog(builder.create(), dialogRef);
    }

    /**
     * Cross-OS E2EE Bidirectional File Transfer bottom sheet (#410):
     * Android SAF upload (`ACTION_OPEN_DOCUMENT`) + remote directory browser (`file.list`) +
     * chunked AES-256-GCM download with SHA-256 verification to `Downloads/ChaosControl`,
     * Caliber v2.1 `tabular-nums` progress bar, Cancel, and Retry.
     */
    private void showFilesBottomSheet() {
        if (isFinishing() || isDestroyed()) {
            return;
        }
        performMirrorHaptic(filesBtn, CaliberAsyncAction.HapticCue.LIGHT_TAP);
        final ThemePalette p = currentPalette();
        final CaliberComponentKit.Tokens tokens = CaliberComponentKit.tokens(p.dark);
        final int fittsMinPx = dp(CaliberMotionSpec.ANDROID_FITTS_MIN_DP);
        final Context dialogCtx = createThemedDialogContext(p);

        LinearLayout content = new LinearLayout(dialogCtx);
        content.setOrientation(LinearLayout.VERTICAL);
        content.setPadding(dp(16), dp(8), dp(16), dp(12));

        // Header action row: Up + Upload (SAF) + Refresh
        LinearLayout actionsRow = new LinearLayout(dialogCtx);
        actionsRow.setOrientation(LinearLayout.HORIZONTAL);
        actionsRow.setGravity(Gravity.CENTER_VERTICAL);

        Button upBtn = makeKeyChip(dialogCtx, p, fittsMinPx, "↑ Up", v -> navigateRemoteParentDir());
        LinearLayout.LayoutParams parentLp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.WRAP_CONTENT, fittsMinPx);
        parentLp.setMarginEnd(dp(6));
        upBtn.setLayoutParams(parentLp);

        Button uploadBtn = makeKeyChip(dialogCtx, p, fittsMinPx, "Upload File", v -> launchSafUploadPicker());
        LinearLayout.LayoutParams upLp = new LinearLayout.LayoutParams(0, fittsMinPx, 1f);
        upLp.setMarginEnd(dp(6));
        uploadBtn.setLayoutParams(upLp);

        Button refreshBtn = makeKeyChip(dialogCtx, p, fittsMinPx, "Refresh", v -> requestRemoteFileList(currentRemoteFileDir));
        LinearLayout.LayoutParams rfLp = new LinearLayout.LayoutParams(0, fittsMinPx, 1f);
        refreshBtn.setLayoutParams(rfLp);

        actionsRow.addView(upBtn);
        actionsRow.addView(uploadBtn);
        actionsRow.addView(refreshBtn);
        content.addView(actionsRow);

        filesPathView = new TextView(dialogCtx);
        filesPathView.setText(currentRemoteFileDir.isEmpty() ? "~/Downloads" : currentRemoteFileDir);
        filesPathView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11f);
        filesPathView.setTypeface(Typeface.DEFAULT_BOLD);
        filesPathView.setTextColor(tokens.textSecondary);
        filesPathView.setSingleLine(true);
        filesPathView.setEllipsize(android.text.TextUtils.TruncateAt.START);
        filesPathView.setPaddingRelative(0, dp(8), 0, dp(4));
        content.addView(filesPathView);

        // Caliber v2.1 live progress & SHA-256 status panel
        filesStatusView = new TextView(dialogCtx);
        filesStatusView.setText("Ready • E2EE AES-256-GCM • SHA-256 verified");
        filesStatusView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12.5f);
        filesStatusView.setFontFeatureSettings(CaliberMotionSpec.FONT_FEATURE_TABULAR_ZERO);
        filesStatusView.setTextColor(tokens.textPrimary);
        filesStatusView.setPaddingRelative(0, dp(4), 0, dp(4));
        content.addView(filesStatusView);

        filesProgressBar = new android.widget.ProgressBar(
                dialogCtx, null, android.R.attr.progressBarStyleHorizontal);
        filesProgressBar.setMax(100);
        filesProgressBar.setProgress(0);
        filesProgressBar.setProgressTintList(android.content.res.ColorStateList.valueOf(tokens.pillOkFg));
        filesProgressBar.setProgressBackgroundTintList(android.content.res.ColorStateList.valueOf(tokens.bgL2Elevated));
        filesProgressBar.setVisibility(View.GONE);
        LinearLayout.LayoutParams pbLp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, dp(8));
        pbLp.bottomMargin = dp(6);
        filesProgressBar.setLayoutParams(pbLp);
        content.addView(filesProgressBar);

        LinearLayout xferControls = new LinearLayout(dialogCtx);
        xferControls.setOrientation(LinearLayout.HORIZONTAL);
        filesCancelBtn = makeKeyChip(dialogCtx, p, fittsMinPx, "Cancel", v -> cancelActiveFileTransfer());
        filesCancelBtn.setVisibility(View.GONE);
        filesRetryBtn = makeKeyChip(dialogCtx, p, fittsMinPx, "Retry", v -> {
            Runnable retry = lastFileTransferRetry;
            if (retry != null) {
                retry.run();
            }
        });
        filesRetryBtn.setVisibility(View.GONE);
        xferControls.addView(filesCancelBtn);
        xferControls.addView(filesRetryBtn);
        content.addView(xferControls);

        ScrollView listScroll = new ScrollView(dialogCtx);
        LinearLayout.LayoutParams lsLp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, dp(220));
        lsLp.topMargin = dp(6);
        listScroll.setLayoutParams(lsLp);

        filesListContainer = new LinearLayout(dialogCtx);
        filesListContainer.setOrientation(LinearLayout.VERTICAL);
        listScroll.addView(filesListContainer);
        content.addView(listScroll);

        final AlertDialog[] dialogRef = new AlertDialog[1];
        AlertDialog.Builder builder = createCaliberDialogBuilder("Files • " + targetNickname, dialogRef);
        builder.setView(content);
        builder.setNegativeButton("Close", null);
        AlertDialog dlg = builder.create();
        showCaliberDialog(dlg, dialogRef);
        dlg.setOnDismissListener(d -> {
            openDialogs.remove(dlg);
            filesPathView = null;
            filesStatusView = null;
            filesProgressBar = null;
            filesCancelBtn = null;
            filesRetryBtn = null;
            filesListContainer = null;
        });
        requestRemoteFileList(currentRemoteFileDir);
    }

    private void navigateRemoteParentDir() {
        String cur = currentRemoteFileDir == null ? "" : currentRemoteFileDir.trim();
        if (cur.isEmpty()) {
            requestRemoteFileList("");
            return;
        }
        String norm = cur.replace('\\', '/');
        while (norm.length() > 1 && norm.endsWith("/")) {
            norm = norm.substring(0, norm.length() - 1);
        }
        int idx = norm.lastIndexOf('/');
        if (idx <= 0) {
            requestRemoteFileList("");
            return;
        }
        requestRemoteFileList(norm.substring(0, idx));
    }

    private void launchSafUploadPicker() {
        try {
            Intent pick = new Intent(Intent.ACTION_OPEN_DOCUMENT);
            pick.addCategory(Intent.CATEGORY_OPENABLE);
            pick.setType("*/*");
            startActivityForResult(pick, REQ_CODE_PICK_UPLOAD_FILE);
        } catch (Throwable t) {
            updateFilesUi("Upload picker unavailable (" + t.getClass().getSimpleName() + ")", 0, false, false, false);
        }
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (requestCode == REQ_CODE_PICK_UPLOAD_FILE && resultCode == RESULT_OK && data != null && data.getData() != null) {
            final android.net.Uri uri = data.getData();
            startSafUpload(uri);
        }
    }

    private boolean requestFileCertUpgradeSync(String canonicalHost) {
        java.util.concurrent.CompletableFuture<Boolean> upgradeFut = new java.util.concurrent.CompletableFuture<>();
        String reqId = ChaosRelayService.nextStreamCertRequestId();
        PendingCertUpgrade holder = new PendingCertUpgrade(reqId, upgradeFut);
        pendingFileCertUpgrade = holder;
        try {
            boolean sent = ChaosRelayService.requestPeerStreamCertIfNeededWithId(this, canonicalHost, reqId);
            if (!sent) {
                return false;
            }
            Boolean upgraded = upgradeFut.get(CERT_PROVISION_TIMEOUT_MS, java.util.concurrent.TimeUnit.MILLISECONDS);
            return Boolean.TRUE.equals(upgraded);
        } catch (Throwable ignored) {
            return false;
        } finally {
            if (pendingFileCertUpgrade == holder) {
                pendingFileCertUpgrade = null;
            }
        }
    }

    private JSONObject sendFileRpcOnceSync(String verb, JSONObject body) throws Exception {
        String reqId = "ft-" + fileReqSeq.incrementAndGet() + "-" + SystemClock.elapsedRealtime();
        java.util.concurrent.CompletableFuture<JSONObject> fut = new java.util.concurrent.CompletableFuture<>();
        pendingFileResponses.put(reqId, fut);
        activeFileRpcFuture = fut;
        try {
            JSONObject msg = ChaosRelayService.buildAuthenticatedFilePayload(
                    this, verb, canonicalTargetHost(), generationEpoch, reqId, body);
            boolean sent = ChaosRelayService.sendStreamMessageAsync(msg);
            if (!sent) {
                throw new IllegalStateException("RelayOffline");
            }
            JSONObject resp = fut.get(FILE_RPC_TIMEOUT_MS, java.util.concurrent.TimeUnit.MILLISECONDS);
            return resp != null ? resp : new JSONObject().put("ok", false).put("error_code", "FILE_TRANSFER_TIMEOUT");
        } catch (java.util.concurrent.CancellationException cancelled) {
            throw new IllegalStateException(FileTransferClient.ERR_CANCELLED);
        } finally {
            if (activeFileRpcFuture == fut) {
                activeFileRpcFuture = null;
            }
            pendingFileResponses.remove(reqId);
        }
    }

    private JSONObject sendFileRpcSync(String verb, JSONObject body) throws Exception {
        if (fileTransferCancelled.get()) {
            throw new IllegalStateException(FileTransferClient.ERR_CANCELLED);
        }
        final String canonicalHost = canonicalTargetHost();
        boolean attemptedUpgrade = false;
        if (!ChaosRelayService.hasValidPeerCertForOp(this, canonicalHost, verb)) {
            attemptedUpgrade = true;
            boolean upgraded = requestFileCertUpgradeSync(canonicalHost);
            if (fileTransferCancelled.get()) {
                throw new IllegalStateException(FileTransferClient.ERR_CANCELLED);
            }
            if (!upgraded || !ChaosRelayService.hasValidPeerCertForOp(this, canonicalHost, verb)) {
                return new JSONObject()
                        .put("ok", false)
                        .put("error_code", "STREAM_CERT_SCOPE_FORBIDDEN")
                        .put("error", "Peer capability certificate does not authorize " + verb);
            }
        }
        JSONObject resp = sendFileRpcOnceSync(verb, body);
        if (!attemptedUpgrade
                && !fileTransferCancelled.get()
                && resp != null
                && !resp.optBoolean("ok", false)
                && "STREAM_CERT_SCOPE_FORBIDDEN".equals(resp.optString("error_code", ""))) {
            if (requestFileCertUpgradeSync(canonicalHost)
                    && !fileTransferCancelled.get()
                    && ChaosRelayService.hasValidPeerCertForOp(this, canonicalHost, verb)) {
                return sendFileRpcOnceSync(verb, body);
            }
        }
        return resp;
    }

    private void sendFileCancelBestEffort(String transferId) {
        if (transferId == null || transferId.trim().isEmpty()) {
            return;
        }
        final String cleanTid = transferId.trim();
        Thread cancelThread = new Thread(() -> {
            try {
                String reqId = "ft-cancel-" + fileReqSeq.incrementAndGet() + "-" + SystemClock.elapsedRealtime();
                JSONObject msg = ChaosRelayService.buildAuthenticatedFilePayload(
                        LiveScreenMirrorActivity.this,
                        "file.cancel",
                        canonicalTargetHost(),
                        generationEpoch,
                        reqId,
                        new JSONObject().put("transfer_id", cleanTid));
                ChaosRelayService.sendStreamMessageAsync(msg);
            } catch (Throwable ignored) {
            }
        }, "chaos-file-cancel");
        cancelThread.setDaemon(true);
        cancelThread.start();
    }

    private static String redactFileThrowable(Throwable t) {
        if (t == null) {
            return "[NetworkError]";
        }
        String msg = t.getMessage();
        if (msg != null && !msg.trim().isEmpty()) {
            String code = CaliberAsyncAction.redactErrorCode(msg);
            if (!"[NetworkError]".equals(code)) {
                return code;
            }
        }
        return CaliberAsyncAction.redactErrorTag(t);
    }

    private void requestRemoteFileList(final String remotePath) {
        requestRemoteFileList(remotePath, false);
    }

    private void requestRemoteFileList(final String remotePath, final boolean preserveStatusBanner) {
        if (!preserveStatusBanner) {
            updateFilesUi("Loading remote directory...", 0, false, false, false);
        }
        fileExec.execute(() -> {
            try {
                JSONObject body = new JSONObject();
                if (remotePath != null && !remotePath.trim().isEmpty()) {
                    body.put("path", remotePath.trim());
                }
                JSONObject res = sendFileRpcSync("file.list", body);
                if (!res.optBoolean("ok", false)) {
                    String errCode = CaliberAsyncAction.redactErrorCode(res.optString("error_code", "FILE_LIST_FAILED"));
                    lastFileTransferRetry = () -> requestRemoteFileList(remotePath, false);
                    updateFilesUi("Browse failed " + errCode, 0, false, false, true);
                    return;
                }
                final String listedPath = res.optString("path", "~/Downloads");
                currentRemoteFileDir = listedPath;
                final JSONArray entries = res.optJSONArray("entries");
                uiHandler.post(() -> renderRemoteFileEntries(listedPath, entries, preserveStatusBanner));
            } catch (Throwable t) {
                String err = redactFileThrowable(t);
                lastFileTransferRetry = () -> requestRemoteFileList(remotePath, false);
                updateFilesUi("Browse failed " + err, 0, false, false, true);
            }
        });
    }

    private void renderRemoteFileEntries(String listedPath, JSONArray entries, boolean preserveStatusBanner) {
        if (filesListContainer == null || isFinishing() || isDestroyed()) {
            return;
        }
        if (filesPathView != null) {
            filesPathView.setText(listedPath);
        }
        filesListContainer.removeAllViews();
        final ThemePalette p = currentPalette();
        final int fittsMinPx = dp(CaliberMotionSpec.ANDROID_FITTS_MIN_DP);
        final Context rowCtx = filesListContainer.getContext();

        if (entries == null || entries.length() == 0) {
            TextView empty = new TextView(rowCtx);
            empty.setText("Folder is empty. Tap Upload File to send a file.");
            empty.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12.5f);
            empty.setTextColor(p.textSecondary);
            empty.setPadding(dp(8), dp(12), dp(8), dp(12));
            filesListContainer.addView(empty);
            if (!preserveStatusBanner) {
                updateFilesUi("Ready • 0 items", 0, false, false, false);
            }
            return;
        }
        for (int i = 0; i < entries.length(); i++) {
            JSONObject ent = entries.optJSONObject(i);
            if (ent == null) {
                continue;
            }
            final String name = ent.optString("name", "");
            final String path = ent.optString("path", "");
            final boolean isDir = ent.optBoolean("is_dir", false);
            final long size = ent.optLong("size", 0L);
            String label = isDir
                    ? ("▸ " + name + "/")
                    : (name + "  •  " + FileTransferClient.formatHumanBytes(size));
            Button rowBtn = makeKeyChip(rowCtx, p, fittsMinPx, label, v -> {
                if (isDir) {
                    requestRemoteFileList(path);
                } else {
                    startRemoteDownload(path, name);
                }
            });
            rowBtn.setGravity(Gravity.START | Gravity.CENTER_VERTICAL);
            rowBtn.setSingleLine(true);
            rowBtn.setEllipsize(android.text.TextUtils.TruncateAt.MIDDLE);
            rowBtn.setFontFeatureSettings(CaliberMotionSpec.FONT_FEATURE_TABULAR_ZERO);
            LinearLayout.LayoutParams rlp = new LinearLayout.LayoutParams(
                    LinearLayout.LayoutParams.MATCH_PARENT, fittsMinPx);
            rlp.bottomMargin = dp(4);
            rowBtn.setLayoutParams(rlp);
            filesListContainer.addView(rowBtn);
        }
        if (!preserveStatusBanner) {
            updateFilesUi("Ready • " + entries.length() + " items (tap file to download)", 0, false, false, false);
        }
    }

    private void startSafUpload(final android.net.Uri uri) {
        if (!fileTransferInFlight.compareAndSet(false, true)) {
            updateFilesUi("Transfer already in progress • wait or cancel first", 0, true, true, false);
            return;
        }
        lastFileTransferRetry = () -> startSafUpload(uri);
        fileTransferCancelled.set(false);
        updateFilesUi("Preparing encrypted upload...", 0, true, true, false);
        fileExec.execute(() -> {
            String transferId = "";
            boolean committed = false;
            try {
                byte[] e2eeKey = ChaosConfigStore.get(LiveScreenMirrorActivity.this).e2eeKeyBytesOrNull();
                if (e2eeKey == null || e2eeKey.length != 32) {
                    updateFilesUi("Upload blocked [E2EE_REQUIRED]", 0, false, false, true);
                    return;
                }
                String displayName = querySafDisplayName(uri);
                String safeName = FileTransferClient.validateUploadFilename(displayName);
                if (safeName == null) {
                    updateFilesUi("Upload blocked [PATH_FORBIDDEN]", 0, false, false, false);
                    return;
                }
                // Pass 1: streaming SHA-256 + byte count (zero full-file heap allocation)
                java.security.MessageDigest md = java.security.MessageDigest.getInstance("SHA-256");
                long totalBytes = 0L;
                try (java.io.InputStream is = getContentResolver().openInputStream(uri)) {
                    if (is == null) {
                        throw new IllegalStateException("Cannot open selected document");
                    }
                    byte[] tmp = new byte[32768];
                    int n;
                    while ((n = is.read(tmp)) >= 0) {
                        if (fileTransferCancelled.get()) {
                            updateFilesUi("Upload cancelled", 0, false, false, false);
                            return;
                        }
                        if (n == 0) {
                            continue;
                        }
                        totalBytes += n;
                        if (totalBytes > FileTransferClient.DEFAULT_MAX_FILE_SIZE_BYTES) {
                            throw new IllegalStateException(FileTransferClient.ERR_SIZE_LIMIT_EXCEEDED);
                        }
                        md.update(tmp, 0, n);
                    }
                }
                byte[] dig = md.digest();
                StringBuilder shaSb = new StringBuilder(64);
                for (byte b : dig) {
                    shaSb.append(String.format(Locale.US, "%02x", b & 0xFF));
                }
                String shaHex = shaSb.toString();
                if (fileTransferCancelled.get()) {
                    updateFilesUi("Upload cancelled", 0, false, false, false);
                    return;
                }
                JSONObject initRes = sendFileRpcSync("file.upload.init", new JSONObject()
                        .put("filename", safeName)
                        .put("size", totalBytes)
                        .put("sha256", shaHex));
                if (!initRes.optBoolean("ok", false)) {
                    String err = CaliberAsyncAction.redactErrorCode(initRes.optString("error_code", "UPLOAD_INIT_FAILED"));
                    updateFilesUi("Upload failed " + err, 0, false, false, true);
                    return;
                }
                transferId = initRes.optString("transfer_id", "");
                activeFileTransferId = transferId;
                if (fileTransferCancelled.get()) {
                    sendFileCancelBestEffort(transferId);
                    updateFilesUi("Upload cancelled", 0, false, false, false);
                    return;
                }
                int chunkSize = Math.max(1024, Math.min(FileTransferClient.MAX_CHUNK_RAW_BYTES,
                        initRes.optInt("chunk_size", FileTransferClient.MAX_CHUNK_RAW_BYTES)));
                int seq = 0;
                long sentBytes = 0L;
                // Pass 2: stream chunks directly from SAF InputStream
                if (totalBytes > 0L) {
                    byte[] chunkBuf = new byte[chunkSize];
                    try (java.io.InputStream is = getContentResolver().openInputStream(uri)) {
                        if (is == null) {
                            throw new IllegalStateException("Cannot reopen selected document");
                        }
                        while (sentBytes < totalBytes) {
                            if (fileTransferCancelled.get()) {
                                sendFileCancelBestEffort(transferId);
                                updateFilesUi("Upload cancelled", 0, false, false, false);
                                return;
                            }
                            int want = (int) Math.min((long) chunkSize, totalBytes - sentBytes);
                            int filled = 0;
                            while (filled < want) {
                                int r = is.read(chunkBuf, filled, want - filled);
                                if (r < 0) {
                                    break;
                                }
                                filled += r;
                            }
                            if (filled <= 0) {
                                throw new IllegalStateException("HASH_MISMATCH");
                            }
                            byte[] slice = (filled == chunkBuf.length)
                                    ? chunkBuf
                                    : java.util.Arrays.copyOf(chunkBuf, filled);
                            FileTransferClient.EncryptedChunk enc =
                                    FileTransferClient.encryptChunk(e2eeKey, transferId, seq, slice);
                            JSONObject cres = sendFileRpcSync("file.upload.chunk", new JSONObject()
                                    .put("transfer_id", transferId)
                                    .put("seq", seq)
                                    .put("e2ee_alg", enc.e2eeAlg)
                                    .put("e2ee_nonce_b64", enc.nonceB64)
                                    .put("e2ee_ciphertext_b64", enc.ciphertextB64)
                                    .put("chunk_sha256", enc.chunkSha256));
                            if (!cres.optBoolean("ok", false)) {
                                sendFileCancelBestEffort(transferId);
                                String err = CaliberAsyncAction.redactErrorCode(
                                        cres.optString("error_code", "UPLOAD_CHUNK_FAILED"));
                                updateFilesUi("Upload failed " + err, 0, false, false, true);
                                return;
                            }
                            sentBytes += filled;
                            seq++;
                            int pct = (int) ((sentBytes * 100L) / totalBytes);
                            updateFilesUi("Uploading • " + FileTransferClient.formatProgressLabel(sentBytes, totalBytes),
                                    pct, true, true, false);
                        }
                    }
                }
                if (fileTransferCancelled.get()) {
                    sendFileCancelBestEffort(transferId);
                    updateFilesUi("Upload cancelled", 0, false, false, false);
                    return;
                }
                JSONObject commitRes = sendFileRpcSync("file.upload.commit", new JSONObject()
                        .put("transfer_id", transferId)
                        .put("sha256", shaHex));
                committed = true;
                activeFileTransferId = "";
                if (!commitRes.optBoolean("ok", false)) {
                    String err = CaliberAsyncAction.redactErrorCode(commitRes.optString("error_code", "HASH_MISMATCH"));
                    updateFilesUi("Commit failed " + err, 0, false, false, true);
                    return;
                }
                updateFilesUi("Uploaded " + safeName + " • SHA-256 verified", 100, true, false, false);
                requestRemoteFileList(currentRemoteFileDir, true);
            } catch (Throwable t) {
                if (!committed && transferId != null && !transferId.isEmpty()) {
                    sendFileCancelBestEffort(transferId);
                }
                activeFileTransferId = "";
                if (fileTransferCancelled.get() || FileTransferClient.ERR_CANCELLED.equals(t.getMessage())) {
                    updateFilesUi("Upload cancelled", 0, false, false, false);
                } else {
                    String err = redactFileThrowable(t);
                    updateFilesUi("Upload error " + err, 0, false, false, true);
                }
            } finally {
                activeFileTransferId = "";
                fileTransferInFlight.set(false);
            }
        });
    }

    private static java.io.File pickUniqueDownloadTarget(java.io.File dropDir, String safeName) {
        java.io.File candidate = new java.io.File(dropDir, safeName);
        if (!candidate.exists()) {
            return candidate;
        }
        int dot = safeName.lastIndexOf('.');
        String stem = dot > 0 ? safeName.substring(0, dot) : safeName;
        String ext = dot > 0 ? safeName.substring(dot) : "";
        for (int i = 1; i <= 9999; i++) {
            java.io.File next = new java.io.File(dropDir, stem + "-" + i + ext);
            if (!next.exists()) {
                return next;
            }
        }
        return new java.io.File(dropDir, stem + "-" + System.currentTimeMillis() + ext);
    }

    private void startRemoteDownload(final String remotePath, final String fileName) {
        if (!fileTransferInFlight.compareAndSet(false, true)) {
            updateFilesUi("Transfer already in progress • wait or cancel first", 0, true, true, false);
            return;
        }
        lastFileTransferRetry = () -> startRemoteDownload(remotePath, fileName);
        fileTransferCancelled.set(false);
        updateFilesUi("Starting encrypted download...", 0, true, true, false);
        fileExec.execute(() -> {
            String transferId = "";
            boolean verified = false;
            java.io.File tmpFile = null;
            try {
                byte[] e2eeKey = ChaosConfigStore.get(LiveScreenMirrorActivity.this).e2eeKeyBytesOrNull();
                if (e2eeKey == null || e2eeKey.length != 32) {
                    updateFilesUi("Download blocked [E2EE_REQUIRED]", 0, false, false, true);
                    return;
                }
                String pathErr = FileTransferClient.sanitizeRemotePathOrError(remotePath);
                if (pathErr != null) {
                    updateFilesUi("Download blocked [" + pathErr + "]", 0, false, false, false);
                    return;
                }
                String safeName = FileTransferClient.validateUploadFilename(fileName);
                if (safeName == null) {
                    updateFilesUi("Download blocked [PATH_FORBIDDEN]", 0, false, false, false);
                    return;
                }
                JSONObject initRes = sendFileRpcSync("file.download.init", new JSONObject().put("path", remotePath));
                if (!initRes.optBoolean("ok", false)) {
                    String err = CaliberAsyncAction.redactErrorCode(initRes.optString("error_code", "DOWNLOAD_INIT_FAILED"));
                    updateFilesUi("Download failed " + err, 0, false, false, true);
                    return;
                }
                transferId = initRes.optString("transfer_id", "");
                activeFileTransferId = transferId;
                if (fileTransferCancelled.get()) {
                    sendFileCancelBestEffort(transferId);
                    updateFilesUi("Download cancelled", 0, false, false, false);
                    return;
                }
                long totalSize = initRes.optLong("size", -1L);
                int totalChunks = initRes.optInt("total_chunks", -1);
                String expectedSha = initRes.optString("sha256", "");
                int maxChunksBound = (int) ((FileTransferClient.DEFAULT_MAX_FILE_SIZE_BYTES / 1024L) + 1L);
                if (totalSize < 0L
                        || totalSize > FileTransferClient.DEFAULT_MAX_FILE_SIZE_BYTES
                        || totalChunks < 0
                        || totalChunks > maxChunksBound) {
                    sendFileCancelBestEffort(transferId);
                    updateFilesUi("Download failed [SIZE_LIMIT_EXCEEDED]", 0, false, false, true);
                    return;
                }

                java.io.File baseDir = getExternalFilesDir(android.os.Environment.DIRECTORY_DOWNLOADS);
                if (baseDir == null) {
                    baseDir = getFilesDir();
                }
                java.io.File dropDir = new java.io.File(baseDir, "ChaosControl");
                dropDir.mkdirs();
                tmpFile = java.io.File.createTempFile(".chaos-dl-", ".part", dropDir);
                java.security.MessageDigest md = java.security.MessageDigest.getInstance("SHA-256");
                long gotBytes = 0L;
                try (java.io.FileOutputStream fos = new java.io.FileOutputStream(tmpFile)) {
                    for (int seq = 0; seq < totalChunks; seq++) {
                        if (fileTransferCancelled.get()) {
                            sendFileCancelBestEffort(transferId);
                            tmpFile.delete();
                            updateFilesUi("Download cancelled", 0, false, false, false);
                            return;
                        }
                        JSONObject cres = sendFileRpcSync("file.download.chunk", new JSONObject()
                                .put("transfer_id", transferId)
                                .put("seq", seq));
                        if (!cres.optBoolean("ok", false)) {
                            sendFileCancelBestEffort(transferId);
                            tmpFile.delete();
                            String err = CaliberAsyncAction.redactErrorCode(
                                    cres.optString("error_code", "DOWNLOAD_CHUNK_FAILED"));
                            updateFilesUi("Download failed " + err, 0, false, false, true);
                            return;
                        }
                        byte[] plain = FileTransferClient.decryptChunk(
                                e2eeKey,
                                transferId,
                                seq,
                                cres.optString("e2ee_nonce_b64", ""),
                                cres.optString("e2ee_ciphertext_b64", ""),
                                cres.optString("chunk_sha256", ""));
                        if (plain.length > 0) {
                            if (gotBytes + plain.length > totalSize) {
                                sendFileCancelBestEffort(transferId);
                                tmpFile.delete();
                                updateFilesUi("Download failed [SIZE_LIMIT_EXCEEDED]", 0, false, false, true);
                                return;
                            }
                            fos.write(plain);
                            md.update(plain);
                            gotBytes += plain.length;
                        }
                        int pct = totalSize == 0L ? 100 : (int) ((gotBytes * 100L) / totalSize);
                        updateFilesUi("Downloading • " + FileTransferClient.formatProgressLabel(gotBytes, totalSize),
                                pct, true, true, false);
                    }
                    fos.getFD().sync();
                }
                if (fileTransferCancelled.get()) {
                    sendFileCancelBestEffort(transferId);
                    tmpFile.delete();
                    updateFilesUi("Download cancelled", 0, false, false, false);
                    return;
                }
                if (gotBytes != totalSize) {
                    sendFileCancelBestEffort(transferId);
                    tmpFile.delete();
                    updateFilesUi("Download failed [HASH_MISMATCH]", 0, false, false, true);
                    return;
                }
                byte[] dig = md.digest();
                StringBuilder hex = new StringBuilder(64);
                for (byte b : dig) {
                    hex.append(String.format(Locale.US, "%02x", b & 0xFF));
                }
                String actualSha = hex.toString();
                JSONObject vres = sendFileRpcSync("file.download.verify", new JSONObject()
                        .put("transfer_id", transferId)
                        .put("sha256", actualSha));
                verified = true;
                activeFileTransferId = "";
                boolean shaMatch = java.security.MessageDigest.isEqual(
                        actualSha.toLowerCase(Locale.ROOT).getBytes(StandardCharsets.US_ASCII),
                        expectedSha.trim().toLowerCase(Locale.ROOT).getBytes(StandardCharsets.US_ASCII));
                if (!vres.optBoolean("ok", false) || !shaMatch) {
                    tmpFile.delete();
                    updateFilesUi("Download failed [HASH_MISMATCH]", 0, false, false, true);
                    return;
                }
                java.io.File finalFile = pickUniqueDownloadTarget(dropDir, safeName);
                if (!tmpFile.renameTo(finalFile)) {
                    tmpFile.delete();
                    updateFilesUi("Download save failed [IO_ERROR]", 0, false, false, true);
                    return;
                }
                updateFilesUi("Saved " + finalFile.getName() + " • SHA-256 verified", 100, true, false, false);
            } catch (Throwable t) {
                if (!verified && transferId != null && !transferId.isEmpty()) {
                    sendFileCancelBestEffort(transferId);
                }
                activeFileTransferId = "";
                if (tmpFile != null) {
                    tmpFile.delete();
                }
                if (fileTransferCancelled.get() || FileTransferClient.ERR_CANCELLED.equals(t.getMessage())) {
                    updateFilesUi("Download cancelled", 0, false, false, false);
                } else {
                    String err = redactFileThrowable(t);
                    updateFilesUi("Download error " + err, 0, false, false, true);
                }
            } finally {
                activeFileTransferId = "";
                fileTransferInFlight.set(false);
            }
        });
    }

    private void cancelActiveFileTransfer() {
        fileTransferCancelled.set(true);
        final String tid = activeFileTransferId;
        activeFileTransferId = "";
        java.util.concurrent.CompletableFuture<JSONObject> activeFut = activeFileRpcFuture;
        if (activeFut != null) {
            activeFut.cancel(true);
        }
        PendingCertUpgrade certUpgrade = pendingFileCertUpgrade;
        if (certUpgrade != null) {
            pendingFileCertUpgrade = null;
            certUpgrade.future.cancel(true);
        }
        sendFileCancelBestEffort(tid);
        updateFilesUi("Cancelling transfer...", 0, false, false, false);
    }

    private String querySafDisplayName(android.net.Uri uri) {
        try (android.database.Cursor cursor = getContentResolver().query(uri, null, null, null, null)) {
            if (cursor != null && cursor.moveToFirst()) {
                int idx = cursor.getColumnIndex(android.provider.OpenableColumns.DISPLAY_NAME);
                if (idx >= 0) {
                    String name = cursor.getString(idx);
                    if (name != null && !name.trim().isEmpty()) {
                        return name.trim();
                    }
                }
            }
        } catch (Throwable ignored) {
        }
        String last = uri.getLastPathSegment();
        return last == null ? "upload.bin" : last;
    }

    private void updateFilesUi(
            final String status,
            final int progressPct,
            final boolean showBar,
            final boolean showCancel,
            final boolean showRetry
    ) {
        uiHandler.post(() -> {
            if (isFinishing() || isDestroyed()) {
                return;
            }
            if (filesStatusView != null) {
                filesStatusView.setText(status == null ? "" : status);
            }
            if (filesProgressBar != null) {
                filesProgressBar.setVisibility(showBar ? View.VISIBLE : View.GONE);
                filesProgressBar.setProgress(Math.max(0, Math.min(100, progressPct)));
            }
            if (filesCancelBtn != null) {
                filesCancelBtn.setVisibility(showCancel ? View.VISIBLE : View.GONE);
            }
            if (filesRetryBtn != null) {
                filesRetryBtn.setVisibility(showRetry ? View.VISIBLE : View.GONE);
            }
        });
    }

    private void showKeyboardAndSpecialKeysDialog() {
        if (isFinishing() || isDestroyed()) {
            return;
        }
        final ThemePalette p = currentPalette();
        final CaliberComponentKit.Tokens tokens = CaliberComponentKit.tokens(p.dark);
        final int fittsMinPx = dp(CaliberMotionSpec.ANDROID_FITTS_MIN_DP);
        final Context dialogCtx = createThemedDialogContext(p);

        LinearLayout content = new LinearLayout(dialogCtx);
        content.setOrientation(LinearLayout.VERTICAL);
        content.setPadding(dp(16), dp(8), dp(16), dp(8));

        final EditText input = new EditText(dialogCtx);
        input.setHint("Type text to send to " + targetNickname);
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

        // Modifier toggles strip (desktop & Android only; excluded on iOS targets)
        if (!isIosTarget()) {
            HorizontalScrollView modScroll = new HorizontalScrollView(dialogCtx);
            modScroll.setPadding(0, dp(10), 0, dp(6));
            LinearLayout modRow = new LinearLayout(dialogCtx);
            modRow.setOrientation(LinearLayout.HORIZONTAL);
            modRow.addView(makeKeyChip(dialogCtx, p, fittsMinPx, modCtrl ? "Ctrl*" : "Ctrl", v -> {
                modCtrl = !modCtrl;
                ((Button) v).setText(modCtrl ? "Ctrl*" : "Ctrl");
            }));
            modRow.addView(makeKeyChip(dialogCtx, p, fittsMinPx, modAlt ? "Alt*" : "Alt", v -> {
                modAlt = !modAlt;
                ((Button) v).setText(modAlt ? "Alt*" : "Alt");
            }));
            modRow.addView(makeKeyChip(dialogCtx, p, fittsMinPx, modSuper ? "Super*" : "Super", v -> {
                modSuper = !modSuper;
                ((Button) v).setText(modSuper ? "Super*" : "Super");
            }));
            modRow.addView(makeKeyChip(dialogCtx, p, fittsMinPx, modShift ? "Shift*" : "Shift", v -> {
                modShift = !modShift;
                ((Button) v).setText(modShift ? "Shift*" : "Shift");
            }));
            modScroll.addView(modRow);
            content.addView(modScroll);
        }

        // Special keys & navigation strip
        HorizontalScrollView specialScroll = new HorizontalScrollView(dialogCtx);
        specialScroll.setPadding(0, 0, 0, dp(6));
        LinearLayout specialRow = new LinearLayout(dialogCtx);
        specialRow.setOrientation(LinearLayout.HORIZONTAL);
        String[][] specialKeys = new String[][]{
                {"Esc", "Escape", "111"},
                {"Tab", "Tab", "61"},
                {"Enter", "Return", "66"},
                {"Bksp", "BackSpace", "67"},
                {"Del", "Delete", "112"},
                {"←", "Left", "21"},
                {"↑", "Up", "19"},
                {"↓", "Down", "20"},
                {"→", "Right", "22"},
        };
        for (String[] spec : specialKeys) {
            specialRow.addView(makeKeyChip(dialogCtx, p, fittsMinPx, spec[0], v ->
                    sendDesktopOrAndroidKey(spec[1], spec[2], modCtrl, modAlt, modShift, modSuper)));
        }
        specialScroll.addView(specialRow);
        content.addView(specialScroll);

        // Common hotkeys & F1-F12 strip (desktop-only combos omitted on iOS/Android)
        if (!isIosTarget()) {
            HorizontalScrollView comboScroll = new HorizontalScrollView(dialogCtx);
            LinearLayout comboRow = new LinearLayout(dialogCtx);
            comboRow.setOrientation(LinearLayout.HORIZONTAL);
            comboRow.addView(makeKeyChip(dialogCtx, p, fittsMinPx, "Ctrl+C", v -> sendDesktopOrAndroidKey("c", "31", true, false, false, false)));
            comboRow.addView(makeKeyChip(dialogCtx, p, fittsMinPx, "Ctrl+V", v -> sendDesktopOrAndroidKey("v", "50", true, false, false, false)));
            comboRow.addView(makeKeyChip(dialogCtx, p, fittsMinPx, "Ctrl+X", v -> sendDesktopOrAndroidKey("x", "52", true, false, false, false)));
            comboRow.addView(makeKeyChip(dialogCtx, p, fittsMinPx, "Ctrl+Z", v -> sendDesktopOrAndroidKey("z", "54", true, false, false, false)));
            comboRow.addView(makeKeyChip(dialogCtx, p, fittsMinPx, "Ctrl+A", v -> sendDesktopOrAndroidKey("a", "29", true, false, false, false)));
            if (platformFamily == MirrorTelemetryModel.PlatformFamily.DESKTOP) {
                comboRow.addView(makeKeyChip(dialogCtx, p, fittsMinPx, "Alt+Tab", v -> sendDesktopOrAndroidKey("Tab", "61", false, true, false, false)));
                comboRow.addView(makeKeyChip(dialogCtx, p, fittsMinPx, "Ctrl+Alt+Del", v -> sendDesktopOrAndroidKey("Delete", "112", true, true, false, false)));
            }
            for (int f = 1; f <= 12; f++) {
                final String fKey = "F" + f;
                final String fCode = String.valueOf(130 + f);
                comboRow.addView(makeKeyChip(dialogCtx, p, fittsMinPx, fKey, v ->
                        sendDesktopOrAndroidKey(fKey, fCode, modCtrl, modAlt, modShift, modSuper)));
            }
            comboScroll.addView(comboRow);
            content.addView(comboScroll);
        }

        final AlertDialog[] dialogRef = new AlertDialog[1];
        AlertDialog.Builder builder = createCaliberDialogBuilder("Keyboard & Special Keys", dialogRef);
        builder.setView(content);
        builder.setPositiveButton("Send Text", (d, w) -> {
            String txt = input.getText() == null ? "" : input.getText().toString();
            if (!txt.isEmpty()) {
                sendTextPayload(txt);
            }
        });
        builder.setNegativeButton("Close", null);
        showCaliberDialog(builder.create(), dialogRef);
    }

    private Button makeKeyChip(
            Context ctx,
            ThemePalette p,
            int minHeightPx,
            String label,
            View.OnClickListener listener
    ) {
        Button b = new Button(ctx);
        b.setText(label);
        b.setAllCaps(false);
        b.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11f);
        b.setTypeface(Typeface.DEFAULT_BOLD);
        b.setTextColor(p.btnSecondaryFg);
        b.setMinimumHeight(minHeightPx);
        b.setMinWidth(minHeightPx);
        b.setPadding(dp(10), dp(6), dp(10), dp(6));
        GradientDrawable bg = new GradientDrawable();
        bg.setColor(p.btnSecondaryBg);
        bg.setStroke(Math.max(1, dp(1)), p.btnSecondaryStroke);
        bg.setCornerRadius(dp(8));
        b.setBackground(bg);
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.WRAP_CONTENT, LinearLayout.LayoutParams.WRAP_CONTENT);
        lp.setMarginEnd(dp(6));
        b.setLayoutParams(lp);
        b.setOnClickListener(listener);
        CaliberPressFeedback.attach(b, this::isReducedMotionEnabled);
        return b;
    }

    private void showMoreSheetDialog() {
        if (isFinishing() || isDestroyed()) {
            return;
        }
        final List<String> actions = MirrorTelemetryModel.moreSheetActions(platformFamily);
        final String[] items = actions.toArray(new String[0]);
        final AlertDialog[] dialogRef = new AlertDialog[1];
        AlertDialog.Builder builder = createCaliberDialogBuilder("Session Controls", dialogRef);
        builder.setItems(items, (dialog, which) -> {
            if (which < 0 || which >= items.length) {
                return;
            }
            handleMoreSheetAction(items[which]);
        });
        builder.setNegativeButton("Close", null);
        showCaliberDialog(builder.create(), dialogRef);
    }

    private void handleMoreSheetAction(String action) {
        if ("Disconnect".equals(action)) {
            disconnectAndFinish();
        } else if ("Clipboard Sync".equals(action)) {
            pushLocalClipboardToRemote();
        } else if ("Right Click".equals(action)) {
            sendNormalizedInput("right_click", gestureController.cursorNormX(), gestureController.cursorNormY());
        } else if ("Middle Click".equals(action)) {
            sendNormalizedInput("middle_click", gestureController.cursorNormX(), gestureController.cursorNormY());
        } else if ("Send Ctrl+Alt+Del".equals(action)) {
            sendDesktopOrAndroidKey("Delete", "112", true, true, false, false);
        } else if ("Send Alt+Tab".equals(action)) {
            sendDesktopOrAndroidKey("Tab", "61", false, true, false, false);
        } else if ("Display: Main / Background".equals(action)) {
            androidUseBackgroundDisplay = !androidUseBackgroundDisplay;
            sendStreamStart();
        } else if ("Wake / Power".equals(action) || "Lock Screen (Super+L)".equals(action)) {
            if (isAndroidTarget()) {
                sendAndroidGlobalKey("power", "26");
            } else {
                sendDesktopOrAndroidKey("l", "40", false, false, false, true);
            }
        } else if ("Volume Up".equals(action)) {
            sendAndroidGlobalKey("key", "24");
        } else if ("Volume Down".equals(action)) {
            sendAndroidGlobalKey("key", "25");
        } else if ("Notifications".equals(action)) {
            sendAndroidGlobalKey("notifications", "83");
        } else if ("Screenshot".equals(action) || "Screenshot / Re-keyframe".equals(action)) {
            if (isAndroidTarget()) {
                sendAndroidGlobalKey("screenshot", "120");
            } else {
                sendStreamStart();
            }
        } else if ("Quality & FPS Profile".equals(action)) {
            showQualityProfileDialog();
        } else if ("Trackpad & Cursor Settings".equals(action)) {
            showTrackpadSettingsDialog();
        } else if ("Session Telemetry".equals(action)) {
            showSessionTelemetryDialog();
        }
    }

    private void showQualityProfileDialog() {
        final String[] labels = new String[]{
                "High (30 fps • Q75)",
                "Balanced (30 fps • Q60)",
                "Data Saver (30 fps • Q45)",
                "Ultra Smooth (60 fps • Q70)"
        };
        final int[] fpsVals = new int[]{30, 30, 30, 60};
        final int[] qVals = new int[]{75, 60, 45, 70};
        final AlertDialog[] dialogRef = new AlertDialog[1];
        AlertDialog.Builder b = createCaliberDialogBuilder("Quality & FPS Profile", dialogRef);
        b.setItems(labels, (d, i) -> {
            requestedFpsProfile = fpsVals[i];
            requestedQuality = qVals[i];
            sendStreamStart();
        });
        b.setNegativeButton("Cancel", null);
        showCaliberDialog(b.create(), dialogRef);
    }

    private void showTrackpadSettingsDialog() {
        final String[] labels = new String[]{
                "Sensitivity: " + String.format(Locale.US, "%.2fx", gestureController.trackpadSensitivity()) + " (Cycle)",
                "Natural Scroll: " + (gestureController.isNaturalScroll() ? "ON" : "OFF") + " (Toggle)",
                "Remote Cursor Reticle: " + (gestureController.isShowRemoteCursor() ? "ON" : "OFF") + " (Toggle)",
                "Reset Viewport Zoom (100%)"
        };
        final AlertDialog[] dialogRef = new AlertDialog[1];
        AlertDialog.Builder b = createCaliberDialogBuilder("Trackpad & Cursor Settings", dialogRef);
        b.setItems(labels, (d, i) -> {
            if (i == 0) {
                float cur = gestureController.trackpadSensitivity();
                float next = cur < 1.1f ? 1.35f : (cur < 1.7f ? 2.0f : 0.9f);
                gestureController.setTrackpadSensitivity(next);
            } else if (i == 1) {
                gestureController.setNaturalScroll(!gestureController.isNaturalScroll());
            } else if (i == 2) {
                gestureController.setShowRemoteCursor(!gestureController.isShowRemoteCursor());
                refreshCursorOverlay();
            } else if (i == 3) {
                resetViewportZoomAndPan();
            }
        });
        b.setNegativeButton("Close", null);
        showCaliberDialog(b.create(), dialogRef);
    }

    private void showSessionTelemetryDialog() {
        long nowMs = SystemClock.elapsedRealtime();
        String msg = "Target: " + targetNickname + " (" + targetPlatform + ")\n"
                + "Status: " + MirrorTelemetryModel.humanStatusSummary(
                        telemetryModel.statusState(), targetNickname, gestureController.isTrackpadMode()) + "\n"
                + "Measured FPS: " + telemetryModel.measuredFps(nowMs) + " fps\n"
                + "Echo RTT: " + telemetryModel.formatRttLabel() + "\n"
                + "Transport: " + transportLabel + "\n"
                + "Viewport Zoom: " + MirrorViewportMath.formatZoomPercent(zoomScale) + "\n"
                + "Input Mode: " + (gestureController.isTrackpadMode() ? "Trackpad" : "Direct Touch");
        final AlertDialog[] dialogRef = new AlertDialog[1];
        AlertDialog.Builder b = createCaliberDialogBuilder("Session Telemetry", dialogRef);
        b.setMessage(msg);
        b.setPositiveButton("OK", null);
        showCaliberDialog(b.create(), dialogRef);
    }

    private void pushLocalClipboardToRemote() {
        try {
            ClipboardManager cm = (ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
            if (cm != null && cm.hasPrimaryClip()) {
                ClipData clip = cm.getPrimaryClip();
                if (clip != null && clip.getItemCount() > 0 && clip.getItemAt(0) != null) {
                    CharSequence text = clip.getItemAt(0).coerceToText(this);
                    if (text != null && text.length() > 0) {
                        sendTextPayload(text.toString());
                    }
                }
            }
        } catch (Throwable t) {
            logStreamAudit(
                    AuditLogBuffer.Category.ERRORS,
                    AuditLogBuffer.Level.WARN,
                    "Clipboard sync unavailable: " + AuditLogBuffer.formatRedactedThrowable(t));
        }
    }

    private Context createThemedDialogContext(ThemePalette p) {
        int themeRes = p.dark
                ? android.R.style.Theme_DeviceDefault_Dialog_Alert
                : android.R.style.Theme_DeviceDefault_Light_Dialog_Alert;
        return new ContextThemeWrapper(this, themeRes);
    }

    private void dismissOpenDialogs() {
        for (AlertDialog d : new ArrayList<>(openDialogs)) {
            try {
                if (d != null && d.isShowing()) {
                    d.dismiss();
                }
            } catch (Throwable ignored) {
            }
        }
        openDialogs.clear();
    }

    private AlertDialog.Builder createCaliberDialogBuilder(String title, final AlertDialog[] dialogRef) {
        ThemePalette p = currentPalette();
        CaliberComponentKit.Tokens tokens = CaliberComponentKit.tokens(p.dark);
        Context ctx = createThemedDialogContext(p);
        int themeRes = p.dark
                ? android.R.style.Theme_DeviceDefault_Dialog_Alert
                : android.R.style.Theme_DeviceDefault_Light_Dialog_Alert;
        int fittsMinPx = dp(CaliberMotionSpec.ANDROID_FITTS_MIN_DP);

        LinearLayout header = new LinearLayout(ctx);
        header.setOrientation(LinearLayout.HORIZONTAL);
        header.setGravity(Gravity.CENTER_VERTICAL);
        header.setPaddingRelative(dp(20), dp(14), dp(12), dp(8));

        TextView titleTv = new TextView(ctx);
        titleTv.setText(title == null ? "" : title);
        titleTv.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14f);
        titleTv.setTypeface(Typeface.DEFAULT_BOLD);
        titleTv.setIncludeFontPadding(false);
        titleTv.setPaddingRelative(0, 0, dp(8), 0);
        titleTv.setTextColor(tokens.textPrimary);
        titleTv.setLayoutParams(new LinearLayout.LayoutParams(
                0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f));
        header.addView(titleTv);

        Button closeBtn = new Button(ctx);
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
            AlertDialog cur = dialogRef != null && dialogRef.length > 0 ? dialogRef[0] : null;
            if (cur != null && cur.isShowing()) {
                cur.dismiss();
            }
        });
        header.addView(closeBtn);

        return new AlertDialog.Builder(ctx, themeRes).setCustomTitle(header);
    }

    private void showCaliberDialog(AlertDialog dialog, final AlertDialog[] dialogRef) {
        if (dialog == null || isFinishing() || isDestroyed()) {
            return;
        }
        if (dialogRef != null && dialogRef.length > 0) {
            dialogRef[0] = dialog;
        }
        openDialogs.add(dialog);
        dialog.setOnDismissListener(d -> openDialogs.remove(dialog));
        ThemePalette p = currentPalette();
        CaliberComponentKit.Tokens tokens = CaliberComponentKit.tokens(p.dark);
        if (dialog.getWindow() != null) {
            GradientDrawable winBg = new GradientDrawable();
            winBg.setColor(tokens.bgL1Card);
            winBg.setStroke(Math.max(1, dp(1)), p.border);
            winBg.setCornerRadius(dp(16));
            dialog.getWindow().setBackgroundDrawable(winBg);
        }
        dialog.show();
    }

    // ── Viewport Math & Touch Handling ────────────────────────────────────────────────────────────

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
        if (zoomPercentBadge != null) {
            boolean zoomed = zoomScale > MIN_ZOOM_SCALE + 0.001f;
            zoomPercentBadge.setText(MirrorViewportMath.formatZoomPercent(zoomScale));
            zoomPercentBadge.setClickable(zoomed);
            zoomPercentBadge.setFocusable(zoomed);
            zoomPercentBadge.setContentDescription(zoomed
                    ? "Reset viewport zoom to 100%"
                    : "Viewport zoom percentage");
            updateZoomBadgeTouchDelegate();
        }
        refreshCursorOverlay();
    }

    private void updateZoomBadgeTouchDelegate() {
        if (topBar == null || zoomPercentBadge == null) {
            return;
        }
        boolean zoomed = zoomScale > MIN_ZOOM_SCALE + 0.001f;
        if (!zoomed) {
            topBar.setTouchDelegate(null);
            return;
        }
        android.graphics.Rect hit = new android.graphics.Rect();
        zoomPercentBadge.getHitRect(hit);
        if (hit.isEmpty()) {
            return;
        }
        int fittsMinPx = dp(48);
        int padW = Math.max(0, (fittsMinPx - hit.width() + 1) / 2);
        int padH = Math.max(0, (fittsMinPx - hit.height() + 1) / 2);
        hit.inset(-padW, -padH);
        hit.top = Math.max(0, hit.top);
        int barHeight = topBar.getHeight();
        if (barHeight > 0) {
            hit.bottom = Math.min(barHeight, hit.bottom);
        }
        if (disconnectBtn != null && disconnectBtn.getLeft() > hit.left) {
            hit.right = Math.min(hit.right, disconnectBtn.getLeft());
        }
        topBar.setTouchDelegate(new android.view.TouchDelegate(hit, zoomPercentBadge));
    }

    private void resetViewportZoomAndPan() {
        zoomScale = MIN_ZOOM_SCALE;
        panX = 0f;
        panY = 0f;
        applyViewportTransform();
    }

    private void refreshCursorOverlay() {
        if (cursorOverlayView == null || frameView == null) {
            return;
        }
        boolean visible = gestureController.isTrackpadMode() && gestureController.isShowRemoteCursor();
        RectF rect = computeRenderedImageRect();
        if (!visible || rect == null || rect.width() <= 0f || rect.height() <= 0f) {
            cursorOverlayView.setCursorVisible(false);
            return;
        }
        float frameX = rect.left + (float) (gestureController.cursorNormX() * rect.width());
        float frameY = rect.top + (float) (gestureController.cursorNormY() * rect.height());
        float pivotX = frameView.getWidth() * 0.5f;
        float pivotY = frameView.getHeight() * 0.5f;
        float cx = (frameX - pivotX) * zoomScale + pivotX + panX;
        float cy = (frameY - pivotY) * zoomScale + pivotY + panY;
        cursorOverlayView.updateCursor(cx, cy, true);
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
        if (event == null || v.getWidth() <= 0 || v.getHeight() <= 0 || staleErrorBlockingInput) {
            return false;
        }
        final int action = event.getActionMasked();
        final int pointerCount = event.getPointerCount();
        final long nowMs = SystemClock.elapsedRealtime();
        final float dmScale = getResources().getDisplayMetrics().density;
        final float slopPx = DRAG_SLOP_DP * dmScale;
        final float doubleTapSlopPx = DOUBLE_TAP_SLOP_DP * dmScale;

        if (action == MotionEvent.ACTION_POINTER_DOWN && pointerCount >= 2) {
            multiTouchGestureActive = true;
            movedPastSlop = true;
            uiHandler.removeCallbacks(longPressRunnable);
            uiHandler.removeCallbacks(pendingSingleTapRunnable);
            updateTwoFingerCentroid(event, -1);
            float spanPx = pointerCount >= 2
                    ? (float) Math.hypot(event.getX(1) - event.getX(0), event.getY(1) - event.getY(0))
                    : 0f;
            gestureController.onPointerDown(pointerCount, lastTwoFingerX, lastTwoFingerY, spanPx, nowMs);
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
            float dxMid = midX - lastTwoFingerX;
            float dyMid = midY - lastTwoFingerY;
            float curSpanPx = (float) Math.hypot(event.getX(1) - event.getX(0), event.getY(1) - event.getY(0));
            if (!multiTouchGestureActive) {
                multiTouchGestureActive = true;
            } else if (zoomScale > 1.05f) {
                panX += dxMid;
                panY += dyMid;
            } else if (!scalingActive
                    && !scalingOccurredInGesture
                    && pointerCount == 2
                    && gestureController.isParallelTwoFingerScroll(curSpanPx, slopPx)) {
                MirrorGestureController.GestureEvent scrollEv =
                        gestureController.onTwoFingerScrollMove(midX, midY, dxMid, dyMid, slopPx);
                dispatchGestureEvent(scrollEv);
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
            uiHandler.removeCallbacks(pendingSingleTapRunnable);
            gestureController.resetTransientGestureState();
            if (multiTouchGestureActive || scalingActive) {
                multiTouchGestureActive = false;
                scalingActive = false;
                scalingOccurredInGesture = false;
                applyViewportTransform();
            }
            return true;
        }
        if (action == MotionEvent.ACTION_UP) {
            uiHandler.removeCallbacks(longPressRunnable);
            if (multiTouchGestureActive || scalingActive) {
                MirrorGestureController.GestureEvent multiEv =
                        gestureController.onMultiTouchUp(nowMs, scalingOccurredInGesture);
                multiTouchGestureActive = false;
                scalingActive = false;
                scalingOccurredInGesture = false;
                applyViewportTransform();
                dispatchGestureEvent(multiEv);
                return true;
            }
            if (longPressFired) {
                return true;
            }
            double[] startNorm = mapPointToNormalized(downX, downY);
            double[] endNorm = mapTouchToNormalized(event);
            double sx = startNorm != null ? startNorm[0] : gestureController.cursorNormX();
            double sy = startNorm != null ? startNorm[1] : gestureController.cursorNormY();
            double ex = endNorm != null ? endNorm[0] : gestureController.cursorNormX();
            double ey = endNorm != null ? endNorm[1] : gestureController.cursorNormY();

            MirrorGestureController.GestureEvent ev = gestureController.onSingleFingerUp(
                    event.getX(), event.getY(), nowMs, movedPastSlop, doubleTapSlopPx, sx, sy, ex, ey);
            if (!gestureController.isTrackpadMode()
                    && (ev.type == MirrorGestureController.ActionType.TAP
                            || ev.type == MirrorGestureController.ActionType.DOUBLE_CLICK
                            || (ev.type == MirrorGestureController.ActionType.NONE && gestureController.hasPendingTap()))
                    && cursorOverlayView != null) {
                cursorOverlayView.triggerTapRipple(event.getX(), event.getY(), isReducedMotionEnabled());
            }
            refreshCursorOverlay();
            if (ev.type == MirrorGestureController.ActionType.NONE && gestureController.hasPendingTap()) {
                uiHandler.removeCallbacks(pendingSingleTapRunnable);
                uiHandler.postDelayed(pendingSingleTapRunnable, MirrorGestureController.DOUBLE_TAP_WINDOW_MS);
            } else {
                uiHandler.removeCallbacks(pendingSingleTapRunnable);
                dispatchGestureEvent(ev);
            }
            return true;
        }
        if (multiTouchGestureActive || scalingActive || pointerCount > 1) {
            uiHandler.removeCallbacks(longPressRunnable);
            uiHandler.removeCallbacks(pendingSingleTapRunnable);
            movedPastSlop = true;
            return true;
        }

        if (action == MotionEvent.ACTION_DOWN) {
            uiHandler.removeCallbacks(pendingSingleTapRunnable);
            multiTouchGestureActive = false;
            scalingOccurredInGesture = false;
            downX = event.getX();
            downY = event.getY();
            lastMoveX = downX;
            lastMoveY = downY;
            movedPastSlop = false;
            longPressFired = false;
            gestureController.onPrimaryDown(downX, downY, nowMs, doubleTapSlopPx);
            if (gestureController.hasPendingTap()) {
                // Displaced rapid tap on a different target: flush previous pending click immediately.
                MirrorGestureController.GestureEvent prevTap = gestureController.flushPendingTapNow();
                dispatchGestureEvent(prevTap);
            }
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
            if (gestureController.isTrackpadMode()) {
                float stepDx = event.getX() - lastMoveX;
                float stepDy = event.getY() - lastMoveY;
                MirrorGestureController.GestureEvent moveEv = gestureController.onTrackpadMove(
                        stepDx, stepDy, v.getWidth(), v.getHeight(), nowMs, movedPastSlop);
                refreshCursorOverlay();
                dispatchGestureEvent(moveEv);
            }
            lastMoveX = event.getX();
            lastMoveY = event.getY();
            return true;
        }
        return true;
    }

    private void dispatchGestureEvent(MirrorGestureController.GestureEvent ev) {
        if (ev == null || ev.type == MirrorGestureController.ActionType.NONE) {
            return;
        }
        switch (ev.type) {
            case TAP:
                sendNormalizedInput("tap", ev.normX, ev.normY);
                break;
            case DOUBLE_CLICK:
                sendNormalizedInput("double_click", ev.normX, ev.normY);
                break;
            case RIGHT_CLICK:
                sendNormalizedInput("right_click", ev.normX, ev.normY);
                break;
            case MIDDLE_CLICK:
                sendNormalizedInput("middle_click", ev.normX, ev.normY);
                break;
            case LONG_PRESS:
                sendNormalizedInput("long_press", ev.normX, ev.normY);
                break;
            case MOVE:
                sendNormalizedInput("move", ev.normX, ev.normY);
                break;
            case DRAG:
                sendDragInput(ev.normX, ev.normY, ev.endNormX, ev.endNormY);
                break;
            case SCROLL:
                sendScroll(ev.deltaX, ev.deltaY);
                break;
            default:
                break;
        }
    }

    // ── Single Source of Error Truth & Retry State Machine ────────────────────────────────────────

    private void applyErrorSurface(String overlayTitle, String overlayDetail, String toastText) {
        boolean hasFrame = lastRenderedBitmap != null && !lastRenderedBitmap.isRecycled();
        MirrorTelemetryModel.ErrorPresentation pres =
                MirrorTelemetryModel.resolveErrorPresentation(telemetryModel.statusState(), hasFrame);
        staleErrorBlockingInput = pres.dimCanvasAndBlockTouch;
        if (frameView != null) {
            frameView.setAlpha(pres.dimCanvasAndBlockTouch && hasFrame
                    ? MirrorTelemetryModel.STALE_CANVAS_ALPHA
                    : 1.0f);
        }
        if (pres.surface == MirrorTelemetryModel.ErrorSurface.CENTER_OVERLAY) {
            hideMirrorToastBanner();
            showCanvasOverlay(overlayTitle, overlayDetail, pres.showOverlayRetry);
        } else if (pres.surface == MirrorTelemetryModel.ErrorSurface.STALE_FRAME_TOAST) {
            hideCanvasOverlay();
            boolean showRetry = telemetryModel.statusState() != MirrorTelemetryModel.StatusState.CONNECTING;
            String bannerText = (toastText == null || toastText.isEmpty())
                    ? (showRetry ? overlayTitle : "Reconnecting...")
                    : toastText;
            showMirrorToastBanner(bannerText, showRetry);
        } else {
            hideCanvasOverlay();
            hideMirrorToastBanner();
        }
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
            applyRetryOpticalSwap(begin.displayLabel, begin.motionDurationMs);
        }
        e2eeErrorActive = false;
        pendingStreamStart = true;
        telemetryModel.resetForReconnect();
        uiHandler.removeCallbacks(streamStartTimeoutRunnable);
        uiHandler.removeCallbacks(delayedRetryConnectRunnable);
        if (!ChaosRelayService.isRelayConnected()) {
            try {
                startService(new Intent(this, ChaosRelayService.class)
                        .setAction(ChaosRelayService.ACTION_RETRY_NOW));
            } catch (Throwable ignored) {
            }
            applyErrorSurface(
                    "Reconnecting relay...",
                    "Waiting for relay reconnection to reach " + targetNickname + ".",
                    "Reconnecting relay...");
            updateTelemetryUi();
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
        if (retryBtn != null) {
            retryBtn.setText(okTr.displayLabel);
        }
        pendingRetryResetRunnable = () -> {
            if (isFinishing() || isDestroyed()) {
                return;
            }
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
    }

    private void applyRetryOpticalSwap(String label, int durationMs) {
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
        retryBtn.animate().alpha(1f).setDuration(durationMs).start();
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
        showMirrorToastBanner(text, true);
    }

    private void showMirrorToastBanner(String text, boolean showRetryButton) {
        if (mirrorToastBanner == null || mirrorToastTextView == null) {
            return;
        }
        mirrorToastTextView.setText(text == null ? "" : text);
        if (mirrorToastRetryBtn != null) {
            mirrorToastRetryBtn.setVisibility(showRetryButton ? View.VISIBLE : View.GONE);
        }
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
        boolean reconnecting = telemetryModel.statusState() == MirrorTelemetryModel.StatusState.CONNECTING;
        GradientDrawable bg = new GradientDrawable();
        bg.setColor(reconnecting ? p.pillWarnBg : p.pillErrBg);
        bg.setCornerRadius(dp(CaliberMotionSpec.concentricOuterRadiusDp(4, 6)));
        bg.setStroke(Math.max(1, dp(1)), p.border);
        mirrorToastBanner.setBackground(bg);
        if (mirrorToastTextView != null) {
            mirrorToastTextView.setTextColor(reconnecting ? p.pillWarnFg : p.pillErrFg);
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

    // ── Stream Protocol I/O ───────────────────────────────────────────────────────────────────────

    private void ensureCertAndStartStream() {
        uiHandler.removeCallbacks(certProvisionTimeoutRunnable);
        final String canonicalTargetHost = canonicalTargetHost();
        if (!ChaosRelayService.isRelayConnected()) {
            activeStreamCertReqId = "";
            telemetryModel.setStatusState(MirrorTelemetryModel.StatusState.OFFLINE);
            logStreamAudit(
                    AuditLogBuffer.Category.NETWORK,
                    AuditLogBuffer.Level.WARN,
                    "Stream start blocked [RelayOffline] for " + targetNickname + ".");
            settleRetryError("RelayOffline");
            applyErrorSurface(
                    "Relay offline",
                    "Waiting for ChaosControl relay connection to reach " + targetNickname + ".",
                    "Relay offline • Tap Retry");
            updateTelemetryUi();
            return;
        }
        if (!ChaosRelayService.hasValidPeerStreamCert(this, canonicalTargetHost)) {
            String certReqId = ChaosRelayService.nextStreamCertRequestId();
            activeStreamCertReqId = certReqId;
            telemetryModel.setStatusState(MirrorTelemetryModel.StatusState.CONNECTING);
            applyErrorSurface(
                    "Provisioning stream certificate...",
                    "Requesting owner-signed stream capability for " + targetNickname + ".",
                    "Reconnecting...");
            updateTelemetryUi();
            boolean sent = ChaosRelayService.requestPeerStreamCertIfNeededWithId(this, canonicalTargetHost, certReqId);
            if (!sent) {
                if (certReqId.equals(activeStreamCertReqId)) {
                    activeStreamCertReqId = "";
                }
                telemetryModel.setStatusState(MirrorTelemetryModel.StatusState.ERROR);
                logStreamAudit(
                        AuditLogBuffer.Category.RPC,
                        AuditLogBuffer.Level.ERROR,
                        "Stream certificate unavailable [StreamCertUnavailable] for " + targetNickname + ".");
                settleRetryError("StreamCertUnavailable");
                applyErrorSurface(
                        "Stream certificate unavailable",
                        "Unable to send stream certificate request. Tap Retry to try again.",
                        "Stream certificate unavailable • Tap Retry");
                updateTelemetryUi();
                return;
            }
            uiHandler.postDelayed(certProvisionTimeoutRunnable, CERT_PROVISION_TIMEOUT_MS);
            return;
        }
        activeStreamCertReqId = "";
        telemetryModel.setStatusState(MirrorTelemetryModel.StatusState.CONNECTING);
        applyErrorSurface(
                "Connecting to " + targetNickname + "...",
                "Starting E2EE live screen stream.",
                "Reconnecting...");
        updateTelemetryUi();
        sendStreamStart();
    }

    private void clearE2eeKexState() {
        synchronized (kexStateLock) {
            kexGeneration.incrementAndGet();
            kexFailed = false;
            if (pendingKexOffer != null) {
                pendingKexOffer.destroy();
                pendingKexOffer = null;
            }
            if (activeE2eeSession != null) {
                activeE2eeSession.destroy();
                activeE2eeSession = null;
            }
        }
    }

    private void sendStreamStart() {
        streamingActive = true;
        pendingStreamStart = false;
        clearE2eeKexState();
        final String canonicalTargetHost = canonicalTargetHost();
        try {
            String viewerId = ChaosRelayService.activeRelayDeviceIdOrNick(this);
            JSONObject body = new JSONObject()
                    .put("src_device_id", viewerId)
                    .put("viewer_device_id", viewerId)
                    .put("requested_fps", requestedFpsProfile)
                    .put("quality", requestedQuality)
                    .put("request_control", true)
                    .put("viewer_visible", true)
                    .put("display_id", "display-" + activeDisplayIndex);
            if (isAndroidTarget()) {
                // #402: Default Android targets to main Display 0 (never silently spawn blank VirtualDisplay).
                body.put("screen", androidUseBackgroundDisplay ? "background" : "main");
            }
            java.security.KeyPair viewerKp = ChaosRelayService.getOrCreateDeviceStreamKeyPair();
            StreamE2eeKeyExchange.PendingOffer offer = StreamE2eeKeyExchange.createOffer(
                    viewerKp, canonicalTargetHost, null);
            synchronized (kexStateLock) {
                kexGeneration.incrementAndGet();
                if (pendingKexOffer != null) {
                    pendingKexOffer.destroy();
                }
                pendingKexOffer = offer;
            }
            body.put("e2ee_kex", offer.offerJson());
            JSONObject msg = ChaosRelayService.buildAuthenticatedStreamPayload(
                    this, "stream.start", canonicalTargetHost, generationEpoch, body);
            pendingEchoSentElapsedMs = SystemClock.elapsedRealtime();
            boolean sent = ChaosRelayService.sendStreamMessageAsync(msg);
            if (!sent) {
                clearE2eeKexState();
                streamingActive = false;
                pendingEchoSentElapsedMs = -1L;
                logStreamAudit(
                        AuditLogBuffer.Category.NETWORK,
                        AuditLogBuffer.Level.WARN,
                        "stream.start failed [RelayOffline] for " + targetNickname + ".");
                uiHandler.post(() -> {
                    if (!isFinishing() && !isDestroyed()) {
                        telemetryModel.setStatusState(MirrorTelemetryModel.StatusState.OFFLINE);
                        settleRetryError("RelayOffline");
                        applyErrorSurface(
                                "Relay offline",
                                "Cannot start mirror while disconnected. Tap Retry.",
                                "Relay offline • Tap Retry");
                        updateTelemetryUi();
                    }
                });
            } else {
                logStreamAudit(
                        AuditLogBuffer.Category.RPC,
                        AuditLogBuffer.Level.INFO,
                        "stream.start initiated -> " + targetNickname
                                + " (target=" + canonicalTargetHost + ", display-" + activeDisplayIndex + ").");
                uiHandler.removeCallbacks(streamStartTimeoutRunnable);
                uiHandler.postDelayed(streamStartTimeoutRunnable, STREAM_START_TIMEOUT_MS);
            }
        } catch (Throwable t) {
            clearE2eeKexState();
            streamingActive = false;
            pendingEchoSentElapsedMs = -1L;
            Log.w(LOG_TAG, "Failed sending authenticated stream.start: " + t.getClass().getSimpleName());
            logStreamAudit(
                    AuditLogBuffer.Category.ERRORS,
                    AuditLogBuffer.Level.ERROR,
                    "stream.start error (" + targetNickname + "): " + AuditLogBuffer.formatRedactedThrowable(t));
            uiHandler.post(() -> {
                if (!isFinishing() && !isDestroyed()) {
                    telemetryModel.setStatusState(MirrorTelemetryModel.StatusState.ERROR);
                    settleRetryError(t.getClass().getSimpleName());
                    applyErrorSurface(
                            "Stream start error",
                            "Failed starting E2EE stream (" + t.getClass().getSimpleName() + "). Tap Retry.",
                            "Stream start error • Tap Retry");
                    updateTelemetryUi();
                }
            });
        }
    }

    private void sendStreamStop(boolean releaseTakeover) {
        streamingActive = false;
        clearE2eeKexState();
        final String canonicalTargetHost = canonicalTargetHost();
        try {
            String viewerId = ChaosRelayService.activeRelayDeviceIdOrNick(this);
            JSONObject body = new JSONObject()
                    .put("src_device_id", viewerId)
                    .put("viewer_device_id", viewerId)
                    .put("takeover", releaseTakeover)
                    .put("display_id", "display-" + activeDisplayIndex);
            if (isAndroidTarget()) {
                body.put("screen", androidUseBackgroundDisplay ? "background" : "main");
            }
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
            if ("right_click".equals(action)) {
                body.put("button", "right");
            } else if ("middle_click".equals(action)) {
                body.put("button", "middle");
            }
            if (isAndroidTarget()) {
                body.put("screen", androidUseBackgroundDisplay ? "background" : "main");
            }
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
                    .put("end_norm_x", x2)
                    .put("end_norm_y", y2)
                    .put("norm_x2", x2)
                    .put("norm_y2", y2)
                    .put("duration_ms", 260)
                    .put("display_id", "display-" + activeDisplayIndex);
            if (isAndroidTarget()) {
                body.put("screen", androidUseBackgroundDisplay ? "background" : "main");
            }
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
                    .put("norm_x", gestureController.cursorNormX())
                    .put("norm_y", gestureController.cursorNormY())
                    .put("delta_x", deltaX)
                    .put("delta_y", deltaY)
                    .put("display_id", "display-" + activeDisplayIndex);
            if (isAndroidTarget()) {
                body.put("screen", androidUseBackgroundDisplay ? "background" : "main");
            }
            sendRichInput(body);
        } catch (Throwable t) {
            Log.w(LOG_TAG, "Failed sending scroll input: " + t.getClass().getSimpleName());
            logStreamAudit(
                    AuditLogBuffer.Category.ERRORS,
                    AuditLogBuffer.Level.ERROR,
                    "stream.input scroll error (" + targetNickname + "): " + AuditLogBuffer.formatRedactedThrowable(t));
        }
    }

    private void sendAndroidGlobalKey(String action, String keycode) {
        try {
            String senderId = ChaosRelayService.activeRelayDeviceIdOrNick(this);
            JSONObject body = new JSONObject()
                    .put("src_device_id", senderId)
                    .put("sender_device_id", senderId)
                    .put("action", action)
                    .put("keycode", keycode)
                    .put("display_id", "display-" + activeDisplayIndex)
                    .put("screen", androidUseBackgroundDisplay ? "background" : "main");
            sendRichInput(body);
        } catch (Throwable t) {
            Log.w(LOG_TAG, "Failed sending Android key input: " + t.getClass().getSimpleName());
        }
    }

    private void sendDesktopOrAndroidKey(
            String desktopKey,
            String androidKeycode,
            boolean ctrl,
            boolean alt,
            boolean shift,
            boolean superMod
    ) {
        try {
            String senderId = ChaosRelayService.activeRelayDeviceIdOrNick(this);
            JSONArray mods = new JSONArray();
            if (ctrl) mods.put("ctrl");
            if (alt) mods.put("alt");
            if (shift) mods.put("shift");
            if (superMod) mods.put("super");
            JSONObject body = new JSONObject()
                    .put("src_device_id", senderId)
                    .put("sender_device_id", senderId)
                    .put("action", mods.length() > 0 ? "hotkey" : "key")
                    .put("key", desktopKey)
                    .put("keycode", androidKeycode)
                    .put("modifiers", mods)
                    .put("ctrl", ctrl)
                    .put("alt", alt)
                    .put("shift", shift)
                    .put("super", superMod)
                    .put("display_id", "display-" + activeDisplayIndex);
            if (isAndroidTarget()) {
                body.put("screen", androidUseBackgroundDisplay ? "background" : "main");
            }
            sendRichInput(body);
        } catch (Throwable t) {
            Log.w(LOG_TAG, "Failed sending key input: " + t.getClass().getSimpleName());
        }
    }

    private void sendTextPayload(String txt) {
        try {
            String senderId = ChaosRelayService.activeRelayDeviceIdOrNick(this);
            JSONObject body = new JSONObject()
                    .put("src_device_id", senderId)
                    .put("sender_device_id", senderId)
                    .put("action", "text")
                    .put("text", txt)
                    .put("display_id", "display-" + activeDisplayIndex);
            if (isAndroidTarget()) {
                body.put("screen", androidUseBackgroundDisplay ? "background" : "main");
            }
            sendRichInput(body);
        } catch (Throwable t) {
            Log.w(LOG_TAG, "Failed sending text input: " + t.getClass().getSimpleName());
            logStreamAudit(
                    AuditLogBuffer.Category.ERRORS,
                    AuditLogBuffer.Level.ERROR,
                    "stream.input text error (" + targetNickname + "): " + AuditLogBuffer.formatRedactedThrowable(t));
        }
    }

    private void sendRichInput(JSONObject body) {
        final String canonicalTargetHost = canonicalTargetHost();
        try {
            JSONObject msg = ChaosRelayService.buildAuthenticatedStreamPayload(
                    this, "stream.input", canonicalTargetHost, generationEpoch, body);
            if (pendingEchoSentElapsedMs < 0L) {
                pendingEchoSentElapsedMs = SystemClock.elapsedRealtime();
            }
            ChaosRelayService.sendStreamMessageAsync(msg);
        } catch (Throwable t) {
            Log.w(LOG_TAG, "Failed sending authenticated stream.input: " + t.getClass().getSimpleName());
            logStreamAudit(
                    AuditLogBuffer.Category.ERRORS,
                    AuditLogBuffer.Level.ERROR,
                    "stream.input error (" + targetNickname + "): " + AuditLogBuffer.formatRedactedThrowable(t));
        }
    }

    // ── Incoming Stream Messages ──────────────────────────────────────────────────────────────────

    @Override
    public void onStreamMessage(JSONObject msg) {
        if (msg == null) {
            return;
        }
        final String msgType = msg.optString("type", "");
        if ("file.response".equals(msgType)) {
            JSONObject filePayload = msg.optJSONObject("payload");
            final String reqId = msg.optString("request_id", "");
            final String outerSrc = msg.optString("src_device_id", "");
            final String outerHost = msg.optString("host_device_id", "");
            final String payloadHost = filePayload != null ? filePayload.optString("host_device_id", "") : "";
            final String fileMsgHost = OwnerPolicy.resolveAuthoritativeStreamHost(
                    outerSrc, outerHost, payloadHost);
            final boolean hasExplicitOkFalse = filePayload != null
                    && filePayload.has("ok")
                    && !filePayload.optBoolean("ok", true);
            final boolean isRelayOriginatedError = OwnerPolicy.isRelayOriginatedFileError(
                    outerSrc,
                    outerHost,
                    payloadHost,
                    hasExplicitOkFalse,
                    reqId,
                    !reqId.isEmpty() && pendingFileResponses.containsKey(reqId));
            if (!isRelayOriginatedError
                    && !OwnerPolicy.isMatchingStreamHost(fileMsgHost, targetDeviceId, targetNickname)) {
                return;
            }
            if (filePayload == null) {
                filePayload = msg;
            }
            java.util.concurrent.CompletableFuture<JSONObject> waiter = pendingFileResponses.remove(reqId);
            if (waiter != null) {
                waiter.complete(filePayload);
            }
            return;
        }
        if ("stream.cert_response".equals(msgType)) {
            final String respReqId = msg.optString("request_id", "").trim();
            if (respReqId.isEmpty()) {
                return;
            }
            final boolean certOk = msg.optBoolean("ok", false);
            final boolean certVerified = msg.optBoolean("cert_verified", false);
            final String certErrCode = msg.optString("error_code", "");
            final String certErr = msg.optString("error", "");
            PendingCertUpgrade upgradeHolder = pendingFileCertUpgrade;
            if (upgradeHolder != null
                    && !upgradeHolder.reqId.isEmpty()
                    && upgradeHolder.reqId.equals(respReqId)) {
                if (pendingFileCertUpgrade == upgradeHolder) {
                    pendingFileCertUpgrade = null;
                }
                upgradeHolder.future.complete(certOk && certVerified);
                return;
            }
            final String expectedStreamReqId = activeStreamCertReqId;
            if (expectedStreamReqId.isEmpty() || !expectedStreamReqId.equals(respReqId)) {
                // Unsolicited, stale, or mismatched stream.cert_response; fail closed without touching mirror UI.
                return;
            }
            activeStreamCertReqId = "";
            uiHandler.post(() -> {
                if (isFinishing() || isDestroyed()) {
                    return;
                }
                uiHandler.removeCallbacks(certProvisionTimeoutRunnable);
                if (certOk && certVerified) {
                    if (pendingStreamStart || !streamingActive) {
                        telemetryModel.setStatusState(MirrorTelemetryModel.StatusState.CONNECTING);
                        applyErrorSurface(
                                "Connecting to " + targetNickname + "...",
                                "Starting E2EE live screen stream.",
                                "");
                        updateTelemetryUi();
                        sendStreamStart();
                    }
                } else {
                    String reason = !certErrCode.isEmpty()
                            ? certErrCode
                            : (!certErr.isEmpty() ? certErr : "STREAM_CERT_REJECTED");
                    String safeReason = CaliberAsyncAction.redactErrorCode(reason);
                    telemetryModel.setStatusState(MirrorTelemetryModel.StatusState.ERROR);
                    logStreamAudit(
                            AuditLogBuffer.Category.SECURITY,
                            AuditLogBuffer.Level.ERROR,
                            "Stream certificate rejected for " + targetNickname + " " + safeReason + ".");
                    settleRetryError(reason);
                    applyErrorSurface(
                            "Stream certificate rejected",
                            "Certificate provisioning failed " + safeReason + ". Tap Retry.",
                            "Stream cert error " + safeReason);
                    updateTelemetryUi();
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

        if ("stream.status".equals(msgType) && isTargetHost) {
            JSONObject kexResp = src.optJSONObject("e2ee_kex_response");
            if (kexResp != null) {
                final String respSid = kexResp.optString("session_id", "").trim();
                final StreamE2eeKeyExchange.PendingOffer offer;
                final long expectedGen;
                synchronized (kexStateLock) {
                    if (pendingKexOffer == null) {
                        // Duplicate, late, or unsolicited e2ee_kex_response; never disrupt an active session.
                        if (activeE2eeSession != null) {
                            logStreamAudit(
                                    AuditLogBuffer.Category.SECURITY,
                                    AuditLogBuffer.Level.WARN,
                                    "Ignored unexpected e2ee_kex_response while ephemeral session is active.");
                        }
                        offer = null;
                        expectedGen = -1L;
                    } else if (respSid.isEmpty() || !pendingKexOffer.sessionId().equals(respSid)) {
                        // Stale or mismatched session_id; preserve active pending offer for the real host reply.
                        logStreamAudit(
                                AuditLogBuffer.Category.SECURITY,
                                AuditLogBuffer.Level.WARN,
                                "Ignored e2ee_kex_response with mismatched session_id for " + targetNickname + ".");
                        offer = null;
                        expectedGen = -1L;
                    } else {
                        offer = pendingKexOffer;
                        pendingKexOffer = null;
                        expectedGen = kexGeneration.get();
                    }
                }
                if (offer != null) {
                    try {
                        ChaosConfigStore kexCfg = ChaosConfigStore.get(this);
                        String ownerSpki = ChaosRelayService.resolvePinnedOwnerSpkiB64Static(this);
                        StreamE2eeKeyExchange.SessionKey derived = StreamE2eeKeyExchange.completeOffer(
                                offer,
                                kexResp,
                                ownerSpki,
                                kexCfg.revokedSpkis(),
                                kexCfg.minStreamCertEpoch(),
                                System.currentTimeMillis());
                        synchronized (kexStateLock) {
                            if (kexGeneration.get() == expectedGen && !isFinishing() && !isDestroyed()) {
                                if (activeE2eeSession != null) {
                                    activeE2eeSession.destroy();
                                }
                                activeE2eeSession = derived;
                            } else {
                                derived.destroy();
                            }
                        }
                    } catch (Throwable kexErr) {
                        boolean stillCurrent;
                        synchronized (kexStateLock) {
                            stillCurrent = (kexGeneration.get() == expectedGen);
                            if (stillCurrent) {
                                kexGeneration.incrementAndGet();
                                kexFailed = true;
                                if (activeE2eeSession != null) {
                                    activeE2eeSession.destroy();
                                    activeE2eeSession = null;
                                }
                            }
                        }
                        if (stillCurrent) {
                            streamingActive = false;
                            uiHandler.removeCallbacks(streamStartTimeoutRunnable);
                            String errMsg = kexErr.getMessage() == null ? kexErr.getClass().getSimpleName() : kexErr.getMessage();
                            String errCode = errMsg.contains(":") ? errMsg.substring(0, errMsg.indexOf(':')).trim() : "KEX_VERIFY_FAILED";
                            logStreamAudit(
                                    AuditLogBuffer.Category.SECURITY,
                                    AuditLogBuffer.Level.ERROR,
                                    "A2A ephemeral ECDH key exchange failed for " + targetNickname + " "
                                            + CaliberAsyncAction.redactErrorCode(errCode) + ".");
                            showE2eeError(CaliberAsyncAction.guidanceForErrorCode(errCode));
                            return;
                        }
                    }
                }
            }
        }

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
                final String frameKeyMode = src.optString("e2ee_key_mode", "").trim();
                final String frameSessionId = src.optString("e2ee_session_id", "").trim();
                try {
                    decodeExec.execute(() -> {
                        byte[] ephemeralKeyCopy = null;
                        try {
                            if (kexFailed) {
                                // Fail closed after KEX verification failure; never fall back to master key.
                                return;
                            }
                            final byte[] key;
                            final String aadSessionId;
                            if (StreamE2eeKeyExchange.KEX_SUITE.equals(frameKeyMode)) {
                                StreamE2eeKeyExchange.SessionKey sess = activeE2eeSession;
                                if (sess == null
                                        || frameSessionId.isEmpty()
                                        || !frameSessionId.equals(sess.sessionId())) {
                                    showE2eeError(CaliberAsyncAction.guidanceForErrorCode("KEX_SESSION_MISMATCH"));
                                    return;
                                }
                                ephemeralKeyCopy = sess.copyKeyBytesOrNull();
                                if (ephemeralKeyCopy == null || ephemeralKeyCopy.length != 32) {
                                    showE2eeError(CaliberAsyncAction.guidanceForErrorCode("KEX_SESSION_MISMATCH"));
                                    return;
                                }
                                key = ephemeralKeyCopy;
                                aadSessionId = frameSessionId;
                            } else if (!frameKeyMode.isEmpty()) {
                                showE2eeError("Stream E2EE error: unsupported key mode.");
                                return;
                            } else {
                                if (activeE2eeSession != null) {
                                    // Never allow silent per-frame downgrade to master key once an ephemeral session is active.
                                    showE2eeError(CaliberAsyncAction.guidanceForErrorCode("KEX_SESSION_MISMATCH"));
                                    return;
                                }
                                key = ChaosConfigStore.get(LiveScreenMirrorActivity.this).e2eeKeyBytesOrNull();
                                if (key == null || key.length != 32) {
                                    showE2eeError("Stream E2EE error: master key missing.");
                                    return;
                                }
                                aadSessionId = "";
                            }
                            byte[] ct = Base64.decode(e2eeCtB64, Base64.DEFAULT);
                            if (ct == null || ct.length == 0) {
                                showE2eeError("Stream E2EE error: empty ciphertext.");
                                return;
                            }
                            byte[] aad = StreamE2eeKeyExchange.buildFrameAad(
                                    msgHost, frameDisplayId, frameTsMs, aadSessionId);
                            byte[] raw = StreamE2eeKeyExchange.decryptFrame(key, iv, ct, aad);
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
                                final long decodedAtElapsed = SystemClock.elapsedRealtime();
                                uiHandler.post(() -> {
                                    if (!isFinishing() && !isDestroyed() && secureSurfaceEpoch.get() == frameEpoch) {
                                        e2eeErrorActive = false;
                                        telemetryModel.recordDecodedFrame(decodedAtElapsed);
                                        settleRetrySuccess();
                                        Bitmap prev = lastRenderedBitmap;
                                        lastRenderedBitmap = bmp;
                                        frameView.setImageBitmap(bmp);
                                        applyViewportTransform();
                                        applyErrorSurface("", "", "");
                                        updateTelemetryUi();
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
                            boolean authFail = isGcmAuthFailure(t);
                            String errMsg = authFail
                                    ? CaliberAsyncAction.guidanceForErrorCode("E2EEDecryptError")
                                    : ("Stream E2EE decrypt failed: " + t.getClass().getSimpleName());
                            showE2eeError(errMsg);
                        } finally {
                            if (ephemeralKeyCopy != null) {
                                java.util.Arrays.fill(ephemeralKeyCopy, (byte) 0);
                            }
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

        // Measure genuine echo RTT from our own monotonic send timestamp (never remote clock diff).
        if ("stream.status".equals(msgType) && pendingEchoSentElapsedMs >= 0L) {
            long rtt = SystemClock.elapsedRealtime() - pendingEchoSentElapsedMs;
            pendingEchoSentElapsedMs = -1L;
            if (rtt >= 0L && rtt <= MirrorTelemetryModel.MAX_PLAUSIBLE_RTT_MS) {
                telemetryModel.recordEchoRttMs(rtt);
            }
        }

        uiHandler.post(() -> {
            if (isFinishing() || isDestroyed()) {
                return;
            }
            String errCode = src.optString("error_code", "");
            String state = src.optString("state", "");
            String statusCmd = src.optString("cmd", "");
            boolean isVerifiedControlMsg = "stream.status".equals(msgType);
            if (isVerifiedControlMsg && (src.optBoolean("ok", false) || "USER_TAKEOVER_EPOCH_REVOKED".equals(errCode))) {
                long epoch = src.optLong("generation_epoch", -1L);
                if (epoch > 0L) {
                    generationEpoch = epoch;
                }
            }

            if ("USER_TAKEOVER_EPOCH_REVOKED".equals(errCode)) {
                e2eeErrorActive = false;
                telemetryModel.setStatusState(MirrorTelemetryModel.StatusState.ERROR);
                logStreamAudit(
                        AuditLogBuffer.Category.SECURITY,
                        AuditLogBuffer.Level.WARN,
                        "Stream control revoked [USER_TAKEOVER_EPOCH_REVOKED] on " + targetNickname + ".");
                settleRetryError(errCode);
                applyErrorSurface(
                        "Control released",
                        "Local user takeover paused remote control. Tap Retry to reconnect.",
                        "Control released • Tap Retry");
            } else if ("SECURE_SURFACE_PROTECTED".equals(state)) {
                e2eeErrorActive = false;
                telemetryModel.setStatusState(MirrorTelemetryModel.StatusState.PROTECTED);
                logStreamAudit(
                        AuditLogBuffer.Category.SECURITY,
                        AuditLogBuffer.Level.WARN,
                        "Stream surface protected [SECURE_SURFACE_PROTECTED] on " + targetNickname + ".");
                resetRetryActionQuietly();
                if (frameView != null) {
                    frameView.setImageBitmap(null);
                }
                if (lastRenderedBitmap != null && !lastRenderedBitmap.isRecycled()) {
                    lastRenderedBitmap.recycle();
                    lastRenderedBitmap = null;
                }
                applyErrorSurface(
                        "Protected window",
                        "Remote window is FLAG_SECURE protected (0 fps).",
                        "");
            } else if ("IDLE_LINK_REST".equals(state)) {
                e2eeErrorActive = false;
                telemetryModel.setStatusState(MirrorTelemetryModel.StatusState.IDLE);
                resetRetryActionQuietly();
                applyErrorSurface(
                        "Stream idle",
                        "Waiting for active screen updates from " + targetNickname + ".",
                        "");
            } else if ("CONNECTING".equals(state)) {
                telemetryModel.setStatusState(MirrorTelemetryModel.StatusState.CONNECTING);
                applyErrorSurface(
                        "Connecting to " + targetNickname + "...",
                        "Waiting for first encrypted frame.",
                        "Reconnecting...");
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
                // A single rejected stream.input action does not tear down a live video stream unless offline/revoked.
                boolean isBenignInputErr = "stream.input".equals(statusCmd)
                        && !"ERR_TARGET_OFFLINE".equals(effErrCode)
                        && !"USER_TAKEOVER_EPOCH_REVOKED".equals(effErrCode)
                        && !"MAIN_DISPLAY_LOCKED".equals(effErrCode)
                        && !"MAIN_DISPLAY_FORBIDDEN".equals(effErrCode)
                        && !"OWNER_PAUSED".equals(effErrCode)
                        && lastRenderedBitmap != null;
                if (!isBenignInputErr) {
                    boolean offlineErr = "ERR_TARGET_OFFLINE".equals(effErrCode) || "OFFLINE".equals(state);
                    telemetryModel.setStatusState(offlineErr
                            ? MirrorTelemetryModel.StatusState.OFFLINE
                            : MirrorTelemetryModel.StatusState.ERROR);
                    settleRetryError(effErrCode);
                    applyErrorSurface(
                            "Mirror unavailable " + safeErr,
                            guidance,
                            CaliberAsyncAction.formatErrorBanner("Stream", safeErr));
                }
            }
            String pillLabel = telemetryModel.formatTelemetryPill(SystemClock.elapsedRealtime(), transportLabel);
            ThemePalette p = currentPalette();
            telemetryPill.setText(currentPalette().dark ? "● " + pillLabel : pillLabel);
            styleTelemetryForState(p, telemetryModel.statusState());
        });
    }

    private void updateTelemetryUi() {
        if (telemetryPill == null || statusDotView == null) {
            return;
        }
        long nowMs = SystemClock.elapsedRealtime();
        if (telemetryModel.isFrameStalled(nowMs)) {
            telemetryModel.setStatusState(MirrorTelemetryModel.StatusState.IDLE);
        }
        String label = telemetryModel.formatTelemetryPill(nowMs, transportLabel);
        ThemePalette p = currentPalette();
        telemetryPill.setText(p.dark ? "● " + label : label);
        styleTelemetryForState(p, telemetryModel.statusState());
    }

    private void styleTelemetryForState(ThemePalette p, MirrorTelemetryModel.StatusState state) {
        if (p == null || telemetryPill == null || statusDotView == null) {
            return;
        }
        int bgColor;
        int fgColor;
        int dotColor;
        if (state == MirrorTelemetryModel.StatusState.LIVE) {
            bgColor = p.pillOkBg;
            fgColor = p.pillOkFg;
            dotColor = p.pillOkFg;
        } else if (state == MirrorTelemetryModel.StatusState.ERROR || state == MirrorTelemetryModel.StatusState.OFFLINE) {
            bgColor = p.pillErrBg;
            fgColor = p.pillErrFg;
            dotColor = p.pillErrFg;
        } else if (state == MirrorTelemetryModel.StatusState.CONNECTING || state == MirrorTelemetryModel.StatusState.PROTECTED) {
            bgColor = p.pillWarnBg;
            fgColor = p.pillWarnFg;
            dotColor = p.pillWarnFg;
        } else {
            bgColor = p.btnSecondaryBg;
            fgColor = p.textSecondary;
            dotColor = p.textSecondary;
        }
        GradientDrawable pillBg = new GradientDrawable();
        pillBg.setColor(bgColor);
        if (p.dark) {
            pillBg.setStroke(Math.max(1, dp(1)), p.border);
        }
        pillBg.setCornerRadius(dp(999));
        telemetryPill.setBackground(pillBg);
        telemetryPill.setTextColor(fgColor);

        // Dark mode renders its single status dot inside telemetryPill ("● "); light mode uses statusDotView.
        statusDotView.setVisibility(p.dark ? View.GONE : View.VISIBLE);
        GradientDrawable dotBg = new GradientDrawable();
        dotBg.setShape(GradientDrawable.OVAL);
        dotBg.setColor(dotColor);
        statusDotView.setBackground(dotBg);
    }

    // ── Theme & Caliber v2.1 Validation ───────────────────────────────────────────────────────────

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

        GradientDrawable badgeBg = new GradientDrawable();
        badgeBg.setColor(p.btnSecondaryBg);
        badgeBg.setStroke(Math.max(1, dp(1)), p.border);
        badgeBg.setCornerRadius(dp(6));
        osBadgeView.setBackground(badgeBg);
        osBadgeView.setTextColor(tokens.textSecondary);

        GradientDrawable zoomBg = new GradientDrawable();
        zoomBg.setColor(p.btnSecondaryBg);
        zoomBg.setStroke(Math.max(1, dp(1)), p.border);
        zoomBg.setCornerRadius(dp(6));
        zoomPercentBadge.setBackground(zoomBg);
        zoomPercentBadge.setTextColor(tokens.textPrimary);

        GradientDrawable pillBg = new GradientDrawable();
        pillBg.setColor(p.pillOkBg);
        if (p.dark) {
            pillBg.setStroke(Math.max(1, dp(1)), p.border);
        }
        pillBg.setCornerRadius(dp(999));
        telemetryPill.setBackground(pillBg);
        telemetryPill.setFontFeatureSettings(statusSpec.fontFeatureSettings);
        telemetryPill.setAlpha((float) pillSpec.opacity);
        CharSequence rawPill = telemetryPill.getText();
        String pillTxt = rawPill == null ? "" : rawPill.toString();
        String cleanPill = pillTxt.startsWith("● ") ? pillTxt.substring(2) : pillTxt;
        telemetryPill.setText(p.dark ? "● " + cleanPill : cleanPill);
        styleTelemetryForState(p, telemetryModel.statusState());

        GradientDrawable discBg = new GradientDrawable();
        discBg.setColor(p.btnSecondaryBg);
        discBg.setStroke(Math.max(1, dp(1)), p.border);
        discBg.setCornerRadius(dp(10));
        disconnectBtn.setBackground(discBg);
        disconnectBtn.setTextColor(p.pillErrFg);

        GradientDrawable canvasBg = new GradientDrawable();
        canvasBg.setColor(p.bgConsole);
        canvasBg.setCornerRadius(dp(CaliberMotionSpec.concentricOuterRadiusDp(6, 6)));
        canvasBg.setStroke(dp(1), p.border);
        canvasContainer.setBackground(canvasBg);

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

        if (cursorOverlayView != null) {
            cursorOverlayView.applyPalette(p.dark);
        }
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

    private static boolean isGcmAuthFailure(Throwable t) {
        Throwable cur = t;
        int depth = 0;
        while (cur != null && depth < 6) {
            if (cur instanceof javax.crypto.AEADBadTagException) {
                return true;
            }
            String msg = cur.getMessage();
            if (msg != null && (msg.contains("GCM_AUTH_FAILED") || msg.contains("E2EE_DECRYPT_FAILED"))) {
                return true;
            }
            cur = cur.getCause();
            depth++;
        }
        return false;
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
                telemetryModel.setStatusState(MirrorTelemetryModel.StatusState.ERROR);
                settleRetryError("E2EEDecryptError");
                applyErrorSurface(
                        "Stream decryption error",
                        message,
                        CaliberAsyncAction.formatErrorBanner("Stream", "[E2EEDecryptError]"));
                updateTelemetryUi();
            }
        });
    }

    private static String formatShortOsBadge(String rawPlatform) {
        if (rawPlatform == null || rawPlatform.trim().isEmpty()) {
            return "OS";
        }
        String norm = rawPlatform.trim().toLowerCase(Locale.ROOT);
        if (norm.contains("ios") || norm.contains("iphone") || norm.contains("ipad")) return "iOS";
        if (norm.contains("linux")) return "Linux";
        if (norm.contains("win")) return "Win";
        if (norm.contains("mac") || norm.contains("darwin")) return "macOS";
        if (norm.contains("android") || norm.contains("mobile") || norm.contains("phone")) return "Android";
        return rawPlatform.trim();
    }

    private static String nonEmpty(String val, String fallback) {
        return (val == null || val.trim().isEmpty()) ? fallback : val.trim();
    }

    private int dp(int v) {
        return Math.round(v * getResources().getDisplayMetrics().density);
    }

    /**
     * Lightweight transparent overlay rendering the virtual Trackpad cursor reticle and
     * Direct-Touch optical tap ripple without intercepting touch events.
     */
    private static final class MirrorCursorOverlayView extends View {
        private final Paint cursorFill = new Paint(Paint.ANTI_ALIAS_FLAG);
        private final Paint cursorStroke = new Paint(Paint.ANTI_ALIAS_FLAG);
        private final Paint ripplePaint = new Paint(Paint.ANTI_ALIAS_FLAG);

        private boolean cursorVisible = false;
        private float cursorX = 0f;
        private float cursorY = 0f;
        private boolean rippleActive = false;
        private float rippleX = 0f;
        private float rippleY = 0f;
        private long rippleStartMs = 0L;
        private static final long RIPPLE_DURATION_MS = 180L;

        MirrorCursorOverlayView(Context ctx) {
            super(ctx);
            setClickable(false);
            setFocusable(false);
            cursorFill.setStyle(Paint.Style.FILL);
            cursorStroke.setStyle(Paint.Style.STROKE);
            cursorStroke.setStrokeWidth(2.5f * ctx.getResources().getDisplayMetrics().density);
            ripplePaint.setStyle(Paint.Style.STROKE);
            ripplePaint.setStrokeWidth(2f * ctx.getResources().getDisplayMetrics().density);
            applyPalette(true);
        }

        void applyPalette(boolean dark) {
            cursorFill.setColor(dark ? 0xFFF8FAFC : 0xFF0F172A);
            cursorStroke.setColor(dark ? 0xFF0F172A : 0xFFF8FAFC);
            ripplePaint.setColor(dark ? 0xFFCBD5E1 : 0xFF334155);
            invalidate();
        }

        void setCursorVisible(boolean visible) {
            if (cursorVisible != visible) {
                cursorVisible = visible;
                invalidate();
            }
        }

        void updateCursor(float x, float y, boolean visible) {
            cursorX = x;
            cursorY = y;
            cursorVisible = visible;
            invalidate();
        }

        void triggerTapRipple(float x, float y, boolean reducedMotion) {
            if (reducedMotion) {
                return;
            }
            rippleX = x;
            rippleY = y;
            rippleStartMs = SystemClock.elapsedRealtime();
            rippleActive = true;
            invalidate();
        }

        @Override
        protected void onDraw(Canvas canvas) {
            super.onDraw(canvas);
            float d = getResources().getDisplayMetrics().density;
            if (rippleActive) {
                long elapsed = SystemClock.elapsedRealtime() - rippleStartMs;
                if (elapsed >= RIPPLE_DURATION_MS) {
                    rippleActive = false;
                } else {
                    float t = (float) elapsed / (float) RIPPLE_DURATION_MS;
                    float radius = (8f + 18f * t) * d;
                    ripplePaint.setAlpha((int) (200 * (1f - t)));
                    canvas.drawCircle(rippleX, rippleY, radius, ripplePaint);
                    postInvalidateOnAnimation();
                }
            }
            if (cursorVisible) {
                float outerR = 7.5f * d;
                float innerR = 3.0f * d;
                canvas.drawCircle(cursorX, cursorY, outerR, cursorStroke);
                canvas.drawCircle(cursorX, cursorY, innerR, cursorFill);
            }
        }
    }
}
